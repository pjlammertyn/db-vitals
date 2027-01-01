package security

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	EnvPrefixTargetDSN    = "DB_VITALS_TARGET_"
	EnvPrefixHostCred     = "DB_VITALS_HOST_"   // #nosec G101 -- env var name prefix constant, not a credential
	EnvPrefixNotifySecret = "DB_VITALS_NOTIFY_" // #nosec G101 -- env var name prefix constant, not a credential
)

var (
	slugRE           = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	envVarNameRE     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,127}$`)
	reservedEnvNames = map[string]bool{
		"DB_VITALS_AUTH_TOKEN": true,
		"DB_VITALS_DATA_KEY":   true,
	}
)

// ValidateSecretEnvVar enforces strict env-var naming and prefix allowlists to prevent
// arbitrary environment variable or *_FILE secret exfiltration.
func ValidateSecretEnvVar(name, requiredPrefix string) error {
	if name == "" {
		return errors.New("secret env var name is required")
	}
	if !envVarNameRE.MatchString(name) {
		return fmt.Errorf("invalid secret env var name %q: must match ^[A-Z][A-Z0-9_]{1,127}$", name)
	}
	if reservedEnvNames[name] {
		return fmt.Errorf("secret env var %q is reserved and cannot be referenced", name)
	}
	if strings.HasSuffix(name, "_FILE") {
		return fmt.Errorf("secret env var %q must not end with _FILE (base env var name only)", name)
	}
	if requiredPrefix != "" && (!strings.HasPrefix(name, requiredPrefix) || len(name) <= len(requiredPrefix)) {
		return fmt.Errorf("secret env var %q must start with prefix %q", name, requiredPrefix)
	}
	return nil
}

// ValidateSlug checks identifiers against ^[a-z0-9-]{1,64}$.
func ValidateSlug(id string) error {
	if !slugRE.MatchString(id) {
		return fmt.Errorf("invalid identifier %q: must match ^[a-z0-9-]{1,64}$", id)
	}
	return nil
}

// EnsureSecureDir creates a directory (and parents) with 0700 permissions.
func EnsureSecureDir(path string) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return err
	}
	return os.Chmod(clean, 0o700) // #nosec G302 -- directory requires 0700 traverse bit per spec 06 §4
}

// CheckPrivateMode enforces no group/world POSIX permission bits on Unix.
// On Windows, Go synthesizes 0777/0666 because NTFS uses DACLs (enforced via install-service.ps1).
func CheckPrivateMode(info os.FileInfo, desc, expected string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has insecure permissions %04o; expected %s", desc, info.Mode().Perm(), expected)
	}
	return nil
}

// EnforceFilePerm sets 0600 permissions on an existing file.
func EnforceFilePerm(path string) error {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %q", clean)
	}
	return os.Chmod(clean, 0o600)
}

// SafeRoot wraps os.Root to enforce symlink-safe containment inside a base directory.
type SafeRoot struct {
	base string
	root *os.Root
}

// OpenSafeRoot opens (creating with 0700 if missing) a symlink-confined root directory.
func OpenSafeRoot(base string) (*SafeRoot, error) {
	abs, err := filepath.Abs(base)
	if err != nil {
		return nil, err
	}
	if err := EnsureSecureDir(abs); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	return &SafeRoot{base: abs, root: r}, nil
}

func (s *SafeRoot) Base() string { return s.base }
func (s *SafeRoot) Close() error { return s.root.Close() }

func cleanRel(rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", errors.New("path must be relative and non-empty")
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes root: %q", rel)
	}
	return cleaned, nil
}

// MkdirAll ensures relative parent directories exist within the root with 0700 permissions.
func (s *SafeRoot) MkdirAll(rel string) error {
	cleaned, err := cleanRel(rel)
	if err != nil {
		return err
	}
	parts := strings.Split(cleaned, string(filepath.Separator))
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = filepath.Join(cur, p)
		}
		if err := s.root.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		if st, err := s.root.Lstat(cur); err != nil {
			return err
		} else if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return fmt.Errorf("non-directory or symlink in path: %q", cur)
		}
		if err := s.root.Chmod(cur, 0o700); err != nil { // #nosec G302 -- directory requires 0700 traverse bit per spec 06 §4
			return err
		}
	}
	return nil
}

// WriteFileAtomic writes data to rel via temp file + fsync + chmod 0600 + atomic rename inside root.
func (s *SafeRoot) WriteFileAtomic(rel string, data []byte) error {
	cleaned, err := cleanRel(rel)
	if err != nil {
		return err
	}
	dir := filepath.Dir(cleaned)
	if dir != "." {
		if err := s.MkdirAll(dir); err != nil {
			return err
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := cleaned + ".tmp." + hex.EncodeToString(rnd[:])
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = s.root.Remove(tmp)
		return err
	}
	if err := s.root.Chmod(tmp, 0o600); err != nil {
		_ = s.root.Remove(tmp)
		return err
	}
	return s.root.Rename(tmp, cleaned)
}

// OpenFile returns a file handle strictly contained inside root.
func (s *SafeRoot) OpenFile(rel string) (*os.File, error) {
	cleaned, err := cleanRel(rel)
	if err != nil {
		return nil, err
	}
	st, err := s.root.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink refused: %q", cleaned)
	}
	return s.root.Open(cleaned)
}

// ReadFile reads a file strictly contained inside root up to maxBytes (0 = unbounded).
func (s *SafeRoot) ReadFile(rel string, maxBytes int64) ([]byte, error) {
	f, err := s.OpenFile(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if maxBytes > 0 {
		return io.ReadAll(io.LimitReader(f, maxBytes))
	}
	return io.ReadAll(f)
}

// Remove deletes a file inside root.
func (s *SafeRoot) Remove(rel string) error {
	cleaned, err := cleanRel(rel)
	if err != nil {
		return err
	}
	return s.root.Remove(cleaned)
}

// ReadDir lists entries of a directory inside root.
func (s *SafeRoot) ReadDir(rel string) ([]os.DirEntry, error) {
	if rel == "." || rel == "" {
		f, err := s.root.Open(".")
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		return f.ReadDir(-1)
	}
	cleaned, err := cleanRel(rel)
	if err != nil {
		return nil, err
	}
	f, err := s.root.Open(cleaned)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}
