package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"db-vitals/server/internal/security"
)

const maxJSONBodyBytes = 64 * 1024

func newLoadsimHandler(ctrl *Controller, webDir string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.state())
	})

	mux.HandleFunc("PUT /api/targets/{id}/config", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
		var cfg TargetConfig
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON config: "+err.Error())
			return
		}
		if err := t.applyConfig(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/start", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		if err := t.setRunning(true); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		if err := t.setRunning(false); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/preset/{preset}", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		if err := t.applyPreset(r.PathValue("preset")); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/trigger/blocking", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		t.mu.Lock()
		hold := time.Duration(t.cfg.BlockingHoldSec) * time.Second
		victims := t.cfg.BlockingVictims
		t.mu.Unlock()
		t.triggerBlocking(hold, victims)
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/trigger/deadlock", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		t.triggerDeadlock()
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("POST /api/targets/{id}/reset", func(w http.ResponseWriter, r *http.Request) {
		t, ok := lookupTarget(w, ctrl, r.PathValue("id"))
		if !ok {
			return
		}
		rCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		if err := t.resetSampleData(rCtx); err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
	})

	mux.HandleFunc("GET /api/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeError(w, http.StatusInternalServerError, "streaming unsupported")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		sendState := func() bool {
			raw, err := json.Marshal(ctrl.state())
			if err != nil {
				return false
			}
			_, err = fmt.Fprintf(w, "event: state\ndata: %s\n\n", raw)
			if err != nil {
				return false
			}
			flusher.Flush()
			return true
		}

		if !sendState() {
			return
		}
		dataTick := time.NewTicker(1 * time.Second)
		defer dataTick.Stop()
		pingTick := time.NewTicker(15 * time.Second)
		defer pingTick.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case <-dataTick.C:
				if !sendState() {
					return
				}
			case <-pingTick.C:
				if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	})

	if strings.TrimSpace(webDir) != "" {
		cleanDir := filepath.Clean(webDir)
		root, rootErr := os.OpenRoot(cleanDir)
		fs := http.FileServer(http.Dir(cleanDir))
		if rootErr == nil {
			fs = http.FileServerFS(root.FS())
		}
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "unknown api route")
				return
			}
			reqPath := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(r.URL.Path)), "/")
			if rootErr != nil || reqPath == "" || reqPath == "." || strings.HasPrefix(reqPath, "..") {
				serveIndex(w, r, root, cleanDir)
				return
			}
			if st, err := root.Stat(reqPath); err == nil && !st.IsDir() {
				fs.ServeHTTP(w, r)
				return
			}
			serveIndex(w, r, root, cleanDir)
		})
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{
				"service": "db-vitals-loadsim",
				"hint":    "Start with --web-dir=<path-to-dist-loadsim> to serve the Web GUI.",
			})
		})
	}

	return withSecurityHeaders(mux)
}

func serveIndex(w http.ResponseWriter, r *http.Request, root *os.Root, cleanDir string) {
	if root != nil {
		if data, err := root.ReadFile("index.html"); err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
	}
	http.ServeFile(w, r, filepath.Join(cleanDir, "index.html"))
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none';")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		next.ServeHTTP(w, r)
	})
}

func lookupTarget(w http.ResponseWriter, ctrl *Controller, id string) (*TargetRunner, bool) {
	t, ok := ctrl.byID[id]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown target id")
		return nil, false
	}
	return t, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": security.ScrubLogString(msg)})
}

func runHTTPServer(ctx context.Context, addr, webDir, pgDSN, mssqlDSN string, autostart bool) error {
	ctrl := newController(ctx, pgDSN, mssqlDSN, autostart)
	defer ctrl.close()

	srv := &http.Server{
		Addr:              addr,
		Handler:           newLoadsimHandler(ctrl, webDir),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("db-vitals-loadsim Web GUI listening on http://%s (pg=%t, mssql=%t, autostart=%t)\n",
			addr, pgDSN != "", mssqlDSN != "", autostart)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
		return nil
	}
}
