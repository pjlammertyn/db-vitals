package storage

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/parquet-go/parquet-go"

	"db-vitals/server/internal/security"
)

// ParquetStore manages Zstd Parquet hourly streams, 5m/1h rollups, and bounded ASH ring buffers.
type ParquetStore struct {
	root *security.SafeRoot
	mu   sync.Mutex

	// Bounded per-target ASH ring buffers (<= 10,000 samples/target).
	ashRing   map[string][]AshSample
	ashCursor map[string]int // index in ashRing already flushed
}

func OpenParquetStore(historyDir string) (*ParquetStore, error) {
	sr, err := security.OpenSafeRoot(historyDir)
	if err != nil {
		return nil, err
	}
	return &ParquetStore{
		root:      sr,
		ashRing:   make(map[string][]AshSample),
		ashCursor: make(map[string]int),
	}, nil
}

func (p *ParquetStore) Close() error {
	if p.root != nil {
		return p.root.Close()
	}
	return nil
}

func (p *ParquetStore) Root() *security.SafeRoot { return p.root }

func hourlyRelPath(targetID, stream string, tsMs int64) string {
	t := time.UnixMilli(tsMs).UTC()
	return filepath.Join(targetID, stream, t.Format("2006-01-02"), t.Format("15")+".parquet")
}

func rollupRelPath(targetID, stream, resolution string, tsMs int64) string {
	t := time.UnixMilli(tsMs).UTC()
	return filepath.Join(targetID, "rollups", stream, resolution, t.Format("2006-01-02")+".parquet")
}

func writeRows[T any](p *ParquetStore, rel string, rows []T) error {
	if len(rows) == 0 {
		return nil
	}
	var buf bytes.Buffer
	w := parquet.NewGenericWriter[T](&buf, parquet.Compression(&parquet.Zstd))
	if _, err := w.Write(rows); err != nil {
		return fmt.Errorf("parquet write %s: %w", rel, err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("parquet close %s: %w", rel, err)
	}
	return p.root.WriteFileAtomic(rel, buf.Bytes())
}

func readRows[T any](p *ParquetStore, rel string) ([]T, error) {
	data, err := p.root.ReadFile(rel, 64*1024*1024)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	r := parquet.NewGenericReader[T](bytes.NewReader(data))
	defer func() { _ = r.Close() }()
	n := r.NumRows()
	if n == 0 {
		return nil, nil
	}
	out := make([]T, n)
	readCount, err := r.Read(out)
	if err != nil && readCount == 0 {
		return nil, err
	}
	return out[:readCount], nil
}

// AppendStream partitions rows by UTC hour and atomically merges them into Zstd Parquet files.
func AppendStream[T any](p *ParquetStore, targetID, stream string, rows []T, tsOf func(T) int64) error {
	if len(rows) == 0 {
		return nil
	}
	if err := security.ValidateSlug(targetID); err != nil {
		return err
	}
	grouped := make(map[string][]T)
	for _, r := range rows {
		rel := hourlyRelPath(targetID, stream, tsOf(r))
		grouped[rel] = append(grouped[rel], r)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for rel, batch := range grouped {
		existing, err := readRows[T](p, rel)
		if err != nil {
			return err
		}
		merged := append(existing, batch...)
		if err := writeRows(p, rel, merged); err != nil {
			return err
		}
	}
	return nil
}

// WriteRollup writes rollup rows for a single UTC day partition atomically.
func WriteRollup[T any](p *ParquetStore, targetID, stream, resolution, day string, rows []T) error {
	if len(rows) == 0 {
		return nil
	}
	if err := security.ValidateSlug(targetID); err != nil {
		return err
	}
	if resolution != "5m" && resolution != "1h" {
		return fmt.Errorf("invalid rollup resolution %q", resolution)
	}
	rel := filepath.Join(targetID, "rollups", stream, resolution, day+".parquet")
	p.mu.Lock()
	defer p.mu.Unlock()
	return writeRows(p, rel, rows)
}

// ReadStreamRange scans hourly Parquet files covering [fromMs, toMs].
func ReadStreamRange[T any](p *ParquetStore, targetID, stream string, fromMs, toMs int64, tsOf func(T) int64) ([]T, error) {
	if err := security.ValidateSlug(targetID); err != nil {
		return nil, err
	}
	start := time.UnixMilli(fromMs).UTC().Truncate(time.Hour)
	end := time.UnixMilli(toMs).UTC().Truncate(time.Hour)

	p.mu.Lock()
	defer p.mu.Unlock()

	var out []T
	for cur := start; !cur.After(end); cur = cur.Add(time.Hour) {
		rel := filepath.Join(targetID, stream, cur.Format("2006-01-02"), cur.Format("15")+".parquet")
		rows, err := readRows[T](p, rel)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			ts := tsOf(r)
			if ts >= fromMs && ts <= toMs {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return tsOf(out[i]) < tsOf(out[j]) })
	return out, nil
}

// ReadRollupRange scans daily rollup Parquet files covering [fromMs, toMs].
func ReadRollupRange[T any](p *ParquetStore, targetID, stream, resolution string, fromMs, toMs int64, tsOf func(T) int64) ([]T, error) {
	if err := security.ValidateSlug(targetID); err != nil {
		return nil, err
	}
	start := time.UnixMilli(fromMs).UTC().Truncate(24 * time.Hour)
	end := time.UnixMilli(toMs).UTC().Truncate(24 * time.Hour)

	p.mu.Lock()
	defer p.mu.Unlock()

	var out []T
	for cur := start; !cur.After(end); cur = cur.Add(24 * time.Hour) {
		rel := rollupRelPath(targetID, stream, resolution, cur.UnixMilli())
		rows, err := readRows[T](p, rel)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			ts := tsOf(r)
			if ts >= fromMs && ts <= toMs {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return tsOf(out[i]) < tsOf(out[j]) })
	return out, nil
}

// AddASHSamples appends samples into the bounded 10,000-sample per-target ring buffer.
func (p *ParquetStore) AddASHSamples(targetID string, samples []AshSample) {
	if len(samples) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	buf := append(p.ashRing[targetID], samples...)
	cur := p.ashCursor[targetID]
	if len(buf) > MaxASHRingPerTarget {
		drop := len(buf) - MaxASHRingPerTarget
		buf = append([]AshSample(nil), buf[drop:]...)
		cur -= drop
		if cur < 0 {
			cur = 0
		}
	}
	p.ashRing[targetID] = buf
	p.ashCursor[targetID] = cur
}

// FlushASH writes unflushed ring buffer samples to hourly Zstd Parquet files.
func (p *ParquetStore) FlushASH() error {
	p.mu.Lock()
	pending := make(map[string][]AshSample)
	for tid, buf := range p.ashRing {
		cur := p.ashCursor[tid]
		if cur < len(buf) {
			cp := make([]AshSample, len(buf)-cur)
			copy(cp, buf[cur:])
			pending[tid] = cp
			p.ashCursor[tid] = len(buf)
		}
	}
	p.mu.Unlock()

	for tid, batch := range pending {
		if err := AppendStream(p, tid, "ash", batch, func(r AshSample) int64 { return r.TsMs }); err != nil {
			return err
		}
	}
	return nil
}

// QueryASH combines cold Parquet files and in-memory buffered samples over [fromMs, toMs].
func (p *ParquetStore) QueryASH(targetID string, fromMs, toMs int64) ([]AshSample, error) {
	rows, err := ReadStreamRange(p, targetID, "ash", fromMs, toMs, func(r AshSample) int64 { return r.TsMs })
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	mem := append([]AshSample(nil), p.ashRing[targetID][p.ashCursor[targetID]:]...)
	p.mu.Unlock()
	for _, s := range mem {
		if s.TsMs >= fromMs && s.TsMs <= toMs {
			rows = append(rows, s)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].TsMs < rows[j].TsMs })
	return rows, nil
}

// PurgeTargetHistory deletes all Parquet history files for a target (strictly inside SafeRoot).
func (p *ParquetStore) PurgeTargetHistory(targetID string) error {
	if err := security.ValidateSlug(targetID); err != nil {
		return err
	}
	p.mu.Lock()
	delete(p.ashRing, targetID)
	delete(p.ashCursor, targetID)
	p.mu.Unlock()
	return p.removeTree(targetID)
}

func (p *ParquetStore) removeTree(rel string) error {
	entries, err := p.root.ReadDir(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		child := filepath.Join(rel, e.Name())
		if e.IsDir() {
			if err := p.removeTree(child); err != nil {
				return err
			}
		} else {
			if err := p.root.Remove(child); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return p.root.Remove(rel)
}

// ListTargetDays returns sorted YYYY-MM-DD directories for a target/stream.
func (p *ParquetStore) ListTargetDays(targetID, stream string) ([]string, error) {
	entries, err := p.root.ReadDir(filepath.Join(targetID, stream))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var days []string
	for _, e := range entries {
		if e.IsDir() && len(e.Name()) == 10 && strings.Count(e.Name(), "-") == 2 {
			days = append(days, e.Name())
		}
	}
	sort.Strings(days)
	return days, nil
}

// PruneOlderThan removes cold day directories and rollup files older than cutoffDay (YYYY-MM-DD).
func (p *ParquetStore) PruneOlderThan(cutoffDay string) (int, error) {
	targets, err := p.root.ReadDir(".")
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, t := range targets {
		if !t.IsDir() {
			continue
		}
		tid := t.Name()
		streams, err := p.root.ReadDir(tid)
		if err != nil {
			continue
		}
		for _, s := range streams {
			if !s.IsDir() {
				continue
			}
			if s.Name() == "rollups" {
				rStreams, err := p.root.ReadDir(filepath.Join(tid, "rollups"))
				if err != nil {
					continue
				}
				for _, rs := range rStreams {
					if !rs.IsDir() {
						continue
					}
					for _, res := range []string{"5m", "1h"} {
						dir := filepath.Join(tid, "rollups", rs.Name(), res)
						files, err := p.root.ReadDir(dir)
						if err != nil {
							continue
						}
						for _, f := range files {
							day := strings.TrimSuffix(f.Name(), ".parquet")
							if len(day) == 10 && day < cutoffDay {
								if err := p.root.Remove(filepath.Join(dir, f.Name())); err == nil {
									removed++
								}
							}
						}
					}
				}
				continue
			}
			days, err := p.root.ReadDir(filepath.Join(tid, s.Name()))
			if err != nil {
				continue
			}
			for _, d := range days {
				if d.IsDir() && len(d.Name()) == 10 && d.Name() < cutoffDay {
					if err := p.removeTree(filepath.Join(tid, s.Name(), d.Name())); err == nil {
						removed++
					}
				}
			}
		}
	}
	return removed, nil
}
