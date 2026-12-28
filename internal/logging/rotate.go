// Package logging provides a size-based rotating file writer used for the
// application log, the JSONL event log, and any other long-lived output file.
//
// Rotation is simple and predictable: when the active file would grow past
// maxBytes it is renamed to <name>.1, older generations shift up, and a new
// active file is created. That keeps `tail -f` working on a stable path.
package logging

import (
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Defaults applied when the caller passes non-positive values.
const (
	DefaultMaxMB = 20
	DefaultKeep  = 5
)

// RotatingFile is an io.Writer that rotates its underlying file by size.
// It is safe for concurrent use.
type RotatingFile struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int

	f    *os.File
	fi   os.FileInfo
	size int64
	arch *archiver // non-nil: compress the oldest generation instead of deleting it
}

// ArchiveOptions configures gzip archiving of the oldest rotated generation
// instead of deleting it. Archives are pruned by age (KeepDays) and by total
// compressed size (MaxBytes), so archive disk usage stays bounded.
type ArchiveOptions struct {
	Dir      string // directory for compressed archives; empty disables archiving
	KeepDays int    // delete archives older than this many days (<=0 keeps forever)
	MaxBytes int64  // hard cap on total archive size in bytes (<=0 = unlimited)
}

// Open creates or appends to path. maxMB <= 0 selects DefaultMaxMB, keep <= 0
// selects DefaultKeep. Missing parent directories are created. The oldest
// rotated generation is deleted on each rotation.
func Open(path string, maxMB, keep int) (*RotatingFile, error) {
	return open(path, maxMB, keep, nil)
}

// OpenArchived is like Open, but when a generation falls out of the keep
// window it is gzip-compressed into opts.Dir instead of being deleted.
func OpenArchived(path string, maxMB, keep int, opts ArchiveOptions) (*RotatingFile, error) {
	var arch *archiver
	if opts.Dir != "" {
		if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
			return nil, fmt.Errorf("logging: create archive dir %s: %w", opts.Dir, err)
		}
		base := filepath.Base(path)
		if ext := filepath.Ext(base); ext != "" {
			base = strings.TrimSuffix(base, ext)
		}
		arch = &archiver{
			dir:      opts.Dir,
			prefix:   base,
			keepDays: opts.KeepDays,
			maxBytes: opts.MaxBytes,
		}
	}
	return open(path, maxMB, keep, arch)
}

func open(path string, maxMB, keep int, arch *archiver) (*RotatingFile, error) {
	if path == "" {
		return nil, fmt.Errorf("logging: empty path")
	}
	if maxMB <= 0 {
		maxMB = DefaultMaxMB
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	r := &RotatingFile{
		path:     path,
		maxBytes: int64(maxMB) << 20,
		keep:     keep,
		arch:     arch,
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("logging: create %s: %w", dir, err)
		}
	}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("logging: open %s: %w", r.path, err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("logging: stat %s: %w", r.path, err)
	}
	r.f = f
	r.fi = st
	r.size = st.Size()
	return nil
}

// Write appends p, rotating first if the write would exceed the size limit.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	// Never rotate the file we just created, otherwise a single oversized
	// write would loop through generations.
	if r.maxBytes > 0 && r.size > 0 && r.size+int64(len(p)) > r.maxBytes {
		if err := r.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *RotatingFile) rotateLocked() error {
	if err := r.f.Close(); err != nil {
		return err
	}
	r.f = nil

	// Retire the oldest generation (archive it when configured, else delete),
	// then shift the rest up by one.
	oldest := r.genPath(r.keep)
	if err := r.retireOldest(oldest); err != nil {
		return err
	}
	for i := r.keep - 1; i >= 1; i-- {
		src := r.genPath(i)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := os.Rename(src, r.genPath(i+1)); err != nil {
			return fmt.Errorf("logging: rotate %s: %w", src, err)
		}
	}
	if err := os.Rename(r.path, r.genPath(1)); err != nil {
		return fmt.Errorf("logging: rotate %s: %w", r.path, err)
	}
	return r.open()
}

func (r *RotatingFile) genPath(gen int) string {
	return fmt.Sprintf("%s.%d", r.path, gen)
}

// retireOldest removes the oldest rotated generation. Without an archiver it
// is simply deleted; with one it is gzip-compressed into the archive directory
// first. An archive failure is logged and falls back to deletion so rotation
// can never leave the active log growing without bound.
func (r *RotatingFile) retireOldest(oldest string) error {
	if _, err := os.Stat(oldest); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("logging: stat %s: %w", oldest, err)
	}
	if r.arch == nil {
		if err := os.Remove(oldest); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("logging: remove %s: %w", oldest, err)
		}
		return nil
	}
	if err := r.arch.compress(oldest); err != nil {
		log.Printf("logging: archive %s failed: %v — falling back to delete", oldest, err)
		if rmErr := os.Remove(oldest); rmErr != nil && !os.IsNotExist(rmErr) {
			return fmt.Errorf("logging: remove %s: %w", oldest, rmErr)
		}
	}
	r.arch.prune()
	return nil
}

// archiver compresses rotated generations into dir and prunes old archives.
type archiver struct {
	dir      string
	prefix   string
	keepDays int
	maxBytes int64
}

// compress writes src as a gzip-compressed archive file and removes src on
// success. The temporary file is renamed into place so a crash or partial
// write never leaves a truncated archive under the final name.
func (a *archiver) compress(src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	ts := time.Now().UTC().Format("20060102T150405Z")
	dst := filepath.Join(a.dir, fmt.Sprintf("%s-%s.gz", a.prefix, ts))
	for i := 1; ; i++ {
		_, statErr := os.Stat(dst)
		if os.IsNotExist(statErr) {
			break
		}
		if statErr != nil {
			return statErr
		}
		dst = filepath.Join(a.dir, fmt.Sprintf("%s-%s-%d.gz", a.prefix, ts, i))
	}
	tmp := dst + ".tmp"

	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		zw.Close()
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := zw.Close(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Remove(src)
}

// prune deletes archives older than keepDays and then the oldest archives
// until the total archive size is at or below maxBytes.
func (a *archiver) prune() {
	entries, err := os.ReadDir(a.dir)
	if err != nil {
		log.Printf("logging: cannot read archive dir %s: %v", a.dir, err)
		return
	}
	type archiveFile struct {
		path    string
		size    int64
		modTime time.Time
	}
	prefix := a.prefix + "-"
	var files []archiveFile
	var total int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, archiveFile{
			path:    filepath.Join(a.dir, e.Name()),
			size:    info.Size(),
			modTime: info.ModTime(),
		})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].modTime.Before(files[j].modTime) })

	now := time.Now()
	for _, f := range files {
		tooOld := a.keepDays > 0 && now.Sub(f.modTime) > time.Duration(a.keepDays)*24*time.Hour
		tooBig := a.maxBytes > 0 && total > a.maxBytes
		if !tooOld && !tooBig {
			continue
		}
		if err := os.Remove(f.path); err != nil {
			log.Printf("logging: remove archive %s: %v", f.path, err)
			continue
		}
		total -= f.size
	}
}

// Path returns the active file path.
func (r *RotatingFile) Path() string { return r.path }

// Rotated reports whether the file on disk is no longer the one this writer
// holds open (renamed, truncated, or deleted). Tailing code uses it to know
// when to reopen.
func (r *RotatingFile) Rotated() bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.f == nil || r.fi == nil {
		return true
	}
	cur, err := os.Stat(r.path)
	if err != nil {
		return true
	}
	if !os.SameFile(cur, r.fi) {
		return true
	}
	return cur.Size() < r.size
}

// Reopen closes and reopens the active file. The next Write uses the new file.
func (r *RotatingFile) Reopen() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.f != nil {
		r.f.Close()
		r.f = nil
	}
	return r.open()
}

// Close closes the underlying file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
