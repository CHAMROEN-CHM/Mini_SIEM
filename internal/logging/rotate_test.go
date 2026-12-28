package logging

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestWriteAppends(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "app.log")

	r, err := Open(path, 1, 3)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	if _, err := r.Write([]byte("hello\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := r.Write([]byte("world\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if want := "hello\nworld\n"; string(got) != want {
		t.Fatalf("content = %q, want %q", got, want)
	}
}

func TestRotateBySize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "monitor.log")

	// 1 MiB limit; write 700 KiB twice so the second write trips the limit.
	r, err := Open(path, 1, 2)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	chunk := []byte(strings.Repeat("a", 700*1024))
	if _, err := r.Write(chunk); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if _, err := r.Write(chunk); err != nil {
		t.Fatalf("second Write: %v", err)
	}

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated generation: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat active file: %v", err)
	}
	if info.Size() != int64(len(chunk)) {
		t.Fatalf("active size = %d, want %d", info.Size(), len(chunk))
	}
}

func TestRotateKeepsOnlyGenerations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")

	r, err := Open(path, 1, 2)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	chunk := []byte(strings.Repeat("b", 700*1024))
	for i := 0; i < 5; i++ {
		if _, err := r.Write(chunk); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf("generation 3 should have been pruned, err = %v", err)
	}
	if _, err := os.Stat(path + ".2"); err != nil {
		t.Fatalf("generation 2 should exist: %v", err)
	}
}

func TestRotatedDetectsExternalRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")

	r, err := Open(path, 1, 3)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	if _, err := r.Write([]byte("one\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if r.Rotated() {
		t.Fatal("Rotated() = true before any external rotation")
	}

	if err := os.Rename(path, path+".external"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := os.WriteFile(path, []byte("fresh\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if !r.Rotated() {
		t.Fatal("Rotated() = false after external rotation")
	}
	if err := r.Reopen(); err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	if _, err := r.Write([]byte("two\n")); err != nil {
		t.Fatalf("Write after reopen: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if want := "fresh\ntwo\n"; string(got) != want {
		t.Fatalf("content = %q, want %q", got, want)
	}
}

func TestOpenEmptyPathErrors(t *testing.T) {
	if _, err := Open("", 1, 1); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func readGzipFile(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", path, err)
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestOpenArchivedCompressesOldestGeneration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "monitor.log")
	archiveDir := filepath.Join(dir, "archive")

	r, err := OpenArchived(path, 1, 1, ArchiveOptions{
		Dir:      archiveDir,
		KeepDays: 30,
		MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("OpenArchived: %v", err)
	}
	defer r.Close()

	// 1 MiB limit, keep 1 generation. Writing a,b,c,d archives a and b while
	// c and d stay in the active/rotated files.
	for _, c := range []byte{'a', 'b', 'c', 'd'} {
		chunk := []byte(strings.Repeat(string(c), 700*1024))
		if _, err := r.Write(chunk); err != nil {
			t.Fatalf("Write %c: %v", c, err)
		}
	}

	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		t.Fatalf("ReadDir archive: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("archives = %d, want 2", len(entries))
	}
	var contents []string
	for _, e := range entries {
		data := readGzipFile(t, filepath.Join(archiveDir, e.Name()))
		if len(data) != 700*1024 {
			t.Fatalf("%s content size = %d, want %d", e.Name(), len(data), 700*1024)
		}
		contents = append(contents, string(data[:1]))
	}
	sort.Strings(contents)
	if got := strings.Join(contents, ""); got != "ab" {
		t.Fatalf("archived chunks = %q, want %q", got, "ab")
	}

	// Plain keep window stays bounded: .1 exists, .2 must not.
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("generation 1 missing: %v", err)
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Fatalf("generation 2 should not exist, err = %v", err)
	}
}

func TestArchivePruneByAgeAndSize(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := time.Now().Add(-age)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := write("monitor-old.gz", 100, 40*24*time.Hour)   // pruned by age
	mid := write("monitor-mid.gz", 100, 2*24*time.Hour)    // pruned by size cap
	newest := write("monitor-new.gz", 100, 1*24*time.Hour) // kept
	unrelated := write("other-old.gz", 100, 90*24*time.Hour)

	a := &archiver{dir: dir, prefix: "monitor", keepDays: 30, maxBytes: 150}
	a.prune()

	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("archive older than keepDays should be pruned, err = %v", err)
	}
	if _, err := os.Stat(mid); !os.IsNotExist(err) {
		t.Fatalf("oldest archive over maxBytes should be pruned, err = %v", err)
	}
	if _, err := os.Stat(newest); err != nil {
		t.Fatalf("newest archive should remain: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file should not be touched: %v", err)
	}
}

func TestArchiveFailureFallsBackToDelete(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "monitor.log")
	archiveDir := filepath.Join(dir, "archive")

	r, err := OpenArchived(path, 1, 1, ArchiveOptions{Dir: archiveDir, KeepDays: 30})
	if err != nil {
		t.Fatalf("OpenArchived: %v", err)
	}
	defer r.Close()

	// Make archiving impossible: replace the archive directory with a file.
	if err := os.RemoveAll(archiveDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archiveDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, c := range []byte{'a', 'b', 'c'} {
		chunk := []byte(strings.Repeat(string(c), 700*1024))
		if _, err := r.Write(chunk); err != nil {
			t.Fatalf("Write %c: %v", c, err)
		}
	}

	// Rotation must still have happened: active holds 'c', .1 holds 'b'.
	active, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile active: %v", err)
	}
	if len(active) == 0 || active[0] != 'c' {
		t.Fatal("active log should contain the newest chunk")
	}
	gen, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatalf("ReadFile .1: %v", err)
	}
	if len(gen) == 0 || gen[0] != 'b' {
		t.Fatal(".1 should contain the previous chunk")
	}
}
