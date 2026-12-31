package server

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

// A task archive this server wrote is held to the size it was recorded with, so
// that a task above any fixed ceiling can still be restored after archiving.
func TestAnArchiveOfAnySizeTheServerWroteCanBeRestored(t *testing.T) {
	const recorded = int64(64) << 30 // four times the fixed ceiling
	own := taskArchiveLimits(true, recorded)
	if own.bytes != recorded {
		t.Errorf("a verified archive recorded at %d bytes may unpack %d", recorded, own.bytes)
	}
	if own.files != maxOwnArchiveFiles {
		t.Errorf("a verified archive may hold %d entries, the writer allows %d", own.files, maxOwnArchiveFiles)
	}
	// Without a recorded size the fixed ceiling stays, and so it does without a checksum.
	if got := taskArchiveLimits(true, 0); got.bytes != maxArchiveBytes {
		t.Errorf("no recorded size: %+v", got)
	}
	if got := taskArchiveLimits(false, recorded); got.bytes != maxArchiveBytes || got.files != maxArchiveFiles {
		t.Errorf("an archive without a checksum got more than the fixed ceiling: %+v", got)
	}
}

func writeSmallArchive(t *testing.T) (path string, original int64, checksum string) {
	t.Helper()
	payload := t.TempDir()
	if err := os.MkdirAll(filepath.Join(payload, "files", "uploads"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, "files", "uploads", "evidence.txt"), bytes.Repeat([]byte("evidence "), 2000), 0o600); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "task-42.tar.zst")
	original, _, checksum, err := writeTaskArchivePackage(path, payload, &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42})
	if err != nil {
		t.Fatal(err)
	}
	return path, original, checksum
}

// The recorded size is exact: the package unpacks with it and not with a byte less.
func TestAnArchiveCannotUnpackToMoreThanItWasRecordedWith(t *testing.T) {
	path, original, checksum := writeSmallArchive(t)
	if original <= 0 {
		t.Fatalf("recorded size %d", original)
	}
	if err := extractTaskArchivePackage(path, checksum, filepath.Join(t.TempDir(), "ok"), original); err != nil {
		t.Fatalf("the archive did not unpack with the size it was recorded with: %v", err)
	}
	err := extractTaskArchivePackage(path, checksum, filepath.Join(t.TempDir(), "short"), original-1)
	if err == nil || !strings.Contains(err.Error(), "extraction safety limits") {
		t.Fatalf("an archive larger than its record was unpacked: %v", err)
	}
	// A package that is not checked against a checksum falls under the fixed ceiling, which this one is below.
	if err := extractTaskArchivePackage(path, "", filepath.Join(t.TempDir(), "unverified"), 0); err != nil {
		t.Fatalf("a small archive without a checksum: %v", err)
	}
}

func tarZst(t *testing.T, files map[string]int) []byte {
	t.Helper()
	var out bytes.Buffer
	enc, err := zstd.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(enc)
	for name, size := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(size)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestExtractionStopsAtItsLimits(t *testing.T) {
	// 3 MiB of zeros packs into a few hundred bytes: the shape of a bomb.
	bomb := tarZst(t, map[string]int{"a": 1 << 20, "b": 1 << 20, "c": 1 << 20})
	if len(bomb) > 64<<10 {
		t.Fatalf("the fixture is %d bytes", len(bomb))
	}
	if err := extractTarZst(bytes.NewReader(bomb), t.TempDir(), extractLimits{files: 10, bytes: 3 << 20}); err != nil {
		t.Fatalf("within both limits: %v", err)
	}
	dest := t.TempDir()
	err := extractTarZst(bytes.NewReader(bomb), dest, extractLimits{files: 10, bytes: 2<<20 + 1})
	if err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("the byte limit did not stop the extraction: %v", err)
	}
	var written int64
	_ = filepath.Walk(dest, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			written += info.Size()
		}
		return nil
	})
	if written > 2<<20+1 {
		t.Errorf("%d bytes were written past a limit of %d", written, 2<<20+1)
	}
	if err := extractTarZst(bytes.NewReader(bomb), t.TempDir(), extractLimits{files: 2, bytes: 1 << 30}); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("the entry limit did not stop the extraction: %v", err)
	}
	// No room on the volume: nothing with content is written.
	if err := extractTarZst(bytes.NewReader(bomb), t.TempDir(), extractLimits{files: 10}); err == nil {
		t.Fatal("an extraction with no byte budget wrote a file")
	}
}

// A system backup is bounded by the room on the volume, not by a fixed size.
func TestABackupUploadIsBoundedByFreeSpace(t *testing.T) {
	dir := t.TempDir()
	free, ok := diskFreeBytes(dir)
	limits := uploadExtractLimits(dir, backupMaxFiles)
	if limits.files != backupMaxFiles {
		t.Errorf("entries: %d", limits.files)
	}
	if !ok {
		if limits.bytes != maxUnmeasuredArchiveBytes {
			t.Errorf("free space is not known here and the bound is %d", limits.bytes)
		}
		return
	}
	if limits.bytes < 0 || uint64(limits.bytes) > free {
		t.Errorf("an upload may unpack %d bytes onto a volume with %d free", limits.bytes, free)
	}
	if free > 2*archiveDiskReserve && limits.bytes == 0 {
		t.Errorf("a volume with %d bytes free accepts no upload", free)
	}
}
