package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceConfinementBlocksSymlinkEscapes(t *testing.T) {
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "jwt.key")
	if err := os.WriteFile(secretFile, []byte("super-secret-signing-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideSub := filepath.Join(outsideDir, "extdir")
	if err := os.MkdirAll(outsideSub, 0o755); err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "ok.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(workDir, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSub, filepath.Join(workDir, "extlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "new-outside.txt"), filepath.Join(workDir, "dangling.txt")); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: workDir}}

	// Legitimate file resolves cleanly.
	if got, ok := s.wsResolve("ok.txt"); !ok || !strings.HasSuffix(got, "ok.txt") {
		t.Fatalf("expected ok.txt to resolve, got ok=%v path=%q", ok, got)
	}

	// Symlink to external file, directory, and dangling external target must all fail.
	for _, bad := range []string{"leak.txt", "extlink", "extlink/sub.txt", "dangling.txt", "../outside", "a\x00b"} {
		if got, ok := s.wsResolve(bad); ok {
			t.Fatalf("wsResolve(%q) should have failed, got %q", bad, got)
		}
	}

	// wsList must omit symlinks pointing outside workDir.
	w := httptest.NewRecorder()
	s.wsList(w, httptest.NewRequest(http.MethodGet, "/api/workspace/list", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("wsList status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "leak.txt") || strings.Contains(w.Body.String(), "extlink") {
		t.Fatalf("wsList surfaced external symlink: %s", w.Body.String())
	}

	// wsWrite via dangling symlink must fail and not create external file.
	w = httptest.NewRecorder()
	s.wsWrite(w, httptest.NewRequest(http.MethodPost, "/api/workspace/write", strings.NewReader(`{"path":"dangling.txt","content":"pwned"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dangling symlink write, got %d body=%s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "new-outside.txt")); !os.IsNotExist(err) {
		t.Fatal("dangling symlink write created file outside workspace")
	}

	// wsPreview must reject absolute paths (F8) and symlink escapes (F1).
	w = httptest.NewRecorder()
	s.wsPreview(w, httptest.NewRequest(http.MethodGet, "/api/workspace/preview?path="+secretFile, nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on absolute wsPreview path, got %d", w.Code)
	}
}
