package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateChatAttachmentPathBlocksTraversalAndSymlinks(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseDir := t.TempDir()
	uploads := filepath.Join(baseDir, "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(uploads, "report.txt")
	if err := os.WriteFile(good, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(uploads, "link.txt")); err != nil {
		t.Fatal(err)
	}

	if _, ok := validateChatAttachmentPath(baseDir, "uploads/report.txt"); !ok {
		t.Fatal("expected uploads/report.txt to be accepted")
	}
	for _, bad := range []string{
		"../../../etc/passwd",
		"/etc/passwd",
		"uploads/../../etc/passwd",
		"uploads/sub/nested.txt",
		"uploads/link.txt",
		"notes.txt",
		"uploads\\evil.txt",
	} {
		if got, ok := validateChatAttachmentPath(baseDir, bad); ok {
			t.Fatalf("expected %q to be rejected, got %q", bad, got)
		}
	}

	msg := composeAgentMessage("hello", []chatAttachment{
		{Path: "../../etc/passwd", Size: 100},
		{Path: "uploads/report.txt", Size: 2},
	}, baseDir)
	if strings.Contains(msg, "/etc/passwd") {
		t.Fatalf("traversal path leaked into prompt: %s", msg)
	}
	if !strings.Contains(msg, "report.txt") {
		t.Fatalf("valid attachment missing from prompt: %s", msg)
	}
}
