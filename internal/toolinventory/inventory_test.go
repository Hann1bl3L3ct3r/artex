package toolinventory

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadText(t *testing.T, text string) (*Inventory, error) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "inventory.txt", text)
	return Load(filepath.Join(root, "inventory.txt"))
}

func names(refs []Reference) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		out = append(out, ref.Name)
	}
	return out
}

// The repository-wide rule: a known tool named in a prompt, a tool
// description, the approval policy, a seeded rule or a skill has a line in the
// inventory, as installed or as deliberately absent.
func TestShippedTextNamesOnlyInventoriedTools(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Load(filepath.Join(root, filepath.FromSlash(InventoryPath)))
	if err != nil {
		t.Fatal(err)
	}
	refs, err := References(root, Vocabulary)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) == 0 {
		t.Fatal("no tool reference found at all; the scan roots are wrong")
	}
	for _, ref := range Unlisted(refs, inv) {
		t.Errorf("%s:%d names %q, which has no line in %s: %s", ref.Path, ref.Line, ref.Name, InventoryPath, ref.Text)
	}
	if t.Failed() {
		t.Log("Install the tool in Dockerfile.safe and add a `command` line, reword the text, or add an `absent` line with the reason the text may name it.")
	}
	for _, name := range UnusedAbsent(refs, inv) {
		t.Logf("%s: `absent %s` is no longer named by any shipped text and can be removed", InventoryPath, name)
	}
}

// The wordlists the inventory declares are the ones the image build checks by
// hash, no more and no fewer.
func TestInventoryWordlistsMatchTheHashManifest(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Load(filepath.Join(root, filepath.FromSlash(InventoryPath)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "image", "wordlists", "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	hashed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != 64 {
			t.Fatalf("malformed SHA256SUMS line: %q", line)
		}
		hashed[fields[1]] = true
	}
	for name := range inv.Wordlists {
		if !hashed[name] {
			t.Errorf("wordlist %s is in the inventory but has no hash in SHA256SUMS", name)
		}
	}
	for name := range hashed {
		if !inv.Wordlists[name] {
			t.Errorf("wordlist %s has a hash in SHA256SUMS but no inventory line", name)
		}
	}
}

func TestVocabularyIsLowercaseAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range Vocabulary {
		if name != strings.ToLower(name) || strings.TrimSpace(name) != name || name == "" {
			t.Errorf("vocabulary entry %q is not a plain lowercase name", name)
		}
		if seen[name] {
			t.Errorf("vocabulary entry %q is listed twice", name)
		}
		seen[name] = true
	}
}

func TestReferencesReadGoStringLiteralsOnly(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "agent/prompt.go", strings.Join([]string{
		"package agent",
		"",
		`import "example.com/x/nuclei"`,
		"",
		"// medusa in a comment is not text the agent reads.",
		"func hydra() string {",
		`	const note = "run sqlmap -u URL, then Hydra"`,
		"	return note + `",
		"first line",
		"brute force (hydra/medusa/ncrack, etc.)`",
		"}",
		"",
	}, "\n"))

	refs, err := References(root, Vocabulary)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ref := range refs {
		if ref.Path != "agent/prompt.go" {
			t.Fatalf("unexpected path %q", ref.Path)
		}
		got = append(got, fmt.Sprintf("%s:%d", ref.Name, ref.Line))
	}
	sort.Strings(got)
	// Line 7 is the interpreted literal; the raw literal opens on line 8 and
	// names its tools on line 10. The import, the comment and the function
	// name are not text.
	want := "hydra:10,hydra:7,medusa:10,ncrack:10,sqlmap:7"
	if strings.Join(got, ",") != want {
		t.Fatalf("references = %v, want %s", got, want)
	}
}

func TestReferencesSkipTestsAndUnscannedTrees(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "agent/x_test.go", "package agent\nvar s = \"nikto\"\n")
	writeFile(t, root, "web/src/app.go", "package app\nvar s = \"nikto\"\n")
	writeFile(t, root, "docs/newtools.md", "nikto is discussed here\n")
	writeFile(t, root, "server/node_modules/pkg/x.go", "package pkg\nvar s = \"nikto\"\n")
	writeFile(t, root, "skills/demo/SKILL.md", "# Demo\n\nRun `gobuster dir -u URL`.\n")
	writeFile(t, root, "skills/demo/scripts/run.py", "import subprocess  # nikto\n")

	refs, err := References(root, Vocabulary)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Name != "gobuster" || refs[0].Path != "skills/demo/SKILL.md" || refs[0].Line != 3 {
		t.Fatalf("references = %+v, want only gobuster in the skill at line 3", refs)
	}
}

func TestMatcherTakesWholeNamesOnly(t *testing.T) {
	matcher, err := compileMatcher(Vocabulary)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		text string
		want []string
	}{
		{"use nmap.", []string{"nmap"}},
		{"NMAP -sS", []string{"nmap"}},
		{"/usr/bin/hydra -l admin", []string{"hydra"}},
		{"(hydra/medusa/ncrack, etc.)", []string{"hydra", "medusa", "ncrack"}},
		{"certipy-ad find", []string{"certipy-ad"}},
		{"hydra -P rockyou.txt", []string{"hydra", "rockyou.txt"}},
		{"saved as scan.nmap", nil},
		{"pip install python-nmap", nil},
		{"hydrate the cache", nil},
		{"nmap_scan tool", nil},
		{"the sqlmapper", nil},
	}
	for _, tc := range cases {
		got := names(textReferences("f", 1, tc.text, matcher))
		sort.Strings(got)
		want := append([]string(nil), tc.want...)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: got %v, want %v", tc.text, got, want)
		}
	}
}

func TestUnlistedAndUnusedAbsent(t *testing.T) {
	inv, err := loadText(t, strings.Join([]string{
		"# comment",
		"",
		"command hydra",
		"pymodule requests",
		"wordlist rockyou.txt",
		"absent hping3 named only as a denied flood",
		"absent medusa no longer named anywhere",
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	refs := []Reference{
		{Path: "a.go", Line: 1, Name: "hydra"},
		{Path: "a.go", Line: 2, Name: "rockyou.txt"},
		{Path: "a.go", Line: 3, Name: "hping3"},
		{Path: "a.go", Line: 4, Name: "nikto"},
	}
	unlisted := Unlisted(refs, inv)
	if len(unlisted) != 1 || unlisted[0].Name != "nikto" {
		t.Fatalf("unlisted = %+v, want only nikto", unlisted)
	}
	unused := UnusedAbsent(refs, inv)
	if len(unused) != 1 || unused[0] != "medusa" {
		t.Fatalf("unused absent = %v, want [medusa]", unused)
	}
	if !inv.Knows("Hydra") {
		t.Error("Knows is case-sensitive")
	}
}

func TestLoadRejectsMalformedInventories(t *testing.T) {
	cases := map[string]string{
		"unknown kind":            "binary hydra\n",
		"missing name":            "command\n",
		"absent without a reason": "absent hping3\n",
		"two names on a line":     "command hydra medusa\n",
		"declared twice":          "command hydra\ncommand hydra\n",
		"installed and absent":    "command hydra\nabsent hydra not installed\n",
	}
	for name, text := range cases {
		if _, err := loadText(t, text); err == nil {
			t.Errorf("%s: Load accepted %q", name, text)
		}
	}
}
