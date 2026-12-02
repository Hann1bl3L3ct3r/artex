package toolinventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadDefaultsText(t *testing.T, text string) ([]ToolDefault, error) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "defaults.txt", text)
	return LoadDefaults(filepath.Join(root, "defaults.txt"))
}

func TestLoadDefaultsParsesNameBinaryAndFlags(t *testing.T) {
	defaults, err := loadDefaultsText(t, strings.Join([]string{
		"# limits",
		"",
		"hydra  /usr/bin/hydra       -t 4",
		"httpx  /opt/tools/bin/httpx -duc -t 10 -rl 50",
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(defaults) != 2 {
		t.Fatalf("got %d defaults, want 2: %+v", len(defaults), defaults)
	}
	if d := defaults[0]; d.Name != "hydra" || d.Binary != "/usr/bin/hydra" || strings.Join(d.Flags, " ") != "-t 4" {
		t.Errorf("first default: %+v", d)
	}
	if got := defaults[1].Command(); got != "httpx -duc -t 10 -rl 50" {
		t.Errorf("Command() = %q", got)
	}
}

func TestLoadDefaultsRejectsWhatTheWrapperCannotRun(t *testing.T) {
	for name, text := range map[string]string{
		"no flags":          "hydra /usr/bin/hydra\n",
		"relative binary":   "hydra hydra -t 4\n",
		"declared twice":    "hydra /usr/bin/hydra -t 4\nhydra /usr/bin/hydra -t 8\n",
		"quoted flag":       "ffuf /opt/tools/bin/ffuf -H 'X: 1'\n",
		"glob in a flag":    "ffuf /opt/tools/bin/ffuf -w *.txt\n",
		"command expansion": "ffuf /opt/tools/bin/ffuf -t $(nproc)\n",
	} {
		if _, err := loadDefaultsText(t, text); err == nil {
			t.Errorf("%s: accepted %q", name, text)
		}
	}
}

func TestLoadImageDefaultsFollowsTheEnvironment(t *testing.T) {
	root := t.TempDir()

	t.Setenv(DefaultsPathEnv, filepath.Join(root, "missing.txt"))
	defaults, err := LoadImageDefaults()
	if err != nil || defaults != nil {
		t.Fatalf("missing file: defaults=%v err=%v, want nil, nil", defaults, err)
	}

	writeFile(t, root, "defaults.txt", "ffuf /opt/tools/bin/ffuf -t 10 -rate 50\n")
	t.Setenv(DefaultsPathEnv, filepath.Join(root, "defaults.txt"))
	defaults, err = LoadImageDefaults()
	if err != nil || len(defaults) != 1 || defaults[0].Name != "ffuf" {
		t.Fatalf("present file: defaults=%+v err=%v", defaults, err)
	}

	writeFile(t, root, "broken.txt", "ffuf\n")
	t.Setenv(DefaultsPathEnv, filepath.Join(root, "broken.txt"))
	if _, err := LoadImageDefaults(); err == nil {
		t.Fatal("a malformed defaults file was accepted")
	}
}

func TestDefaultsNoteQuotesTheDefaults(t *testing.T) {
	if note := DefaultsNote(nil); note != "" {
		t.Errorf("no defaults produced a note: %q", note)
	}
	note := DefaultsNote([]ToolDefault{
		{Name: "hydra", Binary: "/usr/bin/hydra", Flags: []string{"-t", "4"}},
		{Name: "ffuf", Binary: "/opt/tools/bin/ffuf", Flags: []string{"-t", "10", "-rate", "50"}},
	})
	for _, want := range []string{
		"as if run as: hydra -t 4; ffuf -t 10 -rate 50.",
		"A flag you pass replaces the default",
		"the platform refuses",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	// The real path would invite running the tool without the wrapper.
	if strings.Contains(note, "/opt/tools") || strings.Contains(note, "/usr/bin") {
		t.Errorf("note gives a binary path:\n%s", note)
	}
	if !strings.HasPrefix(note, "\n\n") {
		t.Error("note does not start a new paragraph of the tool description")
	}
}

// The shipped defaults are for tools the image holds, and the paths the server
// and the wrapper read are the ones the image build writes.
func TestShippedDefaultsMatchTheImage(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := LoadDefaults(filepath.Join(root, filepath.FromSlash(DefaultsPath)))
	if err != nil {
		t.Fatal(err)
	}
	if len(defaults) == 0 {
		t.Fatal("no shipped defaults")
	}
	inv, err := Load(filepath.Join(root, filepath.FromSlash(InventoryPath)))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defaults {
		if !inv.Commands[d.Name] {
			t.Errorf("%s has a default but no command line in %s", d.Name, InventoryPath)
		}
	}
	if note := DefaultsNote(defaults); len(note) > 500 {
		t.Errorf("the shipped defaults note is %d bytes; keep it under 500", len(note))
	}

	read := func(rel string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	dockerfile := read("Dockerfile.safe")
	for _, want := range []string{
		"COPY " + DefaultsPath + " " + DefaultsImagePath,
		"done < " + DefaultsImagePath,
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("Dockerfile.safe has no %q", want)
		}
	}
	for _, rel := range []string{"image/tool-wrapper.sh", "image/verify-tools.sh"} {
		if !strings.Contains(read(rel), "="+DefaultsImagePath) {
			t.Errorf("%s does not read %s", rel, DefaultsImagePath)
		}
	}
	// Each binary the wrapper runs is one the image build puts there.
	for _, d := range defaults {
		dir := filepath.ToSlash(filepath.Dir(d.Binary))
		if dir != "/usr/bin" && !strings.Contains(dockerfile, " "+dir+"/") {
			t.Errorf("%s: nothing in Dockerfile.safe copies a binary into %s/", d.Name, dir)
		}
	}
}
