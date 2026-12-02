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

// Words of the form NAME=value before the first flag are the tool's
// environment. They are not part of the command an agent is shown.
func TestLoadDefaultsSeparatesEnvironmentFromFlags(t *testing.T) {
	defaults, err := loadDefaultsText(t, "nuclei /opt/tools/bin/nuclei NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates DISABLE_DOWNLOAD=true -duc -rl 50 -var=a\n")
	if err != nil {
		t.Fatal(err)
	}
	d := defaults[0]
	if strings.Join(d.Env, " ") != "NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates DISABLE_DOWNLOAD=true" {
		t.Errorf("Env = %q", d.Env)
	}
	if got := d.Command(); got != "nuclei -duc -rl 50 -var=a" {
		t.Errorf("Command() = %q", got)
	}
	if note := DefaultsNote(defaults); strings.Contains(note, "NUCLEI_TEMPLATES_DIR") {
		t.Errorf("the note shows the environment:\n%s", note)
	}
}

// A `when` line adds flags to a tool only on a run that passes the trigger. It
// may come before or after the tool's own line.
func TestLoadDefaultsAttachesConditionalFlags(t *testing.T) {
	defaults, err := loadDefaultsText(t, strings.Join([]string{
		"when nuclei -headless -sc",
		"hydra /usr/bin/hydra -t 4",
		"nuclei /opt/tools/bin/nuclei -duc -rl 50",
		"when nuclei -dast -fuzz-aggression low",
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(defaults) != 2 {
		t.Fatalf("got %d defaults, want 2: %+v", len(defaults), defaults)
	}
	if len(defaults[0].When) != 0 {
		t.Errorf("hydra got a conditional: %+v", defaults[0].When)
	}
	when := defaults[1].When
	if len(when) != 2 || when[0].Trigger != "-headless" || strings.Join(when[0].Flags, " ") != "-sc" ||
		when[1].Trigger != "-dast" || strings.Join(when[1].Flags, " ") != "-fuzz-aggression low" {
		t.Errorf("nuclei conditionals: %+v", when)
	}
	if got := defaults[1].Command(); got != "nuclei -duc -rl 50 (-headless adds -sc) (-dast adds -fuzz-aggression low)" {
		t.Errorf("Command() = %q", got)
	}
}

func TestLoadDefaultsRejectsWhatTheWrapperCannotRun(t *testing.T) {
	for name, text := range map[string]string{
		"when with no tool":     "when nuclei -headless -sc\n",
		"when with no flags":    "nuclei /opt/tools/bin/nuclei -duc\nwhen nuclei -headless\n",
		"when with a bare word": "nuclei /opt/tools/bin/nuclei -duc\nwhen nuclei headless -sc\n",
		"when with environment": "nuclei /opt/tools/bin/nuclei -duc\nwhen nuclei -headless A=b\n",
		"when with a quote":     "nuclei /opt/tools/bin/nuclei -duc\nwhen nuclei -headless -H'x'\n",
		"no flags":              "hydra /usr/bin/hydra\n",
		"relative binary":       "hydra hydra -t 4\n",
		"declared twice":        "hydra /usr/bin/hydra -t 4\nhydra /usr/bin/hydra -t 8\n",
		"quoted flag":           "ffuf /opt/tools/bin/ffuf -H 'X: 1'\n",
		"glob in a flag":        "ffuf /opt/tools/bin/ffuf -w *.txt\n",
		"command expansion":     "ffuf /opt/tools/bin/ffuf -t $(nproc)\n",
		"environment only":      "nuclei /opt/tools/bin/nuclei NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates\n",
		"environment late":      "nuclei /opt/tools/bin/nuclei -duc NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates\n",
		"unknown @ word":        "dnsx /opt/tools/bin/dnsx -duc -r @resolver\n",
		"unknown @ word, when":  "dnsx /opt/tools/bin/dnsx -duc\nwhen dnsx -trace -r @system\n",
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

// @resolvers is a value the wrapper fills in. The loader keeps the word, the
// note shows it and says what it stands for, and the wrapper script has the
// same word.
func TestResolversWordIsKeptAndExplained(t *testing.T) {
	defaults, err := loadDefaultsText(t, strings.Join([]string{
		"hydra /usr/bin/hydra -t 4",
		"dnsx /opt/tools/bin/dnsx -duc -t 10 -rl 50 -r " + ResolversWord,
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := defaults[1].Command(); got != "dnsx -duc -t 10 -rl 50 -r @resolvers" {
		t.Errorf("Command() = %q", got)
	}
	note := DefaultsNote(defaults)
	if !strings.Contains(note, "-r @resolvers.") || !strings.Contains(note, "@resolvers is this environment's own DNS resolver.") {
		t.Errorf("the note does not show and explain the word:\n%s", note)
	}
	if plain := DefaultsNote(defaults[:1]); strings.Contains(plain, "resolver") {
		t.Errorf("the word is explained with no tool that uses it:\n%s", plain)
	}

	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := os.ReadFile(filepath.Join(root, "image", "tool-wrapper.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wrapper), `"`+ResolversWord+`"`) {
		t.Errorf("image/tool-wrapper.sh does not replace %s", ResolversWord)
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
