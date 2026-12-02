package toolinventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentNoteListsWhatTheInventoryDeclares(t *testing.T) {
	inv, err := loadText(t, strings.Join([]string{
		"command nmap",
		"command hydra",
		"pymodule requests",
		"wordlist rockyou.txt",
		"wordlist common.txt",
		"absent hping3 named only as a denied flood",
		"",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"callable from Bash: nmap, hydra.",
		"beyond its standard library: requests.",
		"Wordlists are in " + WordlistDir + ": rockyou.txt, common.txt.",
		"not listed here is not installed",
		"Do not install software at run time",
		"operator approval",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	// A name that is deliberately absent is not advertised.
	if strings.Contains(note, "hping3") {
		t.Errorf("note names an absent tool:\n%s", note)
	}
	if !strings.HasPrefix(note, "\n\n") {
		t.Error("note does not start a new paragraph of the tool description")
	}
	// The sqlmap rules are explained only where sqlmap is installed.
	if strings.Contains(note, "sqlmap") {
		t.Errorf("note explains rules for a tool the inventory does not hold:\n%s", note)
	}
}

func TestAgentNoteExplainsTheSqlmapRules(t *testing.T) {
	inv, err := loadText(t, "command nmap\ncommand sqlmap\n")
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"prove an injection by reading",
		"--os-*",
		"--file-write",
		"are refused",
		"--eval, --update and -g",
		"--sql-query, --sql-shell, --sql-file and --risk 3 wait for operator approval",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
}

func TestAgentNoteExplainsTheNucleiRules(t *testing.T) {
	inv, err := loadText(t, "command nmap\ncommand nuclei\n")
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"templates baked into this environment at " + NucleiTemplatesDir,
		"a template you wrote",
		"updating nuclei or its templates",
		"-code",
		"search engine (-uc)",
		"the dos tag",
		"Out-of-band (interactsh) templates are off",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	plain, err := loadText(t, "command nmap\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.AgentNote(), "nuclei") {
		t.Error("the nuclei rules are explained without nuclei in the inventory")
	}
}

// The internal-network tools: both names of an impacket script, why a relay
// comes back empty, and which commands the built-in rules hold.
func TestAgentNoteExplainsTheInternalNetworkRules(t *testing.T) {
	inv, err := loadText(t, strings.Join([]string{
		"command nmap", "command nxc", "command certipy",
		"command secretsdump.py", "command ntlmrelayx.py", "pymodule impacket", "",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"secretsdump.py, impacket-secretsdump",
		"NetExec is nxc",
		"a list of users and a list of passwords or hashes",
		"one per command",
		"an empty relay is not a negative result",
		"certipy template -write-*",
		"shadow add/remove/clear/auto",
		"addcomputer, changepasswd",
		"Reading is not held",
		"nothing here cracks them",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	// A script is known by its name without the extension, which is how
	// prose and rule text write it.
	for _, name := range []string{"secretsdump", "ntlmrelayx", "impacket", "nxc"} {
		if !inv.Knows(name) {
			t.Errorf("the inventory does not know %s", name)
		}
	}
	if inv.Knows("psexec") {
		t.Error("a script with no line is known")
	}
	plain, err := loadText(t, "command nmap\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"impacket", "nxc", "relay", "certipy"} {
		if strings.Contains(plain.AgentNote(), word) {
			t.Errorf("%s is explained without the tool in the inventory", word)
		}
	}
}

// The external-surface tools: both names of testssl.sh, where dnsx sends its
// queries, and that a subfinder run is held.
func TestAgentNoteExplainsTheExternalSurfaceTools(t *testing.T) {
	inv, err := loadText(t, strings.Join([]string{
		"command nmap", "command testssl", "command testssl.sh", "command sslscan",
		"command dnsx", "command subfinder", "",
	}, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"testssl.sh (also testssl)",
		"sslscan for a quick look",
		"dnsx asks this environment's resolver",
		"pass -r to ask the target's own DNS server",
		"subfinder sends the domain to third-party services",
		"waits for operator approval",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	plain, err := loadText(t, "command nmap\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"testssl", "dnsx", "subfinder", "third-party"} {
		if strings.Contains(plain.AgentNote(), word) {
			t.Errorf("%s is explained without the tool in the inventory", word)
		}
	}
}

func TestAgentNoteIsEmptyWithoutAnInventory(t *testing.T) {
	var none *Inventory
	if note := none.AgentNote(); note != "" {
		t.Errorf("nil inventory produced a note: %q", note)
	}
	empty, err := loadText(t, "# nothing declared\n")
	if err != nil {
		t.Fatal(err)
	}
	if note := empty.AgentNote(); note != "" {
		t.Errorf("empty inventory produced a note: %q", note)
	}
}

func TestLoadImageFollowsTheEnvironment(t *testing.T) {
	root := t.TempDir()

	// No file: no inventory and no error. A binary outside the image says nothing.
	t.Setenv(PathEnv, filepath.Join(root, "missing.txt"))
	inv, err := LoadImage()
	if err != nil || inv != nil {
		t.Fatalf("missing file: inventory=%v err=%v, want nil, nil", inv, err)
	}

	writeFile(t, root, "inventory.txt", "command sqlmap\n")
	t.Setenv(PathEnv, filepath.Join(root, "inventory.txt"))
	inv, err = LoadImage()
	if err != nil || inv == nil || !inv.Commands["sqlmap"] {
		t.Fatalf("present file: inventory=%+v err=%v", inv, err)
	}

	// A file that is there but malformed is an error, not silence.
	writeFile(t, root, "broken.txt", "binary sqlmap\n")
	t.Setenv(PathEnv, filepath.Join(root, "broken.txt"))
	if _, err := LoadImage(); err == nil {
		t.Fatal("a malformed inventory was accepted")
	}
}

// The paths the server reads and tells agents about are the ones the image
// build writes.
func TestImagePathsMatchTheDockerfile(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile.safe"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"COPY " + InventoryPath + " " + ImagePath,
		"COPY --from=wordlists /wordlists/ " + WordlistDir + "/",
		"COPY --from=nuclei-templates /templates/ " + NucleiTemplatesDir + "/",
		"NUCLEI_TEMPLATES_DIR=" + NucleiTemplatesDir,
	} {
		if !strings.Contains(string(dockerfile), want) {
			t.Errorf("Dockerfile.safe has no line %q", want)
		}
	}
	script, err := os.ReadFile(filepath.Join(root, "image", "verify-tools.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{ImagePath, "wordlists=" + WordlistDir} {
		if !strings.Contains(string(script), want) {
			t.Errorf("image/verify-tools.sh does not use %q", want)
		}
	}
}

// The note built from the shipped inventory stays short: it is part of the
// Bash tool description and is sent with every request.
func TestShippedInventoryNoteIsBounded(t *testing.T) {
	root, err := FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := Load(filepath.Join(root, filepath.FromSlash(InventoryPath)))
	if err != nil {
		t.Fatal(err)
	}
	note := inv.AgentNote()
	for _, want := range []string{
		"sqlmap", "hydra", "ffuf", "httpx", "nuclei", "requests", WordlistDir, "rockyou.txt", NucleiTemplatesDir,
		"nxc", "certipy", "impacket", "smbclient", "ldapsearch", "snmpwalk",
		"testssl.sh", "sslscan", "dnsx", "subfinder",
	} {
		if !strings.Contains(note, want) {
			t.Errorf("the shipped note does not mention %s", want)
		}
	}
	if len(note) > 3200 {
		t.Errorf("the shipped note is %d bytes; keep it under 3200", len(note))
	}
}
