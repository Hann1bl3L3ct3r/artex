package toolinventory

import (
	"errors"
	"io/fs"
	"os"
	"strings"
)

const (
	// ImagePath is where Dockerfile.safe puts the inventory in the image.
	ImagePath = "/app/tool-inventory.txt"
	// PathEnv overrides ImagePath, for a deployment that keeps the file
	// elsewhere and for tests.
	PathEnv = "ARTEX_TOOL_INVENTORY"
	// WordlistDir is where Dockerfile.safe puts the wordlists.
	WordlistDir = "/usr/share/wordlists"
	// NucleiTemplatesDir is where Dockerfile.safe puts the nuclei templates.
	NucleiTemplatesDir = "/opt/nuclei-templates"
)

// LoadImage reads the inventory of the environment this process runs in. It
// returns nil with no error when there is no inventory file: a binary run
// outside the image has no declared tool set, and saying nothing is better
// than describing an image the agent is not in.
func LoadImage() (*Inventory, error) {
	path := os.Getenv(PathEnv)
	if path == "" {
		path = ImagePath
	}
	inv, err := Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return inv, err
}

// AgentNote is the paragraph appended to the Bash tool's description. It is
// built from the file that `make verify` asserts against the image, so what
// the agent is told and what the image holds cannot drift apart.
//
// It also states the rule on installing software. An agent that hits
// "command not found" otherwise installs the tool, and an install is held for
// operator approval by the built-in rules; told up front, the agent plans
// around what exists.
func (inv *Inventory) AgentNote() string {
	if inv == nil || len(inv.CommandList) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nInstalled in this environment at fixed versions and callable from Bash: ")
	b.WriteString(strings.Join(inv.CommandList, ", "))
	b.WriteString(".")
	if len(inv.PyModuleList) > 0 {
		b.WriteString(" Python can import, beyond its standard library: ")
		b.WriteString(strings.Join(inv.PyModuleList, ", "))
		b.WriteString(".")
	}
	if len(inv.WordlistList) > 0 {
		b.WriteString(" Wordlists are in " + WordlistDir + ": ")
		b.WriteString(strings.Join(inv.WordlistList, ", "))
		b.WriteString(".")
	}
	b.WriteString(" A security tool that is not listed here is not installed." +
		" Do not install software at run time (apt, pip, npm, go install, or a downloaded script piped into a shell):" +
		" the platform holds such a command for operator approval." +
		" Use what is listed, or write the check yourself with curl or Python.")
	// The built-in sqlmap rules. Like the install rule above, the refusal the
	// agent gets carries no reason, so the reason is given here.
	if inv.Commands["sqlmap"] {
		b.WriteString(" With sqlmap, prove an injection by reading (--banner, --current-user, --dbs, --file-read):" +
			" options that run commands or write on the target (--os-*, --file-write, --udf-inject, --reg-add) are refused," +
			" as are --eval, --update and -g, and --sql-query, --sql-shell, --sql-file and --risk 3 wait for operator approval.")
	}
	// The built-in nuclei rules, and what the baked template set means for a
	// template path.
	if inv.Commands["nuclei"] {
		b.WriteString(" nuclei runs the templates baked into this environment at " + NucleiTemplatesDir +
			" (-t takes a path relative to it, or a template you wrote)." +
			" Refused: updating nuclei or its templates, templates from a URL or -ai, -code, uploading results," +
			" targets from a search engine (-uc), and the dos tag. Out-of-band (interactsh) templates are off.")
	}
	return b.String()
}
