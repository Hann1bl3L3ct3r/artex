// Package toolinventory keeps the tools named to the agent in step with the
// tools the runtime image holds.
//
// Prompts, tool descriptions, the approval policy and built-in rule text name
// command-line tools. The image used to lack several of them (sqlmap, hydra,
// rockyou.txt, mysql), so an agent that followed its own instructions hit
// "command not found" and then tried to install the tool at run time, from
// whatever source it could reach.
//
// image/tool-inventory.txt states what the image holds and what it
// deliberately does not. The image build and `make verify` assert that file
// against the real filesystem. This package covers the other side: the
// repository-wide test fails when shipped text names a known tool that has no
// line in the inventory.
//
// The check works from a vocabulary of tool names, so it cannot see a tool
// nobody thought to list. Add a name to Vocabulary when a new tool comes into
// use anywhere in the field; the cost is one line.
package toolinventory

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// InventoryPath is the inventory's path relative to the repository root.
const InventoryPath = "image/tool-inventory.txt"

// Vocabulary is the set of tool names the check looks for in shipped text. It
// holds names that mean the tool wherever they appear. English words that are
// also commands (strings, node, git, requests) are left out: they would match
// prose, and the image-side check already covers the ones that are installed.
var Vocabulary = []string{
	// Installed by the image.
	"nmap", "sqlmap", "hydra", "ffuf", "httpx", "sshpass", "psql", "mysql",
	"curl", "wget", "ripgrep", "playwright-cli", "playwright-mcp",
	"rockyou.txt",
	// Scanners and fuzzers.
	"nuclei", "nikto", "wpscan", "whatweb", "wafw00f", "gobuster", "dirb",
	"dirsearch", "feroxbuster", "wfuzz", "masscan", "zmap", "rustscan",
	"naabu", "katana", "dnsx", "subfinder", "amass", "theharvester", "arjun", "commix",
	"dalfox", "xsstrike", "testssl.sh", "sslscan", "sslyze",
	// Password and credential tools.
	"medusa", "ncrack", "patator", "hashcat", "kerbrute",
	// Frameworks and post-exploitation.
	"msfconsole", "msfvenom", "metasploit", "searchsploit", "impacket",
	"netexec", "nxc", "crackmapexec", "certipy", "certipy-ad", "bloodhound",
	"evil-winrm", "mitm6", "bettercap", "ntlmrelayx", "secretsdump",
	// Service clients.
	"smbclient", "smbmap", "rpcclient", "enum4linux", "ldapsearch",
	"snmpwalk", "onesixtyone", "redis-cli", "mongosh", "showmount",
	"xfreerdp", "rdesktop",
	// Network utilities.
	"ncat", "socat", "hping3", "tcpdump", "tshark", "proxychains", "chisel",
	// Python libraries an agent script might be told to use.
	"aiohttp", "paramiko", "scapy", "pwntools",
	// Wordlist collections.
	"seclists",
}

// Inventory is the parsed image/tool-inventory.txt.
type Inventory struct {
	Commands  map[string]bool
	PyModules map[string]bool
	Wordlists map[string]bool
	// Absent maps a name that is deliberately not installed to the reason
	// shipped text may still mention it.
	Absent map[string]string

	// The installed names again, in file order, for text shown to an agent.
	CommandList  []string
	PyModuleList []string
	WordlistList []string
}

// Load reads an inventory file. Blank lines and lines starting with '#' are
// ignored. Every other line is `kind name`, or `absent name reason`.
func Load(path string) (*Inventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	inv := &Inventory{
		Commands:  map[string]bool{},
		PyModules: map[string]bool{},
		Wordlists: map[string]bool{},
		Absent:    map[string]string{},
	}
	seen := map[string]int{}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("%s:%d: want `kind name`, got %q", path, n, line)
		}
		kind, name := fields[0], fields[1]
		key := kind + " " + name
		if kind == "command" || kind == "absent" {
			// A name is installed or absent, never both.
			key = "command " + name
		}
		if first, dup := seen[key]; dup {
			return nil, fmt.Errorf("%s:%d: %s %q is already declared on line %d", path, n, kind, name, first)
		}
		seen[key] = n
		switch kind {
		case "command":
			inv.Commands[name] = true
			inv.CommandList = append(inv.CommandList, name)
		case "pymodule":
			inv.PyModules[name] = true
			inv.PyModuleList = append(inv.PyModuleList, name)
		case "wordlist":
			inv.Wordlists[name] = true
			inv.WordlistList = append(inv.WordlistList, name)
		case "absent":
			if len(fields) < 3 {
				return nil, fmt.Errorf("%s:%d: absent %q needs a reason", path, n, name)
			}
			inv.Absent[name] = strings.Join(fields[2:], " ")
		default:
			return nil, fmt.Errorf("%s:%d: unknown kind %q", path, n, kind)
		}
		if len(fields) > 2 && kind != "absent" {
			return nil, fmt.Errorf("%s:%d: %s takes one name, got %q", path, n, kind, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return inv, nil
}

// Knows reports whether the inventory has a line for name, of any kind. Names
// compare case-insensitively: prose writes "Hydra" for the command hydra. A
// script counts under its name without the extension too: text says
// "secretsdump" for the command secretsdump.py.
func (inv *Inventory) Knows(name string) bool {
	name = strings.ToLower(name)
	if inv.Commands[name] || inv.Commands[name+".py"] || inv.PyModules[name] || inv.Wordlists[name] {
		return true
	}
	_, absent := inv.Absent[name]
	return absent
}

// Reference is one place shipped text names a tool.
type Reference struct {
	Path string
	Line int
	Name string
	Text string
}

// scanRoots are the directories whose text reaches an agent or an operator at
// run time: prompts, tool descriptions, the approval policy, seeded rules.
var goScanRoots = []string{"agent", "cmd", "config", "db", "enrich", "guard", "intercept", "oast", "report", "server", "sidequestion"}

// markdownScanRoots hold instructions the agent reads as files.
var markdownScanRoots = []string{"skills"}

var skipDirNames = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"data":         true,
}

// References returns every place under root where shipped text names a tool
// from vocabulary, in lexical file order. Go files contribute their string
// literals only, so identifiers and comments do not count; test files are
// skipped. Markdown under the skill directories is read whole.
func References(root string, vocabulary []string) ([]Reference, error) {
	root = filepath.Clean(root)
	matcher, err := compileMatcher(vocabulary)
	if err != nil {
		return nil, err
	}
	var refs []Reference

	walk := func(dir string, visit func(path, rel string) error) error {
		start := filepath.Join(root, dir)
		if _, err := os.Stat(start); os.IsNotExist(err) {
			return nil
		}
		return filepath.WalkDir(start, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if skipDirNames[d.Name()] {
					return fs.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			return visit(path, filepath.ToSlash(rel))
		})
	}

	for _, dir := range goScanRoots {
		err := walk(dir, func(path, rel string) error {
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			found, err := goLiteralReferences(path, rel, matcher)
			refs = append(refs, found...)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	for _, dir := range markdownScanRoots {
		err := walk(dir, func(path, rel string) error {
			if !strings.EqualFold(filepath.Ext(rel), ".md") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			refs = append(refs, textReferences(rel, 1, string(data), matcher)...)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Path != refs[j].Path {
			return refs[i].Path < refs[j].Path
		}
		return refs[i].Line < refs[j].Line
	})
	return refs, nil
}

// Unlisted returns the references whose tool has no line in the inventory.
func Unlisted(refs []Reference, inv *Inventory) []Reference {
	var out []Reference
	for _, ref := range refs {
		if !inv.Knows(ref.Name) {
			out = append(out, ref)
		}
	}
	return out
}

// UnusedAbsent returns the `absent` names no reference mentions any more, so
// the list can be pruned when the text that needed the entry is gone.
func UnusedAbsent(refs []Reference, inv *Inventory) []string {
	mentioned := map[string]bool{}
	for _, ref := range refs {
		mentioned[ref.Name] = true
	}
	var unused []string
	for name := range inv.Absent {
		if !mentioned[name] {
			unused = append(unused, name)
		}
	}
	sort.Strings(unused)
	return unused
}

// compileMatcher builds one expression for the whole vocabulary. A name counts
// only as a whole word: not inside a longer identifier, not as a file
// extension (scan.nmap) and not as the tail of a hyphenated name
// (python-nmap). Longer names go first so that certipy-ad wins over certipy.
func compileMatcher(vocabulary []string) (*regexp.Regexp, error) {
	if len(vocabulary) == 0 {
		return nil, fmt.Errorf("empty vocabulary")
	}
	names := make([]string, 0, len(vocabulary))
	for _, name := range vocabulary {
		names = append(names, regexp.QuoteMeta(strings.ToLower(name)))
	}
	sort.SliceStable(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	return regexp.Compile(`(?i)(?:^|[^a-z0-9_.-])(` + strings.Join(names, "|") + `)(?:$|[^a-z0-9_-])`)
}

func goLiteralReferences(path, rel string, matcher *regexp.Regexp) ([]Reference, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", rel, err)
	}
	var refs []Reference
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ImportSpec:
			// An import path is not text anyone reads.
			return false
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			text := node.Value
			raw := strings.HasPrefix(text, "`")
			if unquoted, err := strconv.Unquote(text); err == nil {
				text = unquoted
			}
			line := fset.Position(node.Pos()).Line
			if !raw {
				// An interpreted literal sits on one source line whatever
				// newlines its value holds.
				for _, ref := range textReferences(rel, 1, text, matcher) {
					ref.Line = line
					refs = append(refs, ref)
				}
				return true
			}
			refs = append(refs, textReferences(rel, line, text, matcher)...)
		}
		return true
	})
	return refs, nil
}

// textReferences finds vocabulary names in text. firstLine is the line number
// of the text's first line.
func textReferences(rel string, firstLine int, text string, matcher *regexp.Regexp) []Reference {
	var refs []Reference
	for i, line := range strings.Split(text, "\n") {
		rest := line
		seen := map[string]bool{}
		for {
			loc := matcher.FindStringSubmatchIndex(rest)
			if loc == nil {
				break
			}
			name := strings.ToLower(rest[loc[2]:loc[3]])
			if !seen[name] {
				seen[name] = true
				refs = append(refs, Reference{Path: rel, Line: firstLine + i, Name: name, Text: clip(strings.TrimSpace(line))})
			}
			// Resume at the end of the name, not of the match: the character
			// after it may be the boundary in front of the next name
			// (hydra/medusa).
			rest = rest[loc[3]:]
		}
	}
	return refs
}

func clip(s string) string {
	const limit = 160
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "..."
}

// FindRepoRoot walks up from start until it finds the go.mod of this module.
func FindRepoRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod found above %s", start)
		}
		dir = parent
	}
}
