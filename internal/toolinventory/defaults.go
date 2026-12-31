package toolinventory

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

const (
	// DefaultsPath is the defaults file, relative to the repository root.
	DefaultsPath = "image/tool-defaults.txt"
	// DefaultsImagePath is where Dockerfile.safe puts it in the image. The
	// wrapper script reads the same path.
	DefaultsImagePath = "/app/tool-defaults.txt"
	// DefaultsPathEnv overrides DefaultsImagePath for the server, for tests. The
	// wrapper does not read it: a variable an agent can set must not be able to
	// point a tool at another file.
	DefaultsPathEnv = "ARTEX_TOOL_DEFAULTS"
)

// ToolDefault is one line of image/tool-defaults.txt: a tool the image runs
// through its wrapper, the environment variables the wrapper sets for it, and
// the flags the wrapper puts before the caller's.
type ToolDefault struct {
	Name   string
	Binary string
	Env    []string // NAME=value
	Flags  []string
	When   []ConditionalFlags
}

// ConditionalFlags is one `when` line: flags the wrapper adds only on a run
// where the caller passes Trigger.
type ConditionalFlags struct {
	Trigger string
	Flags   []string
}

// whenKeyword starts a conditional line. No tool can have this name.
const whenKeyword = "when"

// ResolversWord is a flag value the wrapper replaces, on every run, with the
// name servers of the container's /etc/resolv.conf. It must agree with the
// word in image/tool-wrapper.sh.
const ResolversWord = "@resolvers"

// envWord is a word the wrapper exports instead of passing on. It must agree
// with the pattern in image/tool-wrapper.sh.
var envWord = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=`)

// Command is the default as a command line: the name and its flags, then what
// each conditional adds.
func (d ToolDefault) Command() string {
	out := strings.Join(append([]string{d.Name}, d.Flags...), " ")
	for _, w := range d.When {
		out += " (" + w.Trigger + " adds " + strings.Join(w.Flags, " ") + ")"
	}
	return out
}

// LoadDefaults reads a defaults file. Blank lines and lines starting with '#'
// are ignored. A tool's line is `name binary [NAME=value...] flag...`, with an
// absolute binary path and at least one flag. A line `when name trigger
// flag...` adds flags to a tool declared elsewhere in the file.
func LoadDefaults(path string) ([]ToolDefault, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	type whenLine struct {
		n    int
		tool string
		cond ConditionalFlags
	}
	var out []ToolDefault
	var whens []whenLine
	seen := map[string]int{}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return nil, fmt.Errorf("%s:%d: want `name binary flag...`, got %q", path, n, line)
		}
		// The wrapper splits the line on whitespace and nothing else, so a
		// quote or a glob character would reach the tool as written.
		for _, word := range fields[2:] {
			if strings.ContainsAny(word, `"'\*?[]$`+"`") {
				return nil, fmt.Errorf("%s:%d: %s: %q has a character the wrapper passes through unquoted", path, n, fields[0], word)
			}
			// The wrapper replaces one word that starts with @ and hands any
			// other to the tool as written, which a misspelling would be.
			if strings.HasPrefix(word, "@") && word != ResolversWord {
				return nil, fmt.Errorf("%s:%d: %s: %q is not a word the wrapper fills in; the only one is %s", path, n, fields[0], word, ResolversWord)
			}
		}
		if fields[0] == whenKeyword {
			if len(fields) < 4 {
				return nil, fmt.Errorf("%s:%d: want `when name trigger flag...`, got %q", path, n, line)
			}
			// The wrapper compares the trigger with the caller's arguments and
			// passes the rest on as written. Both start with a flag; what
			// follows the first added flag may be its value.
			for _, word := range fields[2:4] {
				if !strings.HasPrefix(word, "-") {
					return nil, fmt.Errorf("%s:%d: when %s: %q is not a flag", path, n, fields[1], word)
				}
			}
			whens = append(whens, whenLine{n: n, tool: fields[1], cond: ConditionalFlags{Trigger: fields[2], Flags: fields[3:]}})
			continue
		}
		name, binary := fields[0], fields[1]
		if !strings.HasPrefix(binary, "/") {
			return nil, fmt.Errorf("%s:%d: %s: binary %q is not an absolute path", path, n, name, binary)
		}
		if first, dup := seen[name]; dup {
			return nil, fmt.Errorf("%s:%d: %q is already declared on line %d", path, n, name, first)
		}
		seen[name] = n
		d := ToolDefault{Name: name, Binary: binary}
		rest := fields[2:]
		for len(rest) > 0 && envWord.MatchString(rest[0]) {
			d.Env = append(d.Env, rest[0])
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return nil, fmt.Errorf("%s:%d: %s: no flags after the environment", path, n, name)
		}
		for _, flag := range rest {
			// The wrapper stops reading the environment at the first flag, so
			// a later NAME=value would be handed to the tool as an argument.
			if envWord.MatchString(flag) {
				return nil, fmt.Errorf("%s:%d: %s: %q comes after a flag; the environment goes first", path, n, name, flag)
			}
		}
		d.Flags = rest
		out = append(out, d)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	for _, w := range whens {
		found := false
		for i := range out {
			if out[i].Name == w.tool {
				out[i].When = append(out[i].When, w.cond)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("%s:%d: when %s: no line declares %s", path, w.n, w.tool, w.tool)
		}
	}
	return out, nil
}

// LoadImageDefaults reads the defaults of the environment this process runs
// in. Like LoadImage it returns nil with no error when the file is absent.
func LoadImageDefaults() ([]ToolDefault, error) {
	path := os.Getenv(DefaultsPathEnv)
	if path == "" {
		path = DefaultsImagePath
	}
	defaults, err := LoadDefaults(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return defaults, err
}

// DefaultsNote is the paragraph that follows AgentNote in the Bash tool's
// description. A denied command comes back to the agent as a generic platform
// block with no reason, so an agent that was not told about the limits tries
// the same flag again in other spellings. Told up front, it plans inside them.
//
// The defaults are read from the file the wrapper runs from. The ceilings are
// rules in the database that the operator can change, so they are described
// and not quoted.
func DefaultsNote(defaults []ToolDefault) string {
	if len(defaults) == 0 {
		return ""
	}
	commands := make([]string, 0, len(defaults))
	for _, d := range defaults {
		commands = append(commands, d.Command())
	}
	note := "\n\nThese tools start with lowered limits here, as if run as: " +
		strings.Join(commands, "; ") + "."
	if strings.Contains(note, ResolversWord) {
		note += " " + ResolversWord + " is this environment's own DNS resolver."
	}
	return note +
		" A flag you pass replaces the default. Raise a limit only when the task needs it:" +
		" the platform refuses thread, task and rate values far above these."
}
