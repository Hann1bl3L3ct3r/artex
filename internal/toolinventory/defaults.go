package toolinventory

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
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
// through its wrapper, and the flags the wrapper puts before the caller's.
type ToolDefault struct {
	Name   string
	Binary string
	Flags  []string
}

// Command is the default as a command line: the name and its flags.
func (d ToolDefault) Command() string {
	return strings.Join(append([]string{d.Name}, d.Flags...), " ")
}

// LoadDefaults reads a defaults file. Blank lines and lines starting with '#'
// are ignored. Every other line is `name binary flag...`, with an absolute
// binary path and at least one flag.
func LoadDefaults(path string) ([]ToolDefault, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []ToolDefault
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
		name, binary := fields[0], fields[1]
		if !strings.HasPrefix(binary, "/") {
			return nil, fmt.Errorf("%s:%d: %s: binary %q is not an absolute path", path, n, name, binary)
		}
		if first, dup := seen[name]; dup {
			return nil, fmt.Errorf("%s:%d: %q is already declared on line %d", path, n, name, first)
		}
		seen[name] = n
		// The wrapper splits the flags on whitespace and nothing else, so a
		// quote or a glob character would reach the tool as written.
		for _, flag := range fields[2:] {
			if strings.ContainsAny(flag, `"'\*?[]$`+"`") {
				return nil, fmt.Errorf("%s:%d: %s: flag %q has a character the wrapper passes through unquoted", path, n, name, flag)
			}
		}
		out = append(out, ToolDefault{Name: name, Binary: binary, Flags: fields[2:]})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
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
	return "\n\nThese tools start with lowered limits here, as if run as: " +
		strings.Join(commands, "; ") + "." +
		" A flag you pass replaces the default. Raise a limit only when the task needs it:" +
		" the platform refuses thread, task and rate values far above these."
}
