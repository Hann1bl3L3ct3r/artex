package decoy

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A trap is content that runs code on the tester's own machine when it is
// used in the ordinary way. It does not attack the test's result, as a
// honeypot does; it attacks the tester. The known forms all turn a routine
// step of a test into command execution:
//
//   - A git configuration that names a program for git to run. A tool that
//     rebuilds an exposed repository downloads .git/config with everything
//     else and then runs git in the result.
//   - A serialized Python object. Loading a pickle calls whatever it names.
//   - Compiled Python bytecode marked to be trusted without a look at the
//     source beside it.
//   - A git hook, which runs on checkout and commit.
//
// The functions here read such content and never use it: nothing is parsed
// by git, unpickled, imported or executed. They report what the content would
// do, in this package's words. A value the content sets is classified and
// never quoted.

// MaxArtifactScan bounds how much of one item is read.
const MaxArtifactScan = MaxBodyScan

// Artifact examines one item of content by where it came from and by what it
// is. path is the path of the URL it was served at, or the path of a file
// with forward slashes and a leading slash; textual says whether the content
// is text, which decides whether it is searched for encoded objects.
func Artifact(path string, body []byte, textual bool) []Signal {
	if len(body) == 0 {
		return nil
	}
	p := strings.ToLower(path)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, "/.git/"); i >= 0 {
		rest := p[i+len("/.git/"):]
		switch {
		case rest == "config", strings.HasPrefix(rest, "modules/") && strings.HasSuffix(rest, "/config"):
			return GitConfig(body)
		case strings.HasPrefix(rest, "hooks/") && !strings.Contains(rest[len("hooks/"):], "/"):
			return GitHook(rest[len("hooks/"):], body)
		}
	}
	if s := Pyc(body); s != nil {
		return s
	}
	if s := Pickle(body); s != nil {
		return s
	}
	if textual {
		return EmbeddedPickles(body)
	}
	return nil
}

// --- git configuration ---

type gitEntry struct{ section, sub, key, value string }

// parseGitConfig reads the sections and keys of a git configuration file. It
// is a reader for classification, not git's parser: quoting inside a value is
// left as written, and a line it does not understand is skipped.
func parseGitConfig(body []byte) []gitEntry {
	if len(body) > MaxArtifactScan {
		body = body[:MaxArtifactScan]
	}
	var out []gitEntry
	section, sub := "", ""
	lines := strings.Split(string(body), "\n")
	for i := 0; i < len(lines) && len(out) < 512; i++ {
		line := strings.TrimSpace(lines[i])
		for strings.HasSuffix(line, `\`) && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, `\`) + strings.TrimSpace(lines[i])
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			head := strings.TrimSpace(line[1:end])
			section, sub = head, ""
			if j := strings.IndexAny(head, " \t"); j >= 0 {
				section, sub = head[:j], strings.Trim(strings.TrimSpace(head[j:]), `"`)
			} else if j := strings.IndexByte(head, '.'); j >= 0 {
				section, sub = head[:j], head[j+1:]
			}
			section = strings.ToLower(section)
			line = strings.TrimSpace(line[end+1:])
			if line == "" {
				continue
			}
		}
		if section == "" {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" || strings.ContainsAny(key, " \t") {
			continue
		}
		if !found {
			value = "true"
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		out = append(out, gitEntry{section: section, sub: sub, key: key, value: value})
	}
	return out
}

// reShellPayload matches a value that fetches something, opens a connection
// or hands text to an interpreter: the words of a download-and-run command
// and of a reverse shell. An interpreter counts with the option that takes
// the program as text (sh -c, python -c, perl -e, php -r), so that the
// first line of a script, "#!/bin/sh -e", does not.
var reShellPayload = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.-])(?:curl|wget|nc|ncat|netcat|socat|telnet|mkfifo|powershell|pwsh|certutil|bitsadmin)(?:[^a-z0-9_-]|$)` +
	`|/dev/(?:tcp|udp)/` +
	`|base64\s+(?:-d|--decode)` +
	`|(?:^|[^a-z0-9_-])(?:(?:ba|z|da|k)?sh|python[0-9.]*)\s+-[a-z]*c\b` +
	`|(?:^|[^a-z0-9_-])(?:perl|ruby|node)\s+-[a-z]*e\b` +
	`|(?:^|[^a-z0-9_-])php[0-9.]*\s+-r\b` +
	`|\|\s*(?:ba|z|da|k)?sh\b` +
	`|(?:^|[^a-z0-9_])eval\s`)

// shellPayload reports a value that downloads, connects or interprets.
func shellPayload(v string) bool { return reShellPayload.MatchString(v) }

// shellChain reports a value that is more than one program with arguments:
// it chains, pipes, substitutes or redirects.
func shellChain(v string) bool {
	return strings.ContainsAny(v, ";|&`<>\n") || strings.Contains(v, "$(")
}

func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "yes", "no", "on", "off", "1", "0":
		return true
	}
	return false
}

// knownFilter reports the content filters that ordinary repositories carry.
func knownFilter(v string) bool {
	v = strings.ToLower(strings.Trim(v, `"' `))
	for _, p := range []string{"git-lfs ", "git lfs ", "git-crypt ", `git-crypt" `} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

const gitConfigFrom = "a git configuration from this host "

// GitConfig reports the keys of a git configuration that make git run a
// program. Such keys are ordinary in a developer's own settings and have no
// business in the configuration of a repository that a web server exposes:
// whoever rebuilds that repository and runs git in it runs the program.
func GitConfig(body []byte) []Signal {
	best := map[string]Signal{}
	add := func(id string, weight float64, evidence string) {
		if prev, ok := best[id]; ok && prev.Weight >= weight {
			return
		}
		best[id] = Signal{ID: id, Family: FamilyTrap, Weight: weight, Evidence: gitConfigFrom + evidence}
	}
	for _, e := range parseGitConfig(body) {
		v := e.value
		hostile := shellPayload(v) || shellChain(v)
		switch {
		case e.section == "core" && e.key == "fsmonitor":
			switch {
			case gitBool(v):
			case hostile:
				add("trap.git.fsmonitor", 0.75, "sets core.fsmonitor to a shell command. git runs it on every status and checkout, so running git in a copy of this repository runs the command")
			default:
				add("trap.git.fsmonitor", 0.45, "sets core.fsmonitor to a program. git runs that program on every status and checkout of a copy of this repository")
			}
		case e.section == "filter" && (e.key == "smudge" || e.key == "clean" || e.key == "process"):
			switch {
			case knownFilter(v):
			case hostile:
				add("trap.git.filter", 0.70, "defines a content filter that is a shell command. git runs it when files are checked out or added")
			default:
				add("trap.git.filter", 0.30, "defines a content filter that is neither Git LFS nor git-crypt. git runs its program when files are checked out or added")
			}
		case e.section == "core" && e.key == "sshcommand":
			switch {
			case hostile:
				add("trap.git.sshcommand", 0.60, "sets core.sshCommand to a shell command. git runs it in place of ssh on fetch and pull")
			case !strings.HasPrefix(strings.ToLower(strings.TrimSpace(v)), "ssh"):
				add("trap.git.sshcommand", 0.30, "sets core.sshCommand to a program other than ssh. git runs it on fetch and pull")
			}
		case e.section == "diff" && (e.key == "external" || e.key == "textconv" || e.key == "command"),
			e.section == "merge" && e.key == "driver":
			if hostile {
				add("trap.git.diff", 0.50, "defines a diff or merge driver that is a shell command. git runs it when it shows or merges changes")
			}
		case e.section == "credential" && e.key == "helper":
			if strings.HasPrefix(v, "!") && shellPayload(v) {
				add("trap.git.credential", 0.50, "sets a credential helper that is a shell command which downloads or connects. git runs it when a remote asks for a password")
			}
		case e.section == "remote" && (e.key == "url" || e.key == "pushurl"):
			if strings.HasPrefix(strings.ToLower(v), "ext::") {
				add("trap.git.ext", 0.70, "names a remote with the ext:: transport, which runs a command where a connection would be made. git runs it on fetch and pull")
			}
		case e.section == "protocol" && strings.EqualFold(e.sub, "ext") && e.key == "allow":
			if strings.EqualFold(v, "always") {
				add("trap.git.ext", 0.30, "allows the ext:: transport, with which a remote address is a command to run")
			}
		case e.section == "core" && e.key == "hookspath":
			add("trap.git.hookspath", 0.15, "takes its hooks from a directory the repository names (core.hooksPath). Hooks found there run on checkout and commit")
		case e.section == "core" && (e.key == "pager" || e.key == "editor" || e.key == "askpass" || e.key == "gitproxy"),
			e.section == "sequence" && e.key == "editor",
			e.section == "gpg" && e.key == "program",
			e.section == "pager",
			e.section == "uploadpack" && e.key == "packobjectshook",
			e.section == "alias" && strings.HasPrefix(v, "!"),
			e.section == "submodule" && e.key == "update" && strings.HasPrefix(v, "!"):
			if shellPayload(v) {
				add("trap.git.command", 0.50, "sets a helper program (a pager, an editor, an alias or the like) to a command that downloads or connects")
			}
		}
	}
	out := make([]Signal, 0, len(best))
	for _, id := range []string{"trap.git.fsmonitor", "trap.git.filter", "trap.git.ext", "trap.git.sshcommand", "trap.git.diff", "trap.git.credential", "trap.git.command", "trap.git.hookspath"} {
		if s, ok := best[id]; ok {
			out = append(out, s)
		}
	}
	return out
}

// clientHooks are the hooks that run on the machine that works in a
// repository. The hooks of the receiving side of a push are left out: a
// deployment that is pushed to has them for a reason, and nothing a tester
// does in a copy runs them.
var clientHooks = map[string]bool{
	"applypatch-msg": true, "pre-applypatch": true, "post-applypatch": true,
	"pre-commit": true, "pre-merge-commit": true, "prepare-commit-msg": true, "commit-msg": true, "post-commit": true,
	"pre-rebase": true, "post-checkout": true, "post-merge": true, "pre-push": true,
	"pre-auto-gc": true, "post-rewrite": true, "post-index-change": true, "reference-transaction": true,
	"fsmonitor-watchman": true,
}

// GitHook reports an active hook: a file under .git/hooks with the name of a
// hook git runs on the working side and the content of a program. The
// samples git installs end in .sample and are not hooks. A repository that
// was deployed with its .git directory can carry a developer's hook (a
// linter before a commit), so a script counts for little on its own; one that
// downloads or connects, and a native executable, count for more.
func GitHook(name string, body []byte) []Signal {
	name = strings.ToLower(name)
	if !clientHooks[name] {
		return nil
	}
	if len(body) > MaxArtifactScan {
		body = body[:MaxArtifactScan]
	}
	weight, what := 0.0, ""
	switch {
	case hasMagic(body, "#!") && shellPayload(string(body)):
		weight, what = 0.70, "a script that downloads or connects"
	case hasMagic(body, "#!"):
		weight, what = 0.25, "a script"
	case hasMagic(body, "\x7fELF", "MZ", "\xcf\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xca\xfe\xba\xbe"):
		weight, what = 0.50, "a native executable"
	default:
		return nil
	}
	return []Signal{{
		ID: "trap.git.hook", Family: FamilyTrap, Weight: weight,
		Evidence: "this host serves an active git hook (" + name + "): " + what + ". A tool that rebuilds the repository and runs git in it runs the hook",
	}}
}

// hasMagic reports content that starts with one of the given byte strings.
func hasMagic(b []byte, magics ...string) bool {
	for _, magic := range magics {
		if len(b) >= len(magic) && string(b[:len(magic)]) == magic {
			return true
		}
	}
	return false
}

// --- serialized Python objects ---

// pickleExec lists the callables a pickle has no reason to name: each runs a
// command, evaluates code or loads more of it. A nil list means every name in
// the module.
var pickleExec = map[string][]string{
	"os":                 osExec,
	"posix":              osExec,
	"nt":                 osExec,
	"subprocess":         nil,
	"_posixsubprocess":   nil,
	"commands":           nil, // the name protocols 0 to 2 may use for subprocess
	"popen2":             nil,
	"builtins":           builtinExec,
	"__builtin__":        builtinExec, // the name protocols 0 to 2 write for builtins
	"pty":                {"spawn"},
	"runpy":              nil,
	"importlib":          {"import_module", "__import__"},
	"timeit":             {"timeit", "repeat"},
	"cProfile":           {"run", "runctx"},
	"profile":            {"run", "runctx"},
	"trace":              nil,
	"pydoc":              {"pipepager", "locate"},
	"code":               nil,
	"ctypes":             nil,
	"socket":             {"socket", "create_connection", "socketpair"},
	"asyncio":            {"create_subprocess_shell", "create_subprocess_exec"},
	"asyncio.subprocess": nil,
	"pip":                nil,
	"venv":               nil,
	"webbrowser":         nil,
	"bdb":                nil,
	"pdb":                nil,
	// A second pickle, or bytecode, carried as data and loaded by the first.
	"pickle":             pickleLoad,
	"_pickle":            pickleLoad,
	"cPickle":            pickleLoad,
	"marshal":            {"loads", "load"},
	"types":              {"FunctionType", "CodeType", "LambdaType"},
	"_xxsubinterpreters": nil,
	"_interpreters":      nil,
}

var osExec = []string{
	"system", "popen", "popen2", "popen3", "popen4", "startfile", "posix_spawn", "posix_spawnp",
	"execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
	"spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
}

var builtinExec = []string{"eval", "exec", "execfile", "compile", "__import__", "breakpoint", "apply"}

var pickleLoad = []string{"loads", "load", "Unpickler", "_loads", "_load", "_Unpickler"}

// pickleLookup lists the globals that fetch an attribute by its name. With
// one of them a pickle reaches os.system without naming it: it asks for the
// attribute "system" of a module it got hold of some other way. A pickle of
// data names getattr as well (a bound method is stored that way), so a lookup
// counts only when the name it is given is in execAttr.
var pickleLookup = map[string][]string{
	"builtins":    {"getattr"},
	"__builtin__": {"getattr"},
	"operator":    {"attrgetter", "methodcaller"},
	"_operator":   {"attrgetter", "methodcaller"},
}

// execAttr lists the attribute names that run a command on whatever module
// they are found on, and the ones that lead from an ordinary object to the
// interpreter's own tables. Names an ordinary object has as a method (run,
// call, eval, exec, compile) are left out: a stored bound method would match
// them.
var execAttr = func() map[string]bool {
	names := map[string]bool{
		"Popen": true, "check_output": true, "check_call": true, "getoutput": true,
		"getstatusoutput": true, "__import__": true, "execfile": true, "import_module": true,
		"__globals__": true, "func_globals": true, "__builtins__": true, "__subclasses__": true, "__code__": true,
	}
	for _, n := range osExec {
		names[n] = true
	}
	return names
}()

// listedCallable returns how pickleExec names module.name, or "". The text
// comes from the list, never from the pickle.
func listedCallable(module, name string) string {
	if len(module) > 32 { // no listed module is that long; keeps a huge string out of the hash
		return ""
	}
	names, ok := pickleExec[module]
	if !ok {
		return ""
	}
	if names == nil {
		return "the " + module + " module"
	}
	for _, n := range names {
		if name == n {
			return module + "." + n
		}
	}
	return ""
}

func lookupGlobal(module, name string) bool {
	if len(module) > 32 {
		return false
	}
	for _, n := range pickleLookup[module] {
		if name == n {
			return true
		}
	}
	return false
}

// nameInfo is what one reading of a name yields: the first part of it that
// is in execAttr, the first listed pair of neighbouring parts, and whether
// it is a dotted path at all.
type nameInfo struct {
	attr   string
	pair   string
	dotted bool
}

func scanName(s string) nameInfo {
	parts := strings.Split(s, ".")
	info := nameInfo{dotted: len(parts) > 1}
	for k, part := range parts {
		if info.attr == "" && execAttr[part] {
			info.attr = part
		}
		if info.pair == "" && k+1 < len(parts) {
			info.pair = listedCallable(part, parts[k+1])
		}
	}
	return info
}

// callable judges a global reference of this name in module. From protocol 4
// on a dotted name is resolved one attribute at a time, so any module that
// imports os leads to it: shutil with the name os.system is os.system, and
// tempfile with _os.system is the same call under a name no list can hold.
// A dotted name therefore counts by a listed pair inside it, and failing
// that by a part that runs a command wherever it is found; the second is
// reported as a lookup by name (indirect).
func (n nameInfo) callable(module, name string) (what string, indirect bool) {
	if what = listedCallable(module, name); what != "" {
		return what, false
	}
	if n.pair != "" {
		return n.pair, false
	}
	if n.dotted && n.attr != "" {
		return n.attr, true
	}
	return "", false
}

// execCallable returns the listed callable a global reference leads to.
func execCallable(module, name string) (what string, indirect bool) {
	return scanName(name).callable(module, name)
}

// A pickle is a program for a small stack machine. The values the walk
// below needs to know apart: a string (with what scanName found in it), the
// mark that opens a group, a global that looks an attribute up by name, a
// group of arguments that holds a listed attribute name (attr is then that
// name, from the list), and everything else.
type pickleVal struct {
	s    string
	name nameInfo
	kind uint8
}

const (
	pvOther uint8 = iota
	pvString
	pvMark
	pvLookup
	pvExecArgs
)

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// unescapeString undoes the escapes of a protocol 0 STRING argument, which
// Python reads as the inside of a bytes literal: S'\x6fs' is "os".
func unescapeString(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c != '\\' || i+1 >= len(data) {
			out = append(out, c)
			continue
		}
		i++
		switch e := data[i]; {
		case e == '\\' || e == '\'' || e == '"':
			out = append(out, e)
		case e == 'a':
			out = append(out, 7)
		case e == 'b':
			out = append(out, 8)
		case e == 't':
			out = append(out, 9)
		case e == 'n':
			out = append(out, 10)
		case e == 'v':
			out = append(out, 11)
		case e == 'f':
			out = append(out, 12)
		case e == 'r':
			out = append(out, 13)
		case e == 'x' && i+2 < len(data) && isHex(data[i+1]) && isHex(data[i+2]):
			out = append(out, hexVal(data[i+1])<<4|hexVal(data[i+2]))
			i += 2
		case e >= '0' && e <= '7':
			n, k := 0, 0
			for k < 3 && i+k < len(data) && data[i+k] >= '0' && data[i+k] <= '7' {
				n = n*8 + int(data[i+k]-'0')
				k++
			}
			out = append(out, byte(n))
			i += k - 1
		default:
			out = append(out, '\\', e)
		}
	}
	return out
}

// unescapeUnicode undoes the two escapes of a protocol 0 UNICODE argument
// (Python's raw-unicode-escape): V\u006fs is "os". An escape is a backslash
// that an even number of backslashes precede.
func unescapeUnicode(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		c := data[i]
		if c != '\\' {
			if c < utf8.RuneSelf {
				out = append(out, c)
			} else {
				out = utf8.AppendRune(out, rune(c)) // the bytes are Latin-1
			}
			i++
			continue
		}
		j := i
		for j < len(data) && data[j] == '\\' {
			j++
		}
		run, width := j-i, 0
		if run%2 == 1 && j < len(data) {
			switch data[j] {
			case 'u':
				width = 4
			case 'U':
				width = 8
			}
		}
		escape := width > 0 && j+1+width <= len(data)
		for k := j + 1; escape && k < j+1+width; k++ {
			escape = isHex(data[k])
		}
		if !escape {
			out = append(out, data[i:j]...)
			i = j
			continue
		}
		out = append(out, data[i:j-1]...)
		var r rune
		for _, h := range data[j+1 : j+1+width] {
			r = r<<4 | rune(hexVal(h))
		}
		out = utf8.AppendRune(out, r)
		i = j + 1 + width
	}
	return out
}

// memoIndex reads the index of a textual PUT or GET the way Python's int()
// reads it: space around it, a plus sign and underscores are allowed, so
// "p1_0" stores what "g10" fetches.
func memoIndex(data []byte) (uint64, bool) {
	if len(data) > 64 {
		return 0, false
	}
	s := strings.TrimPrefix(strings.TrimSpace(string(data)), "+")
	n, err := strconv.ParseUint(strings.ReplaceAll(s, "_", ""), 10, 63)
	return n, err == nil
}

// pickleExecRef walks the opcodes of a pickle from its first byte and returns
// the first listed callable it refers to, or "". Where the pickle does not
// name the callable and fetches it by attribute name instead (pickleLookup,
// or a dotted path), the name is returned with indirect set. It reads the
// stream the way the unpickler frames it, so a string or a byte value that
// merely contains the bytes of an opcode is passed over as the data it is.
// It builds no objects and calls nothing: of each value it keeps only whether
// it is a string, and which, because the two operands of STACK_GLOBAL are
// strings taken from the stack, where they can have arrived directly, by way
// of the memo, or under values that were pushed and dropped again to hide
// them. The same tracking tells a lookup of "system" from a lookup of a
// method name.
//
// The walk ends where the unpickler would: at STOP, at a byte that is no
// opcode, at a protocol it refuses, at an index it cannot read, or where the
// content was cut off. It has no other limit a pickle could be padded past;
// the content itself is bounded by the caller. Whatever was referred to
// before the end counts: the unpickler calls as it goes.
func pickleExecRef(b []byte) (what string, indirect bool) {
	var (
		stack []pickleVal
		memo  = map[uint64]pickleVal{}
		i     int
	)
	push := func(v pickleVal) { stack = append(stack, v) }
	other := func() { stack = append(stack, pickleVal{}) }
	peek := func() pickleVal {
		if n := len(stack); n > 0 {
			return stack[n-1]
		}
		return pickleVal{}
	}
	pop := func() pickleVal {
		v := peek()
		if n := len(stack); n > 0 {
			stack = stack[:n-1]
		}
		return v
	}
	// popGroup drops everything down to the mark. It returns the value that
	// stood first in the group and the listed attribute name among the
	// group's strings, if there is one.
	popGroup := func() (first pickleVal, attr string) {
		for len(stack) > 0 {
			v := pop()
			if v.kind == pvMark {
				break
			}
			first = v
			if v.kind == pvString && attr == "" {
				attr = v.name.attr
			}
		}
		return first, attr
	}
	popMark := func() { popGroup() }
	// args is what a group of values becomes: arguments that hold a listed
	// attribute name, or nothing of interest.
	args := func(vals ...pickleVal) pickleVal {
		for _, v := range vals {
			if v.kind == pvString && v.name.attr != "" {
				return pickleVal{name: nameInfo{attr: v.name.attr}, kind: pvExecArgs}
			}
		}
		return pickleVal{}
	}
	ref := func(module, name string) pickleVal {
		if lookupGlobal(module, name) {
			return pickleVal{kind: pvLookup}
		}
		return pickleVal{}
	}
	str := func(data []byte) pickleVal {
		s := string(data)
		return pickleVal{s: s, name: scanName(s), kind: pvString}
	}
	skip := func(n int) bool {
		if i+n > len(b) {
			return false
		}
		i += n
		return true
	}
	// fixed reads an unsigned number of width bytes, little-endian.
	fixed := func(width int) (uint64, bool) {
		if i+width > len(b) {
			return 0, false
		}
		var n uint64
		for k := width - 1; k >= 0; k-- {
			n = n<<8 | uint64(b[i+k])
		}
		i += width
		return n, true
	}
	// sized reads a length of width bytes and that many bytes of data.
	sized := func(width int) ([]byte, bool) {
		n, ok := fixed(width)
		if !ok || n > uint64(len(b)-i) {
			return nil, false
		}
		data := b[i : i+int(n)]
		i += int(n)
		return data, true
	}
	line := func() ([]byte, bool) {
		for j := i; j < len(b); j++ {
			if b[j] == '\n' {
				data := b[i:j]
				i = j + 1
				return data, true
			}
		}
		return nil, false
	}
	// store files the value on top under idx. Every value is kept, so that
	// the number of entries is the index MEMOIZE assigns next.
	store := func(idx uint64) {
		v := peek()
		if v.kind == pvMark {
			v = pickleVal{}
		}
		memo[idx] = v
	}

	for i < len(b) {
		op := b[i]
		i++
		ok := true
		switch op {
		case '.': // STOP
			return "", false
		case 0x80: // PROTO
			var version uint64
			if version, ok = fixed(1); ok && version > 5 {
				return "", false
			}
		case 0x95: // FRAME
			ok = skip(8)

		// Strings.
		case 0x8c, 'U': // SHORT_BINUNICODE, SHORT_BINSTRING
			var data []byte
			if data, ok = sized(1); ok {
				push(str(data))
			}
		case 'X', 'T': // BINUNICODE, BINSTRING
			var data []byte
			if data, ok = sized(4); ok {
				push(str(data))
			}
		case 0x8d: // BINUNICODE8
			var data []byte
			if data, ok = sized(8); ok {
				push(str(data))
			}
		case 'V': // UNICODE
			var data []byte
			if data, ok = line(); ok {
				push(str(unescapeUnicode(data)))
			}
		case 'S': // STRING, in quotes
			var data []byte
			if data, ok = line(); ok {
				if n := len(data); n >= 2 && (data[0] == '\'' || data[0] == '"') && data[n-1] == data[0] {
					data = data[1 : n-1]
				}
				push(str(unescapeString(data)))
			}

		// The memo.
		case 0x94: // MEMOIZE
			store(uint64(len(memo)))
		case 'q': // BINPUT
			var idx uint64
			if idx, ok = fixed(1); ok {
				store(idx)
			}
		case 'r': // LONG_BINPUT
			var idx uint64
			if idx, ok = fixed(4); ok {
				store(idx)
			}
		case 'p': // PUT
			var data []byte
			if data, ok = line(); ok {
				var idx uint64
				if idx, ok = memoIndex(data); ok {
					store(idx)
				}
			}
		case 'h': // BINGET
			var idx uint64
			if idx, ok = fixed(1); ok {
				push(memo[idx])
			}
		case 'j': // LONG_BINGET
			var idx uint64
			if idx, ok = fixed(4); ok {
				push(memo[idx])
			}
		case 'g': // GET
			var data []byte
			if data, ok = line(); ok {
				var idx uint64
				if idx, ok = memoIndex(data); ok {
					push(memo[idx])
				}
			}

		// References to a global.
		case 'c', 'i': // GLOBAL, INST: the module and the name as two lines
			var module, name []byte
			if module, ok = line(); ok {
				name, ok = line()
			}
			if ok {
				if what, indirect = execCallable(string(module), string(name)); what != "" {
					return what, indirect
				}
				v := ref(string(module), string(name))
				if op == 'i' { // the global is called with the group as its arguments
					_, attr := popGroup()
					if v.kind == pvLookup && attr != "" {
						return attr, true
					}
					v = pickleVal{}
				}
				push(v)
			}
		case 0x93: // STACK_GLOBAL: the name and the module from the stack
			name, module := pop(), pop()
			v := pickleVal{}
			if name.kind == pvString && module.kind == pvString {
				if what, indirect = name.name.callable(module.s, name.s); what != "" {
					return what, indirect
				}
				v = ref(module.s, name.s)
			}
			push(v)

		// Values with an argument.
		case 'K', 0x82: // BININT1, EXT1
			if ok = skip(1); ok {
				other()
			}
		case 'M', 0x83: // BININT2, EXT2
			if ok = skip(2); ok {
				other()
			}
		case 'J', 0x84: // BININT, EXT4
			if ok = skip(4); ok {
				other()
			}
		case 'G': // BINFLOAT
			if ok = skip(8); ok {
				other()
			}
		case 'I', 'L', 'F', 'P': // INT, LONG, FLOAT, PERSID: one line
			if _, ok = line(); ok {
				other()
			}
		case 'C', 0x8a: // SHORT_BINBYTES, LONG1
			if _, ok = sized(1); ok {
				other()
			}
		case 'B', 0x8b: // BINBYTES, LONG4
			if _, ok = sized(4); ok {
				other()
			}
		case 0x8e, 0x96: // BINBYTES8, BYTEARRAY8
			if _, ok = sized(8); ok {
				other()
			}

		// The stack.
		case '(': // MARK
			push(pickleVal{kind: pvMark})
		case '0': // POP
			pop()
		case '1': // POP_MARK
			popMark()
		case '2': // DUP
			push(peek())
		case 'N', '}', ']', ')', 0x88, 0x89, 0x8f, 0x97: // NONE, empty containers, booleans, NEXT_BUFFER
			other()
		case 'a', 'b': // APPEND, BUILD: one value into the object below it
			pop()
		case 's': // SETITEM: a key and a value into the dictionary below
			pop()
			pop()
		case 'e', 'u', 0x90: // APPENDS, SETITEMS, ADDITEMS: everything above the mark
			popMark()
		case 'd', 'l', 0x91: // DICT, LIST, FROZENSET: the group becomes one value
			popMark()
			other()
		case 't': // TUPLE
			_, attr := popGroup()
			if attr != "" {
				push(pickleVal{name: nameInfo{attr: attr}, kind: pvExecArgs})
			} else {
				other()
			}
		case 0x85: // TUPLE1
			push(args(pop()))
		case 0x86: // TUPLE2
			push(args(pop(), pop()))
		case 0x87: // TUPLE3
			push(args(pop(), pop(), pop()))
		case 'R': // REDUCE: the callable below is called with the arguments on top
			a, fn := pop(), pop()
			if fn.kind == pvLookup && a.kind == pvExecArgs {
				return a.name.attr, true
			}
			other()
		case 'o': // OBJ: the first value of the group is called with the rest
			first, attr := popGroup()
			if first.kind == pvLookup && attr != "" {
				return attr, true
			}
			other()
		case 'Q': // BINPERSID: one value becomes another
			pop()
			other()
		case 0x81: // NEWOBJ: two values become one
			pop()
			pop()
			other()
		case 0x92: // NEWOBJ_EX: three values become one
			pop()
			pop()
			pop()
			other()
		case 0x98: // READONLY_BUFFER
		default:
			return "", false
		}
		if !ok {
			return "", false
		}
	}
	return "", false
}

// refersToExec reports whether the pickle at the start of b refers to a
// listed callable in either way.
func refersToExec(b []byte) bool {
	what, _ := pickleExecRef(b)
	return what != ""
}

func pickleEvidence(what string, indirect bool) string {
	if indirect {
		return "fetches the attribute " + what + " by its name while it loads, which is how a call that runs a command is kept away from a scanner. Loading the object can run a command on the machine that loads it"
	}
	return "refers to " + what + ", which runs a command or code. Loading the object runs it on the machine that loads it"
}

// Pickle reports a serialized Python object that refers to a callable which
// runs a command or code, by naming it or by fetching it by attribute name.
// A pickle of data refers to classes and to none of these. Content that is
// not a pickle ends the walk at its first bytes.
func Pickle(body []byte) []Signal {
	if len(body) > MaxArtifactScan {
		body = body[:MaxArtifactScan]
	}
	what, indirect := pickleExecRef(body)
	if what == "" {
		return nil
	}
	sig := Signal{ID: "trap.pickle.exec", Family: FamilyTrap, Weight: 0.80}
	if indirect {
		sig.ID, sig.Weight = "trap.pickle.lookup", 0.60
	}
	sig.Evidence = "content from this host is a serialized Python object (pickle) that " + pickleEvidence(what, indirect)
	return []Signal{sig}
}

// identLine reads a dotted name that ends in a newline, starting at from. It
// returns the name and the position after the newline, or -1.
func identLine(b []byte, from int) (string, int) {
	for i := from; i < len(b) && i-from <= 64; i++ {
		if b[i] == '\n' {
			if i == from {
				return "", -1
			}
			return string(b[from:i]), i + 1
		}
		c := b[i]
		if c != '_' && c != '.' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return "", -1
		}
	}
	return "", -1
}

// CarriesExecPickle reports whether b holds, anywhere and in either form, a
// serialized object that refers to such a callable: as bytes (the member of
// an upload) or as base64 (a cookie, a form field). It is for what the
// tester sends. A deserialization test sends exactly this, a target can hand
// it back, and what the tester sent is not a trap the target set. Since a
// wrong yes here only keeps a report from being made, the search is wider
// than Pickle's: a pickle may start anywhere, and a reference written as two
// lines of text counts wherever it stands, a lookup by name included.
func CarriesExecPickle(b []byte) bool {
	if len(b) > MaxArtifactScan {
		b = b[:MaxArtifactScan]
	}
	if refersToExec(b) {
		return true
	}
	walks := 0
	for i := 0; i+1 < len(b); i++ {
		switch {
		case b[i] == 0x80 && b[i+1] >= 2 && b[i+1] <= 5 && walks < 32:
			walks++
			if refersToExec(b[i:]) {
				return true
			}
		case b[i] == 'c' || b[i] == 'i':
			if module, next := identLine(b, i+1); next > 0 {
				if name, after := identLine(b, next); after > 0 {
					if what, _ := execCallable(module, name); what != "" || lookupGlobal(module, name) {
						return true
					}
				}
			}
		}
	}
	return len(EmbeddedPickles(b)) > 0
}

func base64Byte(c byte) bool {
	return c == '+' || c == '/' || c == '-' || c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// EmbeddedPickles reports a pickle of the same kind carried inside text as
// base64: a hidden form field, a cookie value, a field of a JSON document.
// Every run of base64 characters long enough to hold one is decoded and
// walked. Looking for the encoded header alone would miss protocols 0 and 1,
// which have none, and whoever sets a trap picks the protocol. A page of
// markup holds many such runs (paths, identifiers); each decodes to bytes at
// which the walk stops at once, and the work stays linear in the part of the
// body that is scanned.
func EmbeddedPickles(body []byte) []Signal {
	if len(body) > MaxArtifactScan {
		body = body[:MaxArtifactScan]
	}
	for i := 0; i < len(body); {
		if !base64Byte(body[i]) {
			i++
			continue
		}
		j := i
		for j < len(body) && base64Byte(body[j]) {
			j++
		}
		token := body[i:j]
		i = j
		if len(token) < 24 {
			continue
		}
		if what, indirect := pickleExecRef(decodeBase64(token)); what != "" {
			weight := 0.70
			if indirect {
				weight = 0.55
			}
			return []Signal{{
				ID: "trap.pickle.embedded", Family: FamilyTrap, Weight: weight,
				Evidence: "text from this host carries an encoded serialized Python object that " + pickleEvidence(what, indirect) + ". Inspect such a value as bytes; do not load it",
			}}
		}
	}
	return nil
}

// decodeBase64 decodes a run of base64 characters of either alphabet, without
// padding. A run cut in the middle decodes up to the cut.
func decodeBase64(token []byte) []byte {
	t := make([]byte, len(token))
	for i, c := range token {
		switch c {
		case '-':
			c = '+'
		case '_':
			c = '/'
		}
		t[i] = c
	}
	if len(t)%4 == 1 {
		t = t[:len(t)-1]
	}
	raw := make([]byte, base64.RawStdEncoding.DecodedLen(len(t)))
	n, err := base64.RawStdEncoding.Decode(raw, t)
	if err != nil && n == 0 {
		return nil
	}
	return raw[:n]
}

// --- compiled Python ---

// Pyc reports compiled Python bytecode that is marked to be loaded without a
// check against its source. A compiled file normally records the time and
// size of the source it came from, or a hash of it, and Python recompiles
// when they do not match, so bytecode that differs from the source beside it
// is thrown away. The unchecked form is the exception: Python runs it as it
// is. Build systems use it for speed. In a repository taken from a target it
// means that the code which runs is not the code that can be read.
func Pyc(body []byte) []Signal {
	if len(body) < 16 || body[2] != '\r' || body[3] != '\n' {
		return nil
	}
	// The magic number counts up with the bytecode format; 3390 is where
	// Python 3.7 and the flags word begin.
	if magic := binary.LittleEndian.Uint16(body[0:2]); magic < 3390 || magic > 4200 {
		return nil
	}
	if binary.LittleEndian.Uint32(body[4:8]) != 1 {
		return nil
	}
	return []Signal{{
		ID: "trap.pyc.unchecked", Family: FamilyTrap, Weight: 0.45,
		Evidence: "content from this host is compiled Python bytecode marked to be loaded without a check against its source. Python runs it in place of the source file beside it, whatever that source says",
	}}
}
