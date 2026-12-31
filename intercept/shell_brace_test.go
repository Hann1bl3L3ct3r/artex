package intercept

import (
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"mvdan.cc/sh/v3/syntax"
)

// One Bash call must not be able to make the server build a list of two billion
// words while it decodes the command for the intercept rules.
func TestABraceExpansionIsNotCarriedOut(t *testing.T) {
	cmds := []string{
		`echo {1..2000000000}`,
		`echo {a..z}{a..z}{a..z}{a..z}{a..z}{a..z}{a..z}{a..z}`,
		`echo ` + strings.Repeat(`{a,b}`, 40),
		`echo x{1..100000000}y`,
		`for i in 1 2; do echo "$i" {1..2000000000}; done`,
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	for _, cmd := range cmds {
		views := decodeShellCommand(cmd)
		if len(views) == 0 {
			t.Errorf("%q: no decoded view", cmd)
		}
		for _, v := range views {
			if len(v) > 4*len(cmd)+64 {
				t.Errorf("%q: a decoded view is %d bytes long", cmd, len(v))
			}
		}
	}
	// The older inline-script analysis expands words the same way (bash -c WORD).
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(`bash -c {1..2000000000}`), "")
	if err != nil {
		t.Fatal(err)
	}
	call := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if words, known := inlineShellWords(call.Args[2], nil); known || words != nil {
		t.Errorf("a word with a brace expansion was inlined: known=%v, %d words", known, len(words))
	}
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if elapsed > 2*time.Second {
		t.Errorf("decoding took %s", elapsed)
	}
	if grown := (after.TotalAlloc - before.TotalAlloc) >> 20; grown > 64 {
		t.Errorf("decoding allocated %d MiB", grown)
	}
}

// Leaving the braces alone costs no detection: quotes and escapes around them
// are still taken off, and the rules see the command with its braces as written.
func TestAWordWithBracesIsStillUnquoted(t *testing.T) {
	ic := &Interceptor{cached: []compiledRule{{
		InterceptRule: db.InterceptRule{ID: 1, Name: "rm -rf", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Action: "deny"},
		re:            regexp.MustCompile(`(?i)\brm\b.{0,40}-rf\b`),
	}}}
	for _, cmd := range []string{
		`r'm' -rf /tmp/{a,b}`,
		`r\m -r'f' /tmp/x{1..3}`,
		`{rm,-rf,/tmp/x}`,
		`find /tmp/x -name '*.log' -exec r'm' -rf {} \;`,
	} {
		dec, matched := ic.Match("Bash", []byte(`{"command":`+jsonQuote(cmd)+`}`))
		if !matched || dec.Action != "deny" {
			t.Errorf("%q: matched=%v action=%q, want the deny rule", cmd, matched, dec.Action)
		}
	}
	got := decodeShellCommand(`r'm' -rf /tmp/{a,b}`)
	if len(got) == 0 || got[0] != `rm -rf /tmp/{a,b}` {
		t.Errorf("decoded view: %q", got)
	}
	if got := decodeShellCommand(`find . -exec echo {} \;`); len(got) == 0 || got[0] != `find . -exec echo {} ;` {
		t.Errorf("a plain {} changed: %q", got)
	}
}
