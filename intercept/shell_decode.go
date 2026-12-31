package intercept

import (
	"encoding/json"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// decodeShellInputs extracts shell-decoded command views from Bash / shell_open
// JSON inputs using mvdan.cc/sh/v3. Unwrapping quotes, backslash escapes,
// ANSI-C $'...' strings, and clustered curl -XDELETE flags prevents trivial
// shell obfuscation (e.g. `r'm' -rf /`, `c\url ... | s\h`, `$'rm' -rf`) from
// evading regex or substring intercept rules.
func decodeShellInputs(toolName string, input []byte) []string {
	if toolName != "Bash" && toolName != "shell_open" {
		return nil
	}
	var payload struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &payload); err != nil || strings.TrimSpace(payload.Command) == "" {
		return nil
	}
	return decodeShellCommand(payload.Command)
}

func decodeShellCommand(cmd string) []string {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil || file == nil {
		return nil
	}

	var decoded []string
	var flatTokens []string
	cfg := &expand.Config{
		Env: expand.ListEnviron(),
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]string, 0, len(call.Args))
		for _, arg := range call.Args {
			w := decodeShellWord(cfg, arg)
			if w == "" {
				continue
			}
			// Split clustered short HTTP method flag (e.g. curl -XDELETE -> -X DELETE).
			if len(words) > 0 && isCurlCommand(words[0]) && len(w) > 2 && strings.HasPrefix(w, "-X") && !strings.HasPrefix(w, "-X=") {
				words = append(words, "-X", w[2:])
				continue
			}
			words = append(words, w)
		}
		if len(words) > 0 {
			line := strings.Join(words, " ")
			decoded = append(decoded, line)
			flatTokens = append(flatTokens, line)
		}
		return true
	})

	// Also synthesize a pipe-joined view when the original command uses pipes,
	// so `c\url https://x | s\h` matches pipe rules after unquoting.
	if len(flatTokens) > 1 && strings.Contains(cmd, "|") {
		decoded = append(decoded, strings.Join(flatTokens, " | "))
	}
	return decoded
}

func isCurlCommand(word string) bool {
	base := word
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	return strings.EqualFold(base, "curl")
}

func decodeShellWord(cfg *expand.Config, w *syntax.Word) string {
	if w == nil {
		return ""
	}
	// Static expansion only: never run command substitutions or touch host env.
	if !hasDynamicShellPart(w.Parts) {
		if fields, err := expand.Fields(cfg, w); err == nil && len(fields) == 1 {
			return fields[0]
		}
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(unescapeShellLit(p.Value))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func hasDynamicShellPart(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if hasDynamicShellPart(p.Parts) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func unescapeShellLit(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
