// Package skillcheck holds the rules a shipped skill follows and checks the
// skills directory against them.
//
// A skill is text an agent acts on. Nothing compiles it, so a playbook can
// name a tool that was renamed, show a claim the finding verifier rejects, or
// carry a fill-in field nobody filled in, and the first to find out is an
// agent in the middle of a task. The checks here run as tests and read the
// skills the way the server does at run time.
//
// Two levels. Every skill in the directory loads, has a name and a
// description, and its description fits the listing the Skill tool shows on
// every turn. A playbook (a directory named playbook-*, the curated set of
// docs/playbook-skills.md) follows more rules: see CheckPlaybook.
package skillcheck

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/verify"
	"github.com/Autumn-27/norma/skill"
)

const (
	// Dir is the skills directory relative to the repository root.
	Dir = "skills"
	// PlaybookPrefix marks a directory as one of the curated playbooks.
	PlaybookPrefix = "playbook-"

	// MaxDescription and MaxListing mirror the limits of the Skill tool in
	// norma/skill: a description longer than the first is cut in the listing,
	// and once the listing passes the second the remaining skills are shown
	// by name only, so an agent no longer knows when to use them.
	MaxDescription = 500
	MaxListing     = 8000

	// ListingReserve is how much of an agent's listing the default bindings
	// leave free for skills the operator adds, before a description is
	// dropped for the first time.
	ListingReserve = 1000

	// MaxPlaybookBytes bounds one playbook. A loaded skill stays in the
	// conversation as a message of its own and is put back after every
	// compaction, so its size is paid for on each turn that follows.
	MaxPlaybookBytes = 10 << 10

	// skillDirPlaceholder is the one placeholder the Skill tool renders itself.
	skillDirPlaceholder = "${SKILL_DIR}"
)

// Skill is one skill as the server loads it, with the file as it is on disk.
type Skill struct {
	// Dir is the directory name, which is what an agent's visibility is keyed by.
	Dir         string
	Name        string
	Description string
	Body        string
	Raw         string
}

// IsPlaybook reports whether the skill is one of the curated playbooks.
func (s Skill) IsPlaybook() bool { return strings.HasPrefix(s.Dir, PlaybookPrefix) }

// Problem is one rule a skill breaks.
type Problem struct {
	Skill string
	Text  string
}

func (p Problem) String() string { return p.Skill + ": " + p.Text }

// Load reads every skill directory under root/skills, in name order. A
// directory without a SKILL.md is not a skill and is left out, as at run time.
func Load(root string) ([]Skill, error) {
	base := filepath.Join(root, Dir)
	reg, err := skill.LoadDir(base)
	if err != nil {
		return nil, err
	}
	var out []Skill
	for _, sk := range reg.List() {
		dir := filepath.Base(sk.Dir)
		raw, err := os.ReadFile(filepath.Join(sk.Dir, "SKILL.md"))
		if err != nil {
			// LoadDir also accepts a bare .md file beside the directories; the
			// shipped set has none, and such a file has no directory to bind.
			return nil, fmt.Errorf("skill %q: %w", sk.Name, err)
		}
		out = append(out, Skill{Dir: dir, Name: sk.Name, Description: sk.Description, Body: sk.Instructions, Raw: string(raw)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out, nil
}

var skillDirName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// CheckSkill applies the rules every shipped skill follows.
func CheckSkill(s Skill) []Problem {
	var out []Problem
	add := func(format string, args ...any) {
		out = append(out, Problem{Skill: s.Dir, Text: fmt.Sprintf(format, args...)})
	}
	if !skillDirName.MatchString(s.Dir) || len(s.Dir) > 64 {
		add("the directory name must be 1 to 64 lowercase letters, digits and single hyphens")
	}
	if !strings.HasPrefix(s.Raw, "---\n") {
		add("SKILL.md must open with a frontmatter block (--- on the first line, line feeds only)")
	}
	if strings.TrimSpace(s.Name) == "" {
		add("the frontmatter has no name")
	}
	desc := strings.TrimSpace(s.Description)
	switch {
	case desc == "":
		// A broken frontmatter loads with empty fields, so this is also what a
		// YAML mistake looks like.
		add("the frontmatter has no description, or does not parse")
	case len(s.Description) > MaxDescription:
		add("the description is %d bytes; the Skill tool cuts it at %d", len(s.Description), MaxDescription)
	case strings.ContainsAny(s.Description, "\r\n"):
		add("the description must be one line")
	}
	if strings.TrimSpace(s.Body) == "" {
		add("the skill has no instructions")
	}
	return out
}

// Names is what a playbook may mention in running text by an identifier with
// an underscore: the tools an agent can hold, their parameters, and the
// verifier's classes and oracles. Everything else of that shape (a claim
// field, a reason code, a function of a database) is written as code.
type Names map[string]bool

// VerifierNames returns the classes and oracles of the finding verifier and
// the fields of a claim.
func VerifierNames() Names {
	out := Names{}
	for _, name := range verify.Classes() {
		out[name] = true
	}
	for _, name := range verify.BuiltOracles() {
		out[name] = true
	}
	AddSchemaNames(out, verify.Schema())
	return out
}

// AddSchemaNames adds the property names of a JSON schema and the values its
// properties are limited to (the checks of surface_check, the actions of
// jwt_token), nested ones included.
func AddSchemaNames(into Names, schema map[string]any) {
	switch values := schema["enum"].(type) {
	case []string:
		for _, v := range values {
			into[v] = true
		}
	case []any:
		for _, v := range values {
			if s, ok := v.(string); ok {
				into[s] = true
			}
		}
	}
	if items, ok := schema["items"].(map[string]any); ok {
		AddSchemaNames(into, items)
	}
	props, _ := schema["properties"].(map[string]any)
	for name, sub := range props {
		into[name] = true
		if m, ok := sub.(map[string]any); ok {
			AddSchemaNames(into, m)
		}
	}
}

var (
	// A fill-in field of a prompt template: {target}, {recon_json}. Not the
	// inside of a doubled brace, which template engines and GraphQL use, and
	// not a claim placeholder, which starts with a dollar sign.
	fillInField = regexp.MustCompile(`(?:^|[^${])\{([a-z][a-z0-9_]{1,40})\}(?:[^}]|$)`)
	dollarBrace = regexp.MustCompile(`\$\{[A-Za-z0-9_]*\}`)
	inlineCode  = regexp.MustCompile("`[^`\n]*`")
	underscored = regexp.MustCompile(`[A-Za-z0-9_]+`)
	identifier  = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$`)
)

// block is one fenced code block of a Markdown text.
type block struct {
	lang string
	text string
	line int
}

// split separates Markdown into its fenced code blocks and the rest. Prose
// keeps its line structure: a line of a code block becomes an empty line.
func split(markdown string) (prose string, blocks []block, unclosed bool) {
	var b strings.Builder
	var cur *block
	for i, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if cur == nil {
				cur = &block{lang: strings.TrimSpace(strings.TrimPrefix(trimmed, "```")), line: i + 1}
			} else {
				blocks = append(blocks, *cur)
				cur = nil
			}
			b.WriteByte('\n')
			continue
		}
		if cur != nil {
			cur.text += line + "\n"
			b.WriteByte('\n')
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), blocks, cur != nil
}

// Claims returns the claims a skill shows in its json code blocks, each
// validated the way report_finding validates one. A block that is not a claim
// (no class and no oracle) is skipped.
func Claims(s Skill) ([]verify.Claim, []Problem) {
	var claims []verify.Claim
	var out []Problem
	add := func(format string, args ...any) {
		out = append(out, Problem{Skill: s.Dir, Text: fmt.Sprintf(format, args...)})
	}
	_, blocks, unclosed := split(s.Raw)
	if unclosed {
		add("a code block is not closed")
	}
	for _, blk := range blocks {
		if blk.lang != "json" {
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(blk.text), &obj); err != nil {
			add("line %d: the json block does not parse: %v", blk.line, err)
			continue
		}
		_, hasClass := obj["class"]
		_, hasOracle := obj["oracle"]
		if !hasClass && !hasOracle {
			continue
		}
		claim, err := verify.ParseClaim(json.RawMessage(blk.text))
		if err == nil {
			err = claim.Validate()
		}
		if err != nil {
			add("line %d: the verifier rejects this claim: %v", blk.line, err)
			continue
		}
		claims = append(claims, claim)
	}
	return claims, out
}

// CheckPlaybook applies the rules of the curated playbooks:
//
//   - the frontmatter name is the directory name, so the name an agent passes
//     to the Skill tool is the name the operator sees;
//   - printable ASCII and line feeds only;
//   - no fill-in field left from a prompt template, and no placeholder other
//     than the verifier's;
//   - it ends in proof: at least one claim, and every claim it shows is one
//     the verifier accepts;
//   - an identifier with an underscore in running text is in known, so a tool
//     that was renamed or removed does not stay in a playbook;
//   - it stays under MaxPlaybookBytes.
func CheckPlaybook(s Skill, known Names) []Problem {
	var out []Problem
	add := func(format string, args ...any) {
		out = append(out, Problem{Skill: s.Dir, Text: fmt.Sprintf(format, args...)})
	}
	if s.Name != s.Dir {
		add("the frontmatter name %q must equal the directory name", s.Name)
	}
	if len(s.Raw) > MaxPlaybookBytes {
		add("the file is %d bytes; a playbook stays under %d", len(s.Raw), MaxPlaybookBytes)
	}
	for i, line := range strings.Split(s.Raw, "\n") {
		for _, r := range line {
			if r < 0x20 || r > 0x7e {
				add("line %d: character %U; a playbook is printable ASCII", i+1, r)
				break
			}
		}
		for _, m := range fillInField.FindAllStringSubmatch(line, -1) {
			add("line %d: {%s} looks like a fill-in field of a prompt template", i+1, m[1])
		}
	}

	allowed := map[string]bool{skillDirPlaceholder: true}
	for _, p := range verify.Placeholders() {
		allowed[p] = true
	}
	seen := map[string]bool{}
	for _, p := range dollarBrace.FindAllString(s.Raw, -1) {
		if !allowed[p] && !seen[p] {
			seen[p] = true
			add("%s is not a placeholder of the verifier; a claim that holds it is rejected", p)
		}
	}

	claims, problems := Claims(s)
	out = append(out, problems...)
	if len(claims) == 0 && len(problems) == 0 {
		add("a playbook ends in proof: show at least one claim in a json code block")
	}

	// Running text: the description, and the body without code.
	prose, _, _ := split(s.Body)
	prose = s.Description + "\n" + inlineCode.ReplaceAllString(prose, " ")
	unknown := map[string]bool{}
	for _, word := range underscored.FindAllString(prose, -1) {
		if identifier.MatchString(word) && !known[word] && !unknown[word] {
			unknown[word] = true
			add("%s is not a tool, a parameter, a class or an oracle this build has; write it as code if it is something else", word)
		}
	}
	return out
}

// Listing returns the size of the listing the Skill tool shows for these
// skills, counted the way norma/skill builds it.
func Listing(skills []Skill) int {
	n := 0
	for _, s := range skills {
		desc := s.Description
		if len(desc) > MaxDescription {
			desc = desc[:MaxDescription]
		}
		n += len("\n- ") + len(s.Name) + len(": ") + len(desc)
	}
	return n
}
