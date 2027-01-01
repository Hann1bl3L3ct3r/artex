package skillcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/verify"
	"github.com/Autumn-27/norma/skill"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the package directory")
		}
		dir = parent
	}
}

// knownNames is what this build offers an agent: the tools of every built-in
// agent, the traffic and callback tools the server adds, their parameters,
// and the verifier's vocabulary. It is read from the code that defines them,
// so a tool that is renamed here drops out of the set.
func knownNames(t *testing.T) Names {
	t.Helper()
	known := VerifierNames()
	seeds := agent.BuiltinToolSeeds()
	if len(seeds) == 0 {
		t.Fatal("no built-in tools")
	}
	for _, seed := range seeds {
		known[seed.Key] = true
		AddSchemaNames(known, seed.Schema)
	}
	// The constructors only build closures, so a store that was never opened
	// is enough to read names and schemas.
	for _, tool := range (&traffic.Traffic{}).Tools() {
		known[tool.Name()] = true
		AddSchemaNames(known, tool.InputSchema())
	}
	for _, tool := range (&oast.OAST{}).Tools() {
		known[tool.Name()] = true
		AddSchemaNames(known, tool.InputSchema())
	}
	for _, name := range []string{"report_finding", "submit_proof", "surface_check", "traffic_search", "oast_token", "diff_identity"} {
		if !known[name] {
			t.Fatalf("%s is missing from the known names; the set is not being read from the tools", name)
		}
	}
	return known
}

func shipped(t *testing.T) []Skill {
	t.Helper()
	skills, err := Load(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) == 0 {
		t.Fatal("no skills found")
	}
	return skills
}

func report(t *testing.T, problems []Problem) {
	t.Helper()
	for _, p := range problems {
		t.Error(p.String())
	}
}

// The repository-wide rule: every shipped skill loads and can be listed, and
// every playbook follows the rules of CheckPlaybook.
func TestShippedSkillsFollowTheRules(t *testing.T) {
	known := knownNames(t)
	playbooks := 0
	for _, s := range shipped(t) {
		report(t, CheckSkill(s))
		if s.IsPlaybook() {
			playbooks++
			report(t, CheckPlaybook(s, known))
		}
	}
	if playbooks == 0 {
		t.Fatal("no playbook found; the prefix or the directory changed")
	}
}

// A class the verifier can prove has a playbook that names it, and an oracle
// that is built has a claim an agent can copy the shape of. Adding either to
// the verifier without telling the agents how to use it fails here.
func TestPlaybooksCoverWhatTheVerifierProves(t *testing.T) {
	named := map[string]bool{}
	shown := map[string]bool{}
	for _, s := range shipped(t) {
		if !s.IsPlaybook() {
			continue
		}
		for _, class := range verify.Classes() {
			if strings.Contains(s.Raw, "`"+class+"`") {
				named[class] = true
			}
		}
		claims, _ := Claims(s)
		for _, c := range claims {
			shown[c.Oracle] = true
			// A claim's own class counts as named even where the text around it
			// does not repeat it.
			named[c.Class] = true
		}
	}
	for _, class := range verify.Classes() {
		if !named[class] {
			t.Errorf("no playbook names the class %s", class)
		}
	}
	for _, oracle := range verify.BuiltOracles() {
		if !shown[oracle] {
			t.Errorf("no playbook shows a claim for the oracle %s", oracle)
		}
	}
}

// What the database binds by default is what the directory holds, and what an
// agent is shown for it fits the Skill tool's listing with room to spare.
func TestDefaultBindingsMatchTheSkillsOnDisk(t *testing.T) {
	root := repoRoot(t)
	byDir := map[string]Skill{}
	for _, s := range shipped(t) {
		byDir[s.Dir] = s
	}
	bindings := db.BuiltinSkillVisibility()
	perAgent := map[string][]Skill{}
	for name, agents := range bindings {
		s, ok := byDir[name]
		if !ok {
			t.Errorf("%s is bound by default but %s/%s/SKILL.md does not exist", name, Dir, name)
			continue
		}
		for _, key := range agents {
			perAgent[key] = append(perAgent[key], s)
		}
	}
	for dir, s := range byDir {
		if !s.IsPlaybook() {
			continue
		}
		got := append([]string(nil), bindings[dir]...)
		sort.Strings(got)
		if strings.Join(got, ",") != "pentest,worker" {
			t.Errorf("playbook %s is bound to %v; the playbooks go to pentest and worker", dir, got)
		}
	}

	all, err := skill.LoadDir(filepath.Join(root, Dir))
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "Available skills:"
	for key, skills := range perAgent {
		sort.Slice(skills, func(i, j int) bool { return skills[i].Dir < skills[j].Dir })
		// Part of the listing is left for skills the operator adds.
		if n := Listing(skills); n > MaxListing-ListingReserve {
			t.Errorf("agent %s: the default skills take %d bytes of the listing; keep them under %d", key, n, MaxListing-ListingReserve)
		}
		// The count above mirrors norma; this is the listing itself.
		reg := skill.NewRegistry()
		for _, s := range skills {
			sk, ok := all.Get(s.Name)
			if !ok {
				t.Fatalf("skill %s did not load", s.Name)
			}
			reg.Add(sk)
		}
		prompt := reg.Tool().Prompt()
		if !strings.HasPrefix(prompt, prefix) {
			t.Fatalf("the Skill tool's prompt changed its form: %.60q", prompt)
		}
		if got, want := len(prompt)-len(prefix), Listing(skills); got != want {
			t.Errorf("agent %s: the listing is %d bytes, Listing counts %d", key, got, want)
		}
		for _, line := range strings.Split(strings.TrimPrefix(prompt, prefix), "\n") {
			if line == "" {
				continue
			}
			if !strings.Contains(line, ": ") || strings.HasSuffix(line, "\u2026") {
				t.Errorf("agent %s: a skill is listed without its whole description: %q", key, line)
			}
		}
	}
	if len(perAgent["worker"]) < 2 {
		t.Fatalf("the worker sees %d skills by default", len(perAgent["worker"]))
	}
}

const goodPlaybook = "---\nname: playbook-sample\ndescription: Test a sample flaw and prove it with a computed_marker claim.\n---\n\n" +
	"# Sample\n\nFind the request with traffic_search and pass its ID as `proof_traffic_id`.\n\n" +
	"Templates use `{{1337*7331}}`, `${1337*7331}` and `$IFS`; GraphQL uses `{zq7x1:__schema{types{name}}}`.\n\n" +
	"```json\n{\"note\": \"not a claim\"}\n```\n\n" +
	"```bash\ncurl \"$URL\" --data 'run_anything=1'\n```\n\n" +
	"```json\n{\n  \"class\": \"ssti\",\n  \"oracle\": \"computed_marker\",\n  \"proof_traffic_id\": \"ID\",\n" +
	"  \"inject\": {\"find\": \"1337*7331\", \"template\": \"${A}*${B}\"}\n}\n```\n"

// parsed turns the text of a SKILL.md into a Skill the way Load does.
func parsed(t *testing.T, dir, text string) Skill {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, Dir, dir)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	skills, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 1 {
		t.Fatalf("loaded %d skills", len(skills))
	}
	return skills[0]
}

func texts(problems []Problem) string {
	var out []string
	for _, p := range problems {
		out = append(out, p.String())
	}
	return strings.Join(out, "\n")
}

func TestCheckPlaybook(t *testing.T) {
	known := VerifierNames()
	known["traffic_search"] = true

	good := parsed(t, "playbook-sample", goodPlaybook)
	if problems := append(CheckSkill(good), CheckPlaybook(good, known)...); len(problems) != 0 {
		t.Fatalf("a playbook that follows the rules:\n%s", texts(problems))
	}
	claims, _ := Claims(good)
	if len(claims) != 1 || claims[0].Class != "ssti" {
		t.Fatalf("claims = %+v", claims)
	}

	cases := []struct {
		name    string
		dir     string
		change  func(string) string
		problem string
	}{
		{"another name", "playbook-other", nil, "must equal the directory name"},
		{"a fill-in field", "", func(s string) string { return strings.Replace(s, "# Sample", "# Sample for {target}", 1) }, "{target} looks like a fill-in field"},
		{"a fill-in field in a code block", "", func(s string) string { return strings.Replace(s, "curl \"$URL\"", "curl {recon_json}", 1) }, "{recon_json} looks like a fill-in field"},
		{"a shell variable in braces", "", func(s string) string { return strings.Replace(s, "`$IFS`", "`${IFS}`", 1) }, "${IFS} is not a placeholder of the verifier"},
		{"a character outside ASCII", "", func(s string) string { return strings.Replace(s, "Find the request", "Find the request \u2014", 1) }, "a playbook is printable ASCII"},
		{"a tab", "", func(s string) string { return strings.Replace(s, "Find the request", "Find\tthe request", 1) }, "a playbook is printable ASCII"},
		{"a tool that does not exist", "", func(s string) string { return strings.Replace(s, "with traffic_search", "with find_traffic", 1) }, "find_traffic is not a tool"},
		{"an oracle that cannot prove the class", "", func(s string) string {
			return strings.Replace(s, "\"class\": \"ssti\"", "\"class\": \"xss_reflected\"", 1)
		}, "the verifier rejects this claim"},
		{"a claim without its factors", "", func(s string) string { return strings.Replace(s, "${A}*${B}", "7*7", 1) }, "the verifier rejects this claim"},
		{"a misspelt field", "", func(s string) string { return strings.Replace(s, "\"proof_traffic_id\"", "\"traffic_id\"", 1) }, "the verifier rejects this claim"},
		{"json that does not parse", "", func(s string) string {
			return strings.Replace(s, "\"oracle\": \"computed_marker\",", "\"oracle\": \"computed_marker\"", 1)
		}, "the json block does not parse"},
		{"no claim", "", func(s string) string { return s[:strings.LastIndex(s, "```json")] }, "a playbook ends in proof"},
		{"a block left open", "", func(s string) string { return strings.TrimSuffix(s, "```\n") }, "a code block is not closed"},
		{"too long", "", func(s string) string {
			return s + strings.Repeat("More text about the sample.\n", MaxPlaybookBytes/28+1)
		}, "a playbook stays under"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, text := "playbook-sample", goodPlaybook
			if tc.dir != "" {
				dir = tc.dir
			}
			if tc.change != nil {
				text = tc.change(goodPlaybook)
				if text == goodPlaybook {
					t.Fatal("the case did not change the text")
				}
			}
			got := texts(CheckPlaybook(parsed(t, dir, text), known))
			if !strings.Contains(got, tc.problem) {
				t.Fatalf("want a problem with %q, got:\n%s", tc.problem, got)
			}
		})
	}
}

func TestCheckSkill(t *testing.T) {
	head := func(name, desc string) string {
		return fmt.Sprintf("---\nname: %s\ndescription: %s\n---\n\nDo the thing.\n", name, desc)
	}
	cases := []struct {
		name    string
		dir     string
		text    string
		problem string
	}{
		{"good", "sample", head("sample", "Use it for the thing."), ""},
		{"a long description", "sample", head("sample", strings.Repeat("word ", 110)), "the Skill tool cuts it at 500"},
		{"a description on several lines", "sample", "---\nname: sample\ndescription: |\n  one\n  two\n---\n\nDo the thing.\n", "the description must be one line"},
		{"no description", "sample", "---\nname: sample\n---\n\nDo the thing.\n", "has no description"},
		// A colon followed by a space ends a plain YAML value; the block then
		// fails to parse and the skill loads with nothing in it.
		{"frontmatter that does not parse", "sample", head("sample", "Use it for this: the thing: here."), "has no description, or does not parse"},
		{"no frontmatter", "sample", "Do the thing.\n", "must open with a frontmatter block"},
		{"no instructions", "sample", "---\nname: sample\ndescription: Use it.\n---\n", "has no instructions"},
		{"a directory name the server refuses", "Sample_One", head("sample", "Use it for the thing."), "the directory name must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := texts(CheckSkill(parsed(t, tc.dir, tc.text)))
			if tc.problem == "" {
				if got != "" {
					t.Fatalf("problems for a good skill:\n%s", got)
				}
				return
			}
			if !strings.Contains(got, tc.problem) {
				t.Fatalf("want a problem with %q, got:\n%s", tc.problem, got)
			}
		})
	}
}

func TestLoadLeavesOutWhatIsNotASkill(t *testing.T) {
	root := t.TempDir()
	for rel, text := range map[string]string{
		"skills/b-skill/SKILL.md":  "---\nname: b-skill\ndescription: Second.\n---\n\nB.\n",
		"skills/a-skill/SKILL.md":  "---\nname: a-skill\ndescription: First.\n---\n\nA.\n",
		"skills/a-skill/notes.md":  "not a skill",
		"skills/no-skill/other.md": "no SKILL.md here",
	} {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	skills, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(skills) != 2 || skills[0].Dir != "a-skill" || skills[1].Dir != "b-skill" || skills[0].Description != "First." || skills[1].Body != "B." {
		t.Fatalf("skills = %+v", skills)
	}
	if _, err := Load(filepath.Join(root, "absent")); err == nil {
		t.Fatal("a missing skills directory must be an error, not an empty set")
	}
}

func TestSchemaNamesIncludeNestedPropertiesAndEnumValues(t *testing.T) {
	names := Names{}
	AddSchemaNames(names, map[string]any{
		"properties": map[string]any{
			"check_kind": map[string]any{"type": "string", "enum": []string{"open_redirect"}},
			"mode_kind":  map[string]any{"type": "string", "enum": []any{"dry_run", 3}},
			"traffic_refs": map[string]any{"type": "array", "items": map[string]any{
				"properties": map[string]any{"traffic_id": map[string]any{"type": "string"}},
			}},
			"inject_part": map[string]any{"properties": map[string]any{"find_text": map[string]any{"type": "string"}}},
		},
	})
	for _, want := range []string{"check_kind", "open_redirect", "mode_kind", "dry_run", "traffic_refs", "traffic_id", "inject_part", "find_text"} {
		if !names[want] {
			t.Errorf("%s is missing from %v", want, names)
		}
	}
	verifier := VerifierNames()
	for _, want := range []string{"sqli", "computed_marker", "proof_traffic_id", "true_template", "replay_safe"} {
		if !verifier[want] {
			t.Errorf("%s is missing from the verifier's names", want)
		}
	}
}
