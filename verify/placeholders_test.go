package verify

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Placeholders is what text for agents is checked against. It must list every
// placeholder constant the package declares, so the constants are read from
// the source: one added to an oracle and left out of the list fails here.
func TestPlaceholdersListsEveryDeclaredPlaceholder(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	declared := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, ident := range vs.Names {
					if !strings.HasPrefix(ident.Name, "placeholder") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("%s: %s is not a string literal", name, ident.Name)
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					declared[value] = ident.Name
				}
			}
		}
	}
	if len(declared) < 12 {
		t.Fatalf("read %d placeholder constants from the source; the reading is broken", len(declared))
	}

	listed := Placeholders()
	if !sort.StringsAreSorted(listed) {
		t.Fatalf("Placeholders is not sorted: %v", listed)
	}
	seen := map[string]bool{}
	for _, p := range listed {
		if seen[p] {
			t.Errorf("%s is listed twice", p)
		}
		seen[p] = true
		if _, ok := declared[p]; !ok {
			t.Errorf("%s is listed and no constant declares it", p)
		}
		if got := placeholdersIn(p); len(got) != 1 || got[0] != p {
			t.Errorf("%s is not what the claim check reads as one placeholder: %v", p, got)
		}
	}
	for value, name := range declared {
		if !seen[value] {
			t.Errorf("%s (%s) is declared and missing from Placeholders", value, name)
		}
	}

	// The caller gets its own slice.
	listed[0] = "changed"
	if Placeholders()[0] == "changed" {
		t.Fatal("Placeholders hands out shared storage")
	}
}

// A name in braces after a dollar sign that is not in the list is refused in a
// template and in the text to replace: the rule the playbooks state for shell
// variables.
func TestAClaimWithAnotherNameInBracesIsRejected(t *testing.T) {
	claim := func(find, template string) Claim {
		return Claim{Class: "command_injection", Oracle: OracleComputedMarker, ProofTrafficID: "t1", Inject: &Inject{Find: find, Template: template}}
	}
	good := claim("1337*7331", "${A}*${B}")
	if err := good.Validate(); err != nil {
		t.Fatalf("a claim with the oracle's own placeholders: %v", err)
	}
	for _, c := range []Claim{
		claim("1337*7331", ";echo${IFS}$((${A}*${B}))"),
		claim("cat${IFS}x", "${A}*${B}"),
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("find %q, template %q: a name in braces that is not a placeholder was accepted", c.Inject.Find, c.Inject.Template)
		}
	}
	// The same variable without braces is ordinary text.
	if err := claim("1337*7331", ";echo$IFS$((${A}*${B}))").Validate(); err != nil {
		t.Fatalf("a shell variable without braces: %v", err)
	}
}
