package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

type fakeVulnLookup struct {
	on      bool
	queries []vulnintel.Query
	fail    map[int]error // by call number, from 0
}

func (f *fakeVulnLookup) Enabled() bool { return f.on }

func (f *fakeVulnLookup) Lookup(_ context.Context, q vulnintel.Query) (vulnintel.Result, error) {
	n := len(f.queries)
	f.queries = append(f.queries, q)
	if err := f.fail[n]; err != nil {
		return vulnintel.Result{}, err
	}
	matched := q.CPE + q.Product + q.Keyword + strings.Join(q.CVEs, ",")
	return vulnintel.Result{Mode: vulnintel.ModeProduct, Matched: matched, Version: q.Version, Total: 1,
		CVEs: []vulnintel.CVE{{ID: "CVE-2021-41773", Summary: "x", Score: 9.8, Severity: "CRITICAL", KnownExploited: true, Affects: "yes"}}}, nil
}

func withVulnLookup(t *testing.T, f *fakeVulnLookup) {
	t.Helper()
	prev := CVELookup
	if f == nil {
		CVELookup = nil
	} else {
		CVELookup = f
	}
	t.Cleanup(func() { CVELookup = prev })
}

func TestCVEQueries(t *testing.T) {
	t.Run("a banner becomes one lookup for each product", func(t *testing.T) {
		qs, notes, err := cveQueries("Apache/2.4.49 (Unix) OpenSSL/1.1.1f", "", "", "", "", "", "")
		if err != nil || len(qs) != 2 {
			t.Fatalf("%+v %v", qs, err)
		}
		if qs[0].CPE != "cpe:2.3:a:apache:http_server" || qs[0].Version != "2.4.49" || qs[1].CPE != "cpe:2.3:a:openssl:openssl" || qs[1].Version != "1.1.1f" {
			t.Errorf("queries = %+v", qs)
		}
		if len(notes) != 0 {
			t.Errorf("notes = %v", notes)
		}
	})
	t.Run("a packaged banner is said to be one", func(t *testing.T) {
		qs, notes, err := cveQueries("OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "", "", "", "", "", "")
		if err != nil || len(qs) != 1 || qs[0].Version != "8.2p1" {
			t.Fatalf("%+v %v", qs, err)
		}
		if len(notes) != 1 || !strings.Contains(notes[0], "distribution's package") {
			t.Errorf("notes = %v", notes)
		}
	})
	t.Run("an unknown product is searched by name", func(t *testing.T) {
		qs, _, err := cveQueries("AcmeServer/3.1", "", "", "", "", "", "")
		if err != nil || len(qs) != 1 || qs[0].Product != "AcmeServer" || qs[0].CPE != "" || qs[0].Version != "3.1" {
			t.Fatalf("%+v %v", qs, err)
		}
	})
	t.Run("a long banner is cut to three products", func(t *testing.T) {
		qs, notes, err := cveQueries("Apache/2.4.49 OpenSSL/1.1.1f PHP/7.4.3 mod_perl/2.0.11 Perl/5.30", "", "", "", "", "", "")
		if err != nil || len(qs) != cveLookupMaxTechnologies {
			t.Fatalf("%d queries, %v", len(qs), err)
		}
		if len(notes) == 0 || !strings.Contains(notes[0], "Only the first 3 products") {
			t.Errorf("notes = %v", notes)
		}
	})
	t.Run("cve wins over everything else", func(t *testing.T) {
		qs, _, err := cveQueries("nginx/1.18.0", "nginx", "", "1.18.0", "CVE-2021-41773, CVE-2021-42013;CVE-2024-0001", "", "x")
		if err != nil || len(qs) != 1 || strings.Join(qs[0].CVEs, " ") != "CVE-2021-41773 CVE-2021-42013 CVE-2024-0001" {
			t.Fatalf("%+v %v", qs, err)
		}
	})
	t.Run("product and version", func(t *testing.T) {
		qs, _, err := cveQueries("", "http_server", "apache", "2.4.49", "", "", "")
		if err != nil || len(qs) != 1 || qs[0].Product != "http_server" || qs[0].Vendor != "apache" || qs[0].Version != "2.4.49" {
			t.Fatalf("%+v %v", qs, err)
		}
	})
	t.Run("nothing given", func(t *testing.T) {
		if _, _, err := cveQueries("", "", "apache", "2.4.49", "", "", ""); err == nil {
			t.Error("a vendor and a version alone were accepted")
		}
	})
}

func TestScopeTermIn(t *testing.T) {
	scope := []db.TaskScope{
		{Kind: "root_domain", Domain: "target.example.com"},
		{Kind: "cidr", Net: "10.20.0.0/16"},
		{Kind: "ip", Net: "192.0.2.7/32"},
		{Kind: "company", CompanyName: "Initech Holdings"},
		{Kind: "keyword", Value: "initech"},
		{Kind: "keyword", Value: "abc"}, // too short to be told from an ordinary word
	}
	cases := []struct {
		name string
		q    vulnintel.Query
		want string
	}{
		{"a product and a version", vulnintel.Query{Product: "nginx", Version: "1.18.0"}, ""},
		{"a cpe", vulnintel.Query{CPE: "cpe:2.3:a:apache:http_server", Version: "2.4.49"}, ""},
		{"a domain in the keyword", vulnintel.Query{Keyword: "nginx on app.TARGET.example.com"}, "target.example.com"},
		{"a domain in the product", vulnintel.Query{Product: "target.example.com portal"}, "target.example.com"},
		{"a domain in the version", vulnintel.Query{Product: "nginx", Version: "target.example.com"}, "target.example.com"},
		{"an address in a scoped network", vulnintel.Query{Keyword: "ssh at 10.20.30.40"}, "10.20.30.40"},
		{"the scoped address", vulnintel.Query{Product: "vsftpd 192.0.2.7"}, "192.0.2.7"},
		{"an address outside the scope", vulnintel.Query{Keyword: "example 198.51.100.9 router"}, ""},
		{"a version of four numbers that is also a scoped address", vulnintel.Query{Product: "chrome", Version: "10.20.1.2"}, ""},
		{"the company in the keyword", vulnintel.Query{Keyword: "Initech Holdings intranet portal"}, "initech holdings"},
		{"the scope keyword as a word", vulnintel.Query{Keyword: "custom INITECH billing app"}, "initech"},
		{"the scope keyword inside another word", vulnintel.Query{Keyword: "reinitechnology gateway"}, ""},
		{"a short scope keyword is not searched for", vulnintel.Query{Keyword: "abc server"}, ""},
		{"a dictionary name is not searched for names", vulnintel.Query{Vendor: "initech", Product: "tps_reports"}, ""},
	}
	for _, c := range cases {
		if got := scopeTermIn(c.q, scope); got != c.want {
			t.Errorf("%s: scopeTermIn = %q, want %q", c.name, got, c.want)
		}
	}
	if got := scopeTermIn(vulnintel.Query{Keyword: "target.example.com"}, nil); got != "" {
		t.Errorf("a query without a scope was refused for %q", got)
	}
}

func TestContainsWord(t *testing.T) {
	cases := []struct {
		text, word string
		want       bool
	}{
		{"acme", "acme", true},
		{"the acme portal", "acme", true},
		{"acme-portal", "acme", true},
		{"(acme)", "acme", true},
		{"acmeportal", "acme", false},
		{"myacme", "acme", false},
		{"acme2", "acme", false},
		{"myacme and acme", "acme", true},
		{"", "acme", false},
	}
	for _, c := range cases {
		if got := containsWord(c.text, c.word); got != c.want {
			t.Errorf("containsWord(%q, %q) = %v", c.text, c.word, got)
		}
	}
}

func toolNames(tools []actool.CoreTool) string {
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name())
	}
	return strings.Join(names, " ")
}

func TestCVELookupToolIsOfferedOnlyWhenSwitchedOn(t *testing.T) {
	ts := &ToolSet{}
	tools := []actool.CoreTool{ts.decoyCheck(), ts.cveLookup()}

	withVulnLookup(t, nil)
	if got := toolNames(cveLookupTools(tools)); got != "decoy_check" {
		t.Errorf("without a lookup: %s", got)
	}
	withVulnLookup(t, &fakeVulnLookup{on: false})
	if got := toolNames(cveLookupTools(tools)); got != "decoy_check" {
		t.Errorf("switched off: %s", got)
	}
	// A call that was already on its way when the switch went off is refused.
	if text := callToolText(t, ts.cveLookup(), map[string]any{"product": "nginx"}); !strings.Contains(text, "switched off") {
		t.Errorf("a call with the lookup off: %s", text)
	}
	withVulnLookup(t, &fakeVulnLookup{on: true})
	if got := toolNames(cveLookupTools(tools)); got != "decoy_check cve_lookup" {
		t.Errorf("switched on: %s", got)
	}
	// The filter never adds the tool to an agent that is not bound to it.
	if got := toolNames(cveLookupTools(tools[:1])); got != "decoy_check" {
		t.Errorf("an unbound agent got: %s", got)
	}
}

func TestCVELookupToolIsInTheDefaultSets(t *testing.T) {
	ts := &ToolSet{}
	if !strings.Contains(" "+toolNames(ts.WorkerTools())+" ", " cve_lookup ") {
		t.Error("the worker does not have cve_lookup")
	}
	if !strings.Contains(" "+toolNames(ts.MainAgentTools())+" ", " cve_lookup ") {
		t.Error("the main agent does not have cve_lookup")
	}
	if strings.Contains(" "+toolNames(ts.PlannerTools())+" ", " cve_lookup ") {
		t.Error("the planner has cve_lookup")
	}
}

func TestCVELookupToolRuns(t *testing.T) {
	fake := &fakeVulnLookup{on: true}
	withVulnLookup(t, fake)
	ts := &ToolSet{}

	out := decodeToolJSON(t, callToolText(t, ts.cveLookup(), map[string]any{
		"technology": "Apache/2.4.49 (Unix) OpenSSL/1.1.1f", "only_known_exploited": true, "limit": 5,
	}))
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %v", out)
	}
	if len(fake.queries) != 2 || !fake.queries[0].OnlyKEV || fake.queries[0].Limit != 5 || fake.queries[1].Limit != 5 {
		t.Errorf("queries = %+v", fake.queries)
	}
	first, _ := results[0].(map[string]any)
	cves, _ := first["cves"].([]any)
	if first["matched"] != "cpe:2.3:a:apache:http_server" || len(cves) != 1 {
		t.Errorf("first result = %v", first)
	}
	if reading, _ := out["reading"].(string); !strings.Contains(reading, "not findings") {
		t.Errorf("reading = %q", reading)
	}

	if text := callToolText(t, ts.cveLookup(), map[string]any{"version": "1.0"}); !strings.Contains(text, "give technology") {
		t.Errorf("no subject: %s", text)
	}
}

func TestCVELookupToolReportsFailures(t *testing.T) {
	ts := &ToolSet{}

	// The first lookup fails: the call fails with the reason.
	withVulnLookup(t, &fakeVulnLookup{on: true, fail: map[int]error{0: errors.New("NVD answered HTTP 503")}})
	if text := callToolText(t, ts.cveLookup(), map[string]any{"product": "nginx"}); !strings.Contains(text, "HTTP 503") {
		t.Errorf("failure: %s", text)
	}

	// A later lookup of a banner fails: what was answered is kept.
	fake := &fakeVulnLookup{on: true, fail: map[int]error{1: errors.New("NVD refused the request")}}
	withVulnLookup(t, fake)
	out := decodeToolJSON(t, callToolText(t, ts.cveLookup(), map[string]any{"technology": "Apache/2.4.49 OpenSSL/1.1.1f PHP/7.4.3"}))
	if results, _ := out["results"].([]any); len(results) != 1 {
		t.Errorf("results = %v", out["results"])
	}
	if notes, _ := out["notes"].([]any); len(notes) != 1 || !strings.Contains(notes[0].(string), "A later lookup failed") {
		t.Errorf("notes = %v", out["notes"])
	}
	if len(fake.queries) != 2 {
		t.Errorf("%d lookups were made after the failure, want it to stop at 2", len(fake.queries))
	}
}
