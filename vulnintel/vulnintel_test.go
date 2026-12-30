package vulnintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.4.49", "2.4.49", 0},
		{"2.4.49", "2.4.50", -1},
		{"2.4.9", "2.4.10", -1},
		{"2.10", "2.9", 1},
		{"1.0", "1.0.0", 0},
		{"1.0.1", "1.0", 1},
		{"v1.2.3", "1.2.3", 0},
		{"1.0.2k", "1.0.2", 1},
		{"1.0.2k", "1.0.2l", -1},
		{"1.1.1f", "1.1.1", 1},
		{"8.2p1", "8.2", 1},
		{"8.2p1", "8.3", -1},
		{"8.2p1", "8.2p2", -1},
		{"2.0.0-rc1", "2.0.0", -1},
		{"2.0.0-rc1", "2.0.0-rc2", -1},
		{"2.0.0-rc2", "2.0.0-beta3", 1},
		{"2.0.0-beta3", "2.0.0-alpha9", 1},
		{"2.0.0", "2.0.0-rc1", 1},
		{"1.0.1", "1.0.rc1", 1},
		{"007", "7", 0},
		{"10.0.19045", "10.0.19044", 1},
		{"99999999999999999999999", "99999999999999999999998", 1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := compareVersions(c.b, c.a); got != -c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestCoversRanges(t *testing.T) {
	const httpd = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
	cases := []struct {
		name    string
		m       cpeMatch
		version string
		covered bool
		known   bool
	}{
		{"exact", cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "2.4.49", true, true},
		{"exact other", cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "2.4.50", false, true},
		{"version with update", cpeMatch{Criteria: "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"}, "8.2p1", true, true},
		{"all versions", cpeMatch{Criteria: httpd}, "1.0", true, true},
		{"inside", cpeMatch{Criteria: httpd, VersionStartIncluding: "2.4.0", VersionEndExcluding: "2.4.52"}, "2.4.49", true, true},
		{"start included", cpeMatch{Criteria: httpd, VersionStartIncluding: "2.4.0", VersionEndExcluding: "2.4.52"}, "2.4.0", true, true},
		{"end excluded", cpeMatch{Criteria: httpd, VersionStartIncluding: "2.4.0", VersionEndExcluding: "2.4.52"}, "2.4.52", false, true},
		{"end included", cpeMatch{Criteria: httpd, VersionEndIncluding: "2.4.52"}, "2.4.52", true, true},
		{"start excluded", cpeMatch{Criteria: httpd, VersionStartExcluding: "2.4.0"}, "2.4.0", false, true},
		{"below", cpeMatch{Criteria: httpd, VersionStartIncluding: "2.4.0"}, "2.2.34", false, true},
		{"above", cpeMatch{Criteria: httpd, VersionEndExcluding: "2.4.52"}, "2.4.60", false, true},
		{"no version in criterion", cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*"}, "2.4.49", false, false},
		{"version cannot be ordered", cpeMatch{Criteria: httpd, VersionEndExcluding: "2.4.52"}, "unknown", false, false},
		{"short criterion", cpeMatch{Criteria: "cpe:2.3:a:apache"}, "2.4.49", false, false},
	}
	for _, c := range cases {
		covered, known := c.m.covers(c.version)
		if covered != c.covered || known != c.known {
			t.Errorf("%s: covers(%q) = %v, %v; want %v, %v", c.name, c.version, covered, known, c.covered, c.known)
		}
	}
}

func TestDescribe(t *testing.T) {
	cases := []struct {
		m    cpeMatch
		want string
	}{
		{cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "http_server 2.4.49"},
		{cpeMatch{Criteria: "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"}, "openssh 8.2 p1"},
		{cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", VersionStartIncluding: "2.4.0", VersionEndExcluding: "2.4.52"}, "http_server >= 2.4.0, < 2.4.52"},
		{cpeMatch{Criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}, "http_server (all versions)"},
		{cpeMatch{Criteria: `cpe:2.3:a:joomla:joomla\!:*:*:*:*:*:*:*:*`, VersionEndIncluding: "3.9.0"}, "joomla! <= 3.9.0"},
	}
	for _, c := range cases {
		if got := c.m.describe(); got != c.want {
			t.Errorf("describe(%s) = %q, want %q", c.m.Criteria, got, c.want)
		}
	}
}

func TestCPEFieldsKeepsEscapedColon(t *testing.T) {
	f := cpeFields(`cpe:2.3:a:vendor:pro\:duct:1.0`)
	if len(f) != 6 || f[4] != `pro\:duct` || f[5] != "1.0" {
		t.Fatalf("fields = %q", f)
	}
}

func TestLookupProduct(t *testing.T) {
	cases := map[string]string{
		"nginx":              "cpe:2.3:a:f5:nginx",
		"Apache":             "cpe:2.3:a:apache:http_server",
		"Apache httpd":       "cpe:2.3:a:apache:http_server",
		"apache_tomcat":      "cpe:2.3:a:apache:tomcat",
		"  OpenSSH ":         "cpe:2.3:a:openbsd:openssh",
		"Microsoft-IIS":      "cpe:2.3:a:microsoft:internet_information_services",
		"Joomla!":            `cpe:2.3:a:joomla:joomla\!`,
		"Pure-FTPd":          "cpe:2.3:a:pureftpd:pure-ftpd",
		"pure ftpd":          "cpe:2.3:a:pureftpd:pure-ftpd",
		"PAN-OS":             "cpe:2.3:o:paloaltonetworks:pan-os",
		"Linux  Kernel":      "cpe:2.3:o:linux:linux_kernel",
		"spring-boot":        "cpe:2.3:a:vmware:spring_boot",
		"Ruby on Rails":      "cpe:2.3:a:rubyonrails:rails",
		"Exchange Server":    "cpe:2.3:a:microsoft:exchange_server",
		"Apache HTTP Server": "cpe:2.3:a:apache:http_server",
	}
	for name, want := range cases {
		p, ok := LookupProduct(name)
		if !ok || p.CPE() != want {
			t.Errorf("LookupProduct(%q) = %q, %v; want %q", name, p.CPE(), ok, want)
		}
	}
	if _, ok := LookupProduct("no such product"); ok {
		t.Error("an unknown name was resolved")
	}
	if KnownProducts() < 100 {
		t.Errorf("the table has %d names", KnownProducts())
	}
}

// Every name in the table must be reachable through productKey, and every
// value must be a CPE prefix the query planner accepts.
func TestProductTableIsWellFormed(t *testing.T) {
	for name, p := range known {
		if productKey(name) != name {
			t.Errorf("table key %q is not in the form productKey gives (%q)", name, productKey(name))
		}
		if p.Part != "a" && p.Part != "o" && p.Part != "h" {
			t.Errorf("%q: part %q", name, p.Part)
		}
		if !reCPEField.MatchString(p.Vendor) || !reCPEField.MatchString(p.Product) {
			t.Errorf("%q: %q is not a CPE prefix", name, p.CPE())
		}
		if _, _, err := parseCPE(p.CPE()); err != nil {
			t.Errorf("%q: parseCPE(%q): %v", name, p.CPE(), err)
		}
	}
}

func TestParseTechnology(t *testing.T) {
	type want struct {
		name, version, cpe string
		packaged           bool
	}
	cases := []struct {
		text string
		want []want
	}{
		{"Apache/2.4.49 (Unix) OpenSSL/1.1.1f", []want{{"Apache", "2.4.49", "cpe:2.3:a:apache:http_server", false}, {"OpenSSL", "1.1.1f", "cpe:2.3:a:openssl:openssl", false}}},
		{"nginx/1.18.0 (Ubuntu)", []want{{"nginx", "1.18.0", "cpe:2.3:a:f5:nginx", true}}},
		{"OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", []want{{"OpenSSH", "8.2p1", "cpe:2.3:a:openbsd:openssh", true}}},
		{"SSH-2.0-OpenSSH_9.6", []want{{"OpenSSH", "9.6", "cpe:2.3:a:openbsd:openssh", false}}},
		{"Microsoft-IIS/10.0", []want{{"Microsoft IIS", "10.0", "cpe:2.3:a:microsoft:internet_information_services", false}}},
		{"Apache Tomcat 9.0.31", []want{{"Apache Tomcat", "9.0.31", "cpe:2.3:a:apache:tomcat", false}}},
		{"PHP/7.4.3", []want{{"PHP", "7.4.3", "cpe:2.3:a:php:php", false}}},
		{"WordPress 5.8.1", []want{{"WordPress", "5.8.1", "cpe:2.3:a:wordpress:wordpress", false}}},
		{"Jetty(9.4.31.v20200723)", []want{{"Jetty", "9.4.31.v20200723", "cpe:2.3:a:eclipse:jetty", false}}},
		{"nginx", []want{{"nginx", "", "cpe:2.3:a:f5:nginx", false}}},
		{"AcmeServer/3.1", []want{{"AcmeServer", "3.1", "", false}}},
		{"Apache/2.4.6 (CentOS) PHP/5.4.16", []want{{"Apache", "2.4.6", "cpe:2.3:a:apache:http_server", true}, {"PHP", "5.4.16", "cpe:2.3:a:php:php", true}}},
	}
	for _, c := range cases {
		got := ParseTechnology(c.text)
		if len(got) != len(c.want) {
			t.Errorf("%q: %d technologies, want %d: %+v", c.text, len(got), len(c.want), got)
			continue
		}
		for i, w := range c.want {
			g := got[i]
			cpe := ""
			if g.Known {
				cpe = g.Product.CPE()
			}
			if !strings.EqualFold(g.Name, w.name) || g.Version != w.version || cpe != w.cpe || g.Packaged != w.packaged {
				t.Errorf("%q[%d] = {%q %q %q packaged=%v}, want %+v", c.text, i, g.Name, g.Version, cpe, g.Packaged, w)
			}
		}
	}
	if got := ParseTechnology("   "); got != nil {
		t.Errorf("blank text gave %+v", got)
	}
	if got := ParseTechnology(strings.Repeat("a/1 ", 2000)); len(got) > 8 {
		t.Errorf("a long text gave %d technologies", len(got))
	}
}

func TestPlan(t *testing.T) {
	cases := []struct {
		name    string
		q       Query
		mode    string
		matched string
		params  string
		version string
	}{
		{"one cve", Query{CVEs: []string{" cve-2021-41773 "}}, ModeCVE, "CVE-2021-41773", "cveIds=CVE-2021-41773", ""},
		{"several cves", Query{CVEs: []string{"CVE-2021-41773", "CVE-2021-42013", "CVE-2021-41773"}}, ModeCVE, "CVE-2021-41773,CVE-2021-42013", "cveIds=CVE-2021-41773%2CCVE-2021-42013", ""},
		{"known product and version", Query{Product: "Apache", Version: "2.4.49"}, ModeProduct, "cpe:2.3:a:apache:http_server:2.4.49",
			"cpeName=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.49%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable&noRejected", "2.4.49"},
		{"known product", Query{Product: "nginx"}, ModeProduct, "cpe:2.3:a:f5:nginx", "virtualMatchString=cpe%3A2.3%3Aa%3Af5%3Anginx&noRejected", ""},
		{"known product, exploited only", Query{Product: "nginx", OnlyKEV: true}, ModeProduct, "cpe:2.3:a:f5:nginx", "virtualMatchString=cpe%3A2.3%3Aa%3Af5%3Anginx&noRejected&hasKev", ""},
		{"vendor and product", Query{Vendor: "Acme Corp", Product: "Widget Server", Version: "3.1"}, ModeProduct, "cpe:2.3:a:acme_corp:widget_server:3.1",
			"cpeName=cpe%3A2.3%3Aa%3Aacme_corp%3Awidget_server%3A3.1%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable&noRejected", "3.1"},
		{"cpe with version", Query{CPE: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, ModeProduct, "cpe:2.3:a:apache:http_server:2.4.49",
			"cpeName=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.49%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable&noRejected", "2.4.49"},
		{"cpe prefix", Query{CPE: "cpe:2.3:o:fortinet:fortios"}, ModeProduct, "cpe:2.3:o:fortinet:fortios", "virtualMatchString=cpe%3A2.3%3Ao%3Afortinet%3Afortios&noRejected", ""},
		{"cpe 2.2 uri", Query{CPE: "cpe:/a:openbsd:openssh:8.2", Version: ""}, ModeProduct, "cpe:2.3:a:openbsd:openssh:8.2",
			"cpeName=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A8.2%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable&noRejected", "8.2"},
		{"cpe with update", Query{CPE: "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"}, ModeProduct, "cpe:2.3:a:openbsd:openssh:8.2p1",
			"cpeName=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A8.2p1%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A%3A%2A&isVulnerable&noRejected", "8.2p1"},
		{"unknown product", Query{Product: "AcmeServer", Version: "3.1"}, ModeKeyword, "AcmeServer", "keywordSearch=AcmeServer&noRejected", "3.1"},
		{"keyword", Query{Keyword: "  spring4shell \n rce "}, ModeKeyword, "spring4shell rce", "keywordSearch=spring4shell+rce&noRejected", ""},
		{"version a cpe cannot carry", Query{Product: "nginx", Version: "1.18.0 (Ubuntu)"}, ModeProduct, "cpe:2.3:a:f5:nginx", "virtualMatchString=cpe%3A2.3%3Aa%3Af5%3Anginx&noRejected", ""},
	}
	for _, c := range cases {
		p, err := c.q.plan()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if p.mode != c.mode || p.matched != c.matched || p.params != c.params || p.version != c.version {
			t.Errorf("%s:\n got  %s %q %q version=%q\n want %s %q %q version=%q", c.name, p.mode, p.matched, p.params, p.version, c.mode, c.matched, c.params, c.version)
		}
	}
}

func TestPlanRefusesWhatItCannotSend(t *testing.T) {
	many := make([]string, MaxCVEs+1)
	for i := range many {
		many[i] = fmt.Sprintf("CVE-2024-%04d", 1000+i)
	}
	cases := map[string]Query{
		"nothing":            {},
		"version only":       {Version: "1.0"},
		"vendor only":        {Vendor: "apache"},
		"not a cve":          {CVEs: []string{"CVE-2021-41773; rm -rf /"}},
		"cve with a url":     {CVEs: []string{"CVE-2021-41773&apiKey=x"}},
		"too many cves":      {CVEs: many},
		"cpe without prefix": {CPE: "apache:http_server"},
		"cpe too short":      {CPE: "cpe:2.3:a:apache"},
		"cpe wildcard":       {CPE: "cpe:2.3:a:*:*"},
		"cpe bad part":       {CPE: "cpe:2.3:x:apache:http_server"},
		"cpe injection":      {CPE: "cpe:2.3:a:apache:http_server&cveId=x"},
		"vendor injection":   {Vendor: "apa/che", Product: "x"},
		"short keyword":      {Keyword: "ab"},
	}
	for name, q := range cases {
		_, err := q.plan()
		var qe *QueryError
		if !errors.As(err, &qe) {
			t.Errorf("%s: err = %v, want a QueryError", name, err)
		}
	}
}

// --- a stand-in for NVD and EPSS ---

type record struct {
	id        string
	published string
	summary   string
	score     float64
	severity  string
	kev       bool
	ssvc      string
	exploit   bool
	disputed  bool
	matches   []cpeMatch
}

func (r record) doc() map[string]any {
	published := r.published
	if published == "" {
		published = "2021-10-05T09:15:07.593"
	}
	cve := map[string]any{
		"id": r.id, "published": published, "vulnStatus": "Analyzed",
		"descriptions": []map[string]string{{"lang": "es", "value": "no"}, {"lang": "en", "value": r.summary}},
		"weaknesses":   []map[string]any{{"description": []map[string]string{{"lang": "en", "value": "CWE-22"}}}, {"description": []map[string]string{{"lang": "en", "value": "CWE-22"}}}},
		"references": []map[string]any{
			{"url": "https://example.org/advisory/" + r.id, "tags": []string{"Vendor Advisory"}},
			{"url": "javascript:alert(1)", "tags": []string{"Exploit"}},
		},
	}
	metrics := map[string]any{}
	if r.score > 0 {
		metrics["cvssMetricV2"] = []map[string]any{{"type": "Primary", "baseSeverity": "MEDIUM", "cvssData": map[string]any{"version": "2.0", "vectorString": "AV:N/AC:M/Au:N/C:P/I:N/A:N", "baseScore": 4.3}}}
		metrics["cvssMetricV31"] = []map[string]any{
			{"type": "Secondary", "cvssData": map[string]any{"version": "3.1", "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "baseScore": 1.0, "baseSeverity": "LOW"}},
			{"type": "Primary", "cvssData": map[string]any{"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": r.score, "baseSeverity": r.severity}},
		}
	}
	if r.ssvc != "" {
		metrics["ssvcV203"] = []map[string]any{{"ssvcData": map[string]any{"options": []map[string]string{{"exploitation": r.ssvc}, {"automatable": "yes"}}}}}
	}
	cve["metrics"] = metrics
	if r.kev {
		cve["cisaExploitAdd"] = "2021-11-03"
		cve["cisaVulnerabilityName"] = "Example Server Path Traversal Vulnerability"
	}
	if r.exploit {
		cve["references"] = append(cve["references"].([]map[string]any), map[string]any{"url": "https://example.org/exploit/" + r.id, "tags": []string{"Exploit", "Third Party Advisory"}})
	}
	if r.disputed {
		cve["cveTags"] = []map[string]any{{"sourceIdentifier": "x", "tags": []string{"disputed"}}}
	}
	if len(r.matches) > 0 {
		var ms []map[string]any
		for _, m := range r.matches {
			ms = append(ms, map[string]any{
				"vulnerable": true, "criteria": m.Criteria,
				"versionStartIncluding": m.VersionStartIncluding, "versionEndExcluding": m.VersionEndExcluding,
				"versionEndIncluding": m.VersionEndIncluding, "versionStartExcluding": m.VersionStartExcluding,
			})
		}
		cve["configurations"] = []map[string]any{{"nodes": []map[string]any{{"operator": "OR", "cpeMatch": ms}}}}
	}
	return map[string]any{"cve": cve}
}

func nvdBody(total int, recs ...record) string {
	vulns := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		vulns = append(vulns, r.doc())
	}
	b, _ := json.Marshal(map[string]any{"totalResults": total, "resultsPerPage": len(recs), "startIndex": 0, "vulnerabilities": vulns})
	return string(b)
}

type upstream struct {
	t   *testing.T
	mu  sync.Mutex
	nvd func(r *http.Request) (int, string)
	// epss answers the EPSS request; nil answers an empty list.
	epss     func(r *http.Request) (int, string)
	requests []*http.Request
	clock    time.Time
	sleeps   []time.Duration
	srv      *httptest.Server
}

func newUpstream(t *testing.T, nvd func(r *http.Request) (int, string)) (*upstream, *Client) {
	t.Helper()
	u := &upstream{t: t, nvd: nvd, clock: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.requests = append(u.requests, r.Clone(context.Background()))
		u.mu.Unlock()
		status, body := 200, `{"data":[]}`
		switch {
		case r.URL.Path == "/nvd":
			status, body = u.nvd(r)
		case u.epss != nil:
			status, body = u.epss(r)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(u.srv.Close)
	c := &Client{
		HTTP:    u.srv.Client(),
		NVDURL:  u.srv.URL + "/nvd",
		EPSSURL: u.srv.URL + "/epss",
		Now: func() time.Time {
			u.mu.Lock()
			defer u.mu.Unlock()
			return u.clock
		},
		Sleep: func(_ context.Context, d time.Duration) error {
			u.mu.Lock()
			defer u.mu.Unlock()
			u.sleeps = append(u.sleeps, d)
			u.clock = u.clock.Add(d)
			return nil
		},
	}
	return u, c
}

func (u *upstream) nvdRequests() []*http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []*http.Request
	for _, r := range u.requests {
		if r.URL.Path == "/nvd" {
			out = append(out, r)
		}
	}
	return out
}

func (u *upstream) advance(d time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.clock = u.clock.Add(d)
}

func ids(cves []CVE) string {
	var out []string
	for _, c := range cves {
		out = append(out, c.ID)
	}
	return strings.Join(out, " ")
}

func TestLookupByProductAndVersion(t *testing.T) {
	httpd := "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
	u, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(4,
			record{id: "CVE-2019-0001", published: "2019-01-01T00:00:00.000", summary: "An old and severe flaw.", score: 9.8, severity: "CRITICAL",
				matches: []cpeMatch{{Criteria: httpd, VersionEndExcluding: "2.4.52"}}},
			record{id: "CVE-2021-0002", summary: "A flaw with a public exploit.", score: 7.5, severity: "HIGH", exploit: true,
				matches: []cpeMatch{{Criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, {Criteria: "cpe:2.3:o:fedoraproject:fedora:34:*:*:*:*:*:*:*"}}},
			record{id: "CVE-2021-0003", summary: "A flaw   exploited\nin the wild.", score: 7.5, severity: "HIGH", kev: true, ssvc: "active",
				matches: []cpeMatch{{Criteria: httpd, VersionStartIncluding: "2.4.49", VersionEndIncluding: "2.4.49"}}},
			record{id: "CVE-2022-0004", published: "2022-03-01T00:00:00.000", summary: "A disputed report.", score: 9.8, severity: "CRITICAL", disputed: true},
		)
	})
	u.epss = func(r *http.Request) (int, string) {
		return 200, `{"status":"OK","data":[{"cve":"CVE-2021-0003","epss":"0.943580000","percentile":"0.999120000","date":"2026-01-01"},{"cve":"CVE-2021-0002","epss":"bad","percentile":"0.5"}]}`
	}
	c.APIKey = "  secret-key-value  "
	c.Header = func(r *http.Request) { r.Header.Set("User-Agent", "test-agent") }

	res, err := c.Lookup(context.Background(), Query{Product: "Apache httpd", Version: "2.4.49"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != ModeProduct || res.Matched != "cpe:2.3:a:apache:http_server:2.4.49" || res.Version != "2.4.49" || res.Total != 4 {
		t.Fatalf("result head = %+v", res)
	}
	// Exploited in the wild first, then a public exploit, then by score with
	// the disputed record behind its equal.
	if got, want := ids(res.CVEs), "CVE-2021-0003 CVE-2021-0002 CVE-2019-0001 CVE-2022-0004"; got != want {
		t.Fatalf("order = %s, want %s", got, want)
	}
	first := res.CVEs[0]
	if !first.KnownExploited || first.KEVAdded != "2021-11-03" || first.Exploitation != "active" {
		t.Errorf("exploitation fields: %+v", first)
	}
	if first.Summary != "A flaw exploited in the wild." {
		t.Errorf("summary = %q", first.Summary)
	}
	if first.Score != 7.5 || first.Severity != "HIGH" || first.CVSSVersion != "3.1" || first.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("the primary CVSS v3.1 metric was not chosen: %+v", first)
	}
	if first.Published != "2021-10-05" || strings.Join(first.CWE, ",") != "CWE-22" {
		t.Errorf("published %q cwe %v", first.Published, first.CWE)
	}
	if first.EPSS == nil || *first.EPSS != 0.94358 || first.EPSSPercentile == nil || *first.EPSSPercentile != 0.99912 {
		t.Errorf("epss = %v %v", first.EPSS, first.EPSSPercentile)
	}
	if first.Affects != "yes" || strings.Join(first.Affected, "; ") != "http_server >= 2.4.49, <= 2.4.49" {
		t.Errorf("affects %q %v", first.Affects, first.Affected)
	}
	second := res.CVEs[1]
	if second.EPSS != nil {
		t.Errorf("a score that is not a number was accepted: %v", *second.EPSS)
	}
	if len(second.ExploitRefs) != 1 || second.ExploitRefs[0] != "https://example.org/exploit/CVE-2021-0002" {
		t.Errorf("exploit references = %v", second.ExploitRefs)
	}
	if len(second.References) != 1 || second.References[0] != "https://example.org/advisory/CVE-2021-0002" {
		t.Errorf("references = %v", second.References)
	}
	// Only the criteria of the product asked about are listed.
	if strings.Join(second.Affected, "; ") != "http_server 2.4.49" {
		t.Errorf("affected = %v", second.Affected)
	}
	if !res.CVEs[3].Disputed {
		t.Error("the disputed tag was not read")
	}

	reqs := u.nvdRequests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests to NVD, want 1", len(reqs))
	}
	r := reqs[0]
	q := r.URL.Query()
	if q.Get("cpeName") != "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" || !q.Has("isVulnerable") || !q.Has("noRejected") || q.Get("resultsPerPage") != "200" || q.Get("startIndex") != "0" {
		t.Errorf("query = %s", r.URL.RawQuery)
	}
	if r.Header.Get("apiKey") != "secret-key-value" || r.Header.Get("User-Agent") != "test-agent" {
		t.Errorf("headers = %v", r.Header)
	}
	for _, sent := range u.requests {
		if strings.Contains(sent.URL.String(), "secret-key-value") {
			t.Errorf("the key is in a URL: %s", sent.URL)
		}
		if sent.URL.Path == "/epss" {
			if sent.Header.Get("apiKey") != "" {
				t.Error("the NVD key was sent to EPSS")
			}
			if got := sent.URL.Query().Get("cve"); got != "CVE-2021-0003,CVE-2021-0002,CVE-2019-0001,CVE-2022-0004" {
				t.Errorf("EPSS was asked for %q", got)
			}
		}
	}
}

func TestLookupByKeywordJudgesTheRanges(t *testing.T) {
	widget := "cpe:2.3:a:acme:acmeserver:*:*:*:*:*:*:*:*"
	_, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(4,
			record{id: "CVE-2023-0001", summary: "In range.", score: 5.0, severity: "MEDIUM", matches: []cpeMatch{{Criteria: widget, VersionEndExcluding: "3.2"}}},
			record{id: "CVE-2023-0002", summary: "Fixed earlier.", score: 9.0, severity: "CRITICAL", matches: []cpeMatch{{Criteria: widget, VersionEndExcluding: "3.0"}}},
			record{id: "CVE-2023-0003", summary: "Another product that mentions AcmeServer.", score: 8.0, severity: "HIGH", matches: []cpeMatch{{Criteria: "cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*"}}},
			record{id: "CVE-2023-0004", summary: "No configuration yet.", score: 6.0, severity: "MEDIUM"},
		)
	})
	res, err := c.Lookup(context.Background(), Query{Product: "AcmeServer", Version: "3.1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != ModeKeyword {
		t.Fatalf("mode = %s", res.Mode)
	}
	if got, want := ids(res.CVEs), "CVE-2023-0001 CVE-2023-0003 CVE-2023-0004"; got != want {
		t.Fatalf("candidates = %s, want %s", got, want)
	}
	want := map[string]string{"CVE-2023-0001": "yes", "CVE-2023-0003": "unknown", "CVE-2023-0004": "unknown"}
	for _, cve := range res.CVEs {
		if cve.Affects != want[cve.ID] {
			t.Errorf("%s affects = %q, want %q", cve.ID, cve.Affects, want[cve.ID])
		}
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "not in the built-in table") || !strings.Contains(notes, "do not include version 3.1: 1.") {
		t.Errorf("notes = %q", notes)
	}
}

func TestLookupByProductLeavesOutPlatformRecords(t *testing.T) {
	_, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(3,
			record{id: "CVE-2024-0001", summary: "A kernel flaw.", score: 7.8, severity: "HIGH",
				matches: []cpeMatch{{Criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", VersionEndExcluding: "6.6"}}},
			record{id: "CVE-2024-0002", summary: "A flaw in a product that runs on Linux.", score: 9.8, severity: "CRITICAL", kev: true,
				matches: []cpeMatch{{Criteria: "cpe:2.3:a:acme:player:*:*:*:*:*:*:*:*", VersionEndExcluding: "2.0"}}},
			record{id: "CVE-2024-0003", summary: "Not analysed yet.", score: 5.0, severity: "MEDIUM"},
		)
	})
	res, err := c.Lookup(context.Background(), Query{Product: "linux kernel"})
	if err != nil {
		t.Fatal(err)
	}
	// The record without any applicability statement stays: nothing says it
	// is about another product.
	if got, want := ids(res.CVEs), "CVE-2024-0001 CVE-2024-0003"; got != want {
		t.Errorf("candidates = %s, want %s", got, want)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "only as the platform another product runs on: 1.") {
		t.Errorf("notes = %q", res.Notes)
	}
}

func TestLookupReadsTheNewestPageOfALongList(t *testing.T) {
	page := func(from, n int) []record {
		out := make([]record, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, record{id: fmt.Sprintf("CVE-2020-%05d", from+i), published: fmt.Sprintf("20%02d-01-01T00:00:00.000", 10+(from+i)/100), summary: "x", score: 5, severity: "MEDIUM"})
		}
		return out
	}
	u, c := newUpstream(t, func(r *http.Request) (int, string) {
		q := r.URL.Query()
		switch {
		case q.Has("hasKev"):
			return 200, nvdBody(1, record{id: "CVE-2020-00007", summary: "old and exploited", score: 5, severity: "MEDIUM", kev: true})
		case q.Get("startIndex") == "0":
			return 200, nvdBody(900, page(0, 200)...)
		case q.Get("startIndex") == "700":
			return 200, nvdBody(900, page(700, 200)...)
		}
		return 500, "unexpected " + r.URL.RawQuery
	})
	res, err := c.Lookup(context.Background(), Query{Product: "linux kernel", Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 900 {
		t.Errorf("total = %d", res.Total)
	}
	// The exploited record from the old end of the list leads; the rest are
	// the newest.
	if got, want := ids(res.CVEs), "CVE-2020-00007 CVE-2020-00899 CVE-2020-00898"; got != want {
		t.Errorf("candidates = %s, want %s", got, want)
	}
	if reqs := u.nvdRequests(); len(reqs) != 3 {
		t.Errorf("%d requests, want 3", len(reqs))
	}
	notes := strings.Join(res.Notes, "\n")
	if !strings.Contains(notes, "NVD holds 900 records") || !strings.Contains(notes, "3 of 201 candidates are shown") {
		t.Errorf("notes = %q", notes)
	}
	// Without a key the requests are spaced by the public rate limit.
	if len(u.sleeps) != 2 || u.sleeps[0] != gapWithoutKey || u.sleeps[1] != gapWithoutKey {
		t.Errorf("sleeps = %v", u.sleeps)
	}
}

func TestLookupReadsTwoOverlappingPagesInFull(t *testing.T) {
	u, c := newUpstream(t, func(r *http.Request) (int, string) {
		start := r.URL.Query().Get("startIndex")
		recs := make([]record, 0, 200)
		from := 0
		if start == "50" {
			from = 50
		}
		for i := 0; i < 200; i++ {
			recs = append(recs, record{id: fmt.Sprintf("CVE-2020-%05d", from+i), summary: "x"})
		}
		return 200, nvdBody(250, recs...)
	})
	res, err := c.Lookup(context.Background(), Query{Keyword: "example flaw", Limit: MaxLimit + 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.CVEs) != MaxLimit {
		t.Errorf("%d records returned, want the cap of %d", len(res.CVEs), MaxLimit)
	}
	if reqs := u.nvdRequests(); len(reqs) != 2 {
		t.Errorf("%d requests, want 2 (everything was read, so no third for the exploited)", len(reqs))
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), fmt.Sprintf("%d of 250 candidates", MaxLimit)) {
		t.Errorf("notes = %q", res.Notes)
	}
}

func TestLookupIsCachedAndPaced(t *testing.T) {
	u, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(1, record{id: "CVE-2021-41773", summary: "x", score: 9.8, severity: "CRITICAL"})
	})
	c.APIKey = "k"
	ctx := context.Background()
	first, err := c.Lookup(ctx, Query{CVEs: []string{"CVE-2021-41773"}})
	if err != nil || first.Cached {
		t.Fatalf("first: %+v %v", first, err)
	}
	again, err := c.Lookup(ctx, Query{CVEs: []string{"cve-2021-41773"}})
	if err != nil || !again.Cached || ids(again.CVEs) != "CVE-2021-41773" {
		t.Fatalf("second: %+v %v", again, err)
	}
	again.CVEs[0].ID = "changed"
	if third, _ := c.Lookup(ctx, Query{CVEs: []string{"CVE-2021-41773"}}); third.CVEs[0].ID != "CVE-2021-41773" {
		t.Error("a caller could change the cached result")
	}
	if n := len(u.nvdRequests()); n != 1 {
		t.Fatalf("%d requests after three lookups of the same thing", n)
	}
	// Another query right away waits for the slot a key allows.
	if _, err := c.Lookup(ctx, Query{CVEs: []string{"CVE-2021-42013"}}); err != nil {
		t.Fatal(err)
	}
	if len(u.sleeps) != 1 || u.sleeps[0] != gapWithKey {
		t.Errorf("sleeps = %v, want one of %v", u.sleeps, gapWithKey)
	}
	// After the cache has aged out the first query is sent again.
	u.advance(cacheTTL + time.Minute)
	if r, _ := c.Lookup(ctx, Query{CVEs: []string{"CVE-2021-41773"}}); r.Cached {
		t.Error("an entry older than the cache lifetime was served")
	}
	if n := len(u.nvdRequests()); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
}

func TestConcurrentLookupsAreSpaced(t *testing.T) {
	u, c := newUpstream(t, func(r *http.Request) (int, string) { return 200, nvdBody(0) })
	// The clock stands still, so each request's wait is its distance from the
	// first one.
	c.Sleep = func(_ context.Context, d time.Duration) error {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.sleeps = append(u.sleeps, d)
		return nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = c.Lookup(context.Background(), Query{Keyword: fmt.Sprintf("query %d", i)})
		}(i)
	}
	wg.Wait()
	u.mu.Lock()
	defer u.mu.Unlock()
	// Five requests at once: the first goes now, the others one gap apart.
	if len(u.sleeps) != 4 {
		t.Fatalf("%d waits, want 4: %v", len(u.sleeps), u.sleeps)
	}
	seen := map[time.Duration]bool{}
	for _, d := range u.sleeps {
		seen[d] = true
	}
	for i := 1; i <= 4; i++ {
		if !seen[time.Duration(i)*gapWithoutKey] {
			t.Errorf("no request waited %v: %v", time.Duration(i)*gapWithoutKey, u.sleeps)
		}
	}
}

func TestLookupFailures(t *testing.T) {
	status, body := 200, ""
	u, c := newUpstream(t, func(r *http.Request) (int, string) { return status, body })
	ctx := context.Background()

	status, body = 403, "Request forbidden by administrative rules."
	if _, err := c.Lookup(ctx, Query{Keyword: "first one"}); err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("403: %v", err)
	}
	status, body = 503, "unavailable"
	if _, err := c.Lookup(ctx, Query{Keyword: "second one"}); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Errorf("503: %v", err)
	}
	status, body = 200, "<html>maintenance</html>"
	if _, err := c.Lookup(ctx, Query{Keyword: "third one"}); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Errorf("not JSON: %v", err)
	}
	// NVD answers 404 for a CPE name it does not hold: no candidates, no error.
	status, body = 404, ""
	res, err := c.Lookup(ctx, Query{Vendor: "acme", Product: "widget", Version: "1.0"})
	if err != nil || len(res.CVEs) != 0 || res.Total != 0 {
		t.Errorf("404: %+v %v", res, err)
	}
	// A failure is not cached.
	status, body = 200, nvdBody(1, record{id: "CVE-2024-0001", summary: "x"})
	if res, err := c.Lookup(ctx, Query{Keyword: "first one"}); err != nil || len(res.CVEs) != 1 || res.Cached {
		t.Errorf("after the failure: %+v %v", res, err)
	}
	// A query that cannot be sent costs no request.
	before := len(u.nvdRequests())
	if _, err := c.Lookup(ctx, Query{CVEs: []string{"not-a-cve"}}); err == nil {
		t.Error("a bad identifier was accepted")
	}
	if len(u.nvdRequests()) != before {
		t.Error("a request was sent for a query that cannot be sent")
	}
	if _, err := (&Client{}).Lookup(ctx, Query{Keyword: "abc"}); err == nil {
		t.Error("a client without HTTP did not fail")
	}
}

func TestEPSSFailureDoesNotFailTheLookup(t *testing.T) {
	u, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(1, record{id: "CVE-2021-41773", summary: "x", score: 9.8, severity: "CRITICAL"})
	})
	u.epss = func(r *http.Request) (int, string) { return 500, "boom" }
	res, err := c.Lookup(context.Background(), Query{CVEs: []string{"CVE-2021-41773"}})
	if err != nil || len(res.CVEs) != 1 || res.CVEs[0].EPSS != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "EPSS scores could not be read") {
		t.Errorf("notes = %q", res.Notes)
	}

	// Switched off: no request at all.
	u2, c2 := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(1, record{id: "CVE-2021-41773", summary: "x"})
	})
	c2.EPSSURL = "-"
	if _, err := c2.Lookup(context.Background(), Query{CVEs: []string{"CVE-2021-41773"}}); err != nil {
		t.Fatal(err)
	}
	for _, r := range u2.requests {
		if r.URL.Path != "/nvd" {
			t.Errorf("request to %s with EPSS off", r.URL.Path)
		}
	}
}

func TestLookupStopsWithItsContext(t *testing.T) {
	_, c := newUpstream(t, func(r *http.Request) (int, string) { return 200, nvdBody(0) })
	c.Sleep = nil // a real timer, which the context must cut short
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := c.Lookup(ctx, Query{Keyword: "first"}); err != nil {
		t.Fatal(err)
	}
	cancel()
	start := time.Now()
	if _, err := c.Lookup(ctx, Query{Keyword: "second"}); err == nil {
		t.Error("a cancelled lookup returned a result")
	}
	if time.Since(start) > 2*time.Second {
		t.Error("a cancelled lookup waited for its slot")
	}
}

func TestSummaryIsBoundedAndPlain(t *testing.T) {
	long := strings.Repeat("word ", 400) + "\x1b[31mred\x00"
	_, c := newUpstream(t, func(r *http.Request) (int, string) {
		return 200, nvdBody(1, record{id: "CVE-2024-0001", summary: long})
	})
	res, err := c.Lookup(context.Background(), Query{CVEs: []string{"CVE-2024-0001"}})
	if err != nil {
		t.Fatal(err)
	}
	s := res.CVEs[0].Summary
	if len([]rune(s)) > summaryRunes+3 || strings.ContainsAny(s, "\x1b\x00\n") {
		t.Errorf("summary has %d runes: %q", len([]rune(s)), s[len(s)-20:])
	}
}
