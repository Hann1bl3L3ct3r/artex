// Package vulnintel turns a product and a version into the vulnerabilities
// published for it.
//
// It asks the National Vulnerability Database for the CVE records of a
// product, of one version of it, or of a list of CVE identifiers, and orders
// what comes back by what a tester needs first: is it exploited in the wild,
// is there a public exploit, how severe is it, does it apply to the version
// that was seen. The exploit-prediction score of FIRST's EPSS is added to the
// records that are returned.
//
// A result is a list of candidates. A version that falls inside a published
// range says the product may be vulnerable; it does not say the target is:
// a distribution may have patched it without changing the version, and the
// vulnerable feature may be switched off.
//
// The package has no server dependencies. The caller supplies the HTTP
// client, which decides the egress path, and the API key.
package vulnintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// DefaultNVDURL is the CVE API of the National Vulnerability Database.
	DefaultNVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// DefaultEPSSURL is FIRST's EPSS API.
	DefaultEPSSURL = "https://api.first.org/data/v1/epss"

	// NVD allows 5 requests in a rolling 30 seconds without a key and 50 with
	// one, and asks clients to pause between requests either way.
	gapWithoutKey = 6500 * time.Millisecond
	gapWithKey    = 700 * time.Millisecond

	pageSize       = 200
	maxBody        = 24 << 20
	requestTimeout = 45 * time.Second
	cacheTTL       = 12 * time.Hour
	cacheMax       = 512

	// DefaultLimit and MaxLimit bound the records one lookup returns.
	DefaultLimit = 10
	MaxLimit     = 50
	// MaxCVEs bounds the identifiers one lookup may name.
	MaxCVEs = 20

	summaryRunes = 400
)

// Lookup modes.
const (
	ModeCVE     = "cve"
	ModeProduct = "product"
	ModeKeyword = "keyword"
)

// Query is one lookup. Exactly one of three things is asked: named CVEs, a
// product (by CPE, by vendor and product, or by a name the table knows), or
// words to search the descriptions for.
type Query struct {
	CVEs    []string
	CPE     string // a CPE 2.3 name or its first fields: cpe:2.3:a:apache:http_server[:2.4.49]
	Vendor  string
	Product string
	Version string
	Keyword string
	OnlyKEV bool // only records in CISA's catalogue of known exploited vulnerabilities
	Limit   int
}

// CVE is one record, reduced to what a tester reads.
type CVE struct {
	ID          string   `json:"id"`
	Published   string   `json:"published,omitempty"`
	Status      string   `json:"status,omitempty"`
	Summary     string   `json:"summary"`
	Score       float64  `json:"cvss_score,omitempty"`
	Severity    string   `json:"cvss_severity,omitempty"`
	Vector      string   `json:"cvss_vector,omitempty"`
	CVSSVersion string   `json:"cvss_version,omitempty"`
	CWE         []string `json:"cwe,omitempty"`
	// KnownExploited: the record is in CISA's catalogue of vulnerabilities
	// exploited in the wild.
	KnownExploited bool   `json:"known_exploited,omitempty"`
	KEVAdded       string `json:"kev_added,omitempty"`
	KEVName        string `json:"kev_name,omitempty"`
	// Exploitation is CISA's assessment when NVD carries one: "active", "poc"
	// or "none".
	Exploitation string `json:"exploitation,omitempty"`
	// EPSS is the estimated probability of exploitation in the next 30 days,
	// and EPSSPercentile where that puts the record among all CVEs.
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	ExploitRefs    []string `json:"exploit_references,omitempty"`
	References     []string `json:"references,omitempty"`
	// Affects says whether the published ranges include the version asked
	// about: "yes", "no" or "unknown". Empty when no version was given.
	Affects  string   `json:"affects_version,omitempty"`
	Affected []string `json:"affected,omitempty"`
	Disputed bool     `json:"disputed,omitempty"`

	published time.Time
	// platformOnly: the record has applicability statements and none of them
	// names the product asked about as vulnerable.
	platformOnly bool
}

// Result is the outcome of one lookup.
type Result struct {
	Mode    string   `json:"mode"`
	Matched string   `json:"matched"` // what NVD was asked for
	Version string   `json:"version,omitempty"`
	Total   int      `json:"total"` // records NVD holds for the query
	CVEs    []CVE    `json:"cves"`
	Notes   []string `json:"notes,omitempty"`
	Cached  bool     `json:"cached,omitempty"`
}

// QueryError is a query the package cannot send. Its text tells the caller
// what to change.
type QueryError struct{ msg string }

func (e *QueryError) Error() string { return e.msg }

func queryErr(format string, args ...any) error {
	return &QueryError{msg: fmt.Sprintf(format, args...)}
}

// Client asks NVD and EPSS. The zero value is not usable; fill HTTP.
type Client struct {
	HTTP    *http.Client
	APIKey  string // NVD API key; optional
	NVDURL  string // DefaultNVDURL when empty
	EPSSURL string // DefaultEPSSURL when empty; "-" switches EPSS off
	// Header, when set, is applied to every request before it is sent, for
	// example to set the User-Agent.
	Header func(*http.Request)

	Now   func() time.Time                                 // time.Now when nil
	Sleep func(ctx context.Context, d time.Duration) error // a real timer when nil

	mu    sync.Mutex
	next  time.Time
	cache map[string]cacheEntry
}

type cacheEntry struct {
	at     time.Time
	result Result
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// pace waits for this client's next request slot at NVD.
func (c *Client) pace(ctx context.Context) error {
	gap := gapWithoutKey
	if strings.TrimSpace(c.APIKey) != "" {
		gap = gapWithKey
	}
	c.mu.Lock()
	now := c.now()
	slot := c.next
	if slot.Before(now) {
		slot = now
	}
	c.next = slot.Add(gap)
	c.mu.Unlock()
	if wait := slot.Sub(now); wait > 0 {
		return c.sleep(ctx, wait)
	}
	return ctx.Err()
}

func (c *Client) cached(key string) (Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[key]
	if !ok || c.now().Sub(e.at) > cacheTTL {
		return Result{}, false
	}
	out := e.result
	out.CVEs = append([]CVE(nil), e.result.CVEs...)
	out.Notes = append([]string(nil), e.result.Notes...)
	out.Cached = true
	return out, true
}

func (c *Client) store(key string, r Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = map[string]cacheEntry{}
	}
	if len(c.cache) >= cacheMax {
		oldest, at := "", time.Time{}
		for k, e := range c.cache {
			if oldest == "" || e.at.Before(at) {
				oldest, at = k, e.at
			}
		}
		delete(c.cache, oldest)
	}
	c.cache[key] = cacheEntry{at: c.now(), result: r}
}

var (
	reCVE      = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	reCPEField = regexp.MustCompile(`^(?:[A-Za-z0-9._-]|\\[!-/:-@\[-` + "`" + `{-~])+$`)
	reVersion  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// plan is a query resolved to what is sent.
type plan struct {
	mode    string
	matched string
	product Product // set in ModeProduct
	version string  // a version to judge the ranges by; "" when none
	params  string  // the query string without paging
	notes   []string
}

func cleanWords(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// parseCPE reads the product and the version out of a CPE 2.3 name, a prefix
// of one, or a CPE 2.2 URI (cpe:/a:vendor:product:version).
func parseCPE(raw string) (Product, string, error) {
	raw = strings.TrimSpace(raw)
	var f []string
	switch {
	case strings.HasPrefix(raw, "cpe:2.3:"):
		f = cpeFields(strings.TrimPrefix(raw, "cpe:2.3:"))
	case strings.HasPrefix(raw, "cpe:/"):
		f = strings.Split(strings.TrimPrefix(raw, "cpe:/"), ":")
	default:
		return Product{}, "", queryErr("cpe must start with cpe:2.3: (for example cpe:2.3:a:apache:http_server:2.4.49)")
	}
	if len(f) < 3 {
		return Product{}, "", queryErr("cpe must name a part, a vendor and a product: cpe:2.3:a:vendor:product")
	}
	p := Product{Part: strings.ToLower(f[0]), Vendor: strings.ToLower(f[1]), Product: strings.ToLower(f[2])}
	if p.Part != "a" && p.Part != "o" && p.Part != "h" {
		return Product{}, "", queryErr("the part of a cpe is a (application), o (operating system) or h (hardware)")
	}
	if !reCPEField.MatchString(p.Vendor) || !reCPEField.MatchString(p.Product) || p.Vendor == "*" || p.Product == "*" {
		return Product{}, "", queryErr("the vendor and the product of the cpe must be named; a wildcard is not accepted")
	}
	version := ""
	if len(f) > 3 && f[3] != "*" && f[3] != "-" {
		version = f[3]
		if len(f) > 4 && f[4] != "*" && f[4] != "-" && f[4] != "" {
			version += f[4]
		}
	}
	return p, version, nil
}

func (q Query) plan() (plan, error) {
	var p plan
	version := strings.TrimSpace(q.Version)
	switch {
	case len(q.CVEs) > 0:
		seen := map[string]bool{}
		var ids []string
		for _, raw := range q.CVEs {
			id := strings.ToUpper(strings.TrimSpace(raw))
			if id == "" || seen[id] {
				continue
			}
			if !reCVE.MatchString(id) {
				return p, queryErr("%q is not a CVE identifier (CVE-2021-41773)", cleanWords(raw, 40))
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) > MaxCVEs {
			return p, queryErr("at most %d CVE identifiers per lookup", MaxCVEs)
		}
		p.mode, p.matched = ModeCVE, strings.Join(ids, ",")
		p.params = "cveIds=" + url.QueryEscape(p.matched)
		return p, nil

	case strings.TrimSpace(q.CPE) != "":
		prod, cpeVersion, err := parseCPE(q.CPE)
		if err != nil {
			return p, err
		}
		p.product = prod
		if version == "" {
			version = cpeVersion
		}

	case strings.TrimSpace(q.Vendor) != "" && strings.TrimSpace(q.Product) != "":
		prod := Product{Part: "a", Vendor: strings.ToLower(strings.TrimSpace(q.Vendor)), Product: strings.ToLower(strings.TrimSpace(q.Product))}
		prod.Vendor = strings.ReplaceAll(prod.Vendor, " ", "_")
		prod.Product = strings.ReplaceAll(prod.Product, " ", "_")
		if !reCPEField.MatchString(prod.Vendor) || !reCPEField.MatchString(prod.Product) {
			return p, queryErr("vendor and product must be written as in the CPE dictionary: lower case, words joined by an underscore (apache, http_server)")
		}
		p.product = prod

	case strings.TrimSpace(q.Product) != "":
		if prod, ok := LookupProduct(q.Product); ok {
			p.product = prod
			break
		}
		// A product the table does not know: its name is searched for in the
		// descriptions, and the ranges of what comes back are judged here.
		words := cleanWords(q.Product+" "+q.Keyword, 120)
		p.mode, p.matched = ModeKeyword, words
		p.params = "keywordSearch=" + url.QueryEscape(words) + "&noRejected"
		p.notes = append(p.notes, "The product is not in the built-in table, so its name was searched for in the descriptions. For an exact match give vendor and product as the CPE dictionary writes them, or a cpe.")
		if version != "" && comparableVersion(version) {
			p.version = version
		}
		if q.OnlyKEV {
			p.params += "&hasKev"
		}
		return p, nil

	case strings.TrimSpace(q.Keyword) != "":
		words := cleanWords(q.Keyword, 120)
		if len(words) < 3 {
			return p, queryErr("keyword must have at least three characters")
		}
		p.mode, p.matched = ModeKeyword, words
		p.params = "keywordSearch=" + url.QueryEscape(words) + "&noRejected"
		if q.OnlyKEV {
			p.params += "&hasKev"
		}
		return p, nil

	default:
		return p, queryErr("give cve, or product (with version when known), or vendor and product, or cpe, or keyword")
	}

	// A product by its CPE name.
	p.mode = ModeProduct
	name := p.product.CPE()
	if version != "" && !reVersion.MatchString(version) {
		p.notes = append(p.notes, "The version has characters a CPE name cannot carry, so every version of the product was asked for.")
		version = ""
	}
	if version != "" {
		// NVD compares the name with the ranges of each record itself.
		p.version = version
		p.matched = name + ":" + version
		p.params = "cpeName=" + url.QueryEscape(name+":"+version+":*:*:*:*:*:*:*") + "&isVulnerable&noRejected"
	} else {
		p.matched = name
		p.params = "virtualMatchString=" + url.QueryEscape(name) + "&noRejected"
	}
	if q.OnlyKEV {
		p.params += "&hasKev"
	}
	return p, nil
}

// Lookup runs one query. A query that cannot be sent is a *QueryError; any
// other error is a failure to get an answer.
func (c *Client) Lookup(ctx context.Context, q Query) (Result, error) {
	if c == nil || c.HTTP == nil {
		return Result{}, errors.New("vulnintel: no HTTP client")
	}
	p, err := q.plan()
	if err != nil {
		return Result{}, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	key := p.params + "|" + p.version + "|" + strconv.Itoa(limit)
	if r, ok := c.cached(key); ok {
		return r, nil
	}

	records, total, err := c.fetch(ctx, p, q.OnlyKEV)
	if err != nil {
		return Result{}, err
	}
	out := Result{Mode: p.mode, Matched: p.matched, Version: p.version, Total: total, Notes: p.notes}
	if total > len(records) {
		out.Notes = append(out.Notes, fmt.Sprintf("NVD holds %d records for this query; %d were examined: the newest, and those in CISA's catalogue of exploited vulnerabilities. Name a version to narrow it.", total, len(records)))
	}

	cves := make([]CVE, 0, len(records))
	elsewhere, platform := 0, 0
	for i := range records {
		cve := records[i].reduce(p)
		if cve.Affects == "no" {
			elsewhere++
			continue
		}
		// A match on the product's name alone also returns the records of
		// other products that run on it. With a version NVD leaves them out.
		if p.mode == ModeProduct && p.version == "" && cve.platformOnly {
			platform++
			continue
		}
		cves = append(cves, cve)
	}
	if platform > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Records left out because they name the product only as the platform another product runs on: %d.", platform))
	}
	if elsewhere > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("Records left out because their ranges for the product do not include version %s: %d.", p.version, elsewhere))
	}
	rank(cves)
	if len(cves) > limit {
		out.Notes = append(out.Notes, fmt.Sprintf("%d of %d candidates are shown, the ones to look at first. Raise limit (up to %d) for more.", limit, len(cves), MaxLimit))
		cves = cves[:limit]
	}
	if err := c.addEPSS(ctx, cves); err != nil {
		out.Notes = append(out.Notes, "EPSS scores could not be read: "+err.Error())
	}
	out.CVEs = cves
	c.store(key, out)
	return out, nil
}

// fetch reads the records of a plan: the first page, and when NVD holds more
// than one page, the newest page and the records in the KEV catalogue.
func (c *Client) fetch(ctx context.Context, p plan, onlyKEV bool) ([]nvdCVE, int, error) {
	first, err := c.page(ctx, p.params, 0)
	if err != nil {
		return nil, 0, err
	}
	total := first.TotalResults
	seen := map[string]bool{}
	var out []nvdCVE
	add := func(doc nvdResponse) {
		for _, v := range doc.Vulnerabilities {
			if v.CVE.ID != "" && !seen[v.CVE.ID] {
				seen[v.CVE.ID] = true
				out = append(out, v.CVE)
			}
		}
	}
	if total <= len(first.Vulnerabilities) || p.mode == ModeCVE {
		add(first)
		return out, total, nil
	}
	// NVD returns records oldest first. The newest page is the one a tester
	// wants; the first one was needed to learn the total.
	start := total - pageSize
	if start < len(first.Vulnerabilities) {
		// The two pages overlap: together they are everything.
		add(first)
	}
	last, err := c.page(ctx, p.params, start)
	if err != nil {
		return nil, 0, err
	}
	add(last)
	if !onlyKEV && total > len(out) {
		if kev, kerr := c.page(ctx, p.params+"&hasKev", 0); kerr == nil {
			add(kev)
		}
	}
	return out, total, nil
}

func (c *Client) page(ctx context.Context, params string, start int) (nvdResponse, error) {
	var doc nvdResponse
	base := c.NVDURL
	if base == "" {
		base = DefaultNVDURL
	}
	if start < 0 {
		start = 0
	}
	endpoint := fmt.Sprintf("%s?%s&resultsPerPage=%d&startIndex=%d", base, params, pageSize, start)
	if err := c.pace(ctx); err != nil {
		return doc, err
	}
	body, status, err := c.get(ctx, endpoint, true)
	if err != nil {
		return doc, fmt.Errorf("NVD request failed: %w", err)
	}
	switch {
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
		return doc, fmt.Errorf("NVD refused the request (HTTP %d): the rate limit was reached. Wait half a minute; an NVD API key in the server settings raises the limit tenfold", status)
	case status == http.StatusNotFound:
		// NVD answers 404 for a cpeName it cannot parse or does not hold.
		return doc, nil
	case status < 200 || status >= 300:
		return doc, fmt.Errorf("NVD answered HTTP %d", status)
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return doc, errors.New("NVD did not answer with JSON")
	}
	return doc, nil
}

func (c *Client) get(ctx context.Context, endpoint string, withKey bool) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if c.Header != nil {
		c.Header(req)
	}
	if key := strings.TrimSpace(c.APIKey); withKey && key != "" {
		req.Header.Set("apiKey", key)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// The error of net/http quotes the URL, which is fine here: it holds
		// the query and never the key, which travels in a header.
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxBody {
		return nil, resp.StatusCode, fmt.Errorf("the answer is larger than %d MiB", maxBody>>20)
	}
	return body, resp.StatusCode, nil
}

// --- NVD records ---

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdText struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // where CVSS v2 keeps it
}

type nvdCVE struct {
	ID         string `json:"id"`
	Published  string `json:"published"`
	VulnStatus string `json:"vulnStatus"`
	KEVAdded   string `json:"cisaExploitAdd"`
	KEVName    string `json:"cisaVulnerabilityName"`
	CVETags    []struct {
		Tags []string `json:"tags"`
	} `json:"cveTags"`
	Descriptions []nvdText `json:"descriptions"`
	Metrics      struct {
		V40  []nvdMetric `json:"cvssMetricV40"`
		V31  []nvdMetric `json:"cvssMetricV31"`
		V30  []nvdMetric `json:"cvssMetricV30"`
		V2   []nvdMetric `json:"cvssMetricV2"`
		SSVC []struct {
			Data struct {
				Options []map[string]string `json:"options"`
			} `json:"ssvcData"`
		} `json:"ssvcV203"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []nvdText `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

// metric picks the score a report quotes: CVSS v3.1 where there is one, and
// of several the primary source's.
func (c *nvdCVE) metric() (nvdMetric, bool) {
	for _, set := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
		if len(set) == 0 {
			continue
		}
		for _, m := range set {
			if strings.EqualFold(m.Type, "Primary") {
				return m, true
			}
		}
		return set[0], true
	}
	return nvdMetric{}, false
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

func plainText(s string, runes int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if r := []rune(s); len(r) > runes {
		s = string(r[:runes]) + "..."
	}
	return s
}

func plainURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > 300 || strings.ContainsAny(raw, " \t\r\n\"<>") {
		return ""
	}
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return ""
	}
	return raw
}

// reduce turns a record into what is returned, judged against the plan's
// product and version.
func (c *nvdCVE) reduce(p plan) CVE {
	out := CVE{ID: c.ID, Status: c.VulnStatus}
	if t, err := time.Parse("2006-01-02T15:04:05", strings.SplitN(c.Published, ".", 2)[0]); err == nil {
		out.published = t
		out.Published = t.Format("2006-01-02")
	}
	for _, d := range c.Descriptions {
		if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
			out.Summary = plainText(d.Value, summaryRunes)
			break
		}
	}
	if m, ok := c.metric(); ok {
		out.Score, out.Vector, out.CVSSVersion = m.CVSSData.BaseScore, m.CVSSData.VectorString, m.CVSSData.Version
		out.Severity = strings.ToUpper(m.CVSSData.BaseSeverity)
		if out.Severity == "" {
			out.Severity = strings.ToUpper(m.BaseSeverity)
		}
	}
	seenCWE := map[string]bool{}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !seenCWE[d.Value] && len(out.CWE) < 4 {
				seenCWE[d.Value] = true
				out.CWE = append(out.CWE, d.Value)
			}
		}
	}
	if c.KEVAdded != "" {
		out.KnownExploited, out.KEVAdded, out.KEVName = true, c.KEVAdded, plainText(c.KEVName, 120)
	}
	for _, s := range c.Metrics.SSVC {
		for _, opt := range s.Data.Options {
			if v := strings.ToLower(opt["exploitation"]); v == "active" || v == "poc" || v == "none" {
				out.Exploitation = v
			}
		}
	}
	for _, t := range c.CVETags {
		if hasTag(t.Tags, "disputed") {
			out.Disputed = true
		}
	}
	for _, r := range c.References {
		link := plainURL(r.URL)
		if link == "" {
			continue
		}
		switch {
		case hasTag(r.Tags, "Exploit"):
			if len(out.ExploitRefs) < 3 {
				out.ExploitRefs = append(out.ExploitRefs, link)
			}
		case hasTag(r.Tags, "Vendor Advisory") || hasTag(r.Tags, "Patch"):
			if len(out.References) < 3 {
				out.References = append(out.References, link)
			}
		}
	}
	var named bool
	out.Affects, out.Affected, named = c.applies(p)
	out.platformOnly = len(c.Configurations) > 0 && !named
	return out
}

// applies judges the record's ranges against the plan. The answer is "" when
// the plan carries no version. named says a criterion lists the product asked
// about as vulnerable.
func (c *nvdCVE) applies(p plan) (affects string, ranges []string, named bool) {
	words := strings.Fields(strings.ToLower(p.matched))
	mine := func(m cpeMatch) bool {
		vendor, product := m.product()
		if product == "" {
			return false
		}
		if p.mode == ModeProduct {
			return vendor == p.product.Vendor && product == p.product.Product
		}
		// By keyword: a criterion counts when its product is one of the
		// words that were searched for.
		name := strings.ReplaceAll(product, `\`, "")
		for _, w := range words {
			if w == name || strings.ReplaceAll(w, " ", "_") == name {
				return true
			}
		}
		return strings.ReplaceAll(strings.Join(words, "_"), ".", "") == strings.ReplaceAll(name, ".", "")
	}
	sawMine, covered, unknown := false, false, false
	for _, conf := range c.Configurations {
		for _, node := range conf.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable || !mine(m) {
					continue
				}
				sawMine = true
				if len(ranges) < 4 {
					if d := m.describe(); d != "" {
						ranges = append(ranges, d)
					}
				}
				if p.version == "" {
					continue
				}
				switch in, known := m.covers(p.version); {
				case !known:
					unknown = true
				case in:
					covered = true
				}
			}
		}
	}
	switch {
	case p.version == "" || p.mode == ModeCVE:
		return "", ranges, sawMine
	case p.mode == ModeProduct:
		// NVD matched the version itself (cpeName with isVulnerable).
		return "yes", ranges, sawMine
	case covered:
		return "yes", ranges, sawMine
	case !sawMine || unknown:
		return "unknown", ranges, sawMine
	}
	return "no", ranges, sawMine
}

// rank orders candidates by what to look at first: exploited in the wild,
// then a public exploit, then severity, then the newest.
func rank(cves []CVE) {
	weight := func(c CVE) int {
		w := 0
		if c.KnownExploited || c.Exploitation == "active" {
			w += 8
		}
		if len(c.ExploitRefs) > 0 || c.Exploitation == "poc" {
			w += 4
		}
		if c.Affects == "yes" {
			w += 2
		}
		if c.Disputed {
			w -= 1
		}
		return w
	}
	sort.SliceStable(cves, func(i, j int) bool {
		a, b := cves[i], cves[j]
		if wa, wb := weight(a), weight(b); wa != wb {
			return wa > wb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if !a.published.Equal(b.published) {
			return a.published.After(b.published)
		}
		return a.ID > b.ID
	})
}

// --- EPSS ---

// addEPSS adds the exploit-prediction score to each record. Only the CVE
// identifiers are sent.
func (c *Client) addEPSS(ctx context.Context, cves []CVE) error {
	base := c.EPSSURL
	if base == "-" || len(cves) == 0 {
		return nil
	}
	if base == "" {
		base = DefaultEPSSURL
	}
	ids := make([]string, 0, len(cves))
	for _, cve := range cves {
		ids = append(ids, cve.ID)
	}
	body, status, err := c.get(ctx, base+"?cve="+url.QueryEscape(strings.Join(ids, ",")), false)
	if err != nil {
		return errors.New("the request failed")
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("HTTP %d", status)
	}
	var doc struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return errors.New("the answer is not JSON")
	}
	scores := make(map[string][2]float64, len(doc.Data))
	for _, d := range doc.Data {
		score, err1 := strconv.ParseFloat(d.EPSS, 64)
		pct, err2 := strconv.ParseFloat(d.Percentile, 64)
		if err1 != nil || err2 != nil || score < 0 || score > 1 || pct < 0 || pct > 1 {
			continue
		}
		scores[strings.ToUpper(d.CVE)] = [2]float64{score, pct}
	}
	for i := range cves {
		if s, ok := scores[cves[i].ID]; ok {
			score, pct := s[0], s[1]
			cves[i].EPSS, cves[i].EPSSPercentile = &score, &pct
		}
	}
	return nil
}
