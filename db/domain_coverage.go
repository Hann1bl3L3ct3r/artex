package db

import (
	"sort"
	"strings"
)

// Problem-domain coverage answers a question asset coverage cannot: an asset
// counts as tested once any fact is anchored to it, so a login page that was
// only fingerprinted looks as covered as one that was tested for injection,
// access control and session handling. Here every asset gets the list of
// problem domains that apply to it, and for each domain whether the task has
// a record of it on that asset.
//
// It is a planning figure. A domain without a record is one nobody wrote
// down, not one that is vulnerable; a domain with a record was mentioned, not
// exhausted. The only strong statement is Proven: the server reproduced a
// finding of that domain on the asset.
//
// The idea comes from the ARTEX-Ultra fork (see audit/artex-ultra-audit.md).
// This version reads the proof layer first and falls back to text.

// DomainTotal is one problem domain across the assets it applies to.
type DomainTotal struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Total    int    `json:"total"`    // assets the domain applies to
	Recorded int    `json:"recorded"` // of those, assets with a fact or finding that names it
	Proven   int    `json:"proven"`   // of those, assets with a proven finding of it
}

// AssetDomains is one asset with at least one domain that has no record.
type AssetDomains struct {
	AssetID  int64    `json:"asset_id"`
	Label    string   `json:"label"`
	Type     string   `json:"type"`
	Recorded []string `json:"recorded"`
	Proven   []string `json:"proven,omitempty"`
	Missing  []string `json:"missing"`
}

// DomainCoverage is the matrix for one task and its direct source tasks.
type DomainCoverage struct {
	Domains        []DomainTotal  `json:"domains"`
	Assets         []AssetDomains `json:"assets"` // the assets most worth a look, at most domainCoverageAssetCap
	AssetsTotal    int            `json:"assets_total"`
	AssetsWithGaps int            `json:"assets_with_gaps"`
	Truncated      bool           `json:"truncated"`
}

type problemDomain struct {
	key     string
	label   string
	aliases []string // lower case, words separated by one space
}

// Aliases are matched on word boundaries against lower-cased text in which
// "_" and "-" are spaces, so "rce" does not hit "source" and the class
// "command_injection" reads as "command injection". An inflection is
// accepted, so "upload" also finds "uploads", "uploaded" and "uploading".
var problemDomains = []problemDomain{
	{"auth", "Authentication and sessions", []string{
		"authentication", "login", "log in", "sign in", "logout", "session", "jwt", "token", "oauth", "oidc", "sso", "saml",
		"password", "credential", "2fa", "mfa", "otp", "captcha", "brute force", "lockout", "account enumeration",
		"user enumeration", "registration", "password reset", "cookie", "csrf", "cross site request forgery",
	}},
	{"authz", "Access control", []string{
		"authorization", "authorisation", "access control", "idor", "bola", "bfla", "privilege escalation", "privilege",
		"horizontal", "vertical", "rbac", "tenant", "unauthorized access", "unauthorised access", "forced browsing",
		"permission", "another user", "other user",
	}},
	{"injection", "Injection and code execution", []string{
		"injection", "sqli", "nosqli", "nosql", "rce", "remote code execution", "code execution", "command execution",
		"ssti", "ldap", "xpath", "ognl", "spel", "crlf", "log4j", "log4shell", "deserialization", "deserialisation",
	}},
	{"xss", "Cross-site scripting", []string{
		"xss", "cross site scripting", "script execution", "dom clobbering",
	}},
	{"ssrf", "Server-side request forgery", []string{
		"ssrf", "server side request forgery", "cloud metadata", "metadata endpoint", "169.254.169.254",
	}},
	{"file", "Files and uploads", []string{
		"upload", "download", "path traversal", "directory traversal", "lfi", "rfi", "file inclusion", "xxe",
		"external entity", "arbitrary file", "file read", "file write", "zip slip",
	}},
	{"logic", "Business logic and races", []string{
		"business logic", "logic flaw", "race condition", "race", "mass assignment", "payment", "coupon", "replay",
		"workflow", "price manipulation", "negative quantity", "rate limit", "rate limiting",
	}},
	{"exposure", "Exposure and configuration", []string{
		"information disclosure", "disclosure", "sensitive data", "leak", "backup", ".git", ".env", "swagger", "openapi",
		"actuator", "debug", "directory listing", "robots.txt", "source code", "misconfiguration", "cors", "host header",
		"cache poisoning", "open redirect", "redirect", "stack trace", "default page", "error page", "security header",
		"introspection", "subdomain takeover", "takeover",
	}},
	{"service", "Network services and known flaws", []string{
		"port scan", "open port", "nmap", "banner", "version", "cve", "default credential", "weak credential",
		"unauthenticated access", "anonymous", "redis", "mongodb", "mysql", "postgres", "postgresql", "mssql", "ftp",
		"smb", "rdp", "ssh", "telnet", "snmp", "docker", "kubernetes", "nacos", "rabbitmq", "elasticsearch",
		"jenkins", "tomcat", "tls", "ssl",
	}},
}

var problemDomainByKey = func() map[string]problemDomain {
	m := make(map[string]problemDomain, len(problemDomains))
	for _, d := range problemDomains {
		m[d.key] = d
	}
	return m
}()

// domainsForAsset names the domains that apply to an asset. A page and an
// endpoint get the web set; a name gets what a name can have wrong; a bare
// host or a non-HTTP service gets the service set.
func domainsForAsset(assetType, rawURL, serviceType string) []string {
	switch {
	case assetType == "endpoint":
		return []string{"authz", "injection", "xss", "ssrf", "file", "logic"}
	case rawURL != "" || serviceType == "http":
		return []string{"auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure"}
	case assetType == "app":
		return []string{"auth", "authz", "logic", "exposure"}
	case assetType == "root_domain" || assetType == "subdomain":
		return []string{"exposure"}
	default:
		return []string{"service", "exposure"}
	}
}

// httpFacing reports whether an asset is reached over HTTP. Those are listed
// first: they have the widest set of domains.
func httpFacing(assetType, rawURL, serviceType string) bool {
	return assetType == "endpoint" || rawURL != "" || serviceType == "http"
}

func domainWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80
}

// normalizeDomainText lower-cases s and turns "_" and "-" into spaces.
func normalizeDomainText(s string) string {
	return strings.NewReplacer("_", " ", "-", " ").Replace(strings.ToLower(s))
}

// mentionsAlias reports whether normalized text contains alias as a word or
// run of words, optionally inflected.
func mentionsAlias(text, alias string) bool {
	for from := 0; from < len(text); {
		i := strings.Index(text[from:], alias)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(alias)
		startOK := i == 0 || !domainWordByte(text[i-1]) || !domainWordByte(alias[0])
		if startOK && wordEndsAt(text, end) {
			return true
		}
		from = i + 1
	}
	return false
}

// wordEndsAt reports whether a word that matched up to end stops there, or
// goes on with nothing but an inflection: uploads, uploaded, uploading.
func wordEndsAt(text string, end int) bool {
	rest := text[end:]
	if rest == "" || !domainWordByte(rest[0]) {
		return true
	}
	for _, suffix := range [...]string{"s", "es", "ed", "ing"} {
		if strings.HasPrefix(rest, suffix) && (len(rest) == len(suffix) || !domainWordByte(rest[len(suffix)])) {
			return true
		}
	}
	return false
}

// domainsNamed returns, in the order of keys, the domains that text names.
func domainsNamed(text string, keys []string) []string {
	text = normalizeDomainText(text)
	var out []string
	for _, key := range keys {
		for _, alias := range problemDomainByKey[key].aliases {
			if mentionsAlias(text, alias) {
				out = append(out, key)
				break
			}
		}
	}
	return out
}

const (
	domainCoverageAssetCap = 10
	// domainTextCap bounds the text kept per asset. Past it, more records
	// almost never name a domain the first ones did not.
	domainTextCap = 48 << 10
)

type domainAssetAgg struct {
	id          int64
	typ         string
	label       string
	rawURL      string
	serviceType string
	text        strings.Builder // everything recorded on the asset
	proven      strings.Builder // class and title of its proven findings
}

func (a *domainAssetAgg) add(b *strings.Builder, parts ...string) {
	for _, p := range parts {
		if p == "" || b.Len() >= domainTextCap {
			continue
		}
		b.WriteString(p)
		b.WriteByte('\n')
	}
}

// TaskDomainCoverage computes the problem-domain matrix for a task and its
// direct source tasks, over the same assets asset coverage counts.
func (s *AssetStore) TaskDomainCoverage(taskID int64) (*DomainCoverage, error) {
	out := &DomainCoverage{Domains: []DomainTotal{}, Assets: []AssetDomains{}}
	if taskID <= 0 {
		return out, nil
	}
	aggs := map[int64]*domainAssetAgg{}
	var order []int64

	// The assets, each with what was established about it: the facts and
	// findings anchored to it that still stand. A goal or an intent is a
	// plan, the origin fact is the operator's wording of the task, and a
	// dismissed fact was wrong; none of them is a record of a test.
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT t.id, t.type, t.label, COALESCE(a.url,''), COALESCE(a.service_type,''),
       COALESCE(left(en.payload->>'summary',600),'')
FROM target t
JOIN assets a ON a.id = t.id
LEFT JOIN exploration_anchors ea ON ea.asset_id = t.id
LEFT JOIN exploration_nodes en ON en.id = ea.node_id
     AND en.kind IN ('fact','finding') AND en.state = 'confirmed'
     AND en.exploration_id IN (SELECT exploration_id FROM context_tasks)
ORDER BY t.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var typ, label, rawURL, serviceType, fact string
		if err := rows.Scan(&id, &typ, &label, &rawURL, &serviceType, &fact); err != nil {
			return nil, err
		}
		agg := aggs[id]
		if agg == nil {
			agg = &domainAssetAgg{id: id, typ: typ, label: label, rawURL: rawURL, serviceType: serviceType}
			aggs[id] = agg
			order = append(order, id)
		}
		agg.add(&agg.text, fact)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(order) == 0 {
		return out, nil
	}

	// The findings of these tasks on those assets, reached through the node a
	// finding hangs on or through the assets it names. A finding the operator
	// dismissed still shows that the domain was looked at, so it counts as a
	// record; it never counts as proven. The class of a claim is the most
	// exact statement there is of what a finding is about.
	found, err := s.db.Query(`WITH `+contextCoverageCTE+`,
hits AS (
  SELECT t.id AS asset_id, f.id AS finding_id
  FROM target t
  JOIN exploration_anchors ea ON ea.asset_id = t.id
  JOIN findings f ON f.node_id = ea.node_id
  WHERE f.task_id IN (SELECT task_id FROM context_tasks)
  UNION
  SELECT t.id, f.id
  FROM findings f
  JOIN context_tasks ctx ON ctx.task_id = f.task_id
  CROSS JOIN LATERAL jsonb_array_elements_text(
       CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) AS aid(value)
  JOIN target t ON t.id = CASE WHEN aid.value ~ '^[0-9]{1,18}$' THEN aid.value::bigint END
)
SELECT h.asset_id, f.id, left(f.vulnclass,120), left(COALESCE(f.name,''),300), left(f.summary,1200),
       COALESCE(f.proof_state,'')='proven' AND COALESCE(f.status,'') NOT IN ('false_positive','ignored','duplicate'),
       COALESCE(fc.class,'')
FROM hits h
JOIN findings f ON f.id = h.finding_id
LEFT JOIN finding_claims fc ON fc.finding_id = f.id AND NOT fc.superseded
ORDER BY h.asset_id, f.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer found.Close()
	var lastAsset, lastFinding int64
	for found.Next() {
		var id, findingID int64
		var vulnClass, name, summary, claimClass string
		var proven bool
		if err := found.Scan(&id, &findingID, &vulnClass, &name, &summary, &proven, &claimClass); err != nil {
			return nil, err
		}
		agg := aggs[id]
		if agg == nil {
			continue
		}
		// One row per claim: the finding's own text is added once.
		if id != lastAsset || findingID != lastFinding {
			agg.add(&agg.text, vulnClass, name, summary)
			if proven {
				agg.add(&agg.proven, vulnClass, name)
			}
		}
		lastAsset, lastFinding = id, findingID
		agg.add(&agg.text, claimClass)
		if proven {
			agg.add(&agg.proven, claimClass)
		}
	}
	if err := found.Err(); err != nil {
		return nil, err
	}

	totals := map[string]*DomainTotal{}
	var gaps []AssetDomains
	for _, id := range order {
		agg := aggs[id]
		keys := domainsForAsset(agg.typ, agg.rawURL, agg.serviceType)
		out.AssetsTotal++
		recorded := domainsNamed(agg.text.String(), keys)
		proven := domainsNamed(agg.proven.String(), keys)
		has := func(list []string, key string) bool {
			for _, k := range list {
				if k == key {
					return true
				}
			}
			return false
		}
		missing := make([]string, 0, len(keys))
		for _, key := range keys {
			total := totals[key]
			if total == nil {
				total = &DomainTotal{Key: key, Label: problemDomainByKey[key].label}
				totals[key] = total
			}
			total.Total++
			if has(proven, key) {
				total.Proven++
			}
			if has(recorded, key) {
				total.Recorded++
			} else {
				missing = append(missing, key)
			}
		}
		if len(missing) > 0 {
			if recorded == nil {
				recorded = []string{}
			}
			gaps = append(gaps, AssetDomains{AssetID: id, Label: agg.label, Type: agg.typ, Recorded: recorded, Proven: proven, Missing: missing})
		}
	}

	// HTTP-facing assets first, then the widest gap, then a stable order.
	sort.SliceStable(gaps, func(i, j int) bool {
		a, b := aggs[gaps[i].AssetID], aggs[gaps[j].AssetID]
		if ha, hb := httpFacing(a.typ, a.rawURL, a.serviceType), httpFacing(b.typ, b.rawURL, b.serviceType); ha != hb {
			return ha
		}
		if len(gaps[i].Missing) != len(gaps[j].Missing) {
			return len(gaps[i].Missing) > len(gaps[j].Missing)
		}
		return gaps[i].AssetID < gaps[j].AssetID
	})
	out.AssetsWithGaps = len(gaps)
	if len(gaps) > domainCoverageAssetCap {
		gaps = gaps[:domainCoverageAssetCap]
		out.Truncated = true
	}
	out.Assets = gaps
	for _, d := range problemDomains {
		if total := totals[d.key]; total != nil {
			out.Domains = append(out.Domains, *total)
		}
	}
	return out, nil
}
