// Package waf recognises, from a response that has already been received,
// that a web application firewall answered instead of the application.
//
// It is passive: it sends nothing and reads only the status, the headers and
// a bounded prefix of the body. A classification is a statement about one
// response. It is not a finding, it proves nothing about the application
// behind the firewall, and nothing in the platform is gated on it.
//
// The detector is deliberately narrow. A response is classified only when it
// carries a signature of the refusal itself: a header that states the action,
// or the fixed text of a vendor's block or challenge page. Page text counts
// only under a status a firewall refuses with, except for the few pages that
// a product serves with HTTP 200. A vendor's header on an ordinary page, an
// application's own 403 and a page that merely mentions a product do not
// match.
//
// The approach comes from the ARTEX-Ultra fork; see audit/artex-ultra-audit.md.
package waf

import (
	"math"
	"net/http"
	"strconv"
	"strings"
)

// Version names the signature set and the weights. It is stored with every
// classification so that an older one stays explainable after the set changes.
const Version = "waf-passive-2"

// MaxBodyScan is how much of a body is read. Block pages are small; the limit
// keeps the cost of a large download flat.
const MaxBodyScan = 64 << 10

// maxSoftBody is the largest body read under a status that is not a refusal.
// The pages that products serve with HTTP 200 are a few hundred bytes, and
// the limit keeps every ordinary page out of the scan.
const maxSoftBody = 8 << 10

// What the firewall did.
const (
	Block     = "block"      // refused the request
	Challenge = "challenge"  // asked the client to prove it is a browser or a person
	RateLimit = "rate_limit" // refused because of request volume
)

const (
	weightIdentity  = 0.15 // the vendor is in front of the site
	weightAction    = 0.55 // this response is the vendor's refusal
	weightStatus    = 0.15
	weightChallenge = 0.10
	maxConfidence   = 0.99
)

// Observation is one received response. Body is the decoded body; a caller
// that holds a compressed body decodes it first, or the page text is missed.
type Observation struct {
	Status int
	Header http.Header
	Body   []byte
}

// Signal is one reason for a classification. It names a fixed signature and
// never copies a header value or response text, so a classification can be
// shown and stored without carrying anything the target wrote.
type Signal struct {
	ID       string  `json:"id"`
	Evidence string  `json:"evidence"`
	Weight   float64 `json:"weight"`
}

// Assessment is the classification of one response.
type Assessment struct {
	Vendor       string   `json:"vendor"`      // stable key, e.g. "cloudflare"
	VendorName   string   `json:"vendor_name"` // display name
	Confidence   float64  `json:"confidence"`  // 0 to 0.99
	Interception string   `json:"interception"`
	Signals      []Signal `json:"signals"`
	Version      string   `json:"version"`
}

// Summary is the short form given to an agent next to a traffic row.
func (a Assessment) Summary() string {
	return a.VendorName + " " + a.Interception + " (" + strconv.FormatFloat(a.Confidence, 'f', 2, 64) + ")"
}

type headerRule struct {
	name     string
	contains string // lower case; "" matches any value
	action   bool   // the header states that the request was acted on
}

type bodyRule struct {
	needle        string // lower case
	challenge     bool
	needsIdentity bool // too generic alone; counts only next to an identity signal
	anyStatus     bool // the product serves this page with HTTP 200 as well
}

type vendor struct {
	id      string
	name    string
	headers []headerRule
	cookies []string // lower-case prefixes of a Set-Cookie name
	body    []bodyRule
}

// The signature set. Every body needle is text a vendor's own page carries;
// needles that an application could plausibly write itself need an identity
// signal of the same vendor beside them.
var vendors = []vendor{
	{
		id: "cloudflare", name: "Cloudflare",
		headers: []headerRule{
			{name: "server", contains: "cloudflare"},
			{name: "cf-ray"},
			{name: "cf-mitigated", contains: "block", action: true},
			{name: "cf-mitigated", contains: "challenge", action: true},
		},
		cookies: []string{"__cf_bm", "cf_clearance"},
		body: []bodyRule{
			{needle: "attention required! | cloudflare"},
			{needle: "/cdn-cgi/challenge-platform/", challenge: true},
			{needle: "cloudflare ray id"},
			{needle: "just a moment...", challenge: true, needsIdentity: true},
			{needle: "sorry, you have been blocked", needsIdentity: true},
			{needle: "error code: 1020", needsIdentity: true},
			{needle: "error code: 1015", needsIdentity: true},
		},
	},
	{
		id: "aws-waf", name: "AWS WAF",
		headers: []headerRule{
			{name: "x-amzn-requestid"},
			{name: "x-amz-cf-id"},
			{name: "x-amzn-waf-action", contains: "block", action: true},
			{name: "x-amzn-waf-action", contains: "challenge", action: true},
			{name: "x-amzn-waf-action", contains: "captcha", action: true},
		},
		cookies: []string{"aws-waf-token"},
		body: []bodyRule{
			{needle: "request blocked by aws waf"},
			{needle: "blocked by aws waf"},
			{needle: "the request could not be satisfied", needsIdentity: true},
		},
	},
	{
		id: "akamai", name: "Akamai",
		headers: []headerRule{
			{name: "server", contains: "akamaighost"},
			{name: "akamai-grn"},
			{name: "x-akamai-request-id"},
		},
		body: []bodyRule{
			// The reference line of the page, as text and as the character
			// references the page is usually written with.
			{needle: "errors.edgesuite.net"},
			{needle: "errors&#46;edgesuite&#46;net"},
			{needle: "you don't have permission to access", needsIdentity: true},
		},
	},
	{
		id: "imperva", name: "Imperva",
		headers: []headerRule{
			{name: "x-iinfo"},
			{name: "x-cdn", contains: "incapsula"},
			{name: "x-cdn", contains: "imperva"},
		},
		cookies: []string{"visid_incap_", "incap_ses_"},
		// The resource path of the product's script is not a signature: the
		// product injects it into ordinary pages too.
		body: []bodyRule{
			{needle: "incapsula incident id", anyStatus: true},
		},
	},
	{
		id: "f5-bigip", name: "F5 BIG-IP",
		headers: []headerRule{
			{name: "server", contains: "bigip"},
			{name: "server", contains: "big-ip"},
		},
		cookies: []string{"bigipserver", "f5_cspm"},
		body: []bodyRule{
			{needle: "the requested url was rejected. please consult with your administrator", anyStatus: true},
			{needle: "your support id is", needsIdentity: true},
		},
	},
	{
		id: "modsecurity", name: "ModSecurity",
		headers: []headerRule{
			{name: "server", contains: "mod_security"},
			{name: "server", contains: "modsecurity"},
		},
		body: []bodyRule{
			{needle: "this error was generated by mod_security"},
			{needle: "mod_security"},
			{needle: "modsecurity"},
		},
	},
	{
		id: "sucuri", name: "Sucuri",
		headers: []headerRule{
			{name: "x-sucuri-id"},
			{name: "server", contains: "sucuri"},
			{name: "x-sucuri-block", action: true},
		},
		body: []bodyRule{
			{needle: "sucuri website firewall - access denied"},
			{needle: "cloudproxy@sucuri.net"},
		},
	},
	{
		id: "azure-waf", name: "Azure WAF",
		headers: []headerRule{
			{name: "x-azure-ref"},
			{name: "x-msedge-ref"},
		},
		body: []bodyRule{
			{needle: "microsoft-azure-application-gateway"},
			{needle: "the request is blocked.", needsIdentity: true},
		},
	},
	{
		id: "fortiweb", name: "FortiWeb",
		cookies: []string{"fortiwafsid"},
		body: []bodyRule{
			{needle: "fgd_icon"},
			{needle: "web page blocked", needsIdentity: true},
		},
	},
	{
		id: "wordfence", name: "Wordfence",
		body: []bodyRule{
			{needle: "generated by wordfence"},
			{needle: "your access to this site has been limited by the site owner"},
		},
	},
	{
		id: "safeline", name: "SafeLine",
		headers: []headerRule{{name: "x-safeline-waf"}},
		body: []bodyRule{
			{needle: "safeline waf"},
			{needle: "safeline", needsIdentity: true},
			// The product's name in Chinese, as its block page writes it.
			{needle: "\u96f7\u6c60", needsIdentity: true},
		},
	},
	{
		id: "alibaba-cloud-waf", name: "Alibaba Cloud WAF",
		headers: []headerRule{
			{name: "x-waf-event-id"},
			{name: "x-waf-request-id"},
		},
		body: []bodyRule{
			{needle: "errors.aliyun.com"},
			{needle: "waf.aliyun.com"},
			{needle: "aliyun_waf"},
		},
	},
}

// Assess classifies a response. ok is false when it does not look like a
// firewall's refusal.
func Assess(in Observation) (Assessment, bool) {
	refusal := RefusalStatus(in.Status)
	if !refusal && !softStatus(in.Status) {
		return Assessment{}, false
	}
	raw := in.Body
	switch {
	case !refusal && len(raw) > maxSoftBody:
		raw = nil // an ordinary status on a large page: only the headers can speak
	case len(raw) > MaxBodyScan:
		raw = raw[:MaxBodyScan]
	}
	body := strings.ToLower(string(raw))
	cookies := cookieNames(in.Header)

	var best Assessment
	for i := range vendors {
		if got, ok := assessVendor(in, body, cookies, &vendors[i]); ok && got.Confidence > best.Confidence {
			best = got
		}
	}
	return best, best.Confidence > 0
}

// Scannable reports whether Assess can classify a response of this status
// whose body, as held by the caller, is bodyLen bytes. A caller tests it
// first to skip decoding a body that will not be read. It is true for a
// refusal status, and for the two statuses below when the body is small.
func Scannable(status, bodyLen int) bool {
	return RefusalStatus(status) || softStatus(status) && bodyLen <= maxSoftBody
}

// softStatus reports a status that is not a refusal but under which a few
// products answer a refused request: 200 for a block page, 202 for a
// challenge that a header announces.
func softStatus(code int) bool {
	return code == http.StatusOK || code == http.StatusAccepted
}

// RefusalStatus reports whether code is one a firewall answers a refused
// request with. Page text counts in full only under one of these, which
// keeps a vendor's ordinary pages, error pages of the application and
// redirects out.
func RefusalStatus(code int) bool {
	switch code {
	case http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotAcceptable,
		http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons, http.StatusServiceUnavailable,
		493, 999: // used by some firewalls in place of 403
		return true
	}
	return false
}

// cookieNames returns the lower-cased names of the cookies a response sets.
func cookieNames(h http.Header) []string {
	var names []string
	for _, line := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(line, "=")
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			names = append(names, name)
		}
	}
	return names
}

func assessVendor(in Observation, body string, cookies []string, v *vendor) (Assessment, bool) {
	var identity, actions []Signal
	challenge := false

	for _, rule := range v.headers {
		value, ok := headerMatch(in.Header, rule)
		if !ok {
			continue
		}
		id := "header_" + rule.name
		if rule.contains != "" {
			id += "_" + key(rule.contains)
		}
		if rule.action {
			actions = append(actions, Signal{ID: v.id + "_" + id, Evidence: "response header " + rule.name + " states that the request was acted on", Weight: weightAction})
			if strings.Contains(value, "challenge") || strings.Contains(value, "captcha") {
				challenge = true
			}
			continue
		}
		identity = append(identity, Signal{ID: v.id + "_" + id, Evidence: "response header " + rule.name + " is the vendor's", Weight: weightIdentity})
	}
	for _, prefix := range v.cookies {
		for _, name := range cookies {
			if strings.HasPrefix(name, prefix) {
				identity = append(identity, Signal{ID: v.id + "_cookie_" + key(prefix), Evidence: "the response sets a cookie of the vendor", Weight: weightIdentity})
				break
			}
		}
	}
	refusal := RefusalStatus(in.Status)
	for _, rule := range v.body {
		if !refusal && !rule.anyStatus {
			continue
		}
		if rule.needsIdentity && len(identity) == 0 {
			continue
		}
		if !strings.Contains(body, rule.needle) {
			continue
		}
		actions = append(actions, Signal{ID: v.id + "_body_" + key(rule.needle), Evidence: "the body carries fixed text of the vendor's refusal page", Weight: weightAction})
		if rule.challenge {
			challenge = true
		}
	}
	// Identity alone says who is in front of the site, not who answered.
	if len(actions) == 0 {
		return Assessment{}, false
	}

	signals := append(identity, actions...)
	if refusal {
		signals = append(signals, Signal{ID: "refusal_status", Evidence: "HTTP " + strconv.Itoa(in.Status), Weight: weightStatus})
	}
	signals = dedupe(signals)
	score := 0.0
	for _, s := range signals {
		score += s.Weight
	}
	if challenge {
		score += weightChallenge
	}
	out := Assessment{
		Vendor: v.id, VendorName: v.name,
		Confidence:   math.Min(maxConfidence, math.Round(score*100)/100),
		Interception: Block,
		Signals:      signals,
		Version:      Version,
	}
	switch {
	case in.Status == http.StatusTooManyRequests:
		out.Interception = RateLimit
	case challenge:
		out.Interception = Challenge
	}
	return out, true
}

// headerMatch reports whether a header satisfies rule, and the lower-cased
// value that did.
func headerMatch(h http.Header, rule headerRule) (string, bool) {
	for _, value := range h.Values(rule.name) {
		lower := strings.ToLower(value)
		if rule.contains == "" || strings.Contains(lower, rule.contains) {
			return lower, true
		}
	}
	return "", false
}

// key turns a signature into the tail of a signal ID: lower-case letters,
// digits and underscores only.
func key(s string) string {
	var b strings.Builder
	last := byte('_')
	for i := 0; i < len(s) && b.Len() < 40; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		default:
			c = '_'
		}
		if c == '_' && last == '_' {
			continue
		}
		b.WriteByte(c)
		last = c
	}
	return strings.Trim(b.String(), "_")
}

func dedupe(in []Signal) []Signal {
	out := make([]Signal, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !seen[s.ID] {
			seen[s.ID] = true
			out = append(out, s)
		}
	}
	return out
}
