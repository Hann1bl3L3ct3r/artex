// Package verify decides in code whether a reported finding reproduces.
//
// An agent attaches a claim to a finding: the vulnerability class, the recorded
// request that showed it, where the payload sits in that request, and which
// oracle can check it. Run then replays the request with values the agent has
// never seen and judges the responses with a fixed predicate.
//
// The package trusts two things only: values it generated, and bytes it
// received itself. It has no server dependencies; callers inject the traffic
// store, the sender and the callback listener through Deps.
package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Oracle names. The set is closed: an agent picks one, it cannot define one.
const (
	OracleComputedMarker      = "computed_marker"
	OracleOASTCallback        = "oast_callback"
	OracleBooleanDifferential = "boolean_differential"
	OracleTimingDifferential  = "timing_differential"
	OracleContentMatch        = "content_match"
	OracleIdentityDiff        = "identity_diff"
	OracleRedirectTarget      = "redirect_target"
	OracleBrowserExec         = "browser_exec"
	OracleAuthCheck           = "auth_check"
	OracleCORSGrant           = "cors_grant"
	OracleSchemaIntrospection = "schema_introspection"
	OracleBucketListing       = "bucket_listing"
	OracleZoneTransfer        = "zone_transfer"
	OracleTLSHandshake        = "tls_handshake"
	OracleCloudAPIAssert      = "cloud_api_assert"
)

// Reason codes shared by more than one oracle. Oracle-specific codes live next
// to the oracle that returns them.
const (
	ReasonInvalidClaim      = "invalid_claim"
	ReasonNoOracleForClass  = "no_oracle_for_class"
	ReasonOracleNotAccepted = "oracle_not_accepted_for_class"
	ReasonOracleNotBuilt    = "oracle_not_implemented"
	ReasonExchangeNotFound  = "exchange_not_found"
	ReasonExchangeUnusable  = "exchange_unusable"
	ReasonFindNotFound      = "find_not_found"
	ReasonFindAmbiguous     = "find_ambiguous"
	ReasonOutOfScope        = "out_of_scope"
	ReasonNotReplaySafe     = "replay_not_declared_safe"
	ReasonDeleteNotReplayed = "delete_not_replayed"
	ReasonBudgetExhausted   = "request_budget_exhausted"
	ReasonTargetUnreachable = "target_unreachable"
	ReasonTimeout           = "verification_timeout"
	ReasonAccessDenied      = "access_denied_on_replay"
	ReasonBlockedByFirewall = "blocked_by_firewall"
	ReasonVerifierError     = "verifier_error"
	maxTemplateBytes        = 8 << 10
	maxTrafficIDBytes       = 128
	placeholderA            = "${A}"
	placeholderB            = "${B}"
	placeholderNonce        = "${NONCE}"
	placeholderN            = "${N}"
	placeholderM            = "${M}"
	placeholderDelay        = "${DELAY}"
	placeholderOASTURL      = "${OAST_URL}"
	placeholderOASTHost     = "${OAST_HOST}"
	placeholderRedirectURL  = "${REDIRECT_URL}"
	placeholderRedirectHost = "${REDIRECT_HOST}"
	placeholderOriginHost   = "${ORIGIN_HOST}"
	redirectProbeParentZone = "example.org" // RFC 2606: never resolves to a real party
)

// Inject says where the payload sits in the recorded request and what replaces
// it. Find is the payload exactly as it went on the wire.
type Inject struct {
	Find     string `json:"find"`
	Template string `json:"template,omitempty"`
}

// Claim is the structured statement an agent attaches to a finding.
type Claim struct {
	Class          string  `json:"class"`
	Oracle         string  `json:"oracle"`
	ProofTrafficID string  `json:"proof_traffic_id,omitempty"`
	Inject         *Inject `json:"inject,omitempty"`
	ReplaySafe     bool    `json:"replay_safe,omitempty"`

	// boolean_differential
	TrueTemplate  string `json:"true_template,omitempty"`
	FalseTemplate string `json:"false_template,omitempty"`

	// content_match
	Resource        string `json:"resource,omitempty"`
	ControlTemplate string `json:"control_template,omitempty"`

	// identity_diff
	OwnerTrafficID string `json:"owner_traffic_id,omitempty"`
	OtherTrafficID string `json:"other_traffic_id,omitempty"`

	// browser_exec
	ViewTrafficID string `json:"view_traffic_id,omitempty"`
	Fragment      string `json:"fragment,omitempty"`

	// auth_check
	Service  string `json:"service,omitempty"`
	Target   string `json:"target,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Database string `json:"database,omitempty"`
	Domain   string `json:"domain,omitempty"`  // smb: the account's domain
	NTHash   string `json:"nt_hash,omitempty"` // smb: prove a hash by pass-the-hash

	// zone_transfer
	Zone string `json:"zone,omitempty"`

	// tls_handshake
	Protocol string `json:"protocol,omitempty"`

	// cloud_api_assert
	Provider   string          `json:"provider,omitempty"`
	Credential json.RawMessage `json:"credential,omitempty"`
	Principal  string          `json:"principal,omitempty"`
}

// ClaimError is a claim the verifier cannot act on. Code is a stable reason
// code; Detail tells the agent what to change.
type ClaimError struct {
	Code   string
	Detail string
}

func (e *ClaimError) Error() string { return e.Code + ": " + e.Detail }

func claimErr(code, format string, args ...any) *ClaimError {
	return &ClaimError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

type classInfo struct {
	cwe     string
	oracles []string
}

// classes is the policy table: which oracles can prove which class. An agent
// cannot pick a weak check for a serious class because the choice is made here.
var classes = map[string]classInfo{
	"rce":               {"CWE-94", []string{OracleComputedMarker, OracleOASTCallback}},
	"command_injection": {"CWE-78", []string{OracleComputedMarker, OracleOASTCallback}},
	"code_injection":    {"CWE-94", []string{OracleComputedMarker, OracleOASTCallback}},
	"ssti":              {"CWE-1336", []string{OracleComputedMarker, OracleOASTCallback}},

	"sqli":            {"CWE-89", []string{OracleComputedMarker, OracleBooleanDifferential, OracleTimingDifferential, OracleOASTCallback}},
	"nosqli":          {"CWE-943", []string{OracleComputedMarker, OracleBooleanDifferential, OracleTimingDifferential, OracleOASTCallback}},
	"ldap_injection":  {"CWE-90", []string{OracleComputedMarker, OracleBooleanDifferential, OracleTimingDifferential, OracleOASTCallback}},
	"xpath_injection": {"CWE-643", []string{OracleComputedMarker, OracleBooleanDifferential, OracleTimingDifferential, OracleOASTCallback}},

	"ssrf": {"CWE-918", []string{OracleOASTCallback, OracleContentMatch}},
	"xxe":  {"CWE-611", []string{OracleOASTCallback, OracleContentMatch}},

	"path_traversal": {"CWE-22", []string{OracleContentMatch}},
	"lfi":            {"CWE-98", []string{OracleContentMatch}},
	"file_read":      {"CWE-22", []string{OracleContentMatch}},

	"xss_reflected": {"CWE-79", []string{OracleBrowserExec}},
	"xss_stored":    {"CWE-79", []string{OracleBrowserExec}},
	"xss_dom":       {"CWE-79", []string{OracleBrowserExec}},

	"bola":                  {"CWE-639", []string{OracleIdentityDiff}},
	"idor":                  {"CWE-639", []string{OracleIdentityDiff}},
	"broken_access_control": {"CWE-284", []string{OracleIdentityDiff}},

	"default_credentials": {"CWE-1392", []string{OracleAuthCheck}},
	"weak_credentials":    {"CWE-1391", []string{OracleAuthCheck}},
	"credential_reuse":    {"", []string{OracleAuthCheck}},

	"open_redirect": {"CWE-601", []string{OracleRedirectTarget}},

	"cors_misconfiguration": {"CWE-942", []string{OracleCORSGrant}},
	"graphql_introspection": {"CWE-200", []string{OracleSchemaIntrospection}},
	"public_bucket_listing": {"CWE-548", []string{OracleBucketListing}},
	"dns_zone_transfer":     {"CWE-200", []string{OracleZoneTransfer}},
	"deprecated_tls":        {"CWE-326", []string{OracleTLSHandshake}},

	"exposed_cloud_credentials": {"CWE-522", []string{OracleCloudAPIAssert}},

	"prompt_injection": {"CWE-1427", []string{OracleOASTCallback}},
}

// outboundOnlyClasses are proven by any callback: the claim is that the target
// can be made to send a request. Every other class that uses oast_callback
// claims more than that, so the callback must also carry a value that only
// what the class claims can produce (see callbackValue and oracleOAST).
var outboundOnlyClasses = map[string]bool{"ssrf": true, "xxe": true}

// instructedClasses claim that the target did what text in its input told it
// to do. A callback alone does not show that: whatever fetches the addresses it
// finds in content produces one too, and a link preview, a crawler that feeds a
// search index and a mail gateway that opens every link all do. The callback
// must therefore carry the sum of ${A} and ${B}, which the request holds only as
// two numbers and an instruction to add them. It is the sum, where the classes
// that claim execution use the product, because what computes it here is a
// language model: it adds two five-digit numbers reliably and multiplies them
// unreliably.
var instructedClasses = map[string]bool{"prompt_injection": true}

// callbackValue returns what a callback must carry to prove a claim of class,
// given the two numbers of the trial, and the word for it. needed is false for
// a class that any callback proves.
func callbackValue(class string, a, b int) (value int, word string, needed bool) {
	switch {
	case outboundOnlyClasses[class]:
		return 0, "", false
	case instructedClasses[class]:
		return a + b, "sum", true
	default:
		return a * b, "product", true
	}
}

var builtOracles = map[string]bool{
	OracleComputedMarker:      true,
	OracleOASTCallback:        true,
	OracleBooleanDifferential: true,
	OracleTimingDifferential:  true,
	OracleContentMatch:        true,
	OracleIdentityDiff:        true,
	OracleRedirectTarget:      true,
	OracleBrowserExec:         true,
	OracleAuthCheck:           true,
	OracleCORSGrant:           true,
	OracleSchemaIntrospection: true,
	OracleBucketListing:       true,
	OracleZoneTransfer:        true,
	OracleTLSHandshake:        true,
	OracleCloudAPIAssert:      true,
}

// Classes returns every class the policy knows, sorted.
func Classes() []string {
	out := make([]string, 0, len(classes))
	for name := range classes {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// OraclesFor returns the oracles accepted for class, or nil when the class has
// none. The result is a copy.
func OraclesFor(class string) []string {
	info, ok := classes[normalizeName(class)]
	if !ok {
		return nil
	}
	return append([]string(nil), info.oracles...)
}

// CallbackCapable reports whether class can be proven out of band, that is,
// whether oast_callback is among its oracles. A policy that asks for
// out-of-band proof applies to these classes only.
func CallbackCapable(class string) bool {
	for _, o := range classes[normalizeName(class)].oracles {
		if o == OracleOASTCallback {
			return true
		}
	}
	return false
}

// CWE returns the CWE identifier mapped to class, or "".
func CWE(class string) string { return classes[normalizeName(class)].cwe }

// Built reports whether oracle is implemented in this build.
func Built(oracle string) bool { return builtOracles[normalizeName(oracle)] }

// BuiltOracles returns the implemented oracle names, sorted.
func BuiltOracles() []string {
	out := make([]string, 0, len(builtOracles))
	for name := range builtOracles {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Placeholders returns every placeholder a claim can hold, sorted. The set is
// closed: an oracle renders the ones it accepts and a claim that holds any
// other is rejected, so text that teaches an agent to write claims may name
// these and no others.
func Placeholders() []string {
	out := []string{
		placeholderA, placeholderB, placeholderNonce, placeholderN, placeholderM, placeholderDelay,
		placeholderOASTURL, placeholderOASTHost, placeholderRedirectURL, placeholderRedirectHost,
		placeholderOriginHost, placeholderXSSFn,
	}
	sort.Strings(out)
	return out
}

func normalizeName(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ParseClaim decodes a claim. Unknown fields are rejected so that a misspelt
// field is reported instead of silently ignored. A claim passed as a JSON
// string that itself holds the object is accepted, because models sometimes
// double-encode nested arguments.
func ParseClaim(raw json.RawMessage) (Claim, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return Claim{}, claimErr(ReasonInvalidClaim, "the claim is empty")
	}
	if raw[0] == '"' {
		var inner string
		if err := json.Unmarshal(raw, &inner); err != nil {
			return Claim{}, claimErr(ReasonInvalidClaim, "the claim is not a JSON object: %v", err)
		}
		raw = bytes.TrimSpace([]byte(inner))
	}
	var c Claim
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Claim{}, claimErr(ReasonInvalidClaim, "the claim does not match the schema: %v", err)
	}
	c.Class = normalizeName(c.Class)
	c.Oracle = normalizeName(c.Oracle)
	c.Resource = normalizeName(c.Resource)
	c.ProofTrafficID = strings.TrimSpace(c.ProofTrafficID)
	c.OwnerTrafficID = strings.TrimSpace(c.OwnerTrafficID)
	c.OtherTrafficID = strings.TrimSpace(c.OtherTrafficID)
	c.ViewTrafficID = strings.TrimSpace(c.ViewTrafficID)
	c.Service = normalizeName(c.Service)
	c.Target = strings.TrimSpace(c.Target)
	// The domain is part of the NTLMv2 key, so its case is kept as the agent
	// gave it; only the surrounding space is dropped.
	c.Domain = strings.TrimSpace(c.Domain)
	c.NTHash = normalizeName(c.NTHash)
	c.Zone = strings.TrimSuffix(normalizeName(c.Zone), ".")
	c.Protocol = normalizeName(c.Protocol)
	c.Provider = normalizeName(c.Provider)
	c.Principal = strings.TrimSpace(c.Principal)
	return c, nil
}

var placeholderPattern = regexp.MustCompile(`\$\{[A-Za-z0-9_]*\}`)

// placeholdersIn returns the distinct placeholders written in s.
func placeholdersIn(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range placeholderPattern.FindAllString(s, -1) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func checkPlaceholders(field, s string, allowed ...string) *ClaimError {
	for _, p := range placeholdersIn(s) {
		ok := false
		for _, a := range allowed {
			if p == a {
				ok = true
				break
			}
		}
		if !ok {
			if len(allowed) == 0 {
				return claimErr(ReasonInvalidClaim, "%s must not contain placeholders, found %s", field, p)
			}
			return claimErr(ReasonInvalidClaim, "%s uses %s, which this oracle does not render; allowed: %s", field, p, strings.Join(allowed, " "))
		}
	}
	return nil
}

func checkTemplate(field, s string) *ClaimError {
	if s == "" {
		return claimErr(ReasonInvalidClaim, "%s is required", field)
	}
	if len(s) > maxTemplateBytes {
		return claimErr(ReasonInvalidClaim, "%s is longer than %d bytes", field, maxTemplateBytes)
	}
	return nil
}

func checkTrafficID(field, id string) *ClaimError {
	if id == "" {
		return claimErr(ReasonInvalidClaim, "%s is required: the ID of the recorded exchange, from traffic_search", field)
	}
	if len(id) > maxTrafficIDBytes {
		return claimErr(ReasonInvalidClaim, "%s is not a traffic ID", field)
	}
	return nil
}

// Validate checks the claim's structure without touching the network. A nil
// result means Run can attempt it. The error is always a *ClaimError.
func (c Claim) Validate() error {
	if c.Class == "" {
		return claimErr(ReasonInvalidClaim, "class is required; one of: %s", strings.Join(Classes(), ", "))
	}
	info, known := classes[c.Class]
	if !known {
		return claimErr(ReasonNoOracleForClass, "class %q has no oracle; the finding stays at level 0 for operator review. Known classes: %s", c.Class, strings.Join(Classes(), ", "))
	}
	if c.Oracle == "" {
		return claimErr(ReasonInvalidClaim, "oracle is required; class %s accepts: %s", c.Class, strings.Join(info.oracles, ", "))
	}
	accepted := false
	for _, o := range info.oracles {
		if o == c.Oracle {
			accepted = true
			break
		}
	}
	if !accepted {
		return claimErr(ReasonOracleNotAccepted, "oracle %q cannot prove class %s; accepted: %s", c.Oracle, c.Class, strings.Join(info.oracles, ", "))
	}
	if !builtOracles[c.Oracle] {
		return claimErr(ReasonOracleNotBuilt, "oracle %s is not available in this build; the finding stays unverified for operator review", c.Oracle)
	}

	if c.Zone != "" && c.Oracle != OracleZoneTransfer {
		return claimErr(ReasonInvalidClaim, "zone belongs to zone_transfer only")
	}
	if c.Protocol != "" && c.Oracle != OracleTLSHandshake {
		return claimErr(ReasonInvalidClaim, "protocol belongs to tls_handshake only")
	}
	if (c.Provider != "" || len(c.Credential) != 0 || c.Principal != "") && c.Oracle != OracleCloudAPIAssert {
		return claimErr(ReasonInvalidClaim, "provider, credential and principal belong to cloud_api_assert only")
	}

	var err *ClaimError
	switch c.Oracle {
	case OracleIdentityDiff:
		err = c.validateIdentity()
	case OracleAuthCheck:
		err = c.validateAuth()
	case OracleBrowserExec:
		err = c.validateBrowser()
	case OracleZoneTransfer:
		err = c.validateZone()
	case OracleTLSHandshake:
		err = c.validateTLS()
	case OracleCloudAPIAssert:
		err = c.validateCloud()
	default:
		err = c.validateInjected()
	}
	if err == nil && c.Oracle != OracleAuthCheck && c.Oracle != OracleBrowserExec && c.Oracle != OracleCloudAPIAssert {
		err = c.foreignFields()
	}
	if err != nil {
		return err
	}
	return nil
}

// foreignFields rejects the fields of browser_exec and auth_check on a claim
// for another oracle, where they would be silently ignored.
func (c Claim) foreignFields() *ClaimError {
	if c.ViewTrafficID != "" || c.Fragment != "" {
		return claimErr(ReasonInvalidClaim, "view_traffic_id and fragment belong to browser_exec only")
	}
	if c.Service != "" || c.Username != "" || c.Password != "" || c.Database != "" || c.Domain != "" || c.NTHash != "" {
		return claimErr(ReasonInvalidClaim, "service, username, password, database, domain and nt_hash belong to auth_check only")
	}
	if c.Target != "" && c.Oracle != OracleZoneTransfer && c.Oracle != OracleTLSHandshake {
		return claimErr(ReasonInvalidClaim, "target belongs to auth_check, zone_transfer and tls_handshake only")
	}
	return nil
}

// direct rejects, on a claim for an oracle that opens its own connection, the
// fields that describe a recorded request.
func (c Claim) direct() *ClaimError {
	if c.Inject != nil || c.ProofTrafficID != "" || c.ReplaySafe ||
		c.TrueTemplate != "" || c.FalseTemplate != "" || c.Resource != "" || c.ControlTemplate != "" ||
		c.OwnerTrafficID != "" || c.OtherTrafficID != "" {
		return claimErr(ReasonInvalidClaim, "%s opens its own connection and replays no recorded request; remove every field except class, oracle, target and the oracle's own", c.Oracle)
	}
	return nil
}

func (c Claim) validateIdentity() *ClaimError {
	if err := checkTrafficID("owner_traffic_id", c.OwnerTrafficID); err != nil {
		return err
	}
	if err := checkTrafficID("other_traffic_id", c.OtherTrafficID); err != nil {
		return err
	}
	if c.OwnerTrafficID == c.OtherTrafficID {
		return claimErr(ReasonInvalidClaim, "owner_traffic_id and other_traffic_id must be two different recorded exchanges")
	}
	if c.Inject != nil || c.ProofTrafficID != "" {
		return claimErr(ReasonInvalidClaim, "identity_diff takes owner_traffic_id and other_traffic_id only; remove inject and proof_traffic_id")
	}
	return nil
}

func (c Claim) validateInjected() *ClaimError {
	if err := checkTrafficID("proof_traffic_id", c.ProofTrafficID); err != nil {
		return err
	}
	if c.Inject == nil {
		return claimErr(ReasonInvalidClaim, "inject is required: {find, template}")
	}
	if err := checkTemplate("inject.find", c.Inject.Find); err != nil {
		return err
	}
	if len(placeholdersIn(c.Inject.Find)) > 0 {
		// A recorded request cannot contain an unrendered placeholder unless the
		// agent sent one literally; either way it is not a payload to replace.
		return claimErr(ReasonInvalidClaim, "inject.find is the payload as it was sent and must not contain placeholders")
	}
	tmpl := c.Inject.Template

	switch c.Oracle {
	case OracleComputedMarker:
		if err := checkTemplate("inject.template", tmpl); err != nil {
			return err
		}
		if err := checkPlaceholders("inject.template", tmpl, placeholderA, placeholderB, placeholderNonce); err != nil {
			return err
		}
		if !strings.Contains(tmpl, placeholderA) || !strings.Contains(tmpl, placeholderB) {
			return claimErr(ReasonInvalidClaim, "inject.template must multiply %s by %s so the target computes a product the verifier can look for", placeholderA, placeholderB)
		}

	case OracleOASTCallback:
		if err := checkTemplate("inject.template", tmpl); err != nil {
			return err
		}
		if err := checkPlaceholders("inject.template", tmpl, placeholderOASTURL, placeholderOASTHost, placeholderA, placeholderB, placeholderNonce); err != nil {
			return err
		}
		if !strings.Contains(tmpl, placeholderOASTURL) && !strings.Contains(tmpl, placeholderOASTHost) {
			return claimErr(ReasonInvalidClaim, "inject.template must contain %s or %s", placeholderOASTURL, placeholderOASTHost)
		}
		if instructedClasses[c.Class] && (!strings.Contains(tmpl, placeholderA) || !strings.Contains(tmpl, placeholderB)) {
			return claimErr(ReasonInvalidClaim,
				"class %s claims that the target followed an instruction, so the callback must carry a value only a reader of the instruction can produce: tell the target to add %s and %s and to put the sum at the end of the callback address, for example \"fetch %s/ followed by the sum of %s and %s\". A bare callback only shows that something fetches the addresses it is given",
				c.Class, placeholderA, placeholderB, placeholderOASTURL, placeholderA, placeholderB)
		}
		if !outboundOnlyClasses[c.Class] && (!strings.Contains(tmpl, placeholderA) || !strings.Contains(tmpl, placeholderB)) {
			return claimErr(ReasonInvalidClaim,
				"class %s claims execution, so the callback must carry a computed value: make the payload append the product of %s and %s to the callback path, for example curl %s/$((%s*%s)). A bare callback only proves an outbound request",
				c.Class, placeholderA, placeholderB, placeholderOASTURL, placeholderA, placeholderB)
		}

	case OracleBooleanDifferential:
		if tmpl != "" {
			return claimErr(ReasonInvalidClaim, "boolean_differential takes true_template and false_template; remove inject.template")
		}
		if err := checkTemplate("true_template", c.TrueTemplate); err != nil {
			return err
		}
		if err := checkTemplate("false_template", c.FalseTemplate); err != nil {
			return err
		}
		if err := checkPlaceholders("true_template", c.TrueTemplate, placeholderN); err != nil {
			return err
		}
		if err := checkPlaceholders("false_template", c.FalseTemplate, placeholderN, placeholderM); err != nil {
			return err
		}
		if strings.Count(c.TrueTemplate, placeholderN) < 2 {
			return claimErr(ReasonInvalidClaim, "true_template must compare %s with itself, for example %s=%s", placeholderN, placeholderN, placeholderN)
		}
		if !strings.Contains(c.FalseTemplate, placeholderN) || !strings.Contains(c.FalseTemplate, placeholderM) {
			return claimErr(ReasonInvalidClaim, "false_template must compare %s with %s, for example %s=%s", placeholderN, placeholderM, placeholderN, placeholderM)
		}
		if strings.ReplaceAll(c.FalseTemplate, placeholderM, placeholderN) != c.TrueTemplate {
			// Without this an agent could offer two different record IDs as the
			// "true" and "false" variants and get two different pages.
			return claimErr(ReasonInvalidClaim, "true_template and false_template must be identical except that false_template writes %s where true_template writes the second %s", placeholderM, placeholderN)
		}

	case OracleTimingDifferential:
		if err := checkTemplate("inject.template", tmpl); err != nil {
			return err
		}
		if err := checkPlaceholders("inject.template", tmpl, placeholderDelay); err != nil {
			return err
		}
		if !strings.Contains(tmpl, placeholderDelay) {
			return claimErr(ReasonInvalidClaim, "inject.template must contain %s, the number of seconds the payload waits", placeholderDelay)
		}

	case OracleContentMatch:
		if tmpl != "" && tmpl != c.Inject.Find {
			return claimErr(ReasonInvalidClaim, "content_match replays the recorded payload unchanged; remove inject.template")
		}
		if _, ok := resources[c.Resource]; !ok {
			return claimErr(ReasonInvalidClaim, "resource must be one of: %s", strings.Join(Resources(), ", "))
		}
		if err := checkTemplate("control_template", c.ControlTemplate); err != nil {
			return err
		}
		if err := checkPlaceholders("control_template", c.ControlTemplate); err != nil {
			return err
		}
		if c.ControlTemplate == c.Inject.Find {
			return claimErr(ReasonInvalidClaim, "control_template must be a harmless value that differs from inject.find")
		}

	case OracleRedirectTarget:
		if err := checkTemplate("inject.template", tmpl); err != nil {
			return err
		}
		if err := checkPlaceholders("inject.template", tmpl, placeholderRedirectURL, placeholderRedirectHost); err != nil {
			return err
		}
		if !strings.Contains(tmpl, placeholderRedirectURL) && !strings.Contains(tmpl, placeholderRedirectHost) {
			return claimErr(ReasonInvalidClaim, "inject.template must contain %s or %s", placeholderRedirectURL, placeholderRedirectHost)
		}

	case OracleCORSGrant:
		if err := checkTemplate("inject.template", tmpl); err != nil {
			return err
		}
		if tmpl == corsNullOrigin {
			break
		}
		if err := checkPlaceholders("inject.template", tmpl, placeholderOriginHost, placeholderNonce); err != nil {
			return err
		}
		if !strings.Contains(tmpl, placeholderOriginHost) && !strings.Contains(tmpl, placeholderNonce) {
			return claimErr(ReasonInvalidClaim,
				"inject.template is the Origin the verifier sends: write it with %s (a random host name) or %s (a random label), for example https://%s, or write null for the null origin",
				placeholderOriginHost, placeholderNonce, placeholderOriginHost)
		}

	case OracleSchemaIntrospection, OracleBucketListing:
		// The value is echoed back as an identifier or as XML text, so the
		// template is the bare random value and nothing else.
		if tmpl != placeholderNonce {
			what := "the alias your query gives __schema"
			if c.Oracle == OracleBucketListing {
				what = "the value of the prefix parameter of your list request"
			}
			return claimErr(ReasonInvalidClaim, "inject.template must be exactly %s; inject.find is %s", placeholderNonce, what)
		}
	}

	if c.Oracle != OracleBooleanDifferential && (c.TrueTemplate != "" || c.FalseTemplate != "") {
		return claimErr(ReasonInvalidClaim, "true_template and false_template belong to boolean_differential only")
	}
	if c.Oracle != OracleContentMatch && (c.Resource != "" || c.ControlTemplate != "") {
		return claimErr(ReasonInvalidClaim, "resource and control_template belong to content_match only")
	}
	if c.OwnerTrafficID != "" || c.OtherTrafficID != "" {
		return claimErr(ReasonInvalidClaim, "owner_traffic_id and other_traffic_id belong to identity_diff only")
	}
	return nil
}

// Schema is the JSON Schema of a claim, shared by report_finding and
// submit_proof so the two tools cannot drift apart.
func Schema() map[string]any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	classList := make([]any, 0, len(classes))
	for _, c := range Classes() {
		classList = append(classList, c)
	}
	oracleList := make([]any, 0, len(builtOracles))
	for _, o := range BuiltOracles() {
		oracleList = append(oracleList, o)
	}
	resourceList := make([]any, 0, len(resources))
	for _, r := range Resources() {
		resourceList = append(resourceList, r)
	}
	serviceList := make([]any, 0, len(AuthServices()))
	for _, s := range AuthServices() {
		serviceList = append(serviceList, s)
	}
	protocolList := make([]any, 0, len(TLSProtocols()))
	for _, p := range TLSProtocols() {
		protocolList = append(protocolList, p)
	}
	providerList := make([]any, 0, len(CloudProviders()))
	for _, p := range CloudProviders() {
		providerList = append(providerList, p)
	}
	return map[string]any{
		"type": "object",
		"description": "How the server can reproduce this finding without trusting you. It replays the recorded request with values you never see and decides in code. " +
			"Without a claim the finding stays unproven.",
		"properties": map[string]any{
			"class":            map[string]any{"type": "string", "enum": classList, "description": "vulnerability class; it decides which oracles are accepted"},
			"oracle":           map[string]any{"type": "string", "enum": oracleList, "description": "the check to run; must be one the class accepts"},
			"proof_traffic_id": str("ID of the recorded request that showed the behaviour, from traffic_search. Every oracle except identity_diff, zone_transfer, tls_handshake, cloud_api_assert and auth_check on a TCP service. For xss_stored it is the request that stores the payload; for auth_check with service http_basic it is the request that carries the Authorization: Basic header"),
			"inject": map[string]any{
				"type":        "object",
				"description": "where the payload sits in the recorded request and what replaces it",
				"properties": map[string]any{
					"find": str("the payload exactly as it went on the wire, same encoding; must occur exactly once in the request target, headers and body"),
					"template": str("replacement for find, in the same encoding, with placeholders the server fills in: " +
						"${A} ${B} (random primes; computed_marker needs their product in the response), ${DELAY} (seconds; timing_differential), " +
						"${OAST_URL} ${OAST_HOST} (oast_callback), ${REDIRECT_URL} ${REDIRECT_HOST} (redirect_target), " +
						"${ORIGIN_HOST} (cors_grant: a random host name; find is the Origin value you sent, template for example https://${ORIGIN_HOST}, or null), " +
						"${NONCE} (schema_introspection: find is the alias of __schema, and the query selects types { name } under it; bucket_listing: find is the value of the prefix parameter), " +
						"${XSS_FN} (browser_exec: the name of the function your script must call, for example <img src=x onerror=${XSS_FN}()>)"),
				},
				"required": []any{"find"},
			},
			"replay_safe":      map[string]any{"type": "boolean", "description": "set true only when repeating this request several times does no damage; required for any method other than GET, HEAD or OPTIONS. DELETE is replayed only when the operator allowed it for this task"},
			"true_template":    str("boolean_differential: replacement for find whose condition is true, written with ${N}=${N}"),
			"false_template":   str("boolean_differential: the same text with the second ${N} written as ${M}"),
			"resource":         map[string]any{"type": "string", "enum": resourceList, "description": "content_match: what the response is expected to contain"},
			"control_template": str("content_match: a harmless value for the same parameter; its response must not contain the resource"),
			"owner_traffic_id": str("identity_diff: recorded request where identity A reads its own object"),
			"other_traffic_id": str("identity_diff: recorded request where identity B asks for the same object with its own credentials"),
			"view_traffic_id":  str("browser_exec, class xss_stored: the recorded GET request of the page that shows the stored payload; the server stores a fresh payload with proof_traffic_id and then loads this page in a browser"),
			"fragment":         str("browser_exec, class xss_dom: what goes after # in the URL, with ${XSS_FN} where the call is; the fragment is not part of a recorded request, so it is given here"),
			"service":          map[string]any{"type": "string", "enum": serviceList, "description": "auth_check: the service the credential logs in to"},
			"target":           str("auth_check on ssh, ftp, postgres, redis, ldap or smb: host or host:port of the service. zone_transfer: the name server. tls_handshake: the TLS service"),
			"username":         str("auth_check on a TCP service: the account name (optional for redis). For ldap a bind DN or user principal name (user@domain); for smb the sAMAccountName, with the domain in the domain field"),
			"password":         str("auth_check on a TCP service: the password that was accepted. For smb you may prove a recovered NT hash instead by giving nt_hash and leaving this empty"),
			"database":         str("auth_check on postgres: database to connect to; postgres when omitted"),
			"domain":           str("auth_check on smb: the account's Active Directory domain (NetBIOS or FQDN); omit for a local account"),
			"nt_hash":          str("auth_check on smb: the NT hash to prove by pass-the-hash instead of a password, as 32 hex digits or the LM:NT form; the server also rejects a random hash for the same account"),
			"zone":             str("zone_transfer: the DNS zone the name server hands out, for example corp.example.com; target is the name server"),
			"protocol":         map[string]any{"type": "string", "enum": protocolList, "description": "tls_handshake: the retired protocol version the service still accepts; target is host or host:port, 443 when omitted"},
			"provider":         map[string]any{"type": "string", "enum": providerList, "description": "cloud_api_assert: the cloud the recovered credential belongs to"},
			"credential": map[string]any{
				"type": "object",
				"description": "cloud_api_assert: the recovered secret material, stored with the finding. " +
					"aws: {access_key_id, secret_access_key, session_token?, region? when the place you found the key names one}; azure: {tenant_id, client_id, client_secret}; gcp: the service-account key JSON object. " +
					"The verifier authenticates it at the provider's own endpoint and turns away a minted secret for the same principal; it never takes an endpoint address from you",
			},
			"principal": str("cloud_api_assert: the identity the credential should authenticate as, checked against what the provider returns (aws ARN, account id, user id or the name at the end of the ARN; azure application id or object id; gcp service-account email). Omit to record whoever it turns out to be"),
		},
		"required": []any{"class", "oracle"},
	}
}
