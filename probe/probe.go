// Package probe runs the first-look checks an agent would otherwise write by
// hand: a CORS grant, an open redirect, GraphQL introspection, a bucket that
// lists itself, a host that points at an unclaimed service, a DNS zone
// transfer and the TLS versions a service accepts.
//
// A check sends a handful of fixed requests and says what it saw. It decides
// nothing about a finding: where the finding verifier has an oracle, the
// result carries a claim the agent files with the finding, and the verifier
// proves it again with values of its own. The package has no server
// dependencies. The caller supplies how a request leaves (the scope gate, the
// pacing, the recording proxy) through Env.
package probe

import (
	"context"
	crand "crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/verify"
)

// Check names.
const (
	CheckCORS         = "cors"
	CheckOpenRedirect = "open_redirect"
	CheckGraphQL      = "graphql_introspection"
	CheckBucket       = "bucket_listing"
	CheckTakeover     = "subdomain_takeover"
	CheckZoneTransfer = "zone_transfer"
	CheckTLS          = "tls"
)

// Checks returns the names of the checks, in the order they are documented.
func Checks() []string {
	return []string{CheckCORS, CheckOpenRedirect, CheckGraphQL, CheckBucket, CheckTakeover, CheckZoneTransfer, CheckTLS}
}

// Verdicts of a check.
const (
	// VerdictFinding: the check saw the flaw. Claims holds what the verifier
	// can prove of it.
	VerdictFinding = "finding"
	// VerdictCandidate: signs of the flaw that a person has to confirm.
	VerdictCandidate = "candidate"
	// VerdictNotFound: the check ran and did not see the flaw. It tried a
	// fixed list of forms; it is not a statement that the target is safe.
	VerdictNotFound = "not_found"
	// VerdictInconclusive: the target did not answer in a way the check can read.
	VerdictInconclusive = "inconclusive"
	// VerdictOutOfScope: the task's rules did not let the check reach the target.
	VerdictOutOfScope = "out_of_scope"
)

const (
	// reservedZone is the domain every made-up host name sits under. RFC 2606
	// reserves it, so no name the checks invent belongs to anyone.
	reservedZone = "example.org"

	maxRequests = 24
	maxHeaders  = 16
	maxHeader   = 4 << 10
	maxURL      = 4 << 10

	// markerHeader carries a random value on every request, so the exchange
	// can be found again in the traffic store.
	markerHeader = "X-Request-ID"
)

// ErrOutOfScope is wrapped by Env.Send, Env.GateAddr and Env.GateZone when the
// task's scope rules refuse a target.
var ErrOutOfScope = errors.New("out of scope")

// errLimit ends a check that has sent all the requests it may.
var errLimit = fmt.Errorf("the check reached its limit of %d requests", maxRequests)

// Resolver answers the DNS questions of the checks.
type Resolver interface {
	// NameServers returns the hosts that serve zone.
	NameServers(ctx context.Context, zone string) ([]string, error)
	// Alias returns the name host is a CNAME for, or "" when it is none.
	Alias(ctx context.Context, host string) (string, error)
	// Exists reports whether host resolves to an address.
	Exists(ctx context.Context, host string) (bool, error)
}

// Env is how a check reaches the outside. Every function is the caller's:
// the checks never open a connection of their own.
type Env struct {
	// Send sends one HTTP request and does not follow a redirect.
	Send func(ctx context.Context, r *verify.Request) (*verify.Response, error)
	// TrafficID returns the ID under which the request that carried marker
	// was recorded, or "" when it was not recorded.
	TrafficID func(ctx context.Context, marker string) string
	// Dial opens a TCP connection for a zone transfer.
	Dial func(ctx context.Context, address string) (net.Conn, error)
	// DialTLS opens a TCP connection that reaches the service's own TLS
	// stack, not a proxy that answers the handshake in its place.
	DialTLS func(ctx context.Context, address string) (net.Conn, error)
	// GateAddr is asked before a connection to a TLS service.
	GateAddr func(ctx context.Context, host string, port int) error
	// GateZone is asked before a zone transfer: zone is what is tested, host
	// and port are the name server.
	GateZone func(ctx context.Context, zone, host string, port int) error
	Resolver Resolver
	// UserAgent is sent with every HTTP request.
	UserAgent string

	// Roots are the certificate authorities the tls check trusts; the
	// system's when nil.
	Roots *x509.CertPool

	Rand io.Reader        // crypto/rand when nil
	Now  func() time.Time // time.Now when nil
}

// Input is what the agent asked for.
type Input struct {
	Check string
	// URL is the page or endpoint of cors, open_redirect and
	// graphql_introspection, and optionally the bucket of bucket_listing.
	URL string
	// Host is the host of subdomain_takeover, host or host:port of tls and
	// the zone of zone_transfer.
	Host string
	// Param names the query parameter open_redirect writes to.
	Param string
	// Bucket is a bucket name for bucket_listing, in place of URL.
	Bucket string
	// NameServer limits zone_transfer to one server.
	NameServer string
	// Headers are added to the requests of cors, open_redirect and
	// graphql_introspection, for a page behind a session.
	Headers map[string]string
}

// Step is one thing a check sent and what came back.
type Step struct {
	What      string `json:"what"`
	Sent      string `json:"sent,omitempty"`
	Status    int    `json:"status,omitempty"`
	Seen      string `json:"seen,omitempty"`
	TrafficID string `json:"traffic_id,omitempty"`
	Hit       bool   `json:"hit,omitempty"`

	marker string
}

// ReadyClaim is a claim the agent can pass to report_finding as it is.
type ReadyClaim struct {
	Title string       `json:"title"`
	Claim verify.Claim `json:"claim"`
}

// Zone is the content of one zone transfer, for the caller to store.
type Zone struct {
	Zone    string
	Server  string
	Records []verify.ZoneRecord
}

// Result is the outcome of one check.
type Result struct {
	Check   string         `json:"check"`
	Target  string         `json:"target"`
	Verdict string         `json:"verdict"`
	Summary string         `json:"summary"`
	Steps   []*Step        `json:"steps,omitempty"`
	Claims  []ReadyClaim   `json:"claims,omitempty"`
	Details map[string]any `json:"details,omitempty"`
	Notes   []string       `json:"notes,omitempty"`

	// Zones holds what zone_transfer read. It is not part of the JSON: a
	// zone can run to thousands of records.
	Zones []Zone `json:"-"`
}

// InputError is a request a check cannot act on.
type InputError struct{ Detail string }

func (e *InputError) Error() string { return e.Detail }

func inputErr(format string, args ...any) *InputError {
	return &InputError{Detail: fmt.Sprintf(format, args...)}
}

type run struct {
	ctx     context.Context
	env     Env
	in      Input
	out     *Result
	sent    int
	refused error // the first scope refusal
}

// Run performs one check. The error is an *InputError; every other outcome,
// a target that does not answer included, is a Result.
func Run(ctx context.Context, in Input, env Env) (*Result, error) {
	if env.Now == nil {
		env.Now = time.Now
	}
	in.Check = strings.ToLower(strings.TrimSpace(in.Check))
	r := &run{ctx: ctx, env: env, in: in, out: &Result{Check: in.Check, Verdict: VerdictNotFound}}
	var err error
	switch in.Check {
	case CheckCORS:
		err = r.cors()
	case CheckOpenRedirect:
		err = r.openRedirect()
	case CheckGraphQL:
		err = r.graphql()
	case CheckBucket:
		err = r.bucket()
	case CheckTakeover:
		err = r.takeover()
	case CheckZoneTransfer:
		err = r.zoneTransfer()
	case CheckTLS:
		err = r.tls()
	case "":
		return nil, inputErr("check is required; one of: %s", strings.Join(Checks(), ", "))
	default:
		return nil, inputErr("unknown check %q; one of: %s", in.Check, strings.Join(Checks(), ", "))
	}
	if err != nil {
		var ie *InputError
		if errors.As(err, &ie) {
			return nil, ie
		}
		// A check stops early when it cannot send; what it saw so far stands.
		r.stopped(err)
	}
	if len(r.out.Claims) > 0 {
		r.note("A claim above is ready for report_finding: pass it as the finding's claim. The server then repeats the check with values of its own; the finding counts once that succeeds.")
	}
	return r.out, nil
}

// stopped turns an error that ended a check into its verdict, unless the
// check had already seen what it was looking for.
func (r *run) stopped(err error) {
	if r.out.Verdict == VerdictFinding || r.out.Verdict == VerdictCandidate {
		r.note("The check stopped early: %s", plain(err.Error(), 200))
		return
	}
	switch {
	case errors.Is(err, errLimit):
		// What was tried stands; the forms it did not reach are unknown.
		r.note("The check stopped at its limit of %d requests. Narrow it, for example by naming the parameter, to try the forms it did not reach.", maxRequests)
		if r.out.Summary == "" {
			r.out.Summary = "Nothing the check tried within its request limit was accepted."
		}
	case errors.Is(err, ErrOutOfScope):
		r.out.Verdict = VerdictOutOfScope
		r.out.Summary = "The task's scope rules did not let the check reach the target: " + plain(err.Error(), 240)
	case r.ctx.Err() != nil:
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "The check ran out of time."
	default:
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "The check could not run: " + plain(err.Error(), 240)
	}
}

func (r *run) note(format string, args ...any) {
	r.out.Notes = append(r.out.Notes, fmt.Sprintf(format, args...))
}

func (r *run) detail(key string, value any) {
	if r.out.Details == nil {
		r.out.Details = map[string]any{}
	}
	r.out.Details[key] = value
}

func (r *run) claim(title string, c verify.Claim) {
	r.out.Claims = append(r.out.Claims, ReadyClaim{Title: title, Claim: c})
}

const nonceAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// nonce returns length lowercase letters and digits, the first a letter, so
// the value is also a DNS label and a GraphQL name.
func (r *run) nonce(length int) string {
	raw := make([]byte, length)
	if r.env.Rand != nil {
		if _, err := io.ReadFull(r.env.Rand, raw); err != nil {
			_, _ = crand.Read(raw)
		}
	} else {
		_, _ = crand.Read(raw)
	}
	out := make([]byte, length)
	for i, b := range raw {
		if i == 0 {
			out[i] = nonceAlphabet[int(b)%26]
			continue
		}
		out[i] = nonceAlphabet[int(b)%len(nonceAlphabet)]
	}
	return string(out)
}

func (r *run) foreignHost() string { return r.nonce(12) + "." + reservedZone }

// target parses the URL of a web check.
func (r *run) target() (*url.URL, error) {
	raw := strings.TrimSpace(r.in.URL)
	if raw == "" {
		return nil, inputErr("url is required for check %s", r.in.Check)
	}
	return parseURL(raw)
}

func parseURL(raw string) (*url.URL, error) {
	if len(raw) > maxURL {
		return nil, inputErr("url is longer than %d bytes", maxURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, inputErr("url is not a URL: %v", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, inputErr("url must be an absolute http or https URL")
	}
	if u.User != nil {
		return nil, inputErr("url must not carry credentials; pass them in headers")
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// requestTarget is the origin-form target of u with the given raw query.
func requestTarget(u *url.URL, rawQuery string) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if rawQuery == "" {
		return path
	}
	return path + "?" + rawQuery
}

// refusedHeaders are set by the checks or by the transport.
var refusedHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"origin": true, "accept-encoding": true, "user-agent": true, "x-request-id": true,
}

// callerHeaders returns the agent's headers in a fixed order.
func (r *run) callerHeaders() ([]verify.HeaderField, error) {
	if len(r.in.Headers) > maxHeaders {
		return nil, inputErr("headers holds more than %d entries", maxHeaders)
	}
	names := make([]string, 0, len(r.in.Headers))
	for name := range r.in.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]verify.HeaderField, 0, len(names))
	for _, name := range names {
		value := r.in.Headers[name]
		if name == "" || strings.ContainsAny(name, " \t\r\n:()<>@,;\\\"/[]?={}") {
			return nil, inputErr("header name %q is not usable", plain(name, 60))
		}
		if strings.ContainsAny(value, "\r\n\x00") || len(value) > maxHeader {
			return nil, inputErr("the value of header %s holds a line break or is longer than %d bytes", name, maxHeader)
		}
		if refusedHeaders[strings.ToLower(name)] {
			return nil, inputErr("header %s is set by the check itself; leave it out", name)
		}
		out = append(out, verify.HeaderField{Name: name, Value: value})
	}
	return out, nil
}

// request builds one request to u. headers come after the fixed ones.
func (r *run) request(method string, u *url.URL, target string, headers []verify.HeaderField, body []byte) (*verify.Request, string) {
	marker := r.nonce(16)
	req := &verify.Request{Method: method, Scheme: u.Scheme, Authority: u.Host, HostLine: u.Host, Target: target, Body: body}
	if r.env.UserAgent != "" {
		req.Header = append(req.Header, verify.HeaderField{Name: "User-Agent", Value: r.env.UserAgent})
	}
	req.Header = append(req.Header, verify.HeaderField{Name: "Accept", Value: "*/*"}, verify.HeaderField{Name: markerHeader, Value: marker})
	req.Header = append(req.Header, headers...)
	return req, marker
}

// send sends one request and records the step. The error means the check
// cannot go on: the budget is spent, the scope refused, or the context ended.
// A target that does not answer is a step with no status and no error, so a
// check can try its next form.
func (r *run) send(what, sent string, req *verify.Request, marker string) (*verify.Response, *Step, error) {
	step := &Step{What: what, Sent: sent, marker: marker}
	if r.env.Send == nil {
		return nil, step, errors.New("this build cannot send requests for a check")
	}
	if r.sent >= maxRequests {
		return nil, step, errLimit
	}
	if err := r.ctx.Err(); err != nil {
		return nil, step, err
	}
	r.sent++
	r.out.Steps = append(r.out.Steps, step)
	resp, err := r.env.Send(r.ctx, req)
	if err != nil {
		step.Seen = "no response: " + plain(err.Error(), 160)
		if errors.Is(err, ErrOutOfScope) || r.ctx.Err() != nil {
			return nil, step, err
		}
		return nil, step, nil
	}
	step.Status = resp.Status
	return resp, step, nil
}

// trafficID fills in where the step's exchange was recorded and returns it.
func (r *run) trafficID(step *Step) string {
	if step.TrafficID == "" && r.env.TrafficID != nil && step.marker != "" {
		step.TrafficID = r.env.TrafficID(r.ctx, step.marker)
	}
	return step.TrafficID
}

// unrecorded notes, once, that a hit has no claim because the exchange is not
// in the traffic store.
func (r *run) unrecorded() {
	const text = "The exchange that showed it is not in the traffic store (recording is off, or the request did not pass the recording proxy), so no claim is given. Repeat the request with recording on and file the claim with its traffic ID."
	for _, n := range r.out.Notes {
		if n == text {
			return
		}
	}
	r.out.Notes = append(r.out.Notes, text)
}

// plain makes text the target wrote safe to show: printable ASCII on one
// line, cut at limit.
func plain(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < limit; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b.WriteByte(c)
	}
	if b.Len() < len(s) {
		b.WriteString("...")
	}
	return b.String()
}

// hostPort reads "host" or "host:port".
func hostPort(raw string, port int) (string, int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, inputErr("host is required")
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/ \t\r\n@?#") {
		return "", 0, inputErr("host must be a host name or host:port, without a scheme or a path")
	}
	host := raw
	if h, p, err := net.SplitHostPort(raw); err == nil {
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' || n > 65535 {
				n = -1
				break
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 65535 {
			return "", 0, inputErr("host has no usable port: %q", p)
		}
		host, port = h, n
	} else if strings.Count(raw, ":") == 1 {
		return "", 0, inputErr("host %q is not host:port", raw)
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" {
		return "", 0, inputErr("host is empty")
	}
	return host, port, nil
}
