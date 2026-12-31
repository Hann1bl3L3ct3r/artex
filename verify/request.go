package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Recorded is one exchange as the traffic store holds it. ReqHead is the
// request line followed by one header per line; the bodies are complete unless
// the matching Truncated flag is set.
//
// A recording proxy stores a response body as it came off the wire. The caller
// decodes it where it can; RespEncoding names a content coding it could not
// remove, in which case RespBody is not readable text.
type Recorded struct {
	ID            string
	URL           string
	Method        string
	ReqHead       string
	ReqBody       []byte
	ReqTruncated  bool
	Status        int
	RespHead      string
	RespBody      []byte
	RespTruncated bool
	RespEncoding  string
}

// HeaderField is one request header. Order is kept so that a replay looks like
// the recorded request.
type HeaderField struct {
	Name  string
	Value string
}

// Request is a request the verifier is about to send. Scheme and Authority come
// from the recorded exchange and no substitution can change them, so a claim
// cannot redirect a replay to another host.
type Request struct {
	Method    string
	Scheme    string
	Authority string // host[:port] the connection goes to
	HostLine  string // recorded Host header; equals Authority unless the agent set one
	Target    string // origin-form request target, raw bytes as recorded
	Header    []HeaderField
	Body      []byte
}

// Headers that describe one connection or are recomputed for each send.
var droppedHeaders = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"transfer-encoding":   true,
	"te":                  true,
	"trailer":             true,
	"upgrade":             true,
	"content-length":      true,
	"proxy-authorization": true,
}

// ParseRecorded turns a recorded exchange into a replayable request.
func ParseRecorded(rec Recorded) (*Request, error) {
	if rec.ReqTruncated {
		return nil, errors.New("the recorded request body is stored truncated and cannot be replayed")
	}
	head := strings.ReplaceAll(rec.ReqHead, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(head, "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, errors.New("the recorded request has no request line")
	}
	parts := strings.SplitN(strings.TrimSpace(lines[0]), " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed recorded request line %q", lines[0])
	}
	req := &Request{Method: strings.ToUpper(parts[0]), Target: parts[1], Body: append([]byte(nil), rec.ReqBody...)}

	u, err := url.Parse(strings.TrimSpace(rec.URL))
	if err != nil || u.Host == "" {
		return nil, errors.New("the recorded exchange has no absolute URL")
	}
	req.Scheme = strings.ToLower(u.Scheme)
	if req.Scheme != "http" && req.Scheme != "https" {
		return nil, fmt.Errorf("recorded scheme %q cannot be replayed; only http and https", u.Scheme)
	}
	req.Authority = u.Host

	// The store records origin-form targets. Accept absolute-form too and reduce
	// it, so the authority always comes from the recorded URL.
	if i := strings.Index(req.Target, "://"); i > 0 && !strings.HasPrefix(req.Target, "/") {
		rest := req.Target[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			req.Target = rest[j:]
		} else {
			req.Target = "/"
		}
	}
	if strings.HasPrefix(req.Target, "?") {
		req.Target = "/" + req.Target
	}
	if !strings.HasPrefix(req.Target, "/") && req.Target != "*" {
		return nil, fmt.Errorf("recorded request target %q is not in origin form", req.Target)
	}

	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		lower := strings.ToLower(name)
		switch {
		case lower == "host":
			req.HostLine = value
		case droppedHeaders[lower]:
		case lower == "accept-encoding":
			// The verifier must be able to read the body. gzip is the one coding
			// it decodes, so advertise only that.
			req.Header = append(req.Header, HeaderField{Name: name, Value: "gzip"})
		default:
			req.Header = append(req.Header, HeaderField{Name: name, Value: value})
		}
	}
	if req.HostLine == "" {
		req.HostLine = req.Authority
	}
	return req, nil
}

// Clone returns a deep copy.
func (r *Request) Clone() *Request {
	c := *r
	c.Header = append([]HeaderField(nil), r.Header...)
	c.Body = append([]byte(nil), r.Body...)
	return &c
}

// URL is the absolute URL the request goes to, for logs and scope checks.
func (r *Request) URL() string { return r.Scheme + "://" + r.Authority + r.Target }

// Get returns the first header value with the given name.
func (r *Request) Get(name string) string {
	for _, h := range r.Header {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// occurrences counts find in the regions a payload may sit in: the request
// target, header values and the body. The method, the protocol and the Host
// header are not searched.
func (r *Request) occurrences(find string) (total int, where []string) {
	if n := strings.Count(r.Target, find); n > 0 {
		total += n
		where = append(where, fmt.Sprintf("request target x%d", n))
	}
	for _, h := range r.Header {
		if n := strings.Count(h.Value, find); n > 0 {
			total += n
			where = append(where, fmt.Sprintf("header %s x%d", h.Name, n))
		}
	}
	if n := bytes.Count(r.Body, []byte(find)); n > 0 {
		total += n
		where = append(where, fmt.Sprintf("body x%d", n))
	}
	return total, where
}

// CheckFind reports whether find occurs exactly once in the request.
func (r *Request) CheckFind(find string) *ClaimError {
	if find == "" {
		return claimErr(ReasonInvalidClaim, "inject.find is empty")
	}
	total, where := r.occurrences(find)
	switch {
	case total == 0:
		return claimErr(ReasonFindNotFound, "inject.find does not occur in the recorded request target, headers or body. Copy the payload byte for byte as it was sent, including its URL or JSON encoding")
	case total > 1:
		return claimErr(ReasonFindAmbiguous, "inject.find occurs %d times (%s); it must occur exactly once. Lengthen it with neighbouring characters until it is unique", total, strings.Join(where, ", "))
	}
	return nil
}

// Substitute returns a copy of the request with the single occurrence of find
// replaced by replacement. Nothing else changes; Content-Length is recomputed
// when the request is sent.
func (r *Request) Substitute(find, replacement string) (*Request, *ClaimError) {
	if err := r.CheckFind(find); err != nil {
		return nil, err
	}
	out := r.Clone()
	switch {
	case strings.Contains(out.Target, find):
		out.Target = strings.Replace(out.Target, find, replacement, 1)
		for i := 0; i < len(out.Target); i++ {
			if c := out.Target[i]; c <= 0x20 || c == 0x7f {
				return nil, claimErr(ReasonInvalidClaim, "the template puts a space or control character into the request target; URL-encode the template the way the recorded payload is encoded")
			}
		}
		if !strings.HasPrefix(out.Target, "/") && out.Target != "*" {
			return nil, claimErr(ReasonInvalidClaim, "the template must not replace the leading slash of the request target")
		}
	case bytes.Contains(out.Body, []byte(find)):
		out.Body = bytes.Replace(out.Body, []byte(find), []byte(replacement), 1)
	default:
		for i, h := range out.Header {
			if !strings.Contains(h.Value, find) {
				continue
			}
			value := strings.Replace(h.Value, find, replacement, 1)
			if strings.ContainsAny(value, "\r\n\x00") {
				return nil, claimErr(ReasonInvalidClaim, "the template puts a line break into header %s; a replayed header value must stay on one line", h.Name)
			}
			out.Header[i].Value = value
			break
		}
	}
	return out, nil
}

// credentialHeader reports whether a header carries who the caller is.
func credentialHeader(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "cookie", "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token",
		"x-session-token", "x-amz-security-token", "x-csrf-token", "x-xsrf-token":
		return true
	}
	return strings.Contains(lower, "auth") || strings.Contains(lower, "token") ||
		strings.Contains(lower, "session") || strings.Contains(lower, "apikey") || strings.Contains(lower, "api-key")
}

// credentialParts lists the request's credentials as comparable units: each
// cookie on its own, every other credential header whole.
func (r *Request) credentialParts() map[string]string {
	parts := map[string]string{}
	for _, h := range r.Header {
		if !credentialHeader(h.Name) {
			continue
		}
		lower := strings.ToLower(h.Name)
		if lower != "cookie" {
			parts["header:"+lower] = h.Value
			continue
		}
		for _, pair := range strings.Split(h.Value, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			name, value, _ := strings.Cut(pair, "=")
			parts["cookie:"+strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	return parts
}

// credentialDigest identifies a set of credentials without exposing them.
func credentialDigest(parts map[string]string) string {
	if len(parts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(parts))
	for k := range parts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%d:%s=%d:%s;", len(k), k, len(parts[k]), parts[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// withCredentials returns a copy that carries only the given credential parts.
// keep == nil removes every credential.
func (r *Request) withCredentials(keep map[string]string) *Request {
	out := r.Clone()
	out.Header = out.Header[:0]
	for _, h := range r.Header {
		if !credentialHeader(h.Name) {
			out.Header = append(out.Header, h)
			continue
		}
		lower := strings.ToLower(h.Name)
		if lower != "cookie" {
			if v, ok := keep["header:"+lower]; ok && v == h.Value {
				out.Header = append(out.Header, h)
			}
			continue
		}
		var kept []string
		for _, pair := range strings.Split(h.Value, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			name, value, _ := strings.Cut(pair, "=")
			if v, ok := keep["cookie:"+strings.TrimSpace(name)]; ok && v == strings.TrimSpace(value) {
				kept = append(kept, pair)
			}
		}
		if len(kept) > 0 {
			out.Header = append(out.Header, HeaderField{Name: h.Name, Value: strings.Join(kept, "; ")})
		}
	}
	return out
}

// Head renders the request line and headers in the traffic store's text form:
// one line each, no body.
func (r *Request) Head() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\nHost: %s\n", r.Method, r.Target, r.HostLine)
	for _, h := range r.Header {
		fmt.Fprintf(&b, "%s: %s\n", h.Name, h.Value)
	}
	if len(r.Body) > 0 {
		fmt.Fprintf(&b, "Content-Length: %d\n", len(r.Body))
	}
	return b.String()
}

// Raw renders the whole request: the head, a blank line, the body.
func (r *Request) Raw() []byte {
	var b bytes.Buffer
	b.WriteString(r.Head())
	b.WriteByte('\n')
	b.Write(r.Body)
	return b.Bytes()
}

// HTTP builds the outgoing request. viaHTTPProxy tells it that a plain-HTTP
// request will be handed to an HTTP proxy, which needs an absolute request
// target even when the path has to be sent byte for byte.
func (r *Request) HTTP(ctx context.Context, viaHTTPProxy bool) (*http.Request, error) {
	origin := r.Scheme + "://" + r.Authority
	rawPath, rawQuery, hasQuery := strings.Cut(r.Target, "?")
	if r.Target == "*" {
		rawPath, rawQuery, hasQuery = "*", "", false
	}

	var body io.Reader
	if len(r.Body) > 0 {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, origin, body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	// net/url re-encodes a path that is not in its canonical escaped form, which
	// would change the payload. When that would happen, send the path as Opaque
	// so it reaches the wire untouched.
	u, perr := url.Parse(origin + r.Target)
	doubleSlash := strings.HasPrefix(rawPath, "//")
	if perr != nil && doubleSlash {
		// Opaque cannot carry a path that starts with two slashes: net/http
		// would read it as an authority.
		return nil, fmt.Errorf("build request: %w", perr)
	}
	if perr == nil && (u.EscapedPath() == rawPath || doubleSlash) {
		u.RawQuery = rawQuery
		u.ForceQuery = hasQuery && rawQuery == ""
		u.Fragment, u.RawFragment = "", ""
		req.URL = u
	} else {
		ou := *req.URL
		ou.Path, ou.RawPath = "", ""
		ou.Opaque = rawPath
		if viaHTTPProxy && r.Scheme == "http" {
			ou.Opaque = "//" + r.Authority + rawPath
		}
		ou.RawQuery = rawQuery
		ou.ForceQuery = hasQuery && rawQuery == ""
		req.URL = &ou
	}

	req.Host = r.HostLine
	req.Header = make(http.Header, len(r.Header)+1)
	for _, h := range r.Header {
		req.Header.Add(h.Name, h.Value)
	}
	if req.Header.Get("User-Agent") == "" {
		// An empty value stops net/http from adding its own User-Agent, so a
		// request recorded without one is replayed without one.
		req.Header.Set("User-Agent", "")
	}
	if len(r.Body) > 0 {
		req.ContentLength = int64(len(r.Body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(r.Body)), nil }
	}
	return req, nil
}
