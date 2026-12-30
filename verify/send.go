package verify

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Response is what the verifier read back from one request.
type Response struct {
	Status    int
	Header    http.Header
	Body      []byte // content-decoded, capped at the sender's limit
	Truncated bool
	Latency   time.Duration // from sending the request to reading the last body byte
}

// ContentType returns the response media type header.
func (r *Response) ContentType() string {
	if r == nil {
		return ""
	}
	return r.Header.Get("Content-Type")
}

// Head renders the status line and headers in the traffic store's text form.
func (r *Response) Head() string {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", r.Status)
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range r.Header[name] {
			fmt.Fprintf(&b, "%s: %s\n", name, value)
		}
	}
	return b.String()
}

// Raw renders the whole response: the head, a blank line, the body.
func (r *Response) Raw() []byte {
	var b bytes.Buffer
	b.WriteString(r.Head())
	b.WriteByte('\n')
	b.Write(r.Body)
	return b.Bytes()
}

// Sender sends one request and returns the response. Implementations do not
// follow redirects: an oracle judges the response to the request it built.
type Sender interface {
	Send(ctx context.Context, r *Request) (*Response, error)
}

const (
	defaultRequestTimeout = 30 * time.Second
	defaultMaxBody        = 2 << 20
)

// HTTPSender is the Sender used in production and in tests. The caller supplies
// the transport, which decides the egress path (recording proxy, upstream
// proxy, dial guards).
type HTTPSender struct {
	Transport http.RoundTripper
	Timeout   time.Duration // per request; 30 s when zero
	MaxBody   int64         // response body cap; 2 MiB when zero
}

// Send implements Sender.
func (s *HTTPSender) Send(ctx context.Context, r *Request) (*Response, error) {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	maxBody := s.MaxBody
	if maxBody <= 0 {
		maxBody = defaultMaxBody
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	transport := s.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	req, err := r.HTTP(ctx, s.viaHTTPProxy(r))
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var reader io.Reader = resp.Body
	// The transport decodes gzip itself unless compression is disabled or the
	// request named an Accept-Encoding; in both cases the header is still here.
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") && r.Method != http.MethodHead {
		zr, zerr := gzip.NewReader(resp.Body)
		if zerr != nil {
			return nil, fmt.Errorf("decode gzip response: %w", zerr)
		}
		defer zr.Close()
		reader = zr
	}
	out := &Response{Status: resp.StatusCode, Header: resp.Header.Clone()}
	if r.Method != http.MethodHead {
		data, rerr := io.ReadAll(io.LimitReader(reader, maxBody+1))
		if int64(len(data)) > maxBody {
			out.Truncated = true
			data = data[:maxBody]
		}
		if rerr != nil && len(data) == 0 {
			return nil, fmt.Errorf("read response: %w", rerr)
		}
		out.Body = data
	}
	out.Latency = time.Since(started)
	return out, nil
}

// viaHTTPProxy reports whether the transport will hand this request to an HTTP
// proxy. Only *http.Transport exposes that; any other transport is treated as
// direct.
func (s *HTTPSender) viaHTTPProxy(r *Request) bool {
	tr, ok := s.Transport.(*http.Transport)
	if !ok || tr == nil || tr.Proxy == nil || r.Scheme != "http" {
		return false
	}
	probe, err := http.NewRequest(http.MethodGet, r.Scheme+"://"+r.Authority+"/", nil)
	if err != nil {
		return false
	}
	proxyURL, err := tr.Proxy(probe)
	if err != nil || proxyURL == nil {
		return false
	}
	return strings.EqualFold(proxyURL.Scheme, "http") || strings.EqualFold(proxyURL.Scheme, "https")
}
