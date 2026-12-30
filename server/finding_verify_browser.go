package server

import (
	"bufio"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/artex/verify"
)

// The browser_exec oracle loads a page in headless Chromium. Chromium is run
// by a small Node script (finding_verify_browser.js) through Playwright, both
// of which the image ships. The bare binary on a machine without them reports
// the browser as unavailable and the claim stays unverifiable.
//
// A browser fetches whatever a page tells it to: scripts, images, redirects.
// To keep a visit inside the task's scope the browser is given one proxy, the
// visitProxy below, which runs in this process for the length of the visit and
// forwards requests to the target's host only. Everything else is refused
// there, whatever the page or the browser tries.

//go:embed finding_verify_browser.js
var browserHarness string

// gateRefusedHeader marks an answer the visit proxy wrote itself.
const gateRefusedHeader = "X-Artex-Verifier-Refused"

const (
	browserVisitTimeout = 75 * time.Second
	browserNavTimeout   = 25 * time.Second
	browserSettle       = 4 * time.Second
	browserBodyCap      = 512 << 10
	browserMaxRequests  = 80
	browserDialTimeout  = 15 * time.Second
)

// browserExecutables are tried, in order, when Playwright has no browser of
// its own to start.
var browserExecutables = []string{"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"}

// headlessBrowser implements verify.Browser for one verification.
type headlessBrowser struct {
	upstream *url.URL    // the recording or global proxy; nil for a direct connection
	live     func() bool // nil, or whether the task may still send
	// scope, when set, decides on each request of the page: the host and what
	// the block rules see as the URL.
	scope func(host, target string) error
}

type browserCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type browserInput struct {
	URL            string            `json:"url"`
	Origin         string            `json:"origin"`
	Method         string            `json:"method"`
	Headers        map[string]string `json:"headers"`
	ContextHeaders map[string]string `json:"context_headers"`
	Cookies        []browserCookie   `json:"cookies"`
	BodyB64        string            `json:"body_b64,omitempty"`
	Function       string            `json:"function"`
	Proxy          string            `json:"proxy"`
	Executables    []string          `json:"executables"`
	NavTimeoutMS   int64             `json:"nav_timeout_ms"`
	SettleMS       int64             `json:"settle_ms"`
	BodyCap        int               `json:"body_cap"`
}

type browserOutput struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
	Calls  []struct {
		FrameURL string `json:"frame_url"`
	} `json:"calls"`
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers"`
	BodyB64  string            `json:"body_b64"`
	FinalURL string            `json:"final_url"`
	NavError string            `json:"nav_error"`
}

// Headers a browser sets for itself or that describe one connection.
var browserOwnHeaders = map[string]bool{
	"host": true, "content-length": true, "connection": true, "accept-encoding": true,
	"upgrade-insecure-requests": true, "sec-fetch-site": true, "sec-fetch-mode": true,
	"sec-fetch-dest": true, "sec-fetch-user": true, "if-none-match": true, "if-modified-since": true,
}

// Visit implements verify.Browser.
func (b *headlessBrowser) Visit(ctx context.Context, v verify.Visit) (verify.VisitResult, error) {
	node, err := exec.LookPath("node")
	if err != nil {
		return verify.VisitResult{}, fmt.Errorf("node is not installed: %w", verify.ErrBrowserUnavailable)
	}
	req := v.Request
	if !strings.EqualFold(req.HostLine, req.Authority) {
		return verify.VisitResult{}, fmt.Errorf("the recorded request sends Host %q to %s; a browser cannot load a page under another Host header", req.HostLine, req.Authority)
	}
	origin, err := url.Parse(req.Scheme + "://" + req.Authority)
	if err != nil || origin.Hostname() == "" {
		return verify.VisitResult{}, errors.New("the recorded request has no usable host")
	}

	gate := &visitProxy{host: normalizeProxyHost(origin.Hostname()), upstream: b.upstream, live: b.live, scope: b.scope, max: browserMaxRequests}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return verify.VisitResult{}, fmt.Errorf("the visit proxy could not listen: %w", err)
	}
	proxyServer := &http.Server{Handler: gate, ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = proxyServer.Serve(listener) }()
	defer func() {
		_ = proxyServer.Close()
		gate.closeTunnels()
	}()

	in := browserInput{
		URL: req.URL(), Origin: origin.String(), Method: req.Method,
		Headers: map[string]string{}, ContextHeaders: map[string]string{}, Cookies: []browserCookie{},
		Function: v.Function, Proxy: "http://" + listener.Addr().String(), Executables: browserExecutables,
		NavTimeoutMS: browserNavTimeout.Milliseconds(), SettleMS: browserSettle.Milliseconds(), BodyCap: browserBodyCap,
	}
	if v.Fragment != "" {
		in.URL += "#" + v.Fragment
	}
	if len(req.Body) > 0 {
		in.BodyB64 = base64.StdEncoding.EncodeToString(req.Body)
	}
	for _, h := range req.Header {
		name := strings.ToLower(h.Name)
		if browserOwnHeaders[name] {
			continue
		}
		in.Headers[name] = h.Value
		switch name {
		case "cookie":
			// The page's own requests carry the session as well.
			for _, pair := range strings.Split(h.Value, ";") {
				if cname, cvalue, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && cname != "" {
					in.Cookies = append(in.Cookies, browserCookie{Name: cname, Value: cvalue})
				}
			}
		case "authorization":
			in.ContextHeaders[name] = h.Value
		}
	}

	dir, err := os.MkdirTemp("", "artex-verify-browser-")
	if err != nil {
		return verify.VisitResult{}, fmt.Errorf("no work directory for the browser: %w", err)
	}
	defer os.RemoveAll(dir)
	script, inPath, outPath := filepath.Join(dir, "visit.js"), filepath.Join(dir, "input.json"), filepath.Join(dir, "output.json")
	raw, _ := json.Marshal(in)
	if err := os.WriteFile(script, []byte(browserHarness), 0o600); err != nil {
		return verify.VisitResult{}, err
	}
	if err := os.WriteFile(inPath, raw, 0o600); err != nil {
		return verify.VisitResult{}, err
	}

	runCtx, cancel := context.WithTimeout(ctx, browserVisitTimeout)
	defer cancel()
	cmd := exec.Command(node, script, inPath, outPath)
	cmd.Dir = dir
	// The browser's profile, cache and crash files stay in the work directory
	// and go with it.
	cmd.Env = toolguard.MergeEnv(os.Environ(), []string{"HOME=" + dir, "TMPDIR=" + dir, "XDG_CONFIG_HOME=" + dir, "XDG_CACHE_HOME=" + dir})
	started := time.Now()
	res := toolguard.Run(runCtx, toolguard.FromEnv(), cmd)
	latency := time.Since(started)

	var out browserOutput
	data, readErr := os.ReadFile(outPath)
	if readErr != nil || json.Unmarshal(data, &out) != nil {
		detail := strings.TrimSpace(res.Output)
		if len(detail) > 300 {
			detail = detail[len(detail)-300:]
		}
		switch {
		case res.TimedOut:
			return verify.VisitResult{}, fmt.Errorf("the browser did not finish within %s", browserVisitTimeout)
		case strings.Contains(detail, "Cannot find module"):
			return verify.VisitResult{}, fmt.Errorf("playwright is not installed: %w", verify.ErrBrowserUnavailable)
		}
		return verify.VisitResult{}, fmt.Errorf("the browser run left no result (exit %d): %s", res.ExitCode, detail)
	}
	switch out.Error {
	case "":
	case "playwright_missing", "browser_missing":
		return verify.VisitResult{}, fmt.Errorf("%s (%s): %w", out.Error, out.Detail, verify.ErrBrowserUnavailable)
	default:
		return verify.VisitResult{}, fmt.Errorf("%s: %s", out.Error, out.Detail)
	}

	result := verify.VisitResult{Status: out.Status, Header: http.Header{}, FinalURL: out.FinalURL, NavError: out.NavError, Blocked: int(gate.blocked.Load()), Latency: latency}
	for name, value := range out.Headers {
		result.Header.Set(name, value)
	}
	result.Body, _ = base64.StdEncoding.DecodeString(out.BodyB64)
	for _, call := range out.Calls {
		result.Calls = append(result.Calls, verify.ScriptCall{FrameURL: call.FrameURL})
	}
	// Over plain HTTP the gate's refusal reaches the browser as a page. It is
	// not the target's answer: the page redirected off the target, or the task
	// stopped before the request was sent.
	// Only a plain-HTTP answer can come from the gate; inside a TLS tunnel the
	// header would be the target's own and means nothing.
	if result.Header.Get(gateRefusedHeader) != "" && strings.HasPrefix(strings.ToLower(result.FinalURL), "http://") {
		reason, _ := gate.refusedPage.Load().(string)
		result.Refused = strings.TrimSpace("the page request was not sent (" + reason + "); the navigation ended at " + result.FinalURL)
		result.Status, result.Header, result.Body, result.NavError = 0, http.Header{}, nil, result.Refused
	}
	if result.Status == 0 && result.NavError == "" {
		result.NavError = "the browser reported no response for the page"
	}
	return result, nil
}

// visitProxy is the forward proxy one page visit runs behind. It lets requests
// to one host through and refuses every other.
type visitProxy struct {
	host     string
	upstream *url.URL
	live     func() bool
	scope    func(host, target string) error
	max      int32

	requests atomic.Int32
	blocked  atomic.Int32
	// refusedPage is why the last refused request was refused; the header
	// below marks the refusal so the visit can tell it from the target's own
	// answer.
	refusedPage atomic.Value

	transportOnce sync.Once
	transport     *http.Transport

	mu      sync.Mutex
	tunnels map[net.Conn]struct{}
}

func normalizeProxyHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
}

// admit decides whether a request to hostport may leave. target is what the
// block rules see as its URL: the URL itself for a plain request, the origin
// for a tunnel, whose requests this proxy cannot read.
func (p *visitProxy) admit(hostport, target string) error {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if normalizeProxyHost(host) != p.host {
		p.blocked.Add(1)
		return fmt.Errorf("%s is not the host under verification", host)
	}
	if p.live != nil && !p.live() {
		p.blocked.Add(1)
		return errors.New("the task was paused or stopped")
	}
	if p.scope != nil {
		if err := p.scope(p.host, target); err != nil {
			p.blocked.Add(1)
			return err
		}
	}
	if p.requests.Add(1) > p.max {
		p.blocked.Add(1)
		return fmt.Errorf("the visit reached its limit of %d requests", p.max)
	}
	return nil
}

// dial opens a connection to the target: through the upstream proxy when one
// is configured, otherwise directly with the address guard of the Repeater.
func (p *visitProxy) dial(ctx context.Context, address string) (net.Conn, error) {
	return dialThrough(ctx, p.upstream, address)
}

func dialThrough(ctx context.Context, upstream *url.URL, address string) (net.Conn, error) {
	guarded := &net.Dialer{Timeout: browserDialTimeout, Control: repeaterBlockSensitiveDial}
	if upstream == nil {
		return guarded.DialContext(ctx, "tcp", address)
	}
	plain := &net.Dialer{Timeout: browserDialTimeout}
	switch strings.ToLower(upstream.Scheme) {
	case "socks5", "socks5h":
		dialer, err := proxy.FromURL(upstream, plain)
		if err != nil {
			return nil, err
		}
		if cd, ok := dialer.(proxy.ContextDialer); ok {
			return cd.DialContext(ctx, "tcp", address)
		}
		return dialer.Dial("tcp", address)
	case "http", "https":
		proxyAddr := upstream.Host
		if upstream.Port() == "" {
			port := "80"
			if strings.EqualFold(upstream.Scheme, "https") {
				port = "443"
			}
			proxyAddr = net.JoinHostPort(upstream.Hostname(), port)
		}
		conn, err := plain.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(upstream.Scheme, "https") {
			conn = tls.Client(conn, &tls.Config{ServerName: upstream.Hostname()})
		}
		connect := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
		if upstream.User != nil {
			password, _ := upstream.User.Password()
			connect.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(upstream.User.Username()+":"+password)))
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		if err := connect.Write(conn); err != nil {
			conn.Close()
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), connect)
		if err != nil {
			conn.Close()
			return nil, err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			return nil, fmt.Errorf("the proxy refused the tunnel to %s: %s", address, resp.Status)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
	return nil, fmt.Errorf("unsupported proxy scheme %q", upstream.Scheme)
}

func (p *visitProxy) roundTripper() *http.Transport {
	p.transportOnce.Do(func() {
		tr := &http.Transport{DisableCompression: true, ResponseHeaderTimeout: browserNavTimeout}
		if p.upstream != nil {
			tr.Proxy = http.ProxyURL(p.upstream)
		} else {
			tr.DialContext = (&net.Dialer{Timeout: browserDialTimeout, Control: repeaterBlockSensitiveDial}).DialContext
		}
		p.transport = tr
	})
	return p.transport
}

func (p *visitProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if !r.URL.IsAbs() || !strings.EqualFold(r.URL.Scheme, "http") {
		p.blocked.Add(1)
		http.Error(w, "this proxy forwards absolute http requests and CONNECT tunnels only", http.StatusBadRequest)
		return
	}
	if err := p.admit(r.URL.Host, r.URL.String()); err != nil {
		p.refusedPage.Store(err.Error())
		w.Header().Set(gateRefusedHeader, "1")
		http.Error(w, "refused by the verifier: "+err.Error(), http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, name := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(name)
	}
	resp, err := p.roundTripper().RoundTrip(out)
	if err != nil {
		http.Error(w, "the target did not answer: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for name, values := range resp.Header {
		if strings.EqualFold(name, gateRefusedHeader) {
			continue // only this proxy says that it refused something
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *visitProxy) tunnel(w http.ResponseWriter, r *http.Request) {
	if err := p.admit(r.Host, "https://"+r.Host+"/"); err != nil {
		http.Error(w, "refused by the verifier: "+err.Error(), http.StatusForbidden)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "tunnels are not supported here", http.StatusInternalServerError)
		return
	}
	upstream, err := p.dial(r.Context(), r.Host)
	if err != nil {
		http.Error(w, "the target did not answer: "+err.Error(), http.StatusBadGateway)
		return
	}
	client, _, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	p.track(client, upstream)
	go func() {
		_, _ = io.Copy(upstream, client)
		upstream.Close()
		client.Close()
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		client.Close()
		upstream.Close()
	}()
}

func (p *visitProxy) track(conns ...net.Conn) {
	p.mu.Lock()
	if p.tunnels == nil {
		p.tunnels = map[net.Conn]struct{}{}
	}
	for _, c := range conns {
		p.tunnels[c] = struct{}{}
	}
	p.mu.Unlock()
}

// closeTunnels ends every tunnel of the visit; a hijacked connection is not
// closed by stopping the HTTP server.
func (p *visitProxy) closeTunnels() {
	p.mu.Lock()
	for c := range p.tunnels {
		_ = c.Close()
	}
	p.tunnels = nil
	p.mu.Unlock()
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
}
