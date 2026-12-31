package hop

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/hoplink"
)

// Defaults of a hop.
const (
	DefaultMaxTunnels  = 256
	DefaultIdle        = 10 * time.Minute
	DefaultDialTimeout = 10 * time.Second

	headerTimeout = 10 * time.Second
	lookupTimeout = 5 * time.Second
	maxHeader     = 8 << 10
	// A name may resolve to many addresses; the hop tries the first few.
	maxTries = 3
	// Connections that have not shown a token yet are counted too, so that a
	// crowd of them cannot take every descriptor of the host.
	spareConns = 64
)

// Config is what a hop is started with.
type Config struct {
	Identity *Identity
	Scope    *Scope
	Audit    *Audit
	// Log takes what is not part of the record: starting, stopping, a wrong
	// token, a record that cannot be written. Nil discards it.
	Log *slog.Logger
	// MaxTunnels is the number of tunnels open at one time.
	MaxTunnels int
	// Idle is how long a tunnel may carry nothing before it is closed.
	Idle time.Duration
	// DialTimeout is how long a connection to a target may take.
	DialTimeout time.Duration

	// Lookup resolves a name. Nil is the resolver of the host.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects to an address the scope let through. Nil is a connection
	// from this host, checked once more as it is made.
	Dial func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	// Own lists the addresses of this host, which the hop never connects to.
	// Nil reads them from the interfaces.
	Own func() []netip.Addr
}

// Server is a running hop.
type Server struct {
	cfg   Config
	gate  *gate
	log   *slog.Logger
	http  *http.Server
	sem   chan struct{}
	since time.Time

	next     atomic.Uint64
	open     atomic.Int64
	lastWarn atomic.Int64

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// New checks cfg and returns a hop that is not listening yet.
func New(cfg Config) (*Server, error) {
	if cfg.Identity == nil || cfg.Scope == nil || cfg.Audit == nil {
		return nil, errors.New("a hop needs an identity, a scope and a record")
	}
	if cfg.MaxTunnels <= 0 {
		cfg.MaxTunnels = DefaultMaxTunnels
	}
	if cfg.Idle <= 0 {
		cfg.Idle = DefaultIdle
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.Lookup == nil {
		cfg.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if cfg.Own == nil {
		cfg.Own = interfaceAddrs
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	own := map[netip.Addr]struct{}{}
	for _, a := range cfg.Own() {
		own[a.Unmap()] = struct{}{}
	}
	s := &Server{
		cfg:   cfg,
		gate:  &gate{scope: cfg.Scope, own: own, lookup: cfg.Lookup},
		log:   log,
		sem:   make(chan struct{}, cfg.MaxTunnels),
		since: time.Now().UTC().Truncate(time.Second),
		conns: map[net.Conn]struct{}{},
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       headerTimeout,
		MaxHeaderBytes:    maxHeader,
		// A tunnel takes the connection over, which HTTP/2 does not allow.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// Handshakes that fail are what every scanner of the port produces.
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	return s, nil
}

func interfaceAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// Serve answers on ln until Close. The listener is wrapped in TLS here: the
// hop speaks nothing else.
func (s *Server) Serve(ln net.Listener) error {
	limited := &limitListener{Listener: ln, sem: make(chan struct{}, s.cfg.MaxTunnels+spareConns)}
	err := s.http.Serve(tls.NewListener(limited, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.cfg.Identity.Cert},
		NextProtos:   []string{"http/1.1"},
	}))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops the hop and ends every tunnel.
func (s *Server) Close() error {
	err := s.http.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.conns = nil
	s.mu.Unlock()
	return err
}

func (s *Server) track(conns ...net.Conn) func() {
	s.mu.Lock()
	closed := s.conns == nil
	if !closed {
		for _, c := range conns {
			s.conns[c] = struct{}{}
		}
	}
	s.mu.Unlock()
	if closed {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	return func() {
		s.mu.Lock()
		for _, c := range conns {
			delete(s.conns, c)
		}
		s.mu.Unlock()
	}
}

// ServeHTTP answers a caller. Whoever does not show the token gets the answer
// any server gives for a page it does not have: nothing in it says what is
// listening here, and there is no page that answers without the token.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorised(r) {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		s.tunnel(w, r)
	case r.Method == http.MethodGet && r.URL.Path == hoplink.StatusPath:
		s.status(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) authorised(r *http.Request) bool {
	header := r.Header.Get("Proxy-Authorization")
	if header == "" {
		return false
	}
	ok := false
	if scheme, value, found := strings.Cut(header, " "); found && strings.EqualFold(scheme, "Basic") {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value)); err == nil {
			if _, token, found := strings.Cut(string(raw), ":"); found {
				ok = s.cfg.Identity.Accepts(token)
			}
		}
	}
	if !ok {
		// Somebody knows there is a proxy here and is guessing. One line a
		// second is enough to see it without filling the disk.
		now := time.Now().Unix()
		if last := s.lastWarn.Load(); now != last && s.lastWarn.CompareAndSwap(last, now) {
			s.log.Warn("a request showed a token that is not this hop's", "client", clientOf(r))
		}
	}
	return ok
}

func clientOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func answer(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, reason+"\n")
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	_ = json.NewEncoder(w).Encode(hoplink.Status{
		Scope:   s.cfg.Scope.Entries(),
		Tunnels: int(s.open.Load()),
		Since:   s.since,
		Client:  clientOf(r),
	})
}

// record writes a line that reports something already decided. The line that
// has to be written before anything happens is written in tunnel itself.
func (s *Server) record(e Event) {
	if err := s.cfg.Audit.Write(e); err != nil {
		s.log.Error("the record cannot be written", "error", err.Error())
	}
}

func dialReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "the connection timed out"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		if op.Timeout() {
			return "the connection timed out"
		}
		return op.Err.Error()
	}
	return "the connection failed"
}

func (s *Server) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	portNum, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil || portNum == 0 || host == "" {
		answer(w, http.StatusBadRequest, "the destination is not a host and a port")
		return
	}
	base := Event{ID: s.next.Add(1), Client: clientOf(r), Host: host, Port: port}

	lctx, cancel := context.WithTimeout(r.Context(), lookupTimeout)
	addrs, reason, err := s.gate.decide(lctx, host)
	cancel()
	if err != nil {
		e := base
		e.Event, e.Reason = EventFailed, err.Error()
		s.record(e)
		answer(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(addrs) == 0 {
		e := base
		e.Event, e.Reason = EventRefused, reason
		s.record(e)
		answer(w, http.StatusForbidden, reason)
		return
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		answer(w, http.StatusServiceUnavailable, "the hop has as many tunnels open as it takes")
		return
	}

	var target net.Conn
	var used netip.Addr
	var dialErr error
	for i, a := range addrs {
		if i == maxTries {
			break
		}
		// The line goes into the record before the connection is made. A hop
		// that cannot say what it is about to do does not do it.
		e := base
		e.Event, e.Addr = EventOpen, a.String()
		if err := s.cfg.Audit.Write(e); err != nil {
			s.log.Error("the record cannot be written, so no tunnel is opened", "error", err.Error())
			answer(w, http.StatusServiceUnavailable, "the hop cannot write its record")
			return
		}
		dctx, cancel := context.WithTimeout(r.Context(), s.cfg.DialTimeout)
		target, dialErr = s.dial(dctx, netip.AddrPortFrom(a, uint16(portNum)))
		cancel()
		if dialErr == nil {
			used = a
			break
		}
		e.Event, e.Reason = EventFailed, dialReason(dialErr)
		s.record(e)
	}
	if target == nil {
		code := http.StatusBadGateway
		if reason := dialReason(dialErr); strings.Contains(reason, "timed out") {
			code = http.StatusGatewayTimeout
		}
		answer(w, code, dialReason(dialErr))
		return
	}
	defer target.Close()
	// Counted from here, so that a caller who has its answer finds the tunnel
	// in the status.
	s.open.Add(1)
	defer s.open.Add(-1)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		answer(w, http.StatusInternalServerError, "the connection cannot be taken over")
		return
	}
	client, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	defer s.track(client, target)()
	_ = client.SetDeadline(time.Time{})
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	// What the caller sent right behind its request is already in the buffer.
	var fromClient io.Reader = client
	if n := rw.Reader.Buffered(); n > 0 {
		fromClient = io.MultiReader(io.LimitReader(rw.Reader, int64(n)), client)
	}

	start := time.Now()
	up, down := pipe(client, fromClient, target, s.cfg.Idle)

	e := base
	e.Event, e.Addr, e.Up, e.Down = EventClose, used.String(), up, down
	e.Millis = time.Since(start).Milliseconds()
	s.record(e)
}

func (s *Server) dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if s.cfg.Dial != nil {
		return s.cfg.Dial(ctx, to)
	}
	d := &net.Dialer{Control: s.control}
	return d.DialContext(ctx, "tcp", to.String())
}

// control looks at the address once more at the moment the connection is
// made. The hop connects to the address it checked and not to a name, so this
// sees the same address again; it is there so that no later change to the code
// above can connect to an address nobody checked.
func (s *Server) control(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if s.gate.never(to.Addr().Unmap()) {
		return errors.New(reasonNever)
	}
	return nil
}

// pipe carries bytes both ways until both directions have ended or nothing
// has moved for idle. It returns the bytes sent to the target and received
// from it.
func pipe(client net.Conn, fromClient io.Reader, target net.Conn, idle time.Duration) (up, down int64) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	stop := make(chan struct{})
	go func() {
		tick := time.NewTicker(max(idle/4, 10*time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if time.Since(time.Unix(0, last.Load())) >= idle {
					_ = client.Close()
					_ = target.Close()
					return
				}
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	// A direction that ends cleanly leaves the other one open: a side that has
	// sent everything may still be reading. One that breaks ends both.
	end := func(dst net.Conn, clean bool) {
		if clean {
			endWrite(dst)
			return
		}
		_ = client.Close()
		_ = target.Close()
	}
	go func() {
		defer wg.Done()
		var clean bool
		up, clean = carry(target, fromClient, &last)
		end(target, clean)
	}()
	go func() {
		defer wg.Done()
		var clean bool
		down, clean = carry(client, target, &last)
		end(client, clean)
	}()
	wg.Wait()
	close(stop)
	return up, down
}

// carry copies until src ends. clean says it ended with an end of stream and
// not with an error on either side.
func carry(dst io.Writer, src io.Reader, last *atomic.Int64) (n int64, clean bool) {
	buf := make([]byte, 32<<10)
	for {
		nr, err := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			n += int64(nw)
			last.Store(time.Now().UnixNano())
			if werr != nil {
				return n, false
			}
		}
		if err != nil {
			return n, errors.Is(err, io.EOF)
		}
	}
}

// endWrite tells the far end that nothing more comes this way.
func endWrite(c net.Conn) {
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
		return
	}
	_ = c.Close()
}

// limitListener keeps the number of connections, with a token or without,
// under a bound.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
