// Package hoplink is this installation's end of a hop: a forwarder the
// operator runs on another host, so that what is sent to the targets leaves
// from that host's address.
//
// A hop is named by one address,
//
//	https://hop:TOKEN@HOST:PORT/?pin=sha256:HEX
//
// which is the address of an HTTPS proxy with one more part. The pin is the
// SHA-256 of the public key in the hop's certificate. The certificate is
// self-signed, so the pin is the only thing that says the far end is the hop:
// a connection whose key does not match ends in the handshake, before the
// token is sent.
//
// The pin is also what keeps the address away from every other client in this
// program. A proxy client that does not know the pin would either refuse the
// certificate or, worse, accept any; so an address that carries one is dialled
// here and nowhere else.
package hoplink

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// User is the user name in a hop's address. The hop reads only the token.
	User = "hop"
	// StatusPath is the one path a hop answers besides a tunnel request.
	StatusPath = "/status"

	pinParam  = "pin"
	pinPrefix = "sha256:"

	dialTimeout      = 10 * time.Second
	handshakeTimeout = 10 * time.Second
	// answerTimeout covers the hop's own lookup and connection to the target.
	answerTimeout = 25 * time.Second
	maxReason     = 512
	maxStatus     = 64 << 10
)

// Pin is the SHA-256 of a certificate's public key (its SubjectPublicKeyInfo).
type Pin [sha256.Size]byte

// PinOf returns the pin of a certificate.
func PinOf(cert *x509.Certificate) Pin {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

func (p Pin) String() string { return pinPrefix + hex.EncodeToString(p[:]) }

// Address writes the address of a hop that listens on hostport.
func Address(hostport, token string, pin Pin) string {
	u := url.URL{
		Scheme:   "https",
		User:     url.UserPassword(User, token),
		Host:     hostport,
		Path:     "/",
		RawQuery: pinParam + "=" + pin.String(),
	}
	return u.String()
}

// IsHop reports whether a proxy address carries a pin. It does not say the
// address is well formed: Parse does. Anything with a pin is kept away from
// ordinary proxy clients, a malformed one too.
func IsHop(u *url.URL) bool {
	return u != nil && u.Query().Has(pinParam)
}

// IsHopAddress is IsHop for an address that has not been parsed yet.
func IsHopAddress(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && IsHop(u)
}

// SamePin reports whether two addresses are those of a hop and carry the same
// pin. That is what makes it safe to move a token from one to the other: the
// token still goes only to the holder of the key it was made for.
func SamePin(a, b *url.URL) bool {
	if !IsHop(a) || !IsHop(b) {
		return false
	}
	pa, pb := a.Query()[pinParam], b.Query()[pinParam]
	return len(pa) == 1 && len(pb) == 1 && pa[0] != "" && strings.EqualFold(pa[0], pb[0])
}

// Link is one hop as this end knows it.
type Link struct {
	addr  string
	token string
	pin   Pin
}

// Parse reads a hop's address.
func Parse(u *url.URL) (*Link, error) {
	if !IsHop(u) {
		return nil, errors.New("the address carries no pin, so it is not a hop")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("a pinned address must start with https://")
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, errors.New("the address of a hop needs a host and a port")
	}
	token := ""
	if u.User != nil {
		token, _ = u.User.Password()
	}
	if token == "" {
		return nil, errors.New("the address of a hop needs its token, written as hop:TOKEN@ before the host")
	}
	pins := u.Query()[pinParam]
	if len(pins) != 1 {
		return nil, errors.New("the address of a hop carries exactly one pin")
	}
	value, ok := strings.CutPrefix(strings.ToLower(pins[0]), pinPrefix)
	if !ok || len(value) != hex.EncodedLen(sha256.Size) {
		return nil, errors.New("the pin must be written as sha256: followed by 64 hexadecimal digits")
	}
	var pin Pin
	if _, err := hex.Decode(pin[:], []byte(value)); err != nil {
		return nil, errors.New("the pin must be written as sha256: followed by 64 hexadecimal digits")
	}
	return &Link{addr: u.Host, token: token, pin: pin}, nil
}

// ParseAddress is Parse for an address that has not been parsed yet.
func ParseAddress(raw string) (*Link, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("the address of the hop cannot be read")
	}
	return Parse(u)
}

// Addr is the host and port of the hop.
func (l *Link) Addr() string { return l.addr }

// Refused is the hop's answer to a destination its scope does not hold. The
// hop is working; the destination is not one it sends to.
type Refused struct {
	Target string
	Reason string
}

func (e *Refused) Error() string {
	return fmt.Sprintf("the hop refused %s: %s", e.Target, e.Reason)
}

// Unreachable is the hop's answer when it tried the destination and could not
// reach it. The hop is working; the target is not answering.
type Unreachable struct {
	Target string
	Reason string
}

func (e *Unreachable) Error() string {
	return fmt.Sprintf("the hop could not reach %s: %s", e.Target, e.Reason)
}

// IsRefused reports whether err is a hop's refusal of a destination.
func IsRefused(err error) bool {
	var r *Refused
	return errors.As(err, &r)
}

// Failed reports whether err says the hop itself is not usable: it cannot be
// reached, shows another key, or does not take the token. A refusal and an
// unreachable target say the opposite.
func Failed(err error) bool {
	if err == nil {
		return false
	}
	var r *Refused
	var u *Unreachable
	return !errors.As(err, &r) && !errors.As(err, &u)
}

func (l *Link) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The certificate is self-signed and names nothing. What is checked is
		// the key: the handshake proves the far end holds it, and
		// VerifyConnection that it is the pinned one.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the hop showed no certificate")
			}
			got := PinOf(cs.PeerCertificates[0])
			if subtle.ConstantTimeCompare(got[:], l.pin[:]) != 1 {
				return errors.New("the key shown is not the pinned one")
			}
			return nil
		},
	}
}

// connect opens the pinned connection. Every failure here says the hop is not
// usable, and reads "upstream proxy" so that it is counted as one.
func (l *Link) connect(ctx context.Context) (*tls.Conn, error) {
	raw, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", l.addr)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy: the hop at %s cannot be reached: %w", l.addr, err)
	}
	conn := tls.Client(raw, l.tlsConfig())
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, fmt.Errorf("upstream proxy: handshake with the hop at %s: %w", l.addr, err)
	}
	return conn, nil
}

func (l *Link) authorization() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(User+":"+l.token))
}

func deadlineFor(ctx context.Context, limit time.Duration) time.Time {
	deadline := time.Now().Add(limit)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		return d
	}
	return deadline
}

// checkTarget keeps anything but a host and a port out of the request line.
func checkTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%q is not a host and a port", target)
	}
	for _, r := range target {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("%q is not a host and a port", target)
		}
	}
	return nil
}

func readReason(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxReason))
	reason := strings.TrimSpace(string(b))
	if reason == "" {
		reason = resp.Status
	}
	return reason
}

// Dial opens a tunnel through the hop to target, a host and a port. The hop
// resolves the name itself.
func (l *Link) Dial(ctx context.Context, target string) (net.Conn, error) {
	if err := checkTarget(target); err != nil {
		return nil, err
	}
	conn, err := l.connect(ctx)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(deadlineFor(ctx, answerTimeout))
	request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Authorization: " + l.authorization() + "\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy: the hop at %s closed the connection: %w", l.addr, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy: the hop at %s gave no answer: %w", l.addr, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	case http.StatusForbidden:
		reason := readReason(resp)
		conn.Close()
		return nil, &Refused{Target: target, Reason: reason}
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		reason := readReason(resp)
		conn.Close()
		return nil, &Unreachable{Target: target, Reason: reason}
	case http.StatusNotFound:
		conn.Close()
		return nil, fmt.Errorf("upstream proxy: the hop at %s did not take the token", l.addr)
	default:
		reason := readReason(resp)
		conn.Close()
		return nil, fmt.Errorf("upstream proxy: the hop at %s is not taking tunnels: %s", l.addr, reason)
	}
}

// DialContext is Dial in the form an http.Transport takes.
func (l *Link) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("a hop carries TCP only, not %s", network)
	}
	return l.Dial(ctx, address)
}

// Status is what a hop says about itself to a caller that holds its token.
type Status struct {
	// Scope is the list of destinations the hop was started with.
	Scope []string `json:"scope"`
	// Tunnels is the number open now.
	Tunnels int `json:"tunnels"`
	// Since is when the hop started.
	Since time.Time `json:"since"`
	// Client is this end's address as the hop sees it.
	Client string `json:"client"`
	// Addr is the address of the hop this end reached. It is filled in here,
	// not by the hop.
	Addr string `json:"-"`
}

// Status asks the hop for its scope and state. It is the check that the hop
// is there, shows the pinned key and takes the token; it sends nothing to any
// target.
func (l *Link) Status(ctx context.Context) (Status, error) {
	var st Status
	conn, err := l.connect(ctx)
	if err != nil {
		return st, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadlineFor(ctx, answerTimeout))
	request := "GET " + StatusPath + " HTTP/1.1\r\nHost: " + l.addr + "\r\nProxy-Authorization: " + l.authorization() + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return st, fmt.Errorf("upstream proxy: the hop at %s closed the connection: %w", l.addr, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return st, fmt.Errorf("upstream proxy: the hop at %s gave no answer: %w", l.addr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return st, fmt.Errorf("upstream proxy: the hop at %s did not take the token", l.addr)
	}
	if resp.StatusCode != http.StatusOK {
		return st, fmt.Errorf("upstream proxy: the hop at %s answered %s", l.addr, resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxStatus)).Decode(&st); err != nil {
		return st, fmt.Errorf("upstream proxy: the answer of the hop at %s cannot be read: %w", l.addr, err)
	}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		st.Addr = host
	}
	return st, nil
}

// bufferedConn hands on what arrived together with the hop's answer.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite ends this direction and leaves the other open. The connection
// under the buffer can do it; the interface it is held by does not say so.
func (c *bufferedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
