package verify

import (
	"context"
	"crypto/tls"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tls_handshake: a service still accepts a retired protocol version when it
// completes a handshake in which the verifier offers that version and no
// other. The handshake is the proof; no value has to come back.

const (
	ReasonTLSAccepted = "protocol_accepted"
	ReasonTLSRefused  = "protocol_refused"

	tlsPort           = 443
	tlsAttemptTimeout = 15 * time.Second
)

// tlsProtocols are the versions a claim can name: the two RFC 8996 retired.
var tlsProtocols = map[string]uint16{
	"tls1.0": tls.VersionTLS10,
	"tls1.1": tls.VersionTLS11,
}

// TLSProtocols returns the protocol versions tls_handshake can prove, sorted.
func TLSProtocols() []string {
	out := make([]string, 0, len(tlsProtocols))
	for name := range tlsProtocols {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TLSProtocolName returns the claim's name for a protocol version, or "" when
// the version is not one a claim can name.
func TLSProtocolName(version uint16) string {
	for name, v := range tlsProtocols {
		if v == version {
			return name
		}
	}
	return ""
}

func (c Claim) validateTLS() *ClaimError {
	if err := c.direct(); err != nil {
		return err
	}
	if _, ok := tlsProtocols[c.Protocol]; !ok {
		return claimErr(ReasonInvalidClaim, "protocol must be one of: %s. A weak cipher suite or a certificate problem is reported without a claim", strings.Join(TLSProtocols(), ", "))
	}
	if strings.TrimSpace(c.Target) == "" {
		return claimErr(ReasonInvalidClaim, "target is required for tls_handshake: host or host:port of the TLS service")
	}
	_, _, cerr := parseHostPort(c.Target, tlsPort)
	return cerr
}

func (r *run) oracleTLS(ctx context.Context) Result {
	if r.deps.Dial == nil {
		return r.unverifiable(ReasonAuthNoDialer, "this build cannot open a connection to a TLS service")
	}
	host, port, cerr := parseHostPort(r.claim.Target, tlsPort)
	if cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	version := tlsProtocols[r.claim.Protocol]
	address := net.JoinHostPort(host, strconv.Itoa(port))

	// The claimed version first. Only when that fails is a second handshake
	// needed, with any version, to tell a service that refuses the old
	// protocol from one that is not reachable or does not speak TLS.
	steps := []struct {
		role     string
		min, max uint16
	}{
		{"proof", version, version},
		{"baseline", tls.VersionTLS10, tls.VersionTLS13},
	}
	refusal := ""
	for i, step := range steps {
		offered := tls.VersionName(step.min)
		if step.min != step.max {
			offered += " to " + tls.VersionName(step.max)
		}
		trial := &Trial{Seq: len(r.trials) + 1, Role: step.role, URL: "tls://" + address, Outcome: TrialInfo, Values: map[string]string{"offered": offered}}
		r.trials = append(r.trials, trial)
		if r.deps.GateAddr != nil {
			if err := r.deps.GateAddr(ctx, host, port); err != nil {
				trial.Outcome, trial.Note = TrialError, "not sent: "+err.Error()
				return r.unverifiable(ReasonOutOfScope, "the verifier did not connect: %v", err)
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, tlsAttemptTimeout)
		started := r.deps.Now()
		conn, err := r.deps.Dial(attemptCtx, address)
		if err != nil {
			cancel()
			trial.Outcome, trial.Note = TrialError, "no connection: "+clip(err.Error(), 200)
			if ctx.Err() != nil {
				return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
			}
			return r.unverifiable(ReasonTargetUnreachable, "the service at %s did not accept a connection: %s", address, clip(err.Error(), 200))
		}
		state, err := HandshakeTLS(attemptCtx, conn, host, step.min, step.max)
		conn.Close()
		cancel()
		trial.LatencyMS = r.deps.Now().Sub(started).Milliseconds()

		if err == nil {
			trial.Outcome = TrialPass
			trial.Note = "handshake completed: " + tls.VersionName(state.Version) + ", " + tls.CipherSuiteName(state.CipherSuite)
			if i == 0 {
				if state.Version != version {
					// Cannot happen with one version offered; never call it proof.
					trial.Outcome = TrialFail
					return r.unverifiable(ReasonVerifierError, "the handshake settled on %s, not on the version offered", tls.VersionName(state.Version))
				}
				return r.proven(LevelReplayed, ReasonTLSAccepted,
					"the service at %s completed a handshake in which the verifier offered %s and no other version (cipher suite %s)",
					address, tls.VersionName(version), tls.CipherSuiteName(state.CipherSuite))
			}
			return r.refuted(ReasonTLSRefused,
				"the service at %s completes a handshake with %s but refused one that offered only %s: %s",
				address, tls.VersionName(state.Version), tls.VersionName(version), refusal)
		}
		if ctx.Err() != nil {
			trial.Outcome, trial.Note = TrialError, "no decision: "+clip(err.Error(), 200)
			return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
		}
		if i == 0 {
			trial.Outcome, trial.Note = TrialFail, "handshake refused: "+clip(err.Error(), 200)
			refusal = clip(err.Error(), 160)
			continue
		}
		trial.Outcome, trial.Note = TrialError, "handshake failed: "+clip(err.Error(), 200)
		return r.unverifiable(ReasonTargetUnreachable,
			"the service at %s completed no TLS handshake with any protocol version, so its refusal of %s decides nothing: %s",
			address, tls.VersionName(version), clip(err.Error(), 200))
	}
	return r.unverifiable(ReasonVerifierError, "the oracle ended without a decision")
}

// HandshakeTLS performs a TLS handshake over conn that offers the versions
// from min to max. It offers every cipher suite the standard library can
// speak, the retired ones included, because the question is what the service
// accepts; the certificate is not checked for the same reason. The caller
// closes conn.
func HandshakeTLS(ctx context.Context, conn net.Conn, serverName string, min, max uint16) (tls.ConnectionState, error) {
	cfg := &tls.Config{
		MinVersion:         min,
		MaxVersion:         max,
		CipherSuites:       everyCipherSuite(),
		InsecureSkipVerify: true, //nolint:gosec // the handshake is what is being tested; nothing is sent over it
	}
	if net.ParseIP(serverName) == nil {
		cfg.ServerName = serverName
	}
	client := tls.Client(conn, cfg)
	if err := client.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	return client.ConnectionState(), nil
}

// everyCipherSuite lists the suites for TLS 1.0 to 1.2 that the standard
// library implements. TLS 1.3 has its own fixed list.
func everyCipherSuite() []uint16 {
	var ids []uint16
	for _, suite := range tls.CipherSuites() {
		ids = append(ids, suite.ID)
	}
	for _, suite := range tls.InsecureCipherSuites() {
		ids = append(ids, suite.ID)
	}
	return ids
}
