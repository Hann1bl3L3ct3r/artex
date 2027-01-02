package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/waf"
)

// Verdict is the outcome of one verification.
type Verdict string

const (
	// Proven: the oracle reproduced the behaviour with values it generated.
	Proven Verdict = "proven"
	// Refuted: the oracle ran cleanly and its predicate failed. The claim as
	// written did not reproduce; it does not mean the target is safe.
	Refuted Verdict = "refuted"
	// Unverifiable: the oracle could not run to a decision.
	Unverifiable Verdict = "unverifiable"
)

// Proof levels.
const (
	LevelAsserted      = 0 // the agent said so
	LevelEvidenceBound = 1 // the claim is bound to a recorded exchange that fits it
	LevelReplayed      = 2 // reproduced with fresh values
	LevelOutOfBand     = 3 // confirmed through a channel input reflection cannot reach
)

// Trial is one step of a verification, stored for the reviewer.
type Trial struct {
	Seq        int               `json:"seq"`
	Role       string            `json:"role"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Values     map[string]string `json:"values,omitempty"`
	Status     int               `json:"status,omitempty"`
	LatencyMS  int64             `json:"latency_ms,omitempty"`
	BodyBytes  int               `json:"body_bytes,omitempty"`
	BodySHA256 string            `json:"body_sha256,omitempty"`
	Outcome    string            `json:"outcome"`
	Note       string            `json:"note,omitempty"`
	// Firewall is set when a web application firewall answered this request
	// in place of the application, e.g. "Cloudflare block (0.85)".
	Firewall string `json:"firewall,omitempty"`
}

// Trial outcomes.
const (
	TrialPass  = "pass"
	TrialFail  = "fail"
	TrialInfo  = "info"
	TrialError = "error"
)

// Sent is one request the verifier sent and what came back, kept so the caller
// can store it as evidence.
type Sent struct {
	Seq      int
	Role     string
	At       time.Time
	Request  *Request
	Response *Response
}

// Result is the outcome of Run.
type Result struct {
	Verdict     Verdict  `json:"verdict"`
	Level       int      `json:"level"`
	Reason      string   `json:"reason"`
	Detail      string   `json:"detail"`
	Assumptions []string `json:"assumptions,omitempty"`
	Trials      []Trial  `json:"trials"`
	Sent        []Sent   `json:"-"`
	// Decoy is the outcome of the decoy control, when one was run.
	Decoy *DecoyControl `json:"decoy,omitempty"`
}

// ErrExchangeNotFound is returned by Exchanges when an ID is unknown.
var ErrExchangeNotFound = errors.New("recorded exchange not found")

// Exchanges reads recorded exchanges by traffic ID.
type Exchanges interface {
	Recorded(ctx context.Context, id string) (Recorded, error)
}

// ErrOASTUnavailable is returned by OAST.Mint when no callback the target can
// reach is configured.
var ErrOASTUnavailable = errors.New("callback listener unavailable")

// CallbackToken is a token minted for one trial.
type CallbackToken struct {
	Token string
	URL   string // absolute callback URL
	Host  string // token-bearing hostname, "" when no callback zone is configured
}

// Interaction is one callback the listener recorded for a token.
type Interaction struct {
	ID     int64
	Proto  string
	Method string
	Host   string
	Path   string
	Body   string
	Peer   string
	// Self marks a callback the platform caused itself, for example a request
	// to the callback URL seen leaving through its own proxy. It proves nothing
	// about the target.
	Self bool
}

// OAST mints callback tokens and reads the callbacks they received.
type OAST interface {
	Mint(ctx context.Context, label string) (CallbackToken, error)
	Poll(ctx context.Context, token string, afterID int64) ([]Interaction, error)
}

// Deps is everything Run needs from outside the package.
type Deps struct {
	Exchanges Exchanges
	Sender    Sender
	OAST      OAST // nil when no listener is running

	// Gate is called before every request. A non-nil error stops the
	// verification with reason out_of_scope; the request is not sent.
	Gate func(ctx context.Context, r *Request) error

	// AllowDelete permits replaying DELETE when the claim also sets replay_safe.
	AllowDelete bool

	// DecoyControl adds one request to a proof by computed_marker or
	// content_match: the payload moved to a query parameter that does not
	// exist, to see whether the target answers it there too.
	DecoyControl bool

	// Browser loads pages for browser_exec. nil when no headless browser is
	// present; such claims are then unverifiable.
	Browser Browser

	// Dial opens a TCP connection for auth_check, zone_transfer and
	// tls_handshake. nil when the caller offers none; of those only the
	// http_basic service of auth_check can be checked then. For tls_handshake
	// the connection must reach the service itself, not a proxy that answers
	// the handshake in its place.
	Dial func(ctx context.Context, address string) (net.Conn, error)
	// GateAddr is Gate for a TCP service: it is called before every connection
	// those oracles open, and a non-nil error stops the verification.
	// cloud_api_assert calls it before every request with the host of the
	// provider's endpoint, which is asked and not tested: the caller gives it a
	// gate that reads the state of the task and the block rules, and no allow
	// list.
	GateAddr func(ctx context.Context, host string, port int) error
	// GateZone is the gate of zone_transfer: zone is what is being tested,
	// host and port are the name server it is asked at. GateAddr is used when
	// it is nil.
	GateZone func(ctx context.Context, zone, host string, port int) error

	// DialCloud opens a connection to a cloud provider's identity endpoint for
	// cloud_api_assert, through the operator's egress. nil when the caller
	// offers none; cloud_api_assert is then unverifiable. The endpoint is one
	// of a fixed, built-in set; the agent never names a host.
	DialCloud func(ctx context.Context, address string) (net.Conn, error)
	// AllowCloud lets cloud_api_assert reach the provider with the recovered
	// credential. Off unless the operator turns it on for the installation,
	// because the call leaves to a third party with a secret the engagement
	// recovered.
	AllowCloud bool
	// CloudEndpoints overrides the built-in provider endpoints. Empty in
	// production, where the fixed set is used; a test points it at a stand-in.
	CloudEndpoints map[string]string

	MaxRequests int           // per verification; 20 when zero
	OASTWait    time.Duration // how long to wait for a callback; 30 s when zero
	OASTPoll    time.Duration // 1 s when zero

	Rand  io.Reader                                        // crypto/rand when nil
	Sleep func(ctx context.Context, d time.Duration) error // real timer when nil
	Now   func() time.Time                                 // time.Now when nil
}

const (
	defaultMaxRequests = 20
	defaultOASTWait    = 30 * time.Second
	defaultOASTPoll    = time.Second
)

func (d Deps) withDefaults() Deps {
	if d.MaxRequests <= 0 {
		d.MaxRequests = defaultMaxRequests
	}
	if d.OASTWait <= 0 {
		d.OASTWait = defaultOASTWait
	}
	if d.OASTPoll <= 0 {
		d.OASTPoll = defaultOASTPoll
	}
	if d.Sleep == nil {
		d.Sleep = func(ctx context.Context, wait time.Duration) error {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	merged := make(map[string]string, len(defaultCloudEndpoints))
	for k, v := range defaultCloudEndpoints {
		merged[k] = v
	}
	for k, v := range d.CloudEndpoints {
		merged[k] = v
	}
	d.CloudEndpoints = merged
	return d
}

// halt stops a verification without a decision. It always maps to Unverifiable.
type halt struct{ reason, detail string }

func (h *halt) Error() string { return h.reason + ": " + h.detail }

type run struct {
	claim  Claim
	deps   Deps
	rng    randSource
	trials []*Trial
	sent   []Sent
	level  int
	// firewall holds one entry for every response that a web application
	// firewall answered in place of the application.
	firewall []string
}

// Run verifies one claim. It never returns an error: a claim that cannot be
// checked is reported as Unverifiable with the reason.
func Run(ctx context.Context, c Claim, d Deps) Result {
	r := &run{claim: c, deps: d.withDefaults()}
	r.rng = randSource{r: r.deps.Rand}
	out := r.behindFirewall(r.execute(ctx))
	out.Trials = make([]Trial, 0, len(r.trials))
	for _, t := range r.trials {
		out.Trials = append(out.Trials, *t)
	}
	out.Sent = r.sent
	return out
}

func (r *run) execute(ctx context.Context) Result {
	if err := r.claim.Validate(); err != nil {
		var ce *ClaimError
		if errors.As(err, &ce) {
			return Result{Verdict: Unverifiable, Reason: ce.Code, Detail: ce.Detail}
		}
		return Result{Verdict: Unverifiable, Reason: ReasonInvalidClaim, Detail: err.Error()}
	}
	if r.deps.Exchanges == nil || r.deps.Sender == nil {
		return Result{Verdict: Unverifiable, Reason: ReasonVerifierError, Detail: "the verifier has no traffic store or no sender"}
	}
	switch r.claim.Oracle {
	case OracleBrowserExec:
		return r.oracleBrowser(ctx)
	case OracleAuthCheck:
		return r.oracleAuth(ctx)
	case OracleComputedMarker:
		return r.oracleMarker(ctx)
	case OracleOASTCallback:
		return r.oracleOAST(ctx)
	case OracleBooleanDifferential:
		return r.oracleBoolean(ctx)
	case OracleTimingDifferential:
		return r.oracleTiming(ctx)
	case OracleContentMatch:
		return r.oracleContent(ctx)
	case OracleIdentityDiff:
		return r.oracleIdentity(ctx)
	case OracleRedirectTarget:
		return r.oracleRedirect(ctx)
	case OracleCORSGrant:
		return r.oracleCORS(ctx)
	case OracleSchemaIntrospection:
		return r.oracleIntrospection(ctx)
	case OracleBucketListing:
		return r.oracleListing(ctx)
	case OracleZoneTransfer:
		return r.oracleZone(ctx)
	case OracleTLSHandshake:
		return r.oracleTLS(ctx)
	case OracleCloudAPIAssert:
		return r.oracleCloud(ctx)
	}
	return Result{Verdict: Unverifiable, Reason: ReasonOracleNotBuilt, Detail: "oracle " + r.claim.Oracle + " is not available in this build"}
}

// behindFirewall withdraws a decision that rests on a firewall's answers. A
// block page is the firewall's statement about a request, not the
// application's about its input, so:
//
//   - a refutation becomes unverifiable: the payload never reached the code
//     the claim is about;
//   - a proof by difference (boolean or timing) becomes unverifiable: a
//     firewall that passes one variant and blocks the other produces exactly
//     the difference those oracles look for;
//   - a replay that was denied is reported as blocked, not as an expired
//     session.
//
// A proof that rests on something the firewall cannot produce stays: a marker
// the verifier computed, a callback, a returned resource, a script that ran.
func (r *run) behindFirewall(out Result) Result {
	if len(r.firewall) == 0 {
		return out
	}
	differential := r.claim.Oracle == OracleBooleanDifferential || r.claim.Oracle == OracleTimingDifferential
	switch {
	case out.Verdict == Refuted:
	case out.Verdict == Proven && differential:
	case out.Verdict == Unverifiable && out.Reason == ReasonAccessDenied:
	default:
		return out
	}
	return Result{
		Verdict: Unverifiable, Level: r.level, Reason: ReasonBlockedByFirewall,
		Detail: fmt.Sprintf("a web application firewall (%s) answered %d of the verifier's %d requests in place of the application, so the oracle's result (%s) says nothing about the application. Find a form of the request that the firewall passes, send it so that it is recorded, and call submit_proof with the new traffic ID",
			r.firewall[0], len(r.firewall), len(r.sent), out.Reason),
		Assumptions: out.Assumptions,
	}
}

func (r *run) proven(level int, reason, format string, args ...any) Result {
	return Result{Verdict: Proven, Level: level, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

func (r *run) refuted(reason, format string, args ...any) Result {
	return Result{Verdict: Refuted, Level: r.level, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

func (r *run) unverifiable(reason, format string, args ...any) Result {
	return Result{Verdict: Unverifiable, Level: r.level, Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// stopped turns an error from load or send into a result.
func (r *run) stopped(ctx context.Context, err error) Result {
	var h *halt
	if errors.As(err, &h) {
		return r.unverifiable(h.reason, "%s", h.detail)
	}
	var ce *ClaimError
	if errors.As(err, &ce) {
		return r.unverifiable(ce.Code, "%s", ce.Detail)
	}
	if ctx.Err() != nil {
		return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
	}
	return r.unverifiable(ReasonTargetUnreachable, "the target did not answer a verifier request: %v", err)
}

// load reads a recorded exchange and turns it into a replayable request. It
// also applies the method policy, which depends only on the recorded method.
func (r *run) load(ctx context.Context, field, id string) (Recorded, *Request, error) {
	rec, err := r.deps.Exchanges.Recorded(ctx, id)
	if err != nil {
		if errors.Is(err, ErrExchangeNotFound) {
			return Recorded{}, nil, &halt{ReasonExchangeNotFound, fmt.Sprintf("%s %q is not in the traffic store; use an ID returned by traffic_search", field, id)}
		}
		return Recorded{}, nil, &halt{ReasonExchangeUnusable, fmt.Sprintf("%s %q could not be read: %v", field, id, err)}
	}
	req, err := ParseRecorded(rec)
	if err != nil {
		return Recorded{}, nil, &halt{ReasonExchangeUnusable, fmt.Sprintf("%s %q cannot be replayed: %v", field, id, err)}
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	case http.MethodDelete:
		if !r.deps.AllowDelete {
			return Recorded{}, nil, &halt{ReasonDeleteNotReplayed, "the recorded request is a DELETE, and the verifier replays DELETE only when the operator allowed it for this task. Find a read-only request that shows the same behaviour, or leave the finding for operator review"}
		}
		if !r.claim.ReplaySafe {
			return Recorded{}, nil, &halt{ReasonNotReplaySafe, "the recorded request is a DELETE and the claim does not set replay_safe. The operator allowed replaying DELETE for this task; set replay_safe: true only if sending it several more times does no damage"}
		}
	default:
		if !r.claim.ReplaySafe {
			return Recorded{}, nil, &halt{ReasonNotReplaySafe, fmt.Sprintf(
				"the recorded request is a %s and the claim does not set replay_safe. Set replay_safe: true only if sending it several more times does no damage; otherwise find a read-only request that shows the same behaviour", req.Method)}
		}
	}
	return rec, req, nil
}

// safeMethod reports whether a request may be repeated freely.
func safeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// send passes one request through the budget and the gate, sends it, and
// records the trial. The returned error is a *halt when the verification must
// stop; any other error came from the transport.
func (r *run) send(ctx context.Context, role string, req *Request, values map[string]string) (*Response, *Trial, error) {
	if len(r.sent) >= r.deps.MaxRequests {
		return nil, nil, &halt{ReasonBudgetExhausted, fmt.Sprintf("the verification reached its limit of %d requests", r.deps.MaxRequests)}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	trial := &Trial{Seq: len(r.trials) + 1, Role: role, Method: req.Method, URL: req.URL(), Values: values, Outcome: TrialInfo}
	if r.deps.Gate != nil {
		if err := r.deps.Gate(ctx, req); err != nil {
			trial.Outcome = TrialError
			trial.Note = "not sent: " + err.Error()
			r.trials = append(r.trials, trial)
			return nil, trial, &halt{ReasonOutOfScope, "the verifier did not send the request: " + err.Error()}
		}
	}
	at := r.deps.Now()
	resp, err := r.deps.Sender.Send(ctx, req)
	r.trials = append(r.trials, trial)
	r.sent = append(r.sent, Sent{Seq: trial.Seq, Role: role, At: at, Request: req, Response: resp})
	if err != nil {
		trial.Outcome = TrialError
		trial.Note = "no response: " + err.Error()
		return nil, trial, err
	}
	sum := sha256.Sum256(resp.Body)
	trial.Status = resp.Status
	trial.LatencyMS = resp.Latency.Milliseconds()
	trial.BodyBytes = len(resp.Body)
	trial.BodySHA256 = hex.EncodeToString(sum[:])
	if a, ok := waf.Assess(waf.Observation{Status: resp.Status, Header: resp.Header, Body: resp.Body}); ok {
		r.firewall = append(r.firewall, a.Summary())
		trial.Firewall = a.Summary()
	}
	return resp, trial, nil
}

// note adds a trial that sent nothing, such as a callback that arrived.
func (r *run) note(role, outcome, format string, args ...any) {
	r.trials = append(r.trials, &Trial{Seq: len(r.trials) + 1, Role: role, Outcome: outcome, Note: fmt.Sprintf(format, args...)})
}

// deniedOnReplay reports whether a replay was refused where the recorded
// request was not. The session may have expired, or the fresh payload may be
// blocked; either way the oracle cannot decide.
func deniedOnReplay(rec Recorded, resp *Response) bool {
	denied := resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden
	wasDenied := rec.Status == http.StatusUnauthorized || rec.Status == http.StatusForbidden
	return denied && !wasDenied
}

func (r *run) denied(rec Recorded, resp *Response) Result {
	return r.unverifiable(ReasonAccessDenied,
		"the replay got HTTP %d where the recorded request got HTTP %d. The session has probably expired: repeat the request with a live session, then call submit_proof with the new traffic ID",
		resp.Status, rec.Status)
}
