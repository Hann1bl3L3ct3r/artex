package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/oast"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/verify"
)

// Deterministic verification of findings: the server side of the verify
// package. An agent submits a claim; the code here loads the recorded exchange
// the claim names, lets an oracle replay it with values of its own, and stores
// the verdict. The agent never takes part in the decision.
//
// Every request the verifier sends passes the same scope rules as an agent's
// own work (the local-address guard of the Repeater, the global block rules and
// the task's block and allow rules), leaves through the recording proxy when
// capture is on, and is paced per task.

const (
	settingFindingProofMode = "finding_proof_mode"

	// Modes. "annotate" verifies and shows the result without gating anything.
	// An enforcing mode, in which unproven findings stop counting towards goals
	// and reports, is not built yet.
	findingProofOff      = "off"
	findingProofAnnotate = "annotate"

	// verifyInlineWait bounds how long a tool call waits for its verdict. A run
	// that takes longer finishes in the background.
	verifyInlineWait = 120 * time.Second
	// verifyHardTimeout bounds one whole verification.
	verifyHardTimeout = 4 * time.Minute
	// verifyStoreTimeout bounds writing the outcome once the oracle is done.
	verifyStoreTimeout = 30 * time.Second
	// verifyRequestGap spaces the verifier's requests: two a second per task.
	verifyRequestGap = 500 * time.Millisecond
	// verifyBodyCap is the most the verifier reads of any one body.
	verifyBodyCap = 2 << 20
	// verifyCallbackTTL is how long a callback token minted for a trial lives.
	verifyCallbackTTL = 10 * time.Minute

	reasonTaskNotRunning = "task_not_running"
	reasonClaimMissing   = "claim_missing"
)

// findingProofMode reads the operator's setting. Anything that is not an
// explicit "off" is annotate, the default.
func findingProofMode(pg *db.DB) string {
	if pg == nil {
		return findingProofOff
	}
	if v, ok, err := pg.GetSetting(settingFindingProofMode); err == nil && ok && strings.TrimSpace(v) == findingProofOff {
		return findingProofOff
	}
	return findingProofAnnotate
}

// findingVerifier runs verification jobs. It implements agent.FindingVerifier.
type findingVerifier struct {
	s *Server

	mu   sync.Mutex
	next map[int64]time.Time // per task: when its next verifier request may leave
}

func (s *Server) findingProofs() *findingVerifier {
	s.proofOnce.Do(func() { s.proofs = &findingVerifier{s: s, next: map[int64]time.Time{}} })
	return s.proofs
}

// Enabled implements agent.FindingVerifier.
func (v *findingVerifier) Enabled() bool {
	return v.s.m != nil && findingProofMode(v.s.m.pg) != findingProofOff
}

// Verify implements agent.FindingVerifier. The run belongs to the server, not
// to the caller: a worker that is cancelled while it waits does not cancel it.
func (v *findingVerifier) Verify(ctx context.Context, verificationID int64) agent.ProofOutcome {
	done := make(chan struct{})
	go func() {
		defer close(done)
		v.run(verificationID, false)
	}()
	timer := time.NewTimer(verifyInlineWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}
	return v.outcome(verificationID)
}

// Submit implements agent.FindingVerifier.
func (v *findingVerifier) Submit(ctx context.Context, taskID, findingID int64, claim db.FindingClaimInput) (agent.ProofOutcome, error) {
	pg := v.s.m.pg
	f, err := pg.GetFinding(findingID)
	if err != nil {
		return agent.ProofOutcome{}, err
	}
	if f == nil || f.TaskID == nil || *f.TaskID != taskID {
		return agent.ProofOutcome{}, fmt.Errorf("finding_id=%d is not a finding of this task; pass the finding_id returned by report_finding, not finding_node_id", findingID)
	}
	if f.ProofState == db.ProofProven {
		return agent.ProofOutcome{}, errors.New("this finding is already proven; there is nothing to submit")
	}
	used, err := pg.CountFindingClaims(findingID)
	if err != nil {
		return agent.ProofOutcome{}, err
	}
	if used >= agent.MaxFindingClaims {
		return agent.ProofOutcome{}, fmt.Errorf("this finding already had %d claims and accepts no more; its proof state stays %s", used, f.ProofState)
	}
	_, verificationID, err := pg.AddFindingClaim(ctx, findingID, claim)
	if err != nil {
		return agent.ProofOutcome{}, err
	}
	out := v.Verify(ctx, verificationID)
	left := agent.MaxFindingClaims - used - 1
	out.AttemptsLeft = &left
	return out, nil
}

// outcome reads a job back and puts it in the agent's terms.
func (v *findingVerifier) outcome(verificationID int64) agent.ProofOutcome {
	job, claim, err := v.s.m.pg.GetFindingVerification(verificationID)
	if err != nil || job == nil {
		return agent.ProofOutcome{State: db.ProofUnverifiable, Reason: verify.ReasonVerifierError, Detail: "the verification record could not be read"}
	}
	out := agent.ProofOutcome{Level: job.Level, Reason: job.Reason, Detail: job.Detail}
	if claim != nil {
		out.Oracle = claim.Oracle
	}
	switch job.Status {
	case db.VerificationCompleted:
		out.State = job.Verdict
		_ = json.Unmarshal(job.Assumptions, &out.Assumptions)
	case db.VerificationFailed:
		out.State = db.ProofUnverifiable
	default:
		out.State, out.Pending = db.ProofCandidate, true
	}
	return out
}

// drain runs the jobs left pending by an earlier process. Called once at start.
func (v *findingVerifier) drain(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	ids, err := v.s.m.pg.PendingFindingVerifications(0)
	if err != nil {
		log.Printf("[verify] list pending verifications: %v", err)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		v.run(id, true)
	}
}

// run executes one job to the end. recovered marks a job that was queued by an
// earlier process: such a job only sends requests while its task may still
// touch the target.
func (v *findingVerifier) run(verificationID int64, recovered bool) {
	pg := v.s.m.pg
	started, err := pg.StartFindingVerification(verificationID)
	if err != nil {
		log.Printf("[verify] start verification %d: %v", verificationID, err)
		return
	}
	if !started {
		return // another runner has it, or it is already closed
	}
	fail := func(reason, detail string) {
		if ferr := pg.FailFindingVerification(verificationID, reason, detail); ferr != nil {
			log.Printf("[verify] close verification %d: %v", verificationID, ferr)
		}
	}
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[verify] verification %d panicked: %v", verificationID, p)
			fail(verify.ReasonVerifierError, "the verifier stopped unexpectedly")
		}
	}()

	job, claim, err := pg.GetFindingVerification(verificationID)
	if err != nil {
		fail(verify.ReasonVerifierError, "the verification record could not be read: "+err.Error())
		return
	}
	if claim == nil {
		fail(reasonClaimMissing, "the claim of this verification no longer exists")
		return
	}
	f, err := pg.GetFinding(job.FindingID)
	if err != nil || f == nil {
		fail(verify.ReasonVerifierError, "the finding of this verification could not be read")
		return
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	if recovered && job.Origin != db.ProofOriginManual && !v.taskMayRun(taskID) {
		fail(reasonTaskNotRunning, "the task was paused or finished when this verification was due, so no request was sent; an operator can run it from the finding page")
		return
	}

	// A run an agent started stops with its task: once the operator pauses or
	// stops the task, no further request leaves. A task that was not running
	// when the run began (an operator's re-run, or the main agent reporting into
	// a finished task) is somebody's deliberate act and is not watched.
	var halted atomic.Bool
	var live func() bool
	if job.Origin != db.ProofOriginManual && v.taskMayRun(taskID) {
		live = func() bool {
			if v.taskMayRun(taskID) {
				return true
			}
			halted.Store(true)
			return false
		}
	}

	ctx, cancel := context.WithTimeout(v.s.ctx, verifyHardTimeout)
	res := v.execute(ctx, taskID, claim, live)
	cancel()
	if v.s.ctx.Err() != nil {
		// Shutting down: the job stays "running" and is queued again at the
		// next start, instead of being closed with a verdict the shutdown caused.
		return
	}

	if halted.Load() && res.Verdict != verify.Proven {
		// The steps taken so far stay on the job; the verdict says why it ended.
		res.Verdict, res.Level, res.Reason, res.Assumptions = verify.Unverifiable, verify.LevelAsserted, reasonTaskNotRunning, nil
		res.Detail = "the task was paused or stopped during this verification, so the remaining requests were not sent; an operator can run it again from the finding page"
	}

	storeCtx, cancelStore := context.WithTimeout(v.s.ctx, verifyStoreTimeout)
	defer cancelStore()
	if res.Verdict == verify.Proven {
		v.bindProof(storeCtx, job.FindingID, verificationID, claim.Oracle, res)
	}
	trials, _ := json.Marshal(res.Trials)
	if _, err := pg.FinishFindingVerification(storeCtx, verificationID, db.FindingVerificationResult{
		Verdict: string(res.Verdict), Level: res.Level, Reason: res.Reason, Detail: res.Detail, Assumptions: res.Assumptions, Trials: trials,
	}); err != nil {
		log.Printf("[verify] store verification %d: %v", verificationID, err)
		fail(verify.ReasonVerifierError, "the outcome could not be stored: "+err.Error())
	}
}

// taskMayRun reports whether a task is in a state in which its agents would
// still be sending requests: known, not finished and not paused.
func (v *findingVerifier) taskMayRun(taskID int64) bool {
	t, ok := v.s.m.Task(i64s(taskID))
	if !ok {
		return false
	}
	state := t.lifecycleSnapshot()
	return !isTerminalStatus(state.Status) && !state.Paused && !v.s.engine.IsPaused(t.ID)
}

// execute parses the stored claim and runs its oracle. live, when set, is
// asked before every request whether the task may still send.
func (v *findingVerifier) execute(ctx context.Context, taskID int64, claim *db.FindingClaim, live func() bool) verify.Result {
	parsed, err := verify.ParseClaim(claim.Spec)
	if err != nil {
		var ce *verify.ClaimError
		if errors.As(err, &ce) {
			return verify.Result{Verdict: verify.Unverifiable, Reason: ce.Code, Detail: ce.Detail}
		}
		return verify.Result{Verdict: verify.Unverifiable, Reason: verify.ReasonInvalidClaim, Detail: err.Error()}
	}
	// Targets under test routinely present certificates no public CA signed;
	// the recording proxy accepts them for the agents and the verifier follows.
	transport := v.s.repeaterTransport(true, true)
	if tr, ok := transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	deps := verify.Deps{
		Exchanges: trafficExchanges{store: v.s.m.traffic},
		Sender: &pacedSender{
			inner: &verify.HTTPSender{Transport: transport, MaxBody: verifyBodyCap},
			wait:  func(ctx context.Context) error { return v.pace(ctx, taskID) },
		},
		Gate: v.gate(taskID, live),
	}
	if listener := v.s.m.oast; listener != nil {
		deps.OAST = &oastCallbacks{listener: listener, store: v.s.m.traffic, taskID: taskID}
	}
	return verify.Run(ctx, parsed, deps)
}

// pace blocks until the task's next request slot. All verifications of one
// task share the slots.
func (v *findingVerifier) pace(ctx context.Context, taskID int64) error {
	v.mu.Lock()
	now := time.Now()
	slot := v.next[taskID]
	if slot.Before(now) {
		slot = now
	}
	v.next[taskID] = slot.Add(verifyRequestGap)
	v.mu.Unlock()

	wait := time.Until(slot)
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// gate returns the check applied to every request of one verification: the
// task may still send (live, when set), and the request is in scope. The scope
// rules are read once; if they cannot be read, nothing is sent.
func (v *findingVerifier) gate(taskID int64, live func() bool) func(context.Context, *verify.Request) error {
	block, err := v.s.m.pg.ListAssetInterceptRules()
	var allow []db.AssetInterceptRule
	if err == nil && taskID > 0 && v.s.m.assets != nil {
		var taskBlock []db.AssetInterceptRule
		taskBlock, allow, err = v.s.m.assets.TaskInterceptRulesSplit(taskID)
		block = append(block, taskBlock...)
	}
	if err != nil {
		rulesErr := fmt.Errorf("the scope rules could not be read: %w", err)
		return func(context.Context, *verify.Request) error { return rulesErr }
	}
	return func(_ context.Context, r *verify.Request) error {
		if live != nil && !live() {
			return errors.New("the task was paused or stopped")
		}
		u, perr := url.Parse(r.Scheme + "://" + r.Authority)
		if perr != nil || u.Hostname() == "" {
			return errors.New("the recorded request has no usable host")
		}
		if cerr := repeaterCheckURL(u); cerr != nil {
			return cerr
		}
		host := u.Hostname()
		var domains, ips []string
		if net.ParseIP(host) != nil {
			ips = []string{host}
		} else {
			domains = []string{host}
		}
		if d := db.EvaluateAssetGate(block, allow, domains, ips, []string{r.URL()}); !d.Allowed {
			return fmt.Errorf("%s: %s", host, d.Reason)
		}
		return nil
	}
}

// bindProof stores the exchanges of a proven run as evidence of the finding.
// They are what the verdict rests on, so they must outlive the traffic store.
// A failure here is logged and does not change the verdict.
func (v *findingVerifier) bindProof(ctx context.Context, findingID, verificationID int64, oracle string, res verify.Result) {
	notes := make(map[int]string, len(res.Trials))
	for _, trial := range res.Trials {
		notes[trial.Seq] = trial.Note
	}
	items := make([]evidence.DirectExchange, 0, len(res.Sent))
	for _, sent := range res.Sent {
		if sent.Request == nil || sent.Response == nil {
			continue
		}
		note := fmt.Sprintf("Sent by the verifier: %s, run %d, step %d (%s).", oracle, verificationID, sent.Seq, sent.Role)
		if n := notes[sent.Seq]; n != "" {
			note += " " + n
		}
		items = append(items, evidence.DirectExchange{
			SourceID:    fmt.Sprintf("verify-%d-%d", verificationID, sent.Seq),
			Role:        "verification",
			Note:        note,
			CapturedAt:  sent.At,
			URL:         sent.Request.URL(),
			Method:      sent.Request.Method,
			Status:      sent.Response.Status,
			ContentType: sent.Response.ContentType(),
			ReqHead:     sent.Request.Head(),
			RespHead:    sent.Response.Head(),
			ReqBody:     sent.Request.Body,
			RespBody:    sent.Response.Body,
		})
	}
	if len(items) == 0 {
		return
	}
	if _, err := v.s.evidenceStore().BindDirect(ctx, findingID, items); err != nil {
		log.Printf("[verify] finding %d: storing the proof exchanges of run %d failed: %v", findingID, verificationID, err)
		return
	}
	v.s.refreshFindingVerification(ctx, findingID)
}

// pacedSender waits for the task's request slot before each send. The wait is
// outside the latency the sender measures.
type pacedSender struct {
	inner verify.Sender
	wait  func(context.Context) error
}

func (p *pacedSender) Send(ctx context.Context, r *verify.Request) (*verify.Response, error) {
	if err := p.wait(ctx); err != nil {
		return nil, err
	}
	return p.inner.Send(ctx, r)
}

// trafficExchanges reads recorded exchanges for the verifier.
type trafficExchanges struct{ store *traffic.Traffic }

func (x trafficExchanges) Recorded(ctx context.Context, id string) (verify.Recorded, error) {
	var out verify.Recorded
	err := x.store.ReadEvidence(ctx, []string{id}, func(e traffic.EvidenceExchange) error {
		reqBody, reqCut, rerr := readCapped(e.Request, verifyBodyCap)
		if rerr != nil {
			return rerr
		}
		respBody, respCut, rerr := readCapped(e.Response, verifyBodyCap)
		if rerr != nil {
			return rerr
		}
		out = verify.Recorded{
			ID: e.ID, URL: e.URL, Method: e.Method,
			ReqHead: e.ReqHead, ReqBody: reqBody, ReqTruncated: reqCut,
			Status: e.Status, RespHead: e.RespHead, RespBody: respBody, RespTruncated: respCut,
		}
		// The proxy stores a response body as it came off the wire.
		if coding := recordedHeader(e.RespHead, "Content-Encoding"); coding != "" && !respCut {
			if decoded, ok := decodeContent(coding, respBody, verifyBodyCap); ok {
				out.RespBody = decoded
			} else {
				out.RespEncoding = coding
			}
		} else if coding != "" {
			out.RespEncoding = coding
		}
		return nil
	})
	if errors.Is(err, sql.ErrNoRows) {
		return verify.Recorded{}, verify.ErrExchangeNotFound
	}
	return out, err
}

func readCapped(r io.Reader, limit int64) (data []byte, truncated bool, err error) {
	if r == nil {
		return nil, false, nil
	}
	data, err = io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(data)) > limit {
		return data[:limit], true, err
	}
	return data, false, err
}

// recordedHeader returns the first value of a header in the traffic store's
// head form: a status or request line followed by "Name: value" lines.
func recordedHeader(head, name string) string {
	for i, line := range strings.Split(head, "\n") {
		if i == 0 {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(key), name) {
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return ""
}

// decodeContent removes one content coding the standard library knows. ok is
// false for any other coding and for a body that does not decode.
func decodeContent(coding string, body []byte, limit int64) ([]byte, bool) {
	var reader io.Reader
	switch coding {
	case "identity":
		return body, true
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, false
		}
		defer zr.Close()
		reader = zr
	case "deflate":
		// The header means zlib; some servers send a bare deflate stream.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			reader = zr
		} else {
			fr := flate.NewReader(bytes.NewReader(body))
			defer fr.Close()
			reader = fr
		}
	default:
		return nil, false
	}
	decoded, err := io.ReadAll(io.LimitReader(reader, limit))
	if err != nil && len(decoded) == 0 {
		return nil, false
	}
	return decoded, true
}

// oastCallbacks mints callback tokens for a verification and reads what
// arrived for them.
type oastCallbacks struct {
	listener *oast.OAST
	store    *traffic.Traffic
	taskID   int64

	mu    sync.Mutex
	hosts map[string][]string // token -> hostnames its callback URL can be reached at
}

func (c *oastCallbacks) Mint(_ context.Context, label string) (verify.CallbackToken, error) {
	// Without a public URL the listener only answers on loopback, which a
	// target cannot reach unless it runs on this machine.
	if strings.TrimSpace(c.listener.PublicURL()) == "" && !repeaterAllowLocal() {
		return verify.CallbackToken{}, verify.ErrOASTUnavailable
	}
	token, err := c.listener.Mint(c.taskID, "verifier: "+label, verifyCallbackTTL)
	if err != nil {
		return verify.CallbackToken{}, err
	}
	var hosts []string
	if u, perr := url.Parse(token.CallbackURL); perr == nil && u.Hostname() != "" {
		hosts = append(hosts, u.Hostname())
	}
	if token.CallbackHost != "" {
		hosts = append(hosts, token.CallbackHost)
	}
	c.mu.Lock()
	if c.hosts == nil {
		c.hosts = map[string][]string{}
	}
	c.hosts[token.Token] = hosts
	c.mu.Unlock()
	return verify.CallbackToken{Token: token.Token, URL: token.CallbackURL, Host: token.CallbackHost}, nil
}

func (c *oastCallbacks) Poll(_ context.Context, token string, afterID int64) ([]verify.Interaction, error) {
	rows, err := c.listener.Poll(c.taskID, token, afterID, 50)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	self := c.calledFromHere(token)
	out := make([]verify.Interaction, 0, len(rows))
	for _, row := range rows {
		out = append(out, verify.Interaction{
			ID: row.ID, Proto: row.Proto, Method: row.Method, Host: row.Host, Path: row.Path, Body: row.Body, Peer: row.Peer, Self: self,
		})
	}
	return out, nil
}

// calledFromHere reports whether the platform's own egress requested the
// callback URL of this token. The listener sits behind a tunnel and sees the
// tunnel as the peer of every callback, so the peer address cannot tell the
// target from the platform. What can: a request to the callback host that the
// recording proxy saw leave. The token only ever reaches the target inside the
// verifier's payload, so such a request means something on this side read it
// out of the traffic and fetched it. Egress that bypasses the recording proxy
// is not seen; this check narrows the gap, it does not close it.
func (c *oastCallbacks) calledFromHere(token string) bool {
	if c.store == nil {
		return false
	}
	c.mu.Lock()
	hosts := c.hosts[token]
	c.mu.Unlock()
	for _, host := range hosts {
		rows, err := c.store.Search(host, 0, 200)
		if err != nil {
			continue
		}
		for _, row := range rows {
			if strings.Contains(row.URL, token) || strings.Contains(row.Host, token) {
				return true
			}
		}
	}
	return false
}
