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
	"strconv"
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
	settingFindingProofMode = db.SettingFindingProofMode

	// Modes of the global setting. "off" verifies nothing. "annotate" verifies
	// and shows the result without gating anything. "enforce" is annotate plus
	// the gates of db.ProofEstablished, and applies to tasks created while it
	// is set: every task keeps its own copy of the mode (db.TaskProofOptions).
	findingProofOff      = db.ProofModeOff
	findingProofAnnotate = db.ProofModeAnnotate
	findingProofEnforce  = db.ProofModeEnforce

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
	// verifyDialTimeout bounds opening one connection for auth_check.
	verifyDialTimeout = 10 * time.Second

	reasonTaskNotRunning = "task_not_running"
	reasonClaimMissing   = "claim_missing"
)

// findingProofMode reads the operator's global setting.
func findingProofMode(pg *db.DB) string { return pg.GlobalProofMode() }

// findingVerifier runs verification jobs. It implements agent.FindingVerifier.
type findingVerifier struct {
	s *Server

	mu   sync.Mutex
	next map[int64]time.Time // per task: when its next verifier request may leave

	// inline holds the jobs a tool call is still waiting for. A verdict that
	// arrives while its caller waits is handed over in the tool result; one
	// that arrives later is announced to the planner instead.
	inline sync.Map
}

func (s *Server) findingProofs() *findingVerifier {
	s.proofOnce.Do(func() { s.proofs = &findingVerifier{s: s, next: map[int64]time.Time{}} })
	return s.proofs
}

// Enabled implements agent.FindingVerifier.
func (v *findingVerifier) Enabled() bool {
	return v.s.m != nil && findingProofMode(v.s.m.pg) != findingProofOff
}

// Policy implements agent.FindingVerifier.
func (v *findingVerifier) Policy(taskID int64) db.TaskProofOptions { return v.policy(taskID) }

// policy returns the proof policy of a task. With verification switched off
// globally no task enforces anything.
func (v *findingVerifier) policy(taskID int64) db.TaskProofOptions {
	annotate := db.TaskProofOptions{Mode: db.ProofModeAnnotate}
	if v.s.m == nil || v.s.m.pg == nil || taskID <= 0 || findingProofMode(v.s.m.pg) == findingProofOff {
		return annotate
	}
	opts, err := v.s.m.pg.TaskProofOptions(taskID)
	if err != nil {
		log.Printf("[verify] read the proof policy of task %d: %v", taskID, err)
		return annotate
	}
	return opts
}

// findingEstablished applies a task's policy to one finding.
func findingEstablished(opts db.TaskProofOptions, f *db.DBFinding) bool {
	if !opts.Enforce() {
		return true
	}
	return db.ProofEstablished(f.ProofState, f.ProofLevel, opts.RequiredLevel(f.Severity, verify.CallbackCapable(f.ProofClass)), f.Status)
}

// Verify implements agent.FindingVerifier. The run belongs to the server, not
// to the caller: a worker that is cancelled while it waits does not cancel it.
func (v *findingVerifier) Verify(ctx context.Context, verificationID int64) agent.ProofOutcome {
	v.inline.Store(verificationID, struct{}{})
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
	// A run that has finished took the mark with it. If it is still there the
	// run goes on in the background, finds the mark gone and announces its
	// verdict itself.
	v.inline.Delete(verificationID)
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
	if job.Origin != db.ProofOriginRetest {
		if f, ferr := v.s.m.pg.GetFinding(job.FindingID); ferr == nil && f != nil && f.TaskID != nil {
			if opts := v.policy(*f.TaskID); opts.Enforce() {
				counts := findingEstablished(opts, f)
				out.Counts = &counts
			}
		}
	}
	return out
}

// RunRetest runs the finding's current claim for a retest and waits for the
// verdict. override, when set, is the claim with the recorded requests the
// retest captured. The verdict belongs to the retest: the finding keeps the
// proof state it has.
func (v *findingVerifier) RunRetest(ctx context.Context, findingID, retestID int64, override json.RawMessage) (agent.ProofOutcome, error) {
	verificationID, err := v.s.m.pg.QueueRetestVerification(ctx, findingID, retestID, override)
	if err != nil {
		return agent.ProofOutcome{}, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		v.run(verificationID, false)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return v.outcome(verificationID), nil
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
	// Runs last, after the job is closed whichever way it ended: whoever
	// waited for this verdict (a held report, a held notification, the
	// planner) is told. A retest run changes nothing they wait for.
	var closing struct {
		findingID int64
		origin    string
	}
	defer func() {
		_, inline := v.inline.LoadAndDelete(verificationID)
		if closing.findingID > 0 && closing.origin != db.ProofOriginRetest && v.s.ctx.Err() == nil {
			v.afterVerdict(closing.findingID, closing.origin, inline)
		}
	}()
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
	closing.findingID, closing.origin = job.FindingID, job.Origin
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
	// A run an operator asked for (a re-run, a retest) is that person's
	// deliberate act and goes out whatever state the task is in.
	operatorRun := job.Origin == db.ProofOriginManual || job.Origin == db.ProofOriginRetest
	if recovered && !operatorRun && !v.taskMayRun(taskID) {
		fail(reasonTaskNotRunning, "the task was paused or finished when this verification was due, so no request was sent; an operator can run it from the finding page")
		return
	}

	// A run an agent started stops with its task: once the operator pauses or
	// stops the task, no further request leaves. A task that was not running
	// when the run began (an operator's re-run, or the main agent reporting into
	// a finished task) is somebody's deliberate act and is not watched.
	var halted atomic.Bool
	var live func() bool
	if !operatorRun && v.taskMayRun(taskID) {
		live = func() bool {
			if v.taskMayRun(taskID) {
				return true
			}
			halted.Store(true)
			return false
		}
	}

	// A retest names the requests it captured itself; every other run uses the
	// claim as stored.
	spec := claim.Spec
	if len(job.Spec) > 0 {
		spec = job.Spec
	}
	ctx, cancel := context.WithTimeout(v.s.ctx, verifyHardTimeout)
	res := v.execute(ctx, taskID, spec, live)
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
	// The exchanges of a retest are the retest's own record; they are not
	// added to what the finding was reported with.
	if res.Verdict == verify.Proven && job.Origin != db.ProofOriginRetest {
		v.bindProof(storeCtx, job.FindingID, verificationID, claim.Oracle, res)
	}
	trials, _ := json.Marshal(res.Trials)
	if _, err := pg.FinishFindingVerification(storeCtx, verificationID, db.FindingVerificationResult{
		Verdict: string(res.Verdict), Level: res.Level, Reason: res.Reason, Detail: res.Detail, Assumptions: res.Assumptions, Trials: trials,
	}); err != nil {
		log.Printf("[verify] store verification %d: %v", verificationID, err)
		fail(verify.ReasonVerifierError, "the outcome could not be stored: "+err.Error())
	}
	// A decoy control that fired is a signal about the host, kept apart from
	// the verdict: the finding stays proven and the host is listed as a
	// possible decoy for the operator to decide on.
	if signals := res.Decoy.Signals(claim.Class); len(signals) > 0 && v.s.m.assets != nil {
		if err := v.s.m.assets.RecordDecoySignals(db.DecoyObservation{
			Host: res.Decoy.Host, Port: res.Decoy.Port, TaskID: taskID, Source: db.DecoySourceVerifier,
			Ref: fmt.Sprintf("finding:%d", job.FindingID), Signals: signals,
		}); err != nil {
			log.Printf("[verify] store decoy signal of verification %d: %v", verificationID, err)
		}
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

// execute parses a claim and runs its oracle. live, when set, is asked before
// every request whether the task may still send.
func (v *findingVerifier) execute(ctx context.Context, taskID int64, spec json.RawMessage, live func() bool) verify.Result {
	parsed, err := verify.ParseClaim(spec)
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
		Gate:         v.gate(taskID, live),
		AllowDelete:  v.policy(taskID).ReplayDelete,
		DecoyControl: true,
	}
	switch parsed.Oracle {
	case verify.OracleBrowserExec:
		deps.Browser = &headlessBrowser{upstream: v.s.verifierProxy(), live: live, scope: v.loadScope(taskID).check(live, false)}
	case verify.OracleAuthCheck:
		deps.GateAddr = v.gateAddr(taskID, live)
		deps.Dial = v.dialer(taskID, v.s.verifierProxy)
	case verify.OracleZoneTransfer:
		deps.GateAddr = v.gateAddr(taskID, live)
		deps.GateZone = v.gateZone(taskID, live)
		deps.Dial = v.dialer(taskID, v.s.verifierProxy)
	case verify.OracleTLSHandshake:
		deps.GateAddr = v.gateAddr(taskID, live)
		// The recording proxy answers a TLS handshake itself, with its own
		// certificate and protocol versions. This oracle goes around it.
		deps.Dial = v.dialer(taskID, v.s.upstreamProxy)
	case verify.OracleCloudAPIAssert:
		// The endpoint is one of a fixed, built-in set (never named by the
		// agent) and is not what the task tests, so the allow list is not asked.
		// The state of the task and the block rules are: nothing leaves after
		// the operator paused or stopped the task, or to a host they blocked.
		// And only when the operator turned cloud checks on.
		deps.AllowCloud = v.s.m.pg.AllowCloudCredentialChecks()
		deps.GateAddr = askedGate(v.loadScope(taskID), live)
		deps.DialCloud = v.cloudDialer(taskID)
	}
	if listener := v.s.m.oast; listener != nil {
		deps.OAST = &oastCallbacks{listener: listener, store: v.s.m.traffic, taskID: taskID}
	}
	return verify.Run(ctx, parsed, deps)
}

// dialer returns the function that opens a TCP connection for one task. A
// connection is paced like any other request of the verifier. proxy is asked
// at each connection, so a change of the setting takes effect at once.
func (v *findingVerifier) dialer(taskID int64, proxy func() *url.URL) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, address string) (net.Conn, error) {
		if err := v.pace(ctx, taskID); err != nil {
			return nil, err
		}
		dialCtx, cancel := context.WithTimeout(ctx, verifyDialTimeout)
		defer cancel()
		return dialThrough(dialCtx, proxy(), address)
	}
}

// cloudDialer opens the connections of cloud_api_assert. Like those of
// tls_handshake they go around the recording proxy, for two reasons. The proxy
// answers a TLS handshake in the provider's place with a certificate of its
// own, which the oracle rightly refuses, so a check through it never reaches a
// verdict. And a request that did pass it would be stored in the task's
// traffic with the recovered secret in it, behind a proxy that checks no
// certificate of the host it forwards to.
func (v *findingVerifier) cloudDialer(taskID int64) func(context.Context, string) (net.Conn, error) {
	return v.dialer(taskID, v.s.upstreamProxy)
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

// verifierProxy is the proxy the verifier's own connections leave through,
// the same choice the Repeater makes: the recording proxy while capture is on,
// otherwise the operator's global proxy, otherwise none.
func (s *Server) verifierProxy() *url.URL {
	raw := ""
	if s.m.TrafficEnabled() {
		raw = strings.TrimSpace(s.m.ProxyAddr())
	}
	if raw == "" {
		// A hop is reached through the local forwarder, like everything else
		// that is not the forwarder itself.
		raw = strings.TrimSpace(s.m.dialableProxy(s.m.GlobalProxy()))
	}
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// scopeRules are the rules one verification is held to: the global block
// rules and the task's block and allow rules, read once.
type scopeRules struct {
	block, allow []db.AssetInterceptRule
	err          error
}

func (v *findingVerifier) loadScope(taskID int64) scopeRules {
	block, err := v.s.m.pg.ListAssetInterceptRules()
	var allow []db.AssetInterceptRule
	if err == nil && taskID > 0 && v.s.m.assets != nil {
		var taskBlock []db.AssetInterceptRule
		taskBlock, allow, err = v.s.m.assets.TaskInterceptRulesSplit(taskID)
		block = append(block, taskBlock...)
	}
	return scopeRules{block: block, allow: allow, err: err}
}

// scopeCheck returns the scope decision for one host of a task: the
// local-address guard of the Repeater, the global block rules and the task's
// block and allow rules. If the rules cannot be read, nothing is in scope.
// target is what the rules see as the URL.
func (v *findingVerifier) scopeCheck(taskID int64, live func() bool) func(host, target string) error {
	return v.loadScope(taskID).check(live, true)
}

// check builds the decision. withAllow is false for what a page under
// verification loads from its own host: the block rules hold there as well,
// while the allow list names what may be tested, and a page's own scripts and
// images are not tests.
func (sr scopeRules) check(live func() bool, withAllow bool) func(host, target string) error {
	if sr.err != nil {
		rulesErr := fmt.Errorf("the scope rules could not be read: %w", sr.err)
		return func(string, string) error { return rulesErr }
	}
	block, allow := sr.block, sr.allow
	if !withAllow {
		allow = nil
	}
	return func(host, target string) error {
		if live != nil && !live() {
			return errors.New("the task was paused or stopped")
		}
		if host == "" {
			return errors.New("the target has no usable host")
		}
		if cerr := repeaterCheckURL(&url.URL{Host: net.JoinHostPort(host, "0")}); cerr != nil {
			return cerr
		}
		var domains, ips []string
		if net.ParseIP(host) != nil {
			ips = []string{host}
		} else {
			domains = []string{host}
		}
		if d := db.EvaluateAssetGate(block, allow, domains, ips, []string{target}); !d.Allowed {
			return fmt.Errorf("%s: %s", host, d.Reason)
		}
		return nil
	}
}

// gate returns the check applied to every HTTP request of one verification:
// the task may still send (live, when set), and the request is in scope.
func (v *findingVerifier) gate(taskID int64, live func() bool) func(context.Context, *verify.Request) error {
	check := v.scopeCheck(taskID, live)
	return func(_ context.Context, r *verify.Request) error {
		u, perr := url.Parse(r.Scheme + "://" + r.Authority)
		if perr != nil || u.Hostname() == "" {
			return errors.New("the recorded request has no usable host")
		}
		return check(u.Hostname(), r.URL())
	}
}

// gateAddr is gate for the TCP services auth_check logs in to.
func (v *findingVerifier) gateAddr(taskID int64, live func() bool) func(context.Context, string, int) error {
	check := v.scopeCheck(taskID, live)
	return func(_ context.Context, host string, port int) error {
		return check(host, "tcp://"+net.JoinHostPort(host, strconv.Itoa(port)))
	}
}

// askedGate is the gate of a host that is asked a question and is not what the
// task tests: the identity endpoint of a cloud provider. Like the name server
// of a zone transfer it is held to the block rules, the local-address guard
// and the state of the task (live, when set), and not to the allow list.
func askedGate(rules scopeRules, live func() bool) func(context.Context, string, int) error {
	check := rules.check(live, false)
	return func(_ context.Context, host string, port int) error {
		return check(host, "tcp://"+net.JoinHostPort(host, strconv.Itoa(port)))
	}
}

// gateZone is the gate of a zone transfer. The zone is what is tested, so it
// is held to the block rules and to the task's allow list. The name server is
// where the question is asked and is often run by a DNS provider under
// another name: it is held to the block rules and the local-address guard,
// not to the allow list.
func (v *findingVerifier) gateZone(taskID int64, live func() bool) func(context.Context, string, string, int) error {
	rules := v.loadScope(taskID)
	tested, asked := rules.check(live, true), rules.check(live, false)
	return func(_ context.Context, zone, host string, port int) error {
		if err := tested(zone, "dns://"+zone); err != nil {
			return err
		}
		return asked(host, "tcp://"+net.JoinHostPort(host, strconv.Itoa(port)))
	}
}

// afterVerdict tells whoever waited for a finding's verdict that it is in. In
// a task that enforces proof the report writer and the notification of the
// finding were held back, and the planner counts only established findings,
// so each of them hears about it here. inline says a tool call was still
// waiting and carries the verdict back itself.
func (v *findingVerifier) afterVerdict(findingID int64, origin string, inline bool) {
	f, err := v.s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return
	}
	opts := v.policy(*f.TaskID)
	if !opts.Enforce() {
		return
	}
	v.s.releaseFindingHolds(f)
	// report_finding hands its inline verdict to the planner with the finding.
	if inline && origin == db.ProofOriginReport {
		return
	}
	v.s.notifyProof(f, findingEstablished(opts, f), "")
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
