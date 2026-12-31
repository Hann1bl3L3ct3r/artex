package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func proofDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "proof-test", "test finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFinding(fid)
		d.Close()
	})
	return d, fid
}

func proofOf(t *testing.T, d *DB, fid int64) (string, int, string) {
	t.Helper()
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	return f.ProofState, f.ProofLevel, f.ProofReason
}

var testClaim = FindingClaimInput{Class: "ssti", Oracle: "computed_marker", Spec: json.RawMessage(`{"class":"ssti","oracle":"computed_marker"}`), Origin: ProofOriginSubmitProof}

func TestFindingWithoutClaimIsAsserted(t *testing.T) {
	d, fid := proofDB(t)
	if state, level, reason := proofOf(t, d, fid); state != ProofAsserted || level != 0 || reason != "" {
		t.Fatalf("a finding without a claim is %s/%d/%q", state, level, reason)
	}
	if c, err := d.CurrentFindingClaim(fid); err != nil || c != nil {
		t.Fatalf("claim %v, err %v", c, err)
	}
	if _, err := d.QueueFindingVerification(t.Context(), fid, ""); !errors.Is(err, ErrNoFindingClaim) {
		t.Fatalf("queueing without a claim: %v", err)
	}
}

func TestClaimLifecycleDecidesTheFinding(t *testing.T) {
	d, fid := proofDB(t)
	claimID, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	if state, _, _ := proofOf(t, d, fid); state != ProofCandidate {
		t.Fatalf("after a claim the finding is %s", state)
	}
	if _, err := d.FinishFindingVerification(t.Context(), vid, FindingVerificationResult{Verdict: ProofProven, Level: 2}); err == nil {
		t.Fatal("a job that never started was finished")
	}
	if ok, err := d.StartFindingVerification(vid); err != nil || !ok {
		t.Fatalf("start: %t %v", ok, err)
	}
	if ok, _ := d.StartFindingVerification(vid); ok {
		t.Fatal("one job was started twice")
	}
	if _, err := d.FinishFindingVerification(t.Context(), vid, FindingVerificationResult{Verdict: "confirmed"}); err == nil {
		t.Fatal("a verdict outside the enum was stored")
	}
	applied, err := d.FinishFindingVerification(t.Context(), vid, FindingVerificationResult{
		Verdict: ProofProven, Level: 2, Reason: "marker_computed", Detail: "three trials", Assumptions: []string{"none"},
		Trials: json.RawMessage(`[{"seq":1,"outcome":"pass"}]`),
	})
	if err != nil || !applied {
		t.Fatalf("finish: applied=%t err=%v", applied, err)
	}
	if state, level, reason := proofOf(t, d, fid); state != ProofProven || level != 2 || reason != "marker_computed" {
		t.Fatalf("after a proven run the finding is %s/%d/%q", state, level, reason)
	}
	v, c, err := d.GetFindingVerification(vid)
	if err != nil || c == nil || c.ID != claimID {
		t.Fatalf("get verification: %v, claim %v", err, c)
	}
	if v.Status != VerificationCompleted || v.Verdict != ProofProven || v.FinishedAt == nil || v.StartedAt == nil || string(v.Assumptions) != `["none"]` {
		t.Fatalf("stored run: %+v", v)
	}
	if n, _ := d.CountFindingClaims(fid); n != 1 {
		t.Fatalf("claims counted: %d", n)
	}
	counts, err := d.FindingProofCounts(0)
	if err != nil || len(counts) != 0 {
		t.Fatalf("counts for no task: %v %v", counts, err)
	}
}

func TestReplacedClaimDecidesNothing(t *testing.T) {
	d, fid := proofDB(t)
	_, first, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.StartFindingVerification(first); !ok {
		t.Fatal("start first")
	}
	// The agent replaces the claim while the first run is still going.
	second, secondRun, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := d.FinishFindingVerification(t.Context(), first, FindingVerificationResult{Verdict: ProofProven, Level: 2, Reason: "marker_computed"})
	if err != nil || applied {
		t.Fatalf("a run of a replaced claim decided the finding: applied=%t err=%v", applied, err)
	}
	if state, _, _ := proofOf(t, d, fid); state != ProofCandidate {
		t.Fatalf("the finding should still wait for the new claim, is %s", state)
	}
	current, err := d.CurrentFindingClaim(fid)
	if err != nil || current == nil || current.ID != second {
		t.Fatalf("current claim %v, want %d (%v)", current, second, err)
	}
	if ok, _ := d.StartFindingVerification(secondRun); !ok {
		t.Fatal("start second")
	}
	if applied, err = d.FinishFindingVerification(t.Context(), secondRun, FindingVerificationResult{Verdict: ProofRefuted, Level: 1, Reason: "marker_absent"}); err != nil || !applied {
		t.Fatalf("finish second: %t %v", applied, err)
	}
	if state, level, reason := proofOf(t, d, fid); state != ProofRefuted || level != 1 || reason != "marker_absent" {
		t.Fatalf("finding is %s/%d/%q", state, level, reason)
	}
	history, err := d.ListFindingVerifications(fid, 0)
	if err != nil || len(history) != 2 || history[0].ID != secondRun {
		t.Fatalf("history: %v %v", history, err)
	}
}

func TestUndecidedRerunKeepsAnEarlierDecision(t *testing.T) {
	d, fid := proofDB(t)
	_, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	finish := func(id int64, res FindingVerificationResult) bool {
		t.Helper()
		if ok, err := d.StartFindingVerification(id); err != nil || !ok {
			t.Fatalf("start %d: %t %v", id, ok, err)
		}
		applied, err := d.FinishFindingVerification(t.Context(), id, res)
		if err != nil {
			t.Fatal(err)
		}
		return applied
	}
	rerun := func() int64 {
		t.Helper()
		id, err := d.QueueFindingVerification(t.Context(), fid, ProofOriginManual)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	if !finish(vid, FindingVerificationResult{Verdict: ProofProven, Level: 2, Reason: "marker_computed"}) {
		t.Fatal("the first run did not decide the finding")
	}
	// The operator verifies again after the session expired.
	if finish(rerun(), FindingVerificationResult{Verdict: ProofUnverifiable, Reason: "access_denied_on_replay"}) {
		t.Fatal("a run that could not decide replaced a proof")
	}
	if state, level, reason := proofOf(t, d, fid); state != ProofProven || level != 2 || reason != "marker_computed" {
		t.Fatalf("finding is %s/%d/%q", state, level, reason)
	}
	// The target was fixed: a decisive re-run does replace it.
	if !finish(rerun(), FindingVerificationResult{Verdict: ProofRefuted, Level: 1, Reason: "marker_absent"}) {
		t.Fatal("a decisive re-run was ignored")
	}
	if state, _, _ := proofOf(t, d, fid); state != ProofRefuted {
		t.Fatalf("finding is %s", state)
	}
}

func TestInterruptedVerificationRunsAgainAfterRestart(t *testing.T) {
	d, fid := proofDB(t)
	_, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.StartFindingVerification(vid); !ok {
		t.Fatal("start")
	}
	// The process dies here. On the next start the job must be pending again.
	if _, err := d.RecoverFindingVerifications(); err != nil {
		t.Fatal(err)
	}
	pending, err := d.PendingFindingVerifications(1000)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range pending {
		found = found || id == vid
	}
	if !found {
		t.Fatalf("the interrupted job %d is not pending again: %v", vid, pending)
	}
	if ok, err := d.StartFindingVerification(vid); err != nil || !ok {
		t.Fatalf("the recovered job could not be started: %t %v", ok, err)
	}
	if state, _, _ := proofOf(t, d, fid); state != ProofCandidate {
		t.Fatalf("recovery changed the finding to %s", state)
	}
}

func TestPendingRunOfReplacedClaimIsClosed(t *testing.T) {
	d, fid := proofDB(t)
	_, stale, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	_, fresh, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := d.PendingFindingVerifications(1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range pending {
		if id == stale {
			t.Fatal("a run of a replaced claim is still queued")
		}
	}
	v, _, err := d.GetFindingVerification(stale)
	if err != nil || v.Status != VerificationFailed || v.Reason != "superseded" {
		t.Fatalf("stale run: %+v %v", v, err)
	}
	if v, _, _ = d.GetFindingVerification(fresh); v.Status != VerificationPending {
		t.Fatalf("fresh run is %s", v.Status)
	}
}

func TestFailedVerifierLeavesTheFindingUnverifiable(t *testing.T) {
	d, fid := proofDB(t)
	_, vid, err := d.AddFindingClaim(t.Context(), fid, FindingClaimInput{Spec: json.RawMessage(`not json`)})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := d.CurrentFindingClaim(fid)
	if err != nil || claim == nil || !json.Valid(claim.Spec) || claim.Origin != ProofOriginReport {
		t.Fatalf("an unparseable claim must still be stored for the reviewer: %+v %v", claim, err)
	}
	if err := d.FailFindingVerification(vid, "verifier_error", "panic"); err != nil {
		t.Fatal(err)
	}
	if state, level, reason := proofOf(t, d, fid); state != ProofUnverifiable || level != 0 || reason != "verifier_error" {
		t.Fatalf("finding is %s/%d/%q", state, level, reason)
	}
	if err := d.FailFindingVerification(vid, "again", ""); err != nil {
		t.Fatalf("failing a closed job must be a no-op: %v", err)
	}
	queued, err := d.QueueFindingVerification(t.Context(), fid, "")
	if err != nil || queued == 0 {
		t.Fatalf("an operator re-run could not be queued: %v", err)
	}
	if v, _, _ := d.GetFindingVerification(queued); v.Origin != ProofOriginManual || v.Status != VerificationPending {
		t.Fatalf("queued run: %+v", v)
	}
	if state, _, _ := proofOf(t, d, fid); state != ProofUnverifiable {
		t.Fatalf("queueing a re-run must not change the finding before it decides, is %s", state)
	}
}

func TestArchivedFindingsGetProofDefaults(t *testing.T) {
	raw := json.RawMessage(`[{"id":1,"name":"old archive"},{"id":2,"proof_state":"candidate","proof_level":1,"proof_reason":"x"},{"id":3,"proof_state":"proven","proof_level":2,"proof_reason":"marker_computed"}]`)
	out, err := normalizeArchivedFindingVersions(raw)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{ProofAsserted, ProofAsserted, ProofProven} {
		if rows[i]["proof_state"] != want {
			t.Errorf("row %d restored as %v, want %s", i, rows[i]["proof_state"], want)
		}
	}
	if rows[0]["proof_level"] != float64(0) || rows[0]["proof_reason"] != "" || rows[1]["proof_level"] != float64(0) || rows[2]["proof_level"] != float64(2) {
		t.Errorf("levels and reasons: %v", rows)
	}
}
