package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/verify"
	actool "github.com/Autumn-27/norma/tool"
)

// scriptedVerifier stands in for the server: it records what the tools ask of
// it and answers with a fixed outcome.
type scriptedVerifier struct {
	enabled  bool
	outcome  ProofOutcome
	verified []int64
	onVerify func()
	taskID   int64
	finding  int64
	claim    db.FindingClaimInput
	policy   db.TaskProofOptions
}

func (v *scriptedVerifier) Enabled() bool { return v.enabled }

func (v *scriptedVerifier) Policy(int64) db.TaskProofOptions { return v.policy }

func (v *scriptedVerifier) Verify(_ context.Context, id int64) ProofOutcome {
	v.verified = append(v.verified, id)
	if v.onVerify != nil {
		v.onVerify()
	}
	return v.outcome
}

func (v *scriptedVerifier) Submit(_ context.Context, taskID, findingID int64, claim db.FindingClaimInput) (ProofOutcome, error) {
	v.taskID, v.finding, v.claim = taskID, findingID, claim
	return v.outcome, nil
}

func useVerifier(t *testing.T, v FindingVerifier) {
	t.Helper()
	old := FindingProof
	FindingProof = v
	t.Cleanup(func() { FindingProof = old })
}

const fixtureClaim = `{"class":"SSTI","oracle":"computed_marker","proof_traffic_id":"t-1","inject":{"find":"7*7","template":"${A}*${B}"}}`

func proofToolSet(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("proof tools", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID, ts.worker = d.Exploration(task.ExplorationID), task.ID, "fixture"
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	return ts, d
}

type reportResult struct {
	FindingID int64         `json:"finding_id,string"`
	Proof     *ProofOutcome `json:"proof"`
}

func report(t *testing.T, ts *ToolSet, summary, claim string) reportResult {
	t.Helper()
	body := `{"vulnclass":"SSTI","severity":"high","summary":` + strconvQuote(summary)
	if claim != "" {
		body += `,"claim":` + claim
	}
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body+"}"), nil)
	if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
		t.Fatalf("report_finding: %v %s", err, res.Flatten())
	}
	var out reportResult
	if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestReportFindingHandsTheClaimToTheVerifier(t *testing.T) {
	ts, d := proofToolSet(t)
	order := []string{}
	ts.notifyFinding = func(int64, string) { order = append(order, "notify") }
	v := &scriptedVerifier{enabled: true, outcome: ProofOutcome{State: db.ProofProven, Level: 2, Reason: "marker_computed"}}
	v.onVerify = func() { order = append(order, "verify") }
	useVerifier(t, v)

	out := report(t, ts, "template injection in /render", fixtureClaim)
	if out.Proof == nil || out.Proof.State != db.ProofProven || out.Proof.Level != 2 || out.Proof.Next == "" {
		t.Fatalf("proof in the result: %+v", out.Proof)
	}
	if len(v.verified) != 1 || strings.Join(order, ",") != "verify,notify" {
		t.Fatalf("verified %v, order %v: the report agent must be woken after the verdict", v.verified, order)
	}
	claim, err := d.CurrentFindingClaim(out.FindingID)
	if err != nil || claim == nil || claim.Class != "ssti" || claim.Oracle != "computed_marker" || claim.Origin != db.ProofOriginReport {
		t.Fatalf("stored claim: %+v %v", claim, err)
	}
	job, _, err := d.GetFindingVerification(v.verified[0])
	if err != nil || job.FindingID != out.FindingID {
		t.Fatalf("the verifier was handed job %d of another finding: %+v %v", v.verified[0], job, err)
	}

	// No claim, and the shapes a model sends when it means "no claim".
	for _, none := range []string{"", "null", "{}", `""`} {
		before := len(v.verified)
		out = report(t, ts, "finding without a claim "+none, none)
		if out.Proof == nil || out.Proof.State != db.ProofAsserted || len(v.verified) != before {
			t.Fatalf("claim %q: %+v, verifier called %d times", none, out.Proof, len(v.verified)-before)
		}
		if n, _ := d.CountFindingClaims(out.FindingID); n != 0 {
			t.Fatalf("claim %q stored %d claims", none, n)
		}
	}

	// A claim that does not parse still reaches the verifier, which reports it.
	before := len(v.verified)
	out = report(t, ts, "finding with a broken claim", `{"class":"ssti","oracle":"computed_marker","payload":"x"}`)
	if len(v.verified) != before+1 {
		t.Fatal("a malformed claim was dropped instead of verified")
	}
	if claim, _ = d.CurrentFindingClaim(out.FindingID); claim == nil || !strings.Contains(string(claim.Spec), "payload") {
		t.Fatalf("the malformed claim was not kept as sent: %+v", claim)
	}
}

func TestReportFindingIgnoresTheClaimWhenVerificationIsOff(t *testing.T) {
	ts, d := proofToolSet(t)
	v := &scriptedVerifier{enabled: false}
	useVerifier(t, v)
	out := report(t, ts, "reported with verification off", fixtureClaim)
	if out.Proof != nil || len(v.verified) != 0 {
		t.Fatalf("proof %+v, verifier calls %d", out.Proof, len(v.verified))
	}
	f, err := d.GetFinding(out.FindingID)
	if err != nil || f == nil || f.ProofState != db.ProofAsserted {
		t.Fatalf("finding: %+v %v", f, err)
	}
	if n, _ := d.CountFindingClaims(out.FindingID); n != 0 {
		t.Fatalf("%d claims stored with verification off", n)
	}
	if got := callToolText(t, ts.submitProof(), map[string]any{"finding_id": out.FindingID, "claim": json.RawMessage(fixtureClaim)}); !strings.Contains(got, "turned off") {
		t.Fatalf("submit_proof with verification off: %s", got)
	}
}

func TestSubmitProofTool(t *testing.T) {
	ts, _ := proofToolSet(t)
	left := 1
	v := &scriptedVerifier{enabled: true, outcome: ProofOutcome{State: db.ProofRefuted, Level: 1, Reason: "marker_absent", AttemptsLeft: &left}}
	useVerifier(t, v)

	// The claim arrives as a string holding the object, as some models send it.
	wrapped, _ := json.Marshal(fixtureClaim)
	got := decodeToolJSON(t, callToolText(t, ts.submitProof(), map[string]any{"finding_id": "42", "claim": json.RawMessage(wrapped)}))
	proof, _ := got["proof"].(map[string]any)
	if proof["state"] != db.ProofRefuted || proof["reason"] != "marker_absent" || proof["attempts_left"] != float64(1) || proof["next"] == nil {
		t.Fatalf("result: %v", got)
	}
	if v.taskID != ts.taskID || v.finding != 42 || v.claim.Class != "ssti" || v.claim.Oracle != "computed_marker" || v.claim.Origin != db.ProofOriginSubmitProof {
		t.Fatalf("submitted: task %d finding %d claim %+v", v.taskID, v.finding, v.claim)
	}
	var stored map[string]any
	if err := json.Unmarshal(v.claim.Spec, &stored); err != nil || stored["proof_traffic_id"] != "t-1" {
		t.Fatalf("the claim was not stored as an object: %s (%v)", v.claim.Spec, err)
	}
	for name, input := range map[string]map[string]any{
		"no finding": {"claim": json.RawMessage(fixtureClaim)},
		"no claim":   {"finding_id": 42},
		"null claim": {"finding_id": 42, "claim": nil},
	} {
		v.finding = 0
		out := callToolText(t, ts.submitProof(), input)
		if v.finding != 0 || strings.Contains(out, `"proof"`) {
			t.Fatalf("%s was accepted: %s", name, out)
		}
	}
	outside := NewToolSet(nil, "")
	if out := callToolText(t, outside.submitProof(), map[string]any{"finding_id": 42, "claim": json.RawMessage(fixtureClaim)}); !strings.Contains(out, "task context") {
		t.Fatalf("submit_proof outside a task: %s", out)
	}
}

func TestFindingProofToolSurfaceFollowsTheSwitch(t *testing.T) {
	ts := NewToolSet(nil, "fixture")
	tools := []actool.CoreTool{ts.addFinding(), ts.submitProof(), ts.listFindings()}
	hasClaim := func(tool actool.CoreTool) bool {
		props, _ := tool.InputSchema()["properties"].(map[string]any)
		_, ok := props["claim"]
		return ok
	}
	if !hasClaim(tools[0]) {
		t.Fatal("report_finding is built without the claim parameter")
	}

	useVerifier(t, &scriptedVerifier{enabled: false})
	off, guidance := findingProofTools(tools)
	if guidance != "" || len(off) != 2 || off[0].Name() != "report_finding" || hasClaim(off[0]) {
		t.Fatalf("off: %d tools, guidance %q, claim offered %t", len(off), guidance, hasClaim(off[0]))
	}
	if !hasClaim(tools[0]) {
		t.Fatal("switching verification off changed the tool itself, so switching it back on could not restore it")
	}

	useVerifier(t, &scriptedVerifier{enabled: true})
	on, guidance := findingProofTools(tools)
	if len(on) != 3 || !hasClaim(on[0]) || !strings.Contains(guidance, "computed_marker") || !strings.Contains(guidance, "submit_proof(finding_id, claim)") {
		t.Fatalf("on: %d tools, guidance %q", len(on), guidance)
	}
	// An agent that cannot call submit_proof is not told to.
	_, guidance = findingProofTools(tools[:1])
	if guidance == "" || strings.Contains(guidance, "submit_proof") {
		t.Fatalf("guidance for an agent without submit_proof: %q", guidance)
	}
	// An agent that cannot report findings gets nothing.
	if _, guidance = findingProofTools(tools[2:]); guidance != "" {
		t.Fatalf("guidance for an agent without report_finding: %q", guidance)
	}
	useVerifier(t, nil)
	if none, _ := findingProofTools(tools); len(none) != 2 {
		t.Fatal("without a verifier the claim surface must be hidden")
	}
}

func TestListFindingsAndOverviewShowProofState(t *testing.T) {
	ts, d := proofToolSet(t)
	useVerifier(t, &scriptedVerifier{enabled: true, outcome: ProofOutcome{State: db.ProofCandidate, Pending: true}})
	proven := report(t, ts, "proven finding", fixtureClaim)
	_ = report(t, ts, "asserted finding", "")
	claim, err := d.CurrentFindingClaim(proven.FindingID)
	if err != nil || claim == nil {
		t.Fatal(err)
	}
	runs, err := d.ListFindingVerifications(proven.FindingID, 1)
	if err != nil || len(runs) != 1 {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingVerification(runs[0].ID); err != nil || !ok {
		t.Fatal(err)
	}
	if _, err := d.FinishFindingVerification(t.Context(), runs[0].ID, db.FindingVerificationResult{Verdict: db.ProofProven, Level: 2, Reason: "marker_computed"}); err != nil {
		t.Fatal(err)
	}

	var listed []map[string]any
	if err := json.Unmarshal([]byte(callToolText(t, ts.listFindings(), map[string]any{})), &listed); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, f := range listed {
		states[f["summary"].(string)], _ = f["proof_state"].(string)
	}
	if states["proven finding"] != db.ProofProven || states["asserted finding"] != db.ProofAsserted {
		t.Fatalf("list_findings: %v", listed)
	}
	overview := ts.graphOverviewData()
	counts, _ := overview["findings_proof"].(map[string]int)
	if counts[db.ProofProven] != 1 || counts[db.ProofAsserted] != 1 {
		t.Fatalf("overview counts: %#v", overview["findings_proof"])
	}

	// With verification off the planner sees what it saw before the feature.
	useVerifier(t, &scriptedVerifier{enabled: false})
	if strings.Contains(callToolText(t, ts.listFindings(), map[string]any{}), "proof_state") {
		t.Fatal("list_findings shows proof state with verification off")
	}
	if _, ok := ts.graphOverviewData()["findings_proof"]; ok {
		t.Fatal("the overview shows proof counts with verification off")
	}
}

// The guidance has its own field in DeferredInfo, apart from the traffic
// evidence guidance, so each switch removes only its own text.
func TestProofGuidanceReachesTheSystemPrompt(t *testing.T) {
	system, _ := deferredSystem("PROMPT", DeferredInfo{FindingGuidance: "\nEVIDENCE", ProofGuidance: findingProofGuidance})
	if len(system) != 1 || !strings.HasPrefix(system[0], "PROMPT\nEVIDENCE") || !strings.Contains(system[0], "computed_marker") {
		t.Fatalf("system prompt: %q", system)
	}
	if system, _ = deferredSystem("PROMPT", DeferredInfo{}); len(system) != 1 || system[0] != "PROMPT" {
		t.Fatalf("system prompt without guidance: %q", system)
	}
}

// decide gives the finding's queued verification the given verdict, as the
// server's verifier would.
func decide(t *testing.T, d *db.DB, findingID int64, verdict string, level int, reason string) {
	t.Helper()
	runs, err := d.ListFindingVerifications(findingID, 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("verification of finding %d: %v %v", findingID, runs, err)
	}
	if ok, err := d.StartFindingVerification(runs[0].ID); err != nil || !ok {
		t.Fatalf("start verification: %v %v", ok, err)
	}
	if _, err := d.FinishFindingVerification(t.Context(), runs[0].ID, db.FindingVerificationResult{Verdict: verdict, Level: level, Reason: reason}); err != nil {
		t.Fatal(err)
	}
}

func findingNode(t *testing.T, d *db.DB, findingID int64) int64 {
	t.Helper()
	f, err := d.GetFinding(findingID)
	if err != nil || f == nil || f.NodeID == nil {
		t.Fatalf("finding %d: %+v %v", findingID, f, err)
	}
	return *f.NodeID
}

func goalState(t *testing.T, ts *ToolSet, goal int64) string {
	t.Helper()
	n, err := ts.ts.GetNode(goal)
	if err != nil || n == nil {
		t.Fatalf("goal %d: %v", goal, err)
	}
	return n.State
}

// The acceptance test of enforce mode: a task whose only finding is refuted
// cannot complete a goal that requires a finding.
func TestEnforcedTaskCannotCloseAGoalWithARefutedFinding(t *testing.T) {
	ts, d := proofToolSet(t)
	useVerifier(t, &scriptedVerifier{enabled: true, policy: db.TaskProofOptions{Mode: db.ProofModeEnforce},
		outcome: ProofOutcome{State: db.ProofCandidate, Pending: true}})
	goal, err := ts.addOneGoal(goalItem{Text: "find a template injection", VulnClass: "SSTI"})
	if err != nil {
		t.Fatal(err)
	}
	reported := report(t, ts, "template injection in /render", fixtureClaim)
	node := findingNode(t, d, reported.FindingID)

	// While the claim is being verified the finding is a candidate.
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": node}); !strings.Contains(out, "does not count") {
		t.Fatalf("a candidate closed the goal: %s", out)
	}

	decide(t, d, reported.FindingID, db.ProofRefuted, 0, "marker_reflected")
	out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": node})
	if !strings.Contains(out, "does not count") || !strings.Contains(out, "marker_reflected") {
		t.Fatalf("prove_goal with a refuted finding: %s", out)
	}
	if state := goalState(t, ts, goal); state == "met" || ts.GoalMet {
		t.Fatalf("the goal is %s, task complete=%v", state, ts.GoalMet)
	}

	// Neither the shortcut nor a fact gets around it.
	if out := callToolText(t, ts.goalMet(), map[string]any{"reason": "found it"}); !strings.Contains(out, "goal_met is not available") || ts.GoalMet {
		t.Fatalf("goal_met: %s (complete=%v)", out, ts.GoalMet)
	}
	fact, err := ts.ts.AddNode(db.KindFact, map[string]any{"summary": "the page evaluates templates"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": fact}); !strings.Contains(out, "not a fact") {
		t.Fatalf("a fact closed a goal that asks for a finding: %s", out)
	}
	if state := goalState(t, ts, goal); state == "met" || ts.GoalMet {
		t.Fatalf("the goal is %s, task complete=%v", state, ts.GoalMet)
	}

	// The planner is told what counts.
	overview := ts.graphOverviewData()
	if overview["findings_total"] != 0 || overview["findings_not_counted"] != 1 || overview["proof_policy"] == nil {
		t.Fatalf("overview: total=%v not_counted=%v", overview["findings_total"], overview["findings_not_counted"])
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(callToolText(t, ts.listFindings(), map[string]any{})), &listed); err != nil || len(listed) != 1 || listed[0]["counts"] != false {
		t.Fatalf("list_findings: %v %v", listed, err)
	}

	// The operator's acceptance is the way through for a finding the server
	// could not reproduce.
	if _, err := d.SetFindingStatus(reported.FindingID, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": node}); !strings.Contains(out, "marked met") {
		t.Fatalf("an accepted finding did not close the goal: %s", out)
	}
	if goalState(t, ts, goal) != "met" || !ts.GoalMet {
		t.Fatal("the goal is not met after the operator accepted the finding")
	}
}

func TestEnforcedTaskCountsAProvenFinding(t *testing.T) {
	ts, d := proofToolSet(t)
	policy := db.TaskProofOptions{Mode: db.ProofModeEnforce}
	v := &scriptedVerifier{enabled: true, policy: policy, outcome: ProofOutcome{State: db.ProofCandidate, Pending: true}}
	useVerifier(t, v)
	goal, err := ts.addOneGoal(goalItem{Text: "find a template injection", VulnClass: "SSTI"})
	if err != nil {
		t.Fatal(err)
	}
	reported := report(t, ts, "template injection in /render", fixtureClaim)
	decide(t, d, reported.FindingID, db.ProofProven, 2, "marker_computed")
	if overview := ts.graphOverviewData(); overview["findings_total"] != 1 || overview["findings_not_counted"] != 0 {
		t.Fatalf("overview: total=%v not_counted=%v", overview["findings_total"], overview["findings_not_counted"])
	}

	// With out-of-band proof required, a replay is not enough for a critical
	// finding in a class that can call back; SSTI can. This one is high.
	v.policy.RequireOOB = true
	if overview := ts.graphOverviewData(); overview["findings_total"] != 1 {
		t.Fatalf("a high finding was held to the level of a critical one: %v", overview["findings_total"])
	}
	if _, err := d.SetFindingSeverity(reported.FindingID, "critical"); err != nil {
		t.Fatal(err)
	}
	node := findingNode(t, d, reported.FindingID)
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": node}); !strings.Contains(out, "oast_callback") {
		t.Fatalf("a replayed critical finding closed the goal although a callback is required: %s", out)
	}
	v.policy.RequireOOB = false
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": node}); !strings.Contains(out, "marked met") {
		t.Fatalf("a proven finding did not close the goal: %s", out)
	}
}

// Without enforcement nothing is gated: annotate mode behaves as phase 1 did.
func TestAnnotateModeGatesNothing(t *testing.T) {
	ts, d := proofToolSet(t)
	useVerifier(t, &scriptedVerifier{enabled: true, policy: db.TaskProofOptions{Mode: db.ProofModeAnnotate},
		outcome: ProofOutcome{State: db.ProofCandidate, Pending: true}})
	goal, err := ts.addOneGoal(goalItem{Text: "find a template injection", VulnClass: "SSTI"})
	if err != nil {
		t.Fatal(err)
	}
	reported := report(t, ts, "template injection in /render", fixtureClaim)
	if reported.Proof == nil || reported.Proof.Counts != nil {
		t.Fatalf("annotate mode reported a gate: %+v", reported.Proof)
	}
	decide(t, d, reported.FindingID, db.ProofRefuted, 0, "marker_reflected")
	overview := ts.graphOverviewData()
	if overview["findings_total"] != 1 || overview["proof_policy"] != nil {
		t.Fatalf("overview: %v %v", overview["findings_total"], overview["proof_policy"])
	}
	if strings.Contains(callToolText(t, ts.listFindings(), map[string]any{}), `"counts"`) {
		t.Fatal("list_findings shows counts without enforcement")
	}
	if out := callToolText(t, ts.proveGoal(), map[string]any{"goal_id": goal, "evidence_id": findingNode(t, d, reported.FindingID)}); !strings.Contains(out, "marked met") {
		t.Fatalf("annotate mode refused a goal: %s", out)
	}
}

// The planner is woken with the verdict next to the finding, and a finding
// reported without a claim says at once that it does not count.
func TestEnforcedReportTellsThePlannerWhatCounts(t *testing.T) {
	ts, _ := proofToolSet(t)
	no := false
	useVerifier(t, &scriptedVerifier{enabled: true, policy: db.TaskProofOptions{Mode: db.ProofModeEnforce},
		outcome: ProofOutcome{State: db.ProofRefuted, Reason: "marker_reflected", Counts: &no}})
	var woken []string
	ts.notifyFinding = func(_ int64, summary string) { woken = append(woken, summary) }

	refuted := report(t, ts, "refuted finding", fixtureClaim)
	if refuted.Proof == nil || refuted.Proof.Counts == nil || *refuted.Proof.Counts || !strings.Contains(refuted.Proof.Next, "enforces proof") {
		t.Fatalf("refuted outcome: %+v", refuted.Proof)
	}
	bare := report(t, ts, "finding without a claim", "")
	if bare.Proof == nil || bare.Proof.Counts == nil || *bare.Proof.Counts {
		t.Fatalf("a finding without a claim counts in an enforcing task: %+v", bare.Proof)
	}
	if len(woken) != 2 || !strings.Contains(woken[0], "refuted, marker_reflected") || !strings.Contains(woken[0], "does not count") || !strings.Contains(woken[1], "does not count") {
		t.Fatalf("planner triggers: %q", woken)
	}
	text := renderTriggers(ts.ts, []TriggerEvent{{Kind: "proof", NodeID: 7, Summary: "refuted finding", Detail: "the operator set its status to confirmed"}})
	if !strings.Contains(text, "Proof of finding #7 (refuted finding): the operator set its status to confirmed") {
		t.Fatalf("proof trigger: %s", text)
	}
}

// A reason no change to the claim removes must not send the agent back to
// submit_proof: a finding accepts a few claims and each would get the same
// answer.
func TestOperatorOnlyReasonsDoNotAskForAnotherClaim(t *testing.T) {
	for _, reason := range []string{verify.ReasonCloudNotEnabled, verify.ReasonCloudNoEgress, verify.ReasonCloudPartition} {
		next := proofNextStep(ProofOutcome{State: db.ProofUnverifiable, Reason: reason})
		if !strings.Contains(next, "Do not send the claim again") || strings.Contains(next, "submit_proof") {
			t.Errorf("%s: %s", reason, next)
		}
	}
	// A reason the agent can act on still points at submit_proof.
	for _, reason := range []string{verify.ReasonTargetUnreachable, verify.ReasonInvalidClaim, verify.ReasonCloudNoDecision} {
		if next := proofNextStep(ProofOutcome{State: db.ProofUnverifiable, Reason: reason}); !strings.Contains(next, "submit_proof") {
			t.Errorf("%s: %s", reason, next)
		}
	}
	if !strings.Contains(findingProofGuidance, "cloud_api_assert") || !strings.Contains(findingProofGuidance, "exposed_cloud_credentials") {
		t.Error("the guidance does not name the cloud oracle and its class")
	}
}
