package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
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
}

func (v *scriptedVerifier) Enabled() bool { return v.enabled }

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
