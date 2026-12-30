package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
	actool "github.com/Autumn-27/norma/tool"
)

// ProofOutcome is what a verification tells the agent that asked for it.
type ProofOutcome struct {
	State        string   `json:"state"`
	Level        int      `json:"level"`
	Oracle       string   `json:"oracle,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Detail       string   `json:"detail,omitempty"`
	Assumptions  []string `json:"assumptions,omitempty"`
	Pending      bool     `json:"pending,omitempty"`
	AttemptsLeft *int     `json:"attempts_left,omitempty"`
	Next         string   `json:"next,omitempty"`
}

// FindingVerifier is the host's deterministic verifier. An agent hands it a
// claim and reads back the verdict; it never takes part in the decision.
type FindingVerifier interface {
	// Enabled reports whether claims are accepted at all.
	Enabled() bool
	// Verify runs a queued verification and waits for it for a bounded time. A
	// run that takes longer finishes in the background and is reported pending.
	Verify(ctx context.Context, verificationID int64) ProofOutcome
	// Submit replaces the claim of a finding of the given task and verifies it.
	Submit(ctx context.Context, taskID, findingID int64, claim db.FindingClaimInput) (ProofOutcome, error)
}

// MaxFindingClaims is how many claims one finding accepts in all, the one given
// to report_finding included. It bounds how often an agent may retry.
const MaxFindingClaims = 3

// FindingProof is installed by the server. nil means no verifier is present
// and claims are ignored, as they are when the operator turned the feature off.
var FindingProof FindingVerifier

func findingProofEnabled() bool { return FindingProof != nil && FindingProof.Enabled() }

// findingClaimInput turns the claim argument of a tool call into what the
// store keeps. It returns nil when the model sent no claim: null, an empty
// string or an empty object all mean that. A claim that does not parse is kept
// as sent, so the verifier can report what is wrong with it and the reviewer
// can read it.
func findingClaimInput(raw json.RawMessage, origin string) *db.FindingClaimInput {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" || string(raw) == `""` {
		return nil
	}
	in := &db.FindingClaimInput{Spec: raw, Origin: origin}
	claim, err := verify.ParseClaim(raw)
	if err != nil {
		return in
	}
	if reflect.DeepEqual(claim, verify.Claim{}) {
		return nil
	}
	in.Class, in.Oracle = claim.Class, claim.Oracle
	// Store the parsed form: a claim that arrived as a JSON string holding the
	// object is an object from here on.
	if canonical, merr := json.Marshal(claim); merr == nil {
		in.Spec = canonical
	}
	return in
}

// proofNext says in one or two sentences what the outcome means for the agent.
func proofNext(o ProofOutcome) string {
	switch {
	case o.Pending:
		return "Verification is still running and will finish on its own. The finding is saved; list_findings shows its proof state. Carry on with the work."
	case o.State == db.ProofProven:
		return "The server reproduced this finding itself. No further proof is needed."
	case o.State == db.ProofRefuted:
		return "The server replayed the claim and it did not hold; reason and detail say what it saw. The finding is saved and marked refuted. If the finding is real, correct the claim with submit_proof (if available) using the finding_id above. If it is not, do not report it again."
	case o.State == db.ProofUnverifiable:
		return "The server could not decide; reason and detail say what stopped it. The finding is saved. Fix what they name and send the claim again with submit_proof (if available) using the finding_id above."
	}
	return "No claim was given, so the server did not verify this finding and it stays unproven. If a recorded request shows the behaviour, send a claim with submit_proof (if available) using the finding_id above."
}

// submitProof replaces the claim of a finding that is already recorded. It
// exists so a refuted or undecided finding can be corrected without reporting
// it a second time.
func (t *ToolSet) submitProof() actool.CoreTool {
	return writeTool("submit_proof",
		"Give an already recorded finding a claim the server can verify, or replace a claim that was refuted or could not be decided. The server replays the recorded request with values of its own and answers proven, refuted or unverifiable. A finding accepts a limited number of claims, so read the reason of the last result before sending another. Do not report the finding again.",
		obj(map[string]any{
			"finding_id": idp("The finding_id returned by report_finding: the standalone finding record ID, not finding_node_id"),
			"claim":      verify.Schema(),
		}, "finding_id", "claim"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID json.RawMessage `json:"finding_id"`
				Claim     json.RawMessage `json:"claim"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !findingProofEnabled() {
				return actool.Errorf("finding verification is turned off on this platform; there is nothing to submit"), nil
			}
			taskID := t.taskID
			if taskID <= 0 && t.ts != nil {
				taskID, _ = t.ts.TaskID()
			}
			if taskID <= 0 {
				return actool.Errorf("submit_proof requires a task context"), nil
			}
			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id must be the finding_id returned by report_finding"), nil
			}
			claim := findingClaimInput(a.Claim, db.ProofOriginSubmitProof)
			if claim == nil {
				return actool.Errorf("claim must not be empty: give at least class, oracle and the fields that oracle needs"), nil
			}
			outcome, err := FindingProof.Submit(ctx, taskID, findingID, *claim)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			outcome.Next = proofNext(outcome)
			return jsonResult(map[string]any{"finding_id": findingID, "proof": outcome})
		})
}

const findingProofGuidance = "\n\n**Proof of a finding (claim)**: the server can reproduce a finding itself. Give report_finding a claim: the vulnerability class, the oracle, the traffic ID of the recorded request that showed the behaviour (proof_traffic_id), the payload exactly as it went on the wire (inject.find) and the same payload with placeholders in place of your values (inject.template). The server replays that request with values you never see and decides in code: proven, refuted or unverifiable. A finding without a claim is stored as asserted, which means unproven." +
	"\nChoose the oracle by what the bug can show. computed_marker: the target evaluates an expression (template injection, expression or code evaluation, arithmetic reflected through SQL); write ${A}*${B} where your numbers were. oast_callback: the target makes an outbound request (SSRF, XXE, blind command execution); use ${OAST_URL} or ${OAST_HOST}, and for every class except SSRF and XXE make the callback carry the product of ${A} and ${B} in its path. boolean_differential and timing_differential: blind injection; give a true and a false condition written with ${N} and ${M}, or a delay written with ${DELAY}. content_match: a known file comes back (path traversal, file inclusion). identity_diff: one user reads another user's object; name the two recorded requests, one per user. redirect_target: open redirect; use ${REDIRECT_URL}." +
	"\nNever write concrete numbers or hosts into a template: the placeholders are what makes the result proof. inject.find must occur exactly once in the recorded request, in the encoding it had on the wire. A request other than GET, HEAD or OPTIONS is replayed only with replay_safe: true; set it only when sending the request several more times does no damage. DELETE is never replayed." +
	"\nThe result carries proof.state, proof.reason and proof.detail. Do not report a finding a second time because its claim failed. A finding with nothing to replay (a TCP service, a step that cannot be repeated safely) is reported without a claim. list_findings shows proof_state for every finding."

// Added only for an agent that holds submit_proof.
var findingProofRetryGuidance = fmt.Sprintf("\nWhen a claim is refuted or unverifiable, read the reason, correct the claim and send it with submit_proof(finding_id, claim). A finding accepts %d claims in all.", MaxFindingClaims)

// findingProofTools is applied after ToolResolve, like findingWorkflowTools. It
// removes the claim surface when verification is off and adds the guidance when
// it is on. A tool the agent is not bound to is never reintroduced.
func findingProofTools(tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingProofEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			switch tool.Name() {
			case "submit_proof":
				continue
			case "report_finding":
				// Work on a copy: switching the feature back on must restore the schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					if props, ok := schema["properties"].(map[string]any); ok {
						delete(props, "claim")
					}
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	has := map[string]bool{}
	for _, tool := range tools {
		has[tool.Name()] = true
	}
	if !has["report_finding"] {
		return tools, ""
	}
	guidance := findingProofGuidance
	if has["submit_proof"] {
		guidance += findingProofRetryGuidance
	}
	return tools, guidance
}
