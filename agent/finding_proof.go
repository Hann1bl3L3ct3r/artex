package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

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
	// Counts is set only in a task that enforces proof: whether the finding
	// stands, that is, counts towards a goal and reaches the report.
	Counts *bool  `json:"counts,omitempty"`
	Next   string `json:"next,omitempty"`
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
	// Policy returns how the task treats proof: whether unproven findings
	// count, and what level a critical finding needs.
	Policy(taskID int64) db.TaskProofOptions
}

// MaxFindingClaims is how many claims one finding accepts in all, the one given
// to report_finding included. It bounds how often an agent may retry.
const MaxFindingClaims = 3

// FindingProof is installed by the server. nil means no verifier is present
// and claims are ignored, as they are when the operator turned the feature off.
var FindingProof FindingVerifier

func findingProofEnabled() bool { return FindingProof != nil && FindingProof.Enabled() }

// proofPolicy returns the proof policy of the task these tools work in. The
// zero value, which enforces nothing, is returned outside a task and while
// verification is off.
func (t *ToolSet) proofPolicy() db.TaskProofOptions {
	if !findingProofEnabled() {
		return db.TaskProofOptions{}
	}
	taskID := t.taskID
	if taskID <= 0 && t.ts != nil {
		taskID, _ = t.ts.TaskID()
	}
	if taskID <= 0 {
		return db.TaskProofOptions{}
	}
	return FindingProof.Policy(taskID)
}

// findingCounts reports whether a finding node stands under the policy. The
// node must have been filled by PopulateFindingTrafficIDs.
func findingCounts(policy db.TaskProofOptions, n *db.Node) bool {
	return policy.Counts(n, verify.CallbackCapable(n.ProofClass))
}

// proofPolicyNote is what the planner reads next to the counts of a task that
// enforces proof.
const proofPolicyNote = "This task enforces proof. findings_total counts only findings the server reproduced itself or the operator accepted; findings_not_counted are recorded but do not stand yet. " +
	"A goal that asks for a finding is closed with prove_goal and a finding that counts. A finding that does not count can still get there: the worker that reported it sends a corrected claim with submit_proof, or the operator accepts it."

// notCountedHint says what would make a finding in the given proof state count.
func notCountedHint(n *db.Node) string {
	switch n.ProofState {
	case db.ProofCandidate:
		return "Its verification is still running; the verdict arrives as a trigger of a later round."
	case db.ProofRefuted:
		return "The server replayed its claim and the claim did not hold (" + n.ProofReason + "). If the finding is real, the worker that reported it corrects the claim with submit_proof; if not, plan without it."
	case db.ProofProven:
		return fmt.Sprintf("It is proven at level %d, and this task asks for out-of-band proof (level %d) of a critical finding in its class: it needs a claim with the oast_callback oracle.", n.ProofLevel, db.ProofLevelOutOfBand)
	case db.ProofUnverifiable:
		return "The server could not decide its claim (" + n.ProofReason + "). The worker that reported it can fix what the reason names and send the claim again with submit_proof, or the operator can accept the finding."
	}
	return "It was reported without a claim. The worker that reported it can send one with submit_proof, or the operator can accept the finding."
}

// goalEvidenceRefusal explains why evidence cannot prove goal in a task that
// enforces proof, or returns "" when it can.
func (t *ToolSet) goalEvidenceRefusal(policy db.TaskProofOptions, goal, evidence *db.Node) string {
	var payload struct {
		VulnClass string `json:"vulnclass"`
	}
	_ = json.Unmarshal(goal.Payload, &payload)
	class := strings.TrimSpace(payload.VulnClass)
	if evidence.Kind != db.KindFinding {
		if class == "" {
			return ""
		}
		return fmt.Sprintf("goal %d asks for a %s finding and this task enforces proof, so its evidence must be a finding that counts, not a fact. list_findings marks those findings with counts: true", goal.ID, class)
	}
	if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{evidence}); err != nil {
		return "the proof state of finding " + fmt.Sprint(evidence.ID) + " could not be read: " + err.Error()
	}
	if findingCounts(policy, evidence) {
		return ""
	}
	state := evidence.ProofState
	if state == "" {
		state = db.ProofAsserted
	}
	return fmt.Sprintf("finding %d is %s and does not count in this task, which enforces proof: a goal is proven only by a finding the server reproduced or the operator accepted. %s", evidence.ID, state, notCountedHint(evidence))
}

// openFindingGoals lists the goals of the task that ask for a finding and are
// not met yet.
func (t *ToolSet) openFindingGoals() []string {
	if t.ts == nil {
		return nil
	}
	goals, err := t.ts.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return nil
	}
	var open []string
	for _, g := range goals {
		var payload struct {
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(g.Payload, &payload)
		if g.State != "met" && strings.TrimSpace(payload.VulnClass) != "" {
			open = append(open, fmt.Sprintf("#%d", g.ID))
		}
	}
	return open
}

// proofTriggerNote is appended to the finding summary the planner is woken
// with in a task that enforces proof.
func proofTriggerNote(o ProofOutcome) string {
	switch {
	case o.Counts == nil:
		return ""
	case *o.Counts:
		return " [proof: the server reproduced it; it counts towards goals]"
	case o.Pending:
		return " [proof: still being verified; it does not count towards goals yet, the verdict follows as its own trigger]"
	}
	reason := ""
	if o.Reason != "" {
		reason = ", " + o.Reason
	}
	return fmt.Sprintf(" [proof: %s%s; it does not count towards goals until the server proves it or the operator accepts it]", o.State, reason)
}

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
	next := proofNextStep(o)
	if o.Counts != nil && !*o.Counts && !o.Pending {
		next += " This task enforces proof: until the finding is proven or the operator accepts it, it does not count towards a goal and no report is written for it."
	}
	return next
}

// operatorOnlyProofReasons are the reasons of an undecided run that no change
// to the claim removes. An agent told to correct such a claim and send it again
// spends the claims the finding accepts on the same answer.
var operatorOnlyProofReasons = map[string]bool{
	verify.ReasonCloudNotEnabled: true,
	verify.ReasonCloudNoEgress:   true,
	verify.ReasonCloudPartition:  true,
}

func proofNextStep(o ProofOutcome) string {
	switch {
	case o.Pending:
		return "Verification is still running and will finish on its own. The finding is saved; list_findings shows its proof state. Carry on with the work."
	case o.State == db.ProofProven:
		return "The server reproduced this finding itself. No further proof is needed."
	case o.State == db.ProofRefuted:
		return "The server replayed the claim and it did not hold; reason and detail say what it saw. The finding is saved and marked refuted. If the finding is real, correct the claim with submit_proof (if available) using the finding_id above. If it is not, do not report it again."
	case o.State == db.ProofUnverifiable && operatorOnlyProofReasons[o.Reason]:
		return "The server did not check this claim, and nothing in the claim is wrong: detail names what only an operator or the installation can change. The finding is saved and stays unverified for the operator. Do not send the claim again; carry on with the work."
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
	"\nChoose the oracle by what the bug can show. computed_marker: the target evaluates an expression (template injection, expression or code evaluation, arithmetic reflected through SQL); write ${A}*${B} where your numbers were. oast_callback: the target makes an outbound request (SSRF, XXE, blind command execution); use ${OAST_URL} or ${OAST_HOST}, and for every class except SSRF and XXE make the callback carry the product of ${A} and ${B} in its path. For prompt_injection the instruction you injected must tell the target to add ${A} and ${B} and to put the sum at the end of the callback address: an address that is only fetched proves nothing there. boolean_differential and timing_differential: blind injection; give a true and a false condition written with ${N} and ${M}, or a delay written with ${DELAY}. content_match: a known file comes back (path traversal, file inclusion). identity_diff: one user reads another user's object; name the two recorded requests, one per user. redirect_target: open redirect; use ${REDIRECT_URL}." +
	"\nbrowser_exec: script injection (xss_reflected, xss_stored, xss_dom); write ${XSS_FN}() where your own call was, for example <img src=x onerror=${XSS_FN}()>, and the server loads the page in a headless browser and looks for a call from the target's origin. A stored payload also needs view_traffic_id, the GET request of the page that shows it; a payload in the URL fragment goes in fragment. Only a payload that runs on load is checked. " +
	"auth_check: a login that works (default_credentials, weak_credentials, credential_reuse); give service ssh, ftp, postgres, redis, ldap or smb with target, username and password, or service http_basic with the proof_traffic_id of the request that carries the Authorization: Basic header. ldap and smb prove a domain login against a directory; for smb you may give nt_hash instead of password to prove a recovered hash by pass-the-hash, and domain for the account's domain. The server logs in itself and also sends one login with a wrong secret, so leave the claim out where a single failed login locks the account. cloud_api_assert: a cloud credential you recovered (exposed_cloud_credentials); give provider aws, azure or gcp and credential, the recovered secret material as an object, and no target: the server asks the provider's own identity endpoint and also sends one request with a secret it made up. It runs only where an operator turned cloud checks on; where they are off the finding stays unverified, and sending the claim again changes nothing." +
	"\nFive oracles prove what the first-look checks find, and surface_check, where you have it, returns their claims ready to pass on unchanged. cors_grant (cors_misconfiguration): inject.find is the Origin value of the recorded request, the template https://${ORIGIN_HOST}, or null for a recorded request that sent Origin: null. schema_introspection (graphql_introspection): inject.find is the alias the recorded query gave __schema, the template ${NONCE}. bucket_listing (public_bucket_listing): inject.find is the value of the prefix parameter of the recorded list request, the template ${NONCE}; the server asks without credentials. zone_transfer (dns_zone_transfer): zone and target, the name server. tls_handshake (deprecated_tls): target and protocol, tls1.0 or tls1.1. The last two open a connection of their own and take no recorded request." +
	"\nNever write concrete numbers or hosts into a template: the placeholders are what makes the result proof. inject.find must occur exactly once in the recorded request, in the encoding it had on the wire. A request other than GET, HEAD or OPTIONS is replayed only with replay_safe: true; set it only when sending the request several more times does no damage. DELETE is replayed only in a task whose operator switched that on." +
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
