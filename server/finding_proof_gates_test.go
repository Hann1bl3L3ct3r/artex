package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
)

func enforceProof(t *testing.T, s *Server, taskID int64, opts db.TaskProofOptions) {
	t.Helper()
	opts.Mode = db.ProofModeEnforce
	if err := s.m.pg.SetTaskProofOptions(taskID, opts); err != nil {
		t.Fatal(err)
	}
}

func reportHeld(t *testing.T, s *Server, findingID int64) bool {
	t.Helper()
	var held int
	if err := s.m.pg.QueryRow(`SELECT report_held FROM findings WHERE id=$1`, findingID).Scan(&held); err != nil {
		t.Fatal(err)
	}
	return held != 0
}

func proofTriggers(t *testing.T, s *Server, taskID int64) []agent.TriggerEvent {
	t.Helper()
	task, ok := s.m.Task(i64s(taskID))
	if !ok {
		t.Fatalf("task %d is not loaded", taskID)
	}
	task.trigMu.Lock()
	defer task.trigMu.Unlock()
	var out []agent.TriggerEvent
	for _, ev := range task.pendingTriggers {
		if ev.Kind == "proof" {
			out = append(out, ev)
		}
	}
	return out
}

func reportOutput(findingID int64) string {
	return fmt.Sprintf("finding recorded: 12\n{\"finding_id\":\"%d\",\"finding_node_id\":\"12\"}", findingID)
}

// In an enforcing task a refuted finding gets no report and does not count;
// the operator's acceptance lets it through and tells the planner.
func TestEnforcedTaskHoldsARefutedFindingUntilTheOperatorAcceptsIt(t *testing.T) {
	s, taskID, findingID, request := proofServer(t)
	enforceProof(t, s, taskID, db.TaskProofOptions{})
	target, _ := proofTarget(t, false)
	seedProofExchange(t, s, "pg-1", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))

	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("pg-1"))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofRefuted || out.Counts == nil || *out.Counts {
		t.Fatalf("outcome: %+v", out)
	}
	// A corrected claim is judged outside the planner's round: it is told.
	triggers := proofTriggers(t, s, taskID)
	if len(triggers) != 1 || !strings.Contains(triggers[0].Detail, "does not count") {
		t.Fatalf("planner triggers after the verdict: %+v", triggers)
	}

	if !s.holdReportForToolCall(taskID, reportOutput(findingID)) || !reportHeld(t, s, findingID) {
		t.Fatal("the report of a refuted finding was not held")
	}
	if s.holdReportForToolCall(taskID, "finding recorded: 12") {
		t.Fatal("a result without a finding id was held; it must start the writer as before")
	}
	dto, err := s.findingProof(findingID)
	if err != nil || !dto.Enforced || dto.Gate != db.ProofGateRefuted || dto.RequiredLevel != verify.LevelReplayed {
		t.Fatalf("proof of a refuted finding: %+v %v", dto, err)
	}

	res := request("PATCH", "/api/exploration/findings/"+i64s(findingID), `{"status":"confirmed"}`)
	if res.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", res.Code, res.Body.String())
	}
	if reportHeld(t, s, findingID) {
		t.Fatal("the report is still held after the operator accepted the finding")
	}
	if dto, _ := s.findingProof(findingID); dto.Gate != db.ProofGateEstablished || dto.State != db.ProofRefuted {
		t.Fatalf("proof after acceptance: %+v", dto)
	}
	triggers = proofTriggers(t, s, taskID)
	if len(triggers) != 2 || !strings.Contains(triggers[1].Detail, "the operator set its status to confirmed") || !strings.Contains(triggers[1].Detail, "now counts") {
		t.Fatalf("planner triggers after acceptance: %+v", triggers)
	}
	// Accepted, it is not held again.
	if s.holdReportForToolCall(taskID, reportOutput(findingID)) {
		t.Fatal("an accepted finding was held")
	}

	// Dismissing it takes it out of the count again, and the planner hears of it.
	if res := request("PATCH", "/api/exploration/findings/"+i64s(findingID), `{"status":"false_positive"}`); res.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", res.Code, res.Body.String())
	}
	triggers = proofTriggers(t, s, taskID)
	if len(triggers) != 3 || !strings.Contains(triggers[2].Detail, "does not count") {
		t.Fatalf("planner triggers after dismissal: %+v", triggers)
	}
}

func TestEnforcedTaskReleasesTheReportWithAProvenVerdict(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	enforceProof(t, s, taskID, db.TaskProofOptions{})
	target, _ := proofTarget(t, true)
	seedProofExchange(t, s, "pg-2", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))

	// The claim is stored and the writer's start arrives before the verdict.
	_, verificationID, err := s.m.pg.AddFindingClaim(t.Context(), findingID, markerClaim("pg-2"))
	if err != nil {
		t.Fatal(err)
	}
	if !s.holdReportForToolCall(taskID, reportOutput(findingID)) {
		t.Fatal("the report of a candidate was not held")
	}
	// Agents triggered by the new finding itself wait as well.
	if f, err := s.m.pg.GetFinding(findingID); err != nil || f.NodeID == nil || !s.holdReportForNode(taskID, *f.NodeID) {
		t.Fatalf("the finding trigger of a candidate was not held: %v", err)
	}
	out := s.findingProofs().Verify(t.Context(), verificationID)
	if out.State != db.ProofProven || out.Counts == nil || !*out.Counts {
		t.Fatalf("outcome: %+v", out)
	}
	if reportHeld(t, s, findingID) {
		t.Fatal("the report is still held after the finding was proven")
	}
	if dto, _ := s.findingProof(findingID); !dto.Enforced || dto.Gate != db.ProofGateEstablished {
		t.Fatalf("proof of a proven finding: %+v", dto)
	}

	// With out-of-band proof required a replay does not settle a critical
	// finding in a class that can call back.
	enforceProof(t, s, taskID, db.TaskProofOptions{RequireOOB: true})
	if _, err := s.m.pg.SetFindingSeverity(findingID, "critical"); err != nil {
		t.Fatal(err)
	}
	if dto, _ := s.findingProof(findingID); dto.Gate != db.ProofGateUnverified || dto.RequiredLevel != verify.LevelOutOfBand {
		t.Fatalf("proof under the out-of-band option: %+v", dto)
	}
}

// Annotate mode holds nothing, and switching the platform off lets go of
// whatever an enforcing task was holding.
func TestProofHoldsFollowTheMode(t *testing.T) {
	s, taskID, findingID, request := proofServer(t)
	if _, _, err := s.m.pg.AddFindingClaim(t.Context(), findingID, markerClaim("pg-3")); err != nil {
		t.Fatal(err)
	}
	if s.holdReportForToolCall(taskID, reportOutput(findingID)) {
		t.Fatal("a task that enforces nothing held a report")
	}
	if dto, _ := s.findingProof(findingID); dto.Enforced || dto.Gate != "" {
		t.Fatalf("proof in annotate mode: %+v", dto)
	}

	enforceProof(t, s, taskID, db.TaskProofOptions{})
	if !s.holdReportForToolCall(taskID, reportOutput(findingID)) {
		t.Fatal("the report of a candidate was not held")
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingFindingProofMode, findingProofAnnotate) })
	if res := request("PUT", "/api/settings", `{"finding_proof_mode":"enforce"}`); res.Code != http.StatusOK {
		t.Fatalf("enforce was refused: %d %s", res.Code, res.Body.String())
	}
	if !reportHeld(t, s, findingID) {
		t.Fatal("switching the platform to enforce released a report")
	}
	if res := request("PUT", "/api/settings", `{"finding_proof_mode":"off"}`); res.Code != http.StatusOK {
		t.Fatalf("off: %d %s", res.Code, res.Body.String())
	}
	if reportHeld(t, s, findingID) {
		t.Fatal("the report is still held with verification switched off")
	}
	if s.findingProofs().policy(taskID).Enforce() {
		t.Fatal("a task enforces proof while verification is off")
	}
}

func TestTaskProofOptionsAPI(t *testing.T) {
	s, taskID, findingID, request := proofServer(t)
	path := "/api/tasks/" + i64s(taskID) + "/proof-options"
	read := func(res *httptest.ResponseRecorder) taskProofOptionsDTO {
		t.Helper()
		if res.Code != http.StatusOK {
			t.Fatalf("%d %s", res.Code, res.Body.String())
		}
		var dto taskProofOptionsDTO
		if err := json.Unmarshal(res.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		return dto
	}
	if dto := read(request("GET", path, "")); dto.Mode != db.ProofModeAnnotate || dto.ReplayDelete || dto.RequireOOB || dto.GlobalMode != findingProofAnnotate {
		t.Fatalf("default options: %+v", dto)
	}
	if dto := read(request("PUT", path, `{"mode":"enforce","require_oob":true}`)); !dto.Enforce() || !dto.RequireOOB || dto.ReplayDelete {
		t.Fatalf("after enforcing: %+v", dto)
	}
	// A field that is left out keeps its value.
	if dto := read(request("PUT", path, `{"replay_delete":true}`)); !dto.Enforce() || !dto.RequireOOB || !dto.ReplayDelete {
		t.Fatalf("after a partial update: %+v", dto)
	}
	if res := request("PUT", path, `{"mode":"off"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("a task accepted the mode off: %d", res.Code)
	}
	if res := request("GET", "/api/tasks/999999999/proof-options", ""); res.Code != http.StatusNotFound {
		t.Fatalf("options of a task that does not exist: %d", res.Code)
	}

	// Leaving enforcement lets go of what the task held.
	if _, _, err := s.m.pg.AddFindingClaim(t.Context(), findingID, markerClaim("pg-4")); err != nil {
		t.Fatal(err)
	}
	if !s.holdReportForToolCall(taskID, reportOutput(findingID)) {
		t.Fatal("the report of a candidate was not held")
	}
	if dto := read(request("PUT", path, `{"mode":"annotate"}`)); dto.Enforce() {
		t.Fatalf("after leaving enforcement: %+v", dto)
	}
	if reportHeld(t, s, findingID) {
		t.Fatal("the report is still held after the task stopped enforcing")
	}

	// A task cannot be created with a mode only the platform has.
	if res := request("POST", "/api/tasks", `{"description":"bad","goal":"fixture","proof_mode":"off"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("a task was created with proof_mode=off: %d", res.Code)
	}
}

// The agents started for a released finding get a message of the shape the
// scheduler sends, so a report writer's instructions apply unchanged.
func TestHeldReportMessageKeepsTheTriggerContract(t *testing.T) {
	taskID, nodeID := int64(3), int64(41)
	f := &db.DBFinding{ID: 9, TaskID: &taskID, NodeID: &nodeID, VulnClass: "ssti", Name: "Template injection", Severity: "high",
		Summary: "the q parameter is evaluated", ProofState: db.ProofProven, ProofLevel: 2, ProofReason: "marker_computed"}
	toolMsg, findingMsg := heldReportMessages(f)
	if !strings.Contains(toolMsg, "[This run was triggered by a tool call]\nTool: report_finding\n") || !strings.Contains(toolMsg, "\nOutput: finding recorded: 41\n") {
		t.Fatalf("tool-call message: %s", toolMsg)
	}
	if m := reportedFindingID.FindStringSubmatch(toolMsg); m == nil || m[1] != "9" {
		t.Fatalf("the message does not carry the finding id: %s", toolMsg)
	}
	if !strings.Contains(toolMsg, `"state":"proven"`) || !strings.Contains(findingMsg, "Finding: [ssti/high] the q parameter is evaluated") {
		t.Fatalf("messages: %s / %s", toolMsg, findingMsg)
	}
	// The reporter's normalisation keeps everything from the marker on.
	if got := normalizeReporterTriggerMessage("old instructions" + toolMsg); !strings.Contains(got, "finding recorded: 41") {
		t.Fatalf("normalised message lost the finding: %s", got)
	}
}

// The retest oracle run reads the claim, decides for the retest only, and
// binds what the retest agent may record.
func TestRetestOracleRunBindsTheVerdict(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	// One target that evaluates the template until it is "fixed".
	vulnerable := atomic.Bool{}
	vulnerable.Store(true)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if vulnerable.Load() {
			q = proofProduct.ReplaceAllStringFunc(q, func(m string) string {
				parts := proofProduct.FindStringSubmatch(m)
				a, _ := strconv.Atoi(parts[1])
				b, _ := strconv.Atoi(parts[2])
				return strconv.Itoa(a * b)
			})
		}
		fmt.Fprintf(w, "<p>Hello %s</p>", html.EscapeString(q))
	}))
	defer target.Close()
	seedProofExchange(t, s, "pg-5", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))
	if out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("pg-5")); err != nil || out.State != db.ProofProven {
		t.Fatalf("fixture proof: %+v %v", out, err)
	}
	retest, conv, _, err := s.m.pg.CreateFindingRetest(t.Context(), findingID, "after the fix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if info := s.retestOracleInfo(findingID); info == nil || info["oracle"] != verify.OracleComputedMarker {
		t.Fatalf("oracle info: %v", info)
	}

	// Before any run, fixed has nothing to stand on.
	if conflict := s.retestVerdictConflict(t.Context(), conv.ID, "fixed"); !strings.Contains(conflict, "run_finding_oracle first") {
		t.Fatalf("fixed without a run: %q", conflict)
	}
	if conflict := s.retestVerdictConflict(t.Context(), conv.ID, "inconclusive"); conflict != "" {
		t.Fatalf("inconclusive without a run: %q", conflict)
	}

	// Still vulnerable: the run reproduces it and only reproduced can be recorded.
	out, err := s.findingProofs().RunRetest(t.Context(), findingID, retest.ID, nil)
	if err != nil || out.State != db.ProofProven || out.Counts != nil {
		t.Fatalf("retest run on a vulnerable target: %+v %v", out, err)
	}
	for _, verdict := range []string{"fixed", "inconclusive"} {
		if conflict := s.retestVerdictConflict(t.Context(), conv.ID, verdict); conflict == "" {
			t.Fatalf("%s was accepted after a run that reproduced the finding", verdict)
		}
	}
	if conflict := s.retestVerdictConflict(t.Context(), conv.ID, "reproduced"); conflict != "" {
		t.Fatalf("reproduced after a run that reproduced: %q", conflict)
	}

	claim, err := s.m.pg.CurrentFindingClaim(findingID)
	if err != nil || claim == nil {
		t.Fatal(err)
	}
	// A fresh recording can stand in for the stored one only when it is the
	// same request: a run against another endpoint that "does not reproduce"
	// would let fixed be recorded for a finding nobody retested.
	elsewhere, _ := proofTarget(t, false)
	seedProofExchange(t, s, "pg-7", elsewhere.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello {{7*7}}</p>"))
	if _, _, err := s.retestClaimOverride(t.Context(), claim.Spec, retestSwaps{Proof: "pg-7"}); err == nil || !strings.Contains(err.Error(), "the claim's request goes to") {
		t.Fatalf("a recording of another host was accepted in place of the claim's request: %v", err)
	}
	if _, _, err := s.retestClaimOverride(t.Context(), claim.Spec, retestSwaps{Proof: "pg-missing"}); err == nil || !strings.Contains(err.Error(), "not a recorded request") {
		t.Fatalf("an unknown traffic ID was accepted: %v", err)
	}
	if _, _, err := s.retestClaimOverride(t.Context(), claim.Spec, retestSwaps{Owner: "pg-5"}); err == nil || !strings.Contains(err.Error(), "no owner_traffic_id") {
		t.Fatalf("a request the claim does not have was replaced: %v", err)
	}
	if override, _, err := s.retestClaimOverride(t.Context(), claim.Spec, retestSwaps{}); err != nil || override != nil {
		t.Fatalf("no replacement should leave the claim as stored: %s %v", override, err)
	}

	// The fix is deployed: the same request, recorded again, against the same
	// target, which no longer evaluates the template.
	vulnerable.Store(false)
	seedProofExchange(t, s, "pg-6", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello {{7*7}}</p>"))
	override, notes, err := s.retestClaimOverride(t.Context(), claim.Spec, retestSwaps{Proof: "pg-6"})
	if err != nil || len(notes) != 0 || !strings.Contains(string(override), "pg-6") {
		t.Fatalf("the same request recorded again was not accepted: %s %v %v", override, notes, err)
	}
	out, err = s.findingProofs().RunRetest(t.Context(), findingID, retest.ID, override)
	if err != nil || out.State != db.ProofRefuted {
		t.Fatalf("retest run on a fixed target: %+v %v", out, err)
	}
	if conflict := s.retestVerdictConflict(t.Context(), conv.ID, "fixed"); conflict != "" {
		t.Fatalf("fixed after a run that did not reproduce: %q", conflict)
	}
	if conflict := s.retestVerdictConflict(t.Context(), conv.ID, "reproduced"); conflict == "" {
		t.Fatal("reproduced was accepted after a run that did not reproduce")
	}

	// None of it touched the finding or its evidence.
	if state, level, _ := proofState(t, s, findingID); state != db.ProofProven || level != verify.LevelReplayed {
		t.Fatalf("the retest changed the finding to %s/%d", state, level)
	}
	if claim, _ := s.m.pg.CurrentFindingClaim(findingID); !strings.Contains(string(claim.Spec), "pg-5") {
		t.Fatalf("the retest changed the stored claim: %s", claim.Spec)
	}
}

// The browser's traffic passes a proxy that lets only the host under
// verification through, whatever the page asks for.
// A page under verification loads its own scripts and images. The task's block
// rules hold for those too; its allow list, which names what may be tested,
// does not stop them.
func TestVisitProxyAppliesTheBlockRules(t *testing.T) {
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer target.Close()
	t.Setenv(repeaterAllowLocalEnv, "1")
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	rules := scopeRules{
		block: []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/account/delete"}},
		allow: []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "/app/"}},
	}
	gate := &visitProxy{host: "localhost", scope: rules.check(nil, false), max: 10}
	front := httptest.NewServer(gate)
	defer front.Close()
	defer gate.closeTunnels()
	proxyURL, _ := url.Parse(front.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	status := func(path string) int {
		t.Helper()
		res, err := client.Get(targetURL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}

	if code := status("/static/app.js"); code != http.StatusOK {
		t.Fatalf("a file of the page outside the allow list was refused: %d", code)
	}
	if code := status("/account/delete?id=7"); code != http.StatusForbidden || hits.Load() != 1 {
		t.Fatalf("a request a block rule names got through: %d, %d hits", code, hits.Load())
	}
	if gate.blocked.Load() != 1 {
		t.Fatalf("the gate counted %d refusals, want 1", gate.blocked.Load())
	}

	// The request a claim names is held to the allow list as well.
	full := rules.check(nil, true)
	if err := full("localhost", targetURL+"/static/app.js"); err == nil {
		t.Fatal("a replay outside the allow list passed the scope check")
	}
	if err := full("localhost", targetURL+"/app/profile"); err != nil {
		t.Fatalf("a replay inside the allow list was refused: %v", err)
	}
	if err := full("localhost", targetURL+"/app/account/delete"); err == nil {
		t.Fatal("a replay a block rule names passed the scope check")
	}

	// Rules that cannot be read put nothing in scope.
	if err := (scopeRules{err: errors.New("store down")}).check(nil, false)("localhost", targetURL+"/"); err == nil {
		t.Fatal("unreadable rules let a request through")
	}
}

func TestVisitProxyAdmitsOnlyTheTarget(t *testing.T) {
	var targetHits, otherHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, "target")
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		_, _ = io.WriteString(w, "other")
	}))
	defer other.Close()

	t.Setenv(repeaterAllowLocalEnv, "1")
	live := atomic.Bool{}
	live.Store(true)
	// Both test servers listen on 127.0.0.1; the gate tells hosts apart by
	// name, so the target is addressed as localhost.
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	gate := &visitProxy{host: "localhost", live: live.Load, max: 3}
	front := httptest.NewServer(gate)
	defer front.Close()
	defer gate.closeTunnels()
	proxyURL, _ := url.Parse(front.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	get := func(rawURL string) (int, string) {
		t.Helper()
		res, err := client.Get(rawURL)
		if err != nil {
			t.Fatalf("GET %s: %v", rawURL, err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}

	if code, body := get(targetURL + "/page"); code != http.StatusOK || body != "target" {
		t.Fatalf("the target was not reachable through the gate: %d %q", code, body)
	}
	if code, _ := get(other.URL + "/collect"); code != http.StatusForbidden || otherHits.Load() != 0 {
		t.Fatalf("a request to another host got through: %d, %d hits", code, otherHits.Load())
	}

	// A tunnel to another host is refused before anything is dialled.
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	otherHost := strings.TrimPrefix(other.URL, "http://")
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", otherHost, otherHost)
	reply := make([]byte, 64)
	n, _ := conn.Read(reply)
	if !strings.Contains(string(reply[:n]), " 403 ") || otherHits.Load() != 0 {
		t.Fatalf("a tunnel to another host: %q, %d hits", reply[:n], otherHits.Load())
	}

	// A paused task stops the visit, and the visit has a request budget.
	live.Store(false)
	if code, _ := get(targetURL + "/paused"); code != http.StatusForbidden {
		t.Fatalf("a request of a paused task got through: %d", code)
	}
	live.Store(true)
	get(targetURL + "/2")
	get(targetURL + "/3")
	if code, _ := get(targetURL + "/4"); code != http.StatusForbidden {
		t.Fatalf("the request budget was not applied: %d", code)
	}
	if targetHits.Load() != 3 {
		t.Fatalf("the target saw %d requests, want 3", targetHits.Load())
	}
	if gate.blocked.Load() != 4 {
		t.Fatalf("the gate counted %d refusals, want 4", gate.blocked.Load())
	}
}

// The identity endpoint of a cloud provider is asked and not tested: its gate
// reads the block rules, the local-address guard and the state of the task,
// and no allow list.
func TestAskedGateReadsTheBlockRulesAndTheTaskButNoAllowList(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")
	ctx := t.Context()
	allowOnly := scopeRules{allow: []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_domain", Pattern: "app.example.com"}}}
	if err := askedGate(allowOnly, nil)(ctx, "sts.amazonaws.com", 443); err != nil {
		t.Fatalf("the allow list was asked about a provider endpoint: %v", err)
	}
	blocked := scopeRules{block: []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_domain", Pattern: "amazonaws.com"}}}
	if err := askedGate(blocked, nil)(ctx, "sts.amazonaws.com", 443); err == nil {
		t.Fatal("a host the operator blocked passed")
	}
	if err := askedGate(blocked, nil)(ctx, "oauth2.googleapis.com", 443); err != nil {
		t.Fatalf("a block rule for another host refused this one: %v", err)
	}
	if err := askedGate(scopeRules{}, func() bool { return false })(ctx, "sts.amazonaws.com", 443); err == nil || !strings.Contains(err.Error(), "paused or stopped") {
		t.Fatalf("a task that may no longer send passed the gate: %v", err)
	}
	if err := askedGate(scopeRules{}, func() bool { return true })(ctx, "login.microsoftonline.com", 443); err != nil {
		t.Fatalf("a running task was refused: %v", err)
	}
	if err := askedGate(scopeRules{}, nil)(ctx, "127.0.0.1", 443); err == nil {
		t.Fatal("a local address passed")
	}
	if err := askedGate(scopeRules{err: errors.New("store down")}, nil)(ctx, "sts.amazonaws.com", 443); err == nil {
		t.Fatal("unreadable rules let a request through")
	}
}

// Cloud checks are off until an operator turns them on through the settings
// API, and a cloud claim sends nothing while they are off or once its task may
// no longer send.
func TestCloudCredentialChecksFollowTheSettingAndTheTask(t *testing.T) {
	s, taskID, _, request := proofServer(t)
	t.Cleanup(func() { _ = s.m.pg.SetBool(db.SettingAllowCloudCredentialChecks, false) })
	if err := s.m.pg.SetBool(db.SettingAllowCloudCredentialChecks, false); err != nil {
		t.Fatal(err)
	}
	shown := func() bool {
		t.Helper()
		res := request("GET", "/api/settings", "")
		if res.Code != http.StatusOK {
			t.Fatalf("settings: %d %s", res.Code, res.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		on, ok := out[db.SettingAllowCloudCredentialChecks].(bool)
		if !ok {
			t.Fatalf("the settings do not show %s: %s", db.SettingAllowCloudCredentialChecks, res.Body.String())
		}
		return on
	}
	if shown() {
		t.Fatal("cloud checks are shown as on before anyone turned them on")
	}

	claim := json.RawMessage(`{"class":"exposed_cloud_credentials","oracle":"cloud_api_assert","provider":"aws","credential":{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}}`)
	v := s.findingProofs()
	if got := v.execute(t.Context(), taskID, claim, nil); got.Verdict != verify.Unverifiable || got.Reason != verify.ReasonCloudNotEnabled {
		t.Fatalf("a cloud claim with checks off: %s/%s (%s)", got.Verdict, got.Reason, got.Detail)
	}

	if res := request("PUT", "/api/settings", `{"allow_cloud_credential_checks":true}`); res.Code != http.StatusOK {
		t.Fatalf("turning cloud checks on: %d %s", res.Code, res.Body.String())
	}
	if !shown() || !s.m.pg.AllowCloudCredentialChecks() {
		t.Fatal("cloud checks are not on after the operator turned them on")
	}
	// On, but the task was paused or stopped: the gate refuses before a
	// connection is opened, so nothing reaches the provider from this test.
	got := v.execute(t.Context(), taskID, claim, func() bool { return false })
	if got.Verdict != verify.Unverifiable || got.Reason != verify.ReasonOutOfScope || !strings.Contains(got.Detail, "paused or stopped") {
		t.Fatalf("a cloud claim of a stopped task: %s/%s (%s)", got.Verdict, got.Reason, got.Detail)
	}
	if len(got.Trials) != 1 || got.Trials[0].Outcome != verify.TrialError {
		t.Fatalf("trials of a stopped task: %+v", got.Trials)
	}

	if res := request("PUT", "/api/settings", `{"allow_cloud_credential_checks":false}`); res.Code != http.StatusOK {
		t.Fatalf("turning cloud checks off: %d %s", res.Code, res.Body.String())
	}
	if shown() {
		t.Fatal("cloud checks are still on after the operator turned them off")
	}
	// Another setting in the same request leaves it as it is.
	if res := request("PUT", "/api/settings", `{"finding_proof_mode":"annotate"}`); res.Code != http.StatusOK || shown() {
		t.Fatalf("an unrelated change touched cloud checks: %d", res.Code)
	}
}

// With capture on, a connection of the verifier normally leaves through the
// recording proxy, which answers TLS with its own certificate. A cloud check
// must see the provider's certificate and must not be recorded with the secret
// in it, so its connections go around the proxy.
func TestCloudChecksGoAroundTheRecordingProxy(t *testing.T) {
	s, taskID, _, _ := proofServer(t)
	startRecordingProxy(t, s)
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer provider.Close()
	address := strings.TrimPrefix(provider.URL, "https://")
	v := s.findingProofs()
	seen := func(dial func(context.Context, string) (net.Conn, error)) *x509.Certificate {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		conn, err := dial(ctx, address)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		// Which certificate is shown is the question; its validity is the
		// oracle's to check, against the system's roots.
		client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "sts.amazonaws.com"})
		defer client.Close()
		if err := client.HandshakeContext(ctx); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		return client.ConnectionState().PeerCertificates[0]
	}
	if leaf := seen(v.cloudDialer(taskID)); !leaf.Equal(provider.Certificate()) {
		t.Fatalf("a cloud check was shown a certificate that is not the endpoint's: subject %s, issuer %s", leaf.Subject, leaf.Issuer)
	}
	// The premise: the other direct oracles do pass the proxy while capture is
	// on, and it answers in the endpoint's place.
	if leaf := seen(v.dialer(taskID, s.verifierProxy)); leaf.Equal(provider.Certificate()) {
		t.Fatal("the recording proxy no longer answers TLS itself; this test proves nothing")
	}
}
