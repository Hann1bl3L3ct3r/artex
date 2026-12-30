package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
)

// proofServer is the evidence fixture with a live service context and a local
// target allowed, which the verifier needs to send anything in a test.
func proofServer(t *testing.T) (s *Server, taskID, findingID int64, request func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	t.Setenv(repeaterAllowLocalEnv, "1")
	s, recorded, request := trafficEvidenceServer(t)
	s.ctx = t.Context()
	f, err := s.m.pg.GetFinding(recorded.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("fixture finding: %+v %v", f, err)
	}
	return s, *f.TaskID, recorded.FindingID, request
}

var proofProduct = regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)

// proofTarget answers /render?q=... the way a template engine would when
// evaluate is set, and by echoing the text when it is not.
func proofTarget(t *testing.T, evaluate bool) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	hits := &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		q := r.URL.Query().Get("q")
		if evaluate {
			q = proofProduct.ReplaceAllStringFunc(q, func(m string) string {
				parts := proofProduct.FindStringSubmatch(m)
				a, _ := strconv.Atoi(parts[1])
				b, _ := strconv.Atoi(parts[2])
				return strconv.Itoa(a * b)
			})
		}
		fmt.Fprintf(w, "<p>Hello %s</p>", html.EscapeString(q))
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

const proofRequestTarget = "/render?q=%7B%7B7*7%7D%7D"

// seedProofExchange stores one exchange the way the recording proxy does.
func seedProofExchange(t *testing.T, s *Server, id, base, respHead string, respBody []byte) {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,?,'GET','/render',?,200,'text/html',0,?,'')`,
		id, u.Hostname(), base+proofRequestTarget, len(respBody)); err != nil {
		t.Fatal(err)
	}
	reqHead := "GET " + proofRequestTarget + " HTTP/1.1\nHost: " + u.Host + "\nUser-Agent: fixture\n"
	if _, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, respHead, []byte{}, respBody); err != nil {
		t.Fatal(err)
	}
}

func markerClaim(trafficID string) db.FindingClaimInput {
	spec := fmt.Sprintf(`{"class":"ssti","oracle":"computed_marker","proof_traffic_id":%q,"inject":{"find":"%%7B%%7B7*7%%7D%%7D","template":"%%7B%%7B${A}*${B}%%7D%%7D"}}`, trafficID)
	return db.FindingClaimInput{Class: "ssti", Oracle: verify.OracleComputedMarker, Spec: json.RawMessage(spec), Origin: db.ProofOriginSubmitProof}
}

func proofState(t *testing.T, s *Server, findingID int64) (string, int, string) {
	t.Helper()
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v", err)
	}
	return f.ProofState, f.ProofLevel, f.ProofReason
}

func TestFindingProofProvenEndToEnd(t *testing.T) {
	s, taskID, findingID, request := proofServer(t)
	target, hits := proofTarget(t, true)
	seedProofExchange(t, s, "px-1", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))

	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-1"))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofProven || out.Level != verify.LevelReplayed || out.Reason != verify.ReasonMarkerComputed || out.Pending {
		t.Fatalf("outcome: %+v", out)
	}
	if out.AttemptsLeft == nil || *out.AttemptsLeft != agent.MaxFindingClaims-1 || out.Oracle != verify.OracleComputedMarker {
		t.Fatalf("outcome bookkeeping: %+v", out)
	}
	if state, level, reason := proofState(t, s, findingID); state != db.ProofProven || level != verify.LevelReplayed || reason != verify.ReasonMarkerComputed {
		t.Fatalf("finding is %s/%d/%q", state, level, reason)
	}
	if hits.Load() == 0 {
		t.Fatal("proven without a request reaching the target")
	}

	// The exchanges the verdict rests on are evidence of the finding now, with
	// bodies, and do not depend on the traffic store any more.
	bound, err := s.m.pg.GetFindingTraffic(t.Context(), findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bound.Bindings) != int(hits.Load()) {
		t.Fatalf("%d exchanges bound, %d sent", len(bound.Bindings), hits.Load())
	}
	for _, b := range bound.Bindings {
		if b.Role != "verification" || !strings.HasPrefix(b.Snapshot.SourceTrafficID, "verify-") || b.Snapshot.Status != 200 ||
			!strings.HasPrefix(b.Snapshot.ReqHead, "GET /render?q=") || b.Snapshot.RespLen == 0 {
			t.Fatalf("binding: %+v", b)
		}
		if strings.Contains(b.Snapshot.URL, "7*7") {
			t.Fatalf("the verifier replayed the agent's own numbers: %s", b.Snapshot.URL)
		}
	}

	// The console reads the same record.
	res := request("GET", "/api/exploration/findings/"+i64s(findingID)+"/proof", "")
	var dto findingProofDTO
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &dto) != nil {
		t.Fatalf("proof API: %d %s", res.Code, res.Body.String())
	}
	if dto.State != db.ProofProven || dto.Mode != findingProofAnnotate || dto.Claim == nil || dto.Claim.Oracle != verify.OracleComputedMarker ||
		dto.ClaimsUsed != 1 || dto.Running || len(dto.Verifications) != 1 {
		t.Fatalf("proof DTO: %s", res.Body.String())
	}
	var trials []verify.Trial
	if err := json.Unmarshal(dto.Verifications[0].Trials, &trials); err != nil || len(trials) == 0 || trials[0].Outcome != verify.TrialPass {
		t.Fatalf("trials: %s (%v)", dto.Verifications[0].Trials, err)
	}
	detail := request("GET", "/api/exploration/findings/"+i64s(findingID), "")
	if detail.Code != 200 || !strings.Contains(detail.Body.String(), `"proof_state":"proven"`) {
		t.Fatalf("finding detail lacks the proof state: %d %s", detail.Code, detail.Body.String())
	}

	// A proven finding takes no further claim.
	if _, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-1")); err == nil || !strings.Contains(err.Error(), "already proven") {
		t.Fatalf("second claim on a proven finding: %v", err)
	}
}

func TestFindingProofRefutedAndOperatorRerun(t *testing.T) {
	s, taskID, findingID, request := proofServer(t)
	// The target echoes the payload. The recorded "49" came from somewhere
	// else on the page; with fresh numbers there is no product to find.
	target, hits := proofTarget(t, false)
	seedProofExchange(t, s, "px-2", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))

	out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-2"))
	if err != nil {
		t.Fatal(err)
	}
	if out.State != db.ProofRefuted || out.Reason != verify.ReasonMarkerAbsent {
		t.Fatalf("outcome: %+v", out)
	}
	if bound, err := s.m.pg.GetFindingTraffic(t.Context(), findingID); err != nil || len(bound.Bindings) != 0 {
		t.Fatalf("a refuted run bound evidence: %+v %v", bound, err)
	}

	// The operator asks for another run from the finding page.
	before := hits.Load()
	res := request("POST", "/api/exploration/findings/"+i64s(findingID)+"/proof/verify", "{}")
	if res.Code != http.StatusAccepted {
		t.Fatalf("verify now: %d %s", res.Code, res.Body.String())
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		dto, err := s.findingProof(findingID)
		if err != nil {
			t.Fatal(err)
		}
		if !dto.Running && len(dto.Verifications) == 2 {
			if dto.Verifications[0].Origin != db.ProofOriginManual || dto.Verifications[0].Verdict != db.ProofRefuted || dto.State != db.ProofRefuted {
				t.Fatalf("re-run: %+v, state %s", dto.Verifications[0], dto.State)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the re-run did not finish: %+v", dto)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if hits.Load() == before {
		t.Fatal("the re-run sent nothing")
	}

	// With verification switched off the operator gets a refusal, not a run.
	if res := request("PUT", "/api/settings", `{"finding_proof_mode":"enforce"}`); res.Code != 400 {
		t.Fatalf("a mode that is not built was accepted: %d", res.Code)
	}
	if res := request("PUT", "/api/settings", `{"finding_proof_mode":"off"}`); res.Code != 200 {
		t.Fatalf("switch off: %d %s", res.Code, res.Body.String())
	}
	t.Cleanup(func() { _ = s.m.pg.SetSetting(settingFindingProofMode, findingProofAnnotate) })
	if s.findingProofs().Enabled() {
		t.Fatal("the verifier still reports itself enabled")
	}
	if res := request("POST", "/api/exploration/findings/"+i64s(findingID)+"/proof/verify", "{}"); res.Code != http.StatusConflict {
		t.Fatalf("verify while off: %d", res.Code)
	}
}

func TestFindingProofStaysInScope(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	target, hits := proofTarget(t, true)
	seedProofExchange(t, s, "px-3", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))

	t.Run("a task allow list that does not cover the host stops the replay", func(t *testing.T) {
		rule, err := s.m.assets.CreateTaskInterceptRule(taskID, "allow", "exact_domain", "app.example.com", "fixture", true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule.ID) })
		out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-3"))
		if err != nil {
			t.Fatal(err)
		}
		if out.State != db.ProofUnverifiable || out.Reason != verify.ReasonOutOfScope || hits.Load() != 0 {
			t.Fatalf("outcome %+v, %d requests reached the target", out, hits.Load())
		}
		_, _ = s.m.pg.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, rule.ID)
	})

	t.Run("a local address is refused unless the operator allowed local targets", func(t *testing.T) {
		t.Setenv(repeaterAllowLocalEnv, "")
		out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-3"))
		if err != nil {
			t.Fatal(err)
		}
		if out.State != db.ProofUnverifiable || out.Reason != verify.ReasonOutOfScope || hits.Load() != 0 {
			t.Fatalf("outcome %+v, %d requests reached the target", out, hits.Load())
		}
	})

	t.Run("the claim limit holds and the last state stays", func(t *testing.T) {
		out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, markerClaim("px-3"))
		if err != nil {
			t.Fatal(err)
		}
		if out.State != db.ProofProven || out.AttemptsLeft == nil || *out.AttemptsLeft != 0 {
			t.Fatalf("third claim: %+v", out)
		}
	})
}

func TestFindingProofClaimLimitAndOwnership(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	missing := markerClaim("no-such-exchange")
	for i := range agent.MaxFindingClaims {
		out, err := s.findingProofs().Submit(t.Context(), taskID, findingID, missing)
		if err != nil {
			t.Fatalf("claim %d: %v", i+1, err)
		}
		if out.State != db.ProofUnverifiable || out.Reason != verify.ReasonExchangeNotFound {
			t.Fatalf("claim %d: %+v", i+1, out)
		}
	}
	if _, err := s.findingProofs().Submit(t.Context(), taskID, findingID, missing); err == nil || !strings.Contains(err.Error(), "accepts no more") {
		t.Fatalf("a claim past the limit was accepted: %v", err)
	}
	if _, err := s.findingProofs().Submit(t.Context(), taskID+1, findingID, missing); err == nil || !strings.Contains(err.Error(), "not a finding of this task") {
		t.Fatalf("a claim from another task was accepted: %v", err)
	}

	// A claim the parser rejects is stored and answered, never dropped.
	other, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: taskID, ExplorationID: mustExploration(t, s, taskID), Worker: "test",
		VulnClass: "TEST", Summary: "second finding", Name: "Malformed claim", Severity: "low",
		Claim: &db.FindingClaimInput{Spec: json.RawMessage(`{"class":"ssti","oracle":"computed_marker","payload":"x"}`)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if other.VerificationID == 0 {
		t.Fatal("a finding recorded with a claim got no verification job")
	}
	if state, _, _ := proofState(t, s, other.FindingID); state != db.ProofCandidate {
		t.Fatalf("before the run the finding is %s", state)
	}
	out := s.findingProofs().Verify(t.Context(), other.VerificationID)
	if out.State != db.ProofUnverifiable || out.Reason != verify.ReasonInvalidClaim || !strings.Contains(out.Detail, "payload") {
		t.Fatalf("malformed claim: %+v", out)
	}
	if state, _, reason := proofState(t, s, other.FindingID); state != db.ProofUnverifiable || reason != verify.ReasonInvalidClaim {
		t.Fatalf("finding is %s/%q", state, reason)
	}
}

func mustExploration(t *testing.T, s *Server, taskID int64) int64 {
	t.Helper()
	task, ok := s.m.Task(i64s(taskID))
	if !ok {
		t.Fatalf("task %d is not loaded", taskID)
	}
	return task.ExpID
}

func TestRecoveredVerificationOfPausedTaskSendsNothing(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	target, hits := proofTarget(t, true)
	seedProofExchange(t, s, "px-4", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))
	_, verificationID, err := s.m.pg.AddFindingClaim(t.Context(), findingID, markerClaim("px-4"))
	if err != nil {
		t.Fatal(err)
	}
	// The process stops with the job queued; the operator pauses the task
	// before the next start.
	if err := s.m.SetTaskPaused(i64s(taskID), true); err != nil {
		t.Fatal(err)
	}
	s.findingProofs().drain(t.Context())
	job, _, err := s.m.pg.GetFindingVerification(verificationID)
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != db.VerificationFailed || job.Reason != reasonTaskNotRunning || hits.Load() != 0 {
		t.Fatalf("job %+v, %d requests reached the target", job, hits.Load())
	}
	if state, _, reason := proofState(t, s, findingID); state != db.ProofUnverifiable || reason != reasonTaskNotRunning {
		t.Fatalf("finding is %s/%q", state, reason)
	}

	// An operator's own re-run is their decision and does go out.
	manual, err := s.m.pg.QueueFindingVerification(t.Context(), findingID, db.ProofOriginManual)
	if err != nil {
		t.Fatal(err)
	}
	s.findingProofs().drain(t.Context())
	if job, _, err = s.m.pg.GetFindingVerification(manual); err != nil || job.Verdict != db.ProofProven || hits.Load() == 0 {
		t.Fatalf("manual run: %+v %v, %d requests", job, err, hits.Load())
	}
}

// Pausing a task is the operator's way to stop traffic to the target. A
// verification an agent started must stop with it, not finish its trials.
func TestVerificationStopsWhenItsTaskIsPaused(t *testing.T) {
	s, taskID, findingID, _ := proofServer(t)
	if !s.findingProofs().taskMayRun(taskID) {
		t.Fatal("the fixture task must count as running, or this test proves nothing")
	}
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			if err := s.m.SetTaskPaused(i64s(taskID), true); err != nil {
				t.Errorf("pause: %v", err)
			}
		}
		q := proofProduct.ReplaceAllStringFunc(r.URL.Query().Get("q"), func(m string) string {
			parts := proofProduct.FindStringSubmatch(m)
			a, _ := strconv.Atoi(parts[1])
			b, _ := strconv.Atoi(parts[2])
			return strconv.Itoa(a * b)
		})
		fmt.Fprintf(w, "<p>Hello %s</p>", html.EscapeString(q))
	}))
	t.Cleanup(target.Close)
	seedProofExchange(t, s, "px-halt", target.URL, "HTTP 200\nContent-Type: text/html\n", []byte("<p>Hello 49</p>"))
	_, verificationID, err := s.m.pg.AddFindingClaim(t.Context(), findingID, markerClaim("px-halt"))
	if err != nil {
		t.Fatal(err)
	}
	s.findingProofs().run(verificationID, false)

	job, _, err := s.m.pg.GetFindingVerification(verificationID)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("%d requests reached the target; only the one in flight when the task was paused may", hits.Load())
	}
	if job.Status != db.VerificationCompleted || job.Verdict != db.ProofUnverifiable || job.Reason != reasonTaskNotRunning {
		t.Fatalf("job %+v", job)
	}
	// The steps taken before the pause stay on the job.
	var trials []verify.Trial
	if err := json.Unmarshal(job.Trials, &trials); err != nil || len(trials) != 2 || trials[0].Status != 200 || !strings.Contains(trials[1].Note, "not sent") {
		t.Fatalf("trials %s %v", job.Trials, err)
	}
	if state, level, reason := proofState(t, s, findingID); state != db.ProofUnverifiable || level != 0 || reason != reasonTaskNotRunning {
		t.Fatalf("finding is %s/%d/%q", state, level, reason)
	}
	if bound, err := s.m.pg.GetFindingTraffic(t.Context(), findingID); err != nil || len(bound.Bindings) != 0 {
		t.Fatalf("a run that proved nothing bound evidence: %+v %v", bound, err)
	}

	// An operator's own re-run on the paused task goes out and is not cut short.
	manual, err := s.m.pg.QueueFindingVerification(t.Context(), findingID, db.ProofOriginManual)
	if err != nil {
		t.Fatal(err)
	}
	s.findingProofs().run(manual, false)
	if job, _, err = s.m.pg.GetFindingVerification(manual); err != nil || job.Verdict != db.ProofProven {
		t.Fatalf("manual run: %+v %v", job, err)
	}
}

func TestRecordedResponseIsDecodedForTheVerifier(t *testing.T) {
	s, _, _, _ := proofServer(t)
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
	_ = zw.Close()
	seedProofExchange(t, s, "enc-gzip", "http://app.example.com", "HTTP 200\nContent-Encoding: gzip\nContent-Type: text/plain\n", zipped.Bytes())
	seedProofExchange(t, s, "enc-br", "http://app.example.com", "HTTP 200\nContent-Encoding: br\n", []byte{0x1b, 0x03, 0x00})
	seedProofExchange(t, s, "enc-bad", "http://app.example.com", "HTTP 200\nContent-Encoding: gzip\n", []byte("not gzip"))
	x := trafficExchanges{store: s.m.traffic}

	rec, err := x.Recorded(t.Context(), "enc-gzip")
	if err != nil || string(rec.RespBody) != "root:x:0:0:root:/root:/bin/bash\n" || rec.RespEncoding != "" || rec.Status != 200 {
		t.Fatalf("gzip: %q %q %v", rec.RespBody, rec.RespEncoding, err)
	}
	if !strings.HasPrefix(rec.ReqHead, "GET "+proofRequestTarget) || rec.URL != "http://app.example.com"+proofRequestTarget {
		t.Fatalf("request: %q %q", rec.ReqHead, rec.URL)
	}
	for _, id := range []string{"enc-br", "enc-bad"} {
		if rec, err = x.Recorded(t.Context(), id); err != nil || rec.RespEncoding == "" {
			t.Fatalf("%s: a body that was not decoded must say so: %q %v", id, rec.RespEncoding, err)
		}
	}
	if _, err = x.Recorded(t.Context(), "absent"); err != verify.ErrExchangeNotFound {
		t.Fatalf("unknown ID: %v", err)
	}
}

func TestFindingProofToolUpgradeKeepsCustomization(t *testing.T) {
	s, _, _, _ := proofServer(t)
	pg := s.m.pg
	old, err := pg.GetTool("report_finding")
	if err != nil || old == nil {
		t.Fatal("missing tool", err)
	}
	if !bytes.Contains(old.Schema, []byte(`"claim"`)) {
		t.Fatalf("a fresh database seeds report_finding without the claim parameter: %s", old.Schema)
	}
	proof, err := pg.GetTool("submit_proof")
	if err != nil || proof == nil || !proof.Enabled || len(proof.Agents) == 0 {
		t.Fatalf("submit_proof is not seeded and bound: %+v %v", proof, err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
	})
	custom := json.RawMessage(`{"type":"object","properties":{"evidence":{"type":"string","description":"user evidence instructions"}},"required":["evidence"]}`)
	if err := pg.UpdateTool("report_finding", "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting("finding_proof_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedFindingProofTools()
	got, err := pg.GetTool("report_finding")
	if err != nil || got == nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(got.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["claim"]) == 0 || !bytes.Contains(schema.Properties["evidence"], []byte("user evidence instructions")) ||
		len(schema.Required) != 1 || got.Description != "user description" || got.Enabled || len(got.Agents) != 1 {
		t.Fatalf("upgrade changed more than the new property: %+v", got)
	}
	// It runs once: an operator who removes the parameter afterwards keeps it removed.
	if err := pg.UpdateTool("report_finding", "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	s.seedFindingProofTools()
	if got, _ = pg.GetTool("report_finding"); bytes.Contains(got.Schema, []byte(`"claim"`)) {
		t.Fatal("the upgrade ran a second time")
	}
}

// The pacing is what keeps a burst of verifications from hammering a target.
func TestVerifierRequestsArePacedPerTask(t *testing.T) {
	v := &findingVerifier{next: map[int64]time.Time{}}
	start := time.Now()
	for range 3 {
		if err := v.pace(context.Background(), 7); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 2*verifyRequestGap-50*time.Millisecond {
		t.Fatalf("three requests of one task left within %s", elapsed)
	}
	start = time.Now()
	if err := v.pace(context.Background(), 8); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > verifyRequestGap/2 {
		t.Fatalf("another task waited %s for the first one", elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = v.pace(context.Background(), 9)
	if err := v.pace(ctx, 9); err == nil {
		t.Fatal("a cancelled verification kept waiting for its slot")
	}
}
