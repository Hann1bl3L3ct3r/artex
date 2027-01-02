package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

func TestProofEstablished(t *testing.T) {
	cases := []struct {
		name     string
		state    string
		level    int
		required int
		status   string
		want     bool
	}{
		{"proven at the required level", ProofProven, 2, 2, "pending", true},
		{"proven above the required level", ProofProven, 3, 2, "", true},
		{"proven below the required level", ProofProven, 2, 3, "", false},
		{"refuted", ProofRefuted, 0, 2, "", false},
		{"candidate", ProofCandidate, 0, 2, "", false},
		{"unverifiable", ProofUnverifiable, 0, 2, "", false},
		{"asserted", ProofAsserted, 0, 2, "", false},
		{"refuted but confirmed by the operator", ProofRefuted, 0, 2, "confirmed", true},
		{"asserted but risk accepted", ProofAsserted, 0, 2, "risk_accepted", true},
		{"asserted but resolved", ProofAsserted, 0, 2, "resolved", true},
		// A retest verdict from an agent writes "fixed"; it accepts nothing.
		{"refuted and marked fixed", ProofRefuted, 0, 2, "fixed", false},
		{"proven but dismissed as a false positive", ProofProven, 2, 2, "false_positive", false},
		{"proven but ignored", ProofProven, 2, 2, "ignored", false},
		{"proven but a duplicate", ProofProven, 2, 2, "duplicate", false},
	}
	for _, tc := range cases {
		if got := ProofEstablished(tc.state, tc.level, tc.required, tc.status); got != tc.want {
			t.Errorf("%s: established=%v, want %v", tc.name, got, tc.want)
		}
	}

	enforce := TaskProofOptions{Mode: ProofModeEnforce}
	oob := TaskProofOptions{Mode: ProofModeEnforce, RequireOOB: true}
	if enforce.RequiredLevel("critical", true) != ProofLevelReplayed {
		t.Error("without the option a critical finding needs more than a replay")
	}
	if oob.RequiredLevel("critical", true) != ProofLevelOutOfBand {
		t.Error("with the option a critical finding in a callback class does not need a callback")
	}
	if oob.RequiredLevel("high", true) != ProofLevelReplayed || oob.RequiredLevel("critical", false) != ProofLevelReplayed {
		t.Error("the out-of-band requirement reaches beyond critical findings in callback classes")
	}

	annotate := TaskProofOptions{Mode: ProofModeAnnotate}
	if annotate.Enforce() || annotate.Gate(ProofRefuted, 0, "high", "", false) != "" {
		t.Error("annotate mode gates a finding")
	}
	for state, want := range map[string]string{
		ProofProven: ProofGateEstablished, ProofRefuted: ProofGateRefuted, ProofCandidate: ProofGateUnverified,
		ProofUnverifiable: ProofGateUnverified, ProofAsserted: ProofGateUnverified,
	} {
		if got := enforce.Gate(state, 2, "high", "", false); got != want {
			t.Errorf("gate of a %s finding: %q, want %q", state, got, want)
		}
	}
	if got := oob.Gate(ProofProven, 2, "critical", "", true); got != ProofGateUnverified {
		t.Errorf("a replayed critical finding under the out-of-band option: %q", got)
	}
}

func setProofMode(t *testing.T, d *DB, mode string) {
	t.Helper()
	old, had, err := d.GetSetting(SettingFindingProofMode)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(SettingFindingProofMode, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(SettingFindingProofMode, old)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingProofMode)
		}
	})
}

func proofTask(t *testing.T, d *DB, mode string) *Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("proof policy", "fixture", TaskCreateOptions{ProofMode: mode})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// A task takes the global mode at the moment it is created and keeps it.
func TestTaskProofPolicyIsFixedAtCreation(t *testing.T) {
	d, _ := proofDB(t)
	setProofMode(t, d, ProofModeEnforce)
	if d.GlobalProofMode() != ProofModeEnforce {
		t.Fatalf("global mode: %s", d.GlobalProofMode())
	}
	enforcing := proofTask(t, d, "")
	if o, err := d.TaskProofOptions(enforcing.ID); err != nil || !o.Enforce() || o.ReplayDelete || o.RequireOOB {
		t.Fatalf("a task created under enforce: %+v %v", o, err)
	}

	setProofMode(t, d, ProofModeAnnotate)
	if o, _ := d.TaskProofOptions(enforcing.ID); !o.Enforce() {
		t.Fatal("switching the setting changed a task that already existed")
	}
	if o, _ := d.TaskProofOptions(proofTask(t, d, "").ID); o.Enforce() {
		t.Fatal("a task created under annotate enforces")
	}
	// The request can choose for one task, whatever the setting says.
	if o, _ := d.TaskProofOptions(proofTask(t, d, ProofModeEnforce).ID); !o.Enforce() {
		t.Fatal("a task created with proof_mode=enforce does not enforce")
	}
	if _, err := d.CreateTaskWithOptions("bad", "fixture", TaskCreateOptions{ProofMode: "off"}); err == nil {
		t.Fatal("a task was created with a mode a task cannot have")
	}

	// A task without a stored policy, as after an upgrade, enforces nothing.
	if _, err := d.Exec(`DELETE FROM task_proof_options WHERE task_id=$1`, enforcing.ID); err != nil {
		t.Fatal(err)
	}
	if o, err := d.TaskProofOptions(enforcing.ID); err != nil || o.Mode != ProofModeAnnotate {
		t.Fatalf("a task without a policy: %+v %v", o, err)
	}

	want := TaskProofOptions{Mode: ProofModeEnforce, ReplayDelete: true, RequireOOB: true}
	if err := d.SetTaskProofOptions(enforcing.ID, want); err != nil {
		t.Fatal(err)
	}
	if o, _ := d.TaskProofOptions(enforcing.ID); o != want {
		t.Fatalf("stored policy: %+v", o)
	}
	all, err := d.EnforcingTaskOptions()
	if err != nil || all[enforcing.ID] != want {
		t.Fatalf("enforcing tasks: %+v %v", all[enforcing.ID], err)
	}
	if err := d.SetTaskProofOptions(enforcing.ID, TaskProofOptions{Mode: "off"}); err == nil {
		t.Fatal("a task policy accepted the mode off")
	}
	if err := d.SetTaskProofOptions(1<<60, want); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("a policy for a task that does not exist: %v", err)
	}

	setProofMode(t, d, ProofModeOff)
	if d.GlobalProofMode() != ProofModeOff {
		t.Fatalf("global mode: %s", d.GlobalProofMode())
	}
	var none *DB
	if none.GlobalProofMode() != ProofModeOff {
		t.Fatal("without a database verification is not off")
	}
}

func verdictFor(t *testing.T, d *DB, verificationID int64, verdict string, level int) {
	t.Helper()
	if ok, err := d.StartFindingVerification(verificationID); err != nil || !ok {
		t.Fatalf("start: %v %v", ok, err)
	}
	if _, err := d.FinishFindingVerification(t.Context(), verificationID, FindingVerificationResult{Verdict: verdict, Level: level}); err != nil {
		t.Fatal(err)
	}
}

func TestReportHoldWaitsForAVerdictOrTheOperator(t *testing.T) {
	d, fid := proofDB(t)
	// A finding without a claim has no verdict to wait for.
	if held, err := d.HoldFindingReport(fid, ReportHeldToolCall); err != nil || held {
		t.Fatalf("an asserted finding was held: %v %v", held, err)
	}
	_, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := d.HoldFindingReport(fid, ReportHeldToolCall); err != nil || !held {
		t.Fatalf("a candidate was not held: %v %v", held, err)
	}
	if kinds, _ := d.ReleaseFindingReport(fid); kinds != 0 {
		t.Fatal("a candidate's report was released")
	}
	// The other kind of trigger arrives later and waits as well.
	if held, err := d.HoldFindingReport(fid, ReportHeldFinding); err != nil || !held {
		t.Fatalf("the second trigger kind was not held: %v %v", held, err)
	}
	verdictFor(t, d, vid, ProofRefuted, 0)
	if kinds, _ := d.ReleaseFindingReport(fid); kinds != 0 {
		t.Fatal("a refuted finding's report was released")
	}
	if ids, err := d.HeldReportFindings(0); err != nil || len(ids) != 0 {
		t.Fatalf("held reports of no task: %v %v", ids, err)
	}

	// The operator's acceptance releases it, once.
	if _, err := d.SetFindingStatus(fid, "confirmed"); err != nil {
		t.Fatal(err)
	}
	if kinds, err := d.ReleaseFindingReport(fid); err != nil || kinds != ReportHeldToolCall|ReportHeldFinding {
		t.Fatalf("an accepted finding's report was not released for both trigger kinds: %v %v", kinds, err)
	}
	if kinds, _ := d.ReleaseFindingReport(fid); kinds != 0 {
		t.Fatal("the report was released twice")
	}
	// Accepted, it is not held again.
	if held, _ := d.HoldFindingReport(fid, ReportHeldToolCall); held {
		t.Fatal("an accepted finding was held")
	}
}

func TestReportHoldEndsWithAProvenVerdict(t *testing.T) {
	d, fid := proofDB(t)
	_, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	if held, _ := d.HoldFindingReport(fid, ReportHeldToolCall); !held {
		t.Fatal("a candidate was not held")
	}
	verdictFor(t, d, vid, ProofProven, 2)
	if kinds, err := d.ReleaseFindingReport(fid); err != nil || kinds != ReportHeldToolCall {
		t.Fatalf("a proven finding's report was not released for the kind that was held: %v %v", kinds, err)
	}
	if held, _ := d.HoldFindingReport(fid, ReportHeldToolCall); held {
		t.Fatal("a proven finding was held")
	}
}

type storedEvent struct {
	held, fannedOut bool
	snap            notify.Snapshot
}

func findingCreatedEvent(t *testing.T, d *DB, findingID int64) storedEvent {
	t.Helper()
	var e storedEvent
	var raw string
	err := d.QueryRow(`SELECT held, fanned_out, snapshot::text FROM notification_events WHERE finding_id=$1 AND kind=$2`,
		findingID, notify.EventFindingCreated).Scan(&e.held, &e.fannedOut, &raw)
	if err != nil {
		t.Fatalf("finding_created event of finding %d: %v", findingID, err)
	}
	if err := json.Unmarshal([]byte(raw), &e.snap); err != nil {
		t.Fatal(err)
	}
	return e
}

// In an enforcing task a finding with a claim is announced with its verdict,
// not before it; one without a claim is announced at once, as not verified.
func TestEnforcedFindingIsAnnouncedWithItsVerdict(t *testing.T) {
	d, _ := proofDB(t)
	task := proofTask(t, d, ProofModeEnforce)
	store := d.Exploration(task.ExplorationID)
	record := func(summary string, claim *FindingClaimInput, enforced bool) *RecordedFinding {
		t.Helper()
		rec, err := store.RecordFinding(t.Context(), RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "ssti", Name: summary, Severity: "high",
			Summary: summary, Worker: "fixture", Claim: claim, ProofEnforced: enforced,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, rec.FindingID) })
		return rec
	}

	claimed := record("with a claim", &testClaim, true)
	if e := findingCreatedEvent(t, d, claimed.FindingID); !e.held || e.fannedOut {
		t.Fatalf("the announcement of a candidate is not waiting: %+v", e)
	}
	if _, _, err := d.FanOutPendingEvents(t.Context(), 100); err != nil {
		t.Fatal(err)
	}
	if e := findingCreatedEvent(t, d, claimed.FindingID); e.fannedOut {
		t.Fatal("a held event was fanned out")
	}
	verdictFor(t, d, claimed.VerificationID, ProofProven, 2)
	if released, err := d.ReleaseFindingNotification(t.Context(), claimed.FindingID, ProofProven, 2); err != nil || !released {
		t.Fatalf("release: %v %v", released, err)
	}
	e := findingCreatedEvent(t, d, claimed.FindingID)
	if e.held || e.snap.ProofState != ProofProven || e.snap.ProofLevel != 2 || e.snap.Summary != "with a claim" {
		t.Fatalf("released event: %+v", e)
	}
	if released, _ := d.ReleaseFindingNotification(t.Context(), claimed.FindingID, ProofProven, 2); released {
		t.Fatal("the announcement was released twice")
	}

	bare := record("without a claim", nil, true)
	if e := findingCreatedEvent(t, d, bare.FindingID); e.held || e.snap.ProofState != ProofAsserted {
		t.Fatalf("a finding without a claim: %+v", e)
	}

	// Outside enforcement nothing waits and the event says nothing of proof.
	free := record("annotate", &testClaim, false)
	if e := findingCreatedEvent(t, d, free.FindingID); e.held || e.snap.ProofState != "" {
		t.Fatalf("a finding of a task that gates nothing: %+v", e)
	}

	// Dropping enforcement lets everything of the task go.
	waiting := record("still waiting", &testClaim, true)
	if n, err := d.ReleaseTaskNotifications(t.Context(), task.ID); err != nil || n != 1 {
		t.Fatalf("release of the task's announcements: %d %v", n, err)
	}
	if e := findingCreatedEvent(t, d, waiting.FindingID); e.held {
		t.Fatal("the task's announcement is still held")
	}
}

// A retest run reads the claim but decides nothing about the finding.
func TestRetestVerificationLeavesTheFindingAlone(t *testing.T) {
	d, fid := proofDB(t)
	_, vid, err := d.AddFindingClaim(t.Context(), fid, testClaim)
	if err != nil {
		t.Fatal(err)
	}
	verdictFor(t, d, vid, ProofProven, 2)

	retest, conv, _, err := d.CreateFindingRetest(t.Context(), fid, "after the fix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	override := json.RawMessage(`{"class":"ssti","oracle":"computed_marker","proof_traffic_id":"fresh"}`)
	rid, err := d.QueueRetestVerification(t.Context(), fid, retest.ID, override)
	if err != nil {
		t.Fatal(err)
	}
	run, err := d.LatestRetestVerification(t.Context(), retest.ID)
	if err != nil || run == nil || run.ID != rid || run.Origin != ProofOriginRetest || run.RetestID != retest.ID || string(run.Spec) == "" {
		t.Fatalf("queued retest run: %+v %v", run, err)
	}
	verdictFor(t, d, rid, ProofRefuted, 0)
	if state, level, _ := proofOf(t, d, fid); state != ProofProven || level != 2 {
		t.Fatalf("a retest run changed the finding to %s/%d", state, level)
	}
	run, _ = d.LatestRetestVerification(t.Context(), retest.ID)
	if run.Status != VerificationCompleted || run.Verdict != ProofRefuted {
		t.Fatalf("retest run: %+v", run)
	}

	// A run left open by a restart is closed, not repeated: its session is gone.
	open, err := d.QueueRetestVerification(t.Context(), fid, retest.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecoverFindingVerifications(); err != nil {
		t.Fatal(err)
	}
	run, _ = d.LatestRetestVerification(t.Context(), retest.ID)
	if run.ID != open || run.Status != VerificationFailed || run.Reason != "retest_interrupted" {
		t.Fatalf("an interrupted retest run: %+v", run)
	}
}

// Cloud checks are off until the stored value is an explicit yes.
func TestCloudCredentialChecksAreOffUntilSet(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	old, had, err := d.GetSetting(SettingAllowCloudCredentialChecks)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = d.SetSetting(SettingAllowCloudCredentialChecks, old)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingAllowCloudCredentialChecks)
		}
	})
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, SettingAllowCloudCredentialChecks); err != nil {
		t.Fatal(err)
	}
	if d.AllowCloudCredentialChecks() {
		t.Fatal("cloud checks are on with nothing stored")
	}
	if (*DB)(nil).AllowCloudCredentialChecks() {
		t.Fatal("cloud checks are on without a database")
	}
	for value, want := range map[string]bool{"true": true, " On ": true, "false": false, "": false, "maybe": false} {
		if err := d.SetSetting(SettingAllowCloudCredentialChecks, value); err != nil {
			t.Fatal(err)
		}
		if got := d.AllowCloudCredentialChecks(); got != want {
			t.Errorf("stored %q: %v, want %v", value, got, want)
		}
	}
	// The settings API writes it as a boolean.
	if err := d.SetBool(SettingAllowCloudCredentialChecks, true); err != nil {
		t.Fatal(err)
	}
	if !d.AllowCloudCredentialChecks() {
		t.Fatal("a stored boolean true is not read as on")
	}
}
