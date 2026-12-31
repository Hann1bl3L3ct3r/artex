package db

import (
	"encoding/json"
	"regexp"
	"testing"
)

// Every NOT NULL column that an ALTER adds to findings has to be filled in for
// an archive written before it, or that archive cannot be restored. The list
// of columns is read from the schema, so a column added later fails this test
// until normalizeArchivedFindingVersions knows its default.
func TestAnOldArchiveGetsEveryLaterFindingColumn(t *testing.T) {
	added := regexp.MustCompile(`(?m)^ALTER TABLE findings ADD COLUMN IF NOT EXISTS (\w+)\s[^;\n]*\bNOT NULL\b`).FindAllStringSubmatch(schemaSQL, -1)
	if len(added) < 13 {
		t.Fatalf("found %d NOT NULL columns added to findings in the schema, expected at least 13: the pattern no longer matches it", len(added))
	}
	out, err := normalizeArchivedFindingVersions(json.RawMessage(`[{"id":1,"vulnclass":"sqli"}]`))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	for _, m := range added {
		if rows[0][m[1]] == nil {
			t.Errorf("findings.%s is NOT NULL and an archive from before it would restore it as NULL", m[1])
		}
	}
	for key, want := range map[string]any{"cwe_id": "", "cvss_vector": "", "verification_status": "unverified", "report_held": float64(0), "status": FindingPending, "evidence_version": float64(0)} {
		if rows[0][key] != want {
			t.Errorf("%s restored as %v, want %v", key, rows[0][key], want)
		}
	}
	if _, has := rows[0]["cvss_score"]; has {
		t.Error("cvss_score is nullable and must stay absent")
	}
}

func TestARestoredFindingKeepsWhatItsArchiveHolds(t *testing.T) {
	out, err := normalizeArchivedFindingVersions(json.RawMessage(`[{"id":2,"status":"confirmed","name":"n","cwe_id":"CWE-89","verification_status":"verified","report_held":3,"evidence_version":4}]`))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{"status": "confirmed", "name": "n", "cwe_id": "CWE-89", "verification_status": "verified", "report_held": float64(3), "evidence_version": float64(4)} {
		if rows[0][key] != want {
			t.Errorf("%s restored as %v, want %v", key, rows[0][key], want)
		}
	}
}

// The same against a database: an archive whose findings carry none of the
// columns added later restores, and the finding comes back with the defaults.
func TestAnArchiveFromBeforeTheLaterColumnsRestores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("archive from an older build", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) }()
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "old", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/older-build-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	delete(snapshot.Tables, "finding_traffic_bindings")
	delete(snapshot.Tables, "traffic_evidence_snapshots")
	var rows []map[string]any
	if err = json.Unmarshal(snapshot.Tables["findings"], &rows); err != nil || len(rows) != 1 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	for _, m := range regexp.MustCompile(`(?m)^ALTER TABLE findings ADD COLUMN IF NOT EXISTS (\w+)\s`).FindAllStringSubmatch(schemaSQL, -1) {
		delete(rows[0], m[1])
	}
	snapshot.Tables["findings"], _ = json.Marshal(rows)
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("an archive without the later columns did not restore: %v", err)
	}
	got, err := d.GetFinding(f.FindingID)
	if err != nil || got == nil {
		t.Fatalf("finding=%v err=%v", got, err)
	}
	if got.Status != FindingPending || got.VerificationStatus != "unverified" || got.CWEID != "" || got.CVSSScore != nil || got.ProofState != ProofAsserted || got.ProofLevel != 0 {
		t.Fatalf("restored finding: %+v", got)
	}
}
