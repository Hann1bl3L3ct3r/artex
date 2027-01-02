package db

import (
	"database/sql"
	"errors"
	"strings"
)

// Proof policy: how much weight a task gives to the verifier's verdicts.
//
// The global setting has three values. "off" stops verification everywhere.
// "annotate" and "enforce" are the mode a newly created task starts with: the
// task keeps its own copy (task_proof_options), so switching the setting never
// changes the rules of a task that is already running.

// SettingFindingProofMode is the settings key of the global mode.
const SettingFindingProofMode = "finding_proof_mode"

// SettingAllowCloudCredentialChecks is the settings key of the operator's
// consent for cloud_api_assert. It is off unless explicitly turned on, because
// that oracle sends a recovered credential to the cloud provider's own global
// endpoint, which no task scope lists. Off, the oracle reports such a finding
// as unverified for operator review. It is set through PUT /api/settings, by
// the switch under finding verification on the console's settings page.
const SettingAllowCloudCredentialChecks = "allow_cloud_credential_checks"

// Proof modes.
const (
	ProofModeOff      = "off"      // global only: nothing is verified
	ProofModeAnnotate = "annotate" // verdicts are stored and shown; nothing depends on them
	ProofModeEnforce  = "enforce"  // only an established finding counts towards goals, reports and notifications
)

// Proof levels a verdict can carry (they mirror package verify, which this
// package does not import).
const (
	ProofLevelReplayed  = 2
	ProofLevelOutOfBand = 3
)

// How a finding stands in a task that enforces proof (DBFinding.ProofGate).
const (
	ProofGateEstablished = "established" // the server reproduced it, or the operator accepted it
	ProofGateUnverified  = "unverified"  // neither: a candidate
	ProofGateRefuted     = "refuted"     // the server replayed its claim and it did not hold
)

// Gate places a finding under this policy. It returns "" when the policy
// enforces nothing.
func (o TaskProofOptions) Gate(proofState string, proofLevel int, severity, status string, callbackPossible bool) string {
	switch {
	case !o.Enforce():
		return ""
	case ProofEstablished(proofState, proofLevel, o.RequiredLevel(severity, callbackPossible), status):
		return ProofGateEstablished
	case proofState == ProofRefuted:
		return ProofGateRefuted
	}
	return ProofGateUnverified
}

// TaskProofOptions is the proof policy of one task.
type TaskProofOptions struct {
	// Mode is ProofModeAnnotate or ProofModeEnforce.
	Mode string `json:"mode"`
	// ReplayDelete lets the verifier replay a DELETE request whose claim
	// declares it safe to repeat. Without it a DELETE is never replayed.
	ReplayDelete bool `json:"replay_delete"`
	// RequireOOB raises the level a critical finding needs, in a class that
	// can be confirmed by a callback, from replayed to out-of-band.
	RequireOOB bool `json:"require_oob"`
}

// Enforce reports whether the task gates on proof.
func (o TaskProofOptions) Enforce() bool { return o.Mode == ProofModeEnforce }

// RequiredLevel is the proof level a finding of this task needs before it
// counts. callbackPossible says whether the finding's class can be confirmed
// out of band at all.
func (o TaskProofOptions) RequiredLevel(severity string, callbackPossible bool) int {
	if o.RequireOOB && callbackPossible && strings.EqualFold(strings.TrimSpace(severity), "critical") {
		return ProofLevelOutOfBand
	}
	return ProofLevelReplayed
}

// Counts reports whether a finding node, filled by PopulateFindingTrafficIDs,
// stands under this policy. Without enforcement every finding does.
// callbackPossible says whether the class of its claim can be confirmed out
// of band.
func (o TaskProofOptions) Counts(n *Node, callbackPossible bool) bool {
	if !o.Enforce() {
		return true
	}
	return ProofEstablished(n.ProofState, n.ProofLevel, o.RequiredLevel(n.FindingSev, callbackPossible), n.FindingStatus)
}

// ValidTaskProofMode reports whether mode can be stored for a task.
func ValidTaskProofMode(mode string) bool {
	return mode == ProofModeAnnotate || mode == ProofModeEnforce
}

// ProofEstablished reports whether a finding stands in a task that enforces
// proof: the server reproduced it at the required level, or the operator
// accepted it by hand. The operator's triage wins in both directions, so a
// finding the operator dismissed does not count even when it was reproduced.
func ProofEstablished(proofState string, proofLevel, requiredLevel int, status string) bool {
	switch status {
	case FindingFalsePositive, FindingIgnored, FindingDuplicate:
		return false
	}
	if ProofAcceptedByOperator(status) {
		return true
	}
	return proofState == ProofProven && proofLevel >= requiredLevel
}

// ProofAcceptedByOperator reports whether status is a triage decision that
// accepts the finding as real. Only statuses an operator sets by hand are
// listed: "fixed" is also written by a retest, whose verdict comes from an
// agent, so it accepts nothing.
func ProofAcceptedByOperator(status string) bool {
	switch status {
	case FindingConfirmed, FindingResolved, FindingRiskAccepted:
		return true
	}
	return false
}

// proofAcceptedSQL is ProofAcceptedByOperator as a SQL list.
const proofAcceptedSQL = `('` + FindingConfirmed + `','` + FindingResolved + `','` + FindingRiskAccepted + `')`

// GlobalProofMode reads the operator's setting. Anything that is not an
// explicit "off" or "enforce" is annotate, the default.
func (d *DB) GlobalProofMode() string {
	if d == nil {
		return ProofModeOff
	}
	v, ok, err := d.GetSetting(SettingFindingProofMode)
	if err != nil || !ok {
		return ProofModeAnnotate
	}
	switch strings.TrimSpace(v) {
	case ProofModeOff:
		return ProofModeOff
	case ProofModeEnforce:
		return ProofModeEnforce
	}
	return ProofModeAnnotate
}

// AllowCloudCredentialChecks reports whether the operator has turned on
// cloud_api_assert. It is off unless the stored value is an explicit yes.
func (d *DB) AllowCloudCredentialChecks() bool {
	if d == nil {
		return false
	}
	v, ok, err := d.GetSetting(SettingAllowCloudCredentialChecks)
	if err != nil || !ok {
		return false
	}
	switch strings.TrimSpace(strings.ToLower(v)) {
	case "on", "true", "1", "yes", "enabled":
		return true
	}
	return false
}

// insertTaskProofOptionsTx gives a new task its proof policy. An empty mode
// takes the global setting as it stands inside the creating transaction.
func insertTaskProofOptionsTx(tx *sql.Tx, taskID int64, mode string) error {
	if mode == "" {
		var global string
		err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, SettingFindingProofMode).Scan(&global)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		mode = ProofModeAnnotate
		if strings.TrimSpace(global) == ProofModeEnforce {
			mode = ProofModeEnforce
		}
	}
	if !ValidTaskProofMode(mode) {
		return errors.New("proof mode must be annotate or enforce")
	}
	_, err := tx.Exec(`INSERT INTO task_proof_options(task_id, mode) VALUES($1,$2) ON CONFLICT (task_id) DO NOTHING`, taskID, mode)
	return err
}

// TaskProofOptions returns the proof policy of a task. A task without a stored
// policy (created before policies existed, or restored from an archive) is
// annotate.
func (d *DB) TaskProofOptions(taskID int64) (TaskProofOptions, error) {
	out := TaskProofOptions{Mode: ProofModeAnnotate}
	if taskID <= 0 {
		return out, nil
	}
	err := d.QueryRow(`SELECT mode, replay_delete, require_oob FROM task_proof_options WHERE task_id=$1`, taskID).
		Scan(&out.Mode, &out.ReplayDelete, &out.RequireOOB)
	if errors.Is(err, sql.ErrNoRows) {
		return TaskProofOptions{Mode: ProofModeAnnotate}, nil
	}
	return out, err
}

// SetTaskProofOptions stores the proof policy of a task. It returns
// sql.ErrNoRows when the task does not exist.
func (d *DB) SetTaskProofOptions(taskID int64, o TaskProofOptions) error {
	if !ValidTaskProofMode(o.Mode) {
		return errors.New("proof mode must be annotate or enforce")
	}
	res, err := d.Exec(`INSERT INTO task_proof_options(task_id, mode, replay_delete, require_oob)
SELECT id, $2, $3, $4 FROM tasks WHERE id=$1
ON CONFLICT (task_id) DO UPDATE SET mode=EXCLUDED.mode, replay_delete=EXCLUDED.replay_delete, require_oob=EXCLUDED.require_oob, updated_at=now()`,
		taskID, o.Mode, o.ReplayDelete, o.RequireOOB)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// EnforcingTaskOptions returns the policy of every task that enforces proof,
// by task ID. Callers that render many findings at once use it instead of one
// lookup per finding.
func (d *DB) EnforcingTaskOptions() (map[int64]TaskProofOptions, error) {
	rows, err := d.Query(`SELECT task_id, mode, replay_delete, require_oob FROM task_proof_options WHERE mode=$1`, ProofModeEnforce)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskProofOptions{}
	for rows.Next() {
		var id int64
		var o TaskProofOptions
		if err := rows.Scan(&id, &o.Mode, &o.ReplayDelete, &o.RequireOOB); err != nil {
			return nil, err
		}
		out[id] = o
	}
	return out, rows.Err()
}

// Which agents a finding's hold kept from starting (findings.report_held).
const (
	ReportHeldToolCall = 1 // agents triggered by the report_finding tool call
	ReportHeldFinding  = 2 // agents triggered by a new finding
)

// HoldFindingReport decides, for a finding whose report agents of the given
// kind are about to be started in an enforcing task, whether the start has to
// wait. It waits while the finding is a candidate or refuted, and the finding
// is marked so that the verdict (or the operator) which lets it through starts
// those agents then. The decision and the mark are one statement, so a verdict
// that lands at the same moment either sees the mark or is seen by this call.
func (d *DB) HoldFindingReport(findingID int64, kind int) (held bool, err error) {
	res, err := d.Exec(`UPDATE findings SET report_held = report_held | $4
WHERE id=$1 AND proof_state IN ($2,$3) AND COALESCE(status,'') NOT IN `+proofAcceptedSQL,
		findingID, ProofCandidate, ProofRefuted, kind)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ReleaseFindingReport clears the mark HoldFindingReport set, once the finding
// is no longer a candidate or refuted, or the operator accepted it. It returns
// the kinds that were held, 0 when nothing was; only one caller gets them and
// starts those agents.
func (d *DB) ReleaseFindingReport(findingID int64) (kinds int, err error) {
	return d.takeReportHold(findingID, ` AND (proof_state NOT IN ($2,$3) OR COALESCE(status,'') IN `+proofAcceptedSQL+`)`, ProofCandidate, ProofRefuted)
}

// ClearFindingReportHold drops the mark without any condition, as when the
// task stops enforcing proof. It returns the kinds that were held.
func (d *DB) ClearFindingReportHold(findingID int64) (kinds int, err error) {
	return d.takeReportHold(findingID, "")
}

func (d *DB) takeReportHold(findingID int64, cond string, args ...any) (kinds int, err error) {
	err = d.QueryRow(`WITH held AS (
  SELECT id, report_held FROM findings WHERE id=$1 AND report_held<>0`+cond+` FOR UPDATE
)
UPDATE findings f SET report_held=0 FROM held WHERE f.id=held.id RETURNING held.report_held`,
		append([]any{findingID}, args...)...).Scan(&kinds)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return kinds, err
}
