package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Proof states of a finding (findings.proof_state). They record what the
// verifier decided and are separate from the triage status an operator sets.
const (
	ProofAsserted     = "asserted"     // no claim: the agent said so
	ProofCandidate    = "candidate"    // a claim is waiting to be checked
	ProofProven       = "proven"       // an oracle reproduced it
	ProofRefuted      = "refuted"      // an oracle ran and the claim did not hold
	ProofUnverifiable = "unverifiable" // the oracle could not decide
)

// Origins of a claim or a verification run.
const (
	ProofOriginReport      = "report"       // attached to report_finding
	ProofOriginSubmitProof = "submit_proof" // replaced through submit_proof
	ProofOriginManual      = "manual"       // an operator asked for a re-run
	ProofOriginRetest      = "retest"       // run for a retest; decides the retest, not the finding
)

// Verification job states (finding_verifications.status).
const (
	VerificationPending   = "pending"
	VerificationRunning   = "running"
	VerificationCompleted = "completed"
	VerificationFailed    = "failed"
)

// ErrNoFindingClaim means the finding has no claim that could be verified.
var ErrNoFindingClaim = errors.New("the finding has no claim to verify")

// FindingClaimInput is a claim as an agent submitted it. Spec is the claim
// JSON; Class and Oracle are copied out of it for listing and may be empty when
// the claim could not be parsed.
type FindingClaimInput struct {
	Class  string
	Oracle string
	Spec   json.RawMessage
	Origin string
}

// FindingClaim is one stored claim.
type FindingClaim struct {
	ID         int64           `json:"id,string"`
	FindingID  int64           `json:"finding_id,string"`
	Class      string          `json:"class"`
	Oracle     string          `json:"oracle"`
	Spec       json.RawMessage `json:"spec"`
	Origin     string          `json:"origin"`
	Superseded bool            `json:"superseded"`
	CreatedAt  time.Time       `json:"created_at"`
}

// FindingVerification is one run of an oracle against a claim.
type FindingVerification struct {
	ID          int64           `json:"id,string"`
	FindingID   int64           `json:"finding_id,string"`
	ClaimID     int64           `json:"claim_id,string"`
	Origin      string          `json:"origin"`
	Status      string          `json:"status"`
	Verdict     string          `json:"verdict"`
	Level       int             `json:"level"`
	Reason      string          `json:"reason"`
	Detail      string          `json:"detail"`
	Assumptions json.RawMessage `json:"assumptions"`
	Trials      json.RawMessage `json:"trials"`
	CreatedAt   time.Time       `json:"created_at"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	FinishedAt  *time.Time      `json:"finished_at,omitempty"`
	// Spec is the claim as this run used it, when it differs from the stored
	// claim: a retest names fresh recorded requests. RetestID is that retest.
	Spec     json.RawMessage `json:"spec,omitempty"`
	RetestID int64           `json:"retest_id,string,omitempty"`
}

// FindingVerificationResult is what a finished run writes back.
type FindingVerificationResult struct {
	Verdict     string
	Level       int
	Reason      string
	Detail      string
	Assumptions []string
	Trials      json.RawMessage
}

func claimSpecJSON(spec json.RawMessage) string {
	if len(spec) == 0 || !json.Valid(spec) {
		// Keep whatever the agent sent so the reviewer can see it, in a form the
		// JSONB column accepts.
		wrapped, _ := json.Marshal(map[string]string{"unparsed": string(spec)})
		return string(wrapped)
	}
	return string(spec)
}

// AddFindingClaimTx stores a claim for a finding, supersedes any earlier one,
// queues a verification job for it and marks the finding as a candidate. All
// of it happens in the caller's transaction, so a claim never exists without a
// job that will decide it.
func AddFindingClaimTx(tx *sql.Tx, findingID int64, in FindingClaimInput) (claimID, verificationID int64, err error) {
	origin := in.Origin
	if origin == "" {
		origin = ProofOriginReport
	}
	if _, err = tx.Exec(`UPDATE finding_claims SET superseded=true WHERE finding_id=$1 AND NOT superseded`, findingID); err != nil {
		return 0, 0, err
	}
	if err = tx.QueryRow(`INSERT INTO finding_claims(finding_id,class,oracle,spec,origin) VALUES($1,$2,$3,$4::jsonb,$5) RETURNING id`,
		findingID, in.Class, in.Oracle, claimSpecJSON(in.Spec), origin).Scan(&claimID); err != nil {
		return 0, 0, err
	}
	if err = tx.QueryRow(`INSERT INTO finding_verifications(finding_id,claim_id,origin) VALUES($1,$2,$3) RETURNING id`,
		findingID, claimID, origin).Scan(&verificationID); err != nil {
		return 0, 0, err
	}
	if _, err = tx.Exec(`UPDATE findings SET proof_state=$2, proof_level=0, proof_reason='' WHERE id=$1`, findingID, ProofCandidate); err != nil {
		return 0, 0, err
	}
	return claimID, verificationID, nil
}

// AddFindingClaim replaces the claim of an existing finding and queues its
// verification. It returns sql.ErrNoRows when the finding does not exist.
func (d *DB) AddFindingClaim(ctx context.Context, findingID int64, in FindingClaimInput) (claimID, verificationID int64, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var id int64
	if err = tx.QueryRow(`SELECT id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&id); err != nil {
		return 0, 0, err
	}
	if claimID, verificationID, err = AddFindingClaimTx(tx, findingID, in); err != nil {
		return 0, 0, err
	}
	return claimID, verificationID, tx.Commit()
}

// CountFindingClaims returns how many claims were ever submitted for a finding,
// superseded ones included. It bounds how often an agent may retry.
func (d *DB) CountFindingClaims(findingID int64) (n int, err error) {
	err = d.QueryRow(`SELECT count(*) FROM finding_claims WHERE finding_id=$1`, findingID).Scan(&n)
	return
}

// QueueFindingVerification queues another run of the finding's current claim,
// for example when an operator asks to verify again. The finding's proof state
// is left as it is until the new run decides.
func (d *DB) QueueFindingVerification(ctx context.Context, findingID int64, origin string) (verificationID int64, err error) {
	if origin == "" {
		origin = ProofOriginManual
	}
	var claimID int64
	err = d.QueryRowContext(ctx, `SELECT id FROM finding_claims WHERE finding_id=$1 AND NOT superseded`, findingID).Scan(&claimID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoFindingClaim
	}
	if err != nil {
		return 0, err
	}
	err = d.QueryRowContext(ctx, `INSERT INTO finding_verifications(finding_id,claim_id,origin) VALUES($1,$2,$3) RETURNING id`,
		findingID, claimID, origin).Scan(&verificationID)
	return verificationID, err
}

// QueueRetestVerification queues a run of the finding's current claim for a
// retest. spec, when set, is the claim with the recorded requests the retest
// captured in place of the original ones. The run decides nothing about the
// finding itself.
func (d *DB) QueueRetestVerification(ctx context.Context, findingID, retestID int64, spec json.RawMessage) (verificationID int64, err error) {
	var claimID int64
	err = d.QueryRowContext(ctx, `SELECT id FROM finding_claims WHERE finding_id=$1 AND NOT superseded`, findingID).Scan(&claimID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNoFindingClaim
	}
	if err != nil {
		return 0, err
	}
	var override any
	if len(spec) > 0 {
		override = claimSpecJSON(spec)
	}
	err = d.QueryRowContext(ctx, `INSERT INTO finding_verifications(finding_id,claim_id,origin,spec,retest_id) VALUES($1,$2,$3,$4::jsonb,$5) RETURNING id`,
		findingID, claimID, ProofOriginRetest, override, retestID).Scan(&verificationID)
	return verificationID, err
}

// LatestRetestVerification returns the newest oracle run of a retest, or nil
// when the retest ran none.
func (d *DB) LatestRetestVerification(ctx context.Context, retestID int64) (*FindingVerification, error) {
	v, err := scanFindingVerification(d.QueryRowContext(ctx, `SELECT `+findingVerificationCols+` FROM finding_verifications v WHERE v.retest_id=$1 ORDER BY v.id DESC LIMIT 1`, retestID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return v, err
}

// StartFindingVerification moves a pending job to running. ok is false when
// another runner already took it or it is no longer pending.
func (d *DB) StartFindingVerification(id int64) (ok bool, err error) {
	res, err := d.Exec(`UPDATE finding_verifications SET status=$2, started_at=now() WHERE id=$1 AND status=$3`, id, VerificationRunning, VerificationPending)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

const findingVerificationCols = `v.id, v.finding_id, COALESCE(v.claim_id,0), v.origin, v.status, v.verdict, v.level, v.reason, v.detail, v.assumptions, v.trials, v.created_at, v.started_at, v.finished_at, COALESCE(v.spec::text,''), COALESCE(v.retest_id,0)`

func scanFindingVerification(row interface{ Scan(...any) error }) (*FindingVerification, error) {
	v := &FindingVerification{}
	var assumptions, trials []byte
	var started, finished sql.NullTime
	var spec string
	if err := row.Scan(&v.ID, &v.FindingID, &v.ClaimID, &v.Origin, &v.Status, &v.Verdict, &v.Level, &v.Reason, &v.Detail, &assumptions, &trials, &v.CreatedAt, &started, &finished, &spec, &v.RetestID); err != nil {
		return nil, err
	}
	v.Assumptions, v.Trials = json.RawMessage(assumptions), json.RawMessage(trials)
	if spec != "" {
		v.Spec = json.RawMessage(spec)
	}
	if started.Valid {
		v.StartedAt = &started.Time
	}
	if finished.Valid {
		v.FinishedAt = &finished.Time
	}
	return v, nil
}

func scanFindingClaim(row interface{ Scan(...any) error }) (*FindingClaim, error) {
	c := &FindingClaim{}
	var spec []byte
	if err := row.Scan(&c.ID, &c.FindingID, &c.Class, &c.Oracle, &spec, &c.Origin, &c.Superseded, &c.CreatedAt); err != nil {
		return nil, err
	}
	c.Spec = json.RawMessage(spec)
	return c, nil
}

const findingClaimCols = `c.id, c.finding_id, c.class, c.oracle, c.spec, c.origin, c.superseded, c.created_at`

// GetFindingVerification returns one job and the claim it runs. The claim is
// nil when it was deleted.
func (d *DB) GetFindingVerification(id int64) (*FindingVerification, *FindingClaim, error) {
	v, err := scanFindingVerification(d.QueryRow(`SELECT `+findingVerificationCols+` FROM finding_verifications v WHERE v.id=$1`, id))
	if err != nil {
		return nil, nil, err
	}
	if v.ClaimID == 0 {
		return v, nil, nil
	}
	c, err := scanFindingClaim(d.QueryRow(`SELECT `+findingClaimCols+` FROM finding_claims c WHERE c.id=$1`, v.ClaimID))
	if errors.Is(err, sql.ErrNoRows) {
		return v, nil, nil
	}
	return v, c, err
}

// CurrentFindingClaim returns the finding's claim that is not superseded, or
// nil when it has none.
func (d *DB) CurrentFindingClaim(findingID int64) (*FindingClaim, error) {
	c, err := scanFindingClaim(d.QueryRow(`SELECT `+findingClaimCols+` FROM finding_claims c WHERE c.finding_id=$1 AND NOT c.superseded`, findingID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// ListFindingVerifications returns a finding's runs, newest first.
func (d *DB) ListFindingVerifications(findingID int64, limit int) ([]*FindingVerification, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.Query(`SELECT `+findingVerificationCols+` FROM finding_verifications v WHERE v.finding_id=$1 ORDER BY v.id DESC LIMIT $2`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingVerification{}
	for rows.Next() {
		v, err := scanFindingVerification(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// FinishFindingVerification stores the outcome of a running job. The finding's
// proof state follows the outcome only when the job ran the current claim: a
// run of a claim that was replaced in the meantime is kept as history and
// decides nothing. A run that could not decide does not undo an earlier
// decision on the same claim either: a re-run that fails on an expired session
// leaves a proven finding proven. applied reports whether the finding was
// updated.
func (d *DB) FinishFindingVerification(ctx context.Context, id int64, res FindingVerificationResult) (applied bool, err error) {
	switch res.Verdict {
	case ProofProven, ProofRefuted, ProofUnverifiable:
	default:
		return false, errors.New("invalid verification verdict")
	}
	assumptions := res.Assumptions
	if assumptions == nil {
		assumptions = []string{}
	}
	assumptionsJSON, _ := json.Marshal(assumptions)
	trials := res.Trials
	if len(trials) == 0 || !json.Valid(trials) {
		trials = json.RawMessage("[]")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var findingID int64
	var claimID sql.NullInt64
	var origin string
	err = tx.QueryRow(`UPDATE finding_verifications SET status=$2, verdict=$3, level=$4, reason=$5, detail=$6, assumptions=$7::jsonb, trials=$8::jsonb, finished_at=now()
WHERE id=$1 AND status=$9 RETURNING finding_id, claim_id, origin`,
		id, VerificationCompleted, res.Verdict, res.Level, res.Reason, res.Detail, string(assumptionsJSON), string(trials), VerificationRunning).Scan(&findingID, &claimID, &origin)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errors.New("the verification is not running")
	}
	if err != nil {
		return false, err
	}
	// A retest asks whether the finding still reproduces today. Its answer is
	// the retest's; the finding keeps the verdict it earned when it was found.
	if claimID.Valid && origin != ProofOriginRetest {
		var update sql.Result
		update, err = tx.Exec(`UPDATE findings SET proof_state=$2, proof_level=$3, proof_reason=$4
WHERE id=$1 AND NOT ($2=$6 AND proof_state IN ($7,$8))
AND EXISTS(SELECT 1 FROM finding_claims c WHERE c.id=$5 AND c.finding_id=$1 AND NOT c.superseded)`,
			findingID, res.Verdict, res.Level, res.Reason, claimID.Int64, ProofUnverifiable, ProofProven, ProofRefuted)
		if err != nil {
			return false, err
		}
		n, _ := update.RowsAffected()
		applied = n == 1
	}
	return applied, tx.Commit()
}

// FailFindingVerification closes a job the verifier itself could not finish
// (a panic, a storage error). If the finding was still waiting on this job it
// becomes unverifiable, so it does not stay a candidate for ever.
func (d *DB) FailFindingVerification(id int64, reason, detail string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var findingID int64
	var claimID sql.NullInt64
	var origin string
	err = tx.QueryRow(`UPDATE finding_verifications SET status=$2, reason=$3, detail=$4, finished_at=now()
WHERE id=$1 AND status IN ($5,$6) RETURNING finding_id, claim_id, origin`, id, VerificationFailed, reason, detail, VerificationPending, VerificationRunning).Scan(&findingID, &claimID, &origin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if claimID.Valid && origin != ProofOriginRetest {
		if _, err = tx.Exec(`UPDATE findings SET proof_state=$2, proof_level=0, proof_reason=$3
WHERE id=$1 AND proof_state=$4 AND EXISTS(SELECT 1 FROM finding_claims c WHERE c.id=$5 AND c.finding_id=$1 AND NOT c.superseded)`,
			findingID, ProofUnverifiable, reason, ProofCandidate, claimID.Int64); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecoverFindingVerifications puts jobs that were running when the process
// stopped back to pending. Unlike a retest, an oracle run keeps no state
// between requests, so it can simply start again. It returns how many jobs
// were reset.
func (d *DB) RecoverFindingVerifications() (int64, error) {
	// A retest does not survive a restart (RecoverFindingRetests stops it), so
	// neither do the oracle runs it started: nobody would read their result.
	if _, err := d.Exec(`UPDATE finding_verifications SET status=$1, reason='retest_interrupted', detail='the service restarted and the retest this run belonged to was stopped', finished_at=now()
WHERE origin=$2 AND status IN ($3,$4)`, VerificationFailed, ProofOriginRetest, VerificationPending, VerificationRunning); err != nil {
		return 0, err
	}
	res, err := d.Exec(`UPDATE finding_verifications SET status=$1, started_at=NULL WHERE status=$2`, VerificationPending, VerificationRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PendingFindingVerifications returns the IDs of jobs waiting to run, oldest
// first. Jobs whose claim has been replaced are closed here instead of
// returned: nothing would read their result.
func (d *DB) PendingFindingVerifications(limit int) ([]int64, error) {
	if limit <= 0 {
		limit = 100
	}
	if _, err := d.Exec(`UPDATE finding_verifications v SET status=$1, reason='superseded', detail='the claim was replaced before this run started', finished_at=now()
WHERE v.status=$2 AND (v.claim_id IS NULL OR EXISTS(SELECT 1 FROM finding_claims c WHERE c.id=v.claim_id AND c.superseded))`, VerificationFailed, VerificationPending); err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT id FROM finding_verifications WHERE status=$1 ORDER BY id LIMIT $2`, VerificationPending, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// FindingProofCounts counts a task's findings by proof state.
func (d *DB) FindingProofCounts(taskID int64) (map[string]int, error) {
	rows, err := d.Query(`SELECT proof_state, count(*) FROM findings WHERE task_id=$1 GROUP BY proof_state`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		out[state] = n
	}
	return out, rows.Err()
}
