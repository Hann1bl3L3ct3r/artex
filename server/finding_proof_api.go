package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
)

// seedFindingProofTools adds the optional claim parameter to a report_finding
// row that was seeded before the parameter existed. It only adds the property:
// an edited description, the other properties, agent bindings and the disabled
// flag are left alone. submit_proof needs nothing here; as a new key it is
// seeded with its default bindings by the ordinary tool seed.
func (s *Server) seedFindingProofTools() {
	const flag = "finding_proof_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	var schema map[string]any
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "report_finding" {
			schema = seed.Schema
			break
		}
	}
	properties, _ := schema["properties"].(map[string]any)
	claim, err := json.Marshal(properties["claim"])
	if err != nil || properties["claim"] == nil {
		log.Printf("[verify] report_finding has no claim parameter to seed")
		return
	}
	if _, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','claim'],$2::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'claim')`, "report_finding", string(claim)); err != nil {
		log.Printf("[verify] upgrade tool report_finding: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func (s *Server) registerFindingProof(mux *http.ServeMux) {
	base := "/api/exploration/findings/{id}/proof"
	mux.HandleFunc("GET "+base, s.getFindingProof)
	mux.HandleFunc("POST "+base+"/verify", s.verifyFindingProof)
}

// findingProofDTO is everything the console shows about a finding's proof.
type findingProofDTO struct {
	Mode          string                    `json:"mode"`
	State         string                    `json:"state"`
	Level         int                       `json:"level"`
	Reason        string                    `json:"reason"`
	Claim         *db.FindingClaim          `json:"claim"`
	ClaimsUsed    int                       `json:"claims_used"`
	ClaimsMax     int                       `json:"claims_max"`
	Running       bool                      `json:"running"`
	Verifications []*db.FindingVerification `json:"verifications"`
	// Enforced: the finding's task gates on proof. Gate then says how the
	// finding stands there (established, unverified or refuted) and
	// RequiredLevel which level it needs to be established by proof alone.
	Enforced      bool   `json:"enforced"`
	Gate          string `json:"gate,omitempty"`
	RequiredLevel int    `json:"required_level,omitempty"`
}

func (s *Server) findingProof(id int64) (*findingProofDTO, error) {
	pg := s.m.pg
	f, err := pg.GetFinding(id)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, db.ErrFindingNotFound
	}
	out := &findingProofDTO{Mode: findingProofMode(pg), State: f.ProofState, Level: f.ProofLevel, Reason: f.ProofReason, ClaimsMax: agent.MaxFindingClaims}
	if out.State == "" {
		out.State = db.ProofAsserted
	}
	if out.Claim, err = pg.CurrentFindingClaim(id); err != nil {
		return nil, err
	}
	if out.ClaimsUsed, err = pg.CountFindingClaims(id); err != nil {
		return nil, err
	}
	if out.Verifications, err = pg.ListFindingVerifications(id, 20); err != nil {
		return nil, err
	}
	for _, v := range out.Verifications {
		if v.Status == db.VerificationPending || v.Status == db.VerificationRunning {
			out.Running = true
		}
	}
	if f.TaskID != nil && out.Mode != findingProofOff {
		if opts := s.findingProofs().policy(*f.TaskID); opts.Enforce() {
			callback := verify.CallbackCapable(f.ProofClass)
			out.Enforced = true
			out.Gate = opts.Gate(f.ProofState, f.ProofLevel, f.Severity, f.Status, callback)
			out.RequiredLevel = opts.RequiredLevel(f.Severity, callback)
		}
	}
	return out, nil
}

func (s *Server) getFindingProof(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	out, err := s.findingProof(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// verifyFindingProof runs the finding's current claim again at an operator's
// request. It answers at once; the console reads the result from the GET above.
func (s *Server) verifyFindingProof(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	if findingProofMode(s.m.pg) == findingProofOff {
		writeErr(w, http.StatusConflict, "finding verification is turned off in the settings")
		return
	}
	current, err := s.findingProof(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if current.Running {
		writeErr(w, http.StatusConflict, "a verification of this finding is already running")
		return
	}
	verificationID, err := s.m.pg.QueueFindingVerification(r.Context(), id, db.ProofOriginManual)
	if errors.Is(err, db.ErrNoFindingClaim) {
		writeErr(w, http.StatusConflict, "this finding has no claim to verify; a claim is submitted by the agent that reported it")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	go s.findingProofs().run(verificationID, false)
	writeJSON(w, http.StatusAccepted, map[string]any{"verification_id": i64s(verificationID)})
}
