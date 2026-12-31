package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/verify"
	actool "github.com/Autumn-27/norma/tool"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, "retest notes must be at most 4000 characters")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil || !a.Enabled {
		writeErr(w, 409, "finding retest agent not found or not enabled; configure retester in Agent management")
		return
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			writeErr(w, 409, "enable and bind this tool for the retest agent: "+key)
			return
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, 503, "server is shutting down")
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, retest.InitialMessage(), busyKey)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "Read the finding evidence snapshot, retest status, supplementary notes and current task constraints linked to the current retest session. Takes no parameters; can only read this session.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("The current session is not linked to a retest record; start the retest from the finding details"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				out := map[string]any{"retest": r, "current_constraints": constraints}
				if oracle := s.retestOracleInfo(r.FindingID); oracle != nil {
					out["oracle"] = oracle
				}
				return jsonResult(out)
			}),
		wrTool("run_finding_oracle", "Have the server check the finding under retest itself: it replays the claim stored with the finding, with values it generates for this run, and decides in code whether the behaviour still reproduces. Call it without arguments when the originally recorded requests can still be replayed. When a session has expired, first send the same request again yourself with a live session, then pass the traffic ID of the new recording here; it has to go to the same host with the same method as the request it replaces. The verdict belongs to this retest and does not change the finding. Available only when get_finding_retest_context shows an oracle.",
			objSchema(map[string]any{
				"proof_traffic_id": strParam("Optional: traffic ID of a freshly recorded request to use in place of the claim's proof_traffic_id"),
				"view_traffic_id":  strParam("Optional, stored script injection: fresh recording of the page that shows the payload"),
				"owner_traffic_id": strParam("Optional, access-control findings: fresh recording of the owner's request"),
				"other_traffic_id": strParam("Optional, access-control findings: fresh recording of the other identity's request"),
			}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					ProofTrafficID string `json:"proof_traffic_id"`
					ViewTrafficID  string `json:"view_traffic_id"`
					OwnerTrafficID string `json:"owner_traffic_id"`
					OtherTrafficID string `json:"other_traffic_id"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("The current session is not linked to a retest record; start the retest from the finding details"), nil
				}
				if findingProofMode(s.m.pg) == findingProofOff {
					return actool.Errorf("finding verification is turned off on this platform; retest by hand and record the verdict"), nil
				}
				claim, err := s.m.pg.CurrentFindingClaim(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if claim == nil {
					return actool.Errorf("this finding was reported without a claim, so the server has nothing to replay; retest by hand and record the verdict"), nil
				}
				override, notes, err := s.retestClaimOverride(ctx, claim.Spec, retestSwaps{
					Proof: a.ProofTrafficID, View: a.ViewTrafficID, Owner: a.OwnerTrafficID, Other: a.OtherTrafficID,
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				outcome, err := s.findingProofs().RunRetest(ctx, r.FindingID, r.ID, override)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out := map[string]any{"oracle": outcome.Oracle, "verdict": outcome.State, "level": outcome.Level, "reason": outcome.Reason, "detail": outcome.Detail, "next": retestOracleNext(outcome.State)}
				if len(notes) > 0 {
					out["notes"] = notes
				}
				return jsonResult(out)
			}),
		wrTool("record_finding_retest_result", "Save the single verdict for the current retest session; the original finding evidence and report stay unchanged. When the session ends successfully with a fixed verdict, the system automatically sets the finding status to fixed; other verdicts keep the original status. You must provide evidence from the checks actually performed this time; if it cannot be confirmed, state the blocking reason.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":  strParam("Summary of this retest's verdict"),
				"evidence": strParam("Markdown: the actual steps, observations, controls and basis for the verdict this time; if it cannot be confirmed, list what was checked and the blocking reason"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if conflict := s.retestVerdictConflict(ctx, intercept.ConvIDFromContext(ctx), a.Verdict); conflict != "" {
					return actool.Errorf(conflict), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// retestSwaps are the freshly recorded requests a retest puts in place of the
// ones its finding's claim names. "" keeps the stored one.
type retestSwaps struct {
	Proof, View, Owner, Other string
}

// retestClaimOverride returns the finding's claim with the given recordings in
// place of the stored ones, or nil when none was given. Only the recorded
// requests can be replaced: what is injected and how it is judged stays as the
// finding was proven. A replacement has to be the same request sent again, to
// the same origin with the same method; a run against another endpoint says
// nothing about the finding, and its "did not reproduce" would let fixed be
// recorded. notes says what could not be compared or differs in the path.
func (s *Server) retestClaimOverride(ctx context.Context, spec json.RawMessage, swaps retestSwaps) (override json.RawMessage, notes []string, err error) {
	if strings.TrimSpace(swaps.Proof+swaps.View+swaps.Owner+swaps.Other) == "" {
		return nil, nil, nil
	}
	parsed, err := verify.ParseClaim(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("the stored claim cannot be read, so its requests cannot be replaced: %w", err)
	}
	for _, swap := range []struct {
		given string
		field *string
		name  string
	}{
		{swaps.Proof, &parsed.ProofTrafficID, "proof_traffic_id"},
		{swaps.View, &parsed.ViewTrafficID, "view_traffic_id"},
		{swaps.Owner, &parsed.OwnerTrafficID, "owner_traffic_id"},
		{swaps.Other, &parsed.OtherTrafficID, "other_traffic_id"},
	} {
		given := strings.TrimSpace(swap.given)
		if given == "" || given == *swap.field {
			continue
		}
		if *swap.field == "" {
			return nil, nil, fmt.Errorf("the claim of this finding has no %s to replace", swap.name)
		}
		note, cerr := s.retestSameRequest(ctx, swap.name, *swap.field, given)
		if cerr != nil {
			return nil, nil, cerr
		}
		if note != "" {
			notes = append(notes, note)
		}
		*swap.field = given
	}
	override, err = json.Marshal(parsed)
	return override, notes, err
}

// retestSameRequest compares a fresh recording with the one it replaces.
func (s *Server) retestSameRequest(ctx context.Context, name, original, replacement string) (note string, err error) {
	if s.m.traffic == nil {
		return "", errors.New("the traffic store is not available, so a recorded request cannot be replaced")
	}
	store := trafficExchanges{store: s.m.traffic}
	fresh, err := store.Recorded(ctx, replacement)
	if err != nil {
		if errors.Is(err, verify.ErrExchangeNotFound) {
			return "", fmt.Errorf("%s %q is not a recorded request; pass a traffic ID from traffic_search", name, replacement)
		}
		return "", fmt.Errorf("%s %q could not be read: %w", name, replacement, err)
	}
	old, err := store.Recorded(ctx, original)
	if err != nil {
		// The first recording has aged out of the traffic store. The claim
		// still says what is injected, and that must occur in the new one.
		return fmt.Sprintf("the request the claim named as %s is no longer stored, so the new recording was not compared with it", name), nil
	}
	oldURL, oldErr := url.Parse(old.URL)
	freshURL, freshErr := url.Parse(fresh.URL)
	if oldErr != nil || freshErr != nil {
		return "", fmt.Errorf("%s %q could not be compared with the request it replaces", name, replacement)
	}
	if !strings.EqualFold(oldURL.Scheme, freshURL.Scheme) || !strings.EqualFold(oldURL.Host, freshURL.Host) {
		return "", fmt.Errorf("%s %q is a request to %s://%s, and the claim's request goes to %s://%s. A retest replays the request the finding was proven with: send that request again with a live session and pass its traffic ID",
			name, replacement, freshURL.Scheme, freshURL.Host, oldURL.Scheme, oldURL.Host)
	}
	if !strings.EqualFold(old.Method, fresh.Method) {
		return "", fmt.Errorf("%s %q is a %s request, and the claim's request is a %s", name, replacement, fresh.Method, old.Method)
	}
	if oldURL.Path != freshURL.Path {
		return fmt.Sprintf("%s now names the path %s where the claim named %s; a run that does not reproduce there says nothing about the original path", name, trunc(freshURL.Path, 200), trunc(oldURL.Path, 200)), nil
	}
	return "", nil
}

// retestOracleInfo tells the retest agent whether the server can check the
// finding itself. nil when it cannot: verification is off or the finding has
// no claim.
func (s *Server) retestOracleInfo(findingID int64) map[string]any {
	if findingProofMode(s.m.pg) == findingProofOff {
		return nil
	}
	claim, err := s.m.pg.CurrentFindingClaim(findingID)
	if err != nil || claim == nil {
		return nil
	}
	return map[string]any{
		"available": true,
		"class":     claim.Class,
		"oracle":    claim.Oracle,
		"how":       "Call run_finding_oracle: the server replays this finding's claim with fresh values and decides in code. Its verdict binds the result of this retest: fixed can only be recorded after a run that did not reproduce, and a run that reproduced can only be recorded as reproduced.",
	}
}

func retestOracleNext(state string) string {
	switch state {
	case db.ProofProven:
		return "The server reproduced the finding just now. Record the verdict reproduced."
	case db.ProofRefuted:
		return "The server replayed the claim and it no longer holds. Check that the replay reached the same code path (same endpoint, a live session, no block page) and that the normal case still works; if so record fixed, otherwise inconclusive."
	case db.ProofCandidate:
		return "The run has not finished. Call run_finding_oracle again before recording a verdict."
	}
	return "The server could not decide; reason and detail say what stopped it. If a session expired, send the same request again yourself and call run_finding_oracle with the new traffic ID. Without a decision the verdict is inconclusive, or reproduced if you observed the behaviour yourself."
}

// retestVerdictConflict says why a retest verdict cannot be recorded, or ""
// when it can. Where the server can check the finding itself, its check
// decides: an agent's reading of a response neither closes a finding the
// server still reproduces nor contradicts a run that reproduced it.
func (s *Server) retestVerdictConflict(ctx context.Context, conversationID int64, verdict string) string {
	r, err := s.m.pg.FindingRetestForConversation(ctx, conversationID)
	if err != nil || r == nil {
		return "" // RecordFindingRetestResult reports it
	}
	if s.retestOracleInfo(r.FindingID) == nil {
		return ""
	}
	run, err := s.m.pg.LatestRetestVerification(ctx, r.ID)
	if err != nil {
		return "the oracle runs of this retest could not be read: " + err.Error()
	}
	oracle := ""
	if run != nil && run.Status == db.VerificationCompleted {
		oracle = run.Verdict
	}
	switch {
	case verdict == "fixed" && oracle != db.ProofRefuted:
		if run == nil {
			return "this finding has a claim the server can check, so fixed needs that check: call run_finding_oracle first. fixed can be recorded only after a run in this retest that did not reproduce the finding"
		}
		return "the last run_finding_oracle of this retest did not end in a clean non-reproduction, so fixed cannot be recorded. Record reproduced or inconclusive, or run the oracle again with a freshly recorded request"
	case verdict != "reproduced" && oracle == db.ProofProven:
		return "the last run_finding_oracle of this retest reproduced the finding, so the verdict is reproduced"
	case verdict == "reproduced" && oracle == db.ProofRefuted:
		return "the last run_finding_oracle of this retest did not reproduce the finding, so reproduced cannot be recorded on your reading alone. If it reproduces through a request the stored claim still describes, record that request and run the oracle with its traffic ID; otherwise record inconclusive and describe what you saw"
	}
	return ""
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
const (
	retesterAgentName        = "Finding Retest"
	retesterAgentDescription = "Started manually from the finding details; reads the original evidence and saves an independent retest verdict."
)

func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,$2,$3,'assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey, retesterAgentName, retesterAgentDescription).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'Built-in default','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}
