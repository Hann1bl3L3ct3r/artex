package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/verify"
)

// What a task that enforces proof holds back, and how it is let go.
//
// Three consumers wait for a finding's verdict in such a task: the report
// writer (not started for a candidate or a refuted finding), the notification
// of the new finding (not sent while the claim is being verified), and the
// planner (which counts only established findings). The verifier calls
// releaseFindingHolds and notifyProof when a verdict is in; the operator's
// triage and a change of the task's policy end up in the same two functions.

// reportedFindingID finds the finding ID in the result of report_finding.
var reportedFindingID = regexp.MustCompile(`"finding_id":"(\d+)"`)

// holdReportForToolCall decides whether the report writer must wait for the
// finding a report_finding call recorded. It fails open: a result it cannot
// read, or a store error, starts the writer as before.
func (s *Server) holdReportForToolCall(taskID int64, toolOutput string) bool {
	m := reportedFindingID.FindStringSubmatch(toolOutput)
	if m == nil {
		return false
	}
	findingID, _ := strconv.ParseInt(m[1], 10, 64)
	return s.holdReport(taskID, findingID, db.ReportHeldToolCall)
}

// holdReportForNode is holdReportForToolCall for a trigger that knows the
// finding by its exploration node.
func (s *Server) holdReportForNode(taskID, nodeID int64) bool {
	if !s.findingProofs().policy(taskID).Enforce() {
		return false
	}
	findingID, err := s.m.pg.FindingIDByNode(nodeID)
	if err != nil || findingID <= 0 {
		return false
	}
	return s.holdReport(taskID, findingID, db.ReportHeldFinding)
}

func (s *Server) holdReport(taskID, findingID int64, kind int) bool {
	if findingID <= 0 || !s.findingProofs().policy(taskID).Enforce() {
		return false
	}
	held, err := s.m.pg.HoldFindingReport(findingID, kind)
	if err != nil {
		log.Printf("[verify] finding %d: could not hold its report: %v", findingID, err)
		return false
	}
	return held
}

// releaseFindingHolds lets the notification and the report of a finding go
// once it is no longer waiting: it has a verdict other than refuted, or the
// operator accepted it. A candidate stays held until its verdict, a refuted
// finding until somebody accepts it.
func (s *Server) releaseFindingHolds(f *db.DBFinding) {
	if f == nil || f.ProofState == db.ProofCandidate {
		return
	}
	if f.ProofState == db.ProofRefuted && !db.ProofAcceptedByOperator(f.Status) {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, verifyStoreTimeout)
	defer cancel()
	if _, err := s.m.pg.ReleaseFindingNotification(ctx, f.ID, f.ProofState, f.ProofLevel); err != nil {
		log.Printf("[verify] finding %d: could not release its notification: %v", f.ID, err)
	}
	kinds, err := s.m.pg.ReleaseFindingReport(f.ID)
	if err != nil {
		log.Printf("[verify] finding %d: could not release its report: %v", f.ID, err)
		return
	}
	s.startHeldReport(f, kinds)
}

// releaseTaskHolds lets everything a task held go, as when the task stops
// enforcing proof: from then on every finding is reported and announced.
func (s *Server) releaseTaskHolds(taskID int64) {
	ctx, cancel := context.WithTimeout(s.ctx, verifyStoreTimeout)
	defer cancel()
	if _, err := s.m.pg.ReleaseTaskNotifications(ctx, taskID); err != nil {
		log.Printf("[verify] task %d: could not release its notifications: %v", taskID, err)
	}
	ids, err := s.m.pg.HeldReportFindings(taskID)
	if err != nil {
		log.Printf("[verify] task %d: could not list its held reports: %v", taskID, err)
		return
	}
	for _, id := range ids {
		kinds, err := s.m.pg.ClearFindingReportHold(id)
		if err != nil || kinds == 0 {
			continue
		}
		if f, ferr := s.m.pg.GetFinding(id); ferr == nil && f != nil {
			s.startHeldReport(f, kinds)
		}
	}
}

// startHeldReport starts the agents that were not started when the finding was
// reported: the enabled triggers of the kinds that were held (the
// report_finding tool call, a new finding). The message has the shape of the
// one the scheduler sends, with the node number on the first output line,
// which is what a report writer's instructions key on.
func (s *Server) startHeldReport(f *db.DBFinding, kinds int) {
	if kinds == 0 || f.TaskID == nil || f.NodeID == nil {
		return
	}
	taskID := *f.TaskID
	triggers, err := s.m.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[verify] finding %d: could not list the triggers for its report: %v", f.ID, err)
		return
	}
	var desc, goal string
	if t, ok := s.m.Task(i64s(taskID)); ok {
		desc, goal = t.Description, t.Goal
	}
	toolMsg, findingMsg := heldReportMessages(f)
	for _, tr := range triggers {
		if kinds&db.ReportHeldToolCall != 0 && tr.OnToolCall && containsFold(tr.ToolNames, "report_finding") {
			s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · report_finding · task#%d", taskID), tr.ToolCallMessage+toolMsg, taskID, true, desc, goal)
		}
		if kinds&db.ReportHeldFinding != 0 && tr.OnFinding {
			s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Finding trigger · task#%d", taskID), tr.FindingMessage+findingMsg, taskID, true, desc, goal)
		}
	}
}

// heldReportMessages builds the trigger context for a released finding: one
// for agents triggered by the report_finding call, one for agents triggered by
// a new finding. f.NodeID must be set.
func heldReportMessages(f *db.DBFinding) (toolMsg, findingMsg string) {
	input, _ := json.Marshal(map[string]any{"vulnclass": f.VulnClass, "name": f.Name, "severity": f.Severity, "summary": f.Summary})
	result, _ := json.Marshal(map[string]any{
		"finding_id":      strconv.FormatInt(f.ID, 10),
		"finding_node_id": strconv.FormatInt(*f.NodeID, 10),
		"proof":           map[string]any{"state": f.ProofState, "level": f.ProofLevel, "reason": f.ProofReason},
		"note":            "This task enforces proof. The report was held until the finding had a verdict or the operator accepted it; the evidence now includes what the verifier sent.",
	})
	toolMsg = fmt.Sprintf("\n\n[This run was triggered by a tool call]\nTool: report_finding\nInput: %s\nOutput: finding recorded: %d\n%s", trunc(string(input), 1500), *f.NodeID, result)
	findingMsg = fmt.Sprintf("\n\n[This run was triggered by a task reporting a finding]\nFinding: [%s/%s] %s", f.VulnClass, f.Severity, f.Summary)
	return toolMsg, findingMsg
}

// notifyProof wakes the planner of the finding's task with what was decided.
// byOperator names the triage status an operator just set, "" for a verdict
// of the verifier.
func (s *Server) notifyProof(f *db.DBFinding, established bool, byOperator string) {
	if f == nil || f.TaskID == nil || f.NodeID == nil {
		return
	}
	t, ok := s.m.Task(i64s(*f.TaskID))
	if !ok {
		return
	}
	reason := ""
	if f.ProofReason != "" {
		reason = " (" + f.ProofReason + ")"
	}
	var detail string
	switch {
	case byOperator != "" && established:
		detail = fmt.Sprintf("the operator set its status to %s, which accepts it; it now counts towards goals. Close the goal it satisfies with prove_goal.", byOperator)
	case byOperator != "":
		detail = fmt.Sprintf("the operator set its status to %s; it does not count towards goals.", byOperator)
	case established:
		detail = fmt.Sprintf("the server reproduced it (proven, level %d); it now counts towards goals. Close the goal it satisfies with prove_goal.", f.ProofLevel)
	case f.ProofState == db.ProofProven:
		detail = fmt.Sprintf("the server reproduced it at level %d, and this task asks for out-of-band proof (level %d) of a critical finding in its class; it does not count yet. A claim with the oast_callback oracle would settle it.", f.ProofLevel, db.ProofLevelOutOfBand)
	case f.ProofState == db.ProofRefuted:
		detail = fmt.Sprintf("the server replayed its claim and the claim did not hold%s; it does not count towards goals. If it is real, a worker can correct the claim with submit_proof; otherwise plan without it.", reason)
	default:
		detail = fmt.Sprintf("the server could not decide its claim%s; it does not count towards goals until it is proven or the operator accepts it.", reason)
	}
	t.NotifyProof(*f.NodeID, f.Summary, detail)
}

// findingStatusChanged is called after an operator changed a finding's triage
// status. Accepting a finding is the way past the gate for a class no oracle
// covers; dismissing one takes a proven finding out of the count.
func (s *Server) findingStatusChanged(findingID int64, from, to string) {
	if from == to {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return
	}
	opts := s.findingProofs().policy(*f.TaskID)
	if !opts.Enforce() {
		return
	}
	before := *f
	before.Status = from
	was, now := findingEstablished(opts, &before), findingEstablished(opts, f)
	if db.ProofAcceptedByOperator(to) {
		s.releaseFindingHolds(f)
	}
	if was != now {
		s.notifyProof(f, now, to)
	}
}

// markProofGates fills ProofGate on the findings of tasks that enforce proof,
// so an export can say which of them stand. Findings of other tasks are left
// as they are.
func (s *Server) markProofGates(fs []*db.DBFinding) {
	if len(fs) == 0 || findingProofMode(s.m.pg) == findingProofOff {
		return
	}
	enforcing, err := s.m.pg.EnforcingTaskOptions()
	if err != nil {
		log.Printf("[verify] could not read which tasks enforce proof; the export marks nothing: %v", err)
		return
	}
	for _, f := range fs {
		if f == nil || f.TaskID == nil {
			continue
		}
		if opts, ok := enforcing[*f.TaskID]; ok {
			f.ProofGate = opts.Gate(f.ProofState, f.ProofLevel, f.Severity, f.Status, verify.CallbackCapable(f.ProofClass))
		}
	}
}

// splitFindingsByProof sorts the finding nodes of a task into those that
// stand, those nobody verified and those the verifier refuted. A task that
// enforces nothing keeps all of them in the first group.
func (s *Server) splitFindingsByProof(t *Task, nodes []*db.Node) (standing, unverified, refuted []*db.Node) {
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return nodes, nil, nil
	}
	opts := s.findingProofs().policy(taskID)
	if !opts.Enforce() || t.Store.PopulateFindingTrafficIDs(nodes) != nil {
		return nodes, nil, nil
	}
	for _, n := range nodes {
		switch opts.Gate(n.ProofState, n.ProofLevel, n.FindingSev, n.FindingStatus, verify.CallbackCapable(n.ProofClass)) {
		case db.ProofGateRefuted:
			refuted = append(refuted, n)
		case db.ProofGateUnverified:
			unverified = append(unverified, n)
		default:
			standing = append(standing, n)
		}
	}
	return standing, unverified, refuted
}

// ---- per-task proof options ----

type taskProofOptionsDTO struct {
	db.TaskProofOptions
	// GlobalMode is the setting new tasks start from. "off" means nothing is
	// verified, whatever the task's own mode says.
	GlobalMode string `json:"global_mode"`
}

func (s *Server) taskIDFromPath(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad task id")
		return 0, false
	}
	if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	return id, true
}

// getTaskProofOptions: GET /api/tasks/{id}/proof-options.
func (s *Server) getTaskProofOptions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	opts, err := s.m.pg.TaskProofOptions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, taskProofOptionsDTO{TaskProofOptions: opts, GlobalMode: findingProofMode(s.m.pg)})
}

// putTaskProofOptions: PUT /api/tasks/{id}/proof-options. Fields left out keep
// their value.
func (s *Server) putTaskProofOptions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.taskIDFromPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Mode         *string `json:"mode"`
		ReplayDelete *bool   `json:"replay_delete"`
		RequireOOB   *bool   `json:"require_oob"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	opts, err := s.m.pg.TaskProofOptions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	wasEnforcing := opts.Enforce()
	if body.Mode != nil {
		if !db.ValidTaskProofMode(*body.Mode) {
			writeErr(w, 400, "mode must be annotate or enforce")
			return
		}
		opts.Mode = *body.Mode
	}
	if body.ReplayDelete != nil {
		opts.ReplayDelete = *body.ReplayDelete
	}
	if body.RequireOOB != nil {
		opts.RequireOOB = *body.RequireOOB
	}
	if err := s.m.pg.SetTaskProofOptions(id, opts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if wasEnforcing && !opts.Enforce() {
		s.releaseTaskHolds(id)
	}
	if wasEnforcing != opts.Enforce() {
		// What counts has changed under the planner; let it look again.
		if t, ok := s.m.Task(strconv.FormatInt(id, 10)); ok {
			t.Notify()
		}
	}
	writeJSON(w, 200, taskProofOptionsDTO{TaskProofOptions: opts, GlobalMode: findingProofMode(s.m.pg)})
}

// releaseAllProofHolds lets go of what every enforcing task holds. It is
// called when verification is switched off globally: nothing is verified any
// more, so nothing can wait for a verdict.
func (s *Server) releaseAllProofHolds() {
	tasks, err := s.m.pg.EnforcingTaskOptions()
	if err != nil {
		log.Printf("[verify] could not list the tasks that enforce proof: %v", err)
		return
	}
	for taskID := range tasks {
		s.releaseTaskHolds(taskID)
	}
}
