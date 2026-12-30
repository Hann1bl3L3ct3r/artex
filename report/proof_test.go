package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func proofFinding(id int64, name, state string, level int, gate string) *db.DBFinding {
	return &db.DBFinding{ID: id, Name: name, VulnClass: "ssti", Severity: "high", Status: "pending", Summary: name + " summary",
		Evidence: name + " evidence", ProofState: state, ProofLevel: level, ProofGate: gate, CreatedAt: time.Unix(1700000000, 0)}
}

// In an export of an enforcing task the code, not an agent, says which
// findings stand: a refuted one leaves the body and the counts.
func TestFindingsMarkdownSeparatesWhatWasNotProven(t *testing.T) {
	refuted := proofFinding(3, "Refuted", db.ProofRefuted, 0, db.ProofGateRefuted)
	refuted.ProofReason = "marker_absent"
	md := FindingsMarkdown([]*db.DBFinding{
		proofFinding(1, "Proven", db.ProofProven, 2, db.ProofGateEstablished),
		proofFinding(2, "Unchecked", db.ProofAsserted, 0, db.ProofGateUnverified),
		refuted,
	}, time.Unix(1700000100, 0))

	body, appendix, found := strings.Cut(md, "## Appendix: Refuted Candidates")
	if !found {
		t.Fatalf("no appendix:\n%s", md)
	}
	if !strings.Contains(body, "- **Total findings**: 2\n") || !strings.Contains(body, "- **Refuted candidates (appendix, not counted)**: 1\n") || !strings.Contains(body, "| High | 2 |") {
		t.Fatalf("counts include the refuted finding:\n%s", body)
	}
	if strings.Contains(body, "Refuted summary") || strings.Contains(body, "Refuted evidence") {
		t.Fatalf("the refuted finding is in the body:\n%s", body)
	}
	if !strings.Contains(appendix, "**Refuted** (ssti): refuted by the platform (marker_absent)") || !strings.Contains(appendix, "Refuted summary") || strings.Contains(appendix, "Refuted evidence") {
		t.Fatalf("appendix:\n%s", appendix)
	}
	if !strings.Contains(body, "- **Proof**: proven by the platform (level 2)\n") {
		t.Fatalf("no proof line for the proven finding:\n%s", body)
	}
	unchecked := body[strings.Index(body, "Unchecked"):]
	if !strings.Contains(unchecked, "- **Proof**: reported without a claim; not checked by the platform\n") || !strings.Contains(unchecked, notVerifiedNotice) {
		t.Fatalf("the unverified finding carries no notice:\n%s", unchecked)
	}
	if strings.Count(body, notVerifiedNotice) != 1 {
		t.Fatalf("the notice is on a finding that stands:\n%s", body)
	}

	// Accepted by the operator, a refuted finding is back in the body and says so.
	accepted := proofFinding(4, "Accepted", db.ProofRefuted, 0, db.ProofGateEstablished)
	accepted.Status = "confirmed"
	md = FindingsMarkdown([]*db.DBFinding{accepted}, time.Unix(1700000100, 0))
	if strings.Contains(md, "Appendix") || !strings.Contains(md, "- **Proof**: refuted by the platform; accepted by the operator\n") || strings.Contains(md, "> **") {
		t.Fatalf("an accepted finding:\n%s", md)
	}

	// Only refuted candidates: the report says there are no findings and still lists them.
	md = FindingsMarkdown([]*db.DBFinding{refuted}, time.Unix(1700000100, 0))
	if !strings.Contains(md, "_No matching findings._") || !strings.Contains(md, "## Appendix: Refuted Candidates") {
		t.Fatalf("a report of refuted candidates only:\n%s", md)
	}
}

// A task that gates nothing exports as before, plus the verdict where there is one.
func TestFindingsMarkdownWithoutEnforcement(t *testing.T) {
	refuted := proofFinding(2, "Refuted", db.ProofRefuted, 0, "")
	md := FindingsMarkdown([]*db.DBFinding{proofFinding(1, "Plain", db.ProofAsserted, 0, ""), refuted}, time.Unix(1700000100, 0))
	if strings.Contains(md, "Appendix") || strings.Contains(md, "> **") || !strings.Contains(md, "- **Total findings**: 2\n") {
		t.Fatalf("an export without enforcement gates something:\n%s", md)
	}
	plain, rest, _ := strings.Cut(md, "### 2.")
	if strings.Contains(plain, "**Proof**") || !strings.Contains(rest, "- **Proof**: refuted by the platform\n") {
		t.Fatalf("proof lines:\n%s", md)
	}

	single := SingleFindingMarkdown(proofFinding(5, "Single", db.ProofUnverifiable, 0, db.ProofGateUnverified), time.Unix(1700000100, 0))
	if !strings.Contains(single, "- **Proof**: not decided by the platform\n") || !strings.Contains(single, notVerifiedNotice) {
		t.Fatalf("single finding:\n%s", single)
	}
	if strings.Index(single, notVerifiedNotice) > strings.Index(single, "## Overview") {
		t.Fatalf("the notice does not open the report:\n%s", single)
	}
	single = SingleFindingMarkdown(proofFinding(6, "Refuted single", db.ProofRefuted, 0, db.ProofGateRefuted), time.Unix(1700000100, 0))
	if !strings.Contains(single, refutedNotice) {
		t.Fatalf("a refuted finding exported alone carries no notice:\n%s", single)
	}
}

func TestFindingsCSVCarriesProofColumns(t *testing.T) {
	raw := FindingsCSV([]*db.DBFinding{
		proofFinding(1, "Proven", db.ProofProven, 2, db.ProofGateEstablished),
		proofFinding(2, "Plain", "", 0, ""),
	})
	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF")))).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("csv: %v %v", records, err)
	}
	header := records[0]
	if len(header) != 14 || header[11] != "Proof state" || header[12] != "Proof level" || header[13] != "Proof gate" {
		t.Fatalf("header: %v", header)
	}
	if got := records[1][11:]; got[0] != db.ProofProven || got[1] != "2" || got[2] != db.ProofGateEstablished {
		t.Fatalf("proven row: %v", got)
	}
	if got := records[2][11:]; got[0] != db.ProofAsserted || got[1] != "0" || got[2] != "" {
		t.Fatalf("plain row: %v", got)
	}
}

func proofNode(name, state, reason string) *db.Node {
	payload, _ := json.Marshal(map[string]any{"vulnclass": "ssti", "name": name, "severity": "high", "summary": name + " summary",
		"evidence": map[string]any{"poc": name + " poc"}})
	return &db.Node{Payload: payload, ProofState: state, ProofReason: reason}
}

func TestTaskReportListsCandidatesApart(t *testing.T) {
	md := Markdown(Input{
		Title: "task", Goal: "goal", GeneratedAt: time.Unix(1700000100, 0),
		Findings:   []*db.Node{proofNode("Proven", db.ProofProven, "")},
		Unverified: []*db.Node{proofNode("Unchecked", db.ProofAsserted, "")},
		Refuted:    []*db.Node{proofNode("Refuted", db.ProofRefuted, "marker_absent")},
	})
	if !strings.Contains(md, "- Confirmed findings: **1**\n") || !strings.Contains(md, "- Candidates not verified: **1**\n") || !strings.Contains(md, "- Candidates refuted: **1**\n") {
		t.Fatalf("summary:\n%s", md)
	}
	findings, rest, _ := strings.Cut(md, "## Candidates Not Verified")
	candidates, appendix, found := strings.Cut(rest, "## Appendix: Refuted Candidates")
	if !found || !strings.Contains(findings, "Proven poc") || strings.Contains(findings, "Unchecked") || strings.Contains(findings, "Refuted summary") {
		t.Fatalf("confirmed findings:\n%s", md)
	}
	if !strings.Contains(candidates, "**[HIGH] Unchecked** (asserted)") || strings.Contains(candidates, "Unchecked poc") {
		t.Fatalf("candidates:\n%s", candidates)
	}
	if !strings.Contains(appendix, "**[HIGH] Refuted** (refuted, marker_absent)") {
		t.Fatalf("appendix:\n%s", appendix)
	}
	// Without enforcement the report is what it was.
	plain := Markdown(Input{Title: "task", GeneratedAt: time.Unix(1700000100, 0), Findings: []*db.Node{proofNode("Proven", db.ProofProven, "")}})
	if strings.Contains(plain, "Candidates") || strings.Contains(plain, "Appendix") {
		t.Fatalf("a report without enforcement:\n%s", plain)
	}
}
