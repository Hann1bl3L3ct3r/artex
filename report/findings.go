package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Rendering for the Findings page "Export": renders a batch of findings table rows
// into a summary Markdown, a single-finding Markdown, or CSV. JSON is serialized by
// the server layer directly from the DTO, not here.

// sortFindingsForExport sorts by severity descending, then by time descending, matching the grouping of the summary report.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // a smaller sevRank is more severe
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle returns a readable finding title: name → class → "Uncategorized".
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// The proof notices below are written by this code and never by an agent: a
// report must not present a finding the platform could not reproduce as if it
// had been.
const (
	notVerifiedNotice = "> **Not verified.** The platform did not reproduce this finding itself and no operator has accepted it. Treat it as a candidate until one of the two has happened."
	refutedNotice     = "> **Refuted.** The platform replayed the claim made for this finding and it did not hold. It is kept for review and is not a confirmed finding."
)

// proofLine describes what the platform's verifier decided about a finding,
// or returns "" when there is nothing to say (a finding without a claim in a
// task that gates nothing).
func proofLine(f *db.DBFinding) string {
	state := f.ProofState
	if state == "" {
		state = db.ProofAsserted
	}
	if state == db.ProofAsserted && f.ProofGate == "" {
		return ""
	}
	text := state
	switch state {
	case db.ProofProven:
		text = fmt.Sprintf("proven by the platform (level %d)", f.ProofLevel)
	case db.ProofRefuted:
		text = "refuted by the platform"
	case db.ProofUnverifiable:
		text = "not decided by the platform"
	case db.ProofCandidate:
		text = "verification pending"
	case db.ProofAsserted:
		text = "reported without a claim; not checked by the platform"
	}
	if f.ProofReason != "" {
		text += " (" + f.ProofReason + ")"
	}
	if f.ProofGate == db.ProofGateEstablished && state != db.ProofProven {
		text += "; accepted by the operator"
	}
	return text
}

// proofNotice is the notice for a finding that does not stand in a task that
// enforces proof, "" for every other finding.
func proofNotice(f *db.DBFinding) string {
	switch f.ProofGate {
	case db.ProofGateUnverified:
		return notVerifiedNotice
	case db.ProofGateRefuted:
		return refutedNotice
	}
	return ""
}

// FindingsMarkdown combines a batch of findings into one summary report (summary +
// grouped by severity, each entry with class/status/task/evidence/detailed report).
// Findings a proof-enforcing task refuted are not counted and not listed with
// the others; they follow in an appendix.
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	all := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(all)
	items := make([]*db.DBFinding, 0, len(all))
	var refuted []*db.DBFinding
	for _, f := range all {
		if f.ProofGate == db.ProofGateRefuted {
			refuted = append(refuted, f)
			continue
		}
		items = append(items, f)
	}

	var b strings.Builder
	b.WriteString("# Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	if len(refuted) > 0 {
		fmt.Fprintf(&b, "- **Refuted candidates (appendix, not counted)**: %d\n", len(refuted))
	}
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	// Summary: counts per severity.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	if counts["unassessed"] > 0 {
		fmt.Fprintf(&b, "| Pending assessment | %d |\n", counts["unassessed"])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_No matching findings._\n")
		writeRefutedAppendix(&b, refuted)
		return b.String()
	}

	b.WriteString("## Finding Details\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
		if proof := proofLine(f); proof != "" {
			fmt.Fprintf(&b, "- **Proof**: %s\n", proof)
		}
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **Task**: %s\n", desc)
		}
		fmt.Fprintf(&b, "- **Found at**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if notice := proofNotice(f); notice != "" {
			fmt.Fprintf(&b, "%s\n\n", notice)
		}
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if rm := strings.TrimSpace(f.Remark); rm != "" {
			fmt.Fprintf(&b, "**Notes:**\n\n%s\n\n", rm)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**Evidence:**\n\n```\n%s\n```\n\n", e)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**Detailed report:**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	writeRefutedAppendix(&b, refuted)
	return b.String()
}

// writeRefutedAppendix lists the candidates a proof-enforcing task refuted:
// what was claimed and why it did not hold, without the evidence and report
// text that would make them read like findings.
func writeRefutedAppendix(b *strings.Builder, refuted []*db.DBFinding) {
	if len(refuted) == 0 {
		return
	}
	b.WriteString("## Appendix: Refuted Candidates\n\n")
	b.WriteString("These were reported in a task that enforces proof. The platform replayed the claim made for each and it did not hold. They are not counted above and are listed so a reviewer can see what was tried.\n\n")
	for i, f := range refuted {
		fmt.Fprintf(b, "%d. **%s**", i+1, findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(b, " (%s)", f.VulnClass)
		}
		fmt.Fprintf(b, ": %s", proofLine(f))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(b, "\n   %s", strings.ReplaceAll(s, "\n", " "))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// SingleFindingMarkdown renders a single finding as a standalone Markdown document (used for "one finding per file" packaging).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if proof := proofLine(f); proof != "" {
		fmt.Fprintf(&b, "- **Proof**: %s\n", proof)
	}
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if notice := proofNotice(f); notice != "" {
		fmt.Fprintf(&b, "%s\n\n", notice)
	}
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Overview\n\n%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		fmt.Fprintf(&b, "## Notes\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## Detailed Report\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename generates a safe .md filename for "one finding per file", such as
// `critical_SQL-Injection_#123.md`. Path separators and control characters are stripped
// to avoid illegal paths inside the zip.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	if f.ExportCaseID > 0 {
		name = fmt.Sprintf("case_%d_%s_%s", f.ExportCaseID, sev, title)
	}
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// Defensive: strip one more path layer to rule out zip slip.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV renders a batch of findings as CSV (with a UTF-8 BOM so Excel detects
// non-ASCII text correctly). It omits the long report/evidence full text and carries
// only summary-style fields; use the Markdown/JSON export when the full text is needed.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	// Proof gate: empty when the finding's task gates nothing on proof;
	// otherwise established, unverified or refuted.
	_ = w.Write([]string{"ID", "Name", "Class", "Severity", "Status", "Task", "Found at", "Summary", "Notes", "Traffic evidence count", "Traffic evidence IDs", "Proof state", "Proof level", "Proof gate"})
	for _, f := range items {
		id := fmt.Sprintf("%d", f.ID)
		if f.ExportCaseID > 0 {
			id = fmt.Sprintf("case:%d", f.ExportCaseID)
		}
		_ = w.Write([]string{
			csvSafeCell(id),
			csvSafeCell(findingTitle(f)),
			csvSafeCell(f.VulnClass),
			csvSafeCell(nz(f.Severity, "info")),
			csvSafeCell(nz(f.Status, "pending")),
			csvSafeCell(f.TaskDescription),
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			csvSafeCell(strings.TrimSpace(f.Summary)),
			csvSafeCell(strings.TrimSpace(f.Remark)),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
			csvSafeCell(nz(f.ProofState, db.ProofAsserted)), fmt.Sprint(f.ProofLevel), csvSafeCell(f.ProofGate),
		})
	}
	w.Flush()
	return buf.Bytes()
}

// csvSafeCell neutralizes spreadsheet formula injection (CSV/DDE) by prefixing
// a leading single quote when a cell starts with =, +, -, @, tab, or CR.
func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Linked Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("Evidence has changed; the detailed report is pending update.\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status code %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request](evidence/%d/%d/request.http) · [Response](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
