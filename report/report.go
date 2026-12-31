// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Unverified and Refuted are filled only for a task that enforces proof:
	// findings the platform did not reproduce and no operator accepted, and
	// findings whose claim it replayed and found not to hold. Neither is a
	// confirmed finding and neither is counted as one.
	Unverified []*db.Node
	Refuted    []*db.Node
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Untitled task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(unspecified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	if len(in.Unverified) > 0 {
		fmt.Fprintf(&b, "- Candidates not verified: **%d**\n", len(in.Unverified))
	}
	if len(in.Refuted) > 0 {
		fmt.Fprintf(&b, "- Candidates refuted: **%d**\n", len(in.Refuted))
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities were confirmed in this run._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	if len(in.Unverified) > 0 {
		b.WriteString("## Candidates Not Verified\n\n")
		b.WriteString("This task enforces proof. The platform did not reproduce the findings below itself and no operator has accepted them. They are candidates, not confirmed findings.\n\n")
		writeCandidates(&b, in.Unverified)
	}
	if len(in.Refuted) > 0 {
		b.WriteString("## Appendix: Refuted Candidates\n\n")
		b.WriteString("The platform replayed the claim made for each of these and it did not hold. They are listed so a reviewer can see what was tried.\n\n")
		writeCandidates(&b, in.Refuted)
	}

	return b.String()
}

// writeCandidates lists findings that do not stand: title, proof state and
// summary, without the evidence that would make them read like findings.
func writeCandidates(b *strings.Builder, nodes []*db.Node) {
	for i, n := range nodes {
		f := parseFinding(n)
		state := nz(n.ProofState, db.ProofAsserted)
		if n.ProofReason != "" {
			state += ", " + n.ProofReason
		}
		fmt.Fprintf(b, "%d. **[%s] %s** (%s)", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")), state)
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(b, "\n   %s", strings.ReplaceAll(s, "\n", " "))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
