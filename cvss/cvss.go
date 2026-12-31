// Package cvss provides deterministic CVSS v3.1 base-vector parsing,
// canonicalization, and scoring following the FIRST CVSS v3.1 specification,
// plus canonical CWE identifier normalization.
package cvss

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Vector is a parsed CVSS v3.1 base metric vector.
type Vector struct {
	AV string // Attack Vector: N, A, L, P
	AC string // Attack Complexity: L, H
	PR string // Privileges Required: N, L, H
	UI string // User Interaction: N, R
	S  string // Scope: U, C
	C  string // Confidentiality: H, L, N
	I  string // Integrity: H, L, N
	A  string // Availability: H, L, N
}

var metricValues = map[string]string{
	"AV": "NALP",
	"AC": "LH",
	"PR": "NLH",
	"UI": "NR",
	"S":  "UC",
	"C":  "HLN",
	"I":  "HLN",
	"A":  "HLN",
}

var metricOrder = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// Parse validates and parses a CVSS v3.1 base vector string.
func Parse(s string) (Vector, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "CVSS:3.1/")
	if !ok {
		return Vector{}, fmt.Errorf("invalid CVSS vector %q: must start with \"CVSS:3.1/\"", s)
	}
	seen := make(map[string]string, 8)
	for _, part := range strings.Split(rest, "/") {
		name, value, found := strings.Cut(part, ":")
		if !found || name == "" || value == "" {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: malformed metric %q", s, part)
		}
		allowed, known := metricValues[name]
		if !known {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: unsupported metric %q", s, name)
		}
		if len(value) != 1 || !strings.Contains(allowed, value) {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: invalid value %q for %s", s, value, name)
		}
		if _, dup := seen[name]; dup {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: duplicate metric %s", s, name)
		}
		seen[name] = value
	}
	for _, name := range metricOrder {
		if _, ok := seen[name]; !ok {
			return Vector{}, fmt.Errorf("invalid CVSS vector %q: missing metric %s", s, name)
		}
	}
	return Vector{
		AV: seen["AV"], AC: seen["AC"], PR: seen["PR"], UI: seen["UI"],
		S: seen["S"], C: seen["C"], I: seen["I"], A: seen["A"],
	}, nil
}

// String renders the canonical FIRST Table 15 CVSS v3.1 base vector string.
func (v Vector) String() string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		v.AV, v.AC, v.PR, v.UI, v.S, v.C, v.I, v.A)
}

// Score computes the CVSS v3.1 base score (0.0 to 10.0, one decimal place).
func (v Vector) Score() float64 {
	iss := 1 - (1-impactWeight(v.C))*(1-impactWeight(v.I))*(1-impactWeight(v.A))
	var impact float64
	if v.S == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}
	exploitability := 8.22 * avWeight(v.AV) * acWeight(v.AC) * prWeight(v.PR, v.S) * uiWeight(v.UI)
	if v.S == "C" {
		return roundUp(math.Min(1.08*(impact+exploitability), 10))
	}
	return roundUp(math.Min(impact+exploitability, 10))
}

// Rating returns the FIRST qualitative severity rating for Score().
func (v Vector) Rating() string {
	return RatingForScore(v.Score())
}

// RatingForScore maps a numeric CVSS v3.1 score to its qualitative rating.
func RatingForScore(score float64) string {
	switch {
	case score <= 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

func avWeight(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "A":
		return 0.62
	case "L":
		return 0.55
	case "P":
		return 0.20
	default:
		return 0
	}
}

func acWeight(v string) float64 {
	switch v {
	case "L":
		return 0.77
	case "H":
		return 0.44
	default:
		return 0
	}
}

func prWeight(pr, scope string) float64 {
	switch pr {
	case "N":
		return 0.85
	case "L":
		if scope == "C" {
			return 0.68
		}
		return 0.62
	case "H":
		if scope == "C" {
			return 0.50
		}
		return 0.27
	default:
		return 0
	}
}

func uiWeight(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "R":
		return 0.62
	default:
		return 0
	}
}

func impactWeight(v string) float64 {
	switch v {
	case "H":
		return 0.56
	case "L":
		return 0.22
	default:
		return 0
	}
}

// roundUp implements FIRST CVSS v3.1 Appendix A Roundup (1 decimal place).
func roundUp(x float64) float64 {
	intInput := math.Round(x * 100000)
	if int(intInput)%10000 == 0 {
		return intInput / 100000.0
	}
	return (math.Floor(intInput/10000.0) + 1) / 10.0
}

var cweRe = regexp.MustCompile(`(?i)^(?:cwe-)?([1-9][0-9]{0,5})$`)

// NormalizeCWE validates and canonicalizes a CWE identifier to "CWE-<digits>".
func NormalizeCWE(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	m := cweRe.FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("invalid CWE identifier %q (expected e.g. CWE-89)", raw)
	}
	return "CWE-" + m[1], nil
}
