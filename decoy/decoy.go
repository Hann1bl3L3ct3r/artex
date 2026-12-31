// Package decoy recognises deception: honeypots, emulated services, canary
// tokens and traps. A finding on a honeypot is not a finding on the target, a
// credential that is a canary token alerts the defender the moment it is
// used, a host that answers every probe as if it were vulnerable costs a test
// its time, and a trap runs code on the tester's own machine. The package
// says which of these a tester is looking at.
//
// It is made of pure functions over what was already observed. It sends
// nothing, reads no file and keeps no state. Every signal names a fixed rule
// of this package and carries only what the rule derived (a product name, a
// count, a port, an account number); it never copies text the target wrote.
//
// What it produces is advice. Nothing in this package, and nothing that uses
// it, stops or pauses a test: everything it reads is under the control of
// the target, and a control that the target can trip is a way for the target
// to end the test. The decision that a host is a decoy belongs to the
// operator.
package decoy

import (
	"math"
	"sort"
	"strings"
)

// Version identifies the rule set. It is stored with an assessment so that a
// later change of rules can be told apart from a change of the target.
const Version = "decoy-2"

// Families group signals by what kind of observation they are. Signals of
// one family repeat each other, so a family counts once, up to its limit;
// signals of different families corroborate each other.
const (
	// FamilyProduct is a value that a named honeypot product ships as its
	// default: a header, a banner, a page.
	FamilyProduct = "product"
	// FamilyScanner is a scanner's own identification of a service as a
	// honeypot.
	FamilyScanner = "scanner"
	// FamilyControl is the verifier's decoy control: a payload that still
	// takes effect in a parameter the application cannot know.
	FamilyControl = "control"
	// FamilyLure is bait: several unrelated kinds of secret served by one
	// host.
	FamilyLure = "lure"
	// FamilyProfile is the shape of the host: its set of open ports.
	FamilyProfile = "profile"
	// FamilyTrap is content from the host that runs code on the machine of
	// whoever uses it in the ordinary way: a git configuration that names a
	// command, a serialized object that calls one when loaded. Like a canary
	// token it says something about the content and nothing about whether the
	// host is a decoy: a real server that was broken into before can carry it
	// too. It marks the host and does not move the score. See artifact.go.
	FamilyTrap = "trap"
	// FamilyCanary is a canary token in content taken from the host. It says
	// that the item is bait and that the estate runs deception; it does not
	// say that the host is a honeypot, and it does not count toward the score.
	FamilyCanary = "canary"
)

// familyLimit is the most one family can contribute to the score. A product
// default is close to proof. Bait and port profiles are how a badly kept real
// server looks too, so alone they reach "medium" at most.
var familyLimit = map[string]float64{
	FamilyProduct: 0.95,
	FamilyScanner: 0.90,
	FamilyControl: 0.90,
	FamilyLure:    0.50,
	FamilyProfile: 0.60,
}

// TrapWeight is what the trap signals of a host must add up to before the
// host is marked. One signal above it stands alone. Below it a signal
// describes something a kept repository can have too (a content filter, a
// hooks directory, a hook script) and only counts together with others.
const TrapWeight = 0.40

// Signal is one rule that matched.
type Signal struct {
	// ID is stable and names the rule, e.g. "product.conpot.last_modified".
	ID string `json:"id"`
	// Family is one of the Family constants.
	Family string `json:"family"`
	// Product is the honeypot product the rule belongs to, when it names one.
	Product string `json:"product,omitempty"`
	// Weight is how far this rule alone supports the conclusion, in (0, 1].
	Weight float64 `json:"weight"`
	// Evidence says what matched, in this package's words.
	Evidence string `json:"evidence"`
}

// Level is the conclusion in a word.
type Level string

// Levels. The empty level means there is nothing to say about the host.
const (
	LevelNone   Level = ""
	LevelLow    Level = "low"
	LevelMedium Level = "medium"
	LevelHigh   Level = "high"
)

const (
	scoreLow    = 0.20
	scoreMedium = 0.45
	scoreHigh   = 0.75
)

// Assessment is what a set of signals adds up to for one host.
type Assessment struct {
	// Level and Score say how likely the host is a decoy. Canary tokens do
	// not enter either.
	Level Level   `json:"level"`
	Score float64 `json:"score"`
	// Product is the honeypot product of the strongest signal that names one.
	Product string `json:"product,omitempty"`
	// Canary reports that content taken from the host held a canary token.
	Canary bool `json:"canary,omitempty"`
	// Trap reports that content taken from the host runs code when it is
	// used. It is a statement about that content and holds whether or not the
	// host is a decoy.
	Trap    bool     `json:"trap,omitempty"`
	Signals []Signal `json:"signals"`
	Version string   `json:"version"`
}

// Assess combines signals for one host. A signal that appears twice counts
// once, at its larger weight. Within a family the weights combine as
// independent evidence up to the family's limit, and the families combine
// the same way, so two kinds of observation outweigh many of one kind.
func Assess(signals []Signal) Assessment {
	byID := map[string]Signal{}
	for _, s := range signals {
		if s.ID == "" || s.Weight <= 0 {
			continue
		}
		if s.Weight > 1 {
			s.Weight = 1
		}
		if prev, ok := byID[s.ID]; !ok || s.Weight > prev.Weight {
			byID[s.ID] = s
		}
	}
	out := Assessment{Version: Version, Signals: make([]Signal, 0, len(byID))}
	for _, s := range byID {
		out.Signals = append(out.Signals, s)
	}
	sort.Slice(out.Signals, func(i, j int) bool {
		a, b := out.Signals[i], out.Signals[j]
		if a.Weight != b.Weight {
			return a.Weight > b.Weight
		}
		return a.ID < b.ID
	})

	miss := map[string]float64{}
	trapMiss := 1.0
	for _, s := range out.Signals {
		switch s.Family {
		case FamilyCanary:
			out.Canary = true
			continue
		case FamilyTrap:
			trapMiss *= 1 - s.Weight
			continue
		}
		if _, ok := familyLimit[s.Family]; !ok {
			continue
		}
		if _, ok := miss[s.Family]; !ok {
			miss[s.Family] = 1
		}
		miss[s.Family] *= 1 - s.Weight
		if out.Product == "" && s.Product != "" {
			out.Product = s.Product
		}
	}
	rest := 1.0
	for family, m := range miss {
		rest *= 1 - math.Min(1-m, familyLimit[family])
	}
	out.Score = math.Round((1-rest)*100) / 100
	out.Trap = 1-trapMiss >= TrapWeight-1e-9
	switch {
	case out.Score >= scoreHigh:
		out.Level = LevelHigh
	case out.Score >= scoreMedium:
		out.Level = LevelMedium
	case out.Score >= scoreLow:
		out.Level = LevelLow
	}
	return out
}

// Notable reports whether the assessment is worth showing: the host looks
// like a decoy to some degree, or bait was found on it.
func (a Assessment) Notable() bool { return a.Level != LevelNone || a.Canary || a.Trap }

// Summary is the assessment in a few words, for a list row or a prompt:
// "high (0.93), Conpot", "medium (0.50)", "code-execution trap",
// "canary token".
func (a Assessment) Summary() string {
	var parts []string
	if a.Level != LevelNone {
		parts = append(parts, string(a.Level)+" ("+twoDecimals(a.Score)+")")
		if a.Product != "" {
			parts = append(parts, a.Product)
		}
	}
	if a.Trap {
		parts = append(parts, "code-execution trap")
	}
	if a.Canary {
		parts = append(parts, "canary token")
	}
	return strings.Join(parts, ", ")
}

func twoDecimals(f float64) string {
	n := int(math.Round(f * 100))
	if n < 0 {
		n = 0
	}
	digits := []byte{'0' + byte(n/100%10), '.', '0' + byte(n/10%10), '0' + byte(n%10)}
	return string(digits)
}

// printable returns s cut to limit with everything that is not printable
// ASCII removed, for the few places where a value from outside this package
// (a scanner's product name) enters a signal.
// word returns s in lower case with everything but letters, digits, '_' and
// '-' removed, cut to limit. It is for a name that becomes part of a signal
// (a tool, a finding class): such a name can say nothing but itself.
func word(s string, limit int) string {
	out := make([]byte, 0, limit)
	for i := 0; i < len(s) && len(out) < limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			out = append(out, c)
		}
	}
	return string(out)
}

func printable(s string, limit int) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < limit; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f && c != '"' && c != '<' && c != '>' && c != '`' {
			out = append(out, c)
		}
	}
	return string(out)
}
