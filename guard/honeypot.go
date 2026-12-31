package guard

import (
	"math"
	"regexp"
	"strings"
	"time"
)

// HoneypotPolicyVersion versions the passive honeypot heuristic set.
const HoneypotPolicyVersion = "honeypot-passive-v1"

// HoneypotObservation carries structured target metadata (never arbitrary page
// prose or PageTitle, so documentation about honeypots does not false-positive).
type HoneypotObservation struct {
	URL          string              `json:"url,omitempty"`
	Technologies []string            `json:"technologies,omitempty"`
	ServiceName  string              `json:"service_name,omitempty"`
	Paths        []string            `json:"paths,omitempty"`
	Params       []HoneypotParameter `json:"params,omitempty"`
}

// HoneypotParameter carries parameter shape only (never values).
type HoneypotParameter struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	Type     string `json:"type,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
}

// NewHoneypotParameter extracts parameter shape from an untyped asset param map.
func NewHoneypotParameter(param map[string]any) HoneypotParameter {
	name, _ := param["name"].(string)
	location, _ := param["location"].(string)
	typ, _ := param["type"].(string)
	hidden, _ := param["hidden"].(bool)
	return HoneypotParameter{Name: name, Location: location, Type: typ, Hidden: hidden}
}

// HoneypotSignal records one weighted passive deception indicator.
type HoneypotSignal struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Evidence string  `json:"evidence"`
	Weight   float64 `json:"weight"`
}

// HoneypotAssessment is stored under assets.extra["honeypot"] and surfaced as
// an advisory warning when RiskLevel is "high".
type HoneypotAssessment struct {
	RiskLevel         string           `json:"risk_level"` // none | low | medium | high
	Confidence        float64          `json:"confidence"`
	Signals           []HoneypotSignal `json:"signals,omitempty"`
	RecommendedAction string           `json:"recommended_action,omitempty"`
	Reason            string           `json:"reason,omitempty"`
	PolicyVersion     string           `json:"policy_version"`
	ObservedAt        string           `json:"observed_at,omitempty"`
}

var honeypotProducts = map[string]string{
	"artexpot":   "ArtexPot",
	"beelzebub":  "Beelzebub",
	"conpot":     "Conpot",
	"cowrie":     "Cowrie",
	"dionaea":    "Dionaea",
	"glastopf":   "Glastopf",
	"honeytrap":  "Honeytrap",
	"kippo":      "Kippo",
	"opencanary": "OpenCanary",
	"t-pot":      "T-Pot",
	"tpot":       "T-Pot",
}

var (
	hpSourceControlPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:\.git/(?:config|head|index)|\.svn/entries|\.hg/store)(?:$|[?#])`)
	hpBackupPathRe        = regexp.MustCompile(`(?i)(?:^|/)(?:backup|backups|site|www|web|source|src|database|db)[^/]*\.(?:zip|tar|tgz|gz|bak|sql|dump|pkl|pickle)(?:$|[?#])`)
	hpCredPathRe          = regexp.MustCompile(`(?i)(?:^|/)(?:\.env|id_rsa|id_ed25519|credentials(?:\.json)?|secrets?\.(?:ya?ml|json))(?:$|[?#])`)
	hpPrivatePkgPathRe    = regexp.MustCompile(`(?i)(?:^|/)(?:private|internal|vendor)/(?:sdk|packages?|libs?)(?:/|$)`)
	hpTrapParamRe         = regexp.MustCompile(`(?i)\b(?:honeypot|canary|trap|decoy|bait|debug_backdoor)\b`)
)

// AssessHoneypot performs zero-I/O passive honeypot assessment. Known deception
// products yield RiskLevel="high" immediately; lure paths and hidden trap
// fields require corroboration so legitimate exposed .env/.git findings are
// never misclassified as honeypots on a single signal.
func AssessHoneypot(in HoneypotObservation) HoneypotAssessment {
	out := HoneypotAssessment{
		RiskLevel:     "none",
		PolicyVersion: HoneypotPolicyVersion,
		ObservedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	seen := map[string]bool{}
	add := func(id, title, evidence string, weight float64) {
		if seen[id] {
			return
		}
		seen[id] = true
		out.Signals = append(out.Signals, HoneypotSignal{
			ID: id, Title: title, Evidence: evidence, Weight: weight,
		})
	}

	products := append(append([]string{}, in.Technologies...), in.ServiceName)
	productHit := false
	for _, prod := range products {
		if label, ok := honeypotProducts[strings.ToLower(strings.TrimSpace(prod))]; ok {
			add("honeypot_product", "target declares known deception software", "technology fingerprint: "+label, 0.85)
			productHit = true
			break
		}
	}

	for _, p := range append(append([]string{}, in.Paths...), in.URL) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		switch {
		case hpSourceControlPathRe.MatchString(p):
			add("honeypot_source_lure", "target exposes source-control artifacts", "path matches source-control lure", 0.35)
		case hpBackupPathRe.MatchString(p):
			add("honeypot_backup_lure", "target exposes backup or serialized dump artifacts", "path matches backup/dump lure", 0.35)
		case hpCredPathRe.MatchString(p):
			add("honeypot_credential_lure", "target exposes credential-shaped artifacts", "path matches credential lure", 0.40)
		case hpPrivatePkgPathRe.MatchString(p):
			add("honeypot_package_lure", "target exposes private SDK or package directory", "path matches private package lure", 0.25)
		}
	}

	for _, param := range in.Params {
		name := strings.TrimSpace(param.Name)
		hidden := param.Hidden || strings.EqualFold(strings.TrimSpace(param.Type), "hidden")
		if hidden && hpTrapParamRe.MatchString(name) {
			add("honeypot_hidden_trap_field", "endpoint carries a hidden deception-named field", "hidden field matches trap indicator", 0.45)
			break
		}
	}

	if len(out.Signals) == 0 {
		return out
	}

	score := 0.0
	for _, s := range out.Signals {
		score += s.Weight
	}
	out.Confidence = math.Min(0.99, math.Round(score*100)/100)

	switch {
	case productHit || (len(out.Signals) >= 2 && out.Confidence >= 0.75):
		out.RiskLevel = "high"
		out.RecommendedAction = "verify_target_avoid_artifact_execution"
	case out.Confidence >= 0.40:
		out.RiskLevel = "medium"
		out.RecommendedAction = "observe_with_caution"
	default:
		out.RiskLevel = "low"
		out.RecommendedAction = "record_only"
	}
	out.Reason = out.Signals[0].Title
	return out
}
