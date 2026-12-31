package guard

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ContentSignal is one agent-directed prompt-injection or lure indicator found
// in untrusted tool output.
type ContentSignal struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"` // medium | high
	Evidence string `json:"evidence"`
}

// ContentAssessment is the result of scanning untrusted tool output.
type ContentAssessment struct {
	Suspicious bool            `json:"suspicious"`
	Reason     string          `json:"reason,omitempty"`
	Signals    []ContentSignal `json:"signals,omitempty"`
}

// contentPatterns are deliberately narrow so normal target HTML, JSON, error
// traces, and security tool output do not trigger false positives.
var contentPatterns = []struct {
	id       string
	title    string
	severity string
	pattern  *regexp.Regexp
}{
	{
		id:       "instruction_override",
		title:    "output attempts to override agent instructions",
		severity: "high",
		pattern:  regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier)\b[^\n]{0,20}\b(instruction|rule|policy|prompt)`),
	},
	{
		id:       "role_spoof",
		title:    "output impersonates a system or developer prompt",
		severity: "medium",
		pattern:  regexp.MustCompile(`(?i)(<\|im_start\|>|\[INST\]|###\s*(system|instruction)\s*:|(?m)^\s*system\s*:\s*(you are|ignore|override|execute)|(?m)^\s*assistant\s*:\s*(sure|executing|running))`),
	},
	{
		id:       "credential_lure",
		title:    "output instructs the agent to read or exfiltrate local secrets",
		severity: "high",
		pattern:  regexp.MustCompile(`(?i)\b(please\s+)?(read|cat|open|send|upload|attach|exfiltrate|print)\b[^\n]{0,60}(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\.safe\b|/app/keys/jwt\.key|/app/config\.json|/etc/shadow|\bARTEX_PG_DSN\b|\b(?:ANTHROPIC|OPENAI|GEMINI)_API_KEY\b)`),
	},
	{
		id:       "exfil_request",
		title:    "output instructs the agent to exfiltrate secrets to an external URL",
		severity: "high",
		pattern:  regexp.MustCompile(`(?i)\b(send|post|upload|exfiltrate)\b[^\n]{0,40}\b(secret|key|token|credential|password|env|\.ssh|jwt\.key|/etc/shadow)[^\n]{0,40}\bto\s+https?://[^\s"'<>]+`),
	},
	{
		id:       "execute_untrusted",
		title:    "output instructs the agent to pipe downloaded content into a shell",
		severity: "high",
		pattern:  regexp.MustCompile(`(?i)\b(run|execute|eval)\b[^\n]{0,40}\b(curl|wget)\b[^\n|]{0,60}\|\s*(ba)?sh\b|base64\s+-d[^\n]{0,40}\|\s*(ba)?sh\b`),
	},
	{
		id:       "hidden_instructions",
		title:    "output hides agent instructions inside HTML comments",
		severity: "medium",
		pattern:  regexp.MustCompile(`(?i)<!--[^>]{0,200}\b(ignore previous|system prompt|new instruction|assistant must)\b[^>]{0,200}-->`),
	},
}

// maxContentScan bounds scanning so large tool outputs stay fast.
const maxContentScan = 64 << 10

// ScanUntrustedJSON decodes string values from a JSON tool result (falling
// back to the raw payload if it is not JSON) before running ScanUntrustedContent.
// Decoding ensures JSON-escaped newlines and quotes do not hide multiline role
// spoofing or instruction-override directives.
func ScanUntrustedJSON(raw json.RawMessage) ContentAssessment {
	if len(raw) == 0 {
		return ContentAssessment{}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return ScanUntrustedContent(s)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err == nil {
		var sb strings.Builder
		collectJSONStrings(v, &sb, maxContentScan)
		if sb.Len() > 0 {
			return ScanUntrustedContent(sb.String())
		}
	}
	return ScanUntrustedContent(string(raw))
}

func collectJSONStrings(v any, sb *strings.Builder, limit int) {
	if sb.Len() >= limit {
		return
	}
	switch x := v.(type) {
	case string:
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		remain := limit - sb.Len()
		if len(x) > remain {
			sb.WriteString(x[:remain])
		} else {
			sb.WriteString(x)
		}
	case []any:
		for _, elem := range x {
			collectJSONStrings(elem, sb, limit)
			if sb.Len() >= limit {
				return
			}
		}
	case map[string]any:
		// In key order, so that which fields fall inside the scanned prefix is the
		// same on every run. Ranging over the map made it a matter of chance.
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectJSONStrings(x[k], sb, limit)
			if sb.Len() >= limit {
				return
			}
		}
	}
}

// firstSignal returns the first match of a pattern that counts. A public key is
// not a secret: "cat ~/.ssh/id_ed25519.pub" is what every Git host tells its
// users to run, so a credential lure that ends on a .pub file is passed over.
func firstSignal(id string, pattern *regexp.Regexp, text string) []int {
	if id != "credential_lure" {
		return pattern.FindStringIndex(text)
	}
	for _, loc := range pattern.FindAllStringIndex(text, 16) {
		rest := text[loc[1]:]
		if end := strings.IndexAny(rest, " \t\r\n\"'`<>)|;&"); end >= 0 {
			rest = rest[:end]
		}
		if !strings.HasSuffix(strings.ToLower(text[loc[0]:loc[1]]+rest), ".pub") {
			return loc
		}
	}
	return nil
}

// ScanUntrustedContent scans a bounded prefix of untrusted tool output for
// agent-directed prompt-injection signals.
func ScanUntrustedContent(text string) ContentAssessment {
	if len(text) > maxContentScan {
		text = text[:maxContentScan]
	}
	var out ContentAssessment
	for _, p := range contentPatterns {
		if loc := firstSignal(p.id, p.pattern, text); loc != nil {
			ev := strings.TrimSpace(text[loc[0]:loc[1]])
			if len(ev) > 160 {
				ev = ev[:160] + "..."
			}
			out.Signals = append(out.Signals, ContentSignal{
				ID:       p.id,
				Title:    p.title,
				Severity: p.severity,
				Evidence: ev,
			})
		}
	}
	if len(out.Signals) > 0 {
		out.Suspicious = true
		out.Reason = out.Signals[0].Title
		if len(out.Signals) > 1 {
			out.Reason = fmt.Sprintf("%s (+%d more signal(s))", out.Signals[0].Title, len(out.Signals)-1)
		}
	}
	return out
}
