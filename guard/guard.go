// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [Built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
	actool "github.com/Autumn-27/norma/tool"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	taint       *Taint                 // tracks untrusted-content prompt-injection taint per agent
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{
		attrib:      map[string]int{},
		interceptor: ic,
		taint:       NewTaint(15*time.Minute, 128),
	}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Taint returns the untrusted-content taint tracker attached to this Guard.
func (g *Guard) Taint() *Taint { return g.taint }

// taintKey names what a mark applies to: the agent whose context holds the
// suspicious text. In a task that is one worker on one intent, so the other
// workers of the task carry on; a mark on the whole task stopped all of them
// for something only one of them had read.
func taintKey(ctx context.Context) string {
	if tid := intercept.TaskIDFromContext(ctx); tid != "" {
		if agent := intercept.AgentNameFromContext(ctx); agent != "" {
			return "task:" + tid + "/" + agent
		}
		return "task:" + tid
	}
	if cid := intercept.ConvIDFromContext(ctx); cid > 0 {
		return "conv:" + strconv.FormatInt(cid, 10)
	}
	return "default"
}

func isUntrustedOutputTool(name string) bool {
	switch name {
	case "Bash", "WebFetch", "Read", "traffic_get", "traffic_blob", "shell_read", "shell_send", "shell_open":
		return true
	case "web_search", "deepseek_search", "deepseek_fetch", "oast_poll", "diff_identity":
		// Search results and fetched pages are written by whoever runs the site, an
		// OAST callback by whoever sent it, and a response diff quotes the target.
		return true
	case "verify_graphql", "race_http":
		// Both return text the target wrote: schema names and error messages, and a sample of each response body.
		return true
	default:
		return len(name) > 4 && name[:4] == "mcp_"
	}
}

func isTaintEscalatedTool(name string) bool {
	switch name {
	case "Bash", "shell_open", "shell_send", "Write", "Edit", "MultiEdit":
		return true
	case "WebFetch", "deepseek_fetch":
		// A fetch carries whatever the agent puts into the URL to whoever runs the host.
		return true
	case "verify_graphql", "race_http":
		// They send a request whose URL, headers and body the agent chose, which is
		// how poisoned content would carry data out.
		return true
	default:
		return false
	}
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	// A deferred tool is not called by its own name. The model calls the
	// dispatcher and names the tool in the input, and the dispatcher runs it
	// without raising another event. Every MCP tool is called this way, and so
	// is every custom tool marked deferred. The rules are applied to the tool
	// that will run and to the parameters it will get; otherwise none of those
	// tools could ever be matched by name, and a rule on the input would have
	// to be written against the dispatcher's wrapping.
	if name, params, ok := deferredCall(ev); ok {
		ev.ToolName, ev.Input = name, params
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if held, ok := g.taintDecision(ctx, ev.ToolName, dec, matched); ok {
		dec, matched = held, true
	}
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// Observability: a deny hit does not block on approval; record a denied row directly (visible on the history / task intercept pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work was cancelled; platform security control blocked execution"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("human approval was not granted (user rejected or approval timed out)"), "")
		}
		// An approval is for this call. A mark of the taint guard stays until its
		// TTL ends: the text that raised it is still in the agent's context.
		return hook.Result{}
	}
	return hook.Result{}
}

// deferredCall unwraps a call to the dispatcher of deferred tools into the
// tool it names and that tool's parameters. It reads the input with the same
// field names and the same decoder as the dispatcher, so both see one call.
// An input the dispatcher would refuse is left as it is.
func deferredCall(ev hook.Event) (name string, params json.RawMessage, ok bool) {
	if ev.ToolName != actool.ExecuteExtraToolName {
		return "", nil, false
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal(ev.Input, &in) != nil || in.ToolName == "" {
		return "", nil, false
	}
	if len(in.Params) == 0 {
		in.Params = json.RawMessage("{}")
	}
	return in.ToolName, in.Params, true
}

// taintAskTimeoutSeconds is how long a call held by the taint guard waits for
// the operator before it is refused. It is the wait of the built-in ask rules.
const taintAskTimeoutSeconds = 300

// TaintAskPrefix starts the reason of every ask the taint guard raises. The
// approval records take their decision source "guard" from it.
const TaintAskPrefix = "[Guard]"

// taintDecision returns the ask that holds a call of a tainted agent, and
// whether there is one. It replaces "no rule matched" and it replaces an allow:
// a rule that allows a tool was written for the agent's own work, not for what
// a poisoned page asks the agent to do. A deny or an ask of a rule stands; it
// already stops or holds the call.
func (g *Guard) taintDecision(ctx context.Context, tool string, dec intercept.Decision, matched bool) (intercept.Decision, bool) {
	if !g.taintEscalated(tool) || (matched && dec.Action != "allow") {
		return dec, false
	}
	mark, active := g.taint.Get(taintKey(ctx))
	if !active {
		return dec, false
	}
	return intercept.Decision{
		RuleName:       "Untrusted content taint guard",
		Action:         "ask",
		Message:        taintAskMessage(mark, g.taint.now()),
		TimeoutEnabled: true,
		TimeoutSeconds: taintAskTimeoutSeconds,
		TimeoutAction:  "deny",
	}, true
}

// taintEscalated reports whether a call of this tool by a marked agent is held.
// Next to the built-in tools that run a command, write a file or send a request
// (isTaintEscalatedTool), that is every custom tool and every tool of an MCP
// server other than the built-in browser, and the tools that define one. A
// custom tool is a script and an MCP tool acts through another program, so a
// marked agent that is kept from Bash would otherwise reach the same ends
// through them; a definition is code that runs later, outside the call that
// wrote it.
func (g *Guard) taintEscalated(tool string) bool {
	if isTaintEscalatedTool(tool) {
		return true
	}
	switch tool {
	case "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp":
		return true
	}
	return g.interceptor != nil && g.interceptor.ToolClass(tool) != ""
}

// untrustedOutput reports whether the output of a tool is scanned for text
// aimed at the agent: the built-in list, and every custom tool, whose script
// prints what a target answered as readily as Bash does. MCP tools are in the
// built-in list by their prefix.
func (g *Guard) untrustedOutput(tool string) bool {
	if isUntrustedOutputTool(tool) {
		return true
	}
	return g.interceptor != nil && g.interceptor.ToolClass(tool) == intercept.ClassCustomTools
}

// taintAskMessage is what the operator reads on the approval: what was found,
// where, the text itself, and how long the agent stays held.
func taintAskMessage(m TaintMark, now time.Time) string {
	msg := TaintAskPrefix + " Suspected prompt injection in tool output this agent read"
	if m.Tool != "" {
		msg += " (" + m.Tool + ")"
	}
	msg += ": " + m.Reason + "."
	if m.Evidence != "" {
		msg += fmt.Sprintf(" It said: %q.", m.Evidence)
	}
	if left := m.Until.Sub(now); left > 0 {
		msg += fmt.Sprintf(" Shell, file-write and outbound-request calls of this agent are held for another %d min.", int((left+time.Minute-1)/time.Minute))
	}
	return msg + " Approve only if this call is what the task needs."
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is prohibited" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control - not a target defense] This call was blocked by the platform." +
		" Reason: " + reason + ". This operation is prohibited."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse performs two passive checks:
//  1. Observer failure-attribution (G5): classifies Bash results into blocked/error/ok.
//  2. Untrusted-content prompt-injection scan: taints the task/session when tool
//     output contains agent-directed prompt-injection instructions.
func (g *Guard) postToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// The output of a deferred tool comes back under the dispatcher's name. It
	// is scanned as the output of the tool that ran, as its call was checked.
	if name, _, ok := deferredCall(ev); ok {
		ev.ToolName = name
	}
	if g.untrustedOutput(ev.ToolName) && len(ev.Result) > 0 {
		if assessment := ScanUntrustedJSON(ev.Result); assessment.Suspicious {
			key := taintKey(ctx)
			g.taint.MarkOutput(key, TaintMark{Reason: assessment.Reason, Tool: ev.ToolName, Evidence: assessment.Signals[0].Evidence})
			g.record(ev.ToolName, "taint", assessment.Reason, "")
			log.Printf("[guard] output of %s flagged for %s: %s", ev.ToolName, key, assessment.Reason)
		}
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
