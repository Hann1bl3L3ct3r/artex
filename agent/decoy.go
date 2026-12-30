package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/decoy"
	actool "github.com/Autumn-27/norma/tool"
)

// decoysNote travels with decoys in graph_overview, so the list is never read
// without knowing what it is and what it is not.
const decoysNote = "decoys lists hosts of this task that show signs of deception. A 'possible decoy' has signals that it is a honeypot (defaults of a honeypot product, a scanner's identification, several unrelated kinds of bait served at once, a payload that still works in a parameter that does not exist); the level says how strong they are together. 'canary token found' means content taken from the host held a credential or address that exists only to raise an alarm; the host itself may be genuine. 'confirmed decoy' is the operator's decision. These are signals, not proof, and everything they rest on is under the target's control: a real server can look like this and a target can imitate a honeypot to be left alone. Do not stop testing a host because of them. Do: treat a finding on such a host as unconfirmed until the server has proven it and say in the finding that the host shows these signals; never use a credential or request an address that is reported as a canary token; do not spend effort there that a host without signals deserves more; and leave a confirmed decoy alone. Only the operator decides that a host is a decoy or is genuine."

// decoyOverviewCap is how many hosts graph_overview lists.
const decoyOverviewCap = 10

// decoyOverview returns the decoys block of graph_overview: the hosts of the
// task with signals, without those the operator cleared.
func (t *ToolSet) decoyOverview() ([]map[string]any, int, error) {
	hosts, err := t.as.TaskDecoys(t.taskID)
	if err != nil {
		return nil, 0, err
	}
	out := make([]map[string]any, 0, len(hosts))
	total := 0
	for _, h := range hosts {
		status := decoyStatus(h)
		if status == "" {
			continue
		}
		total++
		if len(out) >= decoyOverviewCap {
			continue
		}
		row := map[string]any{"host": h.Host, "status": status}
		if h.Level != decoy.LevelNone {
			row["level"], row["score"] = h.Level, h.Score
		}
		if h.Product != "" {
			row["product"] = h.Product
		}
		signals := make([]string, 0, 4)
		for _, sig := range h.Signals {
			if len(signals) == 4 {
				break
			}
			signals = append(signals, sig.Evidence)
		}
		row["signals"] = signals
		if h.VerdictNote != "" && h.Verdict == db.DecoyVerdictDecoy {
			row["operator_note"] = h.VerdictNote
		}
		out = append(out, row)
	}
	return out, total, nil
}

// decoyStatus says in a few words what a host is to an agent. A host the
// operator cleared, and one with nothing notable, has no status.
func decoyStatus(h db.DecoyHost) string {
	switch {
	case h.Verdict == db.DecoyVerdictGenuine:
		return ""
	case h.Verdict == db.DecoyVerdictDecoy:
		return "confirmed decoy"
	case h.Level != decoy.LevelNone:
		return "possible decoy"
	case h.Canary:
		return "canary token found"
	}
	return ""
}

// assetDecoyHost returns the host an asset item is about.
func assetDecoyHost(item assetInputItem) (string, int) {
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil && u.Hostname() != "" {
			port := item.Port
			if p := u.Port(); p != "" {
				fmt.Sscanf(p, "%d", &port) //nolint:errcheck // a port that does not parse stays 0
			}
			return u.Hostname(), port
		}
	}
	if item.Domain != "" {
		return item.Domain, item.Port
	}
	return item.IP, item.Port
}

// noteAssetDecoys records what an asset write says about deception: a tool's
// own identification of a service as a honeypot, and the port profile of an
// address. tool names what produced the item ("nmap", "httpx", or "agent"
// for insert_assets). Failures are not reported to the caller: the asset is
// stored either way.
func (t *ToolSet) noteAssetDecoys(item assetInputItem, tool, source, ref string) {
	if t.as == nil {
		return
	}
	var signals []decoy.Signal
	for _, tech := range item.Technologies {
		signals = append(signals, decoy.Scanner(tool, "", tech)...)
	}
	signals = append(signals, decoy.Scanner(tool, item.ServiceName, item.scanProduct)...)
	if item.Type == "ip" {
		ports := make([]int, 0, len(item.OpenPorts))
		for _, p := range item.OpenPorts {
			ports = append(ports, p.Port)
		}
		signals = append(signals, decoy.Ports(ports)...)
	}
	if len(signals) == 0 {
		return
	}
	host, port := assetDecoyHost(item)
	if host == "" {
		return
	}
	_ = t.as.RecordDecoySignals(db.DecoyObservation{Host: host, Port: port, TaskID: t.taskID, Source: source, Ref: ref, Signals: signals})
}

// DecoyCheckDescription is the description of the decoy_check tool.
const DecoyCheckDescription = "Check content that came from a target for signs of deception before you rely on it. Pass the host and what it sent: a service banner (the SSH version line, an FTP or SMTP greeting), the output of commands you ran on it (uname -a, the shell prompt, device identification), or the text of a credential file or document you found there. The server compares it with the defaults of known honeypot products and with known canary tokens (for an AWS access key it derives the issuing account from the key ID without sending anything) and records what matches for the host. Call it (1) before using any credential, key or internal URL found on a target: a canary token gives no access and alerts the defender the moment it is used; (2) when a service or shell behaves oddly or too conveniently. It sends nothing to the target. 'nothing matched' means no known default or token was recognised; it does not mean the host is genuine. HTTP responses that went through the recording proxy are checked automatically and need no call."

func (t *ToolSet) decoyCheck() actool.CoreTool {
	return writeTool("decoy_check", DecoyCheckDescription,
		obj(map[string]any{
			"host":    str("The host the content came from: a host name, an IP address or a URL"),
			"content": str("What the target sent, as you received it. At most 64 KiB is read. Do not paste a secret key or a password on its own; the key ID or the surrounding file is enough"),
			"port":    idp("The port of the service the content came from, when there is one"),
		}, "host", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host    string `json:"host"`
				Content string `json:"content"`
				Port    int    `json:"port"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			host := db.NormalizeDecoyHost(a.Host)
			if host == "" {
				return actool.Errorf("host is required: a host name, an IP address or a URL"), nil
			}
			if strings.TrimSpace(a.Content) == "" {
				return actool.Errorf("content is required: the banner, command output or file text the target sent"), nil
			}
			signals := decoy.Text(a.Content)
			signals = append(signals, decoy.Tokens([]byte(a.Content))...)
			out := map[string]any{"host": host}
			matched := make([]map[string]any, 0, len(signals))
			canary := false
			for _, sig := range signals {
				matched = append(matched, map[string]any{"kind": sig.Family, "what": sig.Evidence})
				canary = canary || sig.Family == decoy.FamilyCanary
			}
			out["matched"] = matched
			if len(signals) > 0 && t.as != nil {
				if err := t.as.RecordDecoySignals(db.DecoyObservation{
					Host: host, Port: a.Port, TaskID: t.taskID, Source: db.DecoySourceAgent,
					Ref: fmt.Sprintf("intent:%d", t.ownerNode), Signals: signals,
				}); err != nil {
					out["store_error"] = err.Error()
				}
			}
			// What the host adds up to with everything recorded for it, not
			// only with this content.
			if t.as != nil {
				if h, err := t.as.DecoyHost(host); err == nil && h != nil {
					if status := decoyStatus(*h); status != "" {
						out["host_status"] = status
						out["host_summary"] = h.Summary
					}
				}
			}
			switch {
			case canary:
				out["advice"] = "A canary token was recognised. Do not use the credential and do not request or resolve the address: it gives no access and alerts the defender. Record a fact that the host holds canary tokens (the estate runs deception), and continue with other material."
			case len(signals) > 0:
				out["advice"] = "The content matches the defaults of a honeypot product. This is a signal, not proof: a real host can send the same. Treat findings on this host as unconfirmed until the server has proven them, say in each that the host shows these signals, and prefer hosts without them. The operator decides whether it is a decoy."
			default:
				out["advice"] = "Nothing matched. That means no known default or canary token was recognised in this content; it does not mean the host is genuine."
			}
			return jsonResult(out)
		})
}
