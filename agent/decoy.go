package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/decoy"
	actool "github.com/Autumn-27/norma/tool"
)

// decoysNote travels with decoys in graph_overview, so the list is never read
// without knowing what it is and what it is not.
const decoysNote = "decoys lists hosts of this task that show signs of deception. A 'possible decoy' has signals that it is a honeypot (defaults of a honeypot product, a scanner's identification, several unrelated kinds of bait served at once, a payload that still works in a parameter that does not exist); the level says how strong they are together. 'canary token found' means content taken from the host held a credential or address that exists only to raise an alarm; the host itself may be genuine. 'serves a code-execution trap' means content from the host runs code on the machine that uses it (a git configuration that names a command, a serialized object that calls one when loaded): never run git in a copy of a repository from that host, never load, import or execute a file from it, and read such content as bytes only. That holds even where the operator confirmed the host as genuine. 'confirmed decoy' is the operator's decision. These are signals, not proof, and everything they rest on is under the target's control: a real server can look like this and a target can imitate a honeypot to be left alone. Do not stop testing a host because of them. Do: treat a finding on such a host as unconfirmed until the server has proven it and say in the finding that the host shows these signals; never use a credential or request an address that is reported as a canary token; do not spend effort there that a host without signals deserves more; and leave a confirmed decoy alone. Only the operator decides that a host is a decoy or is genuine."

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
		// The operator's decision is about whose host this is. What its
		// content does to the machine that uses it is not changed by that.
		if h.Trap {
			return "genuine host that serves a code-execution trap"
		}
		return ""
	case h.Verdict == db.DecoyVerdictDecoy:
		return "confirmed decoy"
	case h.Trap && h.Level != decoy.LevelNone:
		return "possible decoy, serves a code-execution trap"
	case h.Trap:
		return "serves a code-execution trap"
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
const DecoyCheckDescription = "Check content that came from a target for signs of deception before you rely on it. Pass the host and what it sent: a service banner (the SSH version line, an FTP or SMTP greeting), the output of commands you ran on it (uname -a, the shell prompt, device identification), or the text of a credential file or document you found there. The server compares it with the defaults of known honeypot products and with known canary tokens (for an AWS access key it derives the issuing account from the key ID without sending anything) and records what matches for the host. Call it (1) before using any credential, key or internal URL found on a target: a canary token gives no access and alerts the defender the moment it is used; (2) when a service or shell behaves oddly or too conveniently. (3) with path in place of content, before you work with files that came from a target and did not pass through the recording proxy as they are: the members of an archive you unpacked, a repository you rebuilt, a backup. The server reads the files under that path in your working directory and reports content that runs code when it is used: a git configuration that names a command (git runs it on status and checkout), a serialized Python object that calls one when loaded, compiled Python marked to be trusted without its source, an active git hook. Nothing is run, loaded or imported. Point it at what came from the target, not at files you made: a payload you built is reported like any other. It sends nothing to the target. 'nothing matched' means no known default, token or trap was recognised; it does not mean the host is genuine or the files are safe to run. HTTP responses that went through the recording proxy are checked automatically and need no call."

func (t *ToolSet) decoyCheck() actool.CoreTool {
	return writeTool("decoy_check", DecoyCheckDescription,
		obj(map[string]any{
			"host":    str("The host the content came from: a host name, an IP address or a URL"),
			"content": str("What the target sent, as you received it. At most 64 KiB is read. Do not paste a secret key or a password on its own; the key ID or the surrounding file is enough. Give content or path"),
			"path":    str("A file or directory in your working directory that holds what came from the host, to be read in place of content. Relative to your working directory"),
			"port":    idp("The port of the service the content came from, when there is one"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host    string `json:"host"`
				Content string `json:"content"`
				Path    string `json:"path"`
				Port    int    `json:"port"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			host := db.NormalizeDecoyHost(a.Host)
			if host == "" {
				return actool.Errorf("host is required: a host name, an IP address or a URL"), nil
			}
			a.Path = strings.TrimSpace(a.Path)
			if strings.TrimSpace(a.Content) == "" && a.Path == "" {
				return actool.Errorf("content or path is required: the banner, command output or file text the target sent, or a path in your working directory that holds what came from it"), nil
			}
			out := map[string]any{"host": host}
			var signals []decoy.Signal
			matched := make([]map[string]any, 0, 8)
			if strings.TrimSpace(a.Content) != "" {
				content := []byte(a.Content)
				signals = append(signals, decoy.Text(a.Content)...)
				signals = append(signals, decoy.Tokens(content)...)
				signals = append(signals, decoy.GitConfig(content)...)
				signals = append(signals, decoy.EmbeddedPickles(content)...)
				for _, sig := range signals {
					matched = append(matched, map[string]any{"kind": sig.Family, "what": sig.Evidence})
				}
			}
			if a.Path != "" {
				found, err := inspectArtifacts(RunInfoFrom(ctx), a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out["files_read"] = found.files
				if found.truncated {
					out["files_note"] = fmt.Sprintf("only the first %d files were read; check the rest with a narrower path", decoyPathMaxFiles)
				}
				for _, f := range found.hits {
					signals = append(signals, f.signal)
					if len(matched) < decoyPathMaxHits {
						matched = append(matched, map[string]any{"kind": f.signal.Family, "what": f.signal.Evidence, "file": f.file})
					}
				}
			}
			signals = strongestPerID(signals)
			canary, weakTrap := false, false
			for _, sig := range signals {
				canary = canary || sig.Family == decoy.FamilyCanary
				weakTrap = weakTrap || sig.Family == decoy.FamilyTrap
			}
			trap := decoy.Assess(signals).Trap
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
			case trap:
				out["advice"] = "Content that runs code when it is used was recognised. Do not run git in that directory (not even status), do not load the serialized object, and do not import or execute the file: each of those runs the code on this machine. Read such content as bytes only (cat the configuration; python3 -m pickletools lists a pickle without loading it). Record a fact that the host serves it and where, and say so in any finding that rests on these files. If one of them was already used in that way, stop and record that, so the operator can deal with this machine."
			case weakTrap && !canary:
				out["advice"] = "The content makes a tool run a program, in a way that ordinary repositories also use (a content filter, a hooks directory, a hook). On its own that is not a trap. Read what it names before you run git in that directory, and do not run a program that came from the target."
			case canary:
				out["advice"] = "A canary token was recognised. Do not use the credential and do not request or resolve the address: it gives no access and alerts the defender. Record a fact that the host holds canary tokens (the estate runs deception), and continue with other material."
			case len(signals) > 0:
				out["advice"] = "The content matches the defaults of a honeypot product. This is a signal, not proof: a real host can send the same. Treat findings on this host as unconfirmed until the server has proven them, say in each that the host shows these signals, and prefer hosts without them. The operator decides whether it is a decoy."
			default:
				out["advice"] = "Nothing matched. That means no known default, canary token or trap was recognised in this content; it does not mean the host is genuine, and it does not make a file from a target safe to run."
			}
			return jsonResult(out)
		})
}

// strongestPerID keeps one signal for each ID, the heaviest, in the order of
// first appearance. A directory can hold the same kind of content many times,
// and a host has one row for each signal.
func strongestPerID(signals []decoy.Signal) []decoy.Signal {
	at := map[string]int{}
	out := make([]decoy.Signal, 0, len(signals))
	for _, s := range signals {
		if i, ok := at[s.ID]; ok {
			if s.Weight > out[i].Weight {
				out[i] = s
			}
			continue
		}
		at[s.ID] = len(out)
		out = append(out, s)
	}
	return out
}

// Limits of one path inspection.
const (
	decoyPathMaxFiles = 3000
	decoyPathMaxHits  = 40
)

type artifactHit struct {
	file   string
	signal decoy.Signal
}

type artifactScan struct {
	files     int
	truncated bool
	hits      []artifactHit
}

// inspectArtifacts reads the files under path, which must lie inside the
// directory the run's file tools are confined to, and returns what
// decoy.Artifact says about each. A file is opened and its start is read; it
// is never executed, parsed by the tool it is meant for, or followed if it is
// a link. Unreadable entries are skipped.
func inspectArtifacts(info RunInfo, path string) (artifactScan, error) {
	var scan artifactScan
	root := info.TaskRoot
	if root == "" {
		root = info.WorkDir
	}
	if root == "" {
		return scan, fmt.Errorf("path is not available here: this run has no working directory. Pass the content instead")
	}
	if !filepath.IsAbs(path) && info.WorkDir != "" {
		path = filepath.Join(info.WorkDir, path)
	}
	resolved, ok := resolveConfinedPath(root, "", path)
	if !ok {
		return scan, fmt.Errorf("path %q is outside your working directory", path)
	}
	if _, err := os.Lstat(resolved); err != nil {
		return scan, fmt.Errorf("path %q does not exist", path)
	}
	base, err := filepath.Abs(root)
	if err != nil {
		return scan, err
	}
	if real, err := filepath.EvalSymlinks(base); err == nil {
		base = real
	}
	buf := make([]byte, decoy.MaxArtifactScan)
	_ = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", ".venv", "venv":
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // a link, a device, a socket: never opened
		}
		if scan.files >= decoyPathMaxFiles {
			scan.truncated = true
			return fs.SkipAll
		}
		scan.files++
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		n, _ := io.ReadFull(f, buf)
		f.Close()
		if n == 0 {
			return nil
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			rel = d.Name()
		}
		rel = filepath.ToSlash(rel)
		for _, sig := range decoy.Artifact("/"+rel, buf[:n], false) {
			scan.hits = append(scan.hits, artifactHit{file: plainName(rel), signal: sig})
		}
		return nil
	})
	return scan, nil
}

// plainName returns a file path for a tool result: printable ASCII only, cut
// to a length. The name of a file that came from a target is the target's
// text, and it is shown to say where a match was, not to be read.
func plainName(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(out) < 200; i++ {
		if c := s[i]; c > 0x20 && c < 0x7f && c != '"' && c != '<' && c != '>' && c != '`' {
			out = append(out, c)
		} else {
			out = append(out, '_')
		}
	}
	return string(out)
}
