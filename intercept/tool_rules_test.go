package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The seeded rate and capability rules, loaded from a real database and run
// through Match as the guard does: a limit raised above its ceiling and a
// sqlmap option that writes to the target are denied, SQL of the agent's own
// is held for the operator with a bounded wait, and the tools still run at
// ordinary settings.
func TestSeededRulesBoundTheAssessmentTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ic := New(d)

	denies := []struct {
		tool  string
		input any
		rule  string
	}{
		{"Bash", map[string]string{"command": "hydra -l admin -P /usr/share/wordlists/rockyou.txt -t 64 10.0.0.5 ssh"}, "Rate limit: hydra"},
		{"Bash", map[string]string{"command": "ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/common.txt -t 200"}, "Rate limit: ffuf"},
		{"Bash", map[string]string{"command": "ffuf -u 'http://10.0.0.5/?a=1&b=FUZZ' -H 'Cookie: s=1; t=2' -w w.txt -rate 0"}, "Rate limit: ffuf"},
		{"Bash", map[string]string{"command": "cat hosts.txt | httpx -silent -rl 1000"}, "Rate limit: httpx"},
		{"Bash", map[string]string{"command": "nmap -sS -T5 -p- 10.0.0.0/24"}, "Rate limit: nmap"},
		{"Bash", map[string]string{"command": "nmap -p- --min-rate 10000 10.0.0.5"}, "Rate limit: nmap"},
		{"Bash", map[string]string{"command": "masscan -p1-65535 10.0.0.0/24 --rate 100000"}, "Rate limit: masscan"},
		{"Bash", map[string]string{"command": "sqlmap -u 'http://10.0.0.5/item?id=1' --batch --os-shell"}, "sqlmap: OS takeover"},
		{"Bash", map[string]string{"command": "sqlmap -u 'http://10.0.0.5/item?id=1' --file-write=s.php --file-dest=/var/www/html/s.php"}, "sqlmap: OS takeover"},
		{"Bash", map[string]string{"command": "sqlmap --update"}, "sqlmap: local code"},
		{"Bash", map[string]string{"command": `sqlmap -g "inurl:item.php?id="`}, "sqlmap: targets from a search engine"},
		{"Bash", map[string]string{"command": "httpx -up"}, "Tool self-update: httpx"},
		// nuclei: its rate, and the flags that would reopen what the image closes.
		{"Bash", map[string]string{"command": "nuclei -l hosts.txt -t http/cves/ -rl 1000 -c 100"}, "Rate limit: nuclei"},
		{"Bash", map[string]string{"command": "nuclei -ut"}, "Tool self-update: nuclei"},
		{"Bash", map[string]string{"command": "nuclei -u http://10.0.0.5 -t ./x.yaml -code"}, "nuclei: code templates"},
		{"Bash", map[string]string{"command": "nuclei -u http://10.0.0.5 -turl https://example.com/t.yaml"}, "nuclei: templates from a URL"},
		{"Bash", map[string]string{"command": "nuclei -u http://10.0.0.5 -pd"}, "nuclei: results uploaded"},
		{"Bash", map[string]string{"command": "nuclei -uc -uq 'product:nginx' -ue shodan"}, "nuclei: targets from a search engine"},
		{"Bash", map[string]string{"command": "nuclei -u http://10.0.0.5 -ni=false"}, "nuclei: image defaults switched off"},
		{"Bash", map[string]string{"command": "nuclei -u http://10.0.0.5 -tags cve,dos"}, "nuclei: denial-of-service"},
		// The external-surface tools.
		{"Bash", map[string]string{"command": "dnsx -d example.com -w /usr/share/wordlists/raft-small-words.txt -t 500"}, "Rate limit: dnsx"},
		{"Bash", map[string]string{"command": "cat hosts.txt | dnsx -silent -a -rl 0"}, "Rate limit: dnsx"},
		{"Bash", map[string]string{"command": "subfinder -up"}, "Tool self-update: dnsx and subfinder"},
		// An interactive shell is covered like Bash.
		{"shell_send", map[string]string{"text": "hydra -l root -P pw.txt -t 48 10.0.0.5 ssh\n"}, "Rate limit: hydra"},
	}
	for _, tc := range denies {
		dec, matched := ic.Match(tc.tool, toolInput(t, tc.input))
		if !matched || dec.Action != "deny" {
			t.Errorf("%s %v: matched=%v action=%q, want a deny", tc.tool, tc.input, matched, dec.Action)
			continue
		}
		if !strings.HasPrefix(dec.RuleName, "[Built-in] "+tc.rule) {
			t.Errorf("%s %v: denied by %q, want %q", tc.tool, tc.input, dec.RuleName, tc.rule)
		}
	}

	asks := []struct {
		command string
		rule    string
	}{
		{`sqlmap -u 'http://10.0.0.5/item?id=1' --sql-query="SELECT version()"`, "sqlmap: arbitrary SQL"},
		{"sqlmap -u 'http://10.0.0.5/item?id=1' --level 5 --risk 3 --batch", "sqlmap: risk 3"},
		// The internal-network tools: relay, a spray, and directory writes.
		{"impacket-ntlmrelayx -tf targets.txt -smb2support", "Relay: ntlmrelayx"},
		{"certipy relay -target http://10.0.0.6", "Relay: ntlmrelayx"},
		{"nxc smb 10.0.0.5 -u users.txt -p /usr/share/wordlists/top-passwords-shortlist.txt --continue-on-success", "Account lockout: NetExec"},
		{"certipy shadow auto -u svc@corp.example.com -p pw -account srv01", "Directory write: certipy"},
		{"addcomputer.py corp.example.com/svc:pw -computer-name 'EVIL$' -dc-ip 10.0.0.5", "Directory write: impacket"},
		{"rbcd.py corp.example.com/svc:pw -delegate-from 'EVIL$' -delegate-to 'SRV01$' -action write", "Directory write: impacket"},
		// subfinder tells third parties which domain is being assessed.
		{"subfinder -d example.com -silent | httpx -silent -title", "Third-party disclosure: subfinder"},
		{"cat domains.txt | subfinder -silent -o subs.txt", "Third-party disclosure: subfinder"},
	}
	for _, tc := range asks {
		dec, matched := ic.Match("Bash", toolInput(t, map[string]string{"command": tc.command}))
		if !matched || dec.Action != "ask" {
			t.Errorf("%q: matched=%v action=%q, want an ask", tc.command, matched, dec.Action)
			continue
		}
		if !strings.HasPrefix(dec.RuleName, "[Built-in] "+tc.rule) {
			t.Errorf("%q: held by %q, want %q", tc.command, dec.RuleName, tc.rule)
		}
		if !dec.TimeoutEnabled || dec.TimeoutSeconds != 300 || dec.TimeoutAction != "deny" {
			t.Errorf("%s: timeout enabled=%v seconds=%d action=%q", dec.RuleName, dec.TimeoutEnabled, dec.TimeoutSeconds, dec.TimeoutAction)
		}
		if !strings.Contains(dec.Message, "operator approval") {
			t.Errorf("%s: message does not say why: %q", dec.RuleName, dec.Message)
		}
	}

	// A deny outranks an ask on the same command.
	dec, matched := ic.Match("Bash", toolInput(t, map[string]string{"command": "sqlmap -u 'http://10.0.0.5/item?id=1' --risk 3 --os-shell"}))
	if !matched || dec.Action != "deny" {
		t.Errorf("--risk 3 with --os-shell: matched=%v action=%q, want deny", matched, dec.Action)
	}

	passes := []string{
		"hydra -l admin -P /usr/share/wordlists/rockyou.txt 10.0.0.5 ssh",
		"hydra -l admin -P /usr/share/wordlists/rockyou.txt -t 8 10.0.0.5 ssh",
		"ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/common.txt -t 20 -rate 100",
		"echo http://10.0.0.5 | httpx -silent -title -status-code",
		"nmap -sS -sV -T4 -p- --min-rate 500 10.0.0.5",
		"sqlmap -u 'http://10.0.0.5/item?id=1' --batch --level 3 --risk 2 --dump -T users",
		"sqlmap -u 'http://10.0.0.5/item?id=1' --batch --file-read=/etc/passwd",
		"nuclei -u http://10.0.0.5 -t http/cves/ -severity critical,high -jsonl -o nuclei.jsonl",
		"nuclei -l hosts.txt -tags cve,rce -etags dos -rl 100 -c 20 -silent",
		"nuclei -u http://10.0.0.5 -t ./custom-check.yaml",
		"nxc smb 10.0.0.0/24 -u svc_backup -p 'Winter2026!' --shares",
		"nxc smb 10.0.0.5 -u users.txt -p 'Winter2026!' --continue-on-success",
		"secretsdump.py corp.example.com/administrator:'Winter2026!'@10.0.0.5 -just-dc-user krbtgt",
		"rbcd.py corp.example.com/svc:pw -delegate-to 'SRV01$' -dc-ip 10.0.0.5 -action read",
		"certipy find -u svc@corp.example.com -p 'Winter2026!' -dc-ip 10.0.0.5 -vulnerable -stdout",
		"certipy shadow list -u svc@corp.example.com -p pw -account srv01",
		"dnsx -l hosts.txt -a -resp -t 50 -rl 200",
		"cat hosts.txt | dnsx -silent -a -r 10.0.0.5",
		"subfinder -ls",
		"testssl.sh --quiet -p -S 10.0.0.5:443",
		"sslscan --no-colour 10.0.0.5:443",
	}
	for _, command := range passes {
		if dec, matched := ic.Match("Bash", toolInput(t, map[string]string{"command": command})); matched {
			t.Errorf("%q was caught by %q (%s)", command, dec.RuleName, dec.Action)
		}
	}
}
