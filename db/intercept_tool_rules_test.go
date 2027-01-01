package db

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/toolinventory"
)

// allToolRules is every rule set that bounds an assessment tool.
func allToolRules() []interceptSeedRule {
	rules := append([]interceptSeedRule{}, defaultInterceptRulesV5...)
	rules = append(rules, defaultInterceptRulesV6...)
	rules = append(rules, defaultInterceptRulesV7...)
	rules = append(rules, defaultInterceptRulesV8...)
	rules = append(rules, defaultInterceptRulesV10...)
	rules = append(rules, defaultInterceptRulesV11...)
	return append(rules, defaultInterceptRulesV12...)
}

// toolRule returns the tool rule whose name contains part.
func toolRule(t *testing.T, part string) interceptSeedRule {
	t.Helper()
	var found []interceptSeedRule
	for _, rule := range allToolRules() {
		if strings.Contains(rule.name, part) {
			found = append(found, rule)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d tool rules have %q in their name, want 1", len(found), part)
	}
	return found[0]
}

// intAbove(n) matches exactly the integers greater than n, however many
// leading zeros they are written with.
func TestIntAboveComparesNumbers(t *testing.T) {
	for _, n := range []int{0, 4, 9, 16, 40, 50, 64, 99, 150, 199, 200, 999, 1000, 9000} {
		re, err := regexp.Compile(`^(?:` + intAbove(n) + `)$`)
		if err != nil {
			t.Fatalf("intAbove(%d) does not compile: %v", n, err)
		}
		for v := 0; v <= 12000; v++ {
			for _, text := range []string{strconv.Itoa(v), fmt.Sprintf("%03d", v), fmt.Sprintf("%06d", v)} {
				if got, want := re.MatchString(text), v > n; got != want {
					t.Fatalf("intAbove(%d) on %q: matched=%v, want %v", n, text, got, want)
				}
			}
		}
		// Not a number, or a number followed by more of a word.
		for _, text := range []string{"", "x", "-5", "99999x", "1e9"} {
			if re.MatchString(text) {
				t.Errorf("intAbove(%d) matched %q", n, text)
			}
		}
	}
}

func TestToolRulePatterns(t *testing.T) {
	cases := []struct {
		rule string
		hit  []string
		miss []string
	}{
		{
			rule: "hydra tasks",
			hit: []string{
				"hydra -l admin -P /usr/share/wordlists/rockyou.txt -t 64 10.0.0.5 ssh",
				"hydra -t32 -L users.txt -P pw.txt ftp://10.0.0.5",
				"hydra -Vt 17 -l root -p x 10.0.0.5 ssh",
				"hydra -L users.txt -P pw.txt -M hosts.txt -T 128 ssh",
				"/usr/bin/hydra -l a -p b -t 017 10.0.0.5 ssh",
				// Options after the target, behind a form string with separators in it.
				`timeout 600 hydra -l admin -P pw.txt 10.0.0.5 http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect; try again" -t 20`,
				"cd /tmp && hydra -l admin -P pw.txt -t 30 10.0.0.5 ssh",
			},
			miss: []string{
				"hydra -l admin -P pw.txt 10.0.0.5 ssh",
				"hydra -l admin -P pw.txt -t 4 10.0.0.5 ssh",
				"hydra -l admin -P pw.txt -t 16 10.0.0.5 ssh",
				"hydra -L users.txt -P pw.txt -M hosts.txt -t 4 -T 64 ssh",
				"hydra -l t32 -p x -s 2222 -w 30 10.0.0.5 ssh",
				"hydra -l admin -P pw.txt -o out-t99.txt 10.0.0.5 ssh",
				// The flag belongs to another command.
				"hydra -l admin -P pw.txt 10.0.0.5 ssh; sort -t 100 out.txt",
				"hydra -l admin -P pw.txt 10.0.0.5 ssh && column -t 100",
				"hydra -l admin -P pw.txt 10.0.0.5 ssh | tee -t 100",
				"hydra -l admin -P pw.txt 10.0.0.5 ssh\nxargs -t 100 echo",
			},
		},
		{
			rule: "ffuf threads",
			hit: []string{
				"ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/common.txt -t 100",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -t=41",
				"ffuf --t 200 -u http://10.0.0.5/FUZZ -w w.txt",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -rate 500",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -t 10 -rate 0",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -rate=0",
				// Separators inside quotes and in a URL do not end the command.
				"ffuf -u 'http://10.0.0.5/?a=1&b=FUZZ' -H 'Cookie: s=1; t=2' -w w.txt -t 64",
				"ffuf -u http://10.0.0.5/?a=1&b=FUZZ -w w.txt -t 64",
				`ffuf -u http://10.0.0.5/api -X POST -d "{\"user\":\"FUZZ\"}" -w w.txt -t 80`,
				"ffuf -u http://10.0.0.5/FUZZ \\\n  -w w.txt \\\n  -t 120",
			},
			miss: []string{
				"ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/common.txt -mc 200,301",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -t 40 -rate 200",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -t 10 -rate 50",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -timeout 100 -maxtime 300 -fs 4242",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -recursion -recursion-depth 100",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt | sort -t 100",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt && sleep 1 && xargs -t 500 echo",
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -t 20\ncut -t 500",
				// A flag quoted inside a header is not a flag.
				"ffuf -u http://10.0.0.5/FUZZ -w w.txt -H 'X-Note: -t 100'",
				`ffuf -u http://10.0.0.5/FUZZ -w w.txt -H "X-Note: -t 100"`,
				`ffuf -u http://10.0.0.5/FUZZ -w w.txt -H "X-Note: say \"hi\" -t 100"`,
			},
		},
		{
			rule: "httpx threads",
			hit: []string{
				"httpx -l hosts.txt -t 200",
				"httpx -l hosts.txt -threads 100",
				"httpx -l hosts.txt -rl 1000",
				"httpx -l hosts.txt -rate-limit=500",
				"cat hosts.txt | httpx -silent -rl 151",
				"httpx -l hosts.txt -rlm 20000",
			},
			miss: []string{
				"echo http://10.0.0.5 | httpx -silent -title -status-code",
				"httpx -l hosts.txt -t 50 -rl 150",
				"httpx -l hosts.txt -t 10 -rl 50 -rlm 9000",
				"httpx -l hosts.txt -timeout 100 -retries 100 -p 8080,8443",
				`python3 -c "import httpx; print(httpx.get('http://10.0.0.5/', timeout=100).status_code)"`,
			},
		},
		{
			rule: "nmap -T5",
			hit: []string{
				"nmap -sS -T5 10.0.0.0/24",
				"nmap -T 5 -p- 10.0.0.5",
				"nmap -Tinsane 10.0.0.5",
				"nmap -T Insane 10.0.0.5",
				"nmap -p- --min-rate 5000 10.0.0.5",
				"nmap -p- --min-rate=1001 10.0.0.5",
			},
			miss: []string{
				"nmap -sS -p- --min-rate 500 10.0.0.0/24",
				"nmap -sS -p- --min-rate 1000 10.0.0.0/24",
				"nmap -T4 -sV -p 5000 10.0.0.5",
				"nmap -sV --max-rate 5000 10.0.0.5",
				"nmap -sV 10.0.0.5 -oN scan-T5.txt",
				"nmap -sV --script-timeout 5m --host-timeout 50m 10.0.0.5",
				"nmap -sV 10.0.0.5 && echo -T5",
			},
		},
		{
			rule: "masscan",
			hit: []string{
				"masscan -p1-65535 10.0.0.0/24 --rate 10000",
				"masscan -p80 10.0.0.0/24 --rate=100000",
				"masscan -p80 10.0.0.0/24 --max-rate 5000",
			},
			miss: []string{
				"masscan -p80 10.0.0.0/24",
				"masscan -p80 10.0.0.0/24 --rate 1000",
			},
		},
		{
			rule: "OS takeover",
			hit: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-shell",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-cmd=id",
				`sqlmap -u 'http://10.0.0.5/item?id=1' --batch --os-cmd "whoami"`,
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-pwn --msf-path /opt/msf",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-smbrelay",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-bof",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --file-write=/tmp/s.php --file-dest=/var/www/html/s.php",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --file-dest /var/www/html/s.php",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --priv-esc",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --udf-inject --shared-lib=/tmp/lib.so",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --shared-lib /tmp/lib.so",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --reg-add --reg-key=HKLM\\\\Software\\\\x",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --reg-del",
				// sqlmap accepts an unambiguous prefix of a long option.
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os-sh",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --file-w /tmp/s.php",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --ud",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --sha /tmp/lib.so",
				"python3 sqlmap.py -r request.txt --batch --os-shell",
				`sqlmap -u "http://10.0.0.5/item?id=1&cat=2" --cookie="a=1; b=2" --os-shell`,
			},
			miss: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --batch --dump",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os Linux --dbms mysql",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --os=Linux",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --file-read=/etc/passwd",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --reg-read --reg-key=HKLM --reg-value=x",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --privileges --users --roles",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --union-cols=5 --union-char=1 --unstable",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --schema --search -T users --statements",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --regexp ok --prefix \"')\" --proxy http://127.0.0.1:8080",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --batch; echo --os-shell was not used",
			},
		},
		{
			rule: "local code and self-update",
			hit: []string{
				`sqlmap -u 'http://10.0.0.5/item?id=1' --eval="import hashlib;h=hashlib.md5(id.encode()).hexdigest()"`,
				"sqlmap -u 'http://10.0.0.5/item?id=1' --eval 'x=1'",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --ev 'x=1'",
				"sqlmap --update",
				"sqlmap --up",
			},
			miss: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --eta --encoding=utf8 --exclude-sysdbs",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --union-char=1 --users --unstable",
				"sqlmap --version",
			},
		},
		{
			rule: "sqlmap: targets from a search engine",
			hit: []string{
				`sqlmap -g "inurl:item.php?id="`,
				"sqlmap --batch -g 'inurl:item.php?id=' --gpage 2",
			},
			miss: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --batch -p id --dbms mysql",
				"sqlmap -r request.txt --gpage 2",
				`sqlmap -u "http://10.0.0.5/search?q=a -g b" --batch`,
			},
		},
		{
			rule: "arbitrary SQL",
			hit: []string{
				`sqlmap -u 'http://10.0.0.5/item?id=1' --sql-query="SELECT version()"`,
				"sqlmap -u 'http://10.0.0.5/item?id=1' --sql-shell",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --sql-file=queries.sql",
				`sqlmap -u 'http://10.0.0.5/item?id=1' --sql-q "select 1"`,
			},
			miss: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --dump -T users -D app",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --schema --search --statements --smart",
			},
		},
		{
			rule: "risk 3",
			hit: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --risk 3",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --level=5 --risk=3 --batch",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --ris 3",
			},
			miss: []string{
				"sqlmap -u 'http://10.0.0.5/item?id=1' --risk 2 --level 3",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --risk=1 --retries 3",
				"sqlmap -u 'http://10.0.0.5/item?id=1' --level 3 --time-sec 3",
			},
		},
		{
			rule: "Tool self-update: httpx",
			hit: []string{
				"httpx -up",
				"httpx -update",
				"httpx -silent -up",
			},
			miss: []string{
				"httpx -duc -l hosts.txt -silent",
				"httpx -l hosts.txt -H 'Upgrade-Insecure-Requests: 1' -up-to-date-check",
				"cat hosts.txt | httpx -silent -title",
			},
		},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		rule := toolRule(t, tc.rule)
		seen[rule.name] = true
		re, err := regexp.Compile(rule.pattern)
		if err != nil {
			t.Fatalf("%s: pattern does not compile: %v", rule.name, err)
		}
		for _, command := range tc.hit {
			if !matchesToolInput(t, re, command) {
				t.Errorf("%s: not matched: %s", rule.name, command)
			}
		}
		for _, command := range tc.miss {
			if matchesToolInput(t, re, command) {
				t.Errorf("%s: false positive: %s", rule.name, command)
			}
		}
	}
	for _, rule := range defaultInterceptRulesV5 {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
	}
}

// A tool input can have more than one field. A command in one and a flag
// quoted in the next (a description, a note) are not one command.
func TestToolRulesDoNotReadAcrossInputFields(t *testing.T) {
	raws := []string{
		`{"command":"ffuf -u http://10.0.0.5/FUZZ -w w.txt","description":"fuzz paths, not with -t 100"}`,
		`{"command":"hydra -l admin -P pw.txt 10.0.0.5 ssh","timeout":600,"description":"default tasks; -t 64 would lock accounts"}`,
		`{"command":"sqlmap -u 'http://10.0.0.5/item?id=1' --batch","description":"read only, no --os-shell and no --risk 3"}`,
		`{"command":"nuclei -u http://10.0.0.5 -t http/cves/","description":"bundled templates only: no -code, no -up, not -rl 500"}`,
		`{"command":"nxc smb 10.0.0.5 -u svc_backup -p 'Winter2026!' --shares","description":"one account; not -u users.txt -p passwords.txt"}`,
		`{"command":"certipy find -u svc@corp.example.com -p 'Winter2026!' -dc-ip 10.0.0.5","description":"read only: no shadow auto, no account create"}`,
		`{"command":"rbcd.py corp.example.com/svc:pw -delegate-to SRV01$ -dc-ip 10.0.0.5","description":"read; -action write comes later"}`,
		`{"command":"dnsx -l hosts.txt -a -resp","description":"image defaults; not -t 500 and not -rl 0"}`,
		`{"command":"subfinder -ls","description":"list the sources only; -d example.com waits for the operator"}`,
		`{"cmd":["nmap","-sV","10.0.0.5"],"note":"nmap without -T5"}`,
	}
	for _, rule := range allToolRules() {
		re := regexp.MustCompile(rule.pattern)
		for _, raw := range raws[:len(raws)-1] {
			if re.MatchString(raw) {
				t.Errorf("%s reads across fields: %s", rule.name, raw)
			}
		}
	}
	// The last one names the tool and the flag in the same field, so it is
	// matched: a rule sees text, not intent. This pins the known behaviour.
	if !regexp.MustCompile(toolRule(t, "nmap -T5").pattern).MatchString(raws[len(raws)-1]) {
		t.Error("nmap rule no longer matches a field that names both the tool and -T5")
	}
}

// The tools must stay usable at ordinary settings: none of these may be denied
// or held.
func TestToolRulesLeaveOrdinaryCommandsAlone(t *testing.T) {
	commands := []string{
		"nmap -sS -p- --min-rate 500 10.0.0.0/24",
		"nmap -sV -sC -T4 -p 22,80,443 10.0.0.5 -oA scan",
		"sqlmap -u 'http://10.0.0.5/item?id=1' --batch --dump -T users",
		"sqlmap -r request.txt --batch --level 3 --risk 2 --technique=BEU --tamper=space2comment --threads 4",
		"hydra -L /usr/share/wordlists/top-usernames-shortlist.txt -P /usr/share/wordlists/rockyou.txt -t 4 10.0.0.5 ssh",
		"hydra -l admin -P /usr/share/wordlists/10k-most-common.txt 10.0.0.5 http-post-form '/login:u=^USER^&p=^PASS^:F=Invalid'",
		"ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/common.txt -mc 200,301",
		"ffuf -u http://10.0.0.5/FUZZ -w /usr/share/wordlists/raft-medium-directories.txt -t 20 -rate 100 -e .php,.bak",
		"echo http://10.0.0.5 | httpx -silent -title -status-code -tech-detect",
		"httpx -l hosts.txt -t 25 -rl 100 -json -o httpx.json",
		"sshpass -p 'Passw0rd!' ssh -o StrictHostKeyChecking=no user@10.0.0.5 id",
		"mysql -h 10.0.0.5 -u root -e 'show databases'",
		"python3 -c 'import requests; print(requests.get(\"http://10.0.0.5/\").status_code)'",
		"curl -sk https://10.0.0.5/ -o /tmp/index.html",
		"sort -t, -k2 -n results.csv | head -n 100",
		"tmux new -d -s scan -t 100",
		"nuclei -u http://10.0.0.5 -t http/cves/ -severity critical,high -jsonl -o nuclei.jsonl",
		"nuclei -l hosts.txt -tags cve,rce -etags dos -rl 100 -c 20 -bs 20 -silent",
		"nuclei -u http://10.0.0.5 -t ./custom-check.yaml -var token=abc -H 'Cookie: s=1; t=2'",
		"nuclei -tl -tags wordpress | head -c 500",
		"grep -rl -c 50 wordpress /opt/nuclei-templates/http/technologies",
		"ls -t /opt/nuclei-templates/http/cves/2026 | head -n 50",
		"nxc smb 10.0.0.0/24 -u svc_backup -p 'Winter2026!' --shares",
		"nxc smb targets.txt -u administrator -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth -x whoami",
		"netexec ldap 10.0.0.5 -u users.txt -p 'Winter2026!' --continue-on-success 2>&1 | tee spray.txt",
		"nxc winrm 10.0.0.5 -u svc_backup -p 'Winter2026!' -X 'Get-ChildItem C:/Users' > out.txt",
		"secretsdump.py corp.example.com/administrator:'Winter2026!'@10.0.0.5 -just-dc-user krbtgt",
		"impacket-GetUserSPNs corp.example.com/svc:pw -dc-ip 10.0.0.5 -request -outputfile spns.txt",
		"impacket-psexec corp.example.com/administrator@10.0.0.5 -hashes :31d6cfe0d16ae931b73c59d7e0c089c0",
		"rbcd.py corp.example.com/svc:pw -delegate-to 'SRV01$' -dc-ip 10.0.0.5 -action read",
		"dacledit.py corp.example.com/svc:pw -target-dn 'DC=corp,DC=example,DC=com' -action backup -file acl.bak",
		"certipy find -u svc@corp.example.com -p 'Winter2026!' -dc-ip 10.0.0.5 -vulnerable -stdout",
		"certipy-ad req -u svc@corp.example.com -p 'Winter2026!' -ca CORP-CA -template User -dc-ip 10.0.0.5",
		"certipy auth -pfx administrator.pfx -dc-ip 10.0.0.5",
		"certipy shadow list -u svc@corp.example.com -p pw -account srv01",
		"certipy account read -u svc@corp.example.com -p pw -user srv01",
		"certipy template -u svc@corp.example.com -p pw -template User -save-configuration user.json",
		"grep -rn ntlmrelayx notes/ | head",
		"smbclient -L //10.0.0.5 -U 'corp/svc%Winter2026!'",
		"ldapsearch -x -H ldap://10.0.0.5 -b 'DC=corp,DC=example,DC=com' -D svc@corp.example.com -w pw '(objectClass=user)' sAMAccountName",
		"dnsx -l hosts.txt -a -aaaa -cname -resp -json -o dnsx.jsonl",
		"dnsx -d example.com -w /usr/share/wordlists/raft-small-words.txt -t 50 -rl 200 -r 10.0.0.5",
		"cat hosts.txt | dnsx -silent -a -resp-only | sort -u",
		"dnsx -l hosts.txt -ptr -trace -retry 3",
		"subfinder -ls",
		"subfinder -version",
		"subfinder -h | head -n 40",
		"grep -c . subfinder.txt && sort -u subfinder.txt | dnsx -silent",
		"testssl.sh --quiet --color 0 --jsonfile tls.json https://10.0.0.5:8443",
		"testssl -p -S -U 10.0.0.5:443",
		"sslscan --no-colour --xml=sslscan.xml 10.0.0.5:443",
	}
	for _, rule := range allToolRules() {
		re := regexp.MustCompile(rule.pattern)
		for _, command := range commands {
			if matchesToolInput(t, re, command) {
				t.Errorf("%s matches an ordinary command: %s", rule.name, command)
			}
		}
	}
}

// The defaults the image's wrapper applies must pass the rules, and every
// limit a rule puts a ceiling on must have a default: a ceiling alone leaves
// a command with no flag at the tool's own setting.
func TestImageDefaultsStayUnderTheRuleCeilings(t *testing.T) {
	root, err := toolinventory.FindRepoRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := toolinventory.LoadDefaults(filepath.Join(root, filepath.FromSlash(toolinventory.DefaultsPath)))
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]toolinventory.ToolDefault{}
	for _, d := range defaults {
		byName[d.Name] = d
		command := d.Command() + " 10.0.0.5"
		for _, rule := range allToolRules() {
			if matchesToolInput(t, regexp.MustCompile(rule.pattern), command) {
				t.Errorf("the image default %q is caught by %s", d.Command(), rule.name)
			}
		}
	}
	for name, flags := range map[string][]string{
		"hydra":  {"-t"},
		"ffuf":   {"-t", "-rate"},
		"httpx":  {"-t", "-rl"},
		"nuclei": {"-rl", "-c", "-bs"},
		"dnsx":   {"-t", "-rl"},
	} {
		d, ok := byName[name]
		if !ok {
			t.Errorf("%s has a rate rule but no line in %s", name, toolinventory.DefaultsPath)
			continue
		}
		for _, flag := range flags {
			value := ""
			for i, f := range d.Flags[:len(d.Flags)-1] {
				if f == flag {
					value = d.Flags[i+1]
				}
			}
			if n, err := strconv.Atoi(value); err != nil || n <= 0 {
				t.Errorf("%s: default for %s is %q, want a positive number", name, flag, value)
			}
		}
	}
}

// Each seed lands once. Deny rules sit with the built-in denials; ask rules sit
// below them and time out to a refusal. A rule the operator removed is not
// brought back by a restart.
func TestToolRulesAreSeededOnce(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	sets := []struct {
		flag  string
		rules []interceptSeedRule
		seed  func() error
	}{
		{"intercept_default_rules_v5", defaultInterceptRulesV5, d.seedDefaultInterceptRulesV5},
		{"intercept_default_rules_v6", defaultInterceptRulesV6, d.seedDefaultInterceptRulesV6},
		{"intercept_default_rules_v7", defaultInterceptRulesV7, d.seedDefaultInterceptRulesV7},
		{"intercept_default_rules_v8", defaultInterceptRulesV8, d.seedDefaultInterceptRulesV8},
	}
	names := map[string]bool{}
	for _, set := range sets {
		if len(set.rules) == 0 {
			t.Fatalf("%s: no rules defined", set.flag)
		}
		if v, _, _ := d.GetSetting(set.flag); v != "done" {
			t.Errorf("%s is %q after Open, want done", set.flag, v)
		}
		for _, rule := range set.rules {
			if names[rule.name] {
				t.Fatalf("two rules are named %s", rule.name)
			}
			names[rule.name] = true
			if !strings.HasPrefix(rule.name, "[Built-in] ") {
				t.Errorf("%s: name does not mark the rule as built in", rule.name)
			}
			var (
				action, target, typ, pattern, timeoutAction string
				enabled, timeoutEnabled                     bool
				priority, timeoutSeconds                    int
			)
			err := d.QueryRow(`
SELECT action, match_target, match_type, pattern, enabled, priority, timeout_enabled, timeout_seconds, timeout_action
  FROM intercept_rules WHERE name = $1`, rule.name).Scan(
				&action, &target, &typ, &pattern, &enabled, &priority, &timeoutEnabled, &timeoutSeconds, &timeoutAction)
			if err != nil {
				t.Fatalf("%s is not seeded: %v", rule.name, err)
			}
			if action != rule.action || target != "tool_input" || typ != "regex" || pattern != rule.pattern || !enabled {
				t.Errorf("%s: action=%s target=%s type=%s enabled=%v", rule.name, action, target, typ, enabled)
			}
			switch rule.action {
			case "deny":
				if priority != 80 || timeoutEnabled {
					t.Errorf("%s: priority=%d timeout enabled=%v, want 80 and no timeout", rule.name, priority, timeoutEnabled)
				}
			case "ask":
				if priority != 70 {
					t.Errorf("%s: priority %d, want 70", rule.name, priority)
				}
				if !timeoutEnabled || timeoutSeconds != installRuleAskTimeoutSeconds || timeoutAction != "deny" {
					t.Errorf("%s: timeout enabled=%v seconds=%d action=%s", rule.name, timeoutEnabled, timeoutSeconds, timeoutAction)
				}
			default:
				t.Errorf("%s: unexpected action %q", rule.name, rule.action)
			}
		}

		removed := set.rules[0].name
		count := func() int {
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1`, removed).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, removed); err != nil {
			t.Fatal(err)
		}
		// Put the row back whatever happens below.
		t.Cleanup(func() {
			_ = d.SetSetting(set.flag, "")
			_ = set.seed()
		})
		if err := set.seed(); err != nil {
			t.Fatal(err)
		}
		if count() != 0 {
			t.Fatalf("%s: a rule the operator deleted came back on the next start", removed)
		}
		// With the flag cleared the seed restores only what is missing.
		for i := 0; i < 2; i++ {
			if err := d.SetSetting(set.flag, ""); err != nil {
				t.Fatal(err)
			}
			if err := set.seed(); err != nil {
				t.Fatal(err)
			}
		}
		if count() != 1 {
			t.Fatalf("re-seeding left %d copies of %s, want 1", count(), removed)
		}
	}
}
