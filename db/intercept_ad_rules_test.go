package db

import (
	"regexp"
	"strings"
	"testing"
)

func TestInternalNetworkRulePatterns(t *testing.T) {
	cases := []struct {
		rule string
		hit  []string
		miss []string
	}{
		{
			rule: "Relay: ntlmrelayx",
			hit: []string{
				"ntlmrelayx.py -t ldap://10.0.0.5 --escalate-user svc",
				"impacket-ntlmrelayx -tf targets.txt -smb2support",
				"python3 /usr/local/bin/ntlmrelayx.py -t smb://10.0.0.5",
				"nohup impacket-ntlmrelayx -t http://10.0.0.6/certsrv/certfnsh.asp --adcs &",
				"certipy relay -target http://10.0.0.6",
				"certipy-ad relay -target rpc://10.0.0.6 -ca CORP-CA",
				"certipy  relay -target http://10.0.0.6 -template DomainController",
			},
			miss: []string{
				// The bare word is not a command in the image.
				"grep -rn ntlmrelayx notes/",
				"echo 'ntlmrelayx needs a listener' >> notes.md",
				"certipy find -u svc@corp.example.com -p pw -dc-ip 10.0.0.5",
				"certipy req -u svc@corp.example.com -p pw -ca CORP-CA -template relay-test",
				"certipy auth -pfx relay.pfx",
				"smbserver.py share /tmp/share -smb2support",
			},
		},
		{
			rule: "Account lockout: NetExec",
			hit: []string{
				"nxc smb 10.0.0.5 -u users.txt -p passwords.txt",
				"nxc smb 10.0.0.5 -u users.txt -p passwords.txt --no-bruteforce",
				"netexec ldap 10.0.0.5 -u /tmp/users -p /usr/share/wordlists/10k-most-common.txt --continue-on-success",
				"nxc smb 10.0.0.0/24 -p /usr/share/wordlists/top-passwords-shortlist.txt -u ./users.lst",
				"nxc winrm 10.0.0.5 --username users.txt --password=passwords.txt",
				"nxc smb 10.0.0.5 -u users.txt -H hashes.txt",
				"nxc smb 10.0.0.5 -u alice bob carol -p 'Winter2026!' 'Spring2026!'",
				"nxc smb 10.0.0.5 -u users.txt -p Winter2026 Spring2026 --continue-on-success",
				`nxc smb 10.0.0.5 -u "users.txt" -p "passwords.txt"`,
				"nxc ssh 10.0.0.5 -u users.txt -p Winter2026 Spring2026",
				"cd /tmp && nxc smb dc01.corp.example.com -d corp -u users.txt -p passwords.txt | tee out.txt",
				"bash -c 'nxc smb 10.0.0.5 -u alice bob -p pw1 pw2'",
			},
			miss: []string{
				"nxc smb 10.0.0.5 -u svc_backup -p 'Winter2026!'",
				"nxc smb 10.0.0.0/24 -u svc_backup -p 'Winter2026!' --shares",
				// One password across a user list is one attempt per account.
				"nxc smb 10.0.0.5 -u users.txt -p 'Winter2026!' --continue-on-success",
				"nxc smb 10.0.0.5 -u users.txt -p Winter2026 2>&1 | tee spray.txt",
				"nxc smb 10.0.0.5 -u users.txt -p Winter2026 > spray.txt",
				// One account against a password list is hydra's job and its rule.
				"nxc ssh 10.0.0.5 -u root -p /usr/share/wordlists/ssh-betterdefaultpasslist.txt",
				"nxc smb targets.txt -u administrator -H 31d6cfe0d16ae931b73c59d7e0c089c0 --local-auth",
				"nxc smb 10.0.0.5 -u '' -p '' --shares",
				"nxc ldap 10.0.0.5 -u svc -p pw --users-export users.txt",
				// Two commands, each with one list.
				"nxc smb 10.0.0.5 -u users.txt -p Winter2026; nxc smb 10.0.0.6 -u admin -p passwords.txt",
				"hydra -L users.txt -P passwords.txt 10.0.0.5 ssh",
				"cat users.txt passwords.txt | wc -l",
			},
		},
		{
			rule: "Directory write: certipy",
			hit: []string{
				"certipy template -u svc@corp.example.com -p pw -template User -write-default-configuration",
				"certipy-ad template -u svc@corp.example.com -p pw -template User -write-configuration user.json",
				"certipy template -template User -write-c user.json -u svc@corp.example.com -p pw",
				"certipy template -template User -write-d -no-save",
				"certipy shadow auto -u svc@corp.example.com -p pw -account srv01",
				"certipy shadow -u svc@corp.example.com -p pw -account srv01 add",
				"certipy-ad shadow clear -account srv01 -u svc@corp.example.com -p pw",
				"certipy shadow remove -account srv01 -device-id 1f2e -u svc@corp.example.com -p pw",
				"certipy account create -u svc@corp.example.com -p pw -user 'EVIL$' -dns dc01.corp.example.com",
				"certipy account -u svc@corp.example.com -p pw -user srv01 -upn administrator update",
				"certipy-ad account delete -u svc@corp.example.com -p pw -user 'EVIL$'",
			},
			miss: []string{
				"certipy template -u svc@corp.example.com -p pw -template User -save-configuration user.json",
				"certipy template -u svc@corp.example.com -p pw -template User",
				"certipy shadow list -u svc@corp.example.com -p pw -account srv01",
				"certipy shadow info -account srv01 -device-id 1f2e -u svc@corp.example.com -p pw",
				"certipy account read -u svc@corp.example.com -p pw -user srv01",
				"certipy find -u svc@corp.example.com -p pw -vulnerable",
				"certipy req -u svc@corp.example.com -p pw -ca CORP-CA -template User -upn administrator@corp.example.com",
				"certipy auth -pfx administrator.pfx -dc-ip 10.0.0.5",
				// Another command after it is not its argument.
				"certipy shadow list -account srv01 -u svc@corp.example.com -p pw; echo auto",
				"certipy account read -user srv01 -u svc@corp.example.com -p pw && rm delete.me",
			},
		},
		{
			rule: "Directory write: impacket",
			hit: []string{
				"addcomputer.py corp.example.com/svc:pw -computer-name 'EVIL$' -computer-pass 'Passw0rd!' -dc-ip 10.0.0.5",
				"impacket-addcomputer corp.example.com/svc:pw -delete -computer-name 'EVIL$'",
				"changepasswd.py corp.example.com/alice:old@10.0.0.5 -newpass 'New-Passw0rd!'",
				"impacket-changepasswd corp.example.com/alice@10.0.0.5 -altuser svc -altpass pw -reset",
				"rbcd.py corp.example.com/svc:pw -delegate-from 'EVIL$' -delegate-to 'SRV01$' -dc-ip 10.0.0.5 -action write",
				"impacket-rbcd corp.example.com/svc:pw -delegate-to 'SRV01$' -action flush",
				"rbcd.py -action remove -delegate-from 'EVIL$' -delegate-to 'SRV01$' corp.example.com/svc:pw",
				"dacledit.py corp.example.com/svc:pw -principal svc -target-dn 'DC=corp,DC=example,DC=com' -rights DCSync -action write",
				"impacket-dacledit corp.example.com/svc:pw -action restore -file acl.bak",
				"owneredit.py corp.example.com/svc:pw -new-owner svc -target srv01 -action write",
				"owneredit.py corp.example.com/svc:pw -new-owner svc -target srv01 -act write",
				"badsuccessor.py corp.example.com/svc:pw -action add -target-ou 'OU=Servers,DC=corp,DC=example,DC=com'",
				"impacket-badsuccessor corp.example.com/svc:pw -action=delete -dmsa-name dMSA-1A2B3C4D",
			},
			miss: []string{
				"rbcd.py corp.example.com/svc:pw -delegate-to 'SRV01$' -dc-ip 10.0.0.5 -action read",
				"rbcd.py corp.example.com/svc:pw -delegate-to 'SRV01$' -dc-ip 10.0.0.5",
				"dacledit.py corp.example.com/svc:pw -target-dn 'DC=corp,DC=example,DC=com' -action read",
				"dacledit.py corp.example.com/svc:pw -target-dn 'DC=corp,DC=example,DC=com' -action backup -file acl.bak",
				"owneredit.py corp.example.com/svc:pw -target srv01 -action read",
				"badsuccessor.py corp.example.com/svc:pw -action search",
				"secretsdump.py corp.example.com/administrator:pw@10.0.0.5",
				"impacket-GetNPUsers corp.example.com/ -usersfile users.txt -dc-ip 10.0.0.5 -outputfile asrep.txt",
				"psexec.py corp.example.com/administrator:pw@10.0.0.5 'net user'",
				"getST.py -spn cifs/srv01.corp.example.com -impersonate administrator corp.example.com/'EVIL$':pw",
				// The bare word is not a command in the image.
				"grep -rn addcomputer notes/",
				"rbcd.py corp.example.com/svc:pw -delegate-to 'SRV01$' -action read; echo write",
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
	for _, rule := range defaultInterceptRulesV7 {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
		// These are steps of an internal test that need the engagement lead's
		// agreement, not things the platform forbids.
		if rule.action != "ask" || rule.priority != 70 {
			t.Errorf("%s: action=%s priority=%d, want ask at 70", rule.name, rule.action, rule.priority)
		}
		if !strings.Contains(rule.message, "operator approval") {
			t.Errorf("%s: the message does not say the command waits for the operator: %q", rule.name, rule.message)
		}
	}
}
