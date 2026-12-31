package db

import (
	"regexp"
	"strings"
	"testing"
)

func TestExternalSurfaceRulePatterns(t *testing.T) {
	cases := []struct {
		rule string
		hit  []string
		miss []string
	}{
		{
			rule: "Rate limit: dnsx",
			hit: []string{
				"dnsx -l hosts.txt -t 101",
				"dnsx -d example.com -w words.txt -threads 500 -a",
				"dnsx -l hosts.txt -a -rl 501",
				"dnsx -l hosts.txt --rate-limit=10000",
				"cat hosts.txt | dnsx -silent -rl 0",
				"cat hosts.txt | dnsx -silent -rl -1",
				"dnsx -l hosts.txt -rl=0 -a",
				"dnsx -silent -a -r 10.0.0.5 -t=250 < hosts.txt",
				"cd /tmp && dnsx -l hosts.txt -o 'out file.txt' -t 1000",
			},
			miss: []string{
				"dnsx -l hosts.txt -a -resp",
				"dnsx -l hosts.txt -t 100 -rl 500",
				"dnsx -l hosts.txt -t 50 -rl 200 -r 10.0.0.5",
				"dnsx -l hosts.txt -retry 500 -trace",
				"dnsx -l hosts.txt -trace-max-recursion 1000",
				// Another command's flag is not dnsx's.
				"dnsx -l hosts.txt -silent | ffuf -u http://10.0.0.5/FUZZ -w - -t 200",
				"dnsx -l hosts.txt -a; sort -t 500 out.txt",
				"grep -rn dnsx notes/ | head -n 500",
			},
		},
		{
			rule: "Tool self-update: dnsx and subfinder",
			hit: []string{
				"dnsx -up",
				"dnsx -update",
				"subfinder -up",
				"subfinder --update",
				"subfinder -silent -up",
			},
			miss: []string{
				"dnsx -duc -l hosts.txt",
				"subfinder -duc -ls",
				"dnsx -l updates.txt -a",
				"subfinder -ls; echo up",
				"httpx -silent -l hosts.txt",
			},
		},
		{
			rule: "Third-party disclosure: subfinder",
			hit: []string{
				"subfinder -d example.com",
				"subfinder -d example.com -silent | httpx -silent -title",
				"subfinder -silent -all -d example.com,example.org -o subs.txt",
				"subfinder -domain=example.com -oJ",
				"subfinder -dL domains.txt -oD out/",
				"subfinder --list domains.txt -nW",
				"echo example.com | subfinder -silent",
				"cat domains.txt |subfinder -silent -o subs.txt",
				"subfinder -silent < domains.txt",
				"cd /tmp && subfinder -s crtsh -d example.com 2>&1 | tee subfinder.log",
				"bash -c 'subfinder -d example.com'",
			},
			miss: []string{
				// These ask nobody.
				"subfinder -ls",
				"subfinder -list-sources -oJ",
				"subfinder -version",
				"subfinder -h",
				"subfinder -h | head -n 40",
				// The word in a file name, or in another command's arguments.
				"sort -u subfinder.txt | dnsx -silent -a",
				"grep -rn subfinder notes/",
				"subfinder -ls; dnsx -d example.com -w words.txt",
				"amass enum -d example.com",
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
	for _, rule := range defaultInterceptRulesV8 {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
		switch rule.action {
		case "deny":
			if rule.priority != 80 {
				t.Errorf("%s: a deny at priority %d, want 80", rule.name, rule.priority)
			}
		case "ask":
			if rule.priority != 70 {
				t.Errorf("%s: an ask at priority %d, want 70", rule.name, rule.priority)
			}
			if !strings.Contains(rule.message, "operator approval") {
				t.Errorf("%s: the message does not say the command waits for the operator: %q", rule.name, rule.message)
			}
		default:
			t.Errorf("%s: action %q", rule.name, rule.action)
		}
	}
}
