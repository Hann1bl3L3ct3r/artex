package db

import (
	"regexp"
	"testing"
)

func TestNucleiRulePatterns(t *testing.T) {
	cases := []struct {
		rule string
		hit  []string
		miss []string
	}{
		{
			rule: "nuclei rate and concurrency",
			hit: []string{
				"nuclei -u http://10.0.0.5 -rl 500",
				"nuclei -l hosts.txt -rate-limit=151",
				"nuclei -l hosts.txt -c 50",
				"nuclei -l hosts.txt -concurrency 26 -silent",
				"nuclei -l hosts.txt -bs 100",
				"nuclei -l hosts.txt --bulk-size=64",
				"nuclei -l hosts.txt -rlm 20000",
				"cat hosts.txt | nuclei -silent -t http/cves/ -c 200",
				"/opt/tools/bin/nuclei -u http://10.0.0.5 -H 'Cookie: s=1; t=2' -rl 1000",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5",
				"nuclei -u http://10.0.0.5 -rl 150 -c 25 -bs 25",
				"nuclei -u http://10.0.0.5 -rl 50 -c 10 -bs 10 -rlm 9000",
				"nuclei -u http://10.0.0.5 -timeout 100 -retries 30 -mhe 100",
				"nuclei -u http://10.0.0.5 -hbs 50 -headc 50 -pc 50",
				"nuclei -u http://10.0.0.5 -silent | head -c 500",
				// A path under the template directory is not the command.
				"grep -rl wordpress /opt/nuclei-templates/http -c 100",
				"wc -c 100 /opt/nuclei-templates/TEMPLATES-STATS.md",
			},
		},
		{
			rule: "code templates",
			hit: []string{
				"nuclei -u http://10.0.0.5 -t ./x.yaml -code",
				"nuclei -code -t ./x.yaml -u http://10.0.0.5",
				"nuclei -u http://10.0.0.5 --code=true -t ./x.yaml",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -t http/cves/ -severity high",
				"nuclei -u http://10.0.0.5 -t ./status-code.yaml",
				"nuclei -u http://10.0.0.5 -t custom/ -o out-code.txt",
			},
		},
		{
			rule: "Tool self-update: nuclei",
			hit: []string{
				"nuclei -up",
				"nuclei -update",
				"nuclei -ut",
				"nuclei -update-templates",
				"nuclei -ud /tmp/templates -ut",
				"nuclei -u http://10.0.0.5 -update-template-dir=/tmp/t",
				"nuclei -reset",
				"nuclei -silent -ut && nuclei -u http://10.0.0.5",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -duc",
				"nuclei -u http://10.0.0.5 -resume resume.cfg",
				"nuclei -u http://10.0.0.5/update -t http/cves/",
				"nuclei -version",
				"nuclei -u http://10.0.0.5 -uc-like-flag",
			},
		},
		{
			rule: "templates from a URL",
			hit: []string{
				"nuclei -u http://10.0.0.5 -turl https://example.com/t.yaml",
				"nuclei -u http://10.0.0.5 -template-url=https://example.com/t.yaml",
				"nuclei -u http://10.0.0.5 -wurl https://example.com/w.yaml",
				"nuclei -u http://10.0.0.5 -workflow-url https://example.com/w.yaml",
				`nuclei -u http://10.0.0.5 -ai "find admin panels"`,
				`nuclei -u http://10.0.0.5 -prompt "find admin panels"`,
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -t http/exposed-panels/",
				"nuclei -u http://10.0.0.5 -w workflows/wordpress-workflow.yaml",
				"nuclei -u http://10.0.0.5 -as",
				"nuclei -u http://10.0.0.5 -a pdteam",
			},
		},
		{
			rule: "vendor cloud",
			hit: []string{
				"nuclei -u http://10.0.0.5 -pd",
				"nuclei -u http://10.0.0.5 -dashboard",
				"nuclei -pdu results.jsonl",
				"nuclei -u http://10.0.0.5 -cup",
				"nuclei -u http://10.0.0.5 -cloud-upload -tid 42",
				"nuclei -auth",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -o results.txt -jsonl",
				"nuclei -u http://10.0.0.5 -silent -stats -si 10",
				"nuclei -u http://10.0.0.5 -sf secrets.yaml -ps",
				"nuclei -u http://10.0.0.5 -H 'Authorization: Bearer x'",
			},
		},
		{
			rule: "nuclei: targets from a search engine",
			hit: []string{
				"nuclei -uc -uq 'http.title:\"Grafana\"' -ue shodan",
				"nuclei -uncover -uncover-query 'ssl:example.com'",
				"nuclei -t http/cves/ -uq 'product:nginx'",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -t http/cves/",
				"nuclei -l hosts.txt -ul-like",
				"nuclei -u http://10.0.0.5 -ut-like",
			},
		},
		{
			rule: "image defaults switched off",
			hit: []string{
				"nuclei -u http://10.0.0.5 -ni=false",
				"nuclei -u http://10.0.0.5 -no-interactsh=0",
				"nuclei -u http://10.0.0.5 -duc=false",
				"nuclei -u http://10.0.0.5 -disable-update-check=False",
				"nuclei -u http://10.0.0.5 -headless -sc=false",
				"nuclei -u http://10.0.0.5 --system-chrome=f",
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -ni -duc -sc",
				"nuclei -u http://10.0.0.5 -ni=true",
				"nuclei -u http://10.0.0.5 -headless -sc",
				"nuclei -u http://10.0.0.5 -fr=false",
			},
		},
		{
			rule: "denial-of-service templates",
			hit: []string{
				"nuclei -u http://10.0.0.5 -tags dos",
				"nuclei -u http://10.0.0.5 -tags cve,dos,rce",
				"nuclei -u http://10.0.0.5 -itags dos",
				"nuclei -u http://10.0.0.5 -include-tags=fuzz,dos",
				`nuclei -u http://10.0.0.5 -tags "dos"`,
			},
			miss: []string{
				"nuclei -u http://10.0.0.5 -tags cve,rce",
				"nuclei -u http://10.0.0.5 -etags dos",
				"nuclei -u http://10.0.0.5 -exclude-tags dos,fuzz",
				"nuclei -u http://10.0.0.5 -tags dos-like,ados",
				"nuclei -u http://10.0.0.5 -itags fuzz",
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
	for _, rule := range defaultInterceptRulesV6 {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
		if rule.action != "deny" || rule.priority != 80 {
			t.Errorf("%s: action=%s priority=%d, want deny at 80", rule.name, rule.action, rule.priority)
		}
	}
}
