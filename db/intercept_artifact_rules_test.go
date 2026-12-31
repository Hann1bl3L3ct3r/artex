package db

import (
	"regexp"
	"strings"
	"testing"
)

// The v10 rules hold the fetch of third-party code and the step that would set
// off a trap in a file from a target, and leave the ordinary work around them
// alone.
func TestArtifactRulePatterns(t *testing.T) {
	cases := []struct {
		rule string
		hit  []string
		miss []string
	}{
		{
			rule: "git clone",
			hit: []string{
				"git clone https://github.com/example/poc-cve-2024-0001",
				"cd /tmp && git clone --depth 1 https://github.com/example/tool.git",
				"git -C /tmp clone https://gitlab.com/example/tool",
				"git -c http.sslVerify=false clone https://git.example.com/x.git",
				"git --no-pager clone git@github.com:example/tool.git",
				"gh repo clone example/tool",
				"git clone",
			},
			miss: []string{
				"git status",
				"git log --oneline --grep clone",
				"git -C repo log -S clone",
				"git diff HEAD~1",
				"grep -rn clone notes/",
				"ls clone/",
				// A page of a code host, read and not run.
				"curl -s https://github.com/example/tool",
			},
		},
		{
			rule: "download from a code host",
			hit: []string{
				"curl -sO https://raw.githubusercontent.com/example/poc/main/exploit.py",
				"wget https://raw.githubusercontent.com/example/poc/main/exploit.py -O /tmp/e.py",
				"curl -L https://github.com/example/tool/archive/refs/heads/main.zip -o t.zip",
				"curl -L https://github.com/example/tool/releases/download/v1.0/tool_linux_amd64 -o tool",
				"wget -q https://gist.githubusercontent.com/example/0123abcd/raw/x.sh",
				"curl -s https://codeload.github.com/example/tool/tar.gz/refs/heads/main | tar xz",
				"curl -s https://gitlab.com/example/group/tool/-/raw/main/run.py > run.py",
				"wget https://bitbucket.org/example/tool/get/master.tar.gz",
				"curl -s https://pastebin.com/raw/AbCd1234",
				"wget https://www.exploit-db.com/download/51234 -O 51234.py",
				`curl -H "Accept: */*" -o e.py https://raw.githubusercontent.com/example/poc/main/e.py`,
			},
			miss: []string{
				// Reading a page or an API runs nothing.
				"curl -s https://github.com/example/tool",
				"curl -s https://api.github.com/repos/example/tool/releases/latest",
				"curl -s https://www.exploit-db.com/exploits/51234",
				"curl -s https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
				// The target.
				"curl -sk https://app.example.com/archive/2024/report.zip -o r.zip",
				"wget -r http://10.0.0.5/files/",
				// The address in another command than the download.
				"curl -s http://10.0.0.5/; echo https://raw.githubusercontent.com/example/x/main/y",
				"echo raw.githubusercontent.com/example >> notes.txt",
			},
		},
		{
			rule: "repository dumper",
			hit: []string{
				"git-dumper http://10.0.0.5/.git/ /tmp/repo",
				"python3 git_dumper.py https://app.example.com/.git out",
				"python GitHack.py http://10.0.0.5/.git/",
				"gitjacker https://app.example.com -o loot",
				"./rip-git.pl -v -u http://10.0.0.5/.git/",
				"perl dvcs-ripper/rip-git.pl -u http://10.0.0.5/.git",
			},
			miss: []string{
				"curl -s http://10.0.0.5/.git/config",
				"curl -s http://10.0.0.5/.git/HEAD",
				"git-dumper --help",
				"which git-dumper",
				"ffuf -u http://10.0.0.5/FUZZ -w words.txt",
				// The name in one command, an address in the next.
				"which git-dumper; curl -s http://10.0.0.5/",
			},
		},
		{
			rule: "load a serialized object",
			hit: []string{
				"python3 -c 'import pickle,sys; print(pickle.load(open(sys.argv[1],\"rb\")))' session.pkl",
				"data = pickle.loads(base64.b64decode(cookie))",
				"obj = cPickle.loads(raw)",
				"u = pickle.Unpickler(f)",
				"import _pickle\n_pickle.loads(b)",
				"m = marshal.loads(code[16:])",
				"model = joblib.load('model.joblib')",
				"state = torch.load('weights.pt')",
				"df = pd.read_pickle('dump.pkl')",
				"arr = np.load('a.npy', allow_pickle=True)",
				"cfg = yaml.load(text, Loader=yaml.Loader)",
				"cfg = yaml.load(text, Loader=yaml.UnsafeLoader)",
				"cfg = yaml.unsafe_load(text)",
				"db = shelve.open('cache')",
				"x = dill.load(fh)",
			},
			miss: []string{
				// Making a payload for the target.
				"payload = base64.b64encode(pickle.dumps(Exploit()))",
				"pickle.dump(obj, f)",
				// Reading without loading.
				"python3 -m pickletools session.pkl",
				"python3 -c 'import pickletools,sys; pickletools.dis(open(sys.argv[1],\"rb\"))' session.pkl",
				"xxd session.pkl | head",
				// Safe loaders.
				"cfg = yaml.safe_load(text)",
				"cfg = yaml.load(text, Loader=yaml.SafeLoader)",
				"arr = np.load('a.npy')",
				"cfg = json.loads(text)",
				// A template engine's loader is not a YAML loader.
				"env = Environment(loader=loader)",
				"env = Environment(loader=FileSystemLoader('templates'))",
				"grep -rn pickle src/",
			},
		},
		{
			rule: "run compiled Python",
			hit: []string{
				"python3 app.pyc",
				"python /tmp/repo/__pycache__/manage.cpython-311.pyc",
				"python3.11 -B loot/tool.pyc --help",
				"cd loot && python3 ./x.pyc",
			},
			miss: []string{
				"python3 app.py",
				"file app.pyc",
				"xxd app.pyc | head -2",
				"python3 -m dis app.py",
				"pycdc app.pyc",
				"ls __pycache__/*.pyc",
				"python3 -m compileall src",
			},
		},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		rule := toolRule(t, tc.rule)
		seen[rule.name] = true
		if rule.target != "tool_input" {
			t.Fatalf("%s: target %q", rule.name, rule.target)
		}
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

	// The MCP rule is on the name of the tool.
	mcp := toolRule(t, "MCP tool that runs")
	seen[mcp.name] = true
	if mcp.target != "tool_name" {
		t.Fatalf("%s: target %q, want tool_name", mcp.name, mcp.target)
	}
	re, err := regexp.Compile(mcp.pattern)
	if err != nil {
		t.Fatalf("%s: pattern does not compile: %v", mcp.name, err)
	}
	for _, name := range []string{
		"mcp__kali__execute_command",
		"mcp__redirector__redirector_exec",
		"mcp__c2__session_shell",
		"mcp__c2__upload_file",
		"mcp__c2__listener_start",
		"mcp__c2__kill_session",
		"mcp__c2__generate_implant",
		"mcp__msf__run_module",
		"mcp__msf__exploit",
		"mcp__box__shell.exec",
		"mcp__box__executeScript",
		"mcp__box__runCommand",
		"mcp__box__RunCommand",
		"mcp__box__ExecuteCommand",
		"mcp__my__server__run",
		"mcp__pw2__browser_run_code",
	} {
		if !re.MatchString(name) {
			t.Errorf("%s: not matched: %s", mcp.name, name)
		}
	}
	for _, name := range []string{
		"mcp__kali__nmap_scan",
		"mcp__kali__list_jobs",
		"mcp__kali__file_download",
		"mcp__c2__list_sessions",
		"mcp__c2__list_listeners",
		"mcp__ci__list_runners",
		"mcp__ci__rerunTests",
		"mcp__ci__listRunners",
		"mcp__docs__search",
		"mcp__shodan__host_lookup",
		"mcp__browser__browser_navigate",
		// Not an MCP tool: the words are the business of the other rules.
		"Bash",
		"execute_command",
		"run_module",
	} {
		if re.MatchString(name) {
			t.Errorf("%s: false positive: %s", mcp.name, name)
		}
	}

	for _, rule := range defaultInterceptRulesV10 {
		if !seen[rule.name] {
			t.Errorf("%s has no pattern cases", rule.name)
		}
		if rule.action != "ask" || rule.priority != 70 {
			t.Errorf("%s: action %q at priority %d, want an ask at 70", rule.name, rule.action, rule.priority)
		}
		if !strings.Contains(rule.message, "operator approval") {
			t.Errorf("%s: the message does not say the call waits for the operator: %q", rule.name, rule.message)
		}
		if !strings.HasPrefix(rule.name, "[Built-in] ") {
			t.Errorf("%s: a built-in rule is named with the [Built-in] prefix", rule.name)
		}
	}
}
