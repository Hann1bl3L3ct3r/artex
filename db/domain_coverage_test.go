package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestMentionsAlias(t *testing.T) {
	cases := []struct {
		text, alias string
		want        bool
	}{
		{"rce via template", "rce", true},
		{"open source project", "rce", false},
		{"session tokens are predictable", "token", true},
		{"tokenizer settings", "token", false},
		{"the file was uploaded", "upload", true},
		{"uploading is blocked", "upload", true},
		{"command_injection", "injection", true},
		{"cross-site scripting in search", "cross site scripting", true},
		{"server-side request forgery", "server side request forgery", true},
		{"/.git/config is readable", ".git", true},
		{"trace output", "race", false},
		{"a race condition in checkout", "race", true},
		{"reaches 169.254.169.254", "169.254.169.254", true},
		{"reaches 169.254.169.2540", "169.254.169.254", false},
		{"", "xss", false},
	}
	for _, tc := range cases {
		if got := mentionsAlias(normalizeDomainText(tc.text), tc.alias); got != tc.want {
			t.Errorf("mentionsAlias(%q, %q) = %v, want %v", tc.text, tc.alias, got, tc.want)
		}
	}
}

func TestDomainsNamedFollowsTheProofClasses(t *testing.T) {
	all := make([]string, 0, len(problemDomains))
	for _, d := range problemDomains {
		all = append(all, d.key)
	}
	// Every class the proof layer accepts must land in a domain, or a proven
	// finding of it would not count.
	classes := map[string]string{
		"rce": "injection", "command_injection": "injection", "code_injection": "injection", "ssti": "injection",
		"sqli": "injection", "nosqli": "injection", "ldap_injection": "injection", "xpath_injection": "injection",
		"ssrf": "ssrf", "xxe": "file", "path_traversal": "file", "lfi": "file", "file_read": "file",
		"xss_reflected": "xss", "xss_stored": "xss", "xss_dom": "xss",
		"bola": "authz", "idor": "authz", "broken_access_control": "authz",
		"default_credentials": "auth", "weak_credentials": "auth", "credential_reuse": "auth",
		"open_redirect": "exposure",
	}
	for class, want := range classes {
		got := domainsNamed(class, all)
		found := false
		for _, key := range got {
			found = found || key == want
		}
		if !found {
			t.Errorf("class %s names %v, want %s among them", class, got, want)
		}
	}
}

func TestDomainsForAsset(t *testing.T) {
	cases := []struct {
		typ, url, service string
		want              []string
	}{
		{"endpoint", "http://app.example.com/api/orders", "", []string{"authz", "injection", "xss", "ssrf", "file", "logic"}},
		{"service", "http://app.example.com/", "http", []string{"auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure"}},
		{"service", "", "other", []string{"service", "exposure"}},
		{"ip", "", "", []string{"service", "exposure"}},
		{"subdomain", "", "", []string{"exposure"}},
		{"app", "", "", []string{"auth", "authz", "logic", "exposure"}},
	}
	for _, tc := range cases {
		if got := domainsForAsset(tc.typ, tc.url, tc.service); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s/%q/%q: %v, want %v", tc.typ, tc.url, tc.service, got, tc.want)
		}
	}
	for _, d := range problemDomains {
		if d.label == "" || len(d.aliases) == 0 {
			t.Errorf("domain %s has no label or no alias", d.key)
		}
		for _, alias := range d.aliases {
			if alias != normalizeDomainText(alias) {
				t.Errorf("domain %s: alias %q is not in normal form", d.key, alias)
			}
		}
	}
}

func TestTaskDomainCoverage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("domain coverage", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTaskWithOptions("domain coverage, unrelated", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("domains-%d.invalid", stamp)
	var assetIDs, findingIDs []int64
	t.Cleanup(func() {
		for _, id := range findingIDs {
			_, _ = d.DeleteFinding(id)
		}
		for _, id := range assetIDs {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
	})
	asset := func(typ, url, ip, serviceType string) int64 {
		t.Helper()
		var id int64
		err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,ip,service_type,task_ids,last_seen)
VALUES($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),ARRAY[$7]::bigint[],now()) RETURNING id`,
			typ, map[bool]string{true: "app." + root}[url != ""], map[bool]string{true: root}[url != ""], url, ip, serviceType, task.ID).Scan(&id)
		if err != nil {
			t.Fatalf("insert %s asset: %v", typ, err)
		}
		assetIDs = append(assetIDs, id)
		return id
	}
	node := func(kind, state, summary string, anchors ...int64) int64 {
		t.Helper()
		payload, _ := json.Marshal(map[string]string{"summary": summary})
		var id int64
		if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload) VALUES($1,$2,$3,$4) RETURNING id`,
			task.ExplorationID, kind, state, string(payload)).Scan(&id); err != nil {
			t.Fatalf("insert %s node: %v", kind, err)
		}
		for _, a := range anchors {
			if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2)`, id, a); err != nil {
				t.Fatalf("anchor: %v", err)
			}
		}
		return id
	}
	finding := func(taskID, nodeID int64, class, name string, assets []int64) int64 {
		t.Helper()
		id, err := d.AddFinding(taskID, nodeID, class, name, "high", "details", "evidence", "worker", assets)
		if err != nil {
			t.Fatal(err)
		}
		findingIDs = append(findingIDs, id)
		return id
	}

	web := asset("service", "http://app."+root+"/", "", "http")
	endpoint := asset("endpoint", "http://app."+root+"/api/orders", "", "")
	host := asset("ip", "", fmt.Sprintf("198.51.100.%d", 1+stamp%250), "")

	fact := func(summary string, anchors ...int64) int64 {
		t.Helper()
		return node("fact", "confirmed", summary, anchors...)
	}
	fact("Login form at /login sets a session cookie without HttpOnly", web)
	fact("nmap: 22/tcp ssh and 6379/tcp redis are open", host)
	// A plan, a withdrawn fact and the operator's task statement are not
	// records of a test: the domains they name stay open.
	node("intent", "open", "Test the orders endpoint for XSS and SSRF", endpoint)
	node("fact", "dismissed", "The upload form accepts PHP files", web)
	node("fact", "origin", "Test the shop for XSS and business logic flaws", web, endpoint)
	searchNode := fact("The search parameter q changes the result set with a boolean condition", web)
	sqli := finding(task.ID, searchNode, "SQL Injection", "Search filter is injectable", nil)
	finding(task.ID, 0, "idor", "Order of another customer is readable", []int64{endpoint})
	// A finding of an unrelated task on the same asset is not this task's record.
	finding(other.ID, 0, "xss", "Reflected XSS in search", []int64{web})

	claim := FindingClaimInput{Class: "sqli", Oracle: "boolean_differential",
		Spec: json.RawMessage(`{"class":"sqli","oracle":"boolean_differential"}`), Origin: ProofOriginSubmitProof}
	_, vid, err := d.AddFindingClaim(t.Context(), sqli, claim)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.StartFindingVerification(vid); err != nil || !ok {
		t.Fatalf("start verification: %t %v", ok, err)
	}
	if applied, err := d.FinishFindingVerification(t.Context(), vid, FindingVerificationResult{Verdict: ProofProven, Level: 2, Reason: "condition_controls_response"}); err != nil || !applied {
		t.Fatalf("finish verification: %t %v", applied, err)
	}

	cov, err := d.Assets().TaskDomainCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.AssetsTotal != 3 || cov.AssetsWithGaps != 3 || cov.Truncated || len(cov.Assets) != 3 {
		t.Fatalf("totals: %+v", cov)
	}
	want := []AssetDomains{
		{AssetID: web, Type: "service", Recorded: []string{"auth", "injection"}, Proven: []string{"injection"},
			Missing: []string{"authz", "xss", "ssrf", "file", "logic", "exposure"}},
		{AssetID: endpoint, Type: "endpoint", Recorded: []string{"authz"},
			Missing: []string{"injection", "xss", "ssrf", "file", "logic"}},
		{AssetID: host, Type: "ip", Recorded: []string{"service"}, Missing: []string{"exposure"}},
	}
	for i, w := range want {
		got := cov.Assets[i]
		if got.AssetID != w.AssetID || got.Type != w.Type || got.Label == "" ||
			!reflect.DeepEqual(got.Recorded, w.Recorded) || !reflect.DeepEqual(got.Proven, w.Proven) || !reflect.DeepEqual(got.Missing, w.Missing) {
			t.Errorf("asset %d: got %+v, want %+v", i, got, w)
		}
	}
	totals := map[string]DomainTotal{}
	for _, dt := range cov.Domains {
		totals[dt.Key] = dt
	}
	for key, w := range map[string][3]int{
		"injection": {2, 1, 1}, "auth": {1, 1, 0}, "authz": {2, 1, 0}, "xss": {2, 0, 0},
		"exposure": {2, 0, 0}, "service": {1, 1, 0},
	} {
		if got := totals[key]; got.Total != w[0] || got.Recorded != w[1] || got.Proven != w[2] || got.Label == "" {
			t.Errorf("domain %s: %+v, want total/recorded/proven %v", key, got, w)
		}
	}

	// A proven finding the operator dismissed stays a record and stops being proof.
	if _, err := d.Exec(`UPDATE findings SET status='false_positive' WHERE id=$1`, sqli); err != nil {
		t.Fatal(err)
	}
	cov, err = d.Assets().TaskDomainCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := cov.Assets[0]; got.AssetID != web || len(got.Proven) != 0 || !reflect.DeepEqual(got.Recorded, []string{"auth", "injection"}) {
		t.Fatalf("after dismissal: %+v", got)
	}

	if empty, err := d.Assets().TaskDomainCoverage(0); err != nil || empty.AssetsTotal != 0 || empty.Domains == nil || empty.Assets == nil {
		t.Fatalf("no task: %+v err=%v", empty, err)
	}
}
