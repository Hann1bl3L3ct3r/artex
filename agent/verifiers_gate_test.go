package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

// With a noise profile on, the requests of a race still have to arrive together.
// Paced one per slot they were a second apart under "quiet", and the tool
// reported "no race" for a target that had one.
func TestARaceBurstIsNotPacedApart(t *testing.T) {
	gov := egress.Default()
	before := gov.Profile()
	if err := gov.SetProfile(egress.ProfileQuiet); err != nil {
		t.Fatal(err)
	}
	defer gov.SetProfile(before)

	var mu sync.Mutex
	var arrivals []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := (&ToolSet{}).runRaceHTTP(ctx, srv.Client(), "POST", srv.URL+"/redeem", nil, `{"code":"PROMO"}`, 6)
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded != 6 {
		t.Fatalf("race result: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	first, last := arrivals[0], arrivals[0]
	for _, a := range arrivals {
		if a.Before(first) {
			first = a
		}
		if a.After(last) {
			last = a
		}
	}
	if spread := last.Sub(first); spread > 500*time.Millisecond {
		t.Fatalf("the six requests of the race arrived %s apart under the quiet profile; they have to arrive together", spread)
	}
}

func TestAProxyAddressThatDoesNotParseSendsNothing(t *testing.T) {
	for _, addr := range []string{"http://%zz", "http://", "://"} {
		if _, err := (&ToolSet{proxyAddr: addr}).verifierHTTPClient(time.Second); err == nil {
			t.Errorf("proxy address %q: the client was built and would have gone out directly", addr)
		}
	}
	for _, addr := range []string{"", "127.0.0.1:8788", "http://127.0.0.1:8788"} {
		if _, err := (&ToolSet{proxyAddr: addr}).verifierHTTPClient(time.Second); err != nil {
			t.Errorf("proxy address %q: %v", addr, err)
		}
	}
}

// The gate of the verifier tools decides on the same rules as insert_assets
// does. When those rules cannot be read, the request must not go out.
func TestAVerifierTargetIsRefusedWhenTheRulesCannotBeRead(t *testing.T) {
	stubVerifierResolve(t, nil)
	d := testDB(t)
	task, err := d.CreateTaskWithOptions("verifier gate", "fixture", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.com"}},
	})
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	ts := &ToolSet{as: d.Assets(), taskID: task.ID}

	if err := ts.checkVerifierTarget("https://app.example.com/graphql"); err != nil {
		t.Errorf("a host on the allow list was refused: %v", err)
	}
	if err := ts.checkVerifierTarget("https://other.example.org/graphql"); err == nil {
		t.Error("a host outside the allow list was accepted")
	}

	// An allow rule that has expired leaves the list in place.
	rules, err := d.Assets().ListTaskInterceptRules(task.ID)
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules=%v err=%v", rules, err)
	}
	past := time.Now().Add(-time.Minute)
	if _, err := d.Assets().UpdateTaskInterceptRule(task.ID, rules[0].ID, "allow", "exact_domain", "app.example.com", "", true, &past); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://app.example.com/graphql", "https://other.example.org/graphql"} {
		if err := ts.checkVerifierTarget(target); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Errorf("%s after the only allow rule expired: %v", target, err)
		}
	}

	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	d.Close()
	err = ts.checkVerifierTarget("https://app.example.com/graphql")
	if err == nil {
		t.Fatal("the rules could not be read and the target was accepted")
	}
	if !strings.Contains(err.Error(), "not sent") {
		t.Errorf("the refusal does not say that nothing was sent: %v", err)
	}
}

// stubVerifierResolve replaces the lookup of localTargetRefusal for one test.
// A name that is not in the table does not resolve.
func stubVerifierResolve(t *testing.T, table map[string][]string) {
	t.Helper()
	before := verifierResolve
	verifierResolve = func(_ context.Context, host string) ([]net.IP, error) {
		addrs, ok := table[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			ips = append(ips, net.ParseIP(a))
		}
		return ips, nil
	}
	t.Cleanup(func() { verifierResolve = before })
}

// The verifier tools send from the server process. An address of that machine
// or of its link is refused unless an allow rule names the address.
func TestAVerifierTargetOnTheHostItselfNeedsARuleOnTheAddress(t *testing.T) {
	stubVerifierResolve(t, map[string][]string{
		"app.example.com":     {"192.0.2.10"},
		"rebound.example.com": {"192.0.2.10", "127.0.0.1"},
		"meta.example.com":    {"169.254.169.254"},
		"six.example.com":     {"::1"},
	})
	allow := func(kind, pattern string) []db.AssetInterceptRule {
		return []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern}}
	}
	cases := []struct {
		url   string
		rules []db.AssetInterceptRule
		ok    bool
	}{
		{"https://app.example.com/graphql", nil, true},
		{"https://unresolvable.example.org/", nil, true},
		{"http://192.0.2.10/", nil, true},
		{"http://10.0.0.5:8080/", nil, true},

		{"http://127.0.0.1:8787/api/tasks", nil, false},
		{"http://127.8.9.10/", nil, false},
		{"http://[::1]:8787/", nil, false},
		{"http://[::ffff:127.0.0.1]/", nil, false},
		{"http://0.0.0.0:8787/", nil, false},
		{"http://169.254.169.254/latest/meta-data/", nil, false},
		{"http://[fe80::1%25eth0]/", nil, false},
		{"http://[fd00:ec2::254]/latest/", nil, false},
		{"http://100.100.100.200/latest/", nil, false},
		{"http://224.0.0.1/", nil, false},
		{"http://localhost:5432/", nil, false},
		{"http://LOCALHOST./", nil, false},
		{"http://db.localhost/", nil, false},
		{"http://2130706433/", nil, false},
		{"http://0x7f.0.0.1/", nil, false},
		{"http://127.1/", nil, false},
		{"http://0177.0.0.1/", nil, false},
		{"https://rebound.example.com/", nil, false},
		{"https://meta.example.com/latest/", nil, false},
		{"https://six.example.com/", nil, false},

		// The name being allowed is not enough: it is the target that chose the address.
		{"https://rebound.example.com/", allow("exact_domain", "rebound.example.com"), false},
		{"https://rebound.example.com/", allow("fuzzy_domain", ".example.com"), false},
		{"https://rebound.example.com/", allow("fuzzy_url", "example.com"), false},
		// A rule on the address is the operator saying that this machine is meant.
		{"https://rebound.example.com/", allow("exact_ip", "127.0.0.1"), true},
		{"http://127.0.0.1:3000/rest/user/login", allow("exact_ip", "127.0.0.1"), true},
		{"http://127.0.0.1:3000/rest/user/login", allow("cidr", "127.0.0.0/8"), true},
		{"http://127.0.0.1:3000/rest/user/login", allow("exact_url", "http://127.0.0.1:3000/rest/user/login"), true},
		{"http://127.0.0.1:3000/", allow("exact_ip", "127.0.0.2"), false},
		{"http://localhost:3000/", allow("exact_domain", "localhost"), true},
		{"http://localhost:3000/", allow("exact_ip", "127.0.0.1"), true},
		{"http://169.254.169.254/", allow("cidr", "169.254.0.0/16"), true},
		// A numeric form is refused whatever the rules say.
		{"http://2130706433/", allow("exact_domain", "2130706433"), false},
	}
	for _, c := range cases {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatalf("%s: %v", c.url, err)
		}
		err = localTargetRefusal(c.url, u.Hostname(), c.rules)
		if (err == nil) != c.ok {
			t.Errorf("%s with %d rule(s): err=%v, want accepted=%v", c.url, len(c.rules), err, c.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "not sent") {
			t.Errorf("%s: the refusal does not say that nothing was sent: %v", c.url, err)
		}
	}

	// A rule that is switched off, or one that has run out, names nothing.
	past := time.Now().Add(-time.Minute)
	for _, r := range []db.AssetInterceptRule{
		{Enabled: false, Action: "allow", Kind: "exact_ip", Pattern: "127.0.0.1"},
		{Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "127.0.0.1", ExpiresAt: &past},
	} {
		if err := localTargetRefusal("http://127.0.0.1/", "127.0.0.1", []db.AssetInterceptRule{r}); err == nil {
			t.Errorf("an inactive rule opened loopback: %+v", r)
		}
	}
}

// Through the gate and a database: a task without rules has an open scope, and
// loopback is still not in it.
func TestAVerifierDoesNotReachLoopbackOnAnOpenScope(t *testing.T) {
	stubVerifierResolve(t, nil)
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("verifier loopback", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := &ToolSet{as: d.Assets(), taskID: task.ID}

	if err := ts.checkVerifierTarget("https://app.example.com/graphql"); err != nil {
		t.Errorf("an ordinary host on an open scope was refused: %v", err)
	}
	for _, target := range []string{"http://127.0.0.1:8787/api/tasks", "http://169.254.169.254/latest/meta-data/", "http://localhost:5432/"} {
		if err := ts.checkVerifierTarget(target); err == nil {
			t.Errorf("%s was accepted on a task with no rule that names it", target)
		}
	}
	if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "allow", "exact_ip", "127.0.0.1", "lab target on this host", true, nil); err != nil {
		t.Fatal(err)
	}
	if err := ts.checkVerifierTarget("http://127.0.0.1:3000/rest/user/login"); err != nil {
		t.Errorf("loopback with an allow rule on the address was refused: %v", err)
	}
	if err := ts.checkVerifierTarget("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Error("the metadata address was accepted on an allow list that does not name it")
	}
}
