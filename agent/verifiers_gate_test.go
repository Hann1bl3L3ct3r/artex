package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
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
