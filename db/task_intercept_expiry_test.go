package db

import (
	"testing"
	"time"
)

// A rule entered when the task is created keeps its expiry, and an update that
// does not name an expiry leaves it alone.
func TestATaskRuleKeepsItsExpiry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	expires := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	task, err := d.CreateTaskWithOptions("time-boxed scope", "fixture", TaskCreateOptions{
		InterceptRules: []TaskInterceptRuleInput{
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.com", ExpiresAt: &expires},
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "payments.example.com"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	rules, err := d.Assets().ListTaskInterceptRules(task.ID)
	if err != nil || len(rules) != 2 {
		t.Fatalf("rules=%v err=%v", rules, err)
	}
	var allow, block AssetInterceptRule
	for _, r := range rules {
		if r.Action == "allow" {
			allow = r
		} else {
			block = r
		}
	}
	if allow.ExpiresAt == nil || !allow.ExpiresAt.Equal(expires) {
		t.Fatalf("the allow rule entered at task creation lost its expiry: %v", allow.ExpiresAt)
	}
	if block.ExpiresAt != nil {
		t.Fatalf("a rule without expiry got one: %v", block.ExpiresAt)
	}

	as := d.Assets()
	got, err := as.UpdateTaskInterceptRule(task.ID, allow.ID, "allow", "exact_domain", "app.example.com", "note edited", true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Note != "note edited" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("an update without an expiry argument changed the expiry: %+v", got)
	}
	later := expires.Add(time.Hour)
	if got, err = as.UpdateTaskInterceptRule(task.ID, allow.ID, "allow", "exact_domain", "app.example.com", "", true, &later); err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(later) {
		t.Fatalf("a new expiry was not stored: %+v (err %v)", got, err)
	}
	if got, err = as.UpdateTaskInterceptRule(task.ID, allow.ID, "allow", "exact_domain", "app.example.com", "", true, nil); err != nil || got.ExpiresAt != nil {
		t.Fatalf("a nil expiry did not clear it: %+v (err %v)", got, err)
	}

	// The two global tables follow the same rule.
	asset, err := d.CreateAssetInterceptRule("exact_domain", "legacy.example.com", "", true, &expires)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteAssetInterceptRule(asset.ID)
	if asset, err = d.UpdateAssetInterceptRule(asset.ID, "exact_domain", "legacy.example.com", "edited", true); err != nil || asset.ExpiresAt == nil || !asset.ExpiresAt.Equal(expires) {
		t.Fatalf("asset rule: %+v (err %v)", asset, err)
	}
	if asset, err = d.UpdateAssetInterceptRule(asset.ID, "exact_domain", "legacy.example.com", "edited", true, nil); err != nil || asset.ExpiresAt != nil {
		t.Fatalf("asset rule after clearing: %+v (err %v)", asset, err)
	}
	rule, err := d.CreateInterceptRule("expiry fixture", "tool_input", "string", "expiry-fixture-marker", "ask", "", 1, true, false, 0, "deny", &expires)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteInterceptRule(rule.ID)
	if rule, err = d.UpdateInterceptRule(rule.ID, "expiry fixture", "tool_input", "string", "expiry-fixture-marker", "ask", "edited", 1, true, false, 0, "deny"); err != nil || rule.ExpiresAt == nil || !rule.ExpiresAt.Equal(expires) {
		t.Fatalf("intercept rule: %+v (err %v)", rule, err)
	}
	if rule, err = d.UpdateInterceptRule(rule.ID, "expiry fixture", "tool_input", "string", "expiry-fixture-marker", "ask", "edited", 1, true, false, 0, "deny", nil); err != nil || rule.ExpiresAt != nil {
		t.Fatalf("intercept rule after clearing: %+v (err %v)", rule, err)
	}
}
