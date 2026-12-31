package server

import (
	"encoding/json"
	"testing"
	"time"
)

func decodeTaskRule(t *testing.T, body string) taskInterceptRuleReq {
	t.Helper()
	var req taskInterceptRuleReq
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return req
}

// The task rule card of the console saves a rule without expires_at. That
// request must leave the expiry of a time-boxed rule alone.
func TestAnUpdateWithoutExpiryKeepsTheStoredOne(t *testing.T) {
	req := decodeTaskRule(t, `{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"app.example.com","note":"edited"}`)
	args, err := updateRuleExpiry(req.ExpiresAt, req.TTLMinutes)
	if err != nil || args != nil {
		t.Fatalf("an update without expires_at must pass no expiry argument, got %v (err %v)", args, err)
	}

	req = decodeTaskRule(t, `{"enabled":true,"kind":"exact_domain","pattern":"app.example.com","expires_at":null}`)
	args, err = updateRuleExpiry(req.ExpiresAt, req.TTLMinutes)
	if err != nil || len(args) != 1 || args[0] != nil {
		t.Fatalf("expires_at null must clear the expiry, got %v (err %v)", args, err)
	}

	req = decodeTaskRule(t, `{"enabled":true,"kind":"exact_domain","pattern":"app.example.com","expires_at":"2020-01-02T03:04:05Z"}`)
	args, err = updateRuleExpiry(req.ExpiresAt, req.TTLMinutes)
	if err != nil || len(args) != 1 || args[0] == nil || !args[0].Equal(time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("an update may send back an expiry that has passed, got %v (err %v)", args, err)
	}

	// What the rule pages send for a preset: null and a number of minutes.
	req = decodeTaskRule(t, `{"enabled":true,"kind":"exact_domain","pattern":"app.example.com","expires_at":null,"ttl_minutes":60}`)
	before := time.Now()
	args, err = updateRuleExpiry(req.ExpiresAt, req.TTLMinutes)
	if err != nil || len(args) != 1 || args[0] == nil {
		t.Fatalf("ttl_minutes next to a null expires_at: %v (err %v)", args, err)
	}
	if d := args[0].Sub(before); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("ttl_minutes 60 resolved to %s from now", d)
	}
}

func TestANewRuleCannotBeBornExpired(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	if _, _, err := resolveRuleExpiry(optionalTime{Present: true, Time: &past}, 0, true); err == nil {
		t.Error("a new rule accepted an expiry in the past")
	}
	future := time.Now().Add(time.Hour)
	at, keep, err := resolveRuleExpiry(optionalTime{Present: true, Time: &future}, 30, true)
	if err != nil || keep || at == nil || !at.Equal(future) {
		t.Errorf("a time in expires_at wins over ttl_minutes: at=%v keep=%v err=%v", at, keep, err)
	}
	if at, keep, err := resolveRuleExpiry(optionalTime{}, 0, true); err != nil || keep || at != nil {
		t.Errorf("a new rule without expiry: at=%v keep=%v err=%v", at, keep, err)
	}
}

// 153,722,868 minutes is where time.Duration(n) * time.Minute wraps around and
// lands in the past, which made a rule that was meant to last forever expire at
// once. A negative value used to be ignored without a word.
func TestTTLMinutesIsBounded(t *testing.T) {
	for _, ttl := range []int{-1, maxRuleTTLMinutes + 1, 153722868, 1 << 40} {
		if _, _, err := resolveRuleExpiry(optionalTime{}, ttl, true); err == nil {
			t.Errorf("ttl_minutes %d was accepted", ttl)
		}
		if _, err := updateRuleExpiry(optionalTime{}, ttl); err == nil {
			t.Errorf("ttl_minutes %d was accepted on an update", ttl)
		}
	}
	at, _, err := resolveRuleExpiry(optionalTime{}, maxRuleTTLMinutes, true)
	if err != nil || at == nil || !at.After(time.Now().Add(365*24*time.Hour)) {
		t.Errorf("the largest ttl_minutes: at=%v err=%v", at, err)
	}
}

// A template keeps ttl_minutes as a length of time. A task turns it into a
// moment counted from its own creation.
func TestATemplateKeepsTheTTLRelative(t *testing.T) {
	reqs := []taskInterceptRuleReq{decodeTaskRule(t, `{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"app.example.com","ttl_minutes":120}`)}

	tmpl, err := buildTaskInterceptRules(reqs, true)
	if err != nil || len(tmpl) != 1 {
		t.Fatalf("template rules: %v (err %v)", tmpl, err)
	}
	if tmpl[0].TTLMinutes != 120 || tmpl[0].ExpiresAt != nil {
		t.Fatalf("a template resolved its TTL when it was saved: %+v", tmpl[0])
	}
	stored, err := json.Marshal(tmpl)
	if err != nil {
		t.Fatal(err)
	}
	// The console copies the stored rule into the task form and posts it back.
	var again []taskInterceptRuleReq
	if err := json.Unmarshal(stored, &again); err != nil {
		t.Fatal(err)
	}
	task, err := buildTaskInterceptRules(again, false)
	if err != nil || len(task) != 1 {
		t.Fatalf("task rules: %v (err %v)", task, err)
	}
	if task[0].TTLMinutes != 0 || task[0].ExpiresAt == nil {
		t.Fatalf("a task rule kept a relative TTL: %+v", task[0])
	}
	if d := time.Until(*task[0].ExpiresAt); d < 119*time.Minute || d > 121*time.Minute {
		t.Fatalf("the task rule expires %s from now, want about two hours", d)
	}

	if _, err := buildTaskInterceptRules([]taskInterceptRuleReq{decodeTaskRule(t, `{"enabled":true,"kind":"exact_domain","pattern":"app.example.com","ttl_minutes":-5}`)}, true); err == nil {
		t.Error("a template accepted a negative ttl_minutes")
	}
}
