package db

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

func visibleSkills(t *testing.T, d *DB, agentKey string) map[string]bool {
	t.Helper()
	a, err := d.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		t.Fatalf("agent %s: %v", agentKey, err)
	}
	names, err := d.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func seededPairs(t *testing.T, d *DB) map[string]bool {
	t.Helper()
	raw, ok, err := d.GetSetting(settingSkillVisibilitySeeded)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	if !ok {
		return out
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		t.Fatalf("the record of seeded bindings is not a JSON list: %q", raw)
	}
	if !sort.StringsAreSorted(list) {
		t.Fatalf("the record of seeded bindings is not sorted: %v", list)
	}
	for _, pair := range list {
		out[pair] = true
	}
	return out
}

// A new database has every default binding, and the record of what was seeded
// names each of them.
func TestBuiltinSkillsAreBoundByDefault(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	pairs := seededPairs(t, d)
	playbooks := 0
	for name, agents := range BuiltinSkillVisibility() {
		if strings.HasPrefix(name, "playbook-") {
			playbooks++
		}
		for _, key := range agents {
			if !visibleSkills(t, d, key)[name] {
				t.Errorf("%s is not visible to %s in a new database", name, key)
			}
			if !pairs[name+":"+key] {
				t.Errorf("%s:%s is missing from the record of seeded bindings", name, key)
			}
		}
	}
	if playbooks == 0 {
		t.Fatal("no playbook among the default bindings")
	}
	// The planner plans and does not test: it gets no playbook.
	for name := range visibleSkills(t, d, "planner") {
		t.Errorf("the planner sees %s by default", name)
	}

	// The copy handed out is a copy.
	got := BuiltinSkillVisibility()
	got["api-recon"][0] = "changed"
	delete(got, "playbook-xss")
	if again := BuiltinSkillVisibility(); again["api-recon"][0] == "changed" || len(again["playbook-xss"]) == 0 {
		t.Fatal("BuiltinSkillVisibility hands out its own table")
	}
}

// Switching a skill off deletes its row. Seeding again, which every start
// does, must not put it back.
func TestASkillSwitchedOffStaysOffAcrossRestarts(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker: %v", err)
	}
	const off = "playbook-xss"
	if !visibleSkills(t, d, "worker")[off] {
		t.Fatalf("%s is not visible to the worker to begin with", off)
	}
	if err := d.ToggleSkillVisibility(worker.ID, off, false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatal(err)
	}
	if visibleSkills(t, d, "worker")[off] {
		t.Fatalf("seeding again switched %s back on", off)
	}

	// A restart: a second Open runs the schema and every seed again.
	d2, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	seen := visibleSkills(t, d2, "worker")
	if seen[off] {
		t.Fatalf("a restart switched %s back on", off)
	}
	if !seen["playbook-ssrf-xxe"] || !seen["api-recon"] {
		t.Fatalf("a restart lost bindings that were never touched: %v", seen)
	}
	// The same skill for the other agent was not touched either.
	if !visibleSkills(t, d2, "pentest")[off] {
		t.Fatalf("switching %s off for the worker switched it off for pentest", off)
	}

	// The operator switches it on again, and that holds as well.
	if err := d2.ToggleSkillVisibility(worker.ID, off, true); err != nil {
		t.Fatal(err)
	}
	if err := d2.seedBuiltinSkillVisibility(); err != nil {
		t.Fatal(err)
	}
	if !visibleSkills(t, d2, "worker")[off] {
		t.Fatalf("%s is off after the operator switched it on", off)
	}
}

// A skill a later version adds is bound once at the next start, a binding for
// an agent that does not exist is tried again later, and a database from
// before the record existed is seeded as it always was.
func TestSkillVisibilitySeedHandlesNewSkillsAndOldDatabases(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	t.Cleanup(func() { _ = d.DeleteSkillVisibility("t-later-skill") })

	worker, err := d.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatalf("worker: %v", err)
	}
	later := map[string][]string{"t-later-skill": {"worker", "t-no-such-agent"}}
	if err := d.seedSkillVisibility(later); err != nil {
		t.Fatal(err)
	}
	if !visibleSkills(t, d, "worker")["t-later-skill"] {
		t.Fatal("a skill added to the bindings was not bound")
	}
	pairs := seededPairs(t, d)
	if !pairs["t-later-skill:worker"] {
		t.Fatalf("the new binding was not recorded: %v", pairs)
	}
	if pairs["t-later-skill:t-no-such-agent"] {
		t.Fatal("a binding for an agent that does not exist was recorded as done")
	}
	// What was recorded before is still there.
	if !pairs["api-recon:worker"] || !pairs["playbook-xss:pentest"] {
		t.Fatalf("recording a new binding dropped earlier ones: %v", pairs)
	}
	if err := d.ToggleSkillVisibility(worker.ID, "t-later-skill", false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedSkillVisibility(later); err != nil {
		t.Fatal(err)
	}
	if visibleSkills(t, d, "worker")["t-later-skill"] {
		t.Fatal("the new skill came back after it was switched off")
	}

	// A database from before this record: no setting, and a binding the
	// operator had removed. It is seeded once more, as every start did then,
	// and from there on a removal holds.
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, settingSkillVisibilitySeeded); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(worker.ID, "api-recon", false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatal(err)
	}
	if !visibleSkills(t, d, "worker")["api-recon"] {
		t.Fatal("a database without the record was not seeded")
	}
	if !seededPairs(t, d)["api-recon:worker"] {
		t.Fatal("the record was not written for a database that had none")
	}
	if err := d.ToggleSkillVisibility(worker.ID, "api-recon", false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatal(err)
	}
	if visibleSkills(t, d, "worker")["api-recon"] {
		t.Fatal("api-recon came back after it was switched off")
	}

	// A record nobody can read is treated as empty, not as an error.
	if err := d.SetSetting(settingSkillVisibilitySeeded, "not json"); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("an unreadable record stopped the seed: %v", err)
	}
	if !seededPairs(t, d)["playbook-xss:worker"] {
		t.Fatal("the record was not rewritten")
	}
}
