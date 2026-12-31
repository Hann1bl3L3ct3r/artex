package db

import "testing"

// A database that an earlier build opened holds flags of the earlier
// numbering. Every set reaches it once, none twice, and a database that never
// saw that numbering is left alone.
func TestFlagsOfTheEarlierRuleNumbering(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	flags := []string{interceptRuleFlagsRenumbered, interceptRulesV9Flag, interceptRulesV10Flag, interceptRulesV11Flag}
	seed := func() {
		t.Helper()
		for _, step := range []func() error{
			d.renumberInterceptRuleFlags, d.seedDefaultInterceptRulesV9, d.seedDefaultInterceptRulesV10, d.seedDefaultInterceptRulesV11,
		} {
			if err := step(); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Leave the database as a start leaves it: every rule there, every flag set.
	t.Cleanup(func() {
		for _, f := range flags[1:] {
			_ = d.SetSetting(f, "")
		}
		_ = d.SetSetting(interceptRuleFlagsRenumbered, "done")
		_ = d.seedDefaultInterceptRulesV9()
		_ = d.seedDefaultInterceptRulesV10()
		_ = d.seedDefaultInterceptRulesV11()
	})
	set := func(values ...string) {
		t.Helper()
		for i, f := range flags {
			if err := d.SetSetting(f, values[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	remove := func(rules []interceptSeedRule) {
		t.Helper()
		for _, r := range rules {
			if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, r.name); err != nil {
				t.Fatal(err)
			}
		}
	}
	copies := func(rules []interceptSeedRule) (least, most int) {
		t.Helper()
		least = 1 << 30
		for _, r := range rules {
			var n int
			if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name = $1`, r.name).Scan(&n); err != nil {
				t.Fatal(err)
			}
			least, most = min(least, n), max(most, n)
		}
		return least, most
	}
	once := func(when, what string, rules []interceptSeedRule) {
		t.Helper()
		if least, most := copies(rules); least != 1 || most != 1 {
			t.Errorf("%s: the %s rules are there %d to %d times, want once each", when, what, least, most)
		}
	}
	allDone := func(when string) {
		t.Helper()
		for _, f := range flags {
			if v, _, _ := d.GetSetting(f); v != "done" {
				t.Errorf("%s: %s = %q, want done", when, f, v)
			}
		}
	}
	seed()

	// The earlier numbering alone: v9 stood for the third-party code rules and
	// v10 for the MCP rules. The host-protection rules never reached it.
	when := "earlier numbering"
	remove(defaultInterceptRulesV9)
	set("", "done", "done", "")
	seed()
	once(when, "host-protection", defaultInterceptRulesV9)
	once(when, "third-party code", defaultInterceptRulesV10)
	once(when, "MCP", defaultInterceptRulesV11)
	allDone(when)

	// A release opened the database first, so v9 stood for the host-protection
	// rules and the earlier numbering then skipped the third-party code rules.
	when = "release first"
	remove(defaultInterceptRulesV10)
	set("", "done", "done", "")
	seed()
	once(when, "host-protection", defaultInterceptRulesV9)
	once(when, "third-party code", defaultInterceptRulesV10)
	once(when, "MCP", defaultInterceptRulesV11)
	allDone(when)

	// A database that never saw the earlier numbering: a host-protection rule
	// the operator deleted stays deleted, and the two later sets are seeded.
	when = "release only"
	remove(defaultInterceptRulesV9[:1])
	remove(defaultInterceptRulesV10)
	remove(defaultInterceptRulesV11)
	set("", "done", "", "")
	seed()
	if _, most := copies(defaultInterceptRulesV9[:1]); most != 0 {
		t.Errorf("%s: a rule the operator deleted came back", when)
	}
	once(when, "third-party code", defaultInterceptRulesV10)
	once(when, "MCP", defaultInterceptRulesV11)
	allDone(when)

	// It runs once: afterwards "v10 done" means the third-party code rules, and
	// a set the operator emptied is not brought back.
	when = "second start"
	remove(defaultInterceptRulesV10)
	seed()
	if _, most := copies(defaultInterceptRulesV10); most != 0 {
		t.Errorf("%s: rules the operator deleted came back", when)
	}
}
