package db

import (
	"testing"
)

// v0.5.0 stored an expiry on rules that deny, ask or block. Starting on such a
// database switches off the ones that have run out and makes the others
// permanent. Allow rules keep their expiry.
func TestStoredExpiriesOfGuardRulesAreClearedAtStartup(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	const prefix = "expiry-migration-test "
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name LIKE $1`, prefix+"%")
		_, _ = d.Exec(`DELETE FROM asset_intercept_rules WHERE note LIKE $1`, prefix+"%")
	}
	cleanup()
	defer cleanup()

	tool := func(name, action, expires string) {
		t.Helper()
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, expires_at)
VALUES ($1, true, 1, 'tool_input', 'string', 'expiry-migration-test-pattern', $2, NOW() + $3::interval)`, prefix+name, action, expires); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	tool("deny past", "deny", "-1 hour")
	tool("deny future", "deny", "1 hour")
	tool("ask past", "ask", "-1 hour")
	tool("allow past", "allow", "-1 hour")
	tool("allow future", "allow", "1 hour")
	asset := func(note, pattern, expires string) {
		t.Helper()
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin, expires_at)
VALUES (true, 'exact_domain', $2, $1, false, NOW() + $3::interval)`, prefix+note, pattern, expires); err != nil {
			t.Fatalf("%s: %v", note, err)
		}
	}
	asset("block past", "past.expiry-migration.example.org", "-1 hour")
	asset("block future", "future.expiry-migration.example.org", "1 hour")

	// Open applies the schema again, as every start of the server does.
	again, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()

	state := func(query, key string) (enabled, hasExpiry bool) {
		t.Helper()
		if err := d.QueryRow(query, prefix+key).Scan(&enabled, &hasExpiry); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return
	}
	const toolQ = `SELECT enabled, expires_at IS NOT NULL FROM intercept_rules WHERE name=$1`
	const assetQ = `SELECT enabled, expires_at IS NOT NULL FROM asset_intercept_rules WHERE note=$1`
	for _, c := range []struct {
		query, key         string
		enabled, hasExpiry bool
	}{
		{toolQ, "deny past", false, false},
		{toolQ, "deny future", true, false},
		{toolQ, "ask past", false, false},
		{toolQ, "allow past", true, true},
		{toolQ, "allow future", true, true},
		{assetQ, "block past", false, false},
		{assetQ, "block future", true, false},
	} {
		if enabled, hasExpiry := state(c.query, c.key); enabled != c.enabled || hasExpiry != c.hasExpiry {
			t.Errorf("%s: enabled=%v expiry=%v, want enabled=%v expiry=%v", c.key, enabled, hasExpiry, c.enabled, c.hasExpiry)
		}
	}
}
