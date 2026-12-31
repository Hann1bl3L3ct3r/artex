package db

import "fmt"

// The settings flags under which the built-in rule sets v9 to v11 are seeded.
const (
	interceptRulesV9Flag  = "intercept_default_rules_v9"
	interceptRulesV10Flag = "intercept_default_rules_v10"
	interceptRulesV11Flag = "intercept_default_rules_v11"

	// interceptRuleFlagsRenumbered records that renumberInterceptRuleFlags ran.
	interceptRuleFlagsRenumbered = "intercept_rule_flags_renumbered_v1"
)

// renumberInterceptRuleFlags brings the flags of a database that was opened by
// a build with the earlier numbering to what they mean now, once, before the
// sets are seeded.
//
// The rules for third-party code (intercept_artifact_rules.go) and for MCP
// tools (intercept_mcp_rules.go) were written as v9 and v10 before release
// v0.4.0 gave v9 to the host-protection rules. They are v10 and v11 now. In a
// database of the earlier numbering "v10 done" stood for the MCP rules, and
// "v9 done" for whichever of the other two sets that database met first: read
// as they stand, the flags would keep one of the two out for good.
//
// Until this function has run, only the earlier numbering sets the v10 flag,
// because the seeds of this numbering run after it. With that flag found, the
// MCP rules are marked as seeded under v11, and v9 and v10 are set by the rows
// themselves: a set is taken as seeded when a rule of its name is there. A set
// of which the operator deleted every rule is therefore seeded again this one
// time. A rule that was only switched off is still there and is not touched.
func (d *DB) renumberInterceptRuleFlags() error {
	if v, _, err := d.GetSetting(interceptRuleFlagsRenumbered); err != nil {
		return err
	} else if v == "done" {
		return nil
	}
	v10, _, err := d.GetSetting(interceptRulesV10Flag)
	if err != nil {
		return err
	}
	if v10 == "done" {
		if err := d.SetSetting(interceptRulesV11Flag, "done"); err != nil {
			return err
		}
		for _, set := range []struct {
			flag  string
			rules []interceptSeedRule
		}{
			{interceptRulesV9Flag, defaultInterceptRulesV9},
			{interceptRulesV10Flag, defaultInterceptRulesV10},
		} {
			seeded, err := d.anyInterceptRuleNamed(set.rules)
			if err != nil {
				return fmt.Errorf("%s: %w", set.flag, err)
			}
			value := ""
			if seeded {
				value = "done"
			}
			if err := d.SetSetting(set.flag, value); err != nil {
				return err
			}
		}
	}
	return d.SetSetting(interceptRuleFlagsRenumbered, "done")
}

// anyInterceptRuleNamed reports whether a rule with the name of one of the
// seed rules exists.
func (d *DB) anyInterceptRuleNamed(rules []interceptSeedRule) (bool, error) {
	for _, r := range rules {
		var found bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE name = $1)`, r.name).Scan(&found); err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}
