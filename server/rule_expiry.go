package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// maxRuleTTLMinutes bounds ttl_minutes on a rule. A year is longer than any
// time box an engagement uses, and the bound keeps the multiplication in
// resolveRuleExpiry far from where a time.Duration wraps around into the past.
const maxRuleTTLMinutes = 366 * 24 * 60

// optionalTime is the expires_at of a rule request. It records whether the body
// carried the key at all: a client that leaves expires_at out of an update keeps
// the expiry the rule has, and one that sends null removes it. Without the
// distinction, saving a rule from a form that does not know about expiry turned
// a time-boxed rule into a permanent one.
type optionalTime struct {
	Present bool
	Time    *time.Time
}

// UnmarshalJSON is called for a JSON null as well, which is what tells null
// apart from a key that is not there.
func (o *optionalTime) UnmarshalJSON(b []byte) error {
	o.Present, o.Time = true, nil
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return nil
	}
	var t time.Time
	if err := json.Unmarshal(b, &t); err != nil {
		return fmt.Errorf("expires_at: %w", err)
	}
	o.Time = &t
	return nil
}

// resolveRuleExpiry turns the expires_at and ttl_minutes of a rule request into
// the time the rule stops applying.
//
//	expires_at with a time   that time; a new rule has to name a future one
//	ttl_minutes              now plus that many minutes
//	expires_at null          no expiry
//	neither                  keep is true for an update: the expiry stays
//
// A time in expires_at wins over ttl_minutes. An update may name a past time:
// that is how a client sends back the expiry of a rule that has run out, and
// how an operator ends a time box early.
func resolveRuleExpiry(expiresAt optionalTime, ttlMinutes int, creating bool) (at *time.Time, keep bool, err error) {
	if ttlMinutes < 0 || ttlMinutes > maxRuleTTLMinutes {
		return nil, false, fmt.Errorf("ttl_minutes must be between 1 and %d", maxRuleTTLMinutes)
	}
	now := time.Now().UTC()
	switch {
	case expiresAt.Time != nil:
		t := expiresAt.Time.UTC()
		if creating && !t.After(now) {
			return nil, false, fmt.Errorf("expires_at must be in the future")
		}
		return &t, false, nil
	case ttlMinutes > 0:
		t := now.Add(time.Duration(ttlMinutes) * time.Minute)
		return &t, false, nil
	case expiresAt.Present:
		return nil, false, nil
	}
	return nil, !creating, nil
}

// updateRuleExpiry is resolveRuleExpiry for an update, in the shape the Update
// functions of the db package take: no argument keeps the stored expiry, one
// argument replaces it.
func updateRuleExpiry(expiresAt optionalTime, ttlMinutes int) ([]*time.Time, error) {
	at, keep, err := resolveRuleExpiry(expiresAt, ttlMinutes, false)
	if err != nil || keep {
		return nil, err
	}
	return []*time.Time{at}, nil
}

// errRuleCannotExpire is the answer to an expiry on a rule that may not have one.
var errRuleCannotExpire = fmt.Errorf("only an allow rule can expire: a rule that denies, asks or blocks stays in force until it is disabled or removed")

// ruleMayExpire reports whether a rule with this action can be time-boxed. An
// allow rule can: when it runs out, what it let through is checked again. A
// rule that denies, asks or blocks is a guard. One that took itself away at a
// set time would leave what it guarded open, and nothing would say so.
func ruleMayExpire(action string) bool { return action == "allow" }

// newRuleExpiry is the expiry of a rule that is being created.
func newRuleExpiry(action string, expiresAt optionalTime, ttlMinutes int) (*time.Time, error) {
	if !ruleMayExpire(action) {
		if expiresAt.Time != nil || ttlMinutes != 0 {
			return nil, errRuleCannotExpire
		}
		return nil, nil
	}
	at, _, err := resolveRuleExpiry(expiresAt, ttlMinutes, true)
	return at, err
}

// changedRuleExpiry is the expiry argument of an update. A rule that may not
// expire always has its expiry cleared, which also covers an allow rule with an
// end date that is being turned into a deny rule.
func changedRuleExpiry(action string, expiresAt optionalTime, ttlMinutes int) ([]*time.Time, error) {
	if !ruleMayExpire(action) {
		if expiresAt.Time != nil || ttlMinutes != 0 {
			return nil, errRuleCannotExpire
		}
		return []*time.Time{nil}, nil
	}
	return updateRuleExpiry(expiresAt, ttlMinutes)
}
