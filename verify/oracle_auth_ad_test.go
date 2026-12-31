package verify

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func validateCode(c Claim) string {
	err := c.Validate()
	if err == nil {
		return ""
	}
	var ce *ClaimError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return "unexpected:" + err.Error()
}

func TestParseNTHash(t *testing.T) {
	const nt = "8846f7eaee8fb117ad06bdd830b7586c"
	want, _ := hex.DecodeString(nt)
	cases := []struct {
		name  string
		in    string
		valid bool
	}{
		{"bare nt hash", nt, true},
		{"uppercase", strings.ToUpper(nt), true},
		{"lm:nt form", "aad3b435b51404eeaad3b435b51404ee:" + nt, true},
		{"secretsdump line tail", "Administrator:500:aad3b435b51404eeaad3b435b51404ee:" + nt + ":::", true},
		{"too short", "deadbeef", false},
		{"not hex", strings.Repeat("z", 32), false},
		{"empty", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cerr := parseNTHash(tc.in)
			if tc.valid {
				if cerr != nil {
					t.Fatalf("parseNTHash(%q) failed: %v", tc.in, cerr)
				}
				if string(got) != string(want) {
					t.Fatalf("parseNTHash(%q) = %x, want %x", tc.in, got, want)
				}
				return
			}
			if cerr == nil {
				t.Fatalf("parseNTHash(%q) should have failed", tc.in)
			}
		})
	}
}

func TestLDAPADSubcode(t *testing.T) {
	cases := map[string]string{
		"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563": "the password is wrong",
		"80090308: LdapErr: DSID-..., data 533, v1db1":                                            "the account is disabled (the password was otherwise correct)",
		"80090308: LdapErr: DSID-..., data 775, v1db1":                                            "the account is locked out",
		"something with no data field":                                                            "",
		"data 999 unknown":                                                                        "the directory returned sub-code 999",
	}
	for in, want := range cases {
		if got := ldapADSubcode(in); got != want {
			t.Errorf("ldapADSubcode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAuthClaimValidationForDomainLogins(t *testing.T) {
	const nt = "8846f7eaee8fb117ad06bdd830b7586c"
	base := func() Claim {
		return Claim{Class: "default_credentials", Oracle: OracleAuthCheck}
	}
	ldap := func(mut func(*Claim)) Claim {
		c := base()
		c.Service, c.Target, c.Username, c.Password = AuthServiceLDAP, "dc.corp.example.com", "user@corp.example.com", "P@ssw0rd"
		mut(&c)
		return c
	}
	smb := func(mut func(*Claim)) Claim {
		c := base()
		c.Service, c.Target, c.Username = AuthServiceSMB, "dc.corp.example.com", "svc.sql"
		mut(&c)
		return c
	}
	none := func(*Claim) {}
	cases := []struct {
		name string
		got  string
		want string
	}{
		{"ldap password login", validateCode(ldap(none)), ""},
		{"ldap without a password", validateCode(ldap(func(c *Claim) { c.Password = "" })), ReasonInvalidClaim},
		{"ldap rejects a domain field", validateCode(ldap(func(c *Claim) { c.Domain = "CORP" })), ReasonInvalidClaim},
		{"ldap rejects an nt_hash", validateCode(ldap(func(c *Claim) { c.NTHash = nt })), ReasonInvalidClaim},
		{"smb password login", validateCode(smb(func(c *Claim) { c.Password, c.Domain = "P@ssw0rd", "CORP" })), ""},
		{"smb password without a domain", validateCode(smb(func(c *Claim) { c.Password = "P@ssw0rd" })), ""},
		{"smb hash login", validateCode(smb(func(c *Claim) { c.NTHash, c.Domain = nt, "CORP" })), ""},
		{"smb with neither secret", validateCode(smb(none)), ReasonInvalidClaim},
		{"smb with both secrets", validateCode(smb(func(c *Claim) { c.Password, c.NTHash = "x", nt })), ReasonInvalidClaim},
		{"smb with a malformed hash", validateCode(smb(func(c *Claim) { c.NTHash = "nothex" })), ReasonInvalidClaim},
		{"smb rejects a database", validateCode(smb(func(c *Claim) { c.Password, c.Database = "x", "corp" })), ReasonInvalidClaim},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("validate code = %q, want %q", tc.got, tc.want)
			}
		})
	}
}

// TestAuthCheckLDAPDomainNote shows the invalid-credentials note carries the
// Active Directory sub-code, so a rejected domain login says why.
func TestAuthCheckLDAPDomainNote(t *testing.T) {
	log := &loginLog{}
	addr := ldapServer(t, log, func(u, p string) bool { return u == "admin@corp" && p == "Winter2026!" })
	got := Run(context.Background(), authClaim(AuthServiceLDAP, addr, "admin@corp", "wrong"), authDeps())
	expect(t, got, Refuted, ReasonAuthRejected)
	if !strings.Contains(got.Detail, "the password is wrong") {
		t.Fatalf("the detail should carry the AD sub-code reading: %s", got.Detail)
	}
}

// TestAuthCheckLDAPAccountState: a sub-code for the state of the account is not
// a wrong password. The run is left undecided; refuted, the finding would leave
// the report although the password may be right.
func TestAuthCheckLDAPAccountState(t *testing.T) {
	claim := func(addr string) Claim {
		return authClaim(AuthServiceLDAP, addr, "admin@corp.example.com", "Winter2026!")
	}
	always := func(subcode string) func(string, string) (byte, string) {
		return func(string, string) (byte, string) { return ldapResultInvalidCredentials, ldapDiagnostic(subcode) }
	}
	for subcode, says := range map[string]string{
		"530": "not permitted at this time",
		"531": "not permitted from this workstation",
		"532": "the password has expired",
		"533": "the account is disabled",
		"701": "the account has expired",
		"773": "must reset its password",
		"775": "the account is locked out",
	} {
		log := &loginLog{}
		got := Run(context.Background(), claim(ldapServerAnswering(t, log, always(subcode))), authDeps())
		expect(t, got, Unverifiable, ReasonAuthAccountState)
		if !strings.Contains(got.Detail, says) || !strings.Contains(got.Detail, "neither proven nor refuted") {
			t.Fatalf("sub-code %s: the detail should say what the directory answered: %s", subcode, got.Detail)
		}
		if n := len(log.all()); n != 1 {
			t.Fatalf("sub-code %s: no control may follow an account that cannot log in, the directory saw %d binds", subcode, n)
		}
	}
	// A wrong password and an unknown account stay a refusal.
	for _, subcode := range []string{"52e", "525"} {
		got := Run(context.Background(), claim(ldapServerAnswering(t, &loginLog{}, always(subcode))), authDeps())
		expect(t, got, Refuted, ReasonAuthRejected)
	}
	// A directory that locks the account on the one wrong password.
	var binds atomic.Int32
	addr := ldapServerAnswering(t, &loginLog{}, func(string, string) (byte, string) {
		switch binds.Add(1) {
		case 1:
			return ldapResultSuccess, ""
		case 2:
			return ldapResultInvalidCredentials, ldapDiagnostic("52e")
		}
		return ldapResultInvalidCredentials, ldapDiagnostic("775")
	})
	got := Run(context.Background(), claim(addr), authDeps())
	expect(t, got, Unverifiable, ReasonAuthAccountState)
	if !strings.Contains(got.Detail, "accepted the claimed credential once") || !strings.Contains(got.Detail, "locked out") {
		t.Fatalf("the detail should say the account was locked after the control: %s", got.Detail)
	}
}

// TestAuthCheckSMBAgainstRealServer exercises the smb oracle against a server
// of a lab. The in-process server of oracle_auth_smb_test.go covers the same
// paths in every run; this one runs only when a lab target is given:
//
//	ARTEX_SMB_TARGET=dc.corp.test ARTEX_SMB_USER=svc ARTEX_SMB_PASS=... \
//	ARTEX_SMB_DOMAIN=CORP [ARTEX_SMB_HASH=<nt>] go test ./verify/ -run SMBAgainstReal
func TestAuthCheckSMBAgainstRealServer(t *testing.T) {
	target := os.Getenv("ARTEX_SMB_TARGET")
	if target == "" {
		t.Skip("set ARTEX_SMB_TARGET (and ARTEX_SMB_USER/PASS[/DOMAIN/HASH]) to run the smb oracle against a lab server")
	}
	user, pass := os.Getenv("ARTEX_SMB_USER"), os.Getenv("ARTEX_SMB_PASS")
	domain, nthash := os.Getenv("ARTEX_SMB_DOMAIN"), os.Getenv("ARTEX_SMB_HASH")
	mk := func(password, hash string) Claim {
		return Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: AuthServiceSMB,
			Target: target, Username: user, Password: password, Domain: domain, NTHash: hash}
	}
	if pass != "" {
		expect(t, Run(context.Background(), mk(pass, ""), authDeps()), Proven, ReasonAuthAccepted)
		expect(t, Run(context.Background(), mk(pass+"_wrong", ""), authDeps()), Refuted, ReasonAuthRejected)
	}
	if nthash != "" {
		expect(t, Run(context.Background(), mk("", nthash), authDeps()), Proven, ReasonAuthAccepted)
	}
}
