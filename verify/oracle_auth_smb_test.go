package verify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // NTLMv2 is built on HMAC-MD5; this is the fake server of a test
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // an NT hash is MD4; this is the fake server of a test
)

// ---- a fake SMB server ----
//
// smbFake goes as far as the oracle does: it answers a negotiate, sends an NTLM
// challenge, checks the NTLMv2 response against the NT hash of the account and
// answers the session setup. It never sees a password, as no SMB server does.

const (
	smbTestUser     = "labuser"
	smbTestDomain   = "LAB"
	smbTestPassword = "Autumn-Lab-2026"
)

func utf16le(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out
}

func fromUTF16LE(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units))
}

// ntHashOf returns the NT hash of a password.
func ntHashOf(password string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return h.Sum(nil)
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// smbFrame puts the four-byte length before a message.
func smbFrame(msg []byte) []byte {
	out := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
	return append(out, msg...)
}

// smbReadRequest reads one message a client sent.
func smbReadRequest(c net.Conn) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(c, prefix[:]); err != nil {
		return nil, err
	}
	size := int(prefix[1])<<16 | int(prefix[2])<<8 | int(prefix[3])
	if size < smbHeaderSize || size > maxSMBFrame {
		return nil, errors.New("not an SMB2 request")
	}
	msg := make([]byte, size)
	_, err := io.ReadFull(c, msg)
	return msg, err
}

// smbHeader builds the header of an answer.
func smbHeader(command uint16, status uint32, messageID, sessionID uint64) []byte {
	le := binary.LittleEndian
	h := make([]byte, smbHeaderSize)
	copy(h, smb2Magic)
	le.PutUint16(h[4:], smbHeaderSize)
	le.PutUint32(h[8:], status)
	le.PutUint16(h[12:], command)
	le.PutUint16(h[14:], 1) // one credit, which the next request spends
	le.PutUint32(h[16:], smbFlagResponse)
	le.PutUint64(h[24:], messageID)
	le.PutUint64(h[40:], sessionID)
	return h
}

// smbAnswer builds an answer to req: the header and the body behind it.
func smbAnswer(req []byte, status uint32, sessionID uint64, body []byte) []byte {
	le := binary.LittleEndian
	return append(smbHeader(le.Uint16(req[12:14]), status, le.Uint64(req[24:32]), sessionID), body...)
}

// smbNegotiateBody is the answer of a server that speaks SMB 2.1 and does not
// require signing.
func smbNegotiateBody() []byte {
	le := binary.LittleEndian
	body := make([]byte, 65)
	le.PutUint16(body[0:], 65)
	le.PutUint16(body[2:], 1) // signing enabled
	le.PutUint16(body[4:], 0x0210)
	copy(body[8:24], "a-fake-smb-server")
	le.PutUint32(body[28:], 1<<16) // the largest transact, read and write
	le.PutUint32(body[32:], 1<<16)
	le.PutUint32(body[36:], 1<<16)
	le.PutUint16(body[56:], smbHeaderSize+64) // where the empty security buffer is
	return body
}

// smbSetupBody is the body of an answer to a session setup.
func smbSetupBody(flags uint16, token []byte) []byte {
	le := binary.LittleEndian
	body := make([]byte, 8, 8+len(token))
	le.PutUint16(body[0:], 9)
	le.PutUint16(body[2:], flags)
	le.PutUint16(body[4:], smbHeaderSize+8)
	le.PutUint16(body[6:], uint16(len(token)))
	return append(body, token...)
}

// smbErrorBody is the body a server puts behind a failing status.
var smbErrorBody = []byte{9, 0, 0, 0, 0, 0, 0, 0, 0}

var ntlmsspOID = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

// spnegoAnswer builds the negTokenResp a server answers with: the state of the
// negotiation and, with a token, the mechanism and the NTLM message.
func spnegoAnswer(state byte, mech, token []byte) []byte {
	seq := berTLV(0xa0, berTLV(berTagEnumerated, []byte{state}))
	if token != nil {
		seq = append(seq, berTLV(0xa1, berTLV(0x06, mech))...)
		seq = append(seq, berTLV(0xa2, berTLV(berTagOctet, token))...)
	}
	return berTLV(0xa1, berTLV(berTagSequence, seq))
}

func avPair(id uint16, value []byte) []byte {
	out := make([]byte, 4, 4+len(value))
	binary.LittleEndian.PutUint16(out[0:], id)
	binary.LittleEndian.PutUint16(out[2:], uint16(len(value)))
	return append(out, value...)
}

// ntlmChallenge builds the NTLM challenge message of a server in domain.
func ntlmChallenge(flags uint32, challenge []byte, domain string) []byte {
	le := binary.LittleEndian
	name := utf16le(domain)
	info := avPair(2, name)                            // NetBIOS domain name
	info = append(info, avPair(1, utf16le("FAKE"))...) // NetBIOS computer name
	info = append(info, avPair(0, nil)...)             // end of the list
	msg := make([]byte, 56, 56+len(name)+len(info))
	copy(msg, "NTLMSSP\x00")
	le.PutUint32(msg[8:], 2)
	le.PutUint16(msg[12:], uint16(len(name)))
	le.PutUint16(msg[14:], uint16(len(name)))
	le.PutUint32(msg[16:], 56)
	le.PutUint32(msg[20:], flags)
	copy(msg[24:32], challenge)
	le.PutUint16(msg[40:], uint16(len(info)))
	le.PutUint16(msg[42:], uint16(len(info)))
	le.PutUint32(msg[44:], uint32(56+len(name)))
	msg = append(msg, name...)
	return append(msg, info...)
}

// ntlmField reads one length-and-offset field of an NTLM message.
func ntlmField(msg []byte, at int) []byte {
	if len(msg) < at+8 {
		return nil
	}
	n := int(binary.LittleEndian.Uint16(msg[at:]))
	off := int(binary.LittleEndian.Uint32(msg[at+4:]))
	if off+n > len(msg) {
		return nil
	}
	return msg[off : off+n]
}

type smbFakeAccount struct {
	ntHash []byte
	// state is answered in place of a session once the secret has matched: a
	// disabled account, an expired password.
	state uint32
}

type smbFakeLogin struct {
	user, domain string
	matched      bool
}

type smbFake struct {
	domain   string
	accounts map[string]smbFakeAccount // by account name in lower case

	// always is the status of every session setup, whatever the secret: a
	// locked account, a server that takes no NTLM.
	always uint32
	// lockAfterMiss answers a locked account from the first wrong secret on.
	lockAfterMiss bool
	// guest opens a guest session for a login that would be turned away.
	guest bool
	// bareErrors sends a failing status with no body behind it, which the SMB
	// library cannot decode.
	bareErrors bool
	// after is sent straight behind the answer that ends a session setup.
	after []byte
	// mangle, when set, changes an answer on its way out. stage counts the
	// answers of one connection from zero.
	mangle func(stage int, frame []byte) []byte

	mu     sync.Mutex
	logins []smbFakeLogin
	locked bool
}

func newSMBFake() *smbFake {
	return &smbFake{domain: smbTestDomain, accounts: map[string]smbFakeAccount{
		smbTestUser: {ntHash: ntHashOf(smbTestPassword)},
	}}
}

func (f *smbFake) seen() []smbFakeLogin {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]smbFakeLogin(nil), f.logins...)
}

// judge checks the NTLMv2 response of an authenticate message and returns the
// status and the session flags the server answers with.
func (f *smbFake) judge(ntlm, challenge []byte) (status uint32, flags uint16) {
	response, domain, user := ntlmField(ntlm, 20), ntlmField(ntlm, 28), ntlmField(ntlm, 36)
	name := fromUTF16LE(user)
	account, known := f.accounts[strings.ToLower(name)]
	matched := false
	if known && len(response) > 16 {
		key := hmacMD5(account.ntHash, utf16le(strings.ToUpper(name)), domain)
		matched = hmac.Equal(hmacMD5(key, challenge, response[16:]), response[:16])
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins = append(f.logins, smbFakeLogin{user: name, domain: fromUTF16LE(domain), matched: matched})
	switch {
	case f.always != 0:
		return f.always, 0
	case f.locked:
		return ntStatusAccountLockedOut, 0
	case matched && account.state != 0:
		return account.state, 0
	case matched:
		return ntStatusSuccess, 0
	case f.guest:
		return ntStatusSuccess, smbSessionGuest
	}
	if f.lockAfterMiss {
		f.locked = true
	}
	return ntStatusLogonFailure, 0
}

func (f *smbFake) handle(c net.Conn) {
	const sessionID = 0x0000100000000041
	challenge := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	for stage := 0; ; stage++ {
		req, err := smbReadRequest(c)
		if err != nil {
			return
		}
		var out []byte
		switch binary.LittleEndian.Uint16(req[12:14]) {
		case smbCommandNegotiate:
			out = smbFrame(smbAnswer(req, ntStatusSuccess, 0, smbNegotiateBody()))
		case smbCommandSessionSetup:
			at := bytes.Index(req, []byte("NTLMSSP\x00"))
			if at < 0 || len(req) < at+16 {
				return
			}
			ntlm := req[at:]
			if binary.LittleEndian.Uint32(ntlm[8:12]) == 1 {
				// The flags the client asked for are granted as they are.
				token := spnegoAnswer(1, ntlmsspOID, ntlmChallenge(binary.LittleEndian.Uint32(ntlm[12:16]), challenge, f.domain))
				out = smbFrame(smbAnswer(req, ntStatusMoreProcessingRequired, sessionID, smbSetupBody(0, token)))
				break
			}
			status, flags := f.judge(ntlm, challenge)
			switch {
			case status == ntStatusSuccess:
				out = smbFrame(smbAnswer(req, status, sessionID, smbSetupBody(flags, spnegoAnswer(0, nil, nil))))
			case f.bareErrors:
				out = smbFrame(smbAnswer(req, status, sessionID, nil))
			default:
				out = smbFrame(smbAnswer(req, status, sessionID, smbErrorBody))
			}
			out = append(out, f.after...)
		default:
			return
		}
		if f.mangle != nil {
			out = f.mangle(stage, out)
		}
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

func smbClaim(addr, user, domain, password, hash string) Claim {
	return Claim{Class: "credential_reuse", Oracle: OracleAuthCheck, Service: AuthServiceSMB,
		Target: addr, Username: user, Domain: domain, Password: password, NTHash: hash}
}

func runSMB(t *testing.T, fake *smbFake, user, domain, password, hash string) Result {
	t.Helper()
	return Run(context.Background(), smbClaim(serve(t, fake.handle), user, domain, password, hash), authDeps())
}

// ---- the oracle against it ----

func TestAuthCheckSMB(t *testing.T) {
	hash := hex.EncodeToString(ntHashOf(smbTestPassword))

	// expectDifferential checks the three logins of a proof as the server saw
	// them: the claimed secret, another one, the claimed secret again, all for
	// the same account.
	expectDifferential := func(t *testing.T, fake *smbFake) {
		t.Helper()
		seen := fake.seen()
		if len(seen) != 3 || !seen[0].matched || seen[1].matched || !seen[2].matched {
			t.Fatalf("expected login, control, login; the server saw %+v", seen)
		}
		for _, l := range seen {
			if l.user != smbTestUser || l.domain != smbTestDomain {
				t.Fatalf("a login went out for another account: %+v", seen)
			}
		}
	}

	t.Run("password", func(t *testing.T) {
		fake := newSMBFake()
		got := runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, "")
		expect(t, got, Proven, ReasonAuthAccepted)
		expectDifferential(t, fake)
		if got.Level != LevelReplayed || len(got.Assumptions) != 1 {
			t.Fatalf("level %d, assumptions %v", got.Level, got.Assumptions)
		}
		for _, trial := range got.Trials {
			if strings.Contains(fmt.Sprint(trial.Values)+trial.Note, smbTestPassword) {
				t.Fatalf("a trial carries the password: %+v", trial)
			}
			if trial.Values["domain"] != smbTestDomain || trial.Values["username"] != smbTestUser {
				t.Fatalf("a trial does not say which account it was for: %+v", trial.Values)
			}
		}
	})

	t.Run("nt hash", func(t *testing.T) {
		for _, form := range []string{hash, strings.ToUpper(hash), "aad3b435b51404eeaad3b435b51404ee:" + hash} {
			fake := newSMBFake()
			got := runSMB(t, fake, smbTestUser, smbTestDomain, "", form)
			expect(t, got, Proven, ReasonAuthAccepted)
			expectDifferential(t, fake)
			// The control of a hash login is a random hash, and the result says so.
			if !strings.Contains(got.Detail, "a random NT hash") || !strings.Contains(got.Assumptions[0], "a wrong NT hash") {
				t.Fatalf("the result names the wrong kind of secret: %s / %v", got.Detail, got.Assumptions)
			}
			for _, trial := range got.Trials {
				if _, ok := trial.Values["nt_hash"]; !ok || strings.Contains(strings.ToLower(fmt.Sprint(trial.Values)+trial.Note), hash) {
					t.Fatalf("a trial of a hash login is wrong: %+v", trial)
				}
			}
		}
	})

	t.Run("no domain given", func(t *testing.T) {
		// The client then takes the name the server gave in its challenge.
		fake := newSMBFake()
		expect(t, runSMB(t, fake, smbTestUser, "", smbTestPassword, ""), Proven, ReasonAuthAccepted)
		expectDifferential(t, fake)
	})

	t.Run("domain in the user name", func(t *testing.T) {
		// NTLM takes the account and the domain apart. Sent as it is written,
		// the name is that of no account and a right password is turned away.
		for _, name := range []string{`LAB\labuser`, "LAB/labuser"} {
			fake := newSMBFake()
			got := runSMB(t, fake, name, "", smbTestPassword, "")
			expect(t, got, Proven, ReasonAuthAccepted)
			expectDifferential(t, fake)
		}
		// The field wins over the name where both are given and agree.
		fake := newSMBFake()
		expect(t, runSMB(t, fake, `lab\labuser`, smbTestDomain, smbTestPassword, ""), Proven, ReasonAuthAccepted)
		expectDifferential(t, fake)
	})

	t.Run("wrong secret", func(t *testing.T) {
		for _, c := range []Claim{
			smbClaim("", smbTestUser, smbTestDomain, "guess", ""),
			smbClaim("", smbTestUser, smbTestDomain, "", "00112233445566778899aabbccddeeff"),
			smbClaim("", "nobody", smbTestDomain, smbTestPassword, ""),
		} {
			fake := newSMBFake()
			c.Target = serve(t, fake.handle)
			got := Run(context.Background(), c, authDeps())
			expect(t, got, Refuted, ReasonAuthRejected)
			if !strings.Contains(got.Detail, "logon failure") {
				t.Fatalf("the detail should carry the server's status: %s", got.Detail)
			}
			if n := len(fake.seen()); n != 1 {
				t.Fatalf("a rejected credential must end the run after one login, the server saw %d", n)
			}
		}
	})

	t.Run("server that gives anyone a guest session", func(t *testing.T) {
		fake := newSMBFake()
		fake.guest = true
		got := runSMB(t, fake, smbTestUser, smbTestDomain, "guess", "")
		expect(t, got, Refuted, ReasonAuthAnyPassword)
		if !strings.Contains(got.Detail, "guest") {
			t.Fatalf("the detail should say the session was a guest session: %s", got.Detail)
		}
	})

	t.Run("failing status with no body", func(t *testing.T) {
		// Some servers send only the header. The library cannot decode that and
		// reports a broken response; the status in the header is still the
		// server's answer.
		fake := newSMBFake()
		fake.bareErrors = true
		expect(t, runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, ""), Proven, ReasonAuthAccepted)
		expectDifferential(t, fake)
		fake = newSMBFake()
		fake.bareErrors = true
		expect(t, runSMB(t, fake, smbTestUser, smbTestDomain, "guess", ""), Refuted, ReasonAuthRejected)
	})

	t.Run("bytes behind the last answer", func(t *testing.T) {
		// Nothing the server sends after the session setup reaches the library:
		// each of these alone ended the process before the guard was there.
		for _, after := range [][]byte{
			append([]byte{0, 0, 0, 4}, smb2Magic...),
			smbFrame(append(smbHeader(smbCommandSessionSetup, 0, 9, 0)[:20], 0xff, 0xff, 0x0f, 0x00)),
			smbFrame(append([]byte{0xFD, 'S', 'M', 'B'}, make([]byte, 20)...)),
		} {
			fake := newSMBFake()
			fake.after = after
			expect(t, runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, ""), Proven, ReasonAuthAccepted)
			expectDifferential(t, fake)
		}
	})
}

// TestAuthCheckSMBAccountState: a server that names the state of the account
// has neither let the login in nor turned it away for its secret. The run is
// left undecided; refuted, the finding would leave the report although the
// secret may be right.
func TestAuthCheckSMBAccountState(t *testing.T) {
	states := map[string]uint32{
		"account disabled":                          ntStatusAccountDisabled,
		"account expired":                           ntStatusAccountExpired,
		"password expired":                          ntStatusPasswordExpired,
		"password must change":                      ntStatusPasswordMustChange,
		"logon not permitted at this time":          ntStatusInvalidLogonHours,
		"logon not permitted from this workstation": ntStatusInvalidWorkstation,
		"logon type not granted":                    ntStatusLogonTypeNotGranted,
	}
	for says, status := range states {
		t.Run(says, func(t *testing.T) {
			fake := newSMBFake()
			fake.accounts[smbTestUser] = smbFakeAccount{ntHash: ntHashOf(smbTestPassword), state: status}
			got := runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, "")
			expect(t, got, Unverifiable, ReasonAuthAccountState)
			if !strings.Contains(got.Detail, says) || !strings.Contains(got.Detail, "neither proven nor refuted") {
				t.Fatalf("the detail should say what the server answered: %s", got.Detail)
			}
			if n := len(fake.seen()); n != 1 {
				t.Fatalf("no control may follow an account that cannot log in, the server saw %d logins", n)
			}
			if last := got.Trials[len(got.Trials)-1]; last.Outcome != TrialInfo {
				t.Fatalf("the step is neither passed nor failed: %+v", last)
			}
			// A wrong secret for the same account is still a wrong secret.
			fake = newSMBFake()
			fake.accounts[smbTestUser] = smbFakeAccount{ntHash: ntHashOf(smbTestPassword), state: status}
			expect(t, runSMB(t, fake, smbTestUser, smbTestDomain, "guess", ""), Refuted, ReasonAuthRejected)
		})
	}

	t.Run("locked out, whatever the secret", func(t *testing.T) {
		for _, status := range []uint32{ntStatusAccountLockedOut, ntStatusAccountRestriction} {
			for _, password := range []string{smbTestPassword, "guess"} {
				fake := newSMBFake()
				fake.always = status
				got := runSMB(t, fake, smbTestUser, smbTestDomain, password, "")
				expect(t, got, Unverifiable, ReasonAuthAccountState)
				if strings.Contains(got.Detail, "looks valid") {
					t.Fatalf("a lockout says nothing about the secret: %s", got.Detail)
				}
			}
		}
	})

	t.Run("locked by the control", func(t *testing.T) {
		fake := newSMBFake()
		fake.lockAfterMiss = true
		got := runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, "")
		expect(t, got, Unverifiable, ReasonAuthAccountState)
		if !strings.Contains(got.Detail, "accepted the claimed credential once") || !strings.Contains(got.Detail, "account locked out") {
			t.Fatalf("the detail should say the account was locked after the control: %s", got.Detail)
		}
		if n := len(fake.seen()); n != 3 {
			t.Fatalf("the server saw %d logins, want 3", n)
		}
	})

	t.Run("a status that is not about the secret", func(t *testing.T) {
		for says, status := range map[string]uint32{
			"access denied":   ntStatusAccessDenied,
			"NTLM is blocked": ntStatusNTLMBlocked,
			"not supported":   ntStatusNotSupported,
			"0xC000A000":      0xC000A000,
		} {
			fake := newSMBFake()
			fake.always = status
			got := runSMB(t, fake, smbTestUser, smbTestDomain, smbTestPassword, "")
			expect(t, got, Unverifiable, ReasonTargetUnreachable)
			if !strings.Contains(got.Detail, says) {
				t.Fatalf("the detail should name the status %q: %s", says, got.Detail)
			}
		}
	})
}

func TestSMBAccountName(t *testing.T) {
	for _, tc := range []struct{ username, domain, wantUser, wantDomain string }{
		{"labuser", "", "labuser", ""},
		{"labuser", "LAB", "labuser", "LAB"},
		{`LAB\labuser`, "", "labuser", "LAB"},
		{"LAB/labuser", "", "labuser", "LAB"},
		{`lab\labuser`, "LAB", "labuser", "LAB"},
		{`.\administrator`, "", "administrator", "."},
		{"labuser@lab.example.com", "", "labuser@lab.example.com", ""},
	} {
		if user, domain := smbAccount(tc.username, tc.domain); user != tc.wantUser || domain != tc.wantDomain {
			t.Errorf("smbAccount(%q, %q) = %q, %q; want %q, %q", tc.username, tc.domain, user, domain, tc.wantUser, tc.wantDomain)
		}
	}
	claim := func(service, username, domain string) Claim {
		return Claim{Class: "credential_reuse", Oracle: OracleAuthCheck, Service: service, Target: "dc.corp.example.com",
			Username: username, Domain: domain, Password: "P@ssw0rd"}
	}
	for _, tc := range []struct {
		name  string
		claim Claim
		want  string
	}{
		{"domain in the user name", claim(AuthServiceSMB, `CORP\svc.sql`, ""), ""},
		{"domain twice and the same", claim(AuthServiceSMB, `corp\svc.sql`, "CORP"), ""},
		{"domain twice and different", claim(AuthServiceSMB, `CORP\svc.sql`, "LAB"), ReasonInvalidClaim},
		{"no domain before the separator", claim(AuthServiceSMB, `\svc.sql`, ""), ReasonInvalidClaim},
		{"no account behind the separator", claim(AuthServiceSMB, `CORP\`, ""), ReasonInvalidClaim},
		{"two separators", claim(AuthServiceSMB, `CORP\a\b`, ""), ReasonInvalidClaim},
		// A simple bind takes DOMAIN\user as it is; the directory resolves it.
		{"ldap keeps the name whole", claim(AuthServiceLDAP, `CORP\svc.sql`, ""), ""},
	} {
		if got := validateCode(tc.claim); got != tc.want {
			t.Errorf("%s: validate code %q, want %q", tc.name, got, tc.want)
		}
	}
	// The fields of a domain login belong to auth_check, on every other oracle.
	xss := Claim{Class: "xss_dom", Oracle: OracleBrowserExec, ProofTrafficID: "1", Fragment: "<script>${XSS_FN}()</script>"}
	if got := validateCode(xss); got != "" {
		t.Fatalf("the browser claim this test changes is not valid: %s", got)
	}
	for _, mut := range []func(*Claim){func(c *Claim) { c.Domain = "CORP" }, func(c *Claim) { c.NTHash = strings.Repeat("0", 32) }} {
		c := xss
		mut(&c)
		if got := validateCode(c); got != ReasonInvalidClaim {
			t.Errorf("a browser claim with a field of a domain login passed: %+v", c)
		}
	}
}

// ---- a server that answers with what the library cannot read ----

// smbHostile answers the negotiate properly when setup is set and sends the
// given bytes in place of the next answer, then waits for the client to go.
func smbHostile(t *testing.T, afterNegotiate bool, answer func(req []byte) []byte) string {
	return serve(t, func(c net.Conn) {
		req, err := smbReadRequest(c)
		if err != nil {
			return
		}
		if afterNegotiate {
			if _, err := c.Write(smbFrame(smbAnswer(req, ntStatusSuccess, 0, smbNegotiateBody()))); err != nil {
				return
			}
			if req, err = smbReadRequest(c); err != nil {
				return
			}
		}
		if _, err := c.Write(answer(req)); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, c)
	})
}

// TestAuthCheckSMBHostileServer: the SMB library indexes a message before it
// has checked its length, in a goroutine no caller can recover. Each of the
// first answers below ended the test binary, and so would have ended the
// server, before the guard stood in front of the library.
func TestAuthCheckSMBHostileServer(t *testing.T) {
	plain := func(command uint16, status uint32) []byte { return smbHeader(command, status, 0, 0) }
	with := func(h []byte, at int, value uint32) []byte {
		binary.LittleEndian.PutUint32(h[at:], value)
		return h
	}
	first := []struct {
		name   string
		answer []byte
		says   string
	}{
		{"four bytes where a header is due", append([]byte{0, 0, 0, 4}, smb2Magic...), "which no answer to a login is"},
		{"next message far past the end", smbFrame(with(plain(smbCommandNegotiate, 0), 20, 0x000FFFFF)), "chained"},
		{"two messages in one frame", smbFrame(append(with(plain(smbCommandNegotiate, 0), 20, 64), plain(smbCommandNegotiate, 0)...)), "chained"},
		{"sixteen megabytes announced", []byte{0, 0xff, 0xff, 0xff}, "which no answer to a login is"},
		{"not a session message", []byte{0x83, 0, 0, 1, 0x8f}, "did not answer like an SMB server"},
		{"an SMB1 answer", smbFrame(append(append([]byte(nil), smb1Magic...), make([]byte, 60)...)), "SMB1"},
		{"an encrypted message before a session", smbFrame(append([]byte{0xFD, 'S', 'M', 'B'}, make([]byte, 60)...)), "not plain SMB2"},
		{"a header of another size", smbFrame(func() []byte { h := plain(smbCommandNegotiate, 0); h[4] = 60; return h }()), "wrong size"},
		{"a request", smbFrame(with(plain(smbCommandNegotiate, 0), 16, 0)), "a request"},
		{"an answer to a command never sent", smbFrame(plain(5, 0)), "did not send"},
	}
	for _, tc := range first {
		t.Run(tc.name, func(t *testing.T) {
			addr := smbHostile(t, false, func([]byte) []byte { return tc.answer })
			got := Run(context.Background(), smbClaim(addr, smbTestUser, smbTestDomain, smbTestPassword, ""), authDeps())
			expect(t, got, Unverifiable, ReasonTargetUnreachable)
			if !strings.Contains(got.Detail, tc.says) {
				t.Fatalf("the detail should say %q: %s", tc.says, got.Detail)
			}
		})
	}

	// The negotiate is answered properly; the answer to the session setup is
	// the hostile one. What the library decodes of it, it decodes in the
	// calling goroutine, where a panic is caught.
	const sessionID = 7
	challenge := func(req []byte, token []byte) []byte {
		return smbFrame(smbAnswer(req, ntStatusMoreProcessingRequired, sessionID, smbSetupBody(0, token)))
	}
	badTarget := ntlmChallenge(0xffffffff, make([]byte, 8), smbTestDomain)
	binary.LittleEndian.PutUint32(badTarget[16:], 0xffffffff) // the target name starts 4 GB in
	second := []struct {
		name   string
		answer func(req []byte) []byte
		says   string
	}{
		{"security buffer far outside the message", func(req []byte) []byte {
			body := smbSetupBody(0, nil)
			binary.LittleEndian.PutUint16(body[4:], 0xffff)
			binary.LittleEndian.PutUint16(body[6:], 2)
			return smbFrame(smbAnswer(req, ntStatusMoreProcessingRequired, sessionID, body))
		}, "could not be read"},
		{"security buffer before the header", func(req []byte) []byte {
			body := smbSetupBody(0, []byte{1, 2, 3, 4})
			binary.LittleEndian.PutUint16(body[4:], 0)
			return smbFrame(smbAnswer(req, ntStatusMoreProcessingRequired, sessionID, body))
		}, ""},
		{"a mechanism the client did not offer", func(req []byte) []byte {
			return challenge(req, spnegoAnswer(1, []byte{0x2a, 0x03, 0x04}, ntlmChallenge(0xffffffff, make([]byte, 8), smbTestDomain)))
		}, "could not be read"},
		{"a challenge whose target name runs off", func(req []byte) []byte {
			return challenge(req, spnegoAnswer(1, ntlmsspOID, badTarget))
		}, "could not be read"},
		{"a token that is not a token", func(req []byte) []byte {
			return challenge(req, []byte{0xa1, 0x84, 0xff, 0xff, 0xff, 0xff})
		}, ""},
		{"more interim answers than a login takes", func(req []byte) []byte {
			var out []byte
			for i := 0; i < 2*maxSMBFrames; i++ {
				out = append(out, smbFrame(smbAnswer(req, ntStatusPending, sessionID, smbErrorBody))...)
			}
			return out
		}, "messages during one login"},
		{"a session before any challenge", func(req []byte) []byte {
			return smbFrame(smbAnswer(req, ntStatusSuccess, sessionID, smbSetupBody(0, spnegoAnswer(0, nil, nil))))
		}, ""},
		{"a refusal before any challenge", func(req []byte) []byte {
			return smbFrame(smbAnswer(req, ntStatusLogonFailure, sessionID, smbErrorBody))
		}, "before it had asked for the credential"},
	}
	for _, tc := range second {
		t.Run(tc.name, func(t *testing.T) {
			addr := smbHostile(t, true, tc.answer)
			got := Run(context.Background(), smbClaim(addr, smbTestUser, smbTestDomain, smbTestPassword, ""), authDeps())
			expect(t, got, Unverifiable, ReasonTargetUnreachable)
			if !strings.Contains(got.Detail, tc.says) {
				t.Fatalf("the detail should say %q: %s", tc.says, got.Detail)
			}
		})
	}
}

// TestSMBGuardHandsOnNothingAfterTheLastAnswer reads through the guard alone.
func TestSMBGuardHandsOnNothingAfterTheLastAnswer(t *testing.T) {
	client, server := net.Pipe()
	guard := newSMBGuard(client)
	asks := smbFrame(smbHeader(smbCommandSessionSetup, ntStatusMoreProcessingRequired, 1, 7))
	ends := smbFrame(append(smbHeader(smbCommandSessionSetup, ntStatusLogonFailure, 2, 7), smbErrorBody...))
	go func() {
		// The last write is never read, and ends when the pipe is closed.
		for _, part := range [][]byte{asks, ends, {0, 0, 0, 4, 0xFE, 'S', 'M', 'B'}} {
			if _, err := server.Write(part); err != nil {
				return
			}
		}
	}()
	got := make([]byte, len(asks)+len(ends))
	if _, err := io.ReadFull(guard, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(append([]byte(nil), asks...), ends...)) {
		t.Fatal("the guard changed a message it handed on")
	}
	if seen := guard.seen(); !seen.ended || !seen.challenged || seen.status != ntStatusLogonFailure || seen.fault != nil {
		t.Fatalf("the guard read the exchange as %+v", seen)
	}
	read := make(chan error, 1)
	go func() {
		_, err := guard.Read(make([]byte, 8))
		read <- err
	}()
	select {
	case err := <-read:
		t.Fatalf("the guard read on behind the last answer: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = guard.Close()
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a reader released by Close got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not release the reader")
	}
	_ = server.Close()
}

// TestAuthCheckSMBSurvivesMangledAnswers logs in against a server whose answers
// are damaged at random: bytes changed, cut short, lengths set to the largest
// value. The outcome of a login is not looked at. A panic in the library's
// reader ends the test binary, which is the failure this test is for.
// ARTEX_SMB_MANGLE_ROUNDS sets how many logins are made.
func TestAuthCheckSMBSurvivesMangledAnswers(t *testing.T) {
	rounds := 400
	if v := os.Getenv("ARTEX_SMB_MANGLE_ROUNDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("ARTEX_SMB_MANGLE_ROUNDS=%q is not a count", v)
		}
		rounds = n
	}
	mangle := func(rng *rand.Rand, frame []byte) []byte {
		out := append([]byte(nil), frame...)
		switch rng.IntN(7) {
		case 0: // a few bytes anywhere
			for n := 1 + rng.IntN(6); n > 0; n-- {
				out[rng.IntN(len(out))] = byte(rng.IntN(256))
			}
		case 1: // a few bytes of the header
			for n := 1 + rng.IntN(4); n > 0; n-- {
				out[rng.IntN(min(len(out), 4+smbHeaderSize))] = byte(rng.IntN(256))
			}
		case 2: // cut short, the length left as it was
			out = out[:rng.IntN(len(out))]
		case 3: // cut short, the length set to match
			out = out[:4+rng.IntN(len(out)-4)]
			out[1], out[2], out[3] = byte((len(out)-4)>>16), byte((len(out)-4)>>8), byte(len(out)-4)
		case 4: // a length or an offset set to the largest value
			at := 4 + 4*rng.IntN((len(out)-4)/4)
			copy(out[at:], []byte{0xff, 0xff, 0xff, 0xff})
		case 5: // the body replaced by noise
			for i := 4 + smbHeaderSize; i < len(out); i++ {
				out[i] = byte(rng.IntN(256))
			}
		case 6: // noise behind the message
			for n := 1 + rng.IntN(80); n > 0; n-- {
				out = append(out, byte(rng.IntN(256)))
			}
		}
		return out
	}

	var plans sync.Map // remote address of a connection -> the plan for it
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// The client files the plan once its dial has returned, which is
				// before its first request: the plan is read at the first answer.
				var rng *rand.Rand
				stage := -1
				fake := newSMBFake()
				fake.mangle = func(at int, frame []byte) []byte {
					if rng == nil {
						plan, _ := plans.LoadAndDelete(c.RemoteAddr().String())
						seed, ok := plan.(uint64)
						if !ok {
							return frame
						}
						rng = rand.New(rand.NewPCG(seed, 0x5eed))
						stage = rng.IntN(3)
					}
					if at != stage {
						return frame
					}
					return mangle(rng, frame)
				}
				fake.handle(c)
			}()
		}
	}()

	var accepted, rejected, undecided int
	var mu sync.Mutex
	work := make(chan uint64)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range work {
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				dial := func(ctx context.Context) (net.Conn, error) {
					c, err := tcpDial(ctx, ln.Addr().String())
					if err == nil {
						plans.Store(c.LocalAddr().String(), seed)
					}
					return c, err
				}
				ok, _, err := smbLogin(ctx, dial, authTarget{service: AuthServiceSMB, domain: smbTestDomain}, smbTestUser, smbTestPassword)
				cancel()
				mu.Lock()
				switch {
				case err != nil:
					undecided++
				case ok:
					accepted++
				default:
					rejected++
				}
				mu.Unlock()
			}
		}()
	}
	for seed := uint64(1); seed <= uint64(rounds); seed++ {
		work <- seed
	}
	close(work)
	wg.Wait()
	t.Logf("%d logins against mangled answers: %d accepted, %d rejected, %d undecided", rounds, accepted, rejected, undecided)
	if undecided == 0 {
		t.Fatal("no login was left undecided; the answers were not mangled")
	}
}
