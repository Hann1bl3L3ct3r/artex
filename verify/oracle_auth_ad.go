package verify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	smb2 "github.com/hirochachacha/go-smb2"
)

// Two domain logins the oracle proves the same way as the others: the claimed
// secret is accepted and a random one for the same account is turned away.
//
//   - ldap speaks an LDAP simple bind, which an Active Directory domain
//     controller answers for any domain account. The verifier builds the bind
//     itself and reads the result code, so it depends on no LDAP library.
//   - smb speaks SMB with NTLM, and so takes a recovered NT hash as well as a
//     password: a hash found by dumping the directory is shown to work without
//     being cracked first. Only the session is set up; no share is reached and
//     nothing is written.

// NTSTATUS codes the SMB session setup can answer with. Only STATUS_SUCCESS is
// read as a working login, so a proof always stands for a usable login. A code
// that names the state of the account (locked out, disabled, expired) is
// neither an accepted login nor a rejected one: the step decides nothing, and
// an account that cannot log in is never counted as a wrong secret.
const (
	ntStatusSuccess                = 0x00000000
	ntStatusPending                = 0x00000103
	ntStatusMoreProcessingRequired = 0xC0000016
	ntStatusLogonFailure           = 0xC000006D
	ntStatusNoSuchUser             = 0xC0000064
	ntStatusWrongPassword          = 0xC000006A
	ntStatusAccountRestriction     = 0xC000006E
	ntStatusInvalidLogonHours      = 0xC000006F
	ntStatusInvalidWorkstation     = 0xC0000070
	ntStatusPasswordExpired        = 0xC0000071
	ntStatusAccountDisabled        = 0xC0000072
	ntStatusAccountExpired         = 0xC0000193
	ntStatusPasswordMustChange     = 0xC0000224
	ntStatusAccountLockedOut       = 0xC0000234
	ntStatusLogonTypeNotGranted    = 0xC000015B
	ntStatusAccessDenied           = 0xC0000022
	ntStatusNotSupported           = 0xC00000BB
	ntStatusNTLMBlocked            = 0xC0000418
)

var ntStatusText = map[uint32]string{
	ntStatusLogonFailure:        "logon failure",
	ntStatusNoSuchUser:          "no such user",
	ntStatusWrongPassword:       "wrong password",
	ntStatusAccountRestriction:  "account restriction",
	ntStatusInvalidLogonHours:   "logon not permitted at this time",
	ntStatusInvalidWorkstation:  "logon not permitted from this workstation",
	ntStatusPasswordExpired:     "password expired",
	ntStatusAccountDisabled:     "account disabled",
	ntStatusAccountExpired:      "account expired",
	ntStatusPasswordMustChange:  "password must change",
	ntStatusAccountLockedOut:    "account locked out",
	ntStatusLogonTypeNotGranted: "logon type not granted",
	ntStatusAccessDenied:        "access denied",
	ntStatusNotSupported:        "not supported (the server may not take NTLM)",
	ntStatusNTLMBlocked:         "NTLM is blocked",
}

// ldapsPort is the port LDAP-over-TLS listens on; reaching the service there
// means the bind is wrapped in TLS before it is sent.
const ldapsPort = 636

// maxLDAPMessage bounds a response the verifier will read, so a hostile length
// cannot make it allocate without limit.
const maxLDAPMessage = 1 << 16

// parseNTHash reads an NT hash as 32 hex digits, as the LM:NT form, or from a
// secrets-dump line (user:rid:lm:nt:::), and returns the 16-byte NT hash. The
// NT hash is the last 32-hex field, because NT follows LM.
func parseNTHash(s string) ([]byte, *ClaimError) {
	var hashField string
	for _, field := range strings.Split(strings.TrimSpace(s), ":") {
		if len(field) == 32 && isHexString(field) {
			hashField = field
		}
	}
	if hashField == "" {
		return nil, claimErr(ReasonInvalidClaim, "nt_hash must be 32 hex digits (an NT hash), the LM:NT form, or a secrets-dump line")
	}
	raw, err := hex.DecodeString(hashField)
	if err != nil {
		return nil, claimErr(ReasonInvalidClaim, "nt_hash is not hexadecimal: %v", err)
	}
	return raw, nil
}

// splitSMBAccount reads a user name that carries its domain, written
// DOMAIN\user or, as the impacket scripts take it, DOMAIN/user. Neither
// character can be part of a Windows account name.
func splitSMBAccount(username string) (domain, user string, ok bool) {
	i := strings.IndexAny(username, `\/`)
	if i < 0 {
		return "", username, false
	}
	return username[:i], username[i+1:], true
}

// smbAccount returns the account name and the domain an smb login is sent
// with. NTLM takes the two apart: a user name sent as DOMAIN\user is the name
// of no account, and the server turns a right secret away.
func smbAccount(username, domain string) (user, dom string) {
	d, u, ok := splitSMBAccount(username)
	if !ok {
		return username, domain
	}
	if domain == "" {
		domain = d
	}
	return u, domain
}

// smbLogin sets up an SMB session with NTLM and reports whether the directory
// accepted the credential. secret is the password, or the NT hash when the
// target asks for a hash login. Nothing is sent once the session setup has been
// answered: no share is mounted, and the connection is closed without a logoff,
// which a server takes as the end of the session.
func smbLogin(ctx context.Context, dial authDial, t authTarget, username, secret string) (accepted bool, note string, err error) {
	conn, err := dial(ctx)
	if err != nil {
		return false, "", err
	}
	guard := newSMBGuard(conn)
	defer guard.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	init := &smb2.NTLMInitiator{User: username, Domain: t.domain}
	if t.hashLogin {
		h, cerr := parseNTHash(secret)
		if cerr != nil {
			return false, "", cerr
		}
		init.Hash = h
	} else {
		init.Password = secret
	}
	// The guard keeps a malformed message from the library's reader. What the
	// library then decodes in this goroutine (the security token, the NTLM
	// challenge) it also indexes on the server's word, and a panic here can be
	// caught.
	defer func() {
		if p := recover(); p != nil {
			accepted, note, err = false, "", fmt.Errorf("the server's answer to the session setup could not be read (%v)", p)
		}
	}()
	_, dialErr := (&smb2.Dialer{Initiator: init}).DialContext(ctx, guard)
	return smbOutcome(guard.seen(), dialErr)
}

// smbOutcome reads one login from what the guard saw and what the library
// returned. The server's verdict is the status in the header of its last
// answer, whatever the library made of the body.
func smbOutcome(seen smbSetup, dialErr error) (bool, string, error) {
	if dialErr == nil {
		if seen.flags&(smbSessionGuest|smbSessionNull) != 0 {
			return true, "the server opened a guest or anonymous session", nil
		}
		return true, "", nil
	}
	switch {
	case seen.fault != nil:
		return false, "", seen.fault
	case !seen.ended || seen.status == ntStatusSuccess:
		return false, "", dialErr
	case !seen.challenged:
		return false, "", fmt.Errorf("the server ended the session setup with %s before it had asked for the credential", smbStatusNote(seen.status))
	}
	return smbStatusDecision(seen.status)
}

// smbStatusDecision reads the status that ended a session setup. Three codes
// say the secret or the account name was wrong. A code for the state of the
// account decides nothing, and neither does any other code.
func smbStatusDecision(status uint32) (bool, string, error) {
	switch status {
	case ntStatusLogonFailure, ntStatusNoSuchUser, ntStatusWrongPassword:
		return false, smbStatusNote(status), nil
	case ntStatusAccountLockedOut, ntStatusAccountRestriction:
		// Answered whatever the secret is, or possibly so.
		return false, "", &authAccountState{said: smbStatusNote(status)}
	case ntStatusAccountDisabled, ntStatusAccountExpired, ntStatusPasswordExpired, ntStatusPasswordMustChange,
		ntStatusInvalidLogonHours, ntStatusInvalidWorkstation, ntStatusLogonTypeNotGranted:
		return false, "", &authAccountState{said: "the credential looks valid but the account cannot log in: " + smbStatusNote(status)}
	}
	return false, "", fmt.Errorf("the server ended the session setup with %s, which is not an answer about the secret", smbStatusNote(status))
}

func smbStatusNote(code uint32) string {
	if s, ok := ntStatusText[code]; ok {
		return s
	}
	return fmt.Sprintf("NTSTATUS 0x%08X", code)
}

// ldapLogin performs an LDAP simple bind and reports whether the directory
// accepted the credential. The bind is wrapped in TLS when the target is the
// LDAPS port.
func ldapLogin(ctx context.Context, dial authDial, t authTarget, username, password string) (bool, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var rw io.ReadWriter = conn
	if t.port == ldapsPort {
		// A target under test rarely has a certificate a public CA signed, and
		// the handshake says which machine answered, not whether the password is
		// right.
		tconn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: t.host}) //nolint:gosec // see above
		if err := tconn.HandshakeContext(ctx); err != nil {
			return false, "", fmt.Errorf("the LDAPS handshake failed: %w", err)
		}
		rw = tconn
	}
	if _, err := rw.Write(ldapBindRequest(username, password)); err != nil {
		return false, "", err
	}
	code, msg, err := readLDAPBindResult(bufio.NewReaderSize(rw, 4096))
	if err != nil {
		return false, "", err
	}
	switch code {
	case ldapResultSuccess:
		return true, "", nil
	case ldapResultInvalidCredentials:
		if ldapAccountStates[ldapADCode(msg)] {
			return false, "", &authAccountState{said: ldapRejectNote(msg)}
		}
		return false, ldapRejectNote(msg), nil
	case ldapResultStrongerAuthRequired:
		return false, "", fmt.Errorf("the directory requires LDAP signing or TLS before a simple bind; target the LDAPS port %d instead", ldapsPort)
	default:
		return false, "", fmt.Errorf("the directory answered LDAP result %d%s", code, ldapMsgSuffix(msg))
	}
}

// LDAP result codes the bind can return.
const (
	ldapResultSuccess              = 0
	ldapResultStrongerAuthRequired = 8
	ldapResultInvalidCredentials   = 49
)

// BER/DER tags used by an LDAP bind exchange.
const (
	berTagInteger    = 0x02
	berTagOctet      = 0x04
	berTagEnumerated = 0x0a
	berTagSequence   = 0x30
	berTagBindReq    = 0x60 // [APPLICATION 0] constructed
	berTagBindResp   = 0x61 // [APPLICATION 1] constructed
	berTagSimpleAuth = 0x80 // [0] primitive: a simple-auth password
)

// ldapBindRequest builds a version-3 simple bind for the name and password.
func ldapBindRequest(name, password string) []byte {
	body := make([]byte, 0, len(name)+len(password)+16)
	body = append(body, berTLV(berTagInteger, []byte{0x03})...) // version 3
	body = append(body, berTLV(berTagOctet, []byte(name))...)
	body = append(body, berTLV(berTagSimpleAuth, []byte(password))...)
	msg := berTLV(berTagInteger, []byte{0x01}) // messageID 1
	msg = append(msg, berTLV(berTagBindReq, body)...)
	return berTLV(berTagSequence, msg)
}

// readLDAPBindResult reads one LDAPMessage and returns the bind result code and
// the server's diagnostic message.
func readLDAPBindResult(br *bufio.Reader) (int, string, error) {
	tag, content, err := readBERElement(br)
	if err != nil {
		return 0, "", err
	}
	if tag != berTagSequence {
		return 0, "", fmt.Errorf("the service did not answer like an LDAP server")
	}
	_, _, rest, err := nextBER(content) // messageID
	if err != nil {
		return 0, "", err
	}
	op, opBody, _, err := nextBER(rest)
	if err != nil {
		return 0, "", err
	}
	if op != berTagBindResp {
		return 0, "", fmt.Errorf("the LDAP response was not a bind response (0x%02x)", op)
	}
	rcTag, rc, after, err := nextBER(opBody) // resultCode ENUMERATED
	if err != nil {
		return 0, "", err
	}
	if rcTag != berTagEnumerated || len(rc) == 0 {
		return 0, "", fmt.Errorf("the bind response has no result code")
	}
	var code int
	for _, b := range rc {
		code = code<<8 | int(b)
	}
	var diag string
	if _, _, afterDN, derr := nextBER(after); derr == nil { // matchedDN, then errorMessage
		if _, msg, _, merr := nextBER(afterDN); merr == nil {
			diag = string(msg)
		}
	}
	return code, diag, nil
}

// readBERElement reads one tag-length-value element from a stream.
func readBERElement(br *bufio.Reader) (tag byte, content []byte, err error) {
	tag, err = br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	first, err := br.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	length := int(first)
	if first&0x80 != 0 {
		n := int(first & 0x7f)
		if n == 0 || n > 4 {
			return 0, nil, fmt.Errorf("unsupported BER length")
		}
		length = 0
		for i := 0; i < n; i++ {
			b, berr := br.ReadByte()
			if berr != nil {
				return 0, nil, berr
			}
			length = length<<8 | int(b)
		}
	}
	if length < 0 || length > maxLDAPMessage {
		return 0, nil, fmt.Errorf("BER length %d is out of range", length)
	}
	content = make([]byte, length)
	if _, err = io.ReadFull(br, content); err != nil {
		return 0, nil, err
	}
	return tag, content, nil
}

// nextBER reads one element from the front of b and returns it with the bytes
// that follow.
func nextBER(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("truncated BER element")
	}
	tag = b[0]
	first := b[1]
	idx := 2
	length := int(first)
	if first&0x80 != 0 {
		n := int(first & 0x7f)
		if n == 0 || n > 4 || len(b) < 2+n {
			return 0, nil, nil, fmt.Errorf("unsupported BER length")
		}
		length = 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(b[2+i])
		}
		idx = 2 + n
	}
	if length < 0 || idx+length > len(b) {
		return 0, nil, nil, fmt.Errorf("BER element runs past its buffer")
	}
	return tag, b[idx : idx+length], b[idx+length:], nil
}

// berLen encodes a definite-form BER length.
func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for n > 0 {
		tmp = append([]byte{byte(n & 0xff)}, tmp...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(tmp))}, tmp...)
}

// berTLV encodes one tag-length-value element.
func berTLV(tag byte, content []byte) []byte {
	out := make([]byte, 0, len(content)+4)
	out = append(out, tag)
	out = append(out, berLen(len(content))...)
	return append(out, content...)
}

// ldapRejectNote turns an invalid-credentials diagnostic into a short note. An
// Active Directory server puts a "data NNN" sub-code in the message; the known
// ones say whether the password was in fact right.
func ldapRejectNote(diag string) string {
	sub := ldapADSubcode(diag)
	if sub == "" {
		return clip(diag, 160)
	}
	return sub
}

func ldapMsgSuffix(diag string) string {
	if diag == "" {
		return ""
	}
	return ": " + clip(diag, 160)
}

var ldapADSubcodes = map[string]string{
	"525": "the account does not exist",
	"52e": "the password is wrong",
	"530": "logon is not permitted at this time",
	"531": "logon is not permitted from this workstation",
	"532": "the password has expired (it was otherwise correct)",
	"533": "the account is disabled (the password was otherwise correct)",
	"701": "the account has expired (the password was otherwise correct)",
	"773": "the account must reset its password (it was otherwise correct)",
	"775": "the account is locked out",
}

// ldapAccountStates are the sub-codes that name the state of the account, not
// a wrong secret. Active Directory answers a locked account with 775 whatever
// the password is, and gives the others only once the password has matched.
// None of them is a login the directory let in or turned away for its secret,
// so the bind decides nothing.
var ldapAccountStates = map[string]bool{
	"530": true, "531": true, "532": true, "533": true, "701": true, "773": true, "775": true,
}

// ldapADSubcode returns a reading of the sub-code an Active Directory server
// put in its diagnostic, or nothing when there is none.
func ldapADSubcode(diag string) string {
	code := ldapADCode(diag)
	if code == "" {
		return ""
	}
	if gloss, ok := ldapADSubcodes[code]; ok {
		return gloss
	}
	return "the directory returned sub-code " + code
}

// ldapADCode finds the "data NNN" field an Active Directory server adds and
// returns the code in lower case. A real sub-code is one to four hex digits
// ended by a comma, a space or the end of the message, which keeps the word
// "data" in ordinary prose from matching.
func ldapADCode(diag string) string {
	for i := strings.Index(diag, "data "); i >= 0; {
		rest := diag[i+len("data "):]
		end := 0
		for end < len(rest) && isHexByte(rest[end]) {
			end++
		}
		terminated := end == len(rest) || rest[end] == ',' || rest[end] == ' '
		if end >= 1 && end <= 4 && terminated {
			return strings.ToLower(rest[:end])
		}
		next := strings.Index(diag[i+1:], "data ")
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return ""
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return len(s) > 0
}
