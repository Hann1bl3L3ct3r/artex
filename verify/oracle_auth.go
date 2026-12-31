package verify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/ssh"
)

// auth_check: a credential is real when the service lets it in and turns away
// the same account with a password the verifier made up. The second half is
// what makes it proof: a service that accepts anything (an open Redis, a
// honeypot, a page that never asked for the header) would pass the first half
// with any claim at all.

// Services auth_check can speak to.
const (
	AuthServiceSSH       = "ssh"
	AuthServiceFTP       = "ftp"
	AuthServicePostgres  = "postgres"
	AuthServiceRedis     = "redis"
	AuthServiceHTTPBasic = "http_basic"
	// AuthServiceLDAP proves a domain login: an LDAP simple bind the directory
	// accepts. AuthServiceSMB proves one over SMB, and takes an NT hash as well
	// as a password, so a recovered hash can be shown without being cracked.
	AuthServiceLDAP = "ldap"
	AuthServiceSMB  = "smb"
)

const (
	ReasonAuthAccepted    = "credentials_accepted"
	ReasonAuthRejected    = "credentials_rejected"
	ReasonAuthAnyPassword = "accepts_any_password"
	// ReasonAuthAccountState: the service named the state of the account (locked
	// out, disabled, expired) in place of letting the login in or turning it
	// away for its secret.
	ReasonAuthAccountState = "account_cannot_log_in"
	ReasonAuthNoDialer     = "service_check_unavailable"
	ReasonAuthNoBasic      = "no_basic_credentials"

	authAttemptTimeout = 15 * time.Second
	maxCredentialBytes = 256
)

// authPorts is the default port of each TCP service. http_basic is not listed:
// it replays a recorded request instead of opening a connection of its own.
var authPorts = map[string]int{
	AuthServiceSSH:      22,
	AuthServiceFTP:      21,
	AuthServicePostgres: 5432,
	AuthServiceRedis:    6379,
	AuthServiceLDAP:     389,
	AuthServiceSMB:      445,
}

// AuthServices returns the services auth_check supports, sorted.
func AuthServices() []string {
	return []string{AuthServiceFTP, AuthServiceHTTPBasic, AuthServiceLDAP, AuthServicePostgres, AuthServiceRedis, AuthServiceSMB, AuthServiceSSH}
}

// authTarget is where a TCP login goes.
type authTarget struct {
	service  string
	host     string
	port     int
	database string
	domain   string // smb: the account's domain
	// hashLogin says the credential is an NT hash to pass, not a password.
	hashLogin bool
}

func (t authTarget) address() string { return net.JoinHostPort(t.host, strconv.Itoa(t.port)) }
func (t authTarget) label() string   { return t.service + "://" + t.address() }

// parseAuthTarget reads "host", "host:port" or "[v6]:port".
func parseAuthTarget(service, target string) (host string, port int, cerr *ClaimError) {
	if strings.TrimSpace(target) == "" {
		return "", 0, claimErr(ReasonInvalidClaim, "target is required for service %s: host or host:port", service)
	}
	return parseHostPort(target, authPorts[service])
}

// parseHostPort reads "host", "host:port" or "[v6]:port"; port is used when
// the text names none.
func parseHostPort(target string, port int) (host string, _ int, cerr *ClaimError) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", 0, claimErr(ReasonInvalidClaim, "target is required: host or host:port")
	}
	if strings.Contains(target, "://") || strings.ContainsAny(target, "/ \t\r\n@?#") {
		return "", 0, claimErr(ReasonInvalidClaim, "target must be host or host:port, without a scheme, a path or credentials")
	}
	host = target
	if h, p, err := net.SplitHostPort(target); err == nil {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, claimErr(ReasonInvalidClaim, "target has no usable port: %q", p)
		}
		host, port = h, n
	} else if strings.Count(target, ":") == 1 {
		return "", 0, claimErr(ReasonInvalidClaim, "target %q is not host:port", target)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", 0, claimErr(ReasonInvalidClaim, "target has no host")
	}
	return host, port, nil
}

func checkCredentialField(field, value string, required bool) *ClaimError {
	if value == "" {
		if required {
			return claimErr(ReasonInvalidClaim, "%s is required for auth_check", field)
		}
		return nil
	}
	if len(value) > maxCredentialBytes {
		return claimErr(ReasonInvalidClaim, "%s is longer than %d bytes", field, maxCredentialBytes)
	}
	for _, c := range value {
		if c < 0x20 || c == 0x7f {
			return claimErr(ReasonInvalidClaim, "%s must not contain control characters", field)
		}
	}
	return nil
}

func (c Claim) validateAuth() *ClaimError {
	if c.Inject != nil || c.ViewTrafficID != "" || c.Fragment != "" {
		return claimErr(ReasonInvalidClaim, "auth_check takes service and either target, username and password or, for http_basic, proof_traffic_id; remove inject, view_traffic_id and fragment")
	}
	if c.Service == AuthServiceHTTPBasic {
		if err := checkTrafficID("proof_traffic_id", c.ProofTrafficID); err != nil {
			return err
		}
		if c.Target != "" || c.Username != "" || c.Password != "" || c.Database != "" || c.Domain != "" || c.NTHash != "" {
			return claimErr(ReasonInvalidClaim, "http_basic reads the credentials from the Authorization header of the recorded request; remove target, username, password, database, domain and nt_hash")
		}
		return nil
	}
	if _, ok := authPorts[c.Service]; !ok {
		return claimErr(ReasonInvalidClaim, "service must be one of: %s. A login this oracle cannot speak (a web form, a database not listed, Kerberos) is reported without a claim", strings.Join(AuthServices(), ", "))
	}
	if c.ProofTrafficID != "" {
		return claimErr(ReasonInvalidClaim, "proof_traffic_id belongs to service http_basic; service %s takes target, username and password", c.Service)
	}
	if _, _, err := parseAuthTarget(c.Service, c.Target); err != nil {
		return err
	}
	if c.Database != "" && c.Service != AuthServicePostgres {
		return claimErr(ReasonInvalidClaim, "database belongs to service postgres only")
	}
	if (c.Domain != "" || c.NTHash != "") && c.Service != AuthServiceSMB {
		return claimErr(ReasonInvalidClaim, "domain and nt_hash belong to service smb only")
	}
	// Redis before version 6 has one password and no account names; every other
	// service names the account.
	if err := checkCredentialField("username", c.Username, c.Service != AuthServiceRedis); err != nil {
		return err
	}
	if c.Service == AuthServiceSMB {
		return c.validateSMBCredential()
	}
	if err := checkCredentialField("password", c.Password, true); err != nil {
		return err
	}
	return checkCredentialField("database", c.Database, false)
}

// validateSMBCredential checks the smb login: a password or an NT hash, one of
// the two, and an optional domain, which the user name may carry instead.
func (c Claim) validateSMBCredential() *ClaimError {
	if err := checkCredentialField("domain", c.Domain, false); err != nil {
		return err
	}
	if domain, user, ok := splitSMBAccount(c.Username); ok {
		if domain == "" || user == "" || strings.ContainsAny(user, `\/`) {
			return claimErr(ReasonInvalidClaim, `username %q is not an account name: give the name alone and the domain in domain, or write DOMAIN\user`, c.Username)
		}
		if c.Domain != "" && !strings.EqualFold(c.Domain, domain) {
			return claimErr(ReasonInvalidClaim, "username names the domain %q and domain says %q; give the domain once", domain, c.Domain)
		}
	}
	if c.Password != "" && c.NTHash != "" {
		return claimErr(ReasonInvalidClaim, "smb takes either password or nt_hash, not both")
	}
	if c.NTHash != "" {
		if _, err := parseNTHash(c.NTHash); err != nil {
			return err
		}
		return nil
	}
	return checkCredentialField("password", c.Password, true)
}

// authDial opens one connection to the service under test.
type authDial func(ctx context.Context) (net.Conn, error)

// authenticator performs one login. ok says whether the service let the
// credential in; note is what the service said. err is set only when the step
// decides nothing: the exchange could not be completed, or the service answered
// with the state of the account (an *authAccountState).
type authenticator func(ctx context.Context, dial authDial, t authTarget, username, password string) (ok bool, note string, err error)

// authAccountState is the answer of a service that names the state of the
// account (locked out, disabled, expired) in place of judging the secret. The
// login was neither let in nor turned away for its secret. Read as a rejection
// it would refute a credential that may well be right: a lockout is answered
// whatever the secret is, and a directory says "disabled" or "expired" only to
// the right one.
type authAccountState struct {
	said string // what the service said, in a few words
}

func (e *authAccountState) Error() string {
	return "the service answered with the state of the account: " + e.said
}

var authenticators = map[string]authenticator{
	AuthServiceSSH:      sshLogin,
	AuthServiceFTP:      ftpLogin,
	AuthServicePostgres: postgresLogin,
	AuthServiceRedis:    redisLogin,
	AuthServiceLDAP:     ldapLogin,
	AuthServiceSMB:      smbLogin,
}

func (r *run) oracleAuth(ctx context.Context) Result {
	if r.claim.Service == AuthServiceHTTPBasic {
		return r.oracleBasicAuth(ctx)
	}
	if r.deps.Dial == nil {
		return r.unverifiable(ReasonAuthNoDialer, "this build cannot open a connection to a %s service", r.claim.Service)
	}
	host, port, cerr := parseAuthTarget(r.claim.Service, r.claim.Target)
	if cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	hashLogin := r.claim.Service == AuthServiceSMB && r.claim.NTHash != ""
	username, domain := r.claim.Username, r.claim.Domain
	if r.claim.Service == AuthServiceSMB {
		username, domain = smbAccount(username, domain)
	}
	t := authTarget{service: r.claim.Service, host: host, port: port, database: r.claim.Database, domain: domain, hashLogin: hashLogin}
	login := authenticators[t.service]

	// The secret the claim offers, and the label, name and control of the same
	// kind: a random NT hash is the control for a hash login, a random password
	// for every other.
	credential, credKind, secretWord, control := r.claim.Password, "password", "password", r.rng.nonce(20)
	if hashLogin {
		credential, credKind, secretWord, control = r.claim.NTHash, "nt_hash", "NT hash", r.rng.hexToken(16)
	}

	// The claimed credential, a made-up secret for the same account, then the
	// claimed credential again: the last step shows the control did not lock
	// the account or trip a ban that would also explain a first success.
	steps := []struct {
		role     string
		password string
		want     bool
	}{
		{"login", credential, true},
		{"control", control, false},
		{"login", credential, true},
	}
	for i, step := range steps {
		shown := "as claimed"
		if !step.want {
			shown = "random, generated for this run"
		}
		values := map[string]string{"username": username, credKind: shown}
		if domain != "" {
			values["domain"] = domain
		}
		trial := &Trial{Seq: len(r.trials) + 1, Role: step.role, URL: t.label(), Outcome: TrialInfo, Values: values}
		r.trials = append(r.trials, trial)
		if r.deps.GateAddr != nil {
			if err := r.deps.GateAddr(ctx, t.host, t.port); err != nil {
				trial.Outcome, trial.Note = TrialError, "not sent: "+err.Error()
				return r.unverifiable(ReasonOutOfScope, "the verifier did not connect: %v", err)
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, authAttemptTimeout)
		started := r.deps.Now()
		ok, note, err := login(attemptCtx, func(c context.Context) (net.Conn, error) { return r.deps.Dial(c, t.address()) }, t, username, step.password)
		cancel()
		trial.LatencyMS = r.deps.Now().Sub(started).Milliseconds()
		var state *authAccountState
		if errors.As(err, &state) {
			trial.Note = "no decision: " + clip(state.said, 200)
			if i == 0 {
				return r.unverifiable(ReasonAuthAccountState, "the %s service at %s opened no session for %q and answered with the state of the account (%s). The claimed credential is neither proven nor refuted",
					t.service, t.address(), r.claim.Username, clip(state.said, 160))
			}
			return r.unverifiable(ReasonAuthAccountState, "the %s service at %s accepted the claimed credential once and then answered with the state of the account (%s). The login with a wrong %s may have changed it; look at the account before another attempt",
				t.service, t.address(), clip(state.said, 160), secretWord)
		}
		if err != nil {
			trial.Outcome, trial.Note = TrialError, "no decision: "+clip(err.Error(), 200)
			if ctx.Err() != nil {
				return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
			}
			return r.unverifiable(ReasonTargetUnreachable, "step %d of %d: the %s service at %s did not complete a login exchange: %s", i+1, len(steps), t.service, t.address(), clip(err.Error(), 200))
		}
		trial.Note = "accepted"
		if !ok {
			trial.Note = "rejected"
		}
		if note != "" {
			trial.Note += ": " + clip(note, 160)
		}
		if ok == step.want {
			trial.Outcome = TrialPass
			if i == 0 {
				r.level = LevelEvidenceBound
			}
			continue
		}
		trial.Outcome = TrialFail
		if step.want {
			if i == 0 {
				return r.refuted(ReasonAuthRejected, "the %s service at %s rejected the claimed credential for %q%s", t.service, t.address(), r.claim.Username, noteSuffix(note))
			}
			return r.unverifiable(ReasonAuthRejected, "the %s service at %s accepted the claimed credential once and rejected it after one login with a wrong %s; the account may be locked or the address throttled", t.service, t.address(), secretWord)
		}
		return r.refuted(ReasonAuthAnyPassword,
			"the %s service at %s also accepted a random %s for %q%s, so the claimed %s proves nothing. If the service needs no authentication at all, report that instead", t.service, t.address(), secretWord, r.claim.Username, noteSuffix(note), secretWord)
	}
	out := r.proven(LevelReplayed, ReasonAuthAccepted, "the %s service at %s accepted the claimed credential for %q twice and rejected a random %s for the same account in between", t.service, t.address(), r.claim.Username, secretWord)
	out.Assumptions = []string{fmt.Sprintf("one login with a wrong %s was sent for %q; an account policy may count it", secretWord, r.claim.Username)}
	return out
}

func noteSuffix(note string) string {
	if note == "" {
		return ""
	}
	return " (" + clip(note, 160) + ")"
}

// oracleBasicAuth checks HTTP Basic credentials carried by a recorded request.
func (r *run) oracleBasicAuth(ctx context.Context) Result {
	_, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	username, _, ok := basicCredentials(base.Get("Authorization"))
	if !ok {
		return r.unverifiable(ReasonAuthNoBasic, "the recorded request carries no Authorization: Basic header; record the request that logs in with the credential and name it in proof_traffic_id")
	}
	r.level = LevelEvidenceBound
	wrong := base.withHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+r.rng.nonce(20))))
	steps := []struct {
		role string
		req  *Request
		want bool
	}{{"login", base, true}, {"control", wrong, false}, {"login", base, true}}
	for i, step := range steps {
		shown := "as recorded"
		if !step.want {
			shown = "random, generated for this run"
		}
		resp, trial, err := r.send(ctx, step.role, step.req, map[string]string{"username": username, "password": shown})
		if err != nil {
			return r.stopped(ctx, err)
		}
		accepted := resp.Status != http.StatusUnauthorized
		trial.Note = fmt.Sprintf("HTTP %d", resp.Status)
		if accepted == step.want {
			trial.Outcome = TrialPass
			continue
		}
		trial.Outcome = TrialFail
		if step.want {
			if i == 0 {
				return r.refuted(ReasonAuthRejected, "the endpoint answered HTTP 401 to the recorded credential for %q", username)
			}
			return r.unverifiable(ReasonAuthRejected, "the endpoint accepted the recorded credential once and answered HTTP 401 after one request with a wrong password; the account may be locked")
		}
		return r.refuted(ReasonAuthAnyPassword, "the endpoint answered HTTP %d to a random password for %q, so it does not check the password. If the page needs no authentication at all, report that instead", resp.Status, username)
	}
	out := r.proven(LevelReplayed, ReasonAuthAccepted, "the endpoint accepted the recorded Basic credential for %q twice and answered HTTP 401 to a random password for the same account in between", username)
	out.Assumptions = []string{fmt.Sprintf("one request with a wrong password was sent for %q; an account policy may count it", username)}
	return out
}

// basicCredentials decodes an Authorization: Basic header value.
func basicCredentials(header string) (username, password string, ok bool) {
	scheme, encoded, found := strings.Cut(strings.TrimSpace(header), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", "", false
	}
	username, password, ok = strings.Cut(string(raw), ":")
	return username, password, ok && username != ""
}

// withHeader returns a copy whose header name has the given value.
func (r *Request) withHeader(name, value string) *Request {
	out := r.Clone()
	out.Header = out.Header[:0]
	set := false
	for _, h := range r.Header {
		if strings.EqualFold(h.Name, name) {
			if !set {
				out.Header = append(out.Header, HeaderField{Name: h.Name, Value: value})
				set = true
			}
			continue
		}
		out.Header = append(out.Header, h)
	}
	if !set {
		out.Header = append(out.Header, HeaderField{Name: name, Value: value})
	}
	return out
}

func sshLogin(ctx context.Context, dial authDial, t authTarget, username, password string) (bool, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	cfg := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			// Some servers offer only keyboard-interactive and ask for the
			// password through it.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = password
				}
				return answers, nil
			}),
		},
		// The host key says which machine answered, not whether the password is
		// right; the target of a test rarely has a key anyone could check.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // see above
		Timeout:         authAttemptTimeout,
	}
	client, chans, reqs, err := ssh.NewClientConn(conn, t.address(), cfg)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return false, "", nil
		}
		return false, "", err
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			_ = ch.Reject(ssh.Prohibited, "")
		}
	}()
	_ = client.Close()
	return true, "", nil
}

// ftpReply reads one reply, which may span several lines, and returns its code
// and last line.
func ftpReply(br *bufio.Reader) (int, string, error) {
	for lines := 0; lines < 64; lines++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) >= 4 && line[3] == ' ' {
			if code, cerr := strconv.Atoi(line[:3]); cerr == nil {
				return code, line, nil
			}
		}
		if len(line) > 512 {
			break
		}
	}
	return 0, "", errors.New("the service did not answer like an FTP server")
}

func ftpLogin(ctx context.Context, dial authDial, _ authTarget, username, password string) (bool, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	br := bufio.NewReaderSize(conn, 4096)
	code, line, err := ftpReply(br)
	if err != nil {
		return false, "", err
	}
	if code != 220 {
		return false, "", fmt.Errorf("unexpected greeting: %s", clip(line, 120))
	}
	if _, err = fmt.Fprintf(conn, "USER %s\r\n", username); err != nil {
		return false, "", err
	}
	if code, line, err = ftpReply(br); err != nil {
		return false, "", err
	}
	switch {
	case code == 230:
		// Logged in on the name alone: every password "works".
		return true, "no password asked", nil
	case code == 331 || code == 332:
	case code == 530 || code == 532:
		return false, line, nil
	default:
		return false, "", fmt.Errorf("unexpected reply to USER: %s", clip(line, 120))
	}
	if _, err = fmt.Fprintf(conn, "PASS %s\r\n", password); err != nil {
		return false, "", err
	}
	if code, line, err = ftpReply(br); err != nil {
		return false, "", err
	}
	_, _ = fmt.Fprint(conn, "QUIT\r\n")
	switch {
	case code == 230 || code == 202:
		return true, "", nil
	case code == 530 || code == 532 || code == 430:
		return false, line, nil
	}
	return false, "", fmt.Errorf("unexpected reply to PASS: %s", clip(line, 120))
}

func redisLogin(ctx context.Context, dial authDial, _ authTarget, username, password string) (bool, string, error) {
	conn, err := dial(ctx)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	args := []string{"AUTH"}
	if username != "" {
		args = append(args, username)
	}
	args = append(args, password)
	var cmd strings.Builder
	fmt.Fprintf(&cmd, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&cmd, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err = conn.Write([]byte(cmd.String())); err != nil {
		return false, "", err
	}
	line, err := bufio.NewReaderSize(conn, 1024).ReadString('\n')
	if err != nil {
		return false, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	upper := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(line, "+OK"):
		return true, "", nil
	case strings.HasPrefix(upper, "-WRONGPASS"), strings.Contains(upper, "INVALID PASSWORD"), strings.Contains(upper, "INVALID USERNAME-PASSWORD"):
		return false, strings.TrimPrefix(line, "-"), nil
	case strings.Contains(upper, "NO PASSWORD IS SET"), strings.Contains(upper, "WITHOUT ANY PASSWORD CONFIGURED"):
		return false, "the server has no password configured: " + strings.TrimPrefix(line, "-"), nil
	}
	return false, "", fmt.Errorf("unexpected reply to AUTH: %s", clip(line, 120))
}

func postgresLogin(ctx context.Context, dial authDial, t authTarget, username, password string) (bool, string, error) {
	ok, note, needTLS, err := postgresAttempt(ctx, dial, t, username, password, false)
	if needTLS {
		ok, note, _, err = postgresAttempt(ctx, dial, t, username, password, true)
	}
	return ok, note, err
}

func postgresAttempt(ctx context.Context, dial authDial, t authTarget, username, password string, useTLS bool) (ok bool, note string, needTLS bool, err error) {
	database := t.database
	if database == "" {
		database = "postgres"
	}
	// Every setting the library would otherwise take from the environment of
	// this process is given here or cleared below: nothing of the platform's
	// own database configuration may reach the target.
	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(username, password),
		Host:     t.address(),
		Path:     "/" + database,
		RawQuery: url.Values{"sslmode": {"disable"}, "connect_timeout": {"15"}, "target_session_attrs": {"any"}}.Encode(),
	}
	cfg, err := pgconn.ParseConfig(dsn.String())
	if err != nil {
		return false, "", false, fmt.Errorf("the connection settings could not be built: %w", err)
	}
	cfg.DialFunc = func(c context.Context, _, _ string) (net.Conn, error) { return dial(c) }
	cfg.LookupFunc = func(context.Context, string) ([]string, error) { return []string{t.host}, nil }
	cfg.RuntimeParams = map[string]string{}
	cfg.Fallbacks = nil
	cfg.ValidateConnect = nil
	cfg.AfterConnect = nil
	cfg.KerberosSrvName, cfg.KerberosSpn = "", ""
	cfg.TLSConfig = nil
	if useTLS {
		cfg.TLSConfig = &tls.Config{InsecureSkipVerify: true, ServerName: t.host} //nolint:gosec // a target under test rarely has a certificate anyone could check
	}
	conn, err := pgconn.ConnectConfig(ctx, cfg)
	if err == nil {
		_ = conn.Close(ctx)
		return true, "", false, nil
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false, "", false, err
	}
	switch pgErr.Code {
	case "28P01": // invalid_password
		return false, pgErr.Message, false, nil
	case "28000": // invalid_authorization_specification
		if strings.Contains(pgErr.Message, "pg_hba.conf") {
			// An access rule turned the connection away before any password was
			// looked at. Without encryption is the one case worth a second try.
			if !useTLS && strings.Contains(pgErr.Message, "no encryption") {
				return false, "", true, nil
			}
			return false, "", false, fmt.Errorf("the server's access rules refused the connection: %s", pgErr.Message)
		}
		return false, pgErr.Message, false, nil
	case "3D000": // invalid_catalog_name: raised after authentication succeeded
		return true, "authenticated; database " + database + " does not exist", false, nil
	}
	return false, "", false, fmt.Errorf("the server answered %s: %s", pgErr.Code, pgErr.Message)
}
