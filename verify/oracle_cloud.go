package verify

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cloud_api_assert: a recovered cloud credential is real when the provider's own
// identity endpoint authenticates it and turns away a minted secret for the same
// principal. The second half is what makes it proof: a mock, a honeypot or a
// replaying proxy that answers any request would pass the first half with any
// secret at all, so it is reported as that and not as a live credential.
//
// The agent never names a host. It picks a provider, and the oracle maps that to
// one fixed, built-in endpoint, so a claim can never steer the verifier at an
// address of the agent's choosing. The call reaches the provider through the
// operator's egress and only when the operator has turned cloud checks on. A
// redirect is never followed: the secret goes to the built-in endpoint or
// nowhere.

// Providers cloud_api_assert can speak to.
const (
	CloudAWS   = "aws"
	CloudAzure = "azure"
	CloudGCP   = "gcp"
)

const (
	ReasonCloudAccepted       = "cloud_credential_accepted"
	ReasonCloudRejected       = "cloud_credential_rejected"
	ReasonCloudAnySecret      = "accepts_any_secret"
	ReasonCloudWrongPrincipal = "principal_mismatch"
	ReasonCloudNoEgress       = "cloud_check_unavailable"
	ReasonCloudNotEnabled     = "cloud_check_not_enabled"
	// The provider answered, but not about the secret: a request signed at the
	// wrong time, a tenant it does not know, a policy that stops the sign-in.
	ReasonCloudNoDecision = "cloud_no_decision"
	// The credential names a partition whose endpoint this oracle does not ask.
	ReasonCloudPartition = "cloud_partition_not_supported"

	cloudAttemptTimeout     = 15 * time.Second
	maxCloudCredentialBytes = 8 << 10 // a service-account PEM fits with room to spare
	cloudBodyCap            = 1 << 20

	awsRegion  = "us-east-1" // the global STS endpoint signs for us-east-1
	awsService = "sts"
	gcpScope   = "https://www.googleapis.com/auth/userinfo.email"
	azureScope = "https://management.azure.com/.default"
)

// defaultCloudEndpoints is the fixed origin of each provider's identity service.
// The agent cannot change these; CloudEndpoints overrides them only for a test.
var defaultCloudEndpoints = map[string]string{
	CloudAWS:   "https://sts.amazonaws.com",
	CloudAzure: "https://login.microsoftonline.com",
	CloudGCP:   "https://oauth2.googleapis.com",
}

// CloudProviders returns the providers cloud_api_assert supports, sorted.
func CloudProviders() []string { return []string{CloudAWS, CloudAzure, CloudGCP} }

type awsCred struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	// Region is optional and is read only to tell the partition of the key.
	// The request always goes to the global endpoint of the commercial one.
	Region string `json:"region,omitempty"`
}

// cloudIdentity is who the provider said a credential is. names holds the
// identifiers the provider itself confirmed, and a claimed principal is
// compared with those only; shown is the line a person reads.
type cloudIdentity struct {
	shown string
	names []string
}

// cloudUndecided is an answer of the provider that says nothing about the
// secret. It is kept apart from a connection that failed, so that the verdict
// does not call an endpoint unreachable that answered.
type cloudUndecided struct{ msg string }

func (e *cloudUndecided) Error() string { return e.msg }

func undecided(format string, args ...any) error {
	return &cloudUndecided{msg: fmt.Sprintf(format, args...)}
}

type azureCred struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// gcpCred holds the fields this oracle reads from a service-account key. Other
// fields of the file (project_id, auth_uri, the token_uri above all) are left
// unread: the token endpoint is fixed, never taken from the credential.
type gcpCred struct {
	Type         string `json:"type"`
	ClientEmail  string `json:"client_email"`
	ClientID     string `json:"client_id"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
}

func (c Claim) validateCloud() *ClaimError {
	if err := c.direct(); err != nil {
		return err
	}
	if err := c.foreignFields(); err != nil {
		return err
	}
	if c.Provider == "" {
		return claimErr(ReasonInvalidClaim, "provider is required: one of %s", strings.Join(CloudProviders(), ", "))
	}
	switch c.Provider {
	case CloudAWS, CloudAzure, CloudGCP:
	default:
		return claimErr(ReasonInvalidClaim, "provider must be one of: %s", strings.Join(CloudProviders(), ", "))
	}
	if len(c.Credential) == 0 {
		return claimErr(ReasonInvalidClaim, "credential is required: the recovered secret material as a JSON object")
	}
	if len(c.Credential) > maxCloudCredentialBytes {
		return claimErr(ReasonInvalidClaim, "credential is longer than %d bytes", maxCloudCredentialBytes)
	}
	if len(c.Principal) > maxCredentialBytes {
		return claimErr(ReasonInvalidClaim, "principal is longer than %d bytes", maxCredentialBytes)
	}
	switch c.Provider {
	case CloudAWS:
		var a awsCred
		if err := json.Unmarshal(c.Credential, &a); err != nil {
			return claimErr(ReasonInvalidClaim, "credential for aws is not a JSON object: %v", err)
		}
		if a.AccessKeyID == "" || a.SecretAccessKey == "" {
			return claimErr(ReasonInvalidClaim, "credential for aws needs access_key_id and secret_access_key (session_token optional)")
		}
	case CloudAzure:
		var a azureCred
		if err := json.Unmarshal(c.Credential, &a); err != nil {
			return claimErr(ReasonInvalidClaim, "credential for azure is not a JSON object: %v", err)
		}
		if a.TenantID == "" || a.ClientID == "" || a.ClientSecret == "" {
			return claimErr(ReasonInvalidClaim, "credential for azure needs tenant_id, client_id and client_secret")
		}
	case CloudGCP:
		var g gcpCred
		if err := json.Unmarshal(c.Credential, &g); err != nil {
			return claimErr(ReasonInvalidClaim, "credential for gcp is not a service-account key JSON object: %v", err)
		}
		if g.ClientEmail == "" || g.PrivateKey == "" {
			return claimErr(ReasonInvalidClaim, "credential for gcp needs the service-account key fields client_email and private_key")
		}
		if _, err := parseRSAKey(g.PrivateKey); err != nil {
			return claimErr(ReasonInvalidClaim, "credential for gcp: private_key is not an RSA key: %v", err)
		}
	}
	return nil
}

func (r *run) oracleCloud(ctx context.Context) Result {
	if !r.deps.AllowCloud {
		return r.unverifiable(ReasonCloudNotEnabled,
			"cloud credential checks are off on this installation. An operator turns them on in the settings to let the verifier reach the provider's endpoint with the recovered credential; until then the finding stays unverified for operator review, and sending the claim again changes nothing")
	}
	if r.claim.Provider == CloudAWS {
		var c awsCred
		_ = json.Unmarshal(r.claim.Credential, &c)
		if partition := awsOtherPartition(c.Region); partition != "" {
			return r.unverifiable(ReasonCloudPartition,
				"the credential names region %s, which is in %s. This oracle asks only the commercial partition (sts.amazonaws.com), where a key of another partition is unknown, so nothing was sent", clip(strings.TrimSpace(c.Region), 40), partition)
		}
	}
	if r.deps.DialCloud == nil {
		return r.unverifiable(ReasonCloudNoEgress, "this build has no egress to reach a cloud provider endpoint, so %s cannot be checked here", r.claim.Provider)
	}
	base := strings.TrimRight(r.deps.CloudEndpoints[r.claim.Provider], "/")
	if base == "" {
		return r.unverifiable(ReasonCloudNoEgress, "no endpoint is configured for provider %s", r.claim.Provider)
	}
	host, gateHost, gatePort := base, "", 443
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		host, gateHost = u.Host, u.Hostname()
		if u.Scheme == "http" {
			gatePort = 80
		}
		if n, perr := strconv.Atoi(u.Port()); perr == nil {
			gatePort = n
		}
	}
	transport := &http.Transport{
		Proxy:       nil,
		DialContext: func(c context.Context, _, addr string) (net.Conn, error) { return r.deps.DialCloud(c, addr) },
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		// The secret is for the built-in endpoint alone. A redirect would carry
		// the form, the assertion or the session token to wherever it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	label := r.claim.Provider + " (" + host + ")"

	// The claimed credential, a minted secret for the same principal, then the
	// claimed credential again: the last step shows the minted one did not lock
	// or throttle the principal in a way that would also explain a first success.
	steps := []struct {
		role    string
		control bool
		want    bool
	}{
		{"login", false, true},
		{"control", true, false},
		{"login", false, true},
	}
	var identity cloudIdentity
	for i, step := range steps {
		shown := "as recovered"
		if step.control {
			shown = "minted, generated for this run"
		}
		trial := &Trial{Seq: len(r.trials) + 1, Role: step.role, URL: label, Outcome: TrialInfo, Values: map[string]string{"provider": r.claim.Provider, "secret": shown}}
		r.trials = append(r.trials, trial)
		// The endpoint is not what the task tests, so the caller's gate asks no
		// allow list; it does ask whether the task may still send and whether
		// the operator blocked the host.
		if r.deps.GateAddr != nil && gateHost != "" {
			if err := r.deps.GateAddr(ctx, gateHost, gatePort); err != nil {
				trial.Outcome, trial.Note = TrialError, "not sent: "+err.Error()
				return r.unverifiable(ReasonOutOfScope, "the verifier did not connect: %v", err)
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, cloudAttemptTimeout)
		started := r.deps.Now()
		accepted, who, note, err := r.cloudAttempt(attemptCtx, client, base, step.control)
		cancel()
		trial.LatencyMS = r.deps.Now().Sub(started).Milliseconds()
		if err != nil {
			trial.Outcome, trial.Note = TrialError, "no decision: "+clip(err.Error(), 200)
			if ctx.Err() != nil {
				return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
			}
			var answered *cloudUndecided
			if errors.As(err, &answered) {
				return r.unverifiable(ReasonCloudNoDecision, "step %d of %d: the %s endpoint answered, but not with a decision about the secret: %s", i+1, len(steps), r.claim.Provider, clip(err.Error(), 240))
			}
			return r.unverifiable(ReasonTargetUnreachable, "step %d of %d: the %s endpoint could not be asked: %s", i+1, len(steps), r.claim.Provider, clip(err.Error(), 200))
		}
		trial.Note = "accepted"
		if !accepted {
			trial.Note = "rejected"
		}
		if note != "" {
			trial.Note += ": " + clip(note, 160)
		}
		if i == 0 {
			identity = who
		}
		if accepted == step.want {
			trial.Outcome = TrialPass
			if i == 0 {
				r.level = LevelEvidenceBound
			}
			continue
		}
		trial.Outcome = TrialFail
		if step.want {
			if i == 0 {
				return r.refuted(ReasonCloudRejected, "the %s identity endpoint turned away the recovered credential%s", r.claim.Provider, noteSuffix(note))
			}
			return r.unverifiable(ReasonCloudRejected, "the %s endpoint accepted the recovered credential once and turned it away after one request with a minted secret; the principal may be rate limited or the key disabled", r.claim.Provider)
		}
		return r.refuted(ReasonCloudAnySecret,
			"the %s endpoint also authenticated a minted secret for the same principal%s, so the recovered one proves nothing. It may be a mock, a proxy that replays answers, or an endpoint that checks nothing", r.claim.Provider, noteSuffix(note))
	}

	if !principalMatches(r.claim.Principal, identity.names) {
		return r.refuted(ReasonCloudWrongPrincipal,
			"the recovered credential is live, but it authenticates as %q, not the claimed %q", clip(identity.shown, 200), clip(r.claim.Principal, 160))
	}
	who := identity.shown
	if who == "" {
		who = "the principal it belongs to"
	}
	out := r.proven(LevelReplayed, ReasonCloudAccepted, "the %s identity endpoint authenticated the recovered credential as %s twice and turned away a minted secret for the same principal in between", r.claim.Provider, clip(who, 200))
	out.Assumptions = []string{"one request with a minted secret was sent; a provider policy that counts failed authentications may record it"}
	return out
}

// cloudAttempt makes one authenticated call. accepted says whether the provider
// authenticated the credential; identity is the principal it reported (read only
// on an accepted call); note is what the provider said. err is set only when the
// call decided nothing: a *cloudUndecided when the provider answered without
// saying anything about the secret, any other error when it could not be asked.
func (r *run) cloudAttempt(ctx context.Context, client *http.Client, base string, control bool) (accepted bool, identity cloudIdentity, note string, err error) {
	switch r.claim.Provider {
	case CloudAWS:
		var c awsCred
		_ = json.Unmarshal(r.claim.Credential, &c)
		if control {
			c.SecretAccessKey = r.rng.hexToken(20)
		}
		return r.awsIdentity(ctx, client, base, c)
	case CloudAzure:
		var c azureCred
		_ = json.Unmarshal(r.claim.Credential, &c)
		if control {
			c.ClientSecret = r.rng.nonce(40)
		}
		return r.azureToken(ctx, client, base, c)
	case CloudGCP:
		var c gcpCred
		_ = json.Unmarshal(r.claim.Credential, &c)
		return r.gcpToken(ctx, client, base, c, control)
	}
	return false, cloudIdentity{}, "", fmt.Errorf("unknown provider %q", r.claim.Provider)
}

// ---- AWS: STS GetCallerIdentity, signed with Signature V4 ----

func (r *run) awsIdentity(ctx context.Context, client *http.Client, base string, c awsCred) (bool, cloudIdentity, string, error) {
	var none cloudIdentity
	query := "Action=GetCallerIdentity&Version=2011-06-15"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/?"+query, nil)
	if err != nil {
		return false, none, "", err
	}
	awsSigV4(req, c.AccessKeyID, c.SecretAccessKey, c.SessionToken, r.deps.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return false, none, "", err
	}
	body := readCloudBody(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		var res struct {
			Arn     string `xml:"GetCallerIdentityResult>Arn"`
			Account string `xml:"GetCallerIdentityResult>Account"`
			UserID  string `xml:"GetCallerIdentityResult>UserId"`
		}
		if xml.Unmarshal(body, &res) != nil || res.Arn == "" {
			return false, none, "", undecided("the endpoint answered HTTP 200 but not a GetCallerIdentity result")
		}
		who := cloudIdentity{shown: res.Arn, names: []string{res.Arn, res.Account, res.UserID}}
		if res.Account != "" || res.UserID != "" {
			who.shown += " (account " + res.Account + " user " + res.UserID + ")"
		}
		return true, who, "", nil
	case http.StatusForbidden, http.StatusUnauthorized, http.StatusBadRequest:
		var e struct {
			Code    string `xml:"Error>Code"`
			Message string `xml:"Error>Message"`
		}
		_ = xml.Unmarshal(body, &e)
		// A request signed at the wrong time is turned away whatever the secret
		// is, under the code a wrong secret gets. That is this host's clock and
		// says nothing about the key.
		if e.Code == "RequestExpired" || awsClockComplaint(e.Message) {
			return false, none, "", undecided("STS says the request was signed at the wrong time (%s: %s). Check the clock of the host that runs the verifier", e.Code, clip(e.Message, 120))
		}
		switch e.Code {
		case "InvalidClientTokenId":
			return false, none, "InvalidClientTokenId: the key id is unknown in the commercial partition; a key of GovCloud or of the China partition is not checked here", nil
		case "SignatureDoesNotMatch", "IncompleteSignature", "ExpiredToken", "InvalidSignatureException":
			return false, none, e.Code, nil
		}
		// AccessDenied and every other code come after the signature was
		// checked or have nothing to do with it: no verdict on the secret.
		if e.Code != "" {
			return false, none, "", undecided("STS answered %s: %s", e.Code, clip(e.Message, 160))
		}
		return false, none, "", undecided("STS answered HTTP %d", resp.StatusCode)
	}
	return false, none, "", undecided("STS answered HTTP %d", resp.StatusCode)
}

// awsClockComplaint reports whether STS turned a request away for the time in
// its signature.
func awsClockComplaint(message string) bool {
	m := strings.ToLower(message)
	return strings.Contains(m, "signature expired") || strings.Contains(m, "signature not yet current")
}

// awsOtherPartition names the partition a region belongs to when it is not the
// commercial one, and returns "" for a commercial region and for no region.
func awsOtherPartition(region string) string {
	region = strings.ToLower(strings.TrimSpace(region))
	switch {
	case strings.HasPrefix(region, "us-gov-"):
		return "the AWS GovCloud (US) partition"
	case strings.HasPrefix(region, "cn-"):
		return "the AWS China partition"
	case strings.Contains(region, "-iso"):
		return "an isolated AWS partition"
	}
	return ""
}

// awsSigV4 signs req for the STS service with AWS Signature Version 4. The body
// is empty, so its hash is the well-known SHA-256 of "".
func awsSigV4(req *http.Request, accessKeyID, secret, sessionToken string, now time.Time) {
	const emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	host := req.URL.Host

	headers := [][2]string{{"host", host}, {"x-amz-date", amzDate}}
	if sessionToken != "" {
		headers = append(headers, [2]string{"x-amz-security-token", sessionToken})
	}
	sort.Slice(headers, func(i, j int) bool { return headers[i][0] < headers[j][0] })
	var canonHeaders, signedHeaders strings.Builder
	for i, h := range headers {
		canonHeaders.WriteString(h[0] + ":" + h[1] + "\n")
		if i > 0 {
			signedHeaders.WriteByte(';')
		}
		signedHeaders.WriteString(h[0])
	}
	canonicalRequest := strings.Join([]string{
		req.Method, req.URL.EscapedPath(), req.URL.RawQuery, canonHeaders.String(), signedHeaders.String(), emptyPayloadHash,
	}, "\n")
	scope := dateStamp + "/" + awsRegion + "/" + awsService + "/aws4_request"
	stringToSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, hexSHA256([]byte(canonicalRequest))}, "\n")
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, awsRegion)
	kService := hmacSHA256(kRegion, awsService)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders.String()+", Signature="+signature)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ---- Azure: OAuth2 client-credentials at the AAD token endpoint ----

func (r *run) azureToken(ctx context.Context, client *http.Client, base string, c azureCred) (bool, cloudIdentity, string, error) {
	var none cloudIdentity
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {c.ClientID},
		"client_secret": {c.ClientSecret},
		"scope":         {azureScope},
	}
	endpoint := base + "/" + url.PathEscape(c.TenantID) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, none, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false, none, "", err
	}
	body := readCloudBody(resp)
	var out struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode == http.StatusOK && out.AccessToken != "" {
		// The token was issued to the client id of the request, so that id is
		// confirmed by the issuance. The token names the same application as
		// appid or azp, and its service principal as oid.
		who := cloudIdentity{names: []string{c.ClientID}}
		app, object := c.ClientID, ""
		if claims := jwtClaims(out.AccessToken); claims != nil {
			for _, k := range []string{"appid", "azp"} {
				if v, _ := claims[k].(string); v != "" {
					who.names = append(who.names, v)
					app = v
				}
			}
			if v, _ := claims["oid"].(string); v != "" {
				who.names = append(who.names, v)
				object = v
			}
		}
		who.shown = "application " + app
		if object != "" {
			who.shown += " (object id " + object + ")"
		}
		return true, who, "", nil
	}
	switch out.Error {
	case "invalid_client", "unauthorized_client":
		return false, none, firstLine(out.ErrorDescription), nil
	case "":
		return false, none, "", undecided("Azure AD answered HTTP %d without an error code", resp.StatusCode)
	}
	// An unknown tenant, a policy that blocks the sign-in, a request it could
	// not read: none of them says whether the secret is right.
	return false, none, "", undecided("Azure AD answered %s: %s", out.Error, clip(firstLine(out.ErrorDescription), 160))
}

// ---- GCP: a signed JWT exchanged at the OAuth2 token endpoint ----

func (r *run) gcpToken(ctx context.Context, client *http.Client, base string, c gcpCred, control bool) (bool, cloudIdentity, string, error) {
	var none cloudIdentity
	aud := base + "/token"
	assertion, err := gcpAssertion(c, aud, r.deps.Now().UTC(), control)
	if err != nil {
		return false, none, "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, aud, strings.NewReader(form.Encode()))
	if err != nil {
		return false, none, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false, none, "", err
	}
	body := readCloudBody(resp)
	var out struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &out)
	if resp.StatusCode == http.StatusOK && out.AccessToken != "" {
		// Google issues the token only when the key validly signs for the
		// service account named in iss, so issuance binds the key to the email.
		// The client_id of the key file is never shown to Google and is
		// therefore neither a confirmed name nor part of what is reported.
		return true, cloudIdentity{shown: c.ClientEmail, names: []string{c.ClientEmail}}, "", nil
	}
	switch out.Error {
	case "invalid_grant", "invalid_client", "unauthorized_client":
		// An assertion whose iat and exp are outside the window Google allows
		// is turned away whatever key signed it: this host's clock again.
		if gcpClockComplaint(out.ErrorDescription) {
			return false, none, "", undecided("the Google token endpoint says the assertion was made at the wrong time (%s). Check the clock of the host that runs the verifier", clip(firstLine(out.ErrorDescription), 160))
		}
		return false, none, firstLine(out.ErrorDescription), nil
	case "":
		return false, none, "", undecided("the Google token endpoint answered HTTP %d without an error code", resp.StatusCode)
	}
	return false, none, "", undecided("the Google token endpoint answered %s: %s", out.Error, clip(firstLine(out.ErrorDescription), 160))
}

// gcpClockComplaint reports whether Google turned an assertion away for its
// iat and exp values.
func gcpClockComplaint(description string) bool {
	d := strings.ToLower(description)
	return strings.Contains(d, "timeframe") || strings.Contains(d, "short-lived token") || strings.Contains(d, "iat and exp")
}

// gcpAssertion builds and signs the service-account JWT. When control is set the
// signature is corrupted so the provider must reject it: a valid header and body
// with a signature the service account's key did not produce.
func gcpAssertion(c gcpCred, aud string, now time.Time, control bool) (string, error) {
	key, err := parseRSAKey(c.PrivateKey)
	if err != nil {
		return "", err
	}
	header := map[string]string{"alg": "RS256", "typ": "JWT"}
	if c.PrivateKeyID != "" {
		header["kid"] = c.PrivateKeyID
	}
	claims := map[string]any{
		"iss":   c.ClientEmail,
		"scope": gcpScope,
		"aud":   aud,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	signingInput := b64url(hb) + "." + b64url(cb)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	if control && len(sig) > 0 {
		sig[len(sig)-1] ^= 0xff
	}
	return signingInput + "." + b64url(sig), nil
}

func parseRSAKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("the PEM key is not RSA")
		}
		return rsaKey, nil
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// ---- shared helpers ----

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwtClaims decodes the claims segment of a JWT without verifying it. The token
// came straight from the provider over the authenticated call, so its contents
// are read only to name the principal, never trusted as a decision.
func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(raw, &claims) != nil {
		return nil
	}
	return claims
}

// principalMatches reports whether a claimed principal is one of the names the
// provider confirmed. An empty claim matches anything: the caller asserted
// none. For an ARN the name after its last slash counts as well, so "deploy"
// matches arn:aws:iam::123456789012:user/deploy.
func principalMatches(claimed string, names []string) bool {
	claimed = strings.TrimSpace(claimed)
	if claimed == "" {
		return true
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		if strings.EqualFold(claimed, name) {
			return true
		}
		if strings.HasPrefix(strings.ToLower(name), "arn:") {
			if i := strings.LastIndexByte(name, '/'); i >= 0 && strings.EqualFold(claimed, name[i+1:]) {
				return true
			}
		}
	}
	return false
}

func readCloudBody(resp *http.Response) []byte {
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, cloudBodyCap))
	return body
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}
