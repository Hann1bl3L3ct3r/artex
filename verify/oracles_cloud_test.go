package verify

import (
	"context"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- cloud_api_assert ----

func cloudDeps(endpoints map[string]string) Deps {
	f := newFixture()
	f.deps.AllowCloud = true
	f.deps.DialCloud = tcpDial
	f.deps.CloudEndpoints = endpoints
	return f.deps
}

func cloudClaim(provider string, cred any, principal string) Claim {
	b, _ := json.Marshal(cred)
	return Claim{Class: "exposed_cloud_credentials", Oracle: OracleCloudAPIAssert, Provider: provider, Credential: b, Principal: principal}
}

// stsServer answers GetCallerIdentity for one access key. Unless acceptAny, it
// recomputes the Signature V4 of the request with the known secret and turns
// away anything that does not match, so only the real secret is accepted.
func stsServer(t *testing.T, akid, secret, arn, account, userID string, acceptAny bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := acceptAny
		if !ok {
			if ts, err := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date")); err == nil {
				ref, _ := http.NewRequest(http.MethodGet, "http://"+r.Host+r.URL.RequestURI(), nil)
				awsSigV4(ref, akid, secret, "", ts)
				got := r.Header.Get("Authorization")
				ok = got != "" && got == ref.Header.Get("Authorization")
			}
		}
		if ok {
			w.Header().Set("Content-Type", "text/xml")
			fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>%s</Arn><Account>%s</Account><UserId>%s</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`, arn, account, userID)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>the signature did not match</Message></Error></ErrorResponse>`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func azureServer(t *testing.T, tenant, clientID, secret, appID string, acceptAny bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := acceptAny || (r.FormValue("client_id") == clientID && r.FormValue("client_secret") == secret && strings.Contains(r.URL.Path, tenant))
		if ok {
			payload := b64url([]byte(`{"appid":"` + appID + `","tid":"` + tenant + `"}`))
			token := b64url([]byte(`{"alg":"none"}`)) + "." + payload + "." + b64url([]byte("sig"))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3599}`, token)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// gcpServer answers the JWT-bearer exchange. Unless acceptAny, it verifies the
// assertion's RS256 signature against the service account's public key and that
// iss names the account, so only a correctly signed assertion is accepted.
func gcpServer(t *testing.T, email string, pub *rsa.PublicKey, acceptAny bool) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		ok := acceptAny
		if !ok {
			if parts := strings.Split(r.FormValue("assertion"), "."); len(parts) == 3 {
				sig, serr := base64.RawURLEncoding.DecodeString(parts[2])
				digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
				if serr == nil && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil {
					if claims, cerr := base64.RawURLEncoding.DecodeString(parts[1]); cerr == nil {
						var c struct {
							Iss string `json:"iss"`
						}
						_ = json.Unmarshal(claims, &c)
						ok = c.Iss == email
					}
				}
			}
		}
		if ok {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"ya29.stand-in","token_type":"Bearer","expires_in":3599}`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func testServiceAccount(t *testing.T) (map[string]string, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(crand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return map[string]string{
		"type":           "service_account",
		"client_email":   "svc@proj.iam.gserviceaccount.com",
		"client_id":      "104567890123456789012",
		"private_key":    keyPEM,
		"private_key_id": "kid-1",
		// A token_uri the oracle must ignore in favour of the fixed endpoint.
		"token_uri": "https://attacker.example/token",
	}, &priv.PublicKey
}

func TestCloudAWSProven(t *testing.T) {
	base := stsServer(t, "AKIAEXAMPLE", "wJalrSecret", "arn:aws:iam::123456789012:user/deploy", "123456789012", "AIDAEXAMPLEID", false)
	cred := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "wJalrSecret"}
	deps := cloudDeps(map[string]string{CloudAWS: base})

	got := Run(context.Background(), cloudClaim(CloudAWS, cred, ""), deps)
	expect(t, got, Proven, ReasonCloudAccepted)
	if got.Level != LevelReplayed {
		t.Fatalf("level %d, want %d", got.Level, LevelReplayed)
	}
	if !strings.Contains(got.Detail, "user/deploy") {
		t.Fatalf("detail does not name the principal: %s", got.Detail)
	}
	// A principal the provider confirms.
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, "arn:aws:iam::123456789012:user/deploy"), deps), Proven, ReasonCloudAccepted)
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, "123456789012"), deps), Proven, ReasonCloudAccepted)
	// One the provider contradicts.
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, "arn:aws:iam::999999999999:user/root"), deps), Refuted, ReasonCloudWrongPrincipal)
}

func TestCloudAWSRejectedAndAcceptsAny(t *testing.T) {
	// A wrong secret is turned away: the credential is refuted, not proven.
	base := stsServer(t, "AKIAEXAMPLE", "rightSecret", "arn:aws:iam::1:user/a", "1", "AIDA1", false)
	cred := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "WRONGsecret"}
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, ""), cloudDeps(map[string]string{CloudAWS: base})), Refuted, ReasonCloudRejected)

	// A stand-in that authenticates anything cannot prove a credential.
	any := stsServer(t, "", "", "arn:aws:iam::1:user/a", "1", "AIDA1", true)
	good := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "rightSecret"}
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, good, ""), cloudDeps(map[string]string{CloudAWS: any})), Refuted, ReasonCloudAnySecret)
}

func TestCloudAzureProven(t *testing.T) {
	base := azureServer(t, "tenant-1", "client-1", "s3cr3t", "app-1", false)
	cred := map[string]string{"tenant_id": "tenant-1", "client_id": "client-1", "client_secret": "s3cr3t"}
	deps := cloudDeps(map[string]string{CloudAzure: base})

	expect(t, Run(context.Background(), cloudClaim(CloudAzure, cred, ""), deps), Proven, ReasonCloudAccepted)
	expect(t, Run(context.Background(), cloudClaim(CloudAzure, cred, "app-1"), deps), Proven, ReasonCloudAccepted)
	expect(t, Run(context.Background(), cloudClaim(CloudAzure, cred, "other-app"), deps), Refuted, ReasonCloudWrongPrincipal)

	bad := map[string]string{"tenant_id": "tenant-1", "client_id": "client-1", "client_secret": "nope"}
	expect(t, Run(context.Background(), cloudClaim(CloudAzure, bad, ""), deps), Refuted, ReasonCloudRejected)
}

func TestCloudGCPProven(t *testing.T) {
	sa, pub := testServiceAccount(t)
	base := gcpServer(t, sa["client_email"], pub, false)
	deps := cloudDeps(map[string]string{CloudGCP: base})

	got := Run(context.Background(), cloudClaim(CloudGCP, sa, ""), deps)
	expect(t, got, Proven, ReasonCloudAccepted)
	if !strings.Contains(got.Detail, "svc@proj.iam.gserviceaccount.com") {
		t.Fatalf("detail does not name the service account: %s", got.Detail)
	}
	expect(t, Run(context.Background(), cloudClaim(CloudGCP, sa, "svc@proj.iam.gserviceaccount.com"), deps), Proven, ReasonCloudAccepted)
	expect(t, Run(context.Background(), cloudClaim(CloudGCP, sa, "intruder@proj.iam.gserviceaccount.com"), deps), Refuted, ReasonCloudWrongPrincipal)

	// A second service account's key is turned away (a minted control proves it).
	other, _ := testServiceAccount(t)
	other["client_email"] = sa["client_email"] // same iss, different key
	expect(t, Run(context.Background(), cloudClaim(CloudGCP, other, ""), deps), Refuted, ReasonCloudRejected)

	// A token endpoint that issues for any assertion cannot prove the key.
	anyBase := gcpServer(t, sa["client_email"], pub, true)
	expect(t, Run(context.Background(), cloudClaim(CloudGCP, sa, ""), cloudDeps(map[string]string{CloudGCP: anyBase})), Refuted, ReasonCloudAnySecret)
}

func TestCloudNotEnabledOrNoEgress(t *testing.T) {
	base := stsServer(t, "AKIAEXAMPLE", "s", "arn:aws:iam::1:user/a", "1", "AIDA1", false)
	cred := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "s"}

	off := cloudDeps(map[string]string{CloudAWS: base})
	off.AllowCloud = false
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, ""), off), Unverifiable, ReasonCloudNotEnabled)

	noEgress := cloudDeps(map[string]string{CloudAWS: base})
	noEgress.DialCloud = nil
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, ""), noEgress), Unverifiable, ReasonCloudNoEgress)
}

func TestCloudClaimValidation(t *testing.T) {
	sa, _ := testServiceAccount(t)
	good := func() Claim {
		return cloudClaim(CloudAWS, map[string]string{"access_key_id": "A", "secret_access_key": "B"}, "")
	}
	if err := good().Validate(); err != nil {
		t.Fatalf("a well-formed claim was rejected: %v", err)
	}
	if err := cloudClaim(CloudGCP, sa, "").Validate(); err != nil {
		t.Fatalf("a well-formed gcp claim was rejected: %v", err)
	}

	cases := []struct {
		name  string
		claim Claim
	}{
		{"no provider", Claim{Class: "exposed_cloud_credentials", Oracle: OracleCloudAPIAssert, Credential: json.RawMessage(`{"access_key_id":"A","secret_access_key":"B"}`)}},
		{"bad provider", cloudClaim("digitalocean", map[string]string{"access_key_id": "A", "secret_access_key": "B"}, "")},
		{"no credential", Claim{Class: "exposed_cloud_credentials", Oracle: OracleCloudAPIAssert, Provider: CloudAWS}},
		{"aws missing secret", cloudClaim(CloudAWS, map[string]string{"access_key_id": "A"}, "")},
		{"azure missing fields", cloudClaim(CloudAzure, map[string]string{"tenant_id": "t"}, "")},
		{"gcp bad key", cloudClaim(CloudGCP, map[string]string{"client_email": "x@y", "private_key": "not a key"}, "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.claim.Validate(); err == nil {
				t.Fatalf("expected a claim error")
			}
		})
	}

	// The cloud fields do not belong on another oracle.
	foreign := Claim{Class: "default_credentials", Oracle: OracleAuthCheck, Service: AuthServiceSSH, Target: "10.0.0.1:22", Username: "a", Password: "b", Provider: CloudAWS}
	if err := foreign.Validate(); err == nil {
		t.Fatalf("provider was accepted on an auth_check claim")
	}
}

// The signer against what botocore 1.43 computes for the same request, key and
// time, with and without a session token. The STS stand-in above checks a
// request with the signer itself and would agree with a mistake in it.
func TestAWSSigV4MatchesAReferenceSigner(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	const scope = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20270101/us-east-1/sts/aws4_request, "
	for _, tc := range []struct{ token, want string }{
		{"", scope + "SignedHeaders=host;x-amz-date, Signature=b5192114fb5cd10b3d05053a397deec8fbcfb9b936ab74b90d432f30eafe7d71"},
		{"FQoGZXIvYXdzEXAMPLETOKEN//////////wEaDEXAMPLE", scope + "SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=2cf4f6deccdf0ad8792137af9911704f10d6ba03b35428c489172c8edc56d10c"},
	} {
		req, err := http.NewRequest(http.MethodGet, "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", nil)
		if err != nil {
			t.Fatal(err)
		}
		awsSigV4(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", tc.token, now)
		if got := req.Header.Get("Authorization"); got != tc.want {
			t.Errorf("session token %t:\n got %s\nwant %s", tc.token != "", got, tc.want)
		}
	}
}

// A redirect is never followed: on a 307 Go would send the form again, with the
// client secret or the signed assertion in it, and the session token header.
func TestCloudNeverFollowsARedirect(t *testing.T) {
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer other.Close()
	// Another name for the second server, so that the redirect crosses hosts.
	target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/elsewhere"
	var asked atomic.Int64
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	defer first.Close()

	sa, _ := testServiceAccount(t)
	claims := map[string]Claim{
		CloudAWS:   cloudClaim(CloudAWS, map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "s", "session_token": "t"}, ""),
		CloudAzure: cloudClaim(CloudAzure, map[string]string{"tenant_id": "tenant-1", "client_id": "client-1", "client_secret": "s3cr3t"}, ""),
		CloudGCP:   cloudClaim(CloudGCP, sa, ""),
	}
	for provider, claim := range claims {
		before := asked.Load()
		got := Run(context.Background(), claim, cloudDeps(map[string]string{provider: first.URL}))
		expect(t, got, Unverifiable, ReasonCloudNoDecision)
		if asked.Load() != before+1 {
			t.Errorf("%s: the endpoint was asked %d times after a redirect, want 1", provider, asked.Load()-before)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("%d requests followed a redirect to another host", n)
	}
}

// A claimed principal is compared with what the provider confirmed and with
// nothing else: not with words of the line that is shown, and not with a field
// of the credential the provider never saw.
func TestCloudPrincipalIsComparedWithConfirmedNamesOnly(t *testing.T) {
	ctx := context.Background()

	base := stsServer(t, "AKIAEXAMPLE", "wJalrSecret", "arn:aws:iam::123456789012:user/deploy", "123456789012", "AIDAEXAMPLEID", false)
	aws := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "wJalrSecret"}
	deps := cloudDeps(map[string]string{CloudAWS: base})
	for _, p := range []string{"AIDAEXAMPLEID", "deploy", "ARN:AWS:IAM::123456789012:USER/DEPLOY"} {
		expect(t, Run(ctx, cloudClaim(CloudAWS, aws, p), deps), Proven, ReasonCloudAccepted)
	}
	for _, p := range []string{"user", "account", "123456789012:user", "arn:aws:iam::123456789012:user"} {
		expect(t, Run(ctx, cloudClaim(CloudAWS, aws, p), deps), Refuted, ReasonCloudWrongPrincipal)
	}

	// Azure names the application and its service principal in the token.
	azure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("client_secret") != "s3cr3t" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
			return
		}
		payload := b64url([]byte(`{"appid":"app-1","oid":"obj-1","tid":"tenant-1"}`))
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3599}`, b64url([]byte(`{"alg":"none"}`))+"."+payload+"."+b64url([]byte("sig")))
	}))
	defer azure.Close()
	az := map[string]string{"tenant_id": "tenant-1", "client_id": "app-1", "client_secret": "s3cr3t"}
	deps = cloudDeps(map[string]string{CloudAzure: azure.URL})
	for _, p := range []string{"app-1", "obj-1", "OBJ-1"} {
		got := Run(ctx, cloudClaim(CloudAzure, az, p), deps)
		expect(t, got, Proven, ReasonCloudAccepted)
		if !strings.Contains(got.Detail, "application app-1 (object id obj-1)") {
			t.Fatalf("detail does not name the application and its object id: %s", got.Detail)
		}
	}
	for _, p := range []string{"tenant-1", "application", "object", "id"} {
		expect(t, Run(ctx, cloudClaim(CloudAzure, az, p), deps), Refuted, ReasonCloudWrongPrincipal)
	}

	// Google is shown the email in iss and never the client_id of the file.
	sa, pub := testServiceAccount(t)
	sa["client_id"] = "999999999999999999999"
	deps = cloudDeps(map[string]string{CloudGCP: gcpServer(t, sa["client_email"], pub, false)})
	got := Run(ctx, cloudClaim(CloudGCP, sa, ""), deps)
	expect(t, got, Proven, ReasonCloudAccepted)
	if strings.Contains(got.Detail, sa["client_id"]) {
		t.Fatalf("the verdict reports an id the provider never confirmed: %s", got.Detail)
	}
	for _, p := range []string{sa["client_id"], "unique", "id"} {
		expect(t, Run(ctx, cloudClaim(CloudGCP, sa, p), deps), Refuted, ReasonCloudWrongPrincipal)
	}
}

// An answer that says nothing about the secret decides nothing: a request made
// at the wrong time by this host's clock, a denial after the signature was
// checked, a tenant the provider does not know. None of them refutes a key.
func TestCloudAnswersThatAreNotAboutTheSecretDecideNothing(t *testing.T) {
	ctx := context.Background()
	answer := func(status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	aws := cloudClaim(CloudAWS, map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "s"}, "")
	for name, body := range map[string]string{
		"expired":     `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>SignatureDoesNotMatch</Code><Message>Signature expired: 20270101T120000Z is now earlier than 20270101T134500Z (20270101T140000Z - 15 min.)</Message></Error></ErrorResponse>`,
		"not yet":     `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>Signature not yet current: 20270101T160000Z is still later than 20270101T141500Z (20270101T140000Z + 15 min.)</Message></Error></ErrorResponse>`,
		"denied":      `<ErrorResponse><Error><Code>AccessDenied</Code><Message>User is not authorized to perform: sts:GetCallerIdentity</Message></Error></ErrorResponse>`,
		"unavailable": `<ErrorResponse><Error><Code>ServiceUnavailable</Code><Message>try again</Message></Error></ErrorResponse>`,
	} {
		got := Run(ctx, aws, cloudDeps(map[string]string{CloudAWS: answer(http.StatusForbidden, body)}))
		if got.Verdict != Unverifiable || got.Reason != ReasonCloudNoDecision {
			t.Errorf("%s: %s/%s (%s)", name, got.Verdict, got.Reason, got.Detail)
		}
	}
	// A wrong secret with nothing said about time is still a refutation, and
	// the detail says what an unknown key id can also mean.
	wrong := Run(ctx, aws, cloudDeps(map[string]string{CloudAWS: answer(http.StatusForbidden, `<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message></Error></ErrorResponse>`)}))
	expect(t, wrong, Refuted, ReasonCloudRejected)
	unknown := Run(ctx, aws, cloudDeps(map[string]string{CloudAWS: answer(http.StatusForbidden, `<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>`)}))
	expect(t, unknown, Refuted, ReasonCloudRejected)
	if !strings.Contains(unknown.Detail, "GovCloud") {
		t.Fatalf("the detail of an unknown key id does not name the partitions that were not asked: %s", unknown.Detail)
	}

	sa, _ := testServiceAccount(t)
	gcp := cloudClaim(CloudGCP, sa, "")
	clock := answer(http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Invalid JWT: Token must be a short-lived token (60 minutes) and in a reasonable timeframe. Check your iat and exp values in the JWT claim."}`)
	expect(t, Run(ctx, gcp, cloudDeps(map[string]string{CloudGCP: clock})), Unverifiable, ReasonCloudNoDecision)
	gone := answer(http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Invalid grant: account not found"}`)
	expect(t, Run(ctx, gcp, cloudDeps(map[string]string{CloudGCP: gone})), Refuted, ReasonCloudRejected)

	azure := cloudClaim(CloudAzure, map[string]string{"tenant_id": "t", "client_id": "c", "client_secret": "s"}, "")
	tenant := answer(http.StatusBadRequest, `{"error":"invalid_request","error_description":"AADSTS90002: Tenant 't' not found. Check to make sure you have the correct tenant ID and are signing into the correct cloud."}`)
	expect(t, Run(ctx, azure, cloudDeps(map[string]string{CloudAzure: tenant})), Unverifiable, ReasonCloudNoDecision)

	// An endpoint that cannot be asked is a different matter from one that
	// answered.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String()
	l.Close()
	expect(t, Run(ctx, aws, cloudDeps(map[string]string{CloudAWS: dead})), Unverifiable, ReasonTargetUnreachable)
}

// A key of another partition is unknown to the endpoint that is asked and would
// read as refuted. When the credential says where it is from, nothing is sent.
func TestCloudKeyOfAnotherPartitionIsNotSent(t *testing.T) {
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	deps := cloudDeps(map[string]string{CloudAWS: srv.URL})
	for _, region := range []string{"us-gov-west-1", "cn-north-1", "US-ISO-EAST-1", " us-gov-east-1 "} {
		cred := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "s", "region": region}
		expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, ""), deps), Unverifiable, ReasonCloudPartition)
	}
	if asked.Load() != 0 {
		t.Fatalf("%d requests were sent for a key of another partition", asked.Load())
	}
	// A commercial region changes nothing.
	base := stsServer(t, "AKIAEXAMPLE", "wJalrSecret", "arn:aws:iam::1:user/a", "1", "AIDA1", false)
	cred := map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "wJalrSecret", "region": "eu-central-1"}
	expect(t, Run(context.Background(), cloudClaim(CloudAWS, cred, ""), cloudDeps(map[string]string{CloudAWS: base})), Proven, ReasonCloudAccepted)
}

// The caller's gate is asked before every request, with the host and the port
// of the endpoint, and a refusal sends nothing: that is how a paused or stopped
// task and a block rule of the operator hold for a cloud check.
func TestCloudGateIsAskedBeforeEveryRequest(t *testing.T) {
	var asked atomic.Int64
	base := stsServer(t, "AKIAEXAMPLE", "wJalrSecret", "arn:aws:iam::1:user/a", "1", "AIDA1", false)
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, base, http.StatusTemporaryRedirect) // never followed; the count is what matters
	}))
	defer counting.Close()
	claim := cloudClaim(CloudAWS, map[string]string{"access_key_id": "AKIAEXAMPLE", "secret_access_key": "wJalrSecret"}, "")

	refused := cloudDeps(map[string]string{CloudAWS: counting.URL})
	var hosts []string
	refused.GateAddr = func(_ context.Context, host string, port int) error {
		hosts = append(hosts, fmt.Sprintf("%s:%d", host, port))
		return errors.New("the task was paused or stopped")
	}
	got := Run(context.Background(), claim, refused)
	expect(t, got, Unverifiable, ReasonOutOfScope)
	if asked.Load() != 0 {
		t.Fatalf("%d requests left after the gate refused", asked.Load())
	}
	if want := strings.TrimPrefix(counting.URL, "http://"); len(hosts) != 1 || hosts[0] != want {
		t.Fatalf("the gate was asked about %v, want %s", hosts, want)
	}

	// Stopped between the first request and the second: the second is not sent.
	var calls atomic.Int64
	midway := cloudDeps(map[string]string{CloudAWS: base})
	midway.GateAddr = func(context.Context, string, int) error {
		if calls.Add(1) > 1 {
			return errors.New("the task was paused or stopped")
		}
		return nil
	}
	got = Run(context.Background(), claim, midway)
	expect(t, got, Unverifiable, ReasonOutOfScope)
	if len(got.Trials) != 2 || got.Trials[0].Outcome != TrialPass || got.Trials[1].Outcome != TrialError {
		t.Fatalf("trials after a stop midway: %s", trialDump(got))
	}

	// A gate that lets everything through is asked three times.
	calls.Store(0)
	open := cloudDeps(map[string]string{CloudAWS: base})
	open.GateAddr = func(context.Context, string, int) error { calls.Add(1); return nil }
	expect(t, Run(context.Background(), claim, open), Proven, ReasonCloudAccepted)
	if calls.Load() != 3 {
		t.Fatalf("the gate was asked %d times for three requests", calls.Load())
	}
}
