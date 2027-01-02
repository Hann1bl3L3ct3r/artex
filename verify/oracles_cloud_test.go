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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
