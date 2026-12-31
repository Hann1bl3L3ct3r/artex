package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func makeHS256JWT(headerJSON, payloadJSON, secret string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return h + "." + p + "." + sig
}

func TestAnalyzeJWTDetectsAlgNoneAndWeakSecret(t *testing.T) {
	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"admin"}`)) + "."
	res, err := analyzeJWT("Bearer "+algNone, nil)
	if err != nil {
		t.Fatal(err)
	}
	foundNone := false
	for _, w := range res.Weaknesses {
		if w.ID == "alg_none" {
			foundNone = true
		}
	}
	if !foundNone || res.HasSignature {
		t.Fatalf("expected alg_none + empty signature, got %+v", res)
	}

	weakTok := makeHS256JWT(`{"alg":"HS256","kid":"../../etc/passwd"}`, `{"sub":"user1"}`, "secret")
	res2, err := analyzeJWT(weakTok, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res2.CrackedSecret != "secret" {
		t.Fatalf("expected cracked secret 'secret', got %+v", res2)
	}
	foundKid := false
	for _, w := range res2.Weaknesses {
		if w.ID == "suspicious_kid" {
			foundKid = true
		}
	}
	if !foundKid {
		t.Fatalf("expected suspicious_kid warning, got %+v", res2.Weaknesses)
	}
}

func TestProbeGraphQLDetectsIntrospectionAndSuggestions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(body.Query, "__schema") {
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[{"name":"__Schema","kind":"OBJECT"},{"name":"User","kind":"OBJECT"},{"name":"Order","kind":"OBJECT"}]}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"errors":[{"message":"Cannot query field \"artex_nonexistent_probe_field\". Did you mean \"users\"?"}]}`))
	}))
	defer srv.Close()

	ts := &ToolSet{}
	res, err := ts.probeGraphQL(context.Background(), srv.Client(), srv.URL+"/graphql", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IntrospectionEnabled || res.QueryType != "Query" || res.MutationType != "Mutation" || res.CustomTypeCount != 2 {
		t.Fatalf("unexpected GraphQL introspection result: %+v", res)
	}
	if !res.FieldSuggestionsEnabled {
		t.Fatalf("expected field suggestions enabled, got %+v", res)
	}
}

func TestRunRaceHTTPSynchronizesBarrier(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := hits.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"redeemed":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"already redeemed"}`))
	}))
	defer srv.Close()

	ts := &ToolSet{}
	res, err := ts.runRaceHTTP(context.Background(), srv.Client(), "POST", srv.URL+"/redeem", nil, `{"code":"PROMO"}`, 6)
	if err != nil {
		t.Fatal(err)
	}
	if res.Succeeded != 6 || res.Failed != 0 || len(res.Buckets) != 2 {
		t.Fatalf("unexpected race result: %+v", res)
	}
}

func TestParseOpenAPISpecV3AndSwagger2(t *testing.T) {
	spec := `{
		"openapi": "3.0.3",
		"servers": [{"url": "https://api.example.test/v1"}],
		"components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
		"paths": {
			"/users/{id}": {
				"get": {"parameters": [{"name": "id", "in": "path", "required": true}]},
				"delete": {"parameters": [{"name": "id", "in": "path", "required": true}]}
			},
			"/health": {"get": {}}
		}
	}`
	summary, ops, err := parseOpenAPISpec([]byte(spec), "")
	if err != nil {
		t.Fatal(err)
	}
	if summary.SpecVersion != "3.0.3" || summary.OperationsTotal != 3 || len(summary.SecuritySchemes) != 1 {
		t.Fatalf("unexpected OpenAPI summary: %+v", summary)
	}
	if len(ops) != 3 || ops[0].URL != "https://api.example.test/v1/health" {
		t.Fatalf("unexpected operations: %+v", ops)
	}
}
