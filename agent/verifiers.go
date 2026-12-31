package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/httpidentity"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxOpenAPIBytes      = 16 << 20 // 16 MiB
	maxOpenAPIOperations = 1000
	maxVerifierRespBytes = 512 << 10 // 512 KiB
	maxRaceConcurrency   = 20
	minRaceConcurrency   = 2
	maxRaceBodyBytes     = 1 << 20 // 1 MiB
	maxJWTCandidateCount = 64
)

var commonWeakJWTSecrets = []string{
	"", "secret", "password", "123456", "12345678", "changeme",
	"jwt_secret", "jwt-secret", "supersecret", "test", "dev", "admin", "default",
}

// verifierHTTPClient builds an HTTP client routed through the active recording
// proxy (when present) and refusing cross-origin redirects so authorization
// headers cannot leak. A proxy address that does not parse is an error: sending
// the request without the proxy would put it on the wire unrecorded, with
// nothing to show that it had happened.
func (t *ToolSet) verifierHTTPClient(timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // authorized pentest targets commonly use self-signed certs
	}
	if addr := strings.TrimSpace(t.proxyAddr); addr != "" {
		rawProxy := addr
		if !strings.Contains(rawProxy, "://") {
			rawProxy = "http://" + rawProxy
		}
		pu, err := url.Parse(rawProxy)
		if err != nil || pu.Host == "" {
			return nil, fmt.Errorf("the recording proxy address %q is not usable; the request was not sent", addr)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

// checkVerifierTarget enforces global + task-level asset intercept rules before
// a deterministic verifier tool sends any outbound HTTP request. When the rules
// cannot be read the request is refused: a tool that sends traffic must not
// take a database error for "no rules".
func (t *ToolSet) checkVerifierTarget(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid target URL %q (must be http:// or https://)", rawURL)
	}
	if t.as == nil {
		return nil
	}
	blockRules, err := t.as.ListAssetInterceptRules()
	if err != nil {
		return fmt.Errorf("target %s not checked: the asset intercept rules could not be read (%v); the request was not sent", rawURL, err)
	}
	var allowRules []db.AssetInterceptRule
	if t.taskID > 0 {
		tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID)
		if err != nil {
			return fmt.Errorf("target %s not checked: the task's block and allow rules could not be read (%v); the request was not sent", rawURL, err)
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	var domains, ips []string
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		ips = []string{host}
	} else {
		domains = []string{host}
	}
	if dec := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{rawURL}); !dec.Allowed {
		return fmt.Errorf("target %s blocked by asset gate: %s", rawURL, dec.Reason)
	}
	return nil
}

// ---------------------------------------------------------------------------
// 1. verify_jwt — deterministic offline JWT analysis & HMAC secret verifier
// ---------------------------------------------------------------------------

type jwtWeakness struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

type jwtAnalysis struct {
	Alg           string         `json:"alg"`
	Header        map[string]any `json:"header"`
	Claims        map[string]any `json:"claims"`
	HasSignature  bool           `json:"has_signature"`
	Expired       *bool          `json:"expired,omitempty"`
	Weaknesses    []jwtWeakness  `json:"weaknesses"`
	CrackedSecret string         `json:"cracked_secret,omitempty"`
}

func analyzeJWT(raw string, extraSecrets []string) (jwtAnalysis, error) {
	token := strings.TrimSpace(raw)
	token = strings.TrimPrefix(token, "Bearer ")
	token = strings.TrimPrefix(token, "bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtAnalysis{}, fmt.Errorf("malformed JWT: expected 3 dot-separated segments, got %d", len(parts))
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtAnalysis{}, fmt.Errorf("invalid JWT header base64url: %w", err)
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtAnalysis{}, fmt.Errorf("invalid JWT payload base64url: %w", err)
	}
	var hdr, claims map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return jwtAnalysis{}, fmt.Errorf("invalid JWT header JSON: %w", err)
	}
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return jwtAnalysis{}, fmt.Errorf("invalid JWT payload JSON: %w", err)
	}

	alg, _ := hdr["alg"].(string)
	out := jwtAnalysis{
		Alg:          alg,
		Header:       hdr,
		Claims:       claims,
		HasSignature: len(parts[2]) > 0,
		Weaknesses:   []jwtWeakness{},
	}

	if strings.EqualFold(alg, "none") || alg == "" {
		out.Weaknesses = append(out.Weaknesses, jwtWeakness{
			ID:       "alg_none",
			Severity: "high",
			Detail:   fmt.Sprintf("JWT header declares alg=%q (unsigned/none algorithm)", alg),
		})
	}
	if !out.HasSignature {
		out.Weaknesses = append(out.Weaknesses, jwtWeakness{
			ID:       "empty_signature",
			Severity: "high",
			Detail:   "JWT signature segment is empty",
		})
	}
	for _, risky := range []string{"jwk", "jku", "x5u", "x5c"} {
		if _, ok := hdr[risky]; ok {
			out.Weaknesses = append(out.Weaknesses, jwtWeakness{
				ID:       "header_" + risky,
				Severity: "medium",
				Detail:   fmt.Sprintf("JWT header contains %q parameter; verify server ignores untrusted key material/URLs", risky),
			})
		}
	}
	if kid, ok := hdr["kid"].(string); ok && kid != "" {
		if strings.Contains(kid, "..") || strings.ContainsAny(kid, "'\"`;|") {
			out.Weaknesses = append(out.Weaknesses, jwtWeakness{
				ID:       "suspicious_kid",
				Severity: "medium",
				Detail:   fmt.Sprintf("kid header %q contains traversal or injection characters", kid),
			})
		}
	}

	if expRaw, ok := claims["exp"]; ok {
		if expF, ok := expRaw.(float64); ok {
			isExp := time.Now().Unix() > int64(expF)
			out.Expired = &isExp
		}
	} else {
		out.Weaknesses = append(out.Weaknesses, jwtWeakness{
			ID:       "missing_exp",
			Severity: "low",
			Detail:   "JWT payload has no exp (expiration) claim",
		})
	}

	// Deterministic HMAC weak-secret check for HS256 / HS384 / HS512.
	var hashFn func() hash.Hash
	switch strings.ToUpper(alg) {
	case "HS256":
		hashFn = sha256.New
	case "HS384":
		hashFn = sha512.New384
	case "HS512":
		hashFn = sha512.New
	}
	if hashFn != nil && out.HasSignature {
		sigBytes, serr := base64.RawURLEncoding.DecodeString(parts[2])
		if serr == nil {
			signingInput := []byte(parts[0] + "." + parts[1])
			candidates := make([]string, 0, len(commonWeakJWTSecrets)+len(extraSecrets))
			candidates = append(candidates, commonWeakJWTSecrets...)
			for i, s := range extraSecrets {
				if i >= maxJWTCandidateCount {
					break
				}
				candidates = append(candidates, s)
			}
			for _, secret := range candidates {
				mac := hmac.New(hashFn, []byte(secret))
				mac.Write(signingInput)
				if hmac.Equal(mac.Sum(nil), sigBytes) {
					out.CrackedSecret = secret
					out.Weaknesses = append(out.Weaknesses, jwtWeakness{
						ID:       "weak_hmac_secret",
						Severity: "critical",
						Detail:   fmt.Sprintf("HMAC signature verified with weak secret %q", secret),
					})
					break
				}
			}
		}
	}
	return out, nil
}

func (t *ToolSet) verifyJWT() actool.CoreTool {
	return readTool(
		"verify_jwt",
		"Deterministically decode and audit a JWT (header, claims, alg=none, empty signature, risky jwk/jku/x5u/kid headers, missing exp, and weak HMAC secret verification for HS256/384/512) without running ad-hoc shell scripts.",
		obj(map[string]any{
			"token": str("JWT string (with or without leading 'Bearer ')"),
			"candidate_secrets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional extra HMAC candidate secrets to test (at most 64)",
			},
		}, "token"),
		func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Token            string   `json:"token"`
				CandidateSecrets []string `json:"candidate_secrets"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			res, err := analyzeJWT(in.Token, in.CandidateSecrets)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

// ---------------------------------------------------------------------------
// 2. verify_graphql — deterministic GraphQL introspection & suggestion probe
// ---------------------------------------------------------------------------

type graphqlAuditResult struct {
	URL                     string   `json:"url"`
	Status                  int      `json:"status"`
	IntrospectionEnabled    bool     `json:"introspection_enabled"`
	QueryType               string   `json:"query_type,omitempty"`
	MutationType            string   `json:"mutation_type,omitempty"`
	SubscriptionType        string   `json:"subscription_type,omitempty"`
	CustomTypeCount         int      `json:"custom_type_count"`
	SampleTypes             []string `json:"sample_types,omitempty"`
	FieldSuggestionsEnabled bool     `json:"field_suggestions_enabled"`
	SuggestionExcerpt       string   `json:"suggestion_excerpt,omitempty"`
}

func (t *ToolSet) probeGraphQL(ctx context.Context, client *http.Client, targetURL string, headers map[string]string) (graphqlAuditResult, error) {
	if err := t.checkVerifierTarget(targetURL); err != nil {
		return graphqlAuditResult{}, err
	}
	res := graphqlAuditResult{URL: targetURL}
	send := func(query string) (int, []byte, error) {
		body, _ := json.Marshal(map[string]string{"query": query})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", httpidentity.UserAgent())
		for k, v := range headers {
			if strings.TrimSpace(k) != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := egress.Default().Do(ctx, client, req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifierRespBytes))
		return resp.StatusCode, b, nil
	}

	const introQuery = `{"query":"query{__schema{queryType{name}mutationType{name}subscriptionType{name}types{name kind}}}"}`
	_ = introQuery
	status, body, err := send(`query{__schema{queryType{name} mutationType{name} subscriptionType{name} types{name kind}}}`)
	if err != nil {
		return res, err
	}
	res.Status = status
	var parsed struct {
		Data struct {
			Schema *struct {
				QueryType        *struct{ Name string } `json:"queryType"`
				MutationType     *struct{ Name string } `json:"mutationType"`
				SubscriptionType *struct{ Name string } `json:"subscriptionType"`
				Types            []struct {
					Name string `json:"name"`
					Kind string `json:"kind"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Data.Schema != nil {
		res.IntrospectionEnabled = true
		if parsed.Data.Schema.QueryType != nil {
			res.QueryType = parsed.Data.Schema.QueryType.Name
		}
		if parsed.Data.Schema.MutationType != nil {
			res.MutationType = parsed.Data.Schema.MutationType.Name
		}
		if parsed.Data.Schema.SubscriptionType != nil {
			res.SubscriptionType = parsed.Data.Schema.SubscriptionType.Name
		}
		for _, typ := range parsed.Data.Schema.Types {
			if strings.HasPrefix(typ.Name, "__") {
				continue
			}
			res.CustomTypeCount++
			if len(res.SampleTypes) < 20 {
				res.SampleTypes = append(res.SampleTypes, typ.Name)
			}
		}
	}

	// Probe field suggestion disclosure.
	_, sugBody, sugErr := send(`query{__typename artex_nonexistent_probe_field}`)
	if sugErr == nil {
		lower := strings.ToLower(string(sugBody))
		if strings.Contains(lower, "did you mean") {
			res.FieldSuggestionsEnabled = true
			excerpt := strings.TrimSpace(string(sugBody))
			if len(excerpt) > 240 {
				excerpt = excerpt[:240] + "..."
			}
			res.SuggestionExcerpt = excerpt
		}
	}
	return res, nil
}

// verify_graphql is a write tool although it changes nothing on the target: it
// sends requests with headers the agent chose, so it is not run side by side
// with other calls and is not treated as a read by anything that asks.
func (t *ToolSet) verifyGraphQL() actool.CoreTool {
	return writeTool(
		"verify_graphql",
		"Deterministically probe an in-scope GraphQL endpoint for introspection exposure, root query/mutation/subscription types, custom type count, and field-suggestion leakage. Routed through the recording proxy and asset gate.",
		obj(map[string]any{
			"url": str("Target GraphQL endpoint URL (http:// or https://)"),
			"headers": map[string]any{
				"type":        "object",
				"description": "Optional HTTP headers (e.g. Authorization, Cookie)",
			},
		}, "url"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			client, err := t.verifierHTTPClient(15 * time.Second)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := t.probeGraphQL(ctx, client, in.URL, in.Headers)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

// ---------------------------------------------------------------------------
// 3. race_http — deterministic synchronized concurrent barrier HTTP probe
// ---------------------------------------------------------------------------

type raceBucket struct {
	Status     int    `json:"status"`
	BodySHA256 string `json:"body_sha256"`
	BodyLen    int    `json:"body_len"`
	Count      int    `json:"count"`
	SampleBody string `json:"sample_body,omitempty"`
}

type raceResult struct {
	URL         string       `json:"url"`
	Method      string       `json:"method"`
	Concurrency int          `json:"concurrency"`
	Succeeded   int          `json:"succeeded"`
	Failed      int          `json:"failed"`
	ElapsedMs   int64        `json:"elapsed_ms"`
	Buckets     []raceBucket `json:"buckets"`
}

func (t *ToolSet) runRaceHTTP(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body string, concurrency int) (raceResult, error) {
	if err := t.checkVerifierTarget(targetURL); err != nil {
		return raceResult{}, err
	}
	if method == "" {
		method = http.MethodPost
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if len(body) > maxRaceBodyBytes {
		return raceResult{}, fmt.Errorf("request body exceeds %d byte cap", maxRaceBodyBytes)
	}
	if concurrency < minRaceConcurrency {
		concurrency = minRaceConcurrency
	}
	if concurrency > maxRaceConcurrency {
		concurrency = maxRaceConcurrency
	}

	type one struct {
		status int
		hash   string
		size   int
		sample string
		err    error
	}
	// The noise governor paces one request per slot. A race needs its requests on
	// the wire in the same instant, so the burst takes one slot as a whole and
	// pays for all of its requests in the wait that follows it.
	gov := egress.Default()
	raceHost := ""
	if u, err := url.Parse(strings.TrimSpace(targetURL)); err == nil {
		raceHost = strings.ToLower(u.Hostname())
	}
	releaseBurst, err := gov.Burst(ctx, raceHost, concurrency)
	if err != nil {
		return raceResult{}, err
	}
	defer releaseBurst()

	results := make([]one, concurrency)
	var readyWG, doneWG sync.WaitGroup
	startCh := make(chan struct{})
	readyWG.Add(concurrency)
	doneWG.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(idx int) {
			defer doneWG.Done()
			req, err := http.NewRequestWithContext(ctx, method, targetURL, strings.NewReader(body))
			if err != nil {
				readyWG.Done()
				results[idx] = one{err: err}
				return
			}
			req.Header.Set("User-Agent", httpidentity.UserAgent())
			for k, v := range headers {
				if strings.TrimSpace(k) != "" {
					req.Header.Set(k, v)
				}
			}
			readyWG.Done()
			<-startCh
			resp, err := client.Do(req)
			if err != nil {
				results[idx] = one{err: err}
				return
			}
			defer resp.Body.Close()
			gov.Observe(raceHost, resp)
			b, _ := io.ReadAll(io.LimitReader(resp.Body, maxVerifierRespBytes))
			sum := sha256.Sum256(b)
			sample := strings.TrimSpace(string(b))
			if len(sample) > 200 {
				sample = sample[:200] + "..."
			}
			results[idx] = one{
				status: resp.StatusCode,
				hash:   hex.EncodeToString(sum[:8]),
				size:   len(b),
				sample: sample,
			}
		}(i)
	}

	readyWG.Wait()
	started := time.Now()
	close(startCh)
	doneWG.Wait()

	out := raceResult{
		URL:         targetURL,
		Method:      method,
		Concurrency: concurrency,
		ElapsedMs:   time.Since(started).Milliseconds(),
	}
	bucketMap := map[string]*raceBucket{}
	for _, r := range results {
		if r.err != nil {
			out.Failed++
			continue
		}
		out.Succeeded++
		key := fmt.Sprintf("%d:%s:%d", r.status, r.hash, r.size)
		b := bucketMap[key]
		if b == nil {
			b = &raceBucket{Status: r.status, BodySHA256: r.hash, BodyLen: r.size, SampleBody: r.sample}
			bucketMap[key] = b
		}
		b.Count++
	}
	out.Buckets = make([]raceBucket, 0, len(bucketMap))
	for _, b := range bucketMap {
		out.Buckets = append(out.Buckets, *b)
	}
	sort.Slice(out.Buckets, func(i, j int) bool {
		if out.Buckets[i].Count != out.Buckets[j].Count {
			return out.Buckets[i].Count > out.Buckets[j].Count
		}
		return out.Buckets[i].Status < out.Buckets[j].Status
	})
	return out, nil
}

func (t *ToolSet) raceHTTP() actool.CoreTool {
	return writeTool(
		"race_http",
		"Send 2–20 synchronized concurrent HTTP requests released at a single barrier to deterministically test race conditions (TOCTOU, coupon/limit/transfer double-spend). Routed through the recording proxy and asset gate; groups responses by (status, body hash, length).",
		obj(map[string]any{
			"url":         str("Target URL (http:// or https://)"),
			"method":      str("HTTP method (default POST)"),
			"headers":     map[string]any{"type": "object", "description": "Optional HTTP headers"},
			"body":        str("Optional request body"),
			"concurrency": intp("Number of concurrent requests to release together (2–20, default 8)"),
		}, "url"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				URL         string            `json:"url"`
				Method      string            `json:"method"`
				Headers     map[string]string `json:"headers"`
				Body        string            `json:"body"`
				Concurrency int               `json:"concurrency"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if in.Concurrency == 0 {
				in.Concurrency = 8
			}
			client, err := t.verifierHTTPClient(20 * time.Second)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := t.runRaceHTTP(ctx, client, in.Method, in.URL, in.Headers, in.Body, in.Concurrency)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		},
	)
}

// ---------------------------------------------------------------------------
// 4. ingest_openapi_surface — deterministic OpenAPI 3.x / Swagger 2.0 parser
// ---------------------------------------------------------------------------

type openAPIOperation struct {
	Method string
	URL    string
	Params []map[string]any
}

type openAPISummary struct {
	SpecVersion     string   `json:"spec_version"`
	BaseURLs        []string `json:"base_urls"`
	SecuritySchemes []string `json:"security_schemes,omitempty"`
	OperationsTotal int      `json:"operations_total"`
	Inserted        int      `json:"inserted"`
	Blocked         int      `json:"blocked"`
	Errors          int      `json:"errors"`
	Truncated       bool     `json:"truncated,omitempty"`
}

func parseOpenAPISpec(data []byte, overrideBaseURL string) (openAPISummary, []openAPIOperation, error) {
	var doc struct {
		OpenAPI    string `json:"openapi"`
		Swagger    string `json:"swagger"`
		Host       string `json:"host"`
		BasePath   string `json:"basePath"`
		Schemes    []string `json:"schemes"`
		Servers    []struct{ URL string `json:"url"` } `json:"servers"`
		Components struct {
			SecuritySchemes map[string]any `json:"securitySchemes"`
		} `json:"components"`
		SecurityDefinitions map[string]any                          `json:"securityDefinitions"`
		Paths               map[string]map[string]json.RawMessage   `json:"paths"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return openAPISummary{}, nil, fmt.Errorf("parse OpenAPI/Swagger JSON: %w", err)
	}
	ver := strings.TrimSpace(doc.OpenAPI)
	if ver == "" {
		ver = strings.TrimSpace(doc.Swagger)
	}
	if ver == "" || len(doc.Paths) == 0 {
		return openAPISummary{}, nil, errors.New("document is not an OpenAPI 3.x or Swagger 2.0 JSON spec with paths")
	}

	var baseURLs []string
	if b := strings.TrimRight(strings.TrimSpace(overrideBaseURL), "/"); b != "" {
		baseURLs = []string{b}
	} else if len(doc.Servers) > 0 {
		for _, srv := range doc.Servers {
			if u := strings.TrimRight(strings.TrimSpace(srv.URL), "/"); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				baseURLs = append(baseURLs, u)
			}
		}
	} else if doc.Host != "" {
		scheme := "https"
		if len(doc.Schemes) > 0 && (doc.Schemes[0] == "http" || doc.Schemes[0] == "https") {
			scheme = doc.Schemes[0]
		}
		bp := strings.TrimRight(strings.TrimSpace(doc.BasePath), "/")
		baseURLs = []string{scheme + "://" + strings.TrimSpace(doc.Host) + bp}
	}
	if len(baseURLs) == 0 {
		return openAPISummary{}, nil, errors.New("OpenAPI spec has no absolute server URL; pass base_url explicitly")
	}

	var secSchemes []string
	for k := range doc.Components.SecuritySchemes {
		secSchemes = append(secSchemes, k)
	}
	for k := range doc.SecurityDefinitions {
		secSchemes = append(secSchemes, k)
	}
	sort.Strings(secSchemes)

	validMethods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true,
	}

	pathKeys := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		pathKeys = append(pathKeys, p)
	}
	sort.Strings(pathKeys)

	primaryBase := baseURLs[0]
	var ops []openAPIOperation
	truncated := false
	for _, p := range pathKeys {
		methods := doc.Paths[p]
		mKeys := make([]string, 0, len(methods))
		for m := range methods {
			if validMethods[strings.ToLower(m)] {
				mKeys = append(mKeys, m)
			}
		}
		sort.Strings(mKeys)
		for _, m := range mKeys {
			if len(ops) >= maxOpenAPIOperations {
				truncated = true
				break
			}
			var opObj struct {
				Parameters []struct {
					Name     string `json:"name"`
					In       string `json:"in"`
					Required bool   `json:"required"`
				} `json:"parameters"`
			}
			_ = json.Unmarshal(methods[m], &opObj)
			var params []map[string]any
			for _, prm := range opObj.Parameters {
				if strings.TrimSpace(prm.Name) == "" {
					continue
				}
				params = append(params, map[string]any{
					"name":     prm.Name,
					"location": prm.In,
					"required": prm.Required,
				})
			}
			fullPath := p
			if !strings.HasPrefix(fullPath, "/") {
				fullPath = "/" + fullPath
			}
			ops = append(ops, openAPIOperation{
				Method: strings.ToUpper(m),
				URL:    primaryBase + fullPath,
				Params: params,
			})
		}
		if truncated {
			break
		}
	}

	return openAPISummary{
		SpecVersion:     ver,
		BaseURLs:        baseURLs,
		SecuritySchemes: secSchemes,
		OperationsTotal: len(ops),
		Truncated:       truncated,
	}, ops, nil
}

func (t *ToolSet) ingestOpenAPISurface() actool.CoreTool {
	return writeTool(
		"ingest_openapi_surface",
		"Deterministically parse a local OpenAPI 3.x or Swagger 2.0 JSON spec inside the active workspace, enforce asset intercept rules, upsert discovered services and endpoints (with methods and parameters) into the asset store, and return a compact summary without flooding context.",
		obj(map[string]any{
			"path":     str("Path to the OpenAPI/Swagger JSON file inside the active workspace"),
			"base_url": str("Optional target base URL (e.g. https://api.example.test) overriding spec servers/host"),
		}, "path"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Path    string `json:"path"`
				BaseURL string `json:"base_url"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if t.as == nil {
				return actool.Errorf("asset store is unavailable"), nil
			}
			resolved, err := resolveScanFilePath(ctx, strings.TrimSpace(in.Path))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			data, err := readCappedFile(resolved, maxOpenAPIBytes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			summary, ops, err := parseOpenAPISpec(data, in.BaseURL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			for _, op := range ops {
				u, perr := url.Parse(op.URL)
				if perr != nil {
					summary.Errors++
					continue
				}
				var domains, ips []string
				if h := u.Hostname(); net.ParseIP(h) != nil {
					ips = []string{h}
				} else if h != "" {
					domains = []string{h}
				}
				if dec := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{op.URL}); !dec.Allowed {
					summary.Blocked++
					continue
				}
				id, uerr := t.as.UpsertEndpoint(db.UpsertEndpointReq{
					URL:    op.URL,
					Method: op.Method,
					Params: op.Params,
					TaskID: t.taskID,
				})
				if uerr != nil {
					summary.Errors++
					continue
				}
				summary.Inserted++
				t.writes.Assets++
				t.anchorOwner(id)
			}
			return jsonResult(summary)
		},
	)
}
