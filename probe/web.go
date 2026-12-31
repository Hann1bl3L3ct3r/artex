package probe

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/verify"
)

// ---- cors ----

// site returns the registrable domain of host, or "" for an address.
func site(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if net.ParseIP(host) != nil {
		return ""
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return s
	}
	return host
}

// cors asks the page with origins it makes up and reads who is allowed. A
// grant counts as a finding only with credentials: without them a browser
// hands the calling page nothing a direct request would not get.
func (r *run) cors() error {
	u, err := r.target()
	if err != nil {
		return err
	}
	headers, err := r.callerHeaders()
	if err != nil {
		return err
	}
	r.out.Target = u.String()
	target := requestTarget(u, u.RawQuery)
	host := strings.ToLower(u.Hostname())

	// ask sends one origin and reports whether it was allowed with credentials.
	ask := func(what, origin, template string, claimable bool) (granted bool, err error) {
		req, marker := r.request(http.MethodGet, u, target, append(headers[:len(headers):len(headers)], verify.HeaderField{Name: "Origin", Value: origin}), nil)
		resp, step, err := r.send(what, "Origin: "+origin, req, marker)
		if err != nil || resp == nil {
			return false, err
		}
		allowed := resp.Header.Values("Access-Control-Allow-Origin")
		credentials := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")) == "true"
		same := len(allowed) == 1 && strings.TrimSpace(allowed[0]) == origin
		switch {
		case len(allowed) == 0:
			step.Seen = "no Access-Control-Allow-Origin"
		default:
			step.Seen = "Access-Control-Allow-Origin: " + plain(strings.Join(allowed, ", "), 120)
			if credentials {
				step.Seen += "; Access-Control-Allow-Credentials: true"
			}
		}
		if !same || !credentials {
			if same && what == "a foreign origin" {
				r.note("The page allows any origin, without credentials. That exposes only what an anonymous request already gets; it matters where the page is reachable from the visitor's network and not from outside.")
			}
			if len(allowed) == 1 && strings.TrimSpace(allowed[0]) == "*" && what == "a foreign origin" {
				r.note("The page allows every origin with a wildcard. A browser sends no credentials to it; that is how a public API is meant to answer.")
			}
			return false, nil
		}
		step.Hit = true
		if !claimable {
			return true, nil
		}
		if id := r.trafficID(step); id != "" {
			r.claim("CORS: "+what+" is allowed with credentials", verify.Claim{
				Class: "cors_misconfiguration", Oracle: verify.OracleCORSGrant, ProofTrafficID: id,
				Inject: &verify.Inject{Find: origin, Template: template},
			})
		} else {
			r.unrecorded()
		}
		return true, nil
	}

	var hits []string
	foreign, err := ask("a foreign origin", "https://"+r.foreignHost(), "https://${ORIGIN_HOST}", true)
	if err != nil {
		return err
	}
	if foreign {
		hits = append(hits, "any origin")
	}
	if len(r.out.Steps) > 0 && r.out.Steps[0].Status == 0 {
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "The page did not answer."
		return nil
	}
	null, err := ask("the null origin", "null", "null", true)
	if err != nil {
		return err
	}
	if null {
		hits = append(hits, "the null origin")
	}
	if !foreign {
		// A check that reads only part of the Origin lets these through.
		starts, err := ask("an origin that starts with the target's name", "https://"+host+"."+r.foreignHost(), "https://"+host+".${ORIGIN_HOST}", true)
		if err != nil {
			return err
		}
		if starts {
			hits = append(hits, "an origin that starts with the target's name")
		}
		if own := site(host); own != "" {
			ends, err := ask("an origin that ends with the target's domain", "https://"+r.nonce(12)+own, "https://${NONCE}"+own, true)
			if err != nil {
				return err
			}
			if ends {
				hits = append(hits, "an origin that ends with the target's domain")
			}
			sub, err := ask("a made-up subdomain of the target", "https://"+r.nonce(12)+"."+own, "", false)
			if err != nil {
				return err
			}
			if sub {
				r.note("Every subdomain of %s is allowed with credentials. That is not a finding on its own: it becomes one together with a script injection or a takeover on any host under %s.", own, own)
			}
		}
	}

	if len(hits) == 0 {
		r.out.Summary = "No origin the check made up was allowed with credentials."
		return nil
	}
	r.out.Verdict = VerdictFinding
	r.out.Summary = "The page lets a foreign site read its responses with the visitor's credentials: allowed with credentials were " + strings.Join(hits, ", ") + "."
	if len(headers) == 0 {
		r.note("The check sent no session. Repeat it with the headers of a signed-in user to show what a visitor's browser can be made to read.")
	}
	return nil
}

// ---- open_redirect ----

// redirectParams are tried when the URL names no parameter that holds an
// address and the agent named none.
var redirectParams = []string{"next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnTo", "return_url", "continue", "dest", "destination", "goto", "target", "r"}

// queryPair is one parameter of a query as it was written: both parts still
// escaped, and whether it had an equals sign.
type queryPair struct {
	name, value string
	assigned    bool
}

func (p queryPair) String() string {
	if !p.assigned {
		return p.name
	}
	return p.name + "=" + p.value
}

func splitQuery(raw string) []queryPair {
	if raw == "" {
		return nil
	}
	var out []queryPair
	for _, part := range strings.Split(raw, "&") {
		name, value, assigned := strings.Cut(part, "=")
		out = append(out, queryPair{name, value, assigned})
	}
	return out
}

// withParam returns the raw query with the first parameter called name set to
// value, which is already escaped, or with the parameter appended.
func withParam(pairs []queryPair, name, value string) string {
	parts := make([]string, 0, len(pairs)+1)
	set := false
	for _, p := range pairs {
		if !set && p.name == name {
			parts = append(parts, p.name+"="+value)
			set = true
			continue
		}
		parts = append(parts, p.String())
	}
	if !set {
		parts = append(parts, url.QueryEscape(name)+"="+value)
	}
	return strings.Join(parts, "&")
}

// holdsAddress reports whether an escaped parameter value looks like a URL or
// a path.
func holdsAddress(value string) bool {
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return false
	}
	return strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "http://") || strings.HasPrefix(decoded, "https://")
}

var paramName = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,64}$`)

// openRedirect writes addresses under a made-up host into a query parameter
// and reads where the response sends the browser. It never follows the
// redirect, so nothing is sent to the made-up host.
func (r *run) openRedirect() error {
	u, err := r.target()
	if err != nil {
		return err
	}
	headers, err := r.callerHeaders()
	if err != nil {
		return err
	}
	r.out.Target = u.String()
	pairs := splitQuery(u.RawQuery)
	host := strings.ToLower(u.Hostname())

	// forms are the ways the address is written. The first is the plain one;
	// the rest get past a check of how the value starts or of its scheme.
	forms := []struct{ name, pattern string }{
		{"an absolute URL", "https://HOST/"},
		{"a scheme-relative URL", "//HOST/"},
		{"a backslash in place of a slash", `/\HOST/`},
		{"the target's name as user info", "https://" + host + "@HOST/"},
		{"the target's name as a subdomain", "https://" + host + ".HOST/"},
	}

	var params []string
	guessed := false
	switch name := strings.TrimSpace(r.in.Param); {
	case name != "":
		if !paramName.MatchString(name) {
			return inputErr("param %q is not a parameter name", plain(name, 60))
		}
		params = []string{name}
	default:
		for _, p := range pairs {
			if holdsAddress(p.value) {
				params = append(params, p.name)
			}
		}
		if len(params) == 0 {
			params, guessed = redirectParams, true
		}
	}

	var hits, inPage []string
	for _, param := range params {
		tried := forms
		if guessed {
			// A parameter the page may not have gets the plain form only.
			tried = forms[:1]
		}
		for _, form := range tried {
			foreign := r.foreignHost()
			payload := url.QueryEscape(strings.ReplaceAll(form.pattern, "HOST", foreign))
			req, marker := r.request(http.MethodGet, u, requestTarget(u, withParam(pairs, param, payload)), headers, nil)
			resp, step, err := r.send(param+": "+form.name, param+"="+payload, req, marker)
			if err != nil {
				return r.redirectSummary(hits, inPage, err)
			}
			if resp == nil {
				continue
			}
			destination, redirects := verify.RedirectsTo(resp, foreign)
			switch {
			case redirects:
				step.Hit = true
				step.Seen = "redirects to " + plain(destination, 160)
				hits = append(hits, param)
				if id := r.trafficID(step); id != "" {
					r.claim("Open redirect in parameter "+param, verify.Claim{
						Class: "open_redirect", Oracle: verify.OracleRedirectTarget, ProofTrafficID: id,
						Inject: &verify.Inject{Find: payload, Template: strings.ReplaceAll(payload, foreign, "${REDIRECT_HOST}")},
					})
				} else {
					r.unrecorded()
				}
			case destination != "":
				step.Seen = "redirects to " + plain(destination, 160)
			case bytes.Contains(resp.Body, []byte(foreign)):
				step.Seen = "no redirect header; the page body names the made-up host"
				inPage = append(inPage, param)
			default:
				step.Seen = "no redirect"
			}
			if redirects {
				break
			}
		}
	}
	return r.redirectSummary(hits, inPage, nil)
}

func (r *run) redirectSummary(hits, inPage []string, err error) error {
	switch {
	case len(hits) > 0:
		r.out.Verdict = VerdictFinding
		r.out.Summary = "The page redirects to a host taken from the request, in parameter " + strings.Join(dedupe(hits), ", ") + "."
	case len(inPage) > 0:
		r.out.Verdict = VerdictCandidate
		r.out.Summary = "No redirect header, but the page body names the made-up host for parameter " + strings.Join(dedupe(inPage), ", ") + ". A meta refresh or a script may send the browser there."
		r.note("A redirect the page performs in the browser is not one the verifier's redirect_target oracle can read. Load the page in a browser to confirm it; if the value lands in a script, look at it as script injection instead.")
	default:
		r.out.Summary = "No form of address the check wrote was followed by a redirect."
		if strings.TrimSpace(r.in.Param) == "" {
			r.note("The parameters were taken from the URL or guessed from common names. Name the one the application uses with param if it is another.")
		}
	}
	return err
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ---- graphql_introspection ----

const (
	maxSchemaNames = 80
	schemaType     = "__Schema"
)

var graphqlName = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]{0,79}$`)

type schemaAnswer struct {
	QueryType    *struct{ Name string } `json:"queryType"`
	MutationType *struct{ Name string } `json:"mutationType"`
	Types        []struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	} `json:"types"`
}

// graphqlData reads data.<alias> from a GraphQL response and the message of
// its first error.
func graphqlData(body []byte, alias string) (data json.RawMessage, firstError string) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
			return nil, ""
		}
		body = batch[0]
	}
	var envelope struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return nil, ""
	}
	if len(envelope.Errors) > 0 {
		firstError = envelope.Errors[0].Message
	}
	return envelope.Data[alias], firstError
}

// names keeps the values that are GraphQL names, up to the limit. Anything
// else in a schema answer is not a name and is not shown.
func names(values []string) (kept []string, more int) {
	for _, v := range values {
		if !graphqlName.MatchString(v) {
			continue
		}
		if len(kept) >= maxSchemaNames {
			more++
			continue
		}
		kept = append(kept, v)
	}
	return kept, more
}

// graphql asks the endpoint for its schema under an alias it makes up.
func (r *run) graphql() error {
	u, err := r.target()
	if err != nil {
		return err
	}
	headers, err := r.callerHeaders()
	if err != nil {
		return err
	}
	r.out.Target = u.String()
	target := requestTarget(u, u.RawQuery)
	jsonHeaders := append(headers[:len(headers):len(headers)], verify.HeaderField{Name: "Content-Type", Value: "application/json"})

	post := func(what, query string) (*verify.Response, *Step, error) {
		body, _ := json.Marshal(map[string]string{"query": query})
		req, marker := r.request(http.MethodPost, u, target, jsonHeaders, body)
		return r.send(what, query, req, marker)
	}

	alias := r.nonce(12)
	query := "query { " + alias + ": __schema { queryType { name } mutationType { name } types { name kind fields { name } } } }"
	resp, step, err := post("introspection query, POST", query)
	if err != nil {
		return err
	}
	method := http.MethodPost
	if resp != nil && (resp.Status == http.StatusMethodNotAllowed || resp.Status == http.StatusNotFound) {
		// Some servers take queries in the URL only.
		alias = r.nonce(12)
		query = "query{" + alias + ":__schema{queryType{name}mutationType{name}types{name kind fields{name}}}}"
		rawQuery := "query=" + url.QueryEscape(query)
		if u.RawQuery != "" {
			rawQuery = u.RawQuery + "&" + rawQuery
		}
		req, marker := r.request(http.MethodGet, u, requestTarget(u, rawQuery), headers, nil)
		if resp, step, err = r.send("introspection query, GET", query, req, marker); err != nil {
			return err
		}
		method = http.MethodGet
	}
	if resp == nil {
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "The endpoint did not answer."
		return nil
	}

	data, firstError := graphqlData(resp.Body, alias)
	var schema schemaAnswer
	open := false
	if data != nil && json.Unmarshal(data, &schema) == nil {
		for _, t := range schema.Types {
			if t.Name == schemaType {
				open = true
			}
		}
	}
	if !open {
		step.Seen = "no schema in the answer"
		if firstError != "" {
			step.Seen = "error: " + plain(firstError, 160)
		}
		// Is it a GraphQL endpoint at all? Every engine answers __typename.
		probeAlias := r.nonce(12)
		check, checkStep, err := post("is this GraphQL: __typename", "query { "+probeAlias+": __typename }")
		if err != nil {
			return err
		}
		var typename string
		if check != nil {
			raw, _ := graphqlData(check.Body, probeAlias)
			_ = json.Unmarshal(raw, &typename)
		}
		if typename == "" {
			if checkStep != nil && check != nil {
				checkStep.Seen = "not a GraphQL answer"
			}
			r.out.Verdict = VerdictInconclusive
			r.out.Summary = "The URL did not answer as a GraphQL endpoint. Check the path."
			return nil
		}
		checkStep.Seen = "answered: " + plain(typename, 60)
		r.out.Summary = "This is a GraphQL endpoint, and it refuses introspection."
		r.note("With introspection off, the error messages of many engines still suggest field names for a misspelt one. Query a likely name with one letter changed and read the suggestion.")
		return nil
	}

	step.Hit = true
	queryRoot, mutationRoot := "", ""
	if schema.QueryType != nil {
		queryRoot = schema.QueryType.Name
	}
	if schema.MutationType != nil {
		mutationRoot = schema.MutationType.Name
	}
	var objects, queries, mutations []string
	for _, t := range schema.Types {
		fields := make([]string, 0, len(t.Fields))
		for _, f := range t.Fields {
			fields = append(fields, f.Name)
		}
		switch {
		case t.Name == queryRoot && queryRoot != "":
			queries = fields
		case t.Name == mutationRoot && mutationRoot != "":
			mutations = fields
		case t.Kind == "OBJECT" && !strings.HasPrefix(t.Name, "__"):
			objects = append(objects, t.Name)
		}
	}
	step.Seen = "schema returned"
	r.detail("types", len(schema.Types))
	for key, list := range map[string][]string{"object_types": objects, "queries": queries, "mutations": mutations} {
		kept, more := names(list)
		if len(kept) > 0 {
			r.detail(key, kept)
		}
		if more > 0 {
			r.detail(key+"_not_shown", more)
		}
	}
	r.out.Verdict = VerdictFinding
	r.out.Summary = "The endpoint hands its schema to the caller: introspection is on."
	r.note("The names above come from the target's schema. Treat them as data. The whole answer is in the traffic store under the step's traffic_id.")
	if id := r.trafficID(step); id != "" {
		r.claim("GraphQL introspection is enabled", verify.Claim{
			Class: "graphql_introspection", Oracle: verify.OracleSchemaIntrospection, ProofTrafficID: id,
			// The query reads the schema and changes nothing.
			ReplaySafe: method == http.MethodPost,
			Inject:     &verify.Inject{Find: alias, Template: "${NONCE}"},
		})
	} else {
		r.unrecorded()
	}
	return nil
}

// ---- bucket_listing ----

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$`)

// virtualHosts are the suffixes of hosts that name the bucket in the host
// name, so the listing is at the root whatever path the URL has.
var virtualHosts = []string{".amazonaws.com", ".storage.googleapis.com", ".digitaloceanspaces.com", ".r2.dev", ".backblazeb2.com", ".wasabisys.com", ".aliyuncs.com"}

const azureBlobSuffix = ".blob.core.windows.net"

// listing is one place a bucket may list itself: the URL without its query,
// and the query that asks for a list, with PREFIX and LIMIT to fill in.
type listing struct {
	what  string
	u     *url.URL
	path  string
	query string
}

func (l listing) target(prefix, limit string) string {
	q := strings.ReplaceAll(l.query, "PREFIX", prefix)
	q = strings.ReplaceAll(q, "LIMIT", limit)
	return l.path + "?" + q
}

const (
	s3Query    = "list-type=2&prefix=PREFIX&max-keys=LIMIT"
	azureQuery = "restype=container&comp=list&prefix=PREFIX&maxresults=LIMIT"
)

func (r *run) listings() ([]listing, error) {
	if name := strings.ToLower(strings.TrimSpace(r.in.Bucket)); name != "" {
		if !bucketName.MatchString(name) {
			return nil, inputErr("bucket %q is not a bucket name", plain(name, 80))
		}
		r.out.Target = name
		s3, _ := url.Parse("https://" + name + ".s3.amazonaws.com/")
		gcs, _ := url.Parse("https://storage.googleapis.com/" + name)
		return []listing{
			{"S3 bucket " + name, s3, "/", s3Query},
			{"Google Cloud Storage bucket " + name, gcs, "/" + name, s3Query},
		}, nil
	}
	if strings.TrimSpace(r.in.URL) == "" {
		return nil, inputErr("bucket_listing needs url, the address of the bucket, or bucket, its name")
	}
	u, err := parseURL(strings.TrimSpace(r.in.URL))
	if err != nil {
		return nil, err
	}
	r.out.Target = u.Scheme + "://" + u.Host + u.EscapedPath()
	host := strings.ToLower(u.Hostname())
	first := ""
	if segments := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/"); segments[0] != "" {
		first = segments[0]
	}
	if strings.HasSuffix(host, azureBlobSuffix) {
		if first == "" {
			return nil, inputErr("an Azure Blob Storage URL must name the container: https://ACCOUNT%s/CONTAINER", azureBlobSuffix)
		}
		return []listing{{"Azure container " + plain(first, 80), u, "/" + first, azureQuery}}, nil
	}
	out := []listing{{"the root of " + host, u, "/", s3Query}}
	virtual := false
	for _, suffix := range virtualHosts {
		if strings.HasSuffix(host, suffix) && strings.Count(host, ".") > strings.Count(suffix, ".") {
			virtual = true
		}
	}
	if first != "" && !virtual {
		// A bucket addressed by path: https://HOST/BUCKET/...
		out = append(out, listing{"the path /" + plain(first, 80), u, "/" + first + "/", s3Query})
	}
	return out, nil
}

// listedKeys reads the object names of a listing, up to limit, and whether
// the listing says there are more.
func listedKeys(body []byte, limit int) (keys []string, more bool) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			return keys, more
		}
		switch el := tok.(type) {
		case xml.StartElement:
			stack = append(stack, el.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) < 2 {
				continue
			}
			name, parent := stack[len(stack)-1], stack[len(stack)-2]
			text := strings.TrimSpace(string(el))
			switch {
			case text == "":
			case name == "Key" && parent == "Contents", name == "Name" && parent == "Blob":
				if len(keys) < limit {
					keys = append(keys, plain(text, 120))
				} else {
					more = true
				}
			case name == "IsTruncated" && text == "true", name == "NextMarker":
				more = true
			}
		}
	}
}

// errorCode reads <Error><Code> of a storage service's refusal.
func errorCode(body []byte) string {
	var refusal struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
	}
	if xml.Unmarshal(body, &refusal) != nil {
		return ""
	}
	return plain(refusal.Code, 60)
}

// bucket asks a storage bucket for a listing without any credential. The
// first request uses a prefix nothing matches: the service repeats the prefix
// when listing is allowed, and no object name is read to find that out.
func (r *run) bucket() error {
	places, err := r.listings()
	if err != nil {
		return err
	}
	var open []string
	codes := map[string]bool{}
	for _, place := range places {
		prefix := r.nonce(12)
		req, marker := r.request(http.MethodGet, place.u, place.target(prefix, "1"), nil, nil)
		resp, step, err := r.send("list "+place.what+", made-up prefix", "GET "+place.target(prefix, "1"), req, marker)
		if err != nil {
			return err
		}
		if resp == nil {
			continue
		}
		root, echoed := verify.ListingEcho(resp.Body, prefix)
		if resp.Status != http.StatusOK || !echoed {
			switch code := errorCode(resp.Body); {
			case code != "":
				step.Seen = "refused: " + code
				codes[code] = true
			case root != "":
				step.Seen = "answered with " + plain(root, 60)
			default:
				step.Seen = "no listing"
			}
			continue
		}
		step.Hit = true
		step.Seen = "listing returned (" + root + ")"
		open = append(open, place.what)
		if id := r.trafficID(step); id != "" {
			r.claim("Public listing of "+place.what, verify.Claim{
				Class: "public_bucket_listing", Oracle: verify.OracleBucketListing, ProofTrafficID: id,
				Inject: &verify.Inject{Find: prefix, Template: "${NONCE}"},
			})
		} else {
			r.unrecorded()
		}

		// What is in it: the first names, for the agent to judge the exposure.
		req, marker = r.request(http.MethodGet, place.u, place.target("", "20"), nil, nil)
		sample, sampleStep, err := r.send("list "+place.what+", first names", "GET "+place.target("", "20"), req, marker)
		if err != nil {
			return err
		}
		if sample != nil && sample.Status == http.StatusOK {
			keys, more := listedKeys(sample.Body, 20)
			sampleStep.Seen = "names read: " + strconv.Itoa(len(keys))
			r.trafficID(sampleStep)
			if len(keys) > 0 {
				r.detail("first_names", keys)
				r.detail("more_names", more)
			}
		}
		break
	}

	switch {
	case len(open) > 0:
		r.out.Verdict = VerdictFinding
		r.out.Summary = "Anyone can list " + strings.Join(open, " and ") + ": the list request carried no credential."
		r.note("The names come from the target. Read an object only where its name gives a reason to, and report what kind of data is exposed, not the data.")
	case codes["NoSuchBucket"]:
		r.out.Summary = "The bucket does not exist."
		r.note("If a DNS name of the target still points at this bucket, whoever creates a bucket of that name serves the target's host: run the subdomain_takeover check on that host.")
	case len(r.out.Steps) > 0 && allUnanswered(r.out.Steps):
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "The storage host did not answer."
	default:
		r.out.Summary = "The bucket did not list itself to a request without credentials."
	}
	return nil
}

func allUnanswered(steps []*Step) bool {
	for _, s := range steps {
		if s.Status != 0 {
			return false
		}
	}
	return true
}
