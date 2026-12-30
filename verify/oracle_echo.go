package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Two oracles that prove an operation was carried out by having its answer
// name a value the verifier chose: a GraphQL engine answers under the alias
// the query gave, and a storage service repeats the prefix it was asked to
// list. A file that merely looks like such an answer names neither.

// Reason codes of schema_introspection and bucket_listing.
const (
	ReasonIntrospectionOpen = "introspection_answered"
	ReasonIntrospectionOff  = "introspection_not_answered"
	ReasonListingOpen       = "anonymous_listing_answered"
	ReasonListingClosed     = "anonymous_listing_refused"

	introspectionType = "__Schema" // every schema that answers introspection lists it
)

// oracleIntrospection proves that a GraphQL endpoint hands its schema to the
// caller. The recorded query selects types { name } on __schema under an
// alias; each trial renames the alias and reads the type list under the new
// name.
func (r *run) oracleIntrospection(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	find := r.claim.Inject.Find
	if cerr := base.CheckFind(find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	trials := 2
	if !safeMethod(base.Method) {
		trials = 1
	}
	types := 0
	for i := 1; i <= trials; i++ {
		alias := r.rng.nonce(12)
		req, cerr := base.Substitute(find, alias)
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		resp, trial, err := r.send(ctx, "proof", req, map[string]string{"alias": alias})
		if err != nil {
			return r.stopped(ctx, err)
		}
		names, ok := introspectedTypes(resp.Body, alias)
		if ok {
			types = len(names)
			trial.Outcome = TrialPass
			trial.Note = "schema returned: " + itoa(types) + " types"
			continue
		}
		trial.Outcome = TrialFail
		trial.Note = "no type list under the alias"
		if deniedOnReplay(rec, resp) {
			return r.denied(rec, resp)
		}
		return r.refuted(ReasonIntrospectionOff,
			"trial %d of %d: the response (HTTP %d) holds no data.%s.types list that names the type %s. The recorded query must select types { name } on __schema under the alias given as inject.find",
			i, trials, resp.Status, alias, introspectionType)
	}
	return r.proven(LevelReplayed, ReasonIntrospectionOpen,
		"in %d of %d trials the endpoint answered an introspection query under an alias the verifier chose with its schema, %d types", trials, trials, types)
}

// introspectedTypes reads data.<alias>.types[].name from a GraphQL response.
// ok is false unless the list names the introspection type itself. A batched
// response, an array, is read by its first element.
func introspectedTypes(body []byte, alias string) (names []string, ok bool) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
			return nil, false
		}
		body = batch[0]
	}
	var envelope struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &envelope) != nil {
		return nil, false
	}
	var schema struct {
		Types []struct {
			Name string `json:"name"`
		} `json:"types"`
	}
	if raw, present := envelope.Data[alias]; !present || json.Unmarshal(raw, &schema) != nil {
		return nil, false
	}
	for _, t := range schema.Types {
		if t.Name == introspectionType {
			ok = true
		}
		names = append(names, t.Name)
	}
	return names, ok
}

// oracleListing proves that a storage bucket or container lists its content
// to anyone. The recorded list request is sent again without any credential
// and with a prefix the verifier made up; the service repeats the prefix in
// the listing it returns. A random prefix matches no object, so the proof
// reads no file names.
func (r *run) oracleListing(ctx context.Context) Result {
	_, recorded, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	find := r.claim.Inject.Find
	if cerr := recorded.CheckFind(find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	base := recorded.withCredentials(nil)
	if cerr := base.CheckFind(find); cerr != nil {
		return r.unverifiable(ReasonInvalidClaim, "inject.find sits in a credential of the recorded request; it must be the value of the prefix parameter")
	}
	r.level = LevelEvidenceBound

	trials := 2
	if !safeMethod(base.Method) {
		trials = 1
	}
	kind := ""
	for i := 1; i <= trials; i++ {
		prefix := r.rng.nonce(12)
		req, cerr := base.Substitute(find, prefix)
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		resp, trial, err := r.send(ctx, "anonymous", req, map[string]string{"prefix": prefix})
		if err != nil {
			return r.stopped(ctx, err)
		}
		root, echoed := listingEcho(resp.Body, prefix)
		if resp.Status == http.StatusOK && echoed {
			kind = root
			trial.Outcome = TrialPass
			trial.Note = "listing returned (" + root + ")"
			continue
		}
		// A refusal is the answer of a closed bucket, not an expired session:
		// the request was sent without credentials on purpose.
		trial.Outcome = TrialFail
		trial.Note = "no listing for the prefix"
		if root != "" {
			trial.Note = "answered with " + clip(root, 60)
		}
		return r.refuted(ReasonListingClosed,
			"trial %d of %d: a list request without credentials got HTTP %d and no listing that repeats the prefix %s; %s", i, trials, resp.Status, prefix, trial.Note)
	}
	out := r.proven(LevelReplayed, ReasonListingOpen,
		"in %d of %d trials the storage service answered a list request that carried no credentials with a %s for the prefix the verifier chose", trials, trials, kind)
	if len(recorded.credentialParts()) > 0 {
		out.Assumptions = append(out.Assumptions, "The recorded request carried credentials. The verifier sent the list request without them.")
	}
	return out
}

// listingRoots are the document elements of a list answer: the S3 protocol,
// which other object stores speak too, and Azure Blob Storage.
var listingRoots = map[string]bool{"ListBucketResult": true, "EnumerationResults": true}

// ListingEcho reads the XML document element of body and whether it is the
// listing of a bucket or container that repeats prefix, the way
// bucket_listing judges it.
func ListingEcho(body []byte, prefix string) (root string, echoed bool) {
	return listingEcho(body, prefix)
}

// listingEcho reads the XML document element of body and whether it is a
// listing whose Prefix element holds prefix.
func listingEcho(body []byte, prefix string) (root string, echoed bool) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			if !errors.Is(err, io.EOF) && root == "" {
				return "", false
			}
			return root, false
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
			switch {
			case depth == 1:
				root = el.Name.Local
				if !listingRoots[root] {
					return root, false
				}
			case depth == 2 && el.Name.Local == "Prefix":
				var text string
				if dec.DecodeElement(&text, &el) != nil {
					return root, false
				}
				depth--
				if strings.TrimSpace(text) == prefix {
					return root, true
				}
			}
		case xml.EndElement:
			depth--
		}
	}
}
