package verify

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/replay"
)

// Reason codes of identity_diff.
const (
	ReasonObjectSharedAcrossIdentities = "object_shared_across_identities"
	ReasonNotComparable                = "not_comparable"
	ReasonMissingCredentials           = "missing_credentials"
	ReasonSameCredentials              = "same_credentials"
	ReasonIdentitiesNotDistinct        = "identities_not_distinct"
	ReasonOwnerBaselineFailed          = "owner_baseline_failed"
	ReasonAccessEnforced               = "access_enforced"
	ReasonDifferentObject              = "different_object"
	ReasonPublicObject                 = "public_object"
	ReasonEmptyObject                  = "empty_object"
	ReasonComparisonInconclusive       = "comparison_inconclusive"

	assumptionDistinctPrincipals = "Identities A and B are different users. Two sessions of one user would pass the same checks."
	assumptionNotCoOwned         = "A and B are not both entitled to this object."
)

// oracleIdentity proves that identity B receives identity A's object. It
// replays both recorded requests and judges the fresh responses:
//
//   - B must receive the same object A receives;
//   - the same request without any credentials must not receive it, so the
//     object is not simply public;
//   - the same request with only the credentials A and B have in common must
//     not receive it either, so what differs between A and B is really what
//     selects the identity.
//
// A different 200 body for B is a lead, not a proof: B may be looking at its
// own object.
func (r *run) oracleIdentity(ctx context.Context) Result {
	_, owner, err := r.load(ctx, "owner_traffic_id", r.claim.OwnerTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	_, other, err := r.load(ctx, "other_traffic_id", r.claim.OtherTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}

	probe := &Response{Status: http.StatusOK}
	if !replay.Compare(asExchange("owner", owner, probe), asExchange("other", other, probe)).SameEndpoint {
		return r.unverifiable(ReasonNotComparable,
			"the two recorded requests are not the same endpoint: %s %s and %s %s. Both must be the same method, host, path and query, differing only in credentials",
			owner.Method, owner.URL(), other.Method, other.URL())
	}
	if !bytes.Equal(owner.Body, other.Body) {
		return r.unverifiable(ReasonNotComparable, "the two recorded requests have different bodies; they must differ only in credentials")
	}
	ownerCreds, otherCreds := owner.credentialParts(), other.credentialParts()
	if len(ownerCreds) == 0 || len(otherCreds) == 0 {
		return r.unverifiable(ReasonMissingCredentials,
			"each request must carry its identity in a Cookie, Authorization or token header. A request without credentials cannot stand for an identity; access without any login is a different finding")
	}
	if credentialDigest(ownerCreds) == credentialDigest(otherCreds) {
		return r.refuted(ReasonSameCredentials, "both recorded requests carry the same credentials, so they are the same identity")
	}
	r.level = LevelEvidenceBound

	ownerResp, ownerTrial, err := r.send(ctx, "owner", owner.Clone(), nil)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if ownerResp.Status != http.StatusOK {
		ownerTrial.Outcome = TrialFail
		if ownerResp.Status == http.StatusUnauthorized || ownerResp.Status == http.StatusForbidden || (ownerResp.Status >= 300 && ownerResp.Status < 400) {
			return r.unverifiable(ReasonAccessDenied,
				"identity A's own request now gets HTTP %d. Its session has probably expired: log in again, repeat both requests, then call submit_proof with the new traffic IDs", ownerResp.Status)
		}
		return r.unverifiable(ReasonOwnerBaselineFailed, "identity A's own request got HTTP %d, so there is no object to compare against", ownerResp.Status)
	}
	if len(bytes.TrimSpace(ownerResp.Body)) == 0 {
		ownerTrial.Outcome = TrialFail
		return r.refuted(ReasonEmptyObject, "identity A's own request returns an empty body; two empty responses do not show that B read anything")
	}
	ownerTrial.Outcome = TrialPass
	ownerExchange := asExchange("owner", owner, ownerResp)

	otherResp, otherTrial, err := r.send(ctx, "other", other.Clone(), nil)
	if err != nil {
		return r.stopped(ctx, err)
	}
	cross := replay.Compare(ownerExchange, asExchange("other", other, otherResp))
	otherTrial.Note = "compared with A: " + string(cross.Verdict)
	switch cross.Verdict {
	case replay.Shared:
		otherTrial.Outcome = TrialPass
	case replay.Enforced:
		otherTrial.Outcome = TrialFail
		return r.refuted(ReasonAccessEnforced, "identity B was denied with HTTP %d; the access control holds for this request", otherResp.Status)
	case replay.CandidateBOLA:
		otherTrial.Outcome = TrialFail
		return r.refuted(ReasonDifferentObject,
			"identity B got HTTP 200 with a different body than A (%d and %d bytes). That is what an endpoint returning each caller's own data looks like; it does not show that B read A's object", len(otherResp.Body), len(ownerResp.Body))
	case replay.SessionExpired:
		otherTrial.Outcome = TrialFail
		return r.unverifiable(ReasonAccessDenied, "identity B was sent to a login page. Its session has probably expired: log in again, repeat both requests, then call submit_proof with the new traffic IDs")
	default:
		otherTrial.Outcome = TrialFail
		return r.unverifiable(ReasonComparisonInconclusive, "identity B's response could not be compared with A's: %s", cross.Reason)
	}

	anonResp, anonTrial, err := r.send(ctx, "anonymous", owner.withCredentials(nil), nil)
	if err != nil {
		return r.stopped(ctx, err)
	}
	anon := replay.Compare(ownerExchange, asExchange("anonymous", owner, anonResp))
	anonTrial.Note = "compared with A: " + string(anon.Verdict)
	if anon.Verdict == replay.Shared {
		anonTrial.Outcome = TrialFail
		return r.refuted(ReasonPublicObject, "the same request without any credentials returns the same object, so it is public and B reading it shows nothing")
	}
	anonTrial.Outcome = TrialPass

	if common := commonCredentials(ownerCreds, otherCreds); len(common) > 0 {
		commonResp, commonTrial, err := r.send(ctx, "shared_credentials", owner.withCredentials(common), nil)
		if err != nil {
			return r.stopped(ctx, err)
		}
		shared := replay.Compare(ownerExchange, asExchange("shared_credentials", owner, commonResp))
		commonTrial.Note = "compared with A: " + string(shared.Verdict)
		if shared.Verdict == replay.Shared {
			commonTrial.Outcome = TrialFail
			return r.refuted(ReasonIdentitiesNotDistinct,
				"the object is still returned with only the credentials A and B have in common (%s). What differs between the two requests does not select the identity, so they are the same user", strings.Join(credentialNames(common), ", "))
		}
		commonTrial.Outcome = TrialPass
	}

	out := r.proven(LevelReplayed, ReasonObjectSharedAcrossIdentities,
		"identity B received the same object as identity A; the same request without credentials did not, nor did it with only the credentials the two have in common")
	out.Assumptions = []string{assumptionDistinctPrincipals, assumptionNotCoOwned}
	return out
}

// asExchange presents a fresh response in the form replay.Compare takes.
func asExchange(id string, req *Request, resp *Response) replay.Exchange {
	path, query, _ := strings.Cut(req.Target, "?")
	return replay.Exchange{
		TrafficID:     id,
		Method:        req.Method,
		Host:          req.HostLine,
		Path:          path,
		RawQuery:      query,
		Status:        resp.Status,
		Headers:       resp.Header,
		Body:          resp.Body,
		BodyTruncated: resp.Truncated,
	}
}

// commonCredentials returns the credential parts both identities carry with
// the same value.
func commonCredentials(a, b map[string]string) map[string]string {
	common := map[string]string{}
	for name, value := range a {
		if other, ok := b[name]; ok && other == value {
			common[name] = value
		}
	}
	return common
}

// credentialNames lists credential parts by name only; values stay out of
// anything that is stored or shown.
func credentialNames(parts map[string]string) []string {
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, strings.Replace(name, ":", " ", 1))
	}
	// Small and only for a message; order it for stable output.
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	return names
}
