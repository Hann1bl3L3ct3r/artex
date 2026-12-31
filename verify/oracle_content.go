package verify

import (
	"context"

	"github.com/Autumn-27/artex/decoy"
)

// Reason codes of content_match.
const (
	ReasonResourceReturned       = "resource_returned"
	ReasonRecordedNoMatch        = "recorded_response_no_match"
	ReasonResourceNotReturned    = "resource_not_returned"
	ReasonControlMatched         = "control_matched"
	assumptionContentNotByDesign = "The endpoint does not serve this content for this parameter value by design."
)

// oracleContent proves that the payload makes the target return a known
// resource. The proof request is the recorded one, unchanged. Two controls
// follow: the harmless value the agent named, and a random value the agent did
// not choose. Neither may return the resource; that is what separates "this
// payload reads the file" from "this page always shows that text".
//
// It is the weakest oracle: it reads content, it does not compute anything.
func (r *run) oracleContent(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	res := resources[r.claim.Resource]
	switch {
	case res.match(rec.RespBody):
		r.level = LevelEvidenceBound
	case rec.RespTruncated:
		// The stored copy cannot say no: the replay below decides alone.
		r.note("recorded", TrialInfo, "the recorded response is stored truncated and was not checked")
	case rec.RespEncoding != "":
		r.note("recorded", TrialInfo, "the recorded response is stored with content coding %q and was not checked", rec.RespEncoding)
	default:
		return r.refuted(ReasonRecordedNoMatch,
			"the recorded response of %s does not contain %s. Name the exchange whose response shows it", r.claim.ProofTrafficID, res.describe)
	}

	resp, trial, err := r.send(ctx, "proof", base.Clone(), nil)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if !res.match(resp.Body) {
		trial.Outcome = TrialFail
		trial.Note = "the response does not contain the resource"
		if deniedOnReplay(rec, resp) {
			return r.denied(rec, resp)
		}
		return r.refuted(ReasonResourceNotReturned,
			"replaying the recorded request returned HTTP %d (%d bytes) without %s", resp.Status, len(resp.Body), res.describe)
	}
	trial.Outcome = TrialPass
	trial.Note = "the response contains the resource"

	controls := []struct{ role, value string }{
		{"control", r.claim.ControlTemplate},
		{"control_random", r.rng.nonce(12)},
	}
	for _, control := range controls {
		req, cerr := base.Substitute(r.claim.Inject.Find, control.value)
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		resp, trial, err := r.send(ctx, control.role, req, map[string]string{"value": control.value})
		if err != nil {
			return r.stopped(ctx, err)
		}
		if res.match(resp.Body) {
			trial.Outcome = TrialFail
			trial.Note = "the control response also contains the resource"
			return r.refuted(ReasonControlMatched,
				"the response contains %s even when the payload is replaced by %q, so the payload is not what makes it appear", res.describe, control.value)
		}
		trial.Outcome = TrialPass
		trial.Note = "the control response does not contain the resource"
	}

	out := r.proven(LevelReplayed, ReasonResourceReturned,
		"the recorded request returned %s; the same request with a harmless value and with a random value did not", res.describe)
	out.Assumptions = []string{assumptionContentNotByDesign}
	r.decoyControl(ctx, &out, base, decoy.ControlResource, r.claim.Inject.Find, nil,
		func(resp *Response) bool { return res.match(resp.Body) })
	return out
}
