package verify

import (
	"context"
	"fmt"
)

// Reason codes of boolean_differential.
const (
	ReasonConditionControlsResponse = "condition_controls_response"
	ReasonNoDifference              = "no_difference"
	ReasonUnstableResponses         = "unstable_responses"
	ReasonTrueVariantRejected       = "true_variant_rejected"
)

// oracleBoolean proves that a condition inside the payload decides the
// response. The two templates are identical except that one compares a number
// with itself and the other with a different number, so the only thing that
// can separate the responses is the target evaluating that comparison.
//
// Before two responses are compared, every form in which the payload could be
// echoed is removed and the trial's random numbers are replaced by a constant.
// An endpoint that prints its input back therefore gives the same fingerprint
// for both variants and is refuted.
func (r *run) oracleBoolean(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	pairs := 3
	if !safeMethod(base.Method) {
		pairs = 2
	}
	var trueFP, falseFP []string
	for i := 0; i < pairs*2; i++ {
		isTrue := i%2 == 0
		n, m := r.rng.numbers()
		template, role := r.claim.FalseTemplate, "false"
		if isTrue {
			template, role = r.claim.TrueTemplate, "true"
		}
		payload := render(template, map[string]string{placeholderN: itoa(n), placeholderM: itoa(m)})
		req, cerr := base.Substitute(r.claim.Inject.Find, payload)
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		values := map[string]string{"N": itoa(n)}
		if !isTrue {
			values["M"] = itoa(m)
		}
		resp, trial, err := r.send(ctx, role, req, values)
		if err != nil {
			return r.stopped(ctx, err)
		}
		if isTrue && deniedOnReplay(rec, resp) {
			trial.Outcome = TrialFail
			return r.denied(rec, resp)
		}
		if isTrue && resp.Status >= 400 {
			// A filter that blocks "n=n" but lets "n=m" through would otherwise
			// look exactly like an injectable condition.
			trial.Outcome = TrialFail
			trial.Note = "the true variant was answered with an error status"
			return r.unverifiable(ReasonTrueVariantRejected,
				"the true variant got HTTP %d. A true condition must return the normal page; an error here usually means a filter blocked the payload, which says nothing about injection", resp.Status)
		}
		fp := fingerprint(resp, payload, itoa(n), itoa(m))
		trial.Note = "fingerprint " + fp[:min(len(fp), 20)]
		if isTrue {
			trueFP = append(trueFP, fp)
		} else {
			falseFP = append(falseFP, fp)
		}
	}

	if !allEqual(trueFP) || !allEqual(falseFP) {
		return r.unverifiable(ReasonUnstableResponses,
			"the responses change from request to request even when the condition is the same (%s), so a difference between the variants cannot be attributed to the condition. Use timing_differential or another oracle the class accepts",
			describeStability(trueFP, falseFP))
	}
	if trueFP[0] == falseFP[0] {
		for _, t := range r.trials {
			t.Outcome = TrialFail
		}
		return r.refuted(ReasonNoDifference,
			"the true and the false variant got the same response in all %d trials once the echoed payload was removed. The condition is not evaluated by the target", pairs*2)
	}
	for _, t := range r.trials {
		t.Outcome = TrialPass
	}
	return r.proven(LevelReplayed, ReasonConditionControlsResponse,
		"%d true and %d false variants, each with fresh numbers: every true variant got one response, every false variant got another, and the two differ", pairs, pairs)
}

func allEqual(values []string) bool {
	for _, v := range values[1:] {
		if v != values[0] {
			return false
		}
	}
	return true
}

func describeStability(trueFP, falseFP []string) string {
	distinct := func(values []string) int {
		seen := map[string]bool{}
		for _, v := range values {
			seen[v] = true
		}
		return len(seen)
	}
	return fmt.Sprintf("%d distinct responses among %d true variants, %d among %d false variants",
		distinct(trueFP), len(trueFP), distinct(falseFP), len(falseFP))
}
