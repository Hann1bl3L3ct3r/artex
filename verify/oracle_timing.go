package verify

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Reason codes of timing_differential.
const (
	ReasonDelayFollowsPayload = "delay_follows_payload"
	ReasonNoDoseResponse      = "no_dose_response"
)

// The delays, in seconds, each repetition asks for.
var timingDelays = []int{0, 3, 6}

const (
	timingRepetitions = 2
	// The measured extra latency must be at least this share of the delay
	// asked for.
	timingMinShare = 0.8
	// The extra latency at 6 s must be about twice that at 3 s. A payload that
	// is evaluated once per row multiplies both by the same factor, so the
	// ratio still holds; random latency rarely satisfies it twice.
	timingMinRatio = 1.6
	timingMaxRatio = 2.4
)

// oracleTiming proves that a delay written into the payload sets the response
// time. One slow answer proves nothing, so the test is a dose-response: two
// repetitions of 0, 3 and 6 seconds in random order, and in both the latency
// has to rise with the delay asked for, in proportion.
func (r *run) oracleTiming(ctx context.Context) Result {
	_, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	var failures []string
	for rep := 1; rep <= timingRepetitions; rep++ {
		latency := map[int]time.Duration{}
		var repTrials []*Trial
		for _, delay := range r.rng.shuffled(timingDelays) {
			payload := render(r.claim.Inject.Template, map[string]string{placeholderDelay: itoa(delay)})
			req, cerr := base.Substitute(r.claim.Inject.Find, payload)
			if cerr != nil {
				return r.unverifiable(cerr.Code, "%s", cerr.Detail)
			}
			resp, trial, err := r.send(ctx, fmt.Sprintf("delay_%ds", delay), req, map[string]string{"DELAY": itoa(delay), "repetition": itoa(rep)})
			if err != nil {
				return r.stopped(ctx, err)
			}
			latency[delay] = resp.Latency
			repTrials = append(repTrials, trial)
		}
		ok, why := doseResponse(latency)
		for _, t := range repTrials {
			t.Outcome = TrialPass
			if !ok {
				t.Outcome = TrialFail
			}
		}
		if !ok {
			failures = append(failures, fmt.Sprintf("repetition %d: %s", rep, why))
		}
	}
	if len(failures) > 0 {
		return r.refuted(ReasonNoDoseResponse,
			"the response time does not follow the delay in the payload (%s). The endpoint may simply be slow or uneven", strings.Join(failures, "; "))
	}
	return r.proven(LevelReplayed, ReasonDelayFollowsPayload,
		"in %d of %d repetitions the response time rose with the delay written into the payload (0, 3 and 6 s, sent in random order), in proportion", timingRepetitions, timingRepetitions)
}

// doseResponse checks one repetition. latency maps a requested delay in
// seconds to the measured response time.
func doseResponse(latency map[int]time.Duration) (bool, string) {
	base := latency[0]
	extra3 := latency[3] - base
	extra6 := latency[6] - base
	measured := fmt.Sprintf("0 s -> %d ms, 3 s -> %d ms, 6 s -> %d ms", base.Milliseconds(), latency[3].Milliseconds(), latency[6].Milliseconds())
	if extra3 < time.Duration(timingMinShare*3*float64(time.Second)) {
		return false, measured + "; a 3 s delay added less than 2.4 s"
	}
	if extra6 < time.Duration(timingMinShare*6*float64(time.Second)) {
		return false, measured + "; a 6 s delay added less than 4.8 s"
	}
	ratio := float64(extra6) / float64(extra3)
	if ratio < timingMinRatio || ratio > timingMaxRatio {
		return false, fmt.Sprintf("%s; the 6 s delay added %.1f times what the 3 s delay added, not about twice", measured, ratio)
	}
	return true, measured
}
