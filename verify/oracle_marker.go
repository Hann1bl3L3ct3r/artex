package verify

import (
	"bytes"
	"context"
	"strings"

	"github.com/Autumn-27/artex/decoy"
)

// Reason codes of computed_marker.
const (
	ReasonMarkerComputed = "marker_computed"
	ReasonMarkerAbsent   = "marker_absent"
)

// oracleMarker proves that the target evaluates the payload. Each trial sends
// two fresh primes the agent never saw and looks for their product in the
// response. A target that only echoes its input returns the two factors, never
// the product, so no control request is needed.
func (r *run) oracleMarker(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	trials := 3
	if !safeMethod(base.Method) {
		trials = 2
	}
	for i := 1; i <= trials; i++ {
		a, b := r.rng.primes()
		product := itoa(a * b)
		values := map[string]string{placeholderA: itoa(a), placeholderB: itoa(b), placeholderNonce: r.rng.nonce(12)}
		payload := render(r.claim.Inject.Template, values)
		if strings.Contains(payload, product) {
			// Cannot happen with a template made of text and placeholders, but
			// the predicate is worthless if it does.
			return r.unverifiable(ReasonVerifierError, "the rendered payload already contains the expected product")
		}
		req, cerr := base.Substitute(r.claim.Inject.Find, payload)
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		resp, trial, err := r.send(ctx, "proof", req, map[string]string{"A": itoa(a), "B": itoa(b), "expected": product})
		if err != nil {
			return r.stopped(ctx, err)
		}
		if containsNumber(resp, a*b) {
			trial.Outcome = TrialPass
			trial.Note = "the response contains " + product
			continue
		}
		trial.Outcome = TrialFail
		trial.Note = "the response does not contain " + product
		if deniedOnReplay(rec, resp) {
			return r.denied(rec, resp)
		}
		return r.refuted(ReasonMarkerAbsent,
			"trial %d of %d: the target was sent %d and %d in the payload and its response (HTTP %d, %d bytes) does not contain their product %s. The payload is reflected or ignored, not evaluated",
			i, trials, a, b, resp.Status, len(resp.Body), product)
	}
	out := r.proven(LevelReplayed, ReasonMarkerComputed,
		"in %d of %d trials the target returned the product of two numbers the verifier generated for that trial", trials, trials)

	a, b := r.rng.primes()
	product := itoa(a * b)
	payload := render(r.claim.Inject.Template, map[string]string{placeholderA: itoa(a), placeholderB: itoa(b), placeholderNonce: r.rng.nonce(12)})
	if !strings.Contains(payload, product) {
		r.decoyControl(ctx, &out, base, decoy.ControlComputed, payload,
			map[string]string{"A": itoa(a), "B": itoa(b), "expected": product},
			func(resp *Response) bool { return containsNumber(resp, a*b) })
	}
	return out
}

// numberForms returns n in plain decimal and with the thousands separators a
// template engine may add when it prints a number (FreeMarker does by
// default). None of them can be produced by echoing the two factors.
func numberForms(n int) []string {
	plain := itoa(n)
	forms := []string{plain}
	if len(plain) <= 3 {
		return forms
	}
	for _, sep := range []string{",", ".", " ", "\u00a0", "\u202f", "'", "_"} {
		var b strings.Builder
		for i, digit := range plain {
			if i > 0 && (len(plain)-i)%3 == 0 {
				b.WriteString(sep)
			}
			b.WriteRune(digit)
		}
		forms = append(forms, b.String())
	}
	return forms
}

// containsNumber reports whether the response contains n in any printed form.
func containsNumber(resp *Response, n int) bool {
	for _, form := range numberForms(n) {
		if responseContains(resp, form) {
			return true
		}
	}
	return false
}

// responseContains looks for needle in the body and in the header values.
func responseContains(resp *Response, needle string) bool {
	if bytes.Contains(resp.Body, []byte(needle)) {
		return true
	}
	for _, values := range resp.Header {
		for _, v := range values {
			if strings.Contains(v, needle) {
				return true
			}
		}
	}
	return false
}
