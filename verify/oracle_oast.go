package verify

import (
	"context"
	"errors"
	"strings"
)

// Reason codes of oast_callback.
const (
	ReasonCallbackReceived      = "callback_received"
	ReasonNoCallback            = "no_callback"
	ReasonCallbackFromSelf      = "callback_from_self"
	ReasonCallbackWithoutMarker = "callback_without_marker"
	ReasonOASTUnavailable       = "oast_unavailable"
	ReasonOASTHostUnavailable   = "oast_host_unavailable"
)

// oracleOAST proves that the target reached a callback address minted for this
// one trial. For classes that claim execution the callback must also carry the
// product of two fresh primes: a feature that merely fetches URLs it is given
// can produce a callback, but it cannot do the arithmetic.
func (r *run) oracleOAST(ctx context.Context) Result {
	_, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	if r.deps.OAST == nil {
		return r.unverifiable(ReasonOASTUnavailable, "no callback listener is running, so an out-of-band proof cannot be collected. Use another oracle the class accepts, or ask the operator to enable the listener")
	}
	token, err := r.deps.OAST.Mint(ctx, "proof "+r.claim.Class)
	if err != nil {
		if errors.Is(err, ErrOASTUnavailable) {
			return r.unverifiable(ReasonOASTUnavailable, "the callback listener has no address the target can reach. Use another oracle the class accepts, or ask the operator to publish the listener")
		}
		return r.unverifiable(ReasonOASTUnavailable, "a callback token could not be minted: %v", err)
	}
	template := r.claim.Inject.Template
	if strings.Contains(template, placeholderOASTHost) && token.Host == "" {
		return r.unverifiable(ReasonOASTHostUnavailable, "the template uses %s but no callback DNS zone is configured; use %s instead", placeholderOASTHost, placeholderOASTURL)
	}

	needMarker := !outboundOnlyClasses[r.claim.Class]
	a, b := r.rng.primes()
	values := map[string]string{
		placeholderOASTURL:  token.URL,
		placeholderOASTHost: token.Host,
		placeholderA:        itoa(a),
		placeholderB:        itoa(b),
		placeholderNonce:    r.rng.nonce(12),
	}
	req, cerr := base.Substitute(r.claim.Inject.Find, render(template, values))
	if cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	shown := map[string]string{"callback": token.URL}
	if needMarker {
		shown["A"], shown["B"], shown["expected"] = itoa(a), itoa(b), itoa(a*b)
	}
	_, _, err = r.send(ctx, "proof", req, shown)
	if err != nil {
		var h *halt
		if errors.As(err, &h) || ctx.Err() != nil {
			return r.stopped(ctx, err)
		}
		// A blind payload often leaves the HTTP request hanging or reset. The
		// callback is what counts, so keep waiting for it.
	}

	var afterID int64
	sawSelf, sawBare := false, false
	deadline := r.deps.Now().Add(r.deps.OASTWait)
	for {
		interactions, perr := r.deps.OAST.Poll(ctx, token.Token, afterID)
		if perr != nil {
			return r.unverifiable(ReasonOASTUnavailable, "the callback listener could not be read: %v", perr)
		}
		for _, in := range interactions {
			if in.ID > afterID {
				afterID = in.ID
			}
			switch {
			case in.Self:
				sawSelf = true
				r.note("callback", TrialFail, "ignored a %s callback that the platform sent itself (peer %s)", in.Proto, in.Peer)
			case needMarker && !interactionCarries(in, a*b):
				sawBare = true
				r.note("callback", TrialFail, "a %s callback arrived from %s without the computed value %d (path %q)", in.Proto, in.Peer, a*b, clip(in.Path, 120))
			default:
				r.note("callback", TrialPass, "%s callback from %s, path %q", in.Proto, in.Peer, clip(in.Path, 120))
				if needMarker {
					return r.proven(LevelOutOfBand, ReasonCallbackReceived,
						"the target called a one-time address minted for this trial and the callback carried %d, the product of two numbers the verifier generated", a*b)
				}
				return r.proven(LevelOutOfBand, ReasonCallbackReceived, "the target called a one-time address minted for this trial")
			}
		}
		if !r.deps.Now().Before(deadline) {
			break
		}
		if serr := r.deps.Sleep(ctx, r.deps.OASTPoll); serr != nil {
			return r.stopped(ctx, serr)
		}
	}

	switch {
	case sawBare:
		return r.refuted(ReasonCallbackWithoutMarker,
			"a callback arrived but it did not carry %d, the product of the trial's two numbers. That shows the target fetches the address, not that it executes the payload; report it as ssrf, or fix the payload so it appends the product to the callback path", a*b)
	case sawSelf:
		return r.refuted(ReasonCallbackFromSelf, "the only callbacks for this trial came from the platform itself, not from the target")
	}
	return r.refuted(ReasonNoCallback,
		"no callback arrived within %s of sending the payload. If the target cannot reach the listener at all, use another oracle the class accepts", r.deps.OASTWait)
}

// interactionCarries reports whether a callback carries n anywhere the target
// controls: the path and query, the host name, or the body.
func interactionCarries(in Interaction, n int) bool {
	want := itoa(n)
	return strings.Contains(in.Path, want) || strings.Contains(in.Host, want) || strings.Contains(in.Body, want)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
