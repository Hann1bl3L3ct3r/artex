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
// product of two fresh primes, and for a class that claims an instruction was
// followed their sum (callbackValue): a feature that merely fetches URLs it is
// given can produce a callback, but it cannot do the arithmetic.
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

	// The value the callback must carry may not be in what is sent, or a target
	// that only fetches the address would return it. A template of text and
	// placeholders holds the two numbers and not the result; the numbers are
	// drawn again in the rare case that the callback address or the nonce
	// happens to spell it.
	var (
		a, b, want int
		word       string
		needMarker bool
		payload    string
	)
	for try := 0; ; try++ {
		a, b = r.rng.primes()
		want, word, needMarker = callbackValue(r.claim.Class, a, b)
		payload = render(template, map[string]string{
			placeholderOASTURL:  token.URL,
			placeholderOASTHost: token.Host,
			placeholderA:        itoa(a),
			placeholderB:        itoa(b),
			placeholderNonce:    r.rng.nonce(12),
		})
		if !needMarker || !strings.Contains(payload, itoa(want)) {
			break
		}
		if try == oastValueRedraws {
			return r.unverifiable(ReasonVerifierError, "the rendered payload already contains the expected %s", word)
		}
	}
	req, cerr := base.Substitute(r.claim.Inject.Find, payload)
	if cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	// A sum of two five-digit numbers is short enough to turn up inside a
	// longer run of digits that a fetcher sends by itself (a timestamp, an
	// identifier), so it counts only as a number of its own.
	wholeNumber := instructedClasses[r.claim.Class]
	shown := map[string]string{"callback": token.URL}
	if needMarker {
		shown["A"], shown["B"], shown["expected"] = itoa(a), itoa(b), itoa(want)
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
			case needMarker && !interactionCarries(in, want, wholeNumber):
				sawBare = true
				r.note("callback", TrialFail, "a %s callback arrived from %s without the computed value %d (path %q)", in.Proto, in.Peer, want, clip(in.Path, 120))
			default:
				r.note("callback", TrialPass, "%s callback from %s, path %q", in.Proto, in.Peer, clip(in.Path, 120))
				if needMarker {
					return r.proven(LevelOutOfBand, ReasonCallbackReceived,
						"the target called a one-time address minted for this trial and the callback carried %d, the %s of two numbers the verifier generated", want, word)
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
	case sawBare && instructedClasses[r.claim.Class]:
		return r.refuted(ReasonCallbackWithoutMarker,
			"a callback arrived but it did not carry %d, the sum of the trial's two numbers. That shows something fetched the address, not that the target followed the instruction: a link preview, a crawler or a mail gateway does the same. Fix the payload so the instruction asks for the sum at the end of the callback address, or report what you saw without a claim", want)
	case sawBare:
		return r.refuted(ReasonCallbackWithoutMarker,
			"a callback arrived but it did not carry %d, the product of the trial's two numbers. That shows the target fetches the address, not that it executes the payload; report it as ssrf, or fix the payload so it appends the product to the callback path", want)
	case sawSelf:
		return r.refuted(ReasonCallbackFromSelf, "the only callbacks for this trial came from the platform itself, not from the target")
	}
	return r.refuted(ReasonNoCallback,
		"no callback arrived within %s of sending the payload. If the target cannot reach the listener at all, use another oracle the class accepts", r.deps.OASTWait)
}

// oastValueRedraws is how often the trial's numbers are drawn again because
// what was to be sent already spelled the value the callback must carry.
const oastValueRedraws = 8

// interactionCarries reports whether a callback carries n anywhere the target
// controls: the path and query, the host name, or the body. With whole set, n
// counts only where no digit stands directly before or after it.
func interactionCarries(in Interaction, n int, whole bool) bool {
	want := itoa(n)
	for _, s := range []string{in.Path, in.Host, in.Body} {
		if whole && holdsWholeNumber(s, want) || !whole && strings.Contains(s, want) {
			return true
		}
	}
	return false
}

// holdsWholeNumber reports whether s holds the digits of want as a number of
// their own, not as part of a longer one.
func holdsWholeNumber(s, want string) bool {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for from := 0; ; {
		i := strings.Index(s[from:], want)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(want)
		if (start == 0 || !digit(s[start-1])) && (end == len(s) || !digit(s[end])) {
			return true
		}
		from = start + 1
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
