package verify

import (
	"context"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Reason codes of cors_grant.
const (
	ReasonCORSGrants  = "grants_credentialed_access"
	ReasonCORSNoGrant = "no_credentialed_grant"
	ReasonCORSOwnSite = "origin_is_the_targets_own_site"

	corsNullOrigin = "null"
)

// oracleCORS proves that the target lets a foreign site read its responses
// with the visitor's credentials: it answers an Origin the verifier made up
// with that same origin in Access-Control-Allow-Origin, and with
// Access-Control-Allow-Credentials: true. A browser needs both before it
// hands a response of a credentialed request to the calling page.
//
// The origin is written by the claim's template, so a check that only looks
// at the start or the end of the Origin can be shown too: the random part
// then sits where the application does not look.
func (r *run) oracleCORS(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	find, tmpl := r.claim.Inject.Find, r.claim.Inject.Template
	// The null origin has no random part: the recorded request is sent again
	// as it is, and nothing has to be found in it.
	null := tmpl == corsNullOrigin
	switch {
	case null:
		if strings.TrimSpace(base.Get("Origin")) != corsNullOrigin {
			return r.unverifiable(ReasonInvalidClaim, "a claim for the null origin needs a recorded request that carries the header Origin: null")
		}
	default:
		if cerr := base.CheckFind(find); cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		if !strings.Contains(base.Get("Origin"), find) {
			return r.unverifiable(ReasonInvalidClaim, "inject.find must be the value of the Origin header of the recorded request, or a part of it")
		}
	}
	r.level = LevelEvidenceBound

	trials := 2
	if !safeMethod(base.Method) || null {
		// A second identical request would show nothing the first did not.
		trials = 1
	}
	for i := 1; i <= trials; i++ {
		values := map[string]string{
			placeholderOriginHost: r.rng.nonce(12) + "." + redirectProbeParentZone,
			placeholderNonce:      r.rng.nonce(12),
		}
		req := base.Clone()
		if !null {
			var cerr *ClaimError
			if req, cerr = base.Substitute(find, render(tmpl, values)); cerr != nil {
				return r.unverifiable(cerr.Code, "%s", cerr.Detail)
			}
		}
		origin := strings.TrimSpace(req.Get("Origin"))
		if site, own := ownSite(origin, base.Authority); own {
			return r.unverifiable(ReasonCORSOwnSite,
				"the origin the template writes (%s) belongs to the target's own site %s. Trusting its own names is not this class: the claim is that a site anyone can register is trusted. Put the random part where it makes a foreign domain",
				clip(origin, 120), site)
		}
		resp, trial, err := r.send(ctx, "proof", req, map[string]string{"origin": origin})
		if err != nil {
			return r.stopped(ctx, err)
		}
		allowed := resp.Header.Values("Access-Control-Allow-Origin")
		granted := len(allowed) == 1 && strings.TrimSpace(allowed[0]) == origin
		credentials := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")) == "true"
		if granted && credentials {
			trial.Outcome = TrialPass
			trial.Note = "allows the origin with credentials"
			continue
		}
		trial.Outcome = TrialFail
		if deniedOnReplay(rec, resp) {
			return r.denied(rec, resp)
		}
		switch {
		case granted:
			trial.Note = "allows the origin, without credentials"
			return r.refuted(ReasonCORSNoGrant,
				"trial %d of %d: the response allows the origin %s but does not send Access-Control-Allow-Credentials: true, so a browser attaches no cookies and the calling page reads only what an anonymous request gets",
				i, trials, origin)
		case len(allowed) == 0:
			trial.Note = "no Access-Control-Allow-Origin"
		default:
			trial.Note = "Access-Control-Allow-Origin: " + clip(strings.Join(allowed, ", "), 120)
		}
		return r.refuted(ReasonCORSNoGrant, "trial %d of %d: the response (HTTP %d) does not allow the origin %s; %s", i, trials, resp.Status, origin, trial.Note)
	}

	out := r.proven(LevelReplayed, ReasonCORSGrants,
		"in %d of %d trials the target answered an origin the verifier made up with the same origin in Access-Control-Allow-Origin and with Access-Control-Allow-Credentials: true", trials, trials)
	if null {
		out.Detail = "the target answered the null origin with Access-Control-Allow-Origin: null and Access-Control-Allow-Credentials: true. A page in a sandboxed frame sends that origin"
	}
	if len(base.credentialParts()) == 0 {
		out.Assumptions = append(out.Assumptions,
			"The recorded request carries no cookie and no authorization header. The grant is proven; what a signed-in visitor's browser can be made to read through it is not.")
	}
	return out
}

// ownSite reports whether origin names the target itself or a name under the
// target's registrable domain, and returns that site. A null origin and an
// origin that is not a URL are not the target's.
func ownSite(origin, authority string) (site string, own bool) {
	if origin == corsNullOrigin {
		return "", false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	target := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		target = h
	}
	target = strings.ToLower(strings.TrimSuffix(strings.Trim(target, "[]"), "."))
	if host == target {
		return target, true
	}
	if net.ParseIP(target) != nil || net.ParseIP(host) != nil {
		return "", false
	}
	site, err = publicsuffix.EffectiveTLDPlusOne(target)
	if err != nil {
		// A name the suffix list cannot place, such as an internal one: its
		// own subdomains are the only names known to belong to it.
		site = target
	}
	return site, host == site || strings.HasSuffix(host, "."+site)
}
