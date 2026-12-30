package verify

import (
	"context"
	"net/url"
	"strings"
)

// Reason codes of redirect_target.
const (
	ReasonRedirectsToTarget = "redirects_to_supplied_host"
	ReasonNoRedirect        = "no_redirect_to_supplied_host"
)

// oracleRedirect proves that the target redirects to a host taken from the
// request. Each trial uses a fresh random name under a reserved domain, and the
// redirect is read from the response headers: the verifier never follows it,
// so nothing is ever sent to that name.
func (r *run) oracleRedirect(ctx context.Context) Result {
	rec, base, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if cerr := base.CheckFind(r.claim.Inject.Find); cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	r.level = LevelEvidenceBound

	trials := 2
	if !safeMethod(base.Method) {
		trials = 1
	}
	for i := 1; i <= trials; i++ {
		host := r.rng.nonce(12) + "." + redirectProbeParentZone
		values := map[string]string{placeholderRedirectURL: "https://" + host + "/", placeholderRedirectHost: host}
		req, cerr := base.Substitute(r.claim.Inject.Find, render(r.claim.Inject.Template, values))
		if cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
		resp, trial, err := r.send(ctx, "proof", req, map[string]string{"host": host})
		if err != nil {
			return r.stopped(ctx, err)
		}
		destination := redirectDestination(resp)
		if underHost(redirectHost(destination), host) {
			trial.Outcome = TrialPass
			trial.Note = "redirects to " + clip(destination, 160)
			continue
		}
		trial.Outcome = TrialFail
		if deniedOnReplay(rec, resp) {
			return r.denied(rec, resp)
		}
		if destination == "" {
			trial.Note = "no redirect in the response"
			return r.refuted(ReasonNoRedirect, "trial %d of %d: the response (HTTP %d) has no redirect; the supplied host was %s", i, trials, resp.Status, host)
		}
		trial.Note = "redirects elsewhere: " + clip(destination, 160)
		return r.refuted(ReasonNoRedirect,
			"trial %d of %d: the response redirects to %q, whose host is not the supplied host %s. A supplied address that only appears inside the path or query of a same-site redirect is not an open redirect",
			i, trials, clip(destination, 160), host)
	}
	return r.proven(LevelReplayed, ReasonRedirectsToTarget,
		"in %d of %d trials the target redirected to a random host name the verifier generated for that trial", trials, trials)
}

// underHost reports whether got is host or a name under it. Every name under
// the random host belongs to whoever holds that host, so a redirect to
// app.example.com.<random host>, the way past a check of how the address
// starts, counts like a redirect to the host itself.
func underHost(got, host string) bool {
	got = strings.ToLower(strings.TrimSuffix(got, "."))
	return got != "" && (got == host || strings.HasSuffix(got, "."+host))
}

// RedirectsTo reports whether resp sends a browser to host or to a name under
// it, by a Location or Refresh header, and returns the destination.
func RedirectsTo(resp *Response, host string) (destination string, ok bool) {
	if resp == nil {
		return "", false
	}
	destination = redirectDestination(resp)
	return destination, underHost(redirectHost(destination), strings.ToLower(host))
}

// redirectDestination returns where a response sends the browser: the Location
// of a 3xx response, or the URL of a Refresh header.
func redirectDestination(resp *Response) string {
	if resp.Status >= 300 && resp.Status < 400 {
		if location := strings.TrimSpace(resp.Header.Get("Location")); location != "" {
			return location
		}
	}
	if refresh := resp.Header.Get("Refresh"); refresh != "" {
		if _, rest, ok := strings.Cut(refresh, ";"); ok {
			rest = strings.TrimSpace(rest)
			if len(rest) > 4 && strings.EqualFold(rest[:4], "url=") {
				return strings.Trim(strings.TrimSpace(rest[4:]), `"'`)
			}
		}
	}
	return ""
}

// redirectHost returns the host a browser would navigate to for destination,
// or "" when it stays on the current site. Browsers read a backslash as a
// slash in http and https URLs, so the same is done here.
func redirectHost(destination string) string {
	destination = strings.ReplaceAll(strings.TrimSpace(destination), `\`, "/")
	if destination == "" {
		return ""
	}
	u, err := url.Parse(destination)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "", "http", "https":
		return u.Hostname()
	}
	return ""
}
