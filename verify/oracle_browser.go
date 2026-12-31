package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// browser_exec: script injection is real when a browser that loads the page
// runs the injected script in the target's origin. The verifier gives the
// payload a function name nobody has seen before, loads the page in a headless
// browser that exposes a function of that name, and asks whether it was
// called and from which frame. Markup that is reflected as text, stripped,
// blocked by the page's content security policy or run in a sandboxed frame
// of another origin does not call it from the target's origin.

const (
	ReasonScriptExecuted    = "script_executed"
	ReasonScriptNotExecuted = "script_not_executed"
	ReasonScriptOtherOrigin = "script_ran_in_other_origin"
	ReasonBrowserMissing    = "browser_unavailable"
	ReasonBrowserFailed     = "browser_failed"
	ReasonViewNotGET        = "view_not_get"

	placeholderXSSFn = "${XSS_FN}"
	classXSSStored   = "xss_stored"
	classXSSDOM      = "xss_dom"

	maxFragmentBytes = 4 << 10
)

// ErrBrowserUnavailable is returned by Browser.Visit when no headless browser
// can be started here (the bare binary outside the image, for one).
var ErrBrowserUnavailable = errors.New("no headless browser available")

// Visit is one page load.
type Visit struct {
	// Request is the navigation: method, target, headers and body. Its
	// credentials are the session the page is loaded with.
	Request *Request
	// Fragment is appended to the URL after "#". It never reaches the server.
	Fragment string
	// Function is the name the browser exposes to every frame of the page.
	Function string
}

// ScriptCall is one call of the exposed function.
type ScriptCall struct {
	FrameURL string
}

// VisitResult is what the browser saw.
type VisitResult struct {
	Calls    []ScriptCall
	Status   int         // status of the main document; 0 when it never arrived
	Header   http.Header // headers of the main document
	Body     []byte      // main document, capped by the browser
	FinalURL string
	Blocked  int    // requests the browser refused because they left the target's host
	NavError string // why the navigation did not finish, "" when it did
	// Refused says why the page itself was not requested from the target: it
	// redirected to another host, or the task stopped. "" when it was loaded.
	Refused string
	Latency time.Duration
}

// Browser loads a page for browser_exec. Implementations keep every request of
// the visit on the host of Visit.Request.
type Browser interface {
	Visit(ctx context.Context, v Visit) (VisitResult, error)
}

func (c Claim) validateBrowser() *ClaimError {
	if err := checkTrafficID("proof_traffic_id", c.ProofTrafficID); err != nil {
		return err
	}
	if c.Inject != nil {
		if err := checkTemplate("inject.find", c.Inject.Find); err != nil {
			return err
		}
		if len(placeholdersIn(c.Inject.Find)) > 0 {
			return claimErr(ReasonInvalidClaim, "inject.find is the payload as it was sent and must not contain placeholders")
		}
		if err := checkTemplate("inject.template", c.Inject.Template); err != nil {
			return err
		}
		if err := checkPlaceholders("inject.template", c.Inject.Template, placeholderXSSFn, placeholderNonce); err != nil {
			return err
		}
	}
	if c.Fragment != "" {
		if c.Class != classXSSDOM {
			return claimErr(ReasonInvalidClaim, "fragment belongs to class %s only", classXSSDOM)
		}
		if len(c.Fragment) > maxFragmentBytes {
			return claimErr(ReasonInvalidClaim, "fragment is longer than %d bytes", maxFragmentBytes)
		}
		if err := checkPlaceholders("fragment", c.Fragment, placeholderXSSFn, placeholderNonce); err != nil {
			return err
		}
	}
	switch c.Class {
	case classXSSStored:
		if c.Inject == nil {
			return claimErr(ReasonInvalidClaim, "inject is required: proof_traffic_id is the request that stores the payload, inject says where the payload sits in it")
		}
		if err := checkTrafficID("view_traffic_id", c.ViewTrafficID); err != nil {
			return err
		}
		if c.ViewTrafficID == c.ProofTrafficID {
			return claimErr(ReasonInvalidClaim, "view_traffic_id is the page that shows the stored payload and must differ from proof_traffic_id, the request that stores it")
		}
	default:
		if c.ViewTrafficID != "" {
			return claimErr(ReasonInvalidClaim, "view_traffic_id belongs to class %s only", classXSSStored)
		}
		if c.Inject == nil && c.Fragment == "" {
			if c.Class == classXSSDOM {
				return claimErr(ReasonInvalidClaim, "class %s needs inject, fragment or both", classXSSDOM)
			}
			return claimErr(ReasonInvalidClaim, "inject is required: {find, template}")
		}
	}
	inTemplate := c.Inject != nil && strings.Contains(c.Inject.Template, placeholderXSSFn)
	if !inTemplate && !strings.Contains(c.Fragment, placeholderXSSFn) {
		return claimErr(ReasonInvalidClaim,
			"the payload must call %s: write it where your own call (alert, print, fetch) was, for example <img src=x onerror=%s()>. The server names the function and looks for a call from the target's origin",
			placeholderXSSFn, placeholderXSSFn)
	}
	if c.Service != "" || c.Target != "" || c.Username != "" || c.Password != "" || c.Database != "" || c.Domain != "" || c.NTHash != "" {
		return claimErr(ReasonInvalidClaim, "service, target, username, password, database, domain and nt_hash belong to auth_check only")
	}
	return nil
}

// originOf returns scheme://host[:port] of a URL, lower-cased and without a
// default port, or "" when rawURL is not an http(s) URL.
func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port == "" || (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

func (r *run) oracleBrowser(ctx context.Context) Result {
	if r.deps.Browser == nil {
		return r.unverifiable(ReasonBrowserMissing, "this build has no headless browser to load the page with; the finding stays unverified for operator review")
	}
	rec, nav, err := r.load(ctx, "proof_traffic_id", r.claim.ProofTrafficID)
	if err != nil {
		return r.stopped(ctx, err)
	}
	if r.claim.Inject != nil {
		if cerr := nav.CheckFind(r.claim.Inject.Find); cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
	}
	var view *Request
	if r.claim.Class == classXSSStored {
		if _, view, err = r.load(ctx, "view_traffic_id", r.claim.ViewTrafficID); err != nil {
			return r.stopped(ctx, err)
		}
		if view.Method != http.MethodGet {
			return r.unverifiable(ReasonViewNotGET, "view_traffic_id is a %s request; name the GET request of the page that shows the stored payload", view.Method)
		}
	}
	r.level = LevelEvidenceBound

	// A fresh name for every run: the page cannot contain a call to it unless
	// the payload the verifier just rendered put it there.
	fn := "v" + r.rng.nonce(17)
	values := map[string]string{placeholderXSSFn: fn, placeholderNonce: r.rng.nonce(12)}
	if r.claim.Inject != nil {
		var cerr *ClaimError
		if nav, cerr = nav.Substitute(r.claim.Inject.Find, render(r.claim.Inject.Template, values)); cerr != nil {
			return r.unverifiable(cerr.Code, "%s", cerr.Detail)
		}
	}
	if view != nil {
		resp, trial, serr := r.send(ctx, "store", nav, map[string]string{"function": fn})
		if serr != nil {
			return r.stopped(ctx, serr)
		}
		trial.Note = fmt.Sprintf("the request that stores the payload got HTTP %d", resp.Status)
		if deniedOnReplay(rec, resp) {
			trial.Outcome = TrialFail
			return r.denied(rec, resp)
		}
		nav = view
	}

	if len(r.sent) >= r.deps.MaxRequests {
		return r.unverifiable(ReasonBudgetExhausted, "the verification reached its limit of %d requests", r.deps.MaxRequests)
	}
	fragment := render(r.claim.Fragment, values)
	shown := nav.URL()
	if fragment != "" {
		shown += "#" + fragment
	}
	trial := &Trial{Seq: len(r.trials) + 1, Role: "visit", Method: nav.Method, URL: shown, Values: map[string]string{"function": fn}, Outcome: TrialInfo}
	r.trials = append(r.trials, trial)
	if r.deps.Gate != nil {
		if gerr := r.deps.Gate(ctx, nav); gerr != nil {
			trial.Outcome, trial.Note = TrialError, "not loaded: "+gerr.Error()
			return r.unverifiable(ReasonOutOfScope, "the verifier did not load the page: %v", gerr)
		}
	}
	at := r.deps.Now()
	res, err := r.deps.Browser.Visit(ctx, Visit{Request: nav, Fragment: fragment, Function: fn})
	if err != nil {
		trial.Outcome, trial.Note = TrialError, "no page: "+clip(err.Error(), 200)
		switch {
		case errors.Is(err, ErrBrowserUnavailable):
			return r.unverifiable(ReasonBrowserMissing, "no headless browser could be started here (%s); the finding stays unverified for operator review", clip(err.Error(), 200))
		case ctx.Err() != nil:
			return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
		}
		return r.unverifiable(ReasonBrowserFailed, "the headless browser did not finish the visit: %s", clip(err.Error(), 200))
	}
	resp := &Response{Status: res.Status, Header: res.Header, Body: res.Body, Latency: res.Latency}
	if resp.Header == nil {
		resp.Header = http.Header{}
	}
	r.sent = append(r.sent, Sent{Seq: trial.Seq, Role: "visit", At: at, Request: nav, Response: resp})
	sum := sha256.Sum256(res.Body)
	trial.Status, trial.LatencyMS, trial.BodyBytes, trial.BodySHA256 = res.Status, res.Latency.Milliseconds(), len(res.Body), hex.EncodeToString(sum[:])

	target := originOf(nav.URL())
	var elsewhere []string
	for _, call := range res.Calls {
		origin := originOf(call.FrameURL)
		if origin != "" && origin == target {
			trial.Outcome = TrialPass
			trial.Note = "the page called " + fn + " from a frame at " + target
			return r.proven(LevelReplayed, ReasonScriptExecuted,
				"a headless browser loaded the page and the injected script called a function the verifier had named for this run, from a frame in the target's origin %s", target)
		}
		if origin == "" {
			origin = "an origin without a host (" + clip(call.FrameURL, 60) + ")"
		}
		elsewhere = append(elsewhere, origin)
	}
	trial.Outcome = TrialFail
	if len(elsewhere) > 0 {
		trial.Note = "the function was called, but only from " + strings.Join(elsewhere, ", ")
		return r.refuted(ReasonScriptOtherOrigin,
			"the injected script ran, but in %s and not in the target's origin %s. It cannot read the target's cookies or page there; if that frame is itself a finding, report it with its own page as the proof request",
			strings.Join(elsewhere, ", "), target)
	}
	if res.Refused != "" {
		trial.Outcome, trial.Note = TrialError, "not loaded: "+clip(res.Refused, 200)
		return r.unverifiable(ReasonOutOfScope, "the verifier did not load the page: %s", clip(res.Refused, 200))
	}
	if res.Status == 0 {
		trial.Outcome, trial.Note = TrialError, "the page did not load: "+clip(res.NavError, 200)
		return r.unverifiable(ReasonTargetUnreachable, "the headless browser could not load the page: %s", clip(res.NavError, 200))
	}
	if view == nil && deniedOnReplay(rec, resp) {
		trial.Note = fmt.Sprintf("HTTP %d", res.Status)
		return r.denied(rec, resp)
	}
	trial.Note = fmt.Sprintf("the page loaded (HTTP %d, %d bytes) and nothing called %s", res.Status, len(res.Body), fn)
	if res.Blocked > 0 {
		trial.Note += fmt.Sprintf("; %d requests to other hosts were not sent", res.Blocked)
	}
	return r.refuted(ReasonScriptNotExecuted,
		"a headless browser loaded the page (HTTP %d) and the injected script never ran: the payload came back as text, was removed or was blocked by the page's policy. A payload that needs a click, a hover or a script from another host is not run by the verifier; use one that runs on load",
		res.Status)
}
