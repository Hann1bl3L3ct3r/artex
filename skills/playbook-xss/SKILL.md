---
name: playbook-xss
description: Test for cross-site scripting - reflected, stored and DOM-based - by context, filter and content security policy, and prove it with a browser_exec claim the server runs in a headless browser. Use when input is written into a page, an attribute, a script or the DOM.
---

# Cross-site scripting

Claim classes: `xss_reflected`, `xss_stored`, `xss_dom`. The work is done when a payload of yours ran script in the origin of the page under test, without a click, and the claim at the end of this playbook is filed.

## Method

1. **Find the reflections.** Send a marker that occurs nowhere else (`zq7x1`) in one input at a time and search the response for it. Inputs are parameters, path segments, headers the page prints (`Referer`, `User-Agent`), and values stored earlier. For each hit note the context:
   - text between tags
   - an attribute value, and whether it is quoted
   - an address attribute (`href`, `src`, `action`)
   - a string inside a script block, or JSON embedded in the page
   - a client-side template (`{{ }}` in an AngularJS or Vue page)
2. **Leave the context.** Send the characters the context needs and see which survive: `<`, `>`, `"`, `'`, `/`, a backtick, `\`.
   - Text: `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`.
   - Quoted attribute: `" autofocus onfocus=alert(1) x="`. Unquoted: ` autofocus onfocus=alert(1)`.
   - Address attribute: `javascript:alert(1)` runs on a click only; see Proof.
   - Script string: `'-alert(1)-'`, `\'-alert(1)//`, or close the block with `</script><svg onload=alert(1)>`.
   - Client-side template: `{{constructor.constructor('alert(1)')()}}`.
3. **Filters.** Other tags and events (`<details open ontoggle=...>`, `<body onpageshow=...>`, `<video><source onerror=...>`), mixed case, a slash in place of a space (`<svg/onload=...>`), HTML entities inside an attribute, double URL encoding, a call without parentheses (a template literal after the function name).
4. **Policy.** Read the `Content-Security-Policy` header. `unsafe-inline`, a wildcard, a nonce that never changes, or an allowed host that serves JSONP or user uploads lets a payload through. A policy that stops inline script and offers no such gap stops the attack: record the injection as a fact, not as script execution.
5. **Stored.** Find where input is kept and shown to someone else: profiles, comments, tickets, file names, administrative views. Use one marker per field so you know which one fired, and remove what you stored when you are done.
6. **DOM.** Read the scripts (traffic_get, and traffic_blob for a large bundle). Sources: `location.hash`, `location.search`, `document.referrer`, `postMessage`, stored values. Sinks: `innerHTML`, `document.write`, `eval`, a string given to `setTimeout`, an assignment to `location`, jQuery `html()`. The server never sees the fragment, so test these in the browser.
7. **Confirm in a browser.** Load the page with the browser tools and see the script run. The proof needs a payload that fires on load: `onerror`, `onload`, `autofocus` with `onfocus`, a script tag.
8. **Blind.** For a back office you cannot see, a payload that loads your oast_token address tells you a browser rendered it. That is evidence for the operator; it has no claim, because the server cannot load the page.

## What is not this bug

- Markup that is written into the page but does not run script is HTML injection: lower severity, and no claim.
- A payload that runs only in a response served as `text/plain`, as JSON with the right content type, or as a download does not run in a browser.
- A payload that needs a click, a hover or a paste stays unproven by the server. Report it and say so; the operator accepts or rejects it.
- Script that runs in a sandboxed frame or on another origin (a user-content domain) is not in the application's origin.

## Proof

The request that carries the payload must be in the traffic store. Find it with traffic_search, read it with traffic_get and pass its ID as `proof_traffic_id`. In the template, write `${XSS_FN}()` where your own call was: the server makes up the function name, loads the page in a headless browser and looks for a call from the origin of the page.

Reflected:

```json
{
  "class": "xss_reflected",
  "oracle": "browser_exec",
  "proof_traffic_id": "ID_FROM_TRAFFIC_SEARCH",
  "inject": {
    "find": "%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E",
    "template": "%3Cimg+src%3Dx+onerror%3D${XSS_FN}%28%29%3E"
  }
}
```

Stored: `proof_traffic_id` is the request that stores the payload, `view_traffic_id` the GET of the page that shows it.

```json
{
  "class": "xss_stored",
  "oracle": "browser_exec",
  "proof_traffic_id": "ID_OF_THE_REQUEST_THAT_STORES",
  "view_traffic_id": "ID_OF_THE_PAGE_THAT_SHOWS_IT",
  "inject": {
    "find": "<img src=x onerror=alert(1)>",
    "template": "<img src=x onerror=${XSS_FN}()>"
  },
  "replay_safe": true
}
```

DOM, with the payload in the fragment: `proof_traffic_id` is the GET of the page.

```json
{
  "class": "xss_dom",
  "oracle": "browser_exec",
  "proof_traffic_id": "ID_OF_THE_PAGE",
  "fragment": "<img src=x onerror=${XSS_FN}()>"
}
```

- `inject.find` is the payload as it went on the wire, encoding included, once in the request.
- The stored form sends the storing request again, so it leaves one more copy of the payload behind. Set `replay_safe` only where that does no damage, and remove the copies afterwards. Where a value must be unique, add `${NONCE}` to the template.
- Only a payload that runs on load is checked. No call means `script_not_executed`; a call from another origin only means `script_ran_in_other_origin`.
- The browser carries the cookies and the `Authorization` header of the recorded request, so a page behind a login is checked with the session that was recorded. An expired session fails; record the request again first.
- Without the browser in the image the result is unverifiable with `browser_unavailable`. That is not a reason to change the claim.

When the result is refuted or unverifiable, read `proof.reason`, correct the claim and send it with submit_proof. Do not report the finding a second time.
