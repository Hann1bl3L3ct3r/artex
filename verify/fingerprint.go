package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"sort"

	"github.com/Autumn-27/artex/replay"
)

// echoForms returns the shapes in which a target might print a payload back:
// as sent, URL-decoded once and twice, and each of those HTML- and
// JSON-escaped. Removing them before two responses are compared means an
// endpoint that only echoes its input cannot make the responses differ.
func echoForms(payload string) [][]byte {
	seen := map[string]bool{}
	var forms []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			forms = append(forms, s)
		}
	}
	decoded := []string{payload}
	current := payload
	for range 2 {
		if q, err := url.QueryUnescape(current); err == nil && q != current {
			decoded = append(decoded, q)
		}
		p, err := url.PathUnescape(current)
		if err != nil || p == current {
			break
		}
		decoded = append(decoded, p)
		current = p
	}
	for _, d := range decoded {
		add(d)
		add(html.EscapeString(d))
		if quoted, err := json.Marshal(d); err == nil && len(quoted) >= 2 {
			add(string(quoted[1 : len(quoted)-1]))
		}
	}
	// Longest first, so a short form never removes part of a longer one.
	sort.SliceStable(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	out := make([][]byte, len(forms))
	for i, f := range forms {
		out[i] = []byte(f)
	}
	return out
}

// fingerprint reduces a response to a value two responses can be compared by:
// the status, and the body with the payload's echo forms removed, the trial's
// random numbers replaced by a constant, and volatile JSON fields dropped.
func fingerprint(resp *Response, payload string, numbers ...string) string {
	body := resp.Body
	for _, form := range echoForms(payload) {
		body = bytes.ReplaceAll(body, form, nil)
	}
	for _, n := range numbers {
		if n != "" {
			body = bytes.ReplaceAll(body, []byte(n), []byte("0"))
		}
	}
	canonical := replay.CanonicalBody(resp.ContentType(), body)
	sum := sha256.Sum256(canonical)
	return fmt.Sprintf("%d:%s", resp.Status, hex.EncodeToString(sum[:]))
}
