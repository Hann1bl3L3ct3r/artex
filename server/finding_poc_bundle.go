package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
)

// PoCBundleExchange is one bound HTTP exchange carried inside a Proof-Carrying
// PoC bundle, together with its SHA-256 digest and synthesized curl command.
type PoCBundleExchange struct {
	TrafficID   string `json:"traffic_id"`
	Role        string `json:"role,omitempty"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Request     string `json:"request"`
	Response    string `json:"response"`
	SHA256      string `json:"sha256"`
	CurlCommand string `json:"curl_command,omitempty"`
}

// PoCBundle is a self-contained, integrity-hashed proof package for one finding.
type PoCBundle struct {
	SchemaVersion      string              `json:"schema_version"`
	GeneratedAt        string              `json:"generated_at"`
	FindingID          int64               `json:"finding_id"`
	Name               string              `json:"name"`
	VulnClass          string              `json:"vulnclass"`
	Severity           string              `json:"severity"`
	Status             string              `json:"status"`
	CWEID              string              `json:"cwe_id,omitempty"`
	CVSSVector         string              `json:"cvss_vector,omitempty"`
	CVSSScore          *float64            `json:"cvss_score,omitempty"`
	CVSSRating         string              `json:"cvss_rating,omitempty"`
	VerificationStatus string              `json:"verification_status"`
	Proof              *PoCBundleProof     `json:"proof,omitempty"`
	VerificationNote   string              `json:"verification_note"`
	Summary            string              `json:"summary"`
	Evidence           string              `json:"evidence"`
	Remark             string              `json:"remark,omitempty"`
	Exchanges          []PoCBundleExchange `json:"exchanges"`
	ManifestSHA256     string              `json:"manifest_sha256"`
}

var evidenceQuoteRe = regexp.MustCompile("`([^`\n]{8,240})`|\"([^\"\n]{8,240})\"")

// EvaluateFindingVerification deterministically classifies a finding's proof
// strength from its evidence text and bound HTTP traffic bodies:
//   - "verified": at least one bound exchange exists AND every extracted
//     quoted evidence snippet (>=8 runes, up to 5 checked) or at least one
//     substantive evidence snippet appears verbatim in a bound exchange.
//   - "partial": bound HTTP exchanges exist, but no verbatim evidence quote
//     matched inside them.
//   - "unverified": no HTTP exchanges are bound to this finding.
func EvaluateFindingVerification(evidence string, boundBodies []string) (status string, note string) {
	if len(boundBodies) == 0 {
		return "unverified", "no bound HTTP traffic exchanges attached"
	}
	corpus := strings.Join(boundBodies, "\n\n")
	quotes := extractEvidenceQuotes(evidence)
	if len(quotes) > 0 {
		matched := 0
		for _, q := range quotes {
			if strings.Contains(corpus, q) {
				matched++
			}
		}
		if matched == len(quotes) {
			return "verified", fmt.Sprintf("all %d quoted evidence snippet(s) verified verbatim in %d bound HTTP exchange(s)", matched, len(boundBodies))
		}
		if matched > 0 {
			return "partial", fmt.Sprintf("%d of %d quoted evidence snippet(s) matched bound HTTP traffic", matched, len(quotes))
		}
		return "partial", "bound HTTP traffic exists, but quoted evidence snippets were not found verbatim"
	}
	// Fallback when evidence uses unquoted lines: look for a distinctive line
	// (>=12 runes) appearing verbatim in bound request/response text.
	for _, line := range strings.Split(evidence, "\n") {
		trimmed := strings.TrimSpace(line)
		if utf8.RuneCountInString(trimmed) < 12 {
			continue
		}
		if strings.Contains(corpus, trimmed) {
			return "verified", fmt.Sprintf("evidence line verified verbatim in %d bound HTTP exchange(s)", len(boundBodies))
		}
	}
	return "partial", fmt.Sprintf("%d bound HTTP exchange(s) attached; no verbatim quote matched", len(boundBodies))
}

func extractEvidenceQuotes(evidence string) []string {
	matches := evidenceQuoteRe.FindAllStringSubmatch(evidence, 8)
	out := make([]string, 0, len(matches))
	seen := map[string]bool{}
	for _, m := range matches {
		q := strings.TrimSpace(m[1])
		if q == "" {
			q = strings.TrimSpace(m[2])
		}
		if utf8.RuneCountInString(q) < 8 || seen[q] {
			continue
		}
		seen[q] = true
		out = append(out, q)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// buildCurlFromRawHTTP synthesizes a safe single-quoted curl command from a
// recorded raw HTTP request text and target URL.
func buildCurlFromRawHTTP(method, rawURL, rawReq string) string {
	if strings.TrimSpace(rawURL) == "" {
		return ""
	}
	if method == "" {
		method = http.MethodGet
	}
	var b strings.Builder
	b.WriteString("curl -sk -X ")
	b.WriteString(shellSingleQuote(method))
	head, body, _ := strings.Cut(strings.ReplaceAll(rawReq, "\r\n", "\n"), "\n\n")
	for i, line := range strings.Split(head, "\n") {
		if i == 0 {
			continue // request line
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch strings.ToLower(key) {
		case "", "host", "content-length", "connection", "proxy-connection", "proxy-authorization", "accept-encoding":
			continue
		}
		b.WriteString(" -H ")
		b.WriteString(shellSingleQuote(key + ": " + val))
	}
	if strings.TrimSpace(body) != "" && len(body) <= 8192 {
		b.WriteString(" --data-raw ")
		b.WriteString(shellSingleQuote(body))
	}
	b.WriteString(" ")
	b.WriteString(shellSingleQuote(rawURL))
	return b.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// exchangeResponses is what the quote check reads: the responses of the bound
// exchanges. Only what the target answered can bear out the evidence. The
// request is text the agent wrote itself: matched as well, a finding was
// "verified" by a quote the agent had put into its own request.
func exchangeResponses(exchanges []PoCBundleExchange) []string {
	bodies := make([]string, 0, len(exchanges))
	for i := range exchanges {
		bodies = append(bodies, exchanges[i].Response)
	}
	return bodies
}

func buildPoCBundle(f *db.DBFinding, exchanges []PoCBundleExchange) PoCBundle {
	for i := range exchanges {
		combined := exchanges[i].Request + "\n\n" + exchanges[i].Response
		sum := sha256.Sum256([]byte(combined))
		exchanges[i].SHA256 = hex.EncodeToString(sum[:])
		if exchanges[i].CurlCommand == "" {
			exchanges[i].CurlCommand = buildCurlFromRawHTTP(exchanges[i].Method, exchanges[i].URL, exchanges[i].Request)
		}
	}
	bodies := exchangeResponses(exchanges)
	// The status is what the evidence and the bound exchanges say now. An
	// earlier "verified" is not carried over: nothing but this function ever
	// wrote one, so keeping it, under the note "verified by retest verdict",
	// left a finding verified after its exchanges had changed, by a retest
	// that had never run.
	vStatus, vNote := EvaluateFindingVerification(f.Evidence, bodies)
	// A verdict of the proof layer outranks the quote check; see proofVerification.
	if status, note, ok := proofVerification(f); ok {
		vStatus, vNote = status, note
	}
	bundle := PoCBundle{
		SchemaVersion:      "artex-poc-bundle-v1",
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		FindingID:          f.ID,
		Name:               f.Name,
		VulnClass:          f.VulnClass,
		Severity:           f.Severity,
		Status:             f.Status,
		CWEID:              f.CWEID,
		CVSSVector:         f.CVSSVector,
		CVSSScore:          f.CVSSScore,
		VerificationStatus: vStatus,
		Proof:              bundleProof(f),
		VerificationNote:   vNote,
		Summary:            f.Summary,
		Evidence:           f.Evidence,
		Remark:             f.Remark,
		Exchanges:          exchanges,
	}
	if f.CVSSScore != nil {
		bundle.CVSSRating = cvss.RatingForScore(*f.CVSSScore)
	}
	// Deterministic integrity digest over core finding + exchange hashes.
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s\n", bundle.FindingID, bundle.VulnClass, bundle.Severity, bundle.CWEID, bundle.CVSSVector, bundle.VerificationStatus)
	for _, ex := range bundle.Exchanges {
		fmt.Fprintf(h, "%s:%s\n", ex.TrafficID, ex.SHA256)
	}
	bundle.ManifestSHA256 = hex.EncodeToString(h.Sum(nil))
	return bundle
}

// findingExchanges loads the exchanges bound to a finding, with the full
// request and response where the traffic store still has them and the recorded
// heads otherwise.
func (s *Server) findingExchanges(ctx context.Context, pg *db.DB, id int64) ([]PoCBundleExchange, error) {
	ft, err := pg.GetFindingTraffic(ctx, id)
	if err != nil {
		return nil, err
	}
	tr := s.m.Traffic()
	exchanges := make([]PoCBundleExchange, 0, len(ft.Bindings))
	for _, b := range ft.Bindings {
		ex := PoCBundleExchange{
			TrafficID: b.Snapshot.SourceTrafficID,
			Role:      b.Role,
			Method:    b.Snapshot.Method,
			URL:       b.Snapshot.URL,
			Status:    b.Snapshot.Status,
			Request:   b.Snapshot.ReqHead,
			Response:  b.Snapshot.RespHead,
		}
		if tr != nil && b.Snapshot.SourceTrafficID != "" {
			if req, resp, gerr := tr.Get(b.Snapshot.SourceTrafficID); gerr == nil {
				ex.Request = req
				ex.Response = resp
			}
		}
		exchanges = append(exchanges, ex)
	}
	return exchanges, nil
}

// GET /api/exploration/findings/{id}/poc-bundle — exports a proof-carrying PoC
// bundle as JSON (default) or a ZIP archive (?format=zip) containing
// bundle.json, exchanges/*.http, reproduce.sh, and MANIFEST.sha256.
func (s *Server) findingPoCBundle(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}

	exchanges, err := s.findingExchanges(r.Context(), pg, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// The bundle states the status as it is now. It is not written back from
	// here: a GET changes nothing, and the stored status is kept current where
	// the evidence and the bindings change (refreshFindingVerification).
	bundle := buildPoCBundle(f, exchanges)

	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "zip") {
		data, err := renderPoCBundleZIP(bundle)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		setFileDisposition(w, "attachment", fmt.Sprintf("finding-%d-poc-bundle.zip", id))
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(200)
		_, _ = w.Write(data)
		return
	}
	writeJSON(w, 200, bundle)
}

func renderPoCBundleZIP(bundle PoCBundle) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	manifest := map[string]string{}
	addFile := func(name string, content []byte) error {
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := fw.Write(content); err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		manifest[name] = hex.EncodeToString(sum[:])
		return nil
	}

	bundleJSON, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := addFile("bundle.json", bundleJSON); err != nil {
		return nil, err
	}

	var script strings.Builder
	script.WriteString("#!/bin/sh\n# Auto-generated reproduction script for FailSafe ARTEX finding #" + fmt.Sprint(bundle.FindingID) + "\nset -eu\n\n")
	for i, ex := range bundle.Exchanges {
		httpBlob := fmt.Sprintf("=== REQUEST (%s %s) ===\n%s\n\n=== RESPONSE (HTTP %d) ===\n%s\n",
			ex.Method, ex.URL, ex.Request, ex.Status, ex.Response)
		if err := addFile(fmt.Sprintf("exchanges/%02d-%s.http", i+1, sanitizeFilename(ex.TrafficID)), []byte(httpBlob)); err != nil {
			return nil, err
		}
		if ex.CurlCommand != "" {
			script.WriteString(fmt.Sprintf("# Step %d (%s)\n%s\n\n", i+1, ex.TrafficID, ex.CurlCommand))
		}
	}
	if err := addFile("reproduce.sh", []byte(script.String())); err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(manifest))
	for k := range manifest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var mText strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&mText, "%s  %s\n", manifest[k], k)
	}
	fw, err := zw.Create("MANIFEST.sha256")
	if err != nil {
		return nil, err
	}
	if _, err := fw.Write([]byte(mText.String())); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
