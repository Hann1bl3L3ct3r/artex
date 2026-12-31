package server

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateFindingVerification(t *testing.T) {
	status, _ := EvaluateFindingVerification("SQL syntax error", nil)
	if status != "unverified" {
		t.Fatalf("expected unverified with no traffic, got %q", status)
	}

	status, _ = EvaluateFindingVerification(`Response leaked "root:x:0:0:root:/root:/bin/bash"`, []string{
		"HTTP 200\nContent-Type: text/plain\n\nroot:x:0:0:root:/root:/bin/bash",
	})
	if status != "verified" {
		t.Fatalf("expected verified when quote matches bound body, got %q", status)
	}

	status, _ = EvaluateFindingVerification(`Response leaked "not-in-bound-body-text"`, []string{
		"HTTP 200\n\nhello world",
	})
	if status != "partial" {
		t.Fatalf("expected partial when quote is absent from bound body, got %q", status)
	}
}

func TestBuildPoCBundleAndZIP(t *testing.T) {
	score := 9.8
	f := &db.DBFinding{
		ID:         7,
		Name:       "Unauthenticated SQL Injection",
		VulnClass:  "sqli",
		Severity:   "critical",
		Status:     "confirmed",
		CWEID:      "CWE-89",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CVSSScore:  &score,
		Evidence:   `Returned "PostgreSQL 16.1"`,
	}
	ex := []PoCBundleExchange{{
		TrafficID: "ex-1",
		Method:    "POST",
		URL:       "https://app.example.test/api/login",
		Status:    500,
		Request:   "POST /api/login HTTP/1.1\nHost: app.example.test\nContent-Type: application/json\n\n{\"user\":\"admin' OR 1=1--\"}",
		Response:  "HTTP 500\n\nerror: PostgreSQL 16.1 syntax error",
	}}
	bundle := buildPoCBundle(f, ex)
	if bundle.VerificationStatus != "verified" {
		t.Fatalf("expected verified bundle, got %q (%s)", bundle.VerificationStatus, bundle.VerificationNote)
	}
	if bundle.CVSSRating != "critical" || bundle.ManifestSHA256 == "" {
		t.Fatalf("unexpected bundle metadata: %+v", bundle)
	}
	if !strings.Contains(bundle.Exchanges[0].CurlCommand, "curl -sk -X 'POST'") {
		t.Fatalf("unexpected curl command: %q", bundle.Exchanges[0].CurlCommand)
	}

	rawZip, err := renderPoCBundleZIP(bundle)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, zf := range zr.File {
		seen[zf.Name] = true
	}
	for _, want := range []string{"bundle.json", "reproduce.sh", "MANIFEST.sha256", "exchanges/01-ex-1.http"} {
		if !seen[want] {
			t.Errorf("missing %q in PoC bundle zip: %v", want, seen)
		}
	}
}

// A quote the agent put into its own request proves nothing about the target,
// and a status stored by an earlier download is not evidence either.
func TestOnlyTheTargetsAnswerVerifiesAFinding(t *testing.T) {
	ex := []PoCBundleExchange{{
		TrafficID: "ex-1",
		Method:    "GET",
		URL:       "https://app.example.test/search?q=marker-7f3a9c21-reflected",
		Status:    200,
		Request:   "GET /search?q=marker-7f3a9c21-reflected HTTP/1.1\nHost: app.example.test\n\n",
		Response:  "HTTP 200\n\n<html>no results</html>",
	}}
	f := &db.DBFinding{ID: 9, VulnClass: "xss", Severity: "medium", Evidence: `The page reflects "marker-7f3a9c21-reflected"`}
	if got := buildPoCBundle(f, ex); got.VerificationStatus == "verified" {
		t.Fatalf("a quote found only in the request verified the finding: %s", got.VerificationNote)
	}

	// The same finding, marked verified by an earlier download.
	f.VerificationStatus = "verified"
	got := buildPoCBundle(f, ex)
	if got.VerificationStatus == "verified" {
		t.Fatalf("a stored status outlived the evidence: %s", got.VerificationNote)
	}
	if strings.Contains(got.VerificationNote, "retest") {
		t.Fatalf("the note names a retest that never ran: %s", got.VerificationNote)
	}

	// When the target does say it, the finding is verified.
	ex[0].Response = "HTTP 200\n\n<html>results for marker-7f3a9c21-reflected</html>"
	if got := buildPoCBundle(f, ex); got.VerificationStatus != "verified" {
		t.Fatalf("a quote in the response did not verify: %s (%s)", got.VerificationStatus, got.VerificationNote)
	}
}
