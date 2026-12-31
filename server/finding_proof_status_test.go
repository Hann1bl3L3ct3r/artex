package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The evidence of this finding quotes text that the bound exchange carries, so
// the quote check alone calls it verified.
func quotedFinding() (*db.DBFinding, []PoCBundleExchange) {
	f := &db.DBFinding{ID: 9, VulnClass: "sqli", Severity: "high", Evidence: `Returned "PostgreSQL 16.1"`}
	ex := []PoCBundleExchange{{
		TrafficID: "ex-1", Method: "GET", URL: "https://app.example.test/item?id=1", Status: 500,
		Request:  "GET /item?id=1 HTTP/1.1\nHost: app.example.test\n\n",
		Response: "HTTP 500\n\nerror: PostgreSQL 16.1 syntax error",
	}}
	return f, ex
}

func TestARefutedFindingIsNotVerifiedByItsQuotes(t *testing.T) {
	f, ex := quotedFinding()
	if got := buildPoCBundle(f, ex); got.VerificationStatus != "verified" || got.Proof != nil {
		t.Fatalf("without a verdict the quote check decides and there is no proof section: %q %+v", got.VerificationStatus, got.Proof)
	}

	f, ex = quotedFinding()
	f.ProofState, f.ProofReason, f.ProofClass = db.ProofRefuted, "the marker did not come back", "sqli_error"
	f.VerificationStatus = "verified" // stored by an earlier export
	bundle := buildPoCBundle(f, ex)
	if bundle.VerificationStatus != "unverified" || !strings.Contains(bundle.VerificationNote, "the marker did not come back") {
		t.Fatalf("a refuted finding: %q (%s)", bundle.VerificationStatus, bundle.VerificationNote)
	}
	if bundle.Proof == nil || bundle.Proof.State != db.ProofRefuted || bundle.Proof.Class != "sqli_error" {
		t.Fatalf("proof section: %+v", bundle.Proof)
	}
	if dto := findingFromDB(f, nil); dto.VerificationStatus != "unverified" {
		t.Fatalf("the API still says %q", dto.VerificationStatus)
	}
}

func TestAProvenFindingIsVerifiedWithoutQuotes(t *testing.T) {
	f, ex := quotedFinding()
	f.Evidence = "The login form is injectable."
	if got := buildPoCBundle(f, ex); got.VerificationStatus != "partial" {
		t.Fatalf("without a verdict: %q", got.VerificationStatus)
	}
	f.ProofState, f.ProofLevel = db.ProofProven, 2
	bundle := buildPoCBundle(f, ex)
	if bundle.VerificationStatus != "verified" || !strings.Contains(bundle.VerificationNote, "proof level 2") {
		t.Fatalf("a proven finding: %q (%s)", bundle.VerificationStatus, bundle.VerificationNote)
	}
	if dto := findingFromDB(f, nil); dto.VerificationStatus != "verified" {
		t.Fatalf("the API says %q", dto.VerificationStatus)
	}
}

func TestAnUndecidedClaimLeavesTheStatusAlone(t *testing.T) {
	for _, state := range []string{db.ProofAsserted, db.ProofCandidate, db.ProofUnverifiable} {
		f, ex := quotedFinding()
		f.ProofState = state
		bundle := buildPoCBundle(f, ex)
		if bundle.VerificationStatus != "verified" {
			t.Errorf("%s: %q", state, bundle.VerificationStatus)
		}
		if bundle.Proof == nil || bundle.Proof.State != state {
			t.Errorf("%s: proof section %+v", state, bundle.Proof)
		}
		f.VerificationStatus = "partial"
		if dto := findingFromDB(f, nil); dto.VerificationStatus != "partial" {
			t.Errorf("%s: the API says %q", state, dto.VerificationStatus)
		}
	}
}
