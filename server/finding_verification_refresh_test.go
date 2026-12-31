package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/evidence"
)

// The stored status follows the evidence text and the bound exchanges. It used
// to be computed only when a PoC bundle was downloaded, and written by that GET.
func TestVerificationStatusFollowsEvidenceAndBindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	s := &Server{m: m, ctx: context.Background()}
	ctx := context.Background()

	const matching = "The response names another account: `X-Account-Owner: victim-7731`."
	fid, err := m.pg.AddFinding(0, 0, "idor", "Verification refresh", "high", "summary", matching, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(fid)
	stored := func() string {
		t.Helper()
		f, err := m.pg.GetFinding(fid)
		if err != nil || f == nil {
			t.Fatalf("finding: %v", err)
		}
		return f.VerificationStatus
	}

	s.refreshFindingVerification(ctx, fid)
	if got := stored(); got != "unverified" {
		t.Fatalf("no exchange bound: %q", got)
	}

	if _, err := s.evidenceStore().BindDirect(ctx, fid, []evidence.DirectExchange{{
		SourceID:   "verification-refresh-test-1",
		CapturedAt: time.Now(),
		URL:        "https://app.example.com/api/account/2",
		Method:     "GET",
		Status:     200,
		ReqHead:    "GET /api/account/2 HTTP/1.1\r\nHost: app.example.com\r\n",
		RespHead:   "HTTP/1.1 200 OK\r\nX-Account-Owner: victim-7731\r\n",
		RespBody:   []byte(`{}`),
	}}); err != nil {
		t.Fatal(err)
	}
	// Binding alone does not change the row; the callers of Bind refresh it.
	s.refreshFindingVerification(ctx, fid)
	if got := stored(); got != "verified" {
		t.Fatalf("a quote found in the bound response: %q", got)
	}

	if _, err := m.pg.SetFindingEvidence(fid, "The response names another account: `X-Account-Owner: someone-else-0000`."); err != nil {
		t.Fatal(err)
	}
	s.refreshFindingVerification(ctx, fid)
	if got := stored(); got != "partial" {
		t.Fatalf("evidence that the response does not bear out: %q", got)
	}

	// The bundle states the status as it is and does not write it.
	if _, err := m.pg.SetFindingEvidence(fid, matching); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/exploration/findings/"+strconv.FormatInt(fid, 10)+"/poc-bundle", nil)
	r.SetPathValue("id", strconv.FormatInt(fid, 10))
	w := httptest.NewRecorder()
	s.findingPoCBundle(w, r)
	var bundle PoCBundle
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil || w.Code != 200 {
		t.Fatalf("bundle: %d %v", w.Code, err)
	}
	if bundle.VerificationStatus != "verified" {
		t.Errorf("the bundle says %q for evidence its exchange bears out", bundle.VerificationStatus)
	}
	if got := stored(); got != "partial" {
		t.Errorf("a GET changed the stored status to %q", got)
	}

	// One pass at startup covers the rows written before the status was kept current.
	old, had, err := m.pg.GetSetting(findingVerificationBackfillFlag)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if had {
			_ = m.pg.SetSetting(findingVerificationBackfillFlag, old)
		} else {
			_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", findingVerificationBackfillFlag)
		}
	}()
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", findingVerificationBackfillFlag); err != nil {
		t.Fatal(err)
	}
	s.backfillFindingVerification()
	if got := stored(); got != "verified" {
		t.Errorf("after the backfill: %q", got)
	}
	if v, _, _ := m.pg.GetSetting(findingVerificationBackfillFlag); v != "true" {
		t.Error("the backfill did not set its flag")
	}
	if _, err := m.pg.SetFindingVerificationStatus(fid, "unverified"); err != nil {
		t.Fatal(err)
	}
	s.backfillFindingVerification()
	if got := stored(); got != "unverified" {
		t.Errorf("the backfill ran a second time: %q", got)
	}
}
