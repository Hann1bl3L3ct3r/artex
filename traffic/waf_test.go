package traffic

import (
	"encoding/json"
	"net/http"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestAssessWAFPassiveFingerprints(t *testing.T) {
	t.Run("cloudflare challenge", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		h.Set("Cf-Ray", "8abc-SIN")
		h.Set("Cf-Mitigated", "challenge")
		got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusForbidden,
			Header:     h,
			Body:       []byte("<title>Just a moment...</title>"),
		})
		if !ok {
			t.Fatal("expected Cloudflare WAF match")
		}
		if got.Vendor != "cloudflare" || got.Interception != WAFInterceptChallenge || got.PolicyVersion != WAFPolicyVersion {
			t.Fatalf("unexpected assessment: %+v", got)
		}
		if got.Confidence < 0.8 {
			t.Fatalf("expected high confidence, got %.2f", got.Confidence)
		}
	})

	t.Run("aws waf rate limit", func(t *testing.T) {
		h := http.Header{}
		h.Set("X-Amzn-Requestid", "req-1")
		h.Set("X-Amzn-Waf-Action", "block")
		got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusTooManyRequests,
			Header:     h,
			Body:       []byte("Request blocked by AWS WAF"),
		})
		if !ok || got.Vendor != "aws-waf" || got.Interception != WAFInterceptRateLimit {
			t.Fatalf("unexpected AWS WAF assessment: ok=%v got=%+v", ok, got)
		}
	})

	t.Run("ordinary cdn 200 is ignored", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "cloudflare")
		h.Set("Cf-Ray", "8abc-SIN")
		if got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusOK,
			Header:     h,
			Body:       []byte("Attention Required! | Cloudflare docs"),
		}); ok {
			t.Fatalf("expected no match on HTTP 200, got %+v", got)
		}
	})

	t.Run("generic application 403 is ignored", func(t *testing.T) {
		h := http.Header{}
		h.Set("Server", "nginx")
		if got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusForbidden,
			Header:     h,
			Body:       []byte(`{"error":"forbidden"}`),
		}); ok {
			t.Fatalf("expected no match on generic 403, got %+v", got)
		}
	})

	t.Run("safeline requires identity for short body needle", func(t *testing.T) {
		if got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{},
			Body:       []byte("forbidden by safeline"),
		}); ok {
			t.Fatalf("expected no match without safeline identity header, got %+v", got)
		}
		h := http.Header{}
		h.Set("X-Safeline-Waf", "1")
		got, ok := AssessWAF(WAFObservation{
			StatusCode: http.StatusForbidden,
			Header:     h,
			Body:       []byte("blocked by safeline"),
		})
		if !ok || got.Vendor != "safeline" || got.Interception != WAFInterceptBlock {
			t.Fatalf("expected SafeLine match with header, got ok=%v %+v", ok, got)
		}
	})
}

func TestRecordPersistsPassiveWAFAssessment(t *testing.T) {
	tr, _ := openTraffic(t)
	blocked := newFlow("waf.example", "GET", "/login", nil, []byte("Just a moment..."), func(f *mproxy.Flow) {
		f.Response.StatusCode = http.StatusForbidden
		f.Response.Header.Set("Server", "cloudflare")
		f.Response.Header.Set("Cf-Ray", "abc-SIN")
		f.Response.Header.Set("Cf-Mitigated", "challenge")
	})
	tr.record(blocked)

	rows, total, err := tr.Page(PageQuery{Host: "waf.example", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].WAF == nil {
		t.Fatalf("WAF assessment missing from traffic page: total=%d rows=%+v", total, rows)
	}
	if rows[0].WAF.Vendor != "cloudflare" || rows[0].WAF.Interception != WAFInterceptChallenge ||
		rows[0].WAF.PolicyVersion != WAFPolicyVersion {
		t.Fatalf("unexpected WAF assessment: %+v", rows[0].WAF)
	}

	toolRows, err := tr.query("waf.example", "", "", 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(toolRows) != 1 || toolRows[0].WAF == nil || toolRows[0].WAF.Vendor != "cloudflare" {
		t.Fatalf("traffic_search path dropped WAF assessment: %+v", toolRows)
	}

	var raw string
	if err := tr.DB().QueryRow(`SELECT assessment FROM exchange_waf WHERE exchange_id=?`, rows[0].ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored WAFAssessment
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Vendor != "cloudflare" || len(stored.Signals) == 0 {
		t.Fatalf("stored assessment is incomplete: %+v", stored)
	}

	ordinary := newFlow("ordinary.example", "GET", "/private", nil, []byte(`{"error":"forbidden"}`), func(f *mproxy.Flow) {
		f.Response.StatusCode = http.StatusForbidden
		f.Response.Header.Set("Server", "nginx")
	})
	tr.record(ordinary)
	rows, total, err = tr.Page(PageQuery{Host: "ordinary.example", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].WAF != nil {
		t.Fatalf("ordinary 403 was classified as WAF: total=%d rows=%+v", total, rows)
	}

	if _, err := tr.DeleteHost("waf.example"); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_waf`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("exchange_waf has %d rows after deleting traffic", remaining)
	}
}
