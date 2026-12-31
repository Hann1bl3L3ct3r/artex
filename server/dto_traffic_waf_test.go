package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/waf"
)

func TestTrafficRowsCarryTheFirewallClassification(t *testing.T) {
	blocked := &waf.Assessment{
		Vendor: "cloudflare", VendorName: "Cloudflare", Confidence: 0.85, Interception: waf.Challenge,
		Signals: []waf.Signal{{ID: "refusal_status", Evidence: "HTTP 403", Weight: 0.15}},
		Version: waf.Version,
	}
	out := trafficDTOs([]traffic.ExchangeMeta{
		{ID: "1-0001", Host: "shop.example.com", Status: 403, WAF: blocked},
		{ID: "1-0002", Host: "shop.example.com", Status: 200},
	})
	if len(out) != 2 || out[0].WAF == nil || out[0].WAF.Vendor != "cloudflare" || out[1].WAF != nil {
		t.Fatalf("rows: %+v", out)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"waf":{"vendor":"cloudflare"`) || strings.Count(string(raw), `"waf"`) != 1 {
		t.Fatalf("the field is missing, or present on a row without a firewall: %s", raw)
	}
}
