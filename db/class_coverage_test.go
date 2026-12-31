package db

import (
	"slices"
	"testing"
)

func TestMentionsDimensionWordBoundaries(t *testing.T) {
	if mentionsDimension("viewed source code page", "rce") {
		t.Fatal(`"rce" should not match inside "source"`)
	}
	if !mentionsDimension("tested rce via command injection", "rce") {
		t.Fatal(`"rce" should match as a standalone word`)
	}
	if !mentionsDimension("probed /api/users for idor and bola", "idor") {
		t.Fatal(`"idor" should match`)
	}
}

func TestBuildClassCoverageCountsNegativeResultsAndPrioritizesGaps(t *testing.T) {
	httpAsset := &classAssetAgg{
		id: 1, typ: "service", label: "https://app.example.test",
		rawURL: "https://app.example.test", serviceType: "https",
	}
	httpAsset.text.WriteString("Tested SQL injection on login form: not injectable. Checked JWT session cookies.")

	hostAsset := &classAssetAgg{
		id: 2, typ: "ip", label: "10.0.0.5",
	}
	hostAsset.text.WriteString("Port scan completed; ssh and tls banner fingerprinted.")

	cc := buildClassCoverage([]*classAssetAgg{httpAsset, hostAsset})
	if cc.AssetsTotal != 2 || cc.AssetsWithGaps != 2 || cc.Truncated {
		t.Fatalf("unexpected totals: %+v", cc)
	}
	// HTTP asset has 6 missing (out of 8) vs host asset with 1 missing (out of 2) → HTTP asset sorted first.
	if len(cc.Assets) != 2 || cc.Assets[0].AssetID != 1 {
		t.Fatalf("expected HTTP asset with more gaps first, got %+v", cc.Assets)
	}
	if !slices.Contains(cc.Assets[0].Tested, "injection") || !slices.Contains(cc.Assets[0].Tested, "auth") {
		t.Fatalf("expected injection and auth tested on HTTP asset, got %+v", cc.Assets[0].Tested)
	}
	if !slices.Contains(cc.Assets[0].Missing, "ssrf") || !slices.Contains(cc.Assets[0].Missing, "authz") {
		t.Fatalf("expected ssrf and authz missing on HTTP asset, got %+v", cc.Assets[0].Missing)
	}
	if !slices.Contains(cc.Assets[1].Tested, "service") || !slices.Contains(cc.Assets[1].Missing, "exposure") {
		t.Fatalf("unexpected host asset coverage: %+v", cc.Assets[1])
	}
}

func TestBuildClassCoverageCapsAssets(t *testing.T) {
	items := make([]*classAssetAgg, 0, classCoverageAssetCap+5)
	for i := 1; i <= classCoverageAssetCap+5; i++ {
		items = append(items, &classAssetAgg{id: int64(i), typ: "ip", label: "10.0.0.1"})
	}
	cc := buildClassCoverage(items)
	if !cc.Truncated || len(cc.Assets) != classCoverageAssetCap || cc.AssetsTotal != classCoverageAssetCap+5 {
		t.Fatalf("expected truncated cap at %d, got len=%d total=%d truncated=%v",
			classCoverageAssetCap, len(cc.Assets), cc.AssetsTotal, cc.Truncated)
	}
}
