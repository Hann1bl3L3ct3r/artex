package traffic

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/Autumn-27/artex/waf"
)

const f5Page = "<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 4412</body></html>"

func challenged(f *mproxy.Flow) {
	f.Response.StatusCode = http.StatusForbidden
	f.Response.Header = http.Header{"Content-Type": {"text/html"}, "Server": {"cloudflare"}, "Cf-Ray": {"8f2a1b-FRA"}, "Cf-Mitigated": {"challenge"}}
}

func wafRows(t *testing.T, tr *Traffic) int {
	t.Helper()
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_waf`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRecordClassifiesAFirewallRefusal(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("waf.example", "GET", "/login", nil, []byte("<title>Just a moment...</title>"), challenged))
	tr.record(newFlow("plain.example", "GET", "/private", nil, []byte(`{"error":"forbidden"}`), func(f *mproxy.Flow) {
		f.Response.StatusCode = http.StatusForbidden
		f.Response.Header.Set("Server", "nginx")
	}))

	check := func(path string, rows []ExchangeMeta, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(rows) != 1 || rows[0].WAF == nil {
			t.Fatalf("%s: the classification is missing: %+v", path, rows)
		}
		if got := rows[0].WAF; got.Vendor != "cloudflare" || got.Interception != waf.Challenge || got.Version != waf.Version {
			t.Fatalf("%s: %+v", path, got)
		}
	}
	page, total, err := tr.Page(PageQuery{Host: "waf.example", RespMin: -1, RespMax: -1}, 0, 10)
	if total != 1 {
		t.Fatalf("total %d, want 1", total)
	}
	check("Page", page, err)
	rows, err := tr.Search("waf.example", 0, 10)
	check("Search", rows, err)
	rows, err = tr.query("waf.example", "", "", 0, 3)
	check("query", rows, err)
	if tr.fts {
		// The body filter addresses rowid, which a join would make ambiguous.
		rows, err = tr.query("waf.example", "", "Just a moment", 0, 3)
		check("query by body", rows, err)
	}

	plain, _, err := tr.Page(PageQuery{Host: "plain.example", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(plain) != 1 || plain[0].WAF != nil {
		t.Fatalf("the application's own 403 was classified: %+v err=%v", plain, err)
	}
	if got := tr.WAF(page[0].ID); got == nil || got.Vendor != "cloudflare" {
		t.Fatalf("WAF(%s) = %+v", page[0].ID, got)
	}
	if got := tr.WAF(plain[0].ID); got != nil {
		t.Fatalf("WAF of an unclassified exchange = %+v", got)
	}

	if _, err := tr.DeleteHost("waf.example"); err != nil {
		t.Fatal(err)
	}
	if n := wafRows(t, tr); n != 0 {
		t.Fatalf("%d classifications outlive their exchanges", n)
	}
}

func TestRecordReadsACompressedBlockPage(t *testing.T) {
	encoders := map[string]func([]byte) []byte{
		"gzip": func(b []byte) []byte {
			var buf bytes.Buffer
			w := gzip.NewWriter(&buf)
			_, _ = w.Write(b)
			_ = w.Close()
			return buf.Bytes()
		},
		"deflate": func(b []byte) []byte {
			var buf bytes.Buffer
			w := zlib.NewWriter(&buf)
			_, _ = w.Write(b)
			_ = w.Close()
			return buf.Bytes()
		},
		"br": func(b []byte) []byte {
			var buf bytes.Buffer
			w := brotli.NewWriter(&buf)
			_, _ = w.Write(b)
			_ = w.Close()
			return buf.Bytes()
		},
		"zstd": func(b []byte) []byte {
			var buf bytes.Buffer
			w, err := zstd.NewWriter(&buf)
			if err != nil {
				panic(err)
			}
			_, _ = w.Write(b)
			_ = w.Close()
			return buf.Bytes()
		},
		// A header that names a coding the body is not in: read as it is.
		"gzip, already decoded": func(b []byte) []byte { return b },
		"unknown":               func(b []byte) []byte { return b },
	}
	for coding, encode := range encoders {
		t.Run(coding, func(t *testing.T) {
			tr, _ := openTraffic(t)
			header := strings.TrimSuffix(coding, ", already decoded")
			tr.record(newFlow("f5.example", "GET", "/search?q=1", nil, encode([]byte(f5Page)), func(f *mproxy.Flow) {
				f.Response.StatusCode = http.StatusForbidden
				f.Response.Header = http.Header{"Content-Type": {"text/html"}, "Content-Encoding": {header}}
			}))
			rows, err := tr.Search("f5.example", 0, 10)
			if err != nil || len(rows) != 1 {
				t.Fatalf("rows=%+v err=%v", rows, err)
			}
			if rows[0].WAF == nil || rows[0].WAF.Vendor != "f5-bigip" {
				t.Fatalf("a %s block page was not read: %+v", coding, rows[0].WAF)
			}
		})
	}
}

func TestRecordClassifiesABlockPageServedWith200(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("f5.example", "GET", "/a", nil, []byte(f5Page), func(f *mproxy.Flow) {
		f.Response.Header = http.Header{"Content-Type": {"text/html"}}
	}))
	tr.record(newFlow("f5.example", "GET", "/b", nil, []byte(strings.Repeat("<p>catalogue</p>", 2000)+f5Page), func(f *mproxy.Flow) {
		f.Response.Header = http.Header{"Content-Type": {"text/html"}}
	}))
	rows, err := tr.Search("f5.example", 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	for _, r := range rows {
		blocked := strings.HasSuffix(r.URL, "/a")
		if blocked != (r.WAF != nil) {
			t.Fatalf("%s: classified=%v, want %v", r.URL, r.WAF != nil, blocked)
		}
	}
}

func TestTrafficToolsNameTheFirewall(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("waf.example", "GET", "/login", nil, []byte("<title>Just a moment...</title>"), challenged))
	tr.record(newFlow("waf.example", "GET", "/", nil, []byte("<h1>Welcome</h1>"), func(f *mproxy.Flow) {
		f.Response.Header = http.Header{"Content-Type": {"text/html"}, "Server": {"cloudflare"}}
	}))
	call := func(name string, args map[string]any) string {
		t.Helper()
		for _, tool := range tr.Tools() {
			if tool.Name() != name {
				continue
			}
			input, _ := json.Marshal(args)
			result, err := tool.Call(context.Background(), input, nil)
			if err != nil || result.IsError {
				t.Fatalf("%s: %s err=%v", name, result.Flatten(), err)
			}
			return result.Flatten()
		}
		t.Fatalf("no tool %s", name)
		return ""
	}
	var rows []struct {
		ID, URL, WAF string
	}
	if err := json.Unmarshal([]byte(call("traffic_search", map[string]any{"host": "waf.example", "limit": 10})), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	for _, r := range rows {
		got := call("traffic_get", map[string]any{"id": r.ID})
		if strings.HasSuffix(r.URL, "/login") {
			if !strings.HasPrefix(r.WAF, "Cloudflare challenge (") {
				t.Fatalf("traffic_search row: %+v", r)
			}
			if !strings.HasPrefix(got, "=== NOTE ===") || !strings.Contains(got, "Cloudflare challenge") || !strings.Contains(got, "=== REQUEST ===") {
				t.Fatalf("traffic_get does not name the firewall:\n%s", got)
			}
			continue
		}
		if r.WAF != "" || strings.Contains(got, "=== NOTE ===") {
			t.Fatalf("an ordinary page is labelled: %+v\n%s", r, got)
		}
	}
}

func TestHARImportClassifiesAFirewallRefusal(t *testing.T) {
	tr, _ := openTraffic(t)
	har := `{"log":{"version":"1.2","creator":{"name":"test","version":"1"},"entries":[
	 {"startedDateTime":"2026-12-09T10:00:00Z",
	  "request":{"method":"GET","url":"https://shop.example.com/search?q=1","httpVersion":"HTTP/1.1","headers":[]},
	  "response":{"status":403,"statusText":"Forbidden",
	    "headers":[{"name":"Content-Type","value":"text/html"},{"name":"Content-Encoding","value":"br"},{"name":"Server","value":"cloudflare"},{"name":"CF-RAY","value":"8f2a1b-FRA"}],
	    "content":{"size":40,"mimeType":"text/html","text":"<title>Attention Required! | Cloudflare</title>"}}},
	 {"startedDateTime":"2026-12-09T10:00:01Z",
	  "request":{"method":"GET","url":"https://shop.example.com/","httpVersion":"HTTP/1.1","headers":[]},
	  "response":{"status":200,"statusText":"OK",
	    "headers":[{"name":"Content-Type","value":"text/html"},{"name":"Server","value":"cloudflare"}],
	    "content":{"size":16,"mimeType":"text/html","text":"<h1>Welcome</h1>"}}}]}}`
	if _, err := tr.ImportHAR([]byte(har)); err != nil {
		t.Fatal(err)
	}
	rows, err := tr.Search("shop.example.com", 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	for _, r := range rows {
		if blocked := r.Status == 403; blocked != (r.WAF != nil) {
			t.Fatalf("%s (HTTP %d): classified=%v", r.URL, r.Status, r.WAF != nil)
		}
	}
}

func TestArchiveRestoreKeepsTheClassification(t *testing.T) {
	src, _ := openTraffic(t)
	src.record(newFlow("waf.example", "GET", "/login", nil, []byte("<title>Just a moment...</title>"), challenged))
	src.record(newFlow("waf.example", "GET", "/", nil, []byte("<h1>Welcome</h1>")))
	dir := t.TempDir()
	if n, err := src.ExportHosts([]string{"waf.example"}, dir); err != nil || n != 2 {
		t.Fatalf("exported %d err=%v", n, err)
	}
	dst, _ := openTraffic(t)
	if n, err := dst.ImportArchive(dir); err != nil || n != 2 {
		t.Fatalf("imported %d err=%v", n, err)
	}
	rows, err := dst.Search("waf.example", 0, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	for _, r := range rows {
		if blocked := r.Status == 403; blocked != (r.WAF != nil) {
			t.Fatalf("%s (HTTP %d): classified=%v", r.URL, r.Status, r.WAF != nil)
		}
	}
	if n := wafRows(t, dst); n != 1 {
		t.Fatalf("%d classifications after the restore, want 1", n)
	}
}

func TestAStoreFromBeforeTheClassifierStillOpens(t *testing.T) {
	tr, dir := openTraffic(t)
	tr.record(newFlow("old.example", "GET", "/", nil, []byte("ok")))
	if _, err := tr.DB().Exec(`DROP TABLE exchange_waf`); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	rows, err := again.Search("old.example", 0, 10)
	if err != nil || len(rows) != 1 || rows[0].WAF != nil {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

// A build that stores the classification in a table of the same name without
// the vendor column must not leave this one unable to write.
func TestAStoreWithoutTheVendorColumnIsUpgraded(t *testing.T) {
	tr, dir := openTraffic(t)
	tr.record(newFlow("old.example", "GET", "/", nil, []byte("ok")))
	rows, err := tr.Search("old.example", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	const stored = `{"vendor":"cloudflare","vendor_name":"Cloudflare","confidence":0.8,"interception":"challenge","signals":[],"policy_version":"waf-passive-v1"}`
	for _, q := range []string{
		`DROP TABLE exchange_waf`,
		`CREATE TABLE exchange_waf (exchange_id TEXT PRIMARY KEY, assessment TEXT NOT NULL)`,
	} {
		if _, err := tr.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_waf(exchange_id,assessment) VALUES(?,?)`, rows[0].ID, stored); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	old, err := again.Search("old.example", 0, 10)
	if err != nil || len(old) != 1 || old[0].WAF == nil || old[0].WAF.Vendor != "cloudflare" {
		t.Fatalf("the row written before the upgrade: rows=%+v err=%v", old, err)
	}
	// The write is what failed without the column. The rows are not counted:
	// an exchange recorded in the second the store was reopened in takes the
	// id of the one before it.
	again.record(newFlow("new.example", "GET", "/", nil, []byte("checking"), challenged))
	var vendor string
	if err := again.DB().QueryRow(`SELECT w.vendor FROM exchange_waf w JOIN exchanges e ON e.id=w.exchange_id WHERE e.host='new.example'`).Scan(&vendor); err != nil || vendor != "cloudflare" {
		t.Fatalf("vendor=%q err=%v", vendor, err)
	}
}
