package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/Autumn-27/artex/waf"
)

// wafSchema holds the firewall classification of an exchange, one row per
// exchange a firewall answered. It is a table of its own so that a store
// written before the classifier existed needs no migration, and so that the
// hot index row stays as narrow as it was.
const wafSchema = `
CREATE TABLE IF NOT EXISTS exchange_waf (
  exchange_id TEXT PRIMARY KEY,
  vendor      TEXT NOT NULL,
  assessment  TEXT NOT NULL
);
`

// addWAFVendorColumn brings a store up to wafSchema when its exchange_waf
// table came from a build that kept the classification without the vendor
// column. CREATE TABLE IF NOT EXISTS leaves such a table as it is, and every
// later insert would name a column it does not have. The rows already there
// stay readable: the vendor is also inside the stored classification.
func addWAFVendorColumn(ctx context.Context, conn *sql.Conn) error {
	var has int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info('exchange_waf') WHERE name='vendor'`).Scan(&has); err != nil {
		return err
	}
	if has > 0 {
		return nil
	}
	_, err := conn.ExecContext(ctx, `ALTER TABLE exchange_waf ADD COLUMN vendor TEXT NOT NULL DEFAULT ''`)
	return err
}

// metaColumns is the select list of every query that returns ExchangeMeta,
// read by scanMeta. The classification is a scalar subquery and not a join:
// the callers build their WHERE clauses with bare column names and rowid, and
// a second table in FROM would make those ambiguous.
const metaColumns = `id,ts,host,method,url_template,url,status,content_type,resp_len,path,` +
	`(SELECT assessment FROM exchange_waf WHERE exchange_id=exchanges.id)`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanMeta(row rowScanner) (ExchangeMeta, error) {
	var m ExchangeMeta
	var assessment sql.NullString
	err := row.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path, &assessment)
	if err != nil {
		return ExchangeMeta{}, err
	}
	m.WAF = decodeAssessment(assessment.String)
	return m, nil
}

func decodeAssessment(raw string) *waf.Assessment {
	if raw == "" {
		return nil
	}
	var a waf.Assessment
	if err := json.Unmarshal([]byte(raw), &a); err != nil || a.Vendor == "" {
		return nil
	}
	return &a
}

// assess classifies a response as it was received. body is the body on the
// wire; a content coding is removed here, for the scanned prefix only.
func assess(status int, header http.Header, body []byte) *waf.Assessment {
	if !waf.Scannable(status, len(body)) {
		return nil
	}
	coding := header.Get("Content-Encoding")
	obs := waf.Observation{Status: status, Header: header, Body: decodedPrefix(coding, body, waf.MaxBodyScan)}
	a, ok := waf.Assess(obs)
	if !ok && coding != "" {
		// A HAR file keeps the Content-Encoding header on a body that is
		// already decoded, so the body is also read as it is.
		obs.Body = body
		a, ok = waf.Assess(obs)
	}
	if !ok {
		return nil
	}
	return &a
}

// assessStored classifies an exchange from the form it is stored in: the
// response head as record writes it, and the inline body.
func assessStored(status int, respHead string, body []byte) *waf.Assessment {
	if !waf.Scannable(status, len(body)) {
		return nil
	}
	header := http.Header{}
	for _, nv := range parseHeadLines(respHead) {
		header.Add(nv.Name, nv.Value)
	}
	return assess(status, header, body)
}

// saveAssessment stores a classification inside the transaction that writes
// the exchange. nil stores nothing.
func saveAssessment(tx *sql.Tx, id string, a *waf.Assessment) error {
	if a == nil {
		return nil
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT OR REPLACE INTO exchange_waf(exchange_id,vendor,assessment) VALUES(?,?,?)`, id, a.Vendor, string(raw))
	return err
}

// WAF returns the firewall classification of one exchange, or nil when no
// firewall was recognised in its response.
func (t *Traffic) WAF(id string) *waf.Assessment {
	if t == nil || t.db == nil {
		return nil
	}
	var raw string
	if err := t.db.QueryRow(`SELECT assessment FROM exchange_waf WHERE exchange_id=?`, id).Scan(&raw); err != nil {
		return nil
	}
	return decodeAssessment(raw)
}

// wafNote is the line an agent reads above an exchange a firewall answered.
func wafNote(a *waf.Assessment) string {
	if a == nil {
		return ""
	}
	return "=== NOTE ===\nA web application firewall answered this request: " + a.Summary() +
		". The response below is the firewall's page, not the application's. It does not show that the application rejected the input, and it does not show that the application is safe.\n\n"
}

// decodedPrefix returns up to limit bytes of body with its content coding
// removed. A coding it does not know, a stack of codings, or a body that does
// not decode returns the body as it is: the header signatures still apply.
func decodedPrefix(coding string, body []byte, limit int64) []byte {
	coding = strings.ToLower(strings.TrimSpace(coding))
	if coding == "" || coding == "identity" || len(body) == 0 {
		return body
	}
	var reader io.Reader
	switch coding {
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer zr.Close()
		reader = zr
	case "deflate":
		// The header means zlib; some servers send a bare deflate stream.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer zr.Close()
			reader = zr
		} else {
			fr := flate.NewReader(bytes.NewReader(body))
			defer fr.Close()
			reader = fr
		}
	case "br":
		reader = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(body), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(16<<20))
		if err != nil {
			return body
		}
		defer zr.Close()
		reader = zr
	default:
		return body
	}
	// A stream that ends early still gives the start of the page, which is
	// where a refusal page says what it is.
	decoded, _ := io.ReadAll(io.LimitReader(reader, limit))
	if len(decoded) == 0 {
		return body
	}
	return decoded
}
