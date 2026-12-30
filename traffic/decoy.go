package traffic

import (
	"database/sql"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/decoy"
)

// decoySchema counts, per host, the kinds of lure that were asked for and
// the kinds that were served with the content of the real thing. One exposed
// repository is a finding; several unrelated kinds of secret on one host is
// how bait looks, and that can only be seen across exchanges.
const decoySchema = `
CREATE TABLE IF NOT EXISTS host_lures (
    host      TEXT NOT NULL,
    kind      TEXT NOT NULL,
    requested INTEGER NOT NULL DEFAULT 0,
    served    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, kind)
) WITHOUT ROWID;
`

// DecoySink receives the decoy signals the recorder raised for a host: the
// defaults of a honeypot product in a response, a canary token in a body, a
// host that serves several kinds of bait. It is called once for a signal of
// a host, and again only when the signal's wording changes. exchangeID names
// the exchange that raised them.
type DecoySink func(host string, port int, exchangeID string, signals []decoy.Signal)

// decoyReportedCap bounds the memory of what was already reported.
const decoyReportedCap = 8192

// SetDecoySink sets where decoy signals go. Without a sink the recorder
// still keeps the lure counts and reports nothing.
func (t *Traffic) SetDecoySink(sink DecoySink) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.decoySink = sink
}

// decoySeen is what one exchange showed.
type decoySeen struct {
	signals []decoy.Signal
	lure    string // kind of lure the request asked for, "" for none
	served  bool   // the response is that lure
}

// observeDecoy examines one response as it was received. It reads the
// headers, and of a textual body or the body of a lure request the first
// decoy.MaxBodyScan bytes, decoded.
func observeDecoy(path string, status int, header http.Header, contentType string, body []byte) decoySeen {
	var seen decoySeen
	seen.lure, _ = decoy.LurePath(path)
	textual := textualType(contentType)
	obs := decoy.HTTPObservation{Status: status, Header: header, Body: body}
	if textual || seen.lure != "" {
		obs.Body = decodedPrefix(header.Get("Content-Encoding"), body, decoy.MaxBodyScan)
	}
	seen.signals = decoy.HTTP(obs)
	if textual {
		seen.signals = append(seen.signals, decoy.Tokens(obs.Body)...)
	}
	if seen.lure != "" {
		seen.served = decoy.LureServed(seen.lure, status, obs.Body)
	}
	return seen
}

// textualType reports whether a body of this content type is worth reading
// for text: a response with no type, text, or one of the structured text
// formats. A file handed out as a download often has the generic binary
// type, so that one is read too.
func textualType(contentType string) bool {
	ct := strings.ToLower(contentType)
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.TrimSpace(ct)
	switch {
	case ct == "", strings.HasPrefix(ct, "text/"), ct == "application/octet-stream":
		return true
	}
	for _, part := range []string{"json", "xml", "javascript", "yaml", "x-www-form-urlencoded", "x-sh", "x-httpd-php", "toml"} {
		if strings.Contains(ct, part) {
			return true
		}
	}
	return false
}

// saveLure counts a lure request inside the transaction that writes its
// exchange.
func saveLure(tx *sql.Tx, host string, seen decoySeen) error {
	if seen.lure == "" || host == "" {
		return nil
	}
	served := 0
	if seen.served {
		served = 1
	}
	_, err := tx.Exec(`INSERT INTO host_lures(host,kind,requested,served) VALUES(?,?,1,?)
ON CONFLICT(host,kind) DO UPDATE SET requested=requested+1, served=served+excluded.served`, host, seen.lure, served)
	return err
}

// decoyReport returns the call that hands what an exchange showed to the
// sink, or nil when there is nothing new to say. The caller holds the write
// lock and makes the call after releasing it.
func (t *Traffic) decoyReport(host string, port int, exchangeID string, seen decoySeen) func() {
	sink := t.decoySink
	if sink == nil || host == "" {
		return nil
	}
	signals := seen.signals
	if seen.served {
		signals = append(signals, decoy.Lures(t.luresServed(host))...)
	}
	var fresh []decoy.Signal
	for _, s := range signals {
		key := host + "\x00" + s.ID
		if said, ok := t.decoyReported[key]; ok && said == s.Evidence {
			continue
		}
		if t.decoyReported == nil || len(t.decoyReported) >= decoyReportedCap {
			t.decoyReported = map[string]string{}
		}
		t.decoyReported[key] = s.Evidence
		fresh = append(fresh, s)
	}
	if len(fresh) == 0 {
		return nil
	}
	return func() { sink(host, port, exchangeID, fresh) }
}

// luresServed returns the kinds of lure a host has served.
func (t *Traffic) luresServed(host string) []string {
	rows, err := t.db.Query(`SELECT kind FROM host_lures WHERE host=? AND served>0`, host)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var kinds []string
	for rows.Next() {
		var kind string
		if rows.Scan(&kind) == nil {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// LureCounts returns, for one host, how many times each kind of lure was
// asked for and how many times it was served.
func (t *Traffic) LureCounts(host string) map[string][2]int {
	out := map[string][2]int{}
	rows, err := t.db.Query(`SELECT kind,requested,served FROM host_lures WHERE host=?`, host)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var requested, served int
		if rows.Scan(&kind, &requested, &served) == nil {
			out[kind] = [2]int{requested, served}
		}
	}
	return out
}

// urlPort returns the port a request went to.
func urlPort(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return 443
	case "http", "ws":
		return 80
	}
	return 0
}
