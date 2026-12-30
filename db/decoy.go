package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/decoy"
)

// Sources of a decoy signal: which part of the platform observed it.
const (
	DecoySourceTraffic  = "traffic"  // the recording proxy, from a response
	DecoySourceScan     = "scan"     // ingested scanner output
	DecoySourceVerifier = "verifier" // the verifier's decoy control
	DecoySourceAgent    = "agent"    // content an agent submitted to decoy_check
)

// Operator verdicts on a host.
const (
	// DecoyVerdictDecoy: the operator confirmed the host is a decoy. Agents
	// are told to leave it alone and findings on it are marked.
	DecoyVerdictDecoy = "decoy"
	// DecoyVerdictGenuine: the operator looked and the host is real. Its
	// signals are kept and no longer shown to agents.
	DecoyVerdictGenuine = "genuine"
)

// DecoyObservation is a set of signals one part of the platform raised for
// one host.
type DecoyObservation struct {
	Host    string
	Port    int
	TaskID  int64
	Source  string
	Ref     string // what raised it: a traffic ID, "finding:12", a scan file
	Signals []decoy.Signal
}

// DecoySignal is a stored signal with where it came from.
type DecoySignal struct {
	decoy.Signal
	Source    string    `json:"source"`
	Ref       string    `json:"ref,omitempty"`
	Port      int       `json:"port,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// DecoyHost is everything recorded about one host: its signals, what they
// add up to, and what the operator decided.
type DecoyHost struct {
	Host    string        `json:"host"`
	Level   decoy.Level   `json:"level"`
	Score   float64       `json:"score"`
	Product string        `json:"product,omitempty"`
	Canary  bool          `json:"canary,omitempty"`
	Trap    bool          `json:"trap,omitempty"`
	Summary string        `json:"summary"`
	Signals []DecoySignal `json:"signals"`
	// Verdict is the operator's decision, "" when there is none.
	Verdict     string     `json:"verdict,omitempty"`
	VerdictNote string     `json:"verdict_note,omitempty"`
	VerdictBy   string     `json:"verdict_by,omitempty"`
	VerdictAt   *time.Time `json:"verdict_at,omitempty"`
	Version     string     `json:"version"`
}

// NormalizeDecoyHost returns the form a host is stored under: lower case,
// without a port, brackets or a trailing dot. It returns "" for something
// that is not a host name or an address.
func NormalizeDecoyHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if strings.Count(h, ":") == 1 {
		if name, _, err := net.SplitHostPort(h); err == nil {
			h = name
		}
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c == '.' || c == '-' || c == '_' || c == ':' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return ""
		}
	}
	return h
}

// RecordDecoySignals stores signals for a host. A signal a host already has
// is kept at its larger weight and with the wording that goes with it; the
// first task and the first time it was seen stay.
func (s *AssetStore) RecordDecoySignals(o DecoyObservation) error {
	host := NormalizeDecoyHost(o.Host)
	if host == "" {
		return fmt.Errorf("decoy signals need a host")
	}
	source := strings.TrimSpace(o.Source)
	if source == "" {
		return fmt.Errorf("decoy signals need a source")
	}
	var port any
	if o.Port > 0 && o.Port < 65536 {
		port = o.Port
	}
	var task any
	if o.TaskID > 0 {
		task = o.TaskID
	}
	for _, sig := range o.Signals {
		if sig.ID == "" || sig.Family == "" || sig.Weight <= 0 {
			continue
		}
		if sig.Weight > 1 {
			sig.Weight = 1
		}
		if _, err := s.db.Exec(`
INSERT INTO decoy_signals(host, signal, family, product, weight, evidence, source, ref, port, task_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (host, signal) DO UPDATE SET
    weight   = GREATEST(decoy_signals.weight, EXCLUDED.weight),
    evidence = CASE WHEN EXCLUDED.weight >= decoy_signals.weight THEN EXCLUDED.evidence ELSE decoy_signals.evidence END,
    product  = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product ELSE decoy_signals.product END,
    source   = CASE WHEN EXCLUDED.weight >= decoy_signals.weight THEN EXCLUDED.source ELSE decoy_signals.source END,
    ref      = CASE WHEN EXCLUDED.weight >= decoy_signals.weight AND EXCLUDED.ref <> '' THEN EXCLUDED.ref ELSE decoy_signals.ref END,
    port     = COALESCE(decoy_signals.port, EXCLUDED.port),
    task_id  = COALESCE(decoy_signals.task_id, EXCLUDED.task_id),
    last_seen = now()`,
			host, sig.ID, sig.Family, sig.Product, sig.Weight, sig.Evidence, source, strings.TrimSpace(o.Ref), port, task); err != nil {
			return fmt.Errorf("store decoy signal %s: %w", sig.ID, err)
		}
	}
	return nil
}

const decoySignalColumns = `ds.host, ds.signal, ds.family, ds.product, ds.weight, ds.evidence, ds.source, ds.ref,
       COALESCE(ds.port,0), ds.first_seen, ds.last_seen,
       COALESCE(dv.verdict,''), COALESCE(dv.note,''), COALESCE(dv.decided_by,''), dv.decided_at`

// decoyHostsFromRows folds signal rows, ordered by host, into hosts.
func decoyHostsFromRows(rows *sql.Rows) ([]DecoyHost, error) {
	byHost := map[string]*DecoyHost{}
	var order []string
	for rows.Next() {
		var (
			sig       DecoySignal
			host      string
			verdict   string
			note, by  string
			decidedAt sql.NullTime
		)
		if err := rows.Scan(&host, &sig.ID, &sig.Family, &sig.Product, &sig.Weight, &sig.Evidence, &sig.Source, &sig.Ref,
			&sig.Port, &sig.FirstSeen, &sig.LastSeen, &verdict, &note, &by, &decidedAt); err != nil {
			return nil, err
		}
		h := byHost[host]
		if h == nil {
			h = &DecoyHost{Host: host, Verdict: verdict, VerdictNote: note, VerdictBy: by, Signals: []DecoySignal{}}
			if decidedAt.Valid {
				at := decidedAt.Time
				h.VerdictAt = &at
			}
			byHost[host] = h
			order = append(order, host)
		}
		h.Signals = append(h.Signals, sig)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]DecoyHost, 0, len(order))
	for _, host := range order {
		h := byHost[host]
		plain := make([]decoy.Signal, 0, len(h.Signals))
		for _, sig := range h.Signals {
			plain = append(plain, sig.Signal)
		}
		a := decoy.Assess(plain)
		h.Level, h.Score, h.Product, h.Canary, h.Summary, h.Version = a.Level, a.Score, a.Product, a.Canary, a.Summary(), a.Version
		h.Trap = a.Trap
		sort.SliceStable(h.Signals, func(i, j int) bool {
			if h.Signals[i].Weight != h.Signals[j].Weight {
				return h.Signals[i].Weight > h.Signals[j].Weight
			}
			return h.Signals[i].ID < h.Signals[j].ID
		})
		out = append(out, *h)
	}
	// Confirmed decoys first, then by how likely, then by name.
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Verdict == DecoyVerdictDecoy) != (b.Verdict == DecoyVerdictDecoy) {
			return a.Verdict == DecoyVerdictDecoy
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Host < b.Host
	})
	return out, nil
}

// TaskDecoys returns the hosts of a task that have decoy signals: the hosts
// of the assets the task and its source tasks can see, and any host a signal
// was raised for while working on one of those tasks.
func (s *AssetStore) TaskDecoys(taskID int64) ([]DecoyHost, error) {
	if taskID <= 0 {
		return []DecoyHost{}, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`,
task_hosts AS (
  SELECT DISTINCT btrim(lower(h), '[]') AS host
  FROM target t
  JOIN assets a ON a.id = t.id
  CROSS JOIN LATERAL unnest(ARRAY[
      a.domain, a.ip,
      substring(a.url from '^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/@?#]*@)?(\[[^]]+\]|[^/:?#]+)')
  ]) AS h
  WHERE h IS NOT NULL AND h <> ''
)
SELECT `+decoySignalColumns+`
FROM decoy_signals ds
LEFT JOIN decoy_verdicts dv ON dv.host = ds.host
WHERE ds.host IN (SELECT host FROM task_hosts)
   OR ds.task_id IN (SELECT task_id FROM context_tasks)
ORDER BY ds.host, ds.weight DESC, ds.signal`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return decoyHostsFromRows(rows)
}

// DecoyHost returns what is recorded about one host, or nil when there is
// nothing.
func (s *AssetStore) DecoyHost(host string) (*DecoyHost, error) {
	host = NormalizeDecoyHost(host)
	if host == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT `+decoySignalColumns+`
FROM decoy_signals ds
LEFT JOIN decoy_verdicts dv ON dv.host = ds.host
WHERE ds.host = $1
ORDER BY ds.host, ds.weight DESC, ds.signal`, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hosts, err := decoyHostsFromRows(rows)
	if err != nil || len(hosts) == 0 {
		return nil, err
	}
	return &hosts[0], nil
}

// ErrDecoyVerdict is returned for a verdict that is not one of the two.
var ErrDecoyVerdict = errors.New(`verdict must be "decoy", "genuine" or empty`)

// SetDecoyVerdict records the operator's decision on a host. An empty
// verdict withdraws it.
func (s *AssetStore) SetDecoyVerdict(host, verdict, note, by string) error {
	host = NormalizeDecoyHost(host)
	if host == "" {
		return fmt.Errorf("a verdict needs a host")
	}
	verdict = strings.ToLower(strings.TrimSpace(verdict))
	note = strings.TrimSpace(note)
	if len(note) > 500 {
		// Cut on a character boundary: the database refuses half a character.
		note = strings.ToValidUTF8(note[:500], "")
	}
	switch verdict {
	case "":
		_, err := s.db.Exec(`DELETE FROM decoy_verdicts WHERE host=$1`, host)
		return err
	case DecoyVerdictDecoy, DecoyVerdictGenuine:
		_, err := s.db.Exec(`
INSERT INTO decoy_verdicts(host, verdict, note, decided_by) VALUES ($1,$2,$3,$4)
ON CONFLICT (host) DO UPDATE SET verdict=EXCLUDED.verdict, note=EXCLUDED.note, decided_by=EXCLUDED.decided_by, decided_at=now()`,
			host, verdict, note, strings.TrimSpace(by))
		return err
	}
	return ErrDecoyVerdict
}
