package guard

import (
	"crypto/sha256"
	"sync"
	"time"
)

// TaintMark is what a suspicious tool output left behind: what the scan found,
// in the output of which tool, and the text it matched.
type TaintMark struct {
	Reason   string
	Tool     string
	Evidence string
	At       time.Time // when this content was first seen
	Until    time.Time // when the mark stops applying
}

// Taint tracks the agents that recently read untrusted content with suspected
// prompt-injection instructions in it. While a mark is active, the high-risk
// calls of that agent are held for the operator, so a poisoned page cannot
// quietly start a shell command, write a file or send a request.
type Taint struct {
	mu     sync.Mutex
	marks  map[string]TaintMark
	digest map[string][sha256.Size]byte
	limit  int
	ttl    time.Duration
	now    func() time.Time
}

// NewTaint creates a bounded TTL taint tracker.
func NewTaint(ttl time.Duration, limit int) *Taint {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if limit <= 0 {
		limit = 128
	}
	return &Taint{
		marks:  map[string]TaintMark{},
		digest: map[string][sha256.Size]byte{},
		limit:  limit,
		ttl:    ttl,
		now:    time.Now,
	}
}

// Mark flags key as tainted for the TTL, with only a reason to show.
func (t *Taint) Mark(key, reason string) {
	t.MarkOutput(key, TaintMark{Reason: reason})
}

// MarkOutput flags key as tainted for the TTL, counted from the first time this
// content was seen. Reading the same content again does not start the time
// over: an agent that polls a page with one suspicious line in it would
// otherwise never leave the mark. Different content replaces the mark and
// starts a new TTL.
func (t *Taint) MarkOutput(key string, m TaintMark) {
	if t == nil || key == "" {
		return
	}
	sum := sha256.Sum256([]byte(m.Reason + "\x00" + m.Evidence))
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if cur, ok := t.marks[key]; ok && now.Before(cur.Until) && t.digest[key] == sum {
		return
	}
	if len(t.marks) >= t.limit {
		for k, cur := range t.marks {
			if !now.Before(cur.Until) {
				delete(t.marks, k)
				delete(t.digest, k)
			}
		}
	}
	m.At, m.Until = now, now.Add(t.ttl)
	t.marks[key] = m
	t.digest[key] = sum
}

// Get returns the active mark of key.
func (t *Taint) Get(key string) (TaintMark, bool) {
	if t == nil || key == "" {
		return TaintMark{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.marks[key]
	if !ok {
		return TaintMark{}, false
	}
	if !t.now().Before(m.Until) {
		delete(t.marks, key)
		delete(t.digest, key)
		return TaintMark{}, false
	}
	return m, true
}

// Active reports whether key is currently tainted and returns the reason.
func (t *Taint) Active(key string) (bool, string) {
	m, ok := t.Get(key)
	return ok, m.Reason
}

// Clear removes a mark. The guard does not call it when the operator approves
// a held call: an approval is for that call, and the text that raised the mark
// is still in the agent's context. A mark ends when its TTL does.
func (t *Taint) Clear(key string) {
	if t == nil || key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.marks, key)
	delete(t.digest, key)
}
