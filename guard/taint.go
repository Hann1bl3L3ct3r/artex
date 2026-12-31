package guard

import (
	"sync"
	"time"
)

// Taint tracks tasks or sessions that recently consumed untrusted content
// containing suspected prompt-injection instructions. While active, high-risk
// local tool calls are escalated for operator confirmation so a poisoned page
// cannot silently trigger shell execution or file writes.
type Taint struct {
	mu     sync.Mutex
	until  map[string]time.Time
	reason map[string]string
	limit  int
	ttl    time.Duration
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
		until:  map[string]time.Time{},
		reason: map[string]string{},
		limit:  limit,
		ttl:    ttl,
	}
}

// Mark flags key as tainted until ttl from now.
func (t *Taint) Mark(key, reason string) {
	if t == nil || key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.until) >= t.limit {
		for k, exp := range t.until {
			if exp.Before(now) {
				delete(t.until, k)
				delete(t.reason, k)
			}
		}
	}
	t.until[key] = now.Add(t.ttl)
	t.reason[key] = reason
}

// Active reports whether key is currently tainted and returns the reason.
func (t *Taint) Active(key string) (bool, string) {
	if t == nil || key == "" {
		return false, ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	exp, ok := t.until[key]
	if !ok {
		return false, ""
	}
	if exp.Before(time.Now()) {
		delete(t.until, key)
		delete(t.reason, key)
		return false, ""
	}
	return true, t.reason[key]
}

// Clear removes a taint entry (called once an operator approves continuing).
func (t *Taint) Clear(key string) {
	if t == nil || key == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.until, key)
	delete(t.reason, key)
}
