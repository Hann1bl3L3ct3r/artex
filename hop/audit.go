package hop

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// The events of the record.
const (
	EventOpen    = "open"    // a tunnel is about to be opened
	EventRefused = "refused" // the destination is not one the hop sends to
	EventFailed  = "failed"  // the destination did not answer
	EventClose   = "close"   // a tunnel ended
)

// Event is one line of the record: one thing the hop did, or declined to do,
// for a caller that had its token.
type Event struct {
	Time  time.Time `json:"time"`
	Event string    `json:"event"`
	// ID joins the lines of one tunnel.
	ID uint64 `json:"id"`
	// Client is the address the request came from.
	Client string `json:"client"`
	// Host is the destination as the caller wrote it, Addr the address the
	// hop connected to.
	Host   string `json:"host"`
	Port   string `json:"port"`
	Addr   string `json:"addr,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Up and Down count the bytes sent to the target and received from it.
	Up     int64 `json:"up,omitempty"`
	Down   int64 `json:"down,omitempty"`
	Millis int64 `json:"ms,omitempty"`
}

// Audit is the record of what left through the hop: one line of JSON for each
// event, appended. It is what tells a target's owner, afterwards, which
// connections from the hop's address were this engagement's.
//
// A tunnel is opened only after its line has been written. A hop that cannot
// write its record opens nothing.
type Audit struct {
	mu sync.Mutex
	w  io.Writer
	c  io.Closer
}

// OpenAudit opens the record at path for appending, creating it if needed.
func OpenAudit(path string) (*Audit, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Audit{w: f, c: f}, nil
}

// NewAudit writes the record to w.
func NewAudit(w io.Writer) *Audit { return &Audit{w: w} }

// Write appends one event.
func (a *Audit) Write(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err = a.w.Write(append(line, '\n'))
	return err
}

// Close closes the record.
func (a *Audit) Close() error {
	if a.c == nil {
		return nil
	}
	return a.c.Close()
}
