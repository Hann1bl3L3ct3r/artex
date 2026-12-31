// Package egress provides an opt-in target noise governor shared by ARTEX's
// own outbound HTTP verifiers and collectors. When set to ProfileOff (the
// default), Do() is a strict zero-overhead passthrough.
package egress

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ProfileOff        = "off"
	ProfileQuiet      = "quiet"
	ProfileBalanced   = "balanced"
	ProfileAggressive = "aggressive"
)

// ProfileSpec defines the pacing limits for one noise profile.
type ProfileSpec struct {
	Name             string        `json:"name"`
	RequestsPerSec   float64       `json:"requests_per_sec"`
	MaxInFlightHost  int           `json:"max_in_flight_host"`
	MaxInFlightTotal int           `json:"max_in_flight_total"`
	JitterMaxMs      int           `json:"jitter_max_ms"`
	BackoffBase      time.Duration `json:"-"`
	BackoffMax       time.Duration `json:"-"`
}

var profileSpecs = map[string]ProfileSpec{
	ProfileOff: {
		Name: ProfileOff,
	},
	ProfileQuiet: {
		Name:             ProfileQuiet,
		RequestsPerSec:   1.0,
		MaxInFlightHost:  2,
		MaxInFlightTotal: 8,
		JitterMaxMs:      150,
		BackoffBase:      2 * time.Second,
		BackoffMax:       30 * time.Second,
	},
	ProfileBalanced: {
		Name:             ProfileBalanced,
		RequestsPerSec:   5.0,
		MaxInFlightHost:  4,
		MaxInFlightTotal: 20,
		JitterMaxMs:      50,
		BackoffBase:      1 * time.Second,
		BackoffMax:       20 * time.Second,
	},
	ProfileAggressive: {
		Name:             ProfileAggressive,
		RequestsPerSec:   15.0,
		MaxInFlightHost:  10,
		MaxInFlightTotal: 50,
		JitterMaxMs:      15,
		BackoffBase:      500 * time.Millisecond,
		BackoffMax:       10 * time.Second,
	},
}

// ValidProfile reports whether name is a recognized noise profile.
func ValidProfile(name string) bool {
	_, ok := profileSpecs[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// SpecFor returns the ProfileSpec for name (defaulting to ProfileOff).
func SpecFor(name string) ProfileSpec {
	if spec, ok := profileSpecs[strings.ToLower(strings.TrimSpace(name))]; ok {
		return spec
	}
	return profileSpecs[ProfileOff]
}

// HostStats summarizes governor activity for one target host.
type HostStats struct {
	Host         string `json:"host"`
	Requests     int64  `json:"requests"`
	RateLimited  int64  `json:"rate_limited"`
	InFlight     int    `json:"in_flight"`
	BackoffUntil string `json:"backoff_until,omitempty"`
}

// Snapshot is the operator-facing status returned by GET /api/settings/noise.
type Snapshot struct {
	Profile string      `json:"profile"`
	Spec    ProfileSpec `json:"spec"`
	Hosts   []HostStats `json:"hosts"`
}

type hostState struct {
	nextSlot     time.Time
	backoffUntil time.Time
	consec429    int
	inFlight     int
	requests     int64
	rateLimited  int64
}

// Governor enforces per-host pacing, concurrency caps, and 429/503 backoff.
type Governor struct {
	mu       sync.Mutex
	profile  string
	inFlight int
	hosts    map[string]*hostState
}

// New creates a Governor starting at profile (defaults to ProfileOff).
func New(profile string) *Governor {
	p := strings.ToLower(strings.TrimSpace(profile))
	if !ValidProfile(p) {
		p = ProfileOff
	}
	return &Governor{
		profile: p,
		hosts:   map[string]*hostState{},
	}
}

var (
	defaultOnce sync.Once
	defaultGov  *Governor
)

// Default returns the process-wide noise governor, initialized from
// ARTEX_NOISE_PROFILE (default: off).
func Default() *Governor {
	defaultOnce.Do(func() {
		defaultGov = New(os.Getenv("ARTEX_NOISE_PROFILE"))
	})
	return defaultGov
}

// SetProfile switches the active profile at runtime without restart.
func (g *Governor) SetProfile(name string) error {
	p := strings.ToLower(strings.TrimSpace(name))
	if !ValidProfile(p) {
		return fmt.Errorf("invalid noise profile %q (expected off, quiet, balanced, or aggressive)", name)
	}
	g.mu.Lock()
	g.profile = p
	g.mu.Unlock()
	return nil
}

// Profile returns the currently active noise profile name.
func (g *Governor) Profile() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.profile
}

// Snapshot returns current profile metadata and per-host counters.
func (g *Governor) Snapshot() Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	hosts := make([]HostStats, 0, len(g.hosts))
	for h, st := range g.hosts {
		hs := HostStats{
			Host:        h,
			Requests:    st.requests,
			RateLimited: st.rateLimited,
			InFlight:    st.inFlight,
		}
		if st.backoffUntil.After(now) {
			hs.BackoffUntil = st.backoffUntil.UTC().Format(time.RFC3339)
		}
		hosts = append(hosts, hs)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	return Snapshot{
		Profile: g.profile,
		Spec:    SpecFor(g.profile),
		Hosts:   hosts,
	}
}

// Do executes req through client, applying pacing and backoff when the active
// profile is not ProfileOff.
func (g *Governor) Do(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if g == nil || g.Profile() == ProfileOff || req == nil || req.URL == nil {
		return client.Do(req)
	}
	host := strings.ToLower(req.URL.Hostname())
	if host == "" {
		return client.Do(req)
	}
	if err := g.acquire(ctx, host); err != nil {
		return nil, err
	}
	defer g.release(host)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	g.observe(host, resp)
	return resp, nil
}

// Burst reserves host for n requests that have to leave in the same instant,
// and returns the function that gives the reservation back. It waits once, for
// the host's next slot and for any backoff, and then lets all n go: pacing them
// one by one through Do would put a slot between them, and a race test whose
// requests arrive a slot apart reports "no race" for a target that has one.
// The slot after the burst is pushed out by n intervals, so the average rate
// of the profile still holds. The caller sends the requests itself and passes
// each response to Observe.
func (g *Governor) Burst(ctx context.Context, host string, n int) (release func(), err error) {
	noop := func() {}
	if g == nil || host == "" || n <= 0 || g.Profile() == ProfileOff {
		return noop, nil
	}
	for {
		g.mu.Lock()
		spec := SpecFor(g.profile)
		if spec.Name == ProfileOff {
			g.mu.Unlock()
			return noop, nil
		}
		st := g.hosts[host]
		if st == nil {
			st = &hostState{}
			g.hosts[host] = st
		}
		now := time.Now()
		var wait time.Duration
		if st.backoffUntil.After(now) {
			wait = st.backoffUntil.Sub(now)
		} else if st.nextSlot.After(now) {
			wait = st.nextSlot.Sub(now)
		}
		if wait == 0 {
			interval := time.Duration(float64(time.Second) / spec.RequestsPerSec)
			st.nextSlot = now.Add(time.Duration(n)*interval + randJitter(spec.JitterMaxMs))
			st.inFlight += n
			st.requests += int64(n)
			g.inFlight += n
			g.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					g.mu.Lock()
					defer g.mu.Unlock()
					if g.inFlight -= n; g.inFlight < 0 {
						g.inFlight = 0
					}
					if st := g.hosts[host]; st != nil {
						if st.inFlight -= n; st.inFlight < 0 {
							st.inFlight = 0
						}
					}
				})
			}, nil
		}
		g.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return noop, ctx.Err()
		case <-timer.C:
		}
	}
}

// Observe feeds the response of a request sent inside a Burst into the host's
// backoff state, as Do does for the requests it sends.
func (g *Governor) Observe(host string, resp *http.Response) {
	if g == nil || host == "" || g.Profile() == ProfileOff {
		return
	}
	g.observe(host, resp)
}

func (g *Governor) acquire(ctx context.Context, host string) error {
	for {
		g.mu.Lock()
		spec := SpecFor(g.profile)
		if spec.Name == ProfileOff {
			g.mu.Unlock()
			return nil
		}
		st := g.hosts[host]
		if st == nil {
			if len(g.hosts) >= 512 {
				for k, v := range g.hosts {
					if v.inFlight == 0 {
						delete(g.hosts, k)
						break
					}
				}
			}
			st = &hostState{}
			g.hosts[host] = st
		}
		now := time.Now()
		var wait time.Duration
		if st.backoffUntil.After(now) {
			wait = st.backoffUntil.Sub(now)
		} else if st.nextSlot.After(now) {
			wait = st.nextSlot.Sub(now)
		} else if st.inFlight >= spec.MaxInFlightHost || g.inFlight >= spec.MaxInFlightTotal {
			wait = 25 * time.Millisecond
		}
		if wait == 0 {
			interval := time.Duration(float64(time.Second) / spec.RequestsPerSec)
			jitter := randJitter(spec.JitterMaxMs)
			st.nextSlot = now.Add(interval + jitter)
			st.inFlight++
			st.requests++
			g.inFlight++
			g.mu.Unlock()
			return nil
		}
		g.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (g *Governor) release(host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inFlight > 0 {
		g.inFlight--
	}
	if st := g.hosts[host]; st != nil && st.inFlight > 0 {
		st.inFlight--
	}
}

func (g *Governor) observe(host string, resp *http.Response) {
	if resp == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.hosts[host]
	if st == nil {
		return
	}
	spec := SpecFor(g.profile)
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		st.rateLimited++
		st.consec429++
		backoff := spec.BackoffBase * time.Duration(1<<min(st.consec429-1, 4))
		if ra := parseRetryAfter(resp.Header.Get("Retry-After")); ra > backoff {
			backoff = ra
		}
		if spec.BackoffMax > 0 && backoff > spec.BackoffMax {
			backoff = spec.BackoffMax
		}
		st.backoffUntil = time.Now().Add(backoff)
		return
	}
	st.consec429 = 0
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func randJitter(maxMs int) time.Duration {
	if maxMs <= 0 {
		return 0
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	n := int(binary.LittleEndian.Uint32(b[:]) % uint32(maxMs))
	return time.Duration(n) * time.Millisecond
}
