package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/probe"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/verify"
)

const (
	// probeTimeout bounds one check as a whole.
	probeTimeout = 3 * time.Minute
	// probeLookupTimeout bounds one DNS question of a check.
	probeLookupTimeout = 10 * time.Second
	// probeTrafficRows is how many recent exchanges are read to find the one
	// a check sent.
	probeTrafficRows = 5
)

// surfaceProbes runs the checks of package probe for the agents. A check
// leaves the server the way the finding verifier does: held to the task's
// scope rules, paced with the verifier's own requests, and through the
// recording proxy, so what it sent is in the traffic store.
type surfaceProbes struct{ s *Server }

func (s *Server) surfaceProbes() *surfaceProbes { return &surfaceProbes{s: s} }

// Run implements agent.SurfaceProber.
func (p *surfaceProbes) Run(ctx context.Context, taskID int64, in probe.Input) (*probe.Result, error) {
	if taskID <= 0 {
		return nil, &probe.InputError{Detail: "a check runs inside a task: its scope rules decide what may be reached"}
	}
	v := p.s.findingProofs()
	// A check an agent of a running task started stops with the task: once
	// the operator pauses or stops it, no further request leaves. A check in
	// a task that was not running when it began (the main agent asked by the
	// operator after the task finished) is a deliberate act and is not
	// watched. The verifier draws the same line.
	var live func() bool
	if v.taskMayRun(taskID) {
		live = func() bool { return v.taskMayRun(taskID) }
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	transport := p.s.repeaterTransport(true, true)
	if tr, ok := transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	sender := &verify.HTTPSender{Transport: transport, MaxBody: verifyBodyCap}
	gate := v.gate(taskID, live)
	gateAddr := v.gateAddr(taskID, live)
	gateZone := v.gateZone(taskID, live)

	env := probe.Env{
		Send: func(ctx context.Context, r *verify.Request) (*verify.Response, error) {
			if err := gate(ctx, r); err != nil {
				return nil, outOfScope(err)
			}
			if err := v.pace(ctx, taskID); err != nil {
				return nil, err
			}
			return sender.Send(ctx, r)
		},
		TrafficID: p.trafficID,
		Dial:      v.dialer(taskID, p.s.verifierProxy),
		// The recording proxy answers a TLS handshake in the target's place.
		DialTLS: v.dialer(taskID, p.s.upstreamProxy),
		GateAddr: func(ctx context.Context, host string, port int) error {
			return outOfScope(gateAddr(ctx, host, port))
		},
		GateZone: func(ctx context.Context, zone, host string, port int) error {
			return outOfScope(gateZone(ctx, zone, host, port))
		},
		Resolver:  systemResolver{r: &net.Resolver{PreferGo: true}},
		UserAgent: httpidentity.UserAgent(),
	}
	return probe.Run(ctx, in, env)
}

func outOfScope(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", probe.ErrOutOfScope, err)
}

// trafficID finds the exchange a check sent by the random marker its request
// carried. The recording proxy stores an exchange before it hands the
// response back, so the exchange is there once the check has its answer.
// Every candidate is read again and must hold the marker: a traffic store
// without a text index answers the search with its newest rows.
func (p *surfaceProbes) trafficID(ctx context.Context, marker string) string {
	store := p.s.m.traffic
	if store == nil || !p.s.m.TrafficEnabled() || len(marker) < 12 {
		return ""
	}
	rows, _, err := store.Page(traffic.PageQuery{Body: marker, RespMin: -1, RespMax: -1}, 0, probeTrafficRows)
	if err != nil {
		return ""
	}
	exchanges := trafficExchanges{store: store}
	for _, row := range rows {
		rec, err := exchanges.Recorded(ctx, row.ID)
		if err == nil && strings.Contains(rec.ReqHead, marker) {
			return row.ID
		}
	}
	return ""
}

// upstreamProxy is the way out for a connection that must reach the target's
// own TLS stack: the recording proxy would complete the handshake in the
// target's place. It is the operator's egress without the recording: the
// local forwarder when a global proxy or a proxy pool is configured, and a
// direct connection otherwise.
func (s *Server) upstreamProxy() *url.URL {
	raw := strings.TrimSpace(s.m.GlobalProxy())
	if (raw != "" || s.m.proxyPoolConfigured.Load()) && s.m.forwardProxy != nil {
		raw = s.m.forwardProxy.Addr()
	}
	// Only a hop with no forwarder to reach it through is changed by this.
	raw = s.m.dialableProxy(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// systemResolver answers a check's DNS questions with the server's resolver.
type systemResolver struct{ r *net.Resolver }

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func (d systemResolver) NameServers(ctx context.Context, zone string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeLookupTimeout)
	defer cancel()
	records, err := d.r.LookupNS(ctx, zone)
	if err != nil && !notFound(err) {
		return nil, err
	}
	out := make([]string, 0, len(records))
	for _, ns := range records {
		if host := strings.TrimSuffix(strings.TrimSpace(ns.Host), "."); host != "" {
			out = append(out, host)
		}
	}
	return out, nil
}

// Alias returns the canonical name the resolver reports for host when it
// differs from host. That is the first or the last name of the alias chain,
// depending on the answer; the check asks again until the name stops changing.
func (d systemResolver) Alias(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeLookupTimeout)
	defer cancel()
	name, err := d.r.LookupCNAME(ctx, host)
	if err != nil {
		if notFound(err) {
			return "", nil
		}
		return "", err
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == strings.ToLower(strings.TrimSuffix(host, ".")) {
		return "", nil
	}
	return name, nil
}

func (d systemResolver) Exists(ctx context.Context, host string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, probeLookupTimeout)
	defer cancel()
	addrs, err := d.r.LookupHost(ctx, host)
	if err != nil {
		if notFound(err) {
			return false, nil
		}
		return false, err
	}
	return len(addrs) > 0, nil
}
