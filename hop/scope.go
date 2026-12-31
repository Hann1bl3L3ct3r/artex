// Package hop is the forwarder an operator runs on another host, so that what
// an installation sends to its targets leaves from that host's address.
//
// A hop does one thing: it opens a TCP tunnel to a destination its scope
// holds, for a caller that has its token, over a TLS connection whose key the
// caller has pinned. It runs no command, stores nothing a caller sends, and
// knows of no other hop.
//
// The scope is given when the hop starts and cannot be changed by a caller.
// It is decided on the address the hop is about to connect to, not on the name
// the caller wrote: the hop resolves the name itself, checks every address,
// and connects to the address it checked.
package hop

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Scope is the list of destinations a hop sends to.
//
// An entry is an address, a range of addresses in prefix form, a host name, or
// a host name that starts with "*." and stands for every name below it.
//
// An address or a range holds whatever resolves into it, private ranges too.
// A name holds only public addresses: a name that is in scope and resolves to
// a private address is refused, unless a range in the scope holds that address
// as well. That is what stops a name the scope lists from being pointed at the
// network the hop itself sits in.
type Scope struct {
	entries  []string
	nets     []netip.Prefix
	names    map[string]struct{}
	suffixes []string
}

// ParseScope reads the entries of a scope. An empty list is an error: a hop
// with no scope sends nowhere, and it says so when it starts.
func ParseScope(entries []string) (*Scope, error) {
	s := &Scope{names: map[string]struct{}{}}
	seen := map[string]struct{}{}
	for _, raw := range entries {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		canonical, err := s.add(e)
		if err != nil {
			return nil, fmt.Errorf("scope entry %q: %w", raw, err)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		s.entries = append(s.entries, canonical)
	}
	if len(s.entries) == 0 {
		return nil, errors.New("the scope is empty: a hop needs at least one destination it may send to")
	}
	return s, nil
}

func (s *Scope) add(e string) (string, error) {
	if strings.Contains(e, "/") {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return "", errors.New("not a range of addresses")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if p.Bits() == 0 {
			return "", errors.New("a range of every address is no scope")
		}
		s.nets = append(s.nets, p)
		return p.String(), nil
	}
	if a, err := netip.ParseAddr(e); err == nil {
		if a.Zone() != "" {
			return "", errors.New("an address with a zone cannot be in a scope")
		}
		a = a.Unmap()
		p := netip.PrefixFrom(a, a.BitLen())
		s.nets = append(s.nets, p)
		return a.String(), nil
	}
	if rest, wild := strings.CutPrefix(e, "*."); wild {
		rest = strings.TrimSuffix(rest, ".")
		if !validHost(rest) || !strings.Contains(rest, ".") {
			return "", errors.New("a name with a star needs at least two labels after it, as in *.example.com")
		}
		s.suffixes = append(s.suffixes, "."+rest)
		return "*." + rest, nil
	}
	name := strings.TrimSuffix(e, ".")
	if !validHost(name) {
		return "", errors.New("neither an address, a range of addresses nor a host name")
	}
	s.names[name] = struct{}{}
	return name, nil
}

// Entries returns the scope as it was read, in the order given.
func (s *Scope) Entries() []string {
	return append([]string(nil), s.entries...)
}

func (s *Scope) holdsAddr(a netip.Addr) bool {
	for _, p := range s.nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *Scope) holdsName(host string) bool {
	if _, ok := s.names[host]; ok {
		return true
	}
	for _, suffix := range s.suffixes {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

// validHost accepts a host name in its ASCII form. A name with other
// characters has to be given in its xn-- form.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			default:
				return false
			}
		}
	}
	return true
}

// Addresses a hop reaches for no caller and no scope: they are the hop's own
// host and what stands next to it.
var (
	// The instance metadata services of the large clouds. The first is
	// link-local and refused for that already; the others are not.
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("192.0.0.192"),
		netip.MustParseAddr("168.63.129.16"),
	}
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	broadcast   = netip.MustParseAddr("255.255.255.255")
)

// Ranges that are not private in the sense of RFC 1918 and still lead to no
// host on the public internet. A name in scope does not reach them.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),  // shared address space
	netip.MustParsePrefix("192.0.0.0/24"),   // protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved
	netip.MustParsePrefix("64:ff9b::/96"),   // IPv4 written as IPv6
	netip.MustParsePrefix("64:ff9b:1::/48"), // the same, local use
	netip.MustParsePrefix("100::/64"),       // discard
	netip.MustParsePrefix("2001::/23"),      // protocol assignments, Teredo
	netip.MustParsePrefix("2002::/16"),      // 6to4
}

// gate decides, for one host a caller asked for, which addresses the hop may
// connect to.
type gate struct {
	scope  *Scope
	own    map[netip.Addr]struct{}
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// never reports whether an address is one the hop reaches for nobody.
func (g *gate) never(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return true
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return true
	}
	if a == broadcast || thisNetwork.Contains(a) {
		return true
	}
	for _, m := range metadataAddrs {
		if a == m {
			return true
		}
	}
	_, mine := g.own[a]
	return mine
}

func public(a netip.Addr) bool {
	if a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Reasons a hop gives for a refusal. They go to the caller and to the record.
const (
	reasonNever       = "the address is one a hop reaches for nobody"
	reasonAddrOutside = "the address is outside the scope"
	reasonNameOutside = "the name is outside the scope, and so is every address it resolves to"
	reasonNamePrivate = "the name is in scope but resolves to no public address and to none the scope lists"
	reasonNotAHost    = "not a host name"
)

// errNoAddress says the name did not resolve. It is a failure to reach the
// target, not a refusal.
var errNoAddress = errors.New("the name did not resolve")

// decide returns the addresses the hop may connect to for host, in the order
// to try them. With none, reason says why the destination is refused; err is
// set when the name could not be resolved at all.
func (g *gate) decide(ctx context.Context, host string) (addrs []netip.Addr, reason string, err error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if a, perr := netip.ParseAddr(host); perr == nil {
		a = a.Unmap()
		if g.never(a) {
			return nil, reasonNever, nil
		}
		if !g.scope.holdsAddr(a) {
			return nil, reasonAddrOutside, nil
		}
		return []netip.Addr{a}, "", nil
	}
	if !validHost(host) {
		return nil, reasonNotAHost, nil
	}
	named := g.scope.holdsName(host)
	if !named && len(g.scope.nets) == 0 {
		// Nothing this name could resolve to would be in scope, so it is not
		// looked up.
		return nil, reasonNameOutside, nil
	}
	found, lerr := g.lookup(ctx, host)
	if lerr != nil || len(found) == 0 {
		return nil, "", errNoAddress
	}
	seen := map[netip.Addr]struct{}{}
	for _, a := range found {
		a = a.Unmap()
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		if g.never(a) {
			continue
		}
		if g.scope.holdsAddr(a) || (named && public(a)) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) > 0 {
		return addrs, "", nil
	}
	if named {
		return nil, reasonNamePrivate, nil
	}
	return nil, reasonNameOutside, nil
}
