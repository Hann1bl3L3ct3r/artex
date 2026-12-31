package verify

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zone_transfer: a name server hands a whole zone to anyone who asks when it
// answers a transfer request from the verifier with the zone's records. The
// control asks the same server for a zone that cannot exist; a server that
// hands that out too answers anything and proves nothing about the real zone.

const (
	ReasonZoneTransferred = "zone_transferred"
	ReasonZoneRefused     = "zone_transfer_refused"
	ReasonZoneAnyName     = "transfers_any_zone"

	dnsPort            = 53
	zoneControlTLD     = "invalid" // RFC 6761: no such zone exists
	zoneAttemptTimeout = 25 * time.Second
	maxZoneRecords     = 20000
	maxZoneBytes       = 8 << 20
	maxZoneNameBytes   = 253

	// ZoneCodeClosed is the Code of a transfer the server ended by closing
	// the connection without an answer, which is how some refuse.
	ZoneCodeClosed = "CLOSED"
	zoneCodeOK     = "NOERROR"
)

// ZoneRecord is one resource record of a transfer, as text.
type ZoneRecord struct {
	Name string `json:"name"`
	TTL  uint32 `json:"ttl"`
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
}

// ZoneTransfer is what one transfer request returned.
type ZoneTransfer struct {
	Code      string       `json:"code"` // NOERROR, REFUSED, NOTAUTH, CLOSED ...
	Records   []ZoneRecord `json:"records,omitempty"`
	Complete  bool         `json:"complete"`  // the closing SOA record arrived
	Truncated bool         `json:"truncated"` // reading stopped at the record or size limit
}

// Transferred reports whether the server handed out zone content: the opening
// SOA record and at least one record that is not a SOA. A lone SOA is how
// some servers say no.
func (z ZoneTransfer) Transferred() bool {
	if z.Code != zoneCodeOK || len(z.Records) < 2 || z.Records[0].Type != "SOA" {
		return false
	}
	for _, rec := range z.Records[1:] {
		if rec.Type != "SOA" {
			return true
		}
	}
	return false
}

// Summary counts the records by type, for a trial note.
func (z ZoneTransfer) Summary() string {
	counts := map[string]int{}
	for _, rec := range z.Records {
		counts[rec.Type]++
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	parts := make([]string, 0, len(types))
	for _, t := range types {
		parts = append(parts, t+" "+strconv.Itoa(counts[t]))
	}
	state := "read to the end"
	switch {
	case z.Truncated:
		state = "stopped at the verifier's limit"
	case !z.Complete:
		state = "the server stopped before the closing record"
	}
	return fmt.Sprintf("%d records, %s: %s", len(z.Records), state, strings.Join(parts, ", "))
}

func (c Claim) validateZone() *ClaimError {
	if err := c.direct(); err != nil {
		return err
	}
	if cerr := CheckZoneName(c.Zone); cerr != nil {
		return cerr
	}
	if strings.TrimSpace(c.Target) == "" {
		return claimErr(ReasonInvalidClaim, "target is required for zone_transfer: the name server that hands out the zone, host or host:port")
	}
	_, _, cerr := parseHostPort(c.Target, dnsPort)
	return cerr
}

// CheckZoneName reports whether zone is a DNS name a transfer can be asked
// for: letters, digits, hyphens and underscores in labels of 1 to 63 bytes.
func CheckZoneName(zone string) *ClaimError {
	if zone == "" {
		return claimErr(ReasonInvalidClaim, "zone is required for zone_transfer: the DNS zone, for example corp.example.com")
	}
	if len(zone) > maxZoneNameBytes {
		return claimErr(ReasonInvalidClaim, "zone is longer than %d bytes", maxZoneNameBytes)
	}
	for _, label := range strings.Split(zone, ".") {
		if label == "" || len(label) > 63 {
			return claimErr(ReasonInvalidClaim, "zone %q is not a DNS name", zone)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return claimErr(ReasonInvalidClaim, "zone %q is not a DNS name", zone)
			}
		}
	}
	return nil
}

func (r *run) oracleZone(ctx context.Context) Result {
	if r.deps.Dial == nil {
		return r.unverifiable(ReasonAuthNoDialer, "this build cannot open a connection to a name server")
	}
	host, port, cerr := parseHostPort(r.claim.Target, dnsPort)
	if cerr != nil {
		return r.unverifiable(cerr.Code, "%s", cerr.Detail)
	}
	zone := r.claim.Zone
	server := net.JoinHostPort(host, strconv.Itoa(port))

	steps := []struct {
		role string
		zone string
		want bool
	}{
		{"transfer", zone, true},
		{"control", r.rng.nonce(16) + "." + zoneControlTLD, false},
	}
	var got ZoneTransfer
	for _, step := range steps {
		trial := &Trial{Seq: len(r.trials) + 1, Role: step.role, URL: "dns://" + server + "/" + step.zone, Outcome: TrialInfo, Values: map[string]string{"zone": step.zone}}
		r.trials = append(r.trials, trial)
		// The gate is asked about the claimed zone both times: the control is
		// a question to the same server on the claim's behalf.
		if err := r.gateZone(ctx, zone, host, port); err != nil {
			trial.Outcome, trial.Note = TrialError, "not sent: "+err.Error()
			return r.unverifiable(ReasonOutOfScope, "the verifier did not connect: %v", err)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, zoneAttemptTimeout)
		started := r.deps.Now()
		answer, err := r.transfer(attemptCtx, server, step.zone)
		cancel()
		trial.LatencyMS = r.deps.Now().Sub(started).Milliseconds()

		if !step.want {
			if err == nil && answer.Transferred() {
				trial.Outcome, trial.Note = TrialFail, "handed out: "+answer.Summary()
				return r.refuted(ReasonZoneAnyName,
					"the name server %s handed out records for the zone %s too, a name the verifier made up under a domain that does not exist. It answers any transfer request, so its answer for %s shows nothing about that zone",
					server, step.zone, zone)
			}
			trial.Outcome, trial.Note = TrialPass, "refused: "+answer.Code
			if err != nil {
				trial.Note = "refused: " + clip(err.Error(), 160)
			}
			continue
		}
		if err != nil {
			trial.Outcome, trial.Note = TrialError, "no decision: "+clip(err.Error(), 200)
			if ctx.Err() != nil {
				return r.unverifiable(ReasonTimeout, "the verification ran out of time before the oracle could decide")
			}
			return r.unverifiable(ReasonTargetUnreachable, "the name server %s did not complete a transfer exchange: %s", server, clip(err.Error(), 200))
		}
		if !answer.Transferred() {
			trial.Outcome, trial.Note = TrialFail, "refused: "+answer.Code
			return r.refuted(ReasonZoneRefused, "the name server %s answered the verifier's transfer request for %s with %s and handed out no zone content", server, zone, answer.Code)
		}
		trial.Outcome, trial.Note = TrialPass, answer.Summary()
		r.level = LevelEvidenceBound
		got = answer
	}
	return r.proven(LevelReplayed, ReasonZoneTransferred,
		"the name server %s handed the zone %s to the verifier (%s) and refused the transfer of a zone that does not exist", server, zone, got.Summary())
}

func (r *run) gateZone(ctx context.Context, zone, host string, port int) error {
	switch {
	case r.deps.GateZone != nil:
		return r.deps.GateZone(ctx, zone, host, port)
	case r.deps.GateAddr != nil:
		return r.deps.GateAddr(ctx, host, port)
	}
	return nil
}

func (r *run) transfer(ctx context.Context, server, zone string) (ZoneTransfer, error) {
	conn, err := r.deps.Dial(ctx, server)
	if err != nil {
		return ZoneTransfer{}, err
	}
	defer conn.Close()
	return TransferZone(ctx, conn, zone, uint16(r.rng.intn(1<<16)))
}

// TransferZone asks the name server behind conn for a full transfer of zone
// and reads the answer. id is the query ID; pick it at random. An answer the
// server refused or cut short is a result, not an error; the error is set
// when no answer could be read at all.
func TransferZone(ctx context.Context, conn net.Conn, zone string, id uint16) (ZoneTransfer, error) {
	var out ZoneTransfer
	name, err := dnsmessage.NewName(strings.TrimSuffix(zone, ".") + ".")
	if err != nil {
		return out, fmt.Errorf("zone %q is not a DNS name: %w", zone, err)
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeAXFR, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		return out, fmt.Errorf("build the transfer request: %w", err)
	}
	deadline := time.Now().Add(zoneAttemptTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// DNS over TCP: every message is preceded by its length in two bytes.
	frame := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(frame, uint16(len(packed)))
	copy(frame[2:], packed)
	if _, err := conn.Write(frame); err != nil {
		return out, fmt.Errorf("send the transfer request: %w", err)
	}

	reader := bufio.NewReader(conn)
	soa, total := 0, 0
	for {
		var size [2]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil {
			return endOfZone(out, err)
		}
		message := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, err := io.ReadFull(reader, message); err != nil {
			return endOfZone(out, err)
		}
		total += len(message)

		var parser dnsmessage.Parser
		header, err := parser.Start(message)
		if err != nil {
			return out, fmt.Errorf("the name server sent a message that is not DNS: %w", err)
		}
		if !header.Response || header.ID != id {
			return out, errors.New("the name server sent a message that does not answer the request")
		}
		if out.Code == "" || header.RCode != dnsmessage.RCodeSuccess {
			out.Code = rcodeName(header.RCode)
		}
		if header.RCode != dnsmessage.RCodeSuccess {
			return out, nil
		}
		if err := parser.SkipAllQuestions(); err != nil {
			return out, fmt.Errorf("the name server sent a malformed message: %w", err)
		}
		answers := 0
		for {
			rh, err := parser.AnswerHeader()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				return out, fmt.Errorf("the name server sent a malformed record: %w", err)
			}
			rec, err := readZoneRecord(&parser, rh)
			if err != nil {
				return out, fmt.Errorf("the name server sent a malformed %s record: %w", rec.Type, err)
			}
			answers++
			out.Records = append(out.Records, rec)
			if rh.Type == dnsmessage.TypeSOA {
				if soa++; soa == 2 {
					out.Complete = true
					return out, nil
				}
			}
			if len(out.Records) >= maxZoneRecords {
				out.Truncated = true
				return out, nil
			}
		}
		if answers == 0 {
			// A success code with nothing in it: the server will not send more.
			return out, nil
		}
		if total >= maxZoneBytes {
			out.Truncated = true
			return out, nil
		}
	}
}

// endOfZone decides what a failed read means. A server that closes the
// connection has answered: with a refusal when nothing came before, with the
// end of what it was willing to send otherwise. A timeout is no answer.
func endOfZone(out ZoneTransfer, err error) (ZoneTransfer, error) {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		if len(out.Records) > 0 {
			return out, nil
		}
		return out, errors.New("the name server did not answer the transfer request in time")
	}
	if out.Code == "" {
		out.Code = ZoneCodeClosed
	}
	return out, nil
}

func readZoneRecord(p *dnsmessage.Parser, h dnsmessage.ResourceHeader) (ZoneRecord, error) {
	rec := ZoneRecord{Name: dnsText(h.Name.String(), 255), TTL: h.TTL, Type: rrTypeName(h.Type)}
	switch h.Type {
	case dnsmessage.TypeA:
		body, err := p.AResource()
		if err != nil {
			return rec, err
		}
		rec.Data = net.IP(body.A[:]).String()
	case dnsmessage.TypeAAAA:
		body, err := p.AAAAResource()
		if err != nil {
			return rec, err
		}
		rec.Data = net.IP(body.AAAA[:]).String()
	case dnsmessage.TypeCNAME:
		body, err := p.CNAMEResource()
		if err != nil {
			return rec, err
		}
		rec.Data = dnsText(body.CNAME.String(), 255)
	case dnsmessage.TypeNS:
		body, err := p.NSResource()
		if err != nil {
			return rec, err
		}
		rec.Data = dnsText(body.NS.String(), 255)
	case dnsmessage.TypePTR:
		body, err := p.PTRResource()
		if err != nil {
			return rec, err
		}
		rec.Data = dnsText(body.PTR.String(), 255)
	case dnsmessage.TypeMX:
		body, err := p.MXResource()
		if err != nil {
			return rec, err
		}
		rec.Data = fmt.Sprintf("%d %s", body.Pref, dnsText(body.MX.String(), 255))
	case dnsmessage.TypeSRV:
		body, err := p.SRVResource()
		if err != nil {
			return rec, err
		}
		rec.Data = fmt.Sprintf("%d %d %d %s", body.Priority, body.Weight, body.Port, dnsText(body.Target.String(), 255))
	case dnsmessage.TypeTXT:
		body, err := p.TXTResource()
		if err != nil {
			return rec, err
		}
		rec.Data = dnsText(strings.Join(body.TXT, " "), 300)
	case dnsmessage.TypeSOA:
		body, err := p.SOAResource()
		if err != nil {
			return rec, err
		}
		rec.Data = fmt.Sprintf("%s %s %d", dnsText(body.NS.String(), 255), dnsText(body.MBox.String(), 255), body.Serial)
	default:
		if err := p.SkipAnswer(); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// dnsText makes text a name server sent safe to show: printable ASCII only,
// cut at limit. A zone is data the target wrote.
func dnsText(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < limit; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b.WriteByte(c)
	}
	return b.String()
}

var rrTypeNames = map[dnsmessage.Type]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA",
	29: "LOC", 33: "SRV", 35: "NAPTR", 39: "DNAME", 43: "DS", 44: "SSHFP", 46: "RRSIG", 47: "NSEC",
	48: "DNSKEY", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 99: "SPF", 257: "CAA",
}

func rrTypeName(t dnsmessage.Type) string {
	if name, ok := rrTypeNames[t]; ok {
		return name
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var rcodeNames = map[dnsmessage.RCode]string{
	0: zoneCodeOK, 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH", 10: "NOTZONE",
}

func rcodeName(code dnsmessage.RCode) string {
	if name, ok := rcodeNames[code]; ok {
		return name
	}
	return "RCODE" + strconv.Itoa(int(code))
}
