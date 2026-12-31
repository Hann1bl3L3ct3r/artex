package oast

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/miekg/dns"
)

// dnsListener serves loopback UDP+TCP DNS queries for <token>.<zone> callbacks
// and records matching interactions in the shared oast_interactions table so
// oast_poll correlates both HTTP and DNS out-of-band callbacks seamlessly.
type dnsListener struct {
	parent  *OAST
	udpPC   net.PacketConn
	tcpLn   net.Listener
	udpSrv  *dns.Server
	tcpSrv  *dns.Server
	wg      sync.WaitGroup
	addrStr string
}

func startDNSListener(parent *OAST, bind string) (*dnsListener, error) {
	udpPC, err := net.ListenPacket("udp", bind)
	if err != nil {
		return nil, fmt.Errorf("oast dns udp listen %s: %w", bind, err)
	}
	actualAddr := udpPC.LocalAddr().String()
	tcpLn, err := net.Listen("tcp", actualAddr)
	if err != nil {
		_ = udpPC.Close()
		return nil, fmt.Errorf("oast dns tcp listen %s: %w", actualAddr, err)
	}

	dl := &dnsListener{
		parent:  parent,
		udpPC:   udpPC,
		tcpLn:   tcpLn,
		addrStr: actualAddr,
	}
	handler := dns.HandlerFunc(dl.handleDNS)
	dl.udpSrv = &dns.Server{PacketConn: udpPC, Handler: handler}
	dl.tcpSrv = &dns.Server{Listener: tcpLn, Handler: handler}

	dl.wg.Add(2)
	go func() {
		defer dl.wg.Done()
		if err := dl.udpSrv.ActivateAndServe(); err != nil {
			log.Printf("[oast-dns] udp stopped: %v", err)
		}
	}()
	go func() {
		defer dl.wg.Done()
		if err := dl.tcpSrv.ActivateAndServe(); err != nil {
			log.Printf("[oast-dns] tcp stopped: %v", err)
		}
	}()
	return dl, nil
}

func (d *dnsListener) Close() error {
	if d == nil {
		return nil
	}
	_ = d.udpSrv.Shutdown()
	_ = d.tcpSrv.Shutdown()
	d.wg.Wait()
	return nil
}

func (d *dnsListener) Addr() string {
	if d == nil {
		return ""
	}
	return d.addrStr
}

func (d *dnsListener) handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true

	for _, q := range r.Question {
		qname := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		qtype := dns.TypeToString[q.Qtype]
		if qtype == "" {
			qtype = fmt.Sprintf("TYPE%d", q.Qtype)
		}
		d.recordQuery(qname, qtype, w.RemoteAddr())

		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
				A:   net.IPv4(127, 0, 0, 1),
			})
		case dns.TypeAAAA:
			resp.Answer = append(resp.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
				AAAA: net.IPv6loopback,
			})
		case dns.TypeTXT:
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 30},
				Txt: []string{"ok"},
			})
		}
	}
	_ = w.WriteMsg(resp)
}

func (d *dnsListener) recordQuery(qname, qtype string, remote net.Addr) {
	tok := tokenFromDNSName(qname, d.parent.cfg.Zone)
	if !validToken(tok) {
		return
	}
	if !d.parent.limiter.allow(tok, d.parent.now()) {
		return
	}
	row, found, err := d.parent.store.LookupOASTToken(tok)
	if err != nil || !found || d.parent.now().After(row.ExpiresAt) {
		return
	}
	peer := ""
	if remote != nil {
		peer = remoteHost(remote.String())
	}
	_, _ = d.parent.store.InsertOASTInteraction(db.OASTInteraction{
		Token:  tok,
		TaskID: row.TaskID,
		Proto:  "dns",
		Method: truncateUTF8(qtype, 16),
		Host:   truncateUTF8(qname, 255),
		Path:   truncateUTF8(qname, 2048),
		Peer:   truncateUTF8(peer, 64),
	})
}

// tokenFromDNSName extracts a base32 callback token from <token>.<zone> (or
// any leftmost/subdomain label matching TokenLength when Zone is configured).
func tokenFromDNSName(qname, zone string) string {
	qname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if qname == "" {
		return ""
	}
	if zone != "" {
		suffix := "." + zone
		if !strings.HasSuffix(qname, suffix) {
			return ""
		}
		prefix := strings.TrimSuffix(qname, suffix)
		labels := strings.Split(prefix, ".")
		// Check rightmost label before zone first (supports <exfil>.<token>.<zone>).
		for i := len(labels) - 1; i >= 0; i-- {
			if validToken(labels[i]) {
				return labels[i]
			}
		}
		return ""
	}
	labels := strings.Split(qname, ".")
	if len(labels) > 0 && validToken(labels[0]) {
		return labels[0]
	}
	return ""
}
