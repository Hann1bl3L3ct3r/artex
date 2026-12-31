package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/verify"
)

// ---- subdomain_takeover ----

// hosted is a service that serves a customer's own host name through a CNAME
// record. When the customer deletes the resource and leaves the record, the
// name may be free for someone else to claim.
type hosted struct {
	Name  string
	Hosts []*regexp.Regexp
	// Page is text the service shows for a name nobody holds.
	Page []string
	// Dangling: the alias target stops resolving when the resource is
	// deleted, and the service lets a new customer take the same name.
	Dangling bool
}

func hostPatterns(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

// hostedServices is a starting list, not a complete one. A service changes
// its pages and its rules; the check only ever names a candidate.
var hostedServices = []hosted{
	{Name: "GitHub Pages", Hosts: hostPatterns(`\.github\.io$`), Page: []string{"There isn't a GitHub Pages site here."}},
	{Name: "Heroku", Hosts: hostPatterns(`\.herokuapp\.com$`, `\.herokudns\.com$`), Page: []string{"No such app"}},
	{Name: "Amazon S3", Hosts: hostPatterns(`\.s3[.-]([a-z0-9-]+\.)*amazonaws\.com$`), Page: []string{"NoSuchBucket", "The specified bucket does not exist"}},
	{Name: "AWS Elastic Beanstalk", Hosts: hostPatterns(`\.elasticbeanstalk\.com$`), Dangling: true},
	{Name: "Azure App Service", Hosts: hostPatterns(`\.azurewebsites\.net$`), Dangling: true},
	{Name: "Azure Cloud Services", Hosts: hostPatterns(`\.cloudapp\.net$`, `\.cloudapp\.azure\.com$`), Dangling: true},
	{Name: "Azure Traffic Manager", Hosts: hostPatterns(`\.trafficmanager\.net$`), Dangling: true},
	{Name: "Azure Storage", Hosts: hostPatterns(`\.blob\.core\.windows\.net$`, `\.web\.core\.windows\.net$`), Dangling: true},
	{Name: "Azure CDN or Front Door", Hosts: hostPatterns(`\.azureedge\.net$`, `\.azurefd\.net$`), Dangling: true},
	{Name: "Azure API Management", Hosts: hostPatterns(`\.azure-api\.net$`), Dangling: true},
	{Name: "Shopify", Hosts: hostPatterns(`\.myshopify\.com$`), Page: []string{"Sorry, this shop is currently unavailable."}},
	{Name: "Fastly", Hosts: hostPatterns(`\.fastly\.net$`, `\.fastlylb\.net$`), Page: []string{"Fastly error: unknown domain"}},
	{Name: "Pantheon", Hosts: hostPatterns(`\.pantheonsite\.io$`), Page: []string{"The gods are wise, but do not know of the site which you seek."}},
	{Name: "Tumblr", Hosts: hostPatterns(`(^|\.)domains\.tumblr\.com$`), Page: []string{"Whatever you were looking for doesn't currently exist at this address"}},
	{Name: "WordPress.com", Hosts: hostPatterns(`\.wordpress\.com$`), Page: []string{"Do you want to register"}},
	{Name: "Surge", Hosts: hostPatterns(`\.surge\.sh$`), Page: []string{"project not found"}},
	{Name: "Bitbucket Cloud", Hosts: hostPatterns(`\.bitbucket\.io$`), Page: []string{"Repository not found"}},
	{Name: "Ghost", Hosts: hostPatterns(`\.ghost\.io$`), Page: []string{"The thing you were looking for is no longer here, or never was"}},
	{Name: "Help Scout", Hosts: hostPatterns(`\.helpscoutdocs\.com$`), Page: []string{"No settings were found for this company:"}},
	{Name: "Helpjuice", Hosts: hostPatterns(`\.helpjuice\.com$`), Page: []string{"We could not find what you're looking for."}},
	{Name: "UserVoice", Hosts: hostPatterns(`\.uservoice\.com$`), Page: []string{"This UserVoice subdomain is currently available!"}},
	{Name: "Zendesk", Hosts: hostPatterns(`\.zendesk\.com$`), Page: []string{"Help Center Closed"}},
	{Name: "ReadMe", Hosts: hostPatterns(`\.readme\.io$`), Page: []string{"Project doesnt exist... yet!"}},
	{Name: "Read the Docs", Hosts: hostPatterns(`\.readthedocs\.io$`), Page: []string{"unknown to Read the Docs"}},
	{Name: "Strikingly", Hosts: hostPatterns(`\.s\.strikinglydns\.com$`), Page: []string{"But if you're looking to build your own website"}},
	{Name: "Webflow", Hosts: hostPatterns(`(^|\.)proxy(-ssl)?\.webflow\.com$`), Page: []string{"The page you are looking for doesn't exist or has been moved."}},
	{Name: "Tilda", Hosts: hostPatterns(`\.tilda\.ws$`), Page: []string{"Please renew your subscription"}},
	{Name: "Netlify", Hosts: hostPatterns(`\.netlify\.app$`, `\.netlify\.com$`), Page: []string{"Not Found - Request ID:"}},
	{Name: "LaunchRock", Hosts: hostPatterns(`\.launchrock\.com$`), Page: []string{"It looks like you may have taken a wrong turn somewhere."}},
	{Name: "Agile CRM", Hosts: hostPatterns(`\.agilecrm\.com$`), Page: []string{"Sorry, this page is no longer available."}},
	{Name: "Kinsta", Hosts: hostPatterns(`\.kinsta\.cloud$`), Page: []string{"No Site For Domain"}},
	{Name: "Pingdom", Hosts: hostPatterns(`(^|\.)stats\.pingdom\.com$`), Page: []string{"This public report page has not been activated by the user"}},
	{Name: "Intercom", Hosts: hostPatterns(`(^|\.)custom\.intercom\.help$`), Page: []string{"This page is reserved for artistic dogs."}},
}

// HostedServices returns the names of the services the takeover check knows.
func HostedServices() []string {
	out := make([]string, 0, len(hostedServices))
	for _, s := range hostedServices {
		out = append(out, s.Name)
	}
	return out
}

func serviceFor(names []string) *hosted {
	for _, name := range names {
		for i := range hostedServices {
			for _, pattern := range hostedServices[i].Hosts {
				if pattern.MatchString(name) {
					return &hostedServices[i]
				}
			}
		}
	}
	return nil
}

func dnsName(raw string) (string, error) {
	host, _, err := hostPort(raw, 0)
	if err != nil {
		return "", err
	}
	if net.ParseIP(host) != nil || verify.CheckZoneName(host) != nil || !strings.Contains(host, ".") {
		return "", inputErr("host %q is not a DNS name", plain(host, 80))
	}
	return host, nil
}

const takeoverCaution = "This is a candidate. Confirm it against the service's current rules before reporting. Claiming the name on the service proves it and is an action on a third party's platform: leave that decision to the operator."

// takeover follows the host's alias chain and asks whether the name at its
// end is still held by anyone.
func (r *run) takeover() error {
	host, err := dnsName(r.in.Host)
	if err != nil {
		return err
	}
	r.out.Target = host
	if r.env.Resolver == nil {
		return errors.New("this build cannot ask the DNS")
	}
	if r.env.GateAddr != nil {
		if err := r.env.GateAddr(r.ctx, host, tlsPort); err != nil {
			return err
		}
	}

	chain := []string{host}
	seen := map[string]bool{host: true}
	lookup := &Step{What: "alias chain of " + host}
	r.out.Steps = append(r.out.Steps, lookup)
	for len(chain) <= 8 {
		alias, err := r.env.Resolver.Alias(r.ctx, chain[len(chain)-1])
		if err != nil {
			lookup.Seen = "lookup failed: " + plain(err.Error(), 160)
			r.out.Verdict = VerdictInconclusive
			r.out.Summary = "The DNS lookup failed."
			return nil
		}
		alias = strings.ToLower(strings.TrimSuffix(alias, "."))
		if alias == "" || seen[alias] {
			break
		}
		seen[alias] = true
		chain = append(chain, plain(alias, 253))
	}
	lookup.Seen = strings.Join(chain, " -> ")
	if len(chain) == 1 {
		lookup.Seen = "no CNAME record"
		r.out.Summary = "The host is not an alias of another name, so no hosted service can be claimed in its place."
		return nil
	}
	end := chain[len(chain)-1]
	service := serviceFor(chain[1:])
	r.detail("alias_target", end)
	if service != nil {
		r.detail("service", service.Name)
	}

	exists, err := r.env.Resolver.Exists(r.ctx, end)
	if err != nil {
		r.note("Whether %s still resolves could not be read: %s", end, plain(err.Error(), 160))
	}
	if err == nil && !exists {
		lookup.Hit = true
		r.out.Verdict = VerdictCandidate
		switch {
		case service != nil && service.Dangling:
			r.out.Summary = fmt.Sprintf("%s is an alias of %s, a %s name that no longer resolves. %s gives a deleted name to the next customer who asks for it.", host, end, service.Name, service.Name)
		case service != nil:
			r.out.Summary = fmt.Sprintf("%s is an alias of %s, a %s name that does not resolve. See whether the name can be registered on the service.", host, end, service.Name)
		default:
			r.out.Summary = fmt.Sprintf("%s is an alias of %s, which does not resolve. If the domain %s is free to register, whoever registers it serves this host.", host, end, site(end))
		}
		r.note(takeoverCaution)
		return nil
	}
	if service == nil {
		r.out.Summary = fmt.Sprintf("%s is an alias of %s, which resolves and is not a service on the check's list.", host, end)
		return nil
	}
	if len(service.Page) == 0 {
		r.out.Summary = fmt.Sprintf("%s is an alias of %s on %s, and the name still resolves.", host, end, service.Name)
		return nil
	}

	// The service answers for the name. Does it say nobody holds it?
	for _, scheme := range []string{"https", "http"} {
		u := &url.URL{Scheme: scheme, Host: host, Path: "/"}
		req, marker := r.request(http.MethodGet, u, "/", nil, nil)
		resp, step, err := r.send("the page at "+u.String(), "GET /", req, marker)
		if err != nil {
			return err
		}
		if resp == nil {
			continue
		}
		step.Seen = "the service's page for a name nobody holds was not shown"
		for _, text := range service.Page {
			if bytes.Contains(resp.Body, []byte(text)) {
				step.Hit = true
				step.Seen = "the page says: " + text
				r.trafficID(step)
				r.out.Verdict = VerdictCandidate
				r.out.Summary = fmt.Sprintf("%s is an alias of %s on %s, and the service answers with its page for a name nobody holds.", host, end, service.Name)
				r.note(takeoverCaution)
				return nil
			}
		}
	}
	r.out.Summary = fmt.Sprintf("%s is an alias of %s on %s, and the service serves content for it.", host, end, service.Name)
	return nil
}

// ---- zone_transfer ----

const (
	maxNameServers = 6
	dnsPort        = 53
)

// zoneTransfer asks each name server of a zone for the whole zone.
func (r *run) zoneTransfer() error {
	zone, err := dnsName(r.in.Host)
	if err != nil {
		return inputErr("zone_transfer needs host, the DNS zone to ask for: %v", err)
	}
	r.out.Target = zone
	if r.env.Dial == nil {
		return errors.New("this build cannot open a connection to a name server")
	}

	var servers []string
	if raw := strings.TrimSpace(r.in.NameServer); raw != "" {
		host, port, err := hostPort(raw, dnsPort)
		if err != nil {
			return inputErr("nameserver: %v", err)
		}
		servers = []string{net.JoinHostPort(host, strconv.Itoa(port))}
	} else {
		if r.env.Resolver == nil {
			return errors.New("this build cannot ask the DNS")
		}
		// The zone is what is tested: it is in scope before anything is asked
		// about it. Each name server is checked again before its transfer.
		if r.env.GateAddr != nil {
			if err := r.env.GateAddr(r.ctx, zone, dnsPort); err != nil {
				return err
			}
		}
		found, err := r.env.Resolver.NameServers(r.ctx, zone)
		if err != nil || len(found) == 0 {
			lookup := &Step{What: "name servers of " + zone, Seen: "none found"}
			if err != nil {
				lookup.Seen = "lookup failed: " + plain(err.Error(), 160)
			}
			r.out.Steps = append(r.out.Steps, lookup)
			r.out.Verdict = VerdictInconclusive
			r.out.Summary = "No name server was found for " + zone + ". It may not be a zone of its own: ask for the parent domain, or name a server with nameserver."
			return nil
		}
		sort.Strings(found)
		if len(found) > maxNameServers {
			r.note("The zone has %d name servers; the first %d were asked.", len(found), maxNameServers)
			found = found[:maxNameServers]
		}
		for _, ns := range found {
			host, _, err := hostPort(ns, dnsPort)
			if err != nil {
				continue
			}
			servers = append(servers, net.JoinHostPort(host, strconv.Itoa(dnsPort)))
		}
	}

	var open []string
	refusals := 0
	for _, server := range servers {
		host, portText, _ := net.SplitHostPort(server)
		port, _ := strconv.Atoi(portText)
		step := &Step{What: "transfer of " + zone + " from " + server}
		r.out.Steps = append(r.out.Steps, step)
		if err := r.ctx.Err(); err != nil {
			return err
		}
		if r.env.GateZone != nil {
			if err := r.env.GateZone(r.ctx, zone, host, port); err != nil {
				step.Seen = "not asked: " + plain(err.Error(), 200)
				if r.refused == nil {
					r.refused = err
				}
				continue
			}
		}
		answer, err := r.transfer(server, zone)
		if err != nil {
			step.Seen = "no answer: " + plain(err.Error(), 160)
			continue
		}
		if !answer.Transferred() {
			step.Seen = "refused: " + answer.Code
			refusals++
			continue
		}
		step.Hit = true
		step.Seen = answer.Summary()
		open = append(open, server)
		r.out.Zones = append(r.out.Zones, Zone{Zone: zone, Server: server, Records: answer.Records})
		target := server
		if port == dnsPort {
			target = host
		}
		r.claim("Zone transfer of "+zone+" from "+host, verify.Claim{Class: "dns_zone_transfer", Oracle: verify.OracleZoneTransfer, Zone: zone, Target: target})
	}

	switch {
	case len(open) > 0:
		r.out.Verdict = VerdictFinding
		r.out.Summary = fmt.Sprintf("%d of %d name servers handed out the whole zone %s: %s.", len(open), len(servers), zone, strings.Join(open, ", "))
		r.note("The records are the target's data. Use the names as new hosts to look at; each still has to be in the task's scope.")
	case refusals == 0 && r.refused != nil:
		r.out.Verdict = VerdictOutOfScope
		r.out.Summary = "The task's scope rules did not let the check ask: " + plain(r.refused.Error(), 240)
	case refusals == 0:
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "No name server answered the transfer request."
	default:
		r.out.Summary = fmt.Sprintf("The name servers of %s refused the transfer.", zone)
	}
	return nil
}

func (r *run) transfer(server, zone string) (verify.ZoneTransfer, error) {
	ctx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
	defer cancel()
	conn, err := r.env.Dial(ctx, server)
	if err != nil {
		return verify.ZoneTransfer{}, err
	}
	defer conn.Close()
	id := r.nonce(2)
	return verify.TransferZone(ctx, conn, zone, uint16(id[0])<<8|uint16(id[1]))
}

// ---- tls ----

const (
	tlsPort          = 443
	handshakeTimeout = 12 * time.Second
	maxCertNames     = 20
)

// tls offers the service one protocol version at a time and reads the
// certificate it presents.
func (r *run) tls() error {
	host, port, err := hostPort(r.in.Host, tlsPort)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	r.out.Target = address
	if r.env.DialTLS == nil {
		return errors.New("this build cannot open a connection to a TLS service")
	}
	if r.env.GateAddr != nil {
		if err := r.env.GateAddr(r.ctx, host, port); err != nil {
			return err
		}
	}

	var accepted []string
	var best *tls.ConnectionState
	current := false
	for _, version := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		step := &Step{What: "handshake that offers " + tls.VersionName(version) + " only"}
		r.out.Steps = append(r.out.Steps, step)
		ctx, cancel := context.WithTimeout(r.ctx, handshakeTimeout)
		conn, err := r.env.DialTLS(ctx, address)
		if err != nil {
			cancel()
			step.Seen = "no connection: " + plain(err.Error(), 160)
			if len(r.out.Steps) == 1 {
				r.out.Verdict = VerdictInconclusive
				r.out.Summary = "The service at " + address + " did not accept a connection."
				return nil
			}
			continue
		}
		state, err := verify.HandshakeTLS(ctx, conn, host, version, version)
		conn.Close()
		cancel()
		if err != nil {
			step.Seen = "refused: " + plain(err.Error(), 120)
			continue
		}
		step.Seen = "accepted, " + tls.CipherSuiteName(state.CipherSuite)
		accepted = append(accepted, tls.VersionName(version))
		if best == nil {
			best = &state
		}
		if version >= tls.VersionTLS12 {
			current = true
		}
		if name := verify.TLSProtocolName(version); name != "" {
			step.Hit = true
			target := address
			if port == tlsPort {
				target = host
			}
			r.claim(tls.VersionName(version)+" is accepted at "+address, verify.Claim{Class: "deprecated_tls", Oracle: verify.OracleTLSHandshake, Target: target, Protocol: name})
		}
	}
	if best == nil {
		r.out.Verdict = VerdictInconclusive
		r.out.Summary = "No TLS handshake completed at " + address + ". A service that starts TLS only after a STARTTLS command is not covered by this check."
		return nil
	}
	r.detail("accepted_versions", accepted)

	var issues []string
	for _, claim := range r.out.Claims {
		issues = append(issues, "accepts "+tls.VersionName(tlsVersions[claim.Claim.Protocol])+", which RFC 8996 retired")
	}
	if !current {
		issues = append(issues, "accepts neither TLS 1.2 nor TLS 1.3")
	}
	if len(best.PeerCertificates) > 0 {
		issues = append(issues, r.certificate(host, best.PeerCertificates)...)
	}

	r.note("For the cipher suites and the known protocol attacks, run testssl.sh or sslscan from the terminal; this check reads versions and the certificate only.")
	if len(issues) == 0 {
		r.out.Summary = "The service accepts " + strings.Join(accepted, ", ") + " and presents a certificate the check found nothing wrong with."
		return nil
	}
	r.out.Verdict = VerdictFinding
	r.out.Summary = "The TLS service at " + address + ": " + strings.Join(issues, "; ") + "."
	if len(issues) > len(r.out.Claims) {
		r.note("Only a retired protocol version has a claim. Report a certificate problem as a finding without one; it stays for the operator to confirm.")
	}
	return nil
}

var tlsVersions = map[string]uint16{"tls1.0": tls.VersionTLS10, "tls1.1": tls.VersionTLS11}

// certificate describes the leaf certificate in the details and returns what
// is wrong with it.
func (r *run) certificate(host string, chain []*x509.Certificate) (issues []string) {
	leaf := chain[0]
	now := r.env.Now()
	const day = "2006-01-02"
	names := make([]string, 0, maxCertNames)
	for _, name := range leaf.DNSNames {
		if len(names) == maxCertNames {
			break
		}
		names = append(names, plain(name, 120))
	}
	for _, ip := range leaf.IPAddresses {
		if len(names) == maxCertNames {
			break
		}
		names = append(names, ip.String())
	}
	daysLeft := int(leaf.NotAfter.Sub(now).Hours() / 24)
	key := "unknown"
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		key = "RSA " + strconv.Itoa(pub.N.BitLen())
		if pub.N.BitLen() < 2048 {
			issues = append(issues, "the certificate's RSA key has "+strconv.Itoa(pub.N.BitLen())+" bits")
		}
	case *ecdsa.PublicKey:
		key = "ECDSA " + pub.Curve.Params().Name
	case ed25519.PublicKey:
		key = "Ed25519"
	}
	r.detail("certificate", map[string]any{
		"subject":    plain(leaf.Subject.String(), 200),
		"issuer":     plain(leaf.Issuer.String(), 200),
		"names":      names,
		"not_before": leaf.NotBefore.UTC().Format(day),
		"not_after":  leaf.NotAfter.UTC().Format(day),
		"days_left":  daysLeft,
		"signature":  leaf.SignatureAlgorithm.String(),
		"key":        key,
	})

	switch {
	case now.After(leaf.NotAfter):
		issues = append(issues, "the certificate expired on "+leaf.NotAfter.UTC().Format(day))
	case now.Before(leaf.NotBefore):
		issues = append(issues, "the certificate is not valid before "+leaf.NotBefore.UTC().Format(day))
	case daysLeft <= 30:
		r.note("The certificate expires in %d days.", daysLeft)
	}
	if err := leaf.VerifyHostname(host); err != nil {
		issues = append(issues, "the certificate does not name "+host)
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		issues = append(issues, "the certificate is signed with "+leaf.SignatureAlgorithm.String())
	}
	selfSigned := bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if selfSigned {
		return append(issues, "the certificate is self-signed")
	}
	roots := r.env.Roots
	if roots == nil {
		roots, _ = x509.SystemCertPool()
	}
	if roots == nil {
		return issues
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	// The dates and the name were judged above; here only the chain is.
	at := now
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(time.Hour)
	}
	var unknown x509.UnknownAuthorityError
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: at}); errors.As(err, &unknown) {
		issues = append(issues, "the certificate's chain does not lead to a root this system trusts")
	}
	return issues
}
