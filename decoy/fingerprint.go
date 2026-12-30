package decoy

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"
)

// MaxBodyScan is how much of a response body HTTP reads.
const MaxBodyScan = 64 << 10

// MaxTextScan is how much of a banner or of tool output Text reads.
const MaxTextScan = 64 << 10

// HTTPObservation is one response as it was received. Body is the decoded
// body; only its first MaxBodyScan bytes are read.
type HTTPObservation struct {
	Status int
	Header http.Header
	Body   []byte
}

// Values a honeypot product ships with. Each was read from the product's own
// default configuration or from a public signature set that names it; the
// sources are listed in docs/decoy-detection.md.
const (
	// Conpot's default HTTP template answers every page with these two
	// dates. 19 May 1993 was a Wednesday, not a Tuesday.
	conpotLastModified = "Tue, 19 May 1993 09:00:00 GMT"
	conpotDate         = "Sat, 28 Apr 1984 07:30:00 GMT"
	// Conpot's default device.
	conpotSystemName = "Technodrome"
	conpotFacility   = "Mouser Factory"
	conpotS7ID       = "88111222"
	// Dionaea's SMB service answers a negotiation with this server name.
	dionaeaSMBServer = "HOMEUSER-3AF6FE"
	// Dionaea's FTP greeting.
	dionaeaFTPGreeting = "220 Welcome to the ftp service"
	// Dionaea's HTTP service lists an empty root that links to its parent.
	dionaeaListingLen = 204
	// The version strings Cowrie and Kippo shipped as their defaults. A host
	// that really runs that Debian release sends the same, so these are weak.
	cowrieSSHVersion = "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"
	kippoSSHVersion  = "SSH-2.0-OpenSSH_5.1p1 Debian-5"
	// Cowrie's default host name, as its shell prompt and uname print it.
	cowrieHostname = "svr04"
)

// HTTP examines one HTTP response for the defaults of a honeypot product.
func HTTP(in HTTPObservation) []Signal {
	var out []Signal
	if in.Header.Get("Last-Modified") == conpotLastModified {
		out = append(out, Signal{
			ID: "product.conpot.last_modified", Family: FamilyProduct, Product: "Conpot", Weight: 0.85,
			Evidence: "the Last-Modified header is the fixed date of Conpot's default template, 19 May 1993 labelled a Tuesday (it was a Wednesday)",
		})
	}
	if in.Header.Get("Date") == conpotDate {
		out = append(out, Signal{
			ID: "product.conpot.date", Family: FamilyProduct, Product: "Conpot", Weight: 0.85,
			Evidence: "the Date header is the fixed date of Conpot's default template, 28 April 1984",
		})
	}

	body := in.Body
	if len(body) > MaxBodyScan {
		body = body[:MaxBodyScan]
	}
	has := func(s string) bool { return bytes.Contains(body, []byte(s)) }
	if has("<title>T-Pot</title>") && has("T-Pot @ Github") {
		out = append(out, Signal{
			ID: "product.tpot.landing", Family: FamilyProduct, Product: "T-Pot", Weight: 0.90,
			Evidence: "the page is the landing page of the T-Pot honeypot platform",
		})
	}
	if len(in.Body) < 2000 && has("<title>Citrix Login</title>") &&
		has("In order to use our services, you must agree to Citrix's Terms of Service.") {
		out = append(out, Signal{
			ID: "product.citrixhoneypot.login", Family: FamilyProduct, Product: "CitrixHoneypot", Weight: 0.85,
			Evidence: "the page is the short static login page of CitrixHoneypot, not a Citrix gateway's",
		})
	}
	if in.Status == http.StatusOK && len(in.Body) == dionaeaListingLen &&
		has("<title>Directory listing for /</title>") && has(`<li><a href="../">../</a>`) {
		out = append(out, Signal{
			ID: "product.dionaea.http_listing", Family: FamilyProduct, Product: "Dionaea", Weight: 0.80,
			Evidence: "the root is the empty 204-byte directory listing of Dionaea's HTTP service, which links to a parent of the root",
		})
	}
	if in.Status == http.StatusOK && len(in.Body) == 0 && in.Header.Get("Allow") == "OPTIONS, GET, HEAD, POST" && onlyHeaders(in.Header, "Allow", "Content-Length", "Connection") {
		out = append(out, Signal{
			ID: "product.dionaea.http_options", Family: FamilyProduct, Product: "Dionaea", Weight: 0.50,
			Evidence: "the response has the three headers and the method list of Dionaea's HTTP service and nothing else",
		})
	}
	return out
}

func onlyHeaders(h http.Header, allowed ...string) bool {
	for name := range h {
		ok := false
		for _, a := range allowed {
			if strings.EqualFold(name, a) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

var (
	reSSHTroll       = regexp.MustCompile(`SSH-[0-9.]+-SSHTroll`)
	reTwistedSSH     = regexp.MustCompile(`(?m)^SSH-2\.0-Twisted\r?$`)
	reCowrieHostname = regexp.MustCompile(`(?m)(?:^|[\s@])` + cowrieHostname + `(?:[\s:#$~.]|$)`)
	reSiemens        = regexp.MustCompile(`(?i)siemens|simatic|\bs7\b|s7-?[0-9]{3}`)
)

// Text examines a service banner, or tool output that quotes what a service
// said, for the defaults of a honeypot product. Only the first MaxTextScan
// bytes are read.
func Text(text string) []Signal {
	if len(text) > MaxTextScan {
		text = text[:MaxTextScan]
	}
	var out []Signal
	add := func(id, product string, weight float64, evidence string) {
		out = append(out, Signal{ID: id, Family: FamilyProduct, Product: product, Weight: weight, Evidence: evidence})
	}
	if versionLine(text, cowrieSSHVersion) {
		add("product.cowrie.ssh_version", "Cowrie", 0.35,
			"the SSH version string is the one Cowrie shipped as its default; a host that still runs Debian 7 sends the same")
	}
	if versionLine(text, kippoSSHVersion) {
		add("product.kippo.ssh_version", "Kippo", 0.35,
			"the SSH version string is Kippo's default; a host that still runs Debian 5 sends the same")
	}
	if reTwistedSSH.MatchString(text) {
		add("product.kojoney.ssh_version", "Kojoney", 0.40,
			"the SSH version string is the bare one of the Twisted library, which the Kojoney honeypot and unconfigured Twisted honeypots send")
	}
	if reSSHTroll.MatchString(text) {
		add("product.sshtroll.ssh_version", "SSHTroll", 0.90, "the SSH version string names the SSHTroll honeypot")
	}
	if reCowrieHostname.MatchString(text) {
		add("product.cowrie.hostname", "Cowrie", 0.50, "the host calls itself svr04, the host name of Cowrie's default configuration")
	}
	if strings.Contains(text, dionaeaFTPGreeting) {
		add("product.dionaea.ftp_greeting", "Dionaea", 0.80, "the FTP greeting is the one of Dionaea's FTP service")
	}
	if strings.Contains(text, dionaeaSMBServer) {
		add("product.dionaea.smb_server", "Dionaea", 0.90, "the SMB server name is HOMEUSER-3AF6FE, the fixed name Dionaea's SMB service answers with")
	}
	system, facility := strings.Contains(text, conpotSystemName), strings.Contains(text, conpotFacility)
	serial := strings.Contains(text, conpotS7ID) && reSiemens.MatchString(text)
	switch {
	case (system && facility) || (serial && (system || facility)):
		add("product.conpot.device", "Conpot", 0.90, "the device reports the system name, facility or serial number of Conpot's default template together")
	case facility:
		add("product.conpot.device", "Conpot", 0.60, "the device reports the facility name of Conpot's default template")
	case serial:
		add("product.conpot.device", "Conpot", 0.60, "the Siemens device reports serial number 88111222, the one of Conpot's default template")
	case system:
		add("product.conpot.device", "Conpot", 0.40, "the device reports the system name of Conpot's default template")
	}
	return out
}

// versionLine reports whether text holds version as a whole token: the
// version string of another release that merely starts the same way (a
// "Debian-5ubuntu1" build) is not it.
func versionLine(text, version string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], version)
		if i < 0 {
			return false
		}
		end := from + i + len(version)
		if end == len(text) || !versionChar(text[end]) {
			return true
		}
		from = end
	}
}

func versionChar(c byte) bool {
	return c == '+' || c == '-' || c == '_' || c == '.' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// honeypotProducts are the names a scanner or a fingerprinting tool gives to
// a honeypot it recognised. A name must stand as a word of its own.
var honeypotProducts = map[string]string{
	"amun": "Amun", "beelzebub": "Beelzebub", "conpot": "Conpot", "cowrie": "Cowrie",
	"dionaea": "Dionaea", "elastichoney": "Elastichoney", "elasticpot": "Elasticpot",
	"glastopf": "Glastopf", "heralding": "Heralding", "hfish": "HFish", "honeyd": "honeyd",
	"honeytrap": "Honeytrap", "kippo": "Kippo", "kojoney": "Kojoney", "mailoney": "Mailoney",
	"nepenthes": "Nepenthes", "opencanary": "OpenCanary", "sshtroll": "SSHTroll",
	"t-pot": "T-Pot", "tpot": "T-Pot",
}

// Scanner turns a tool's own identification of a service into a signal. tool
// is the tool's name ("nmap", "httpx"); service and product are what it
// reported. nmap names some honeypots by service ("honeypot") and others by
// product ("Dionaea honeypot ftpd").
func Scanner(tool, service, product string) []Signal {
	tool = word(tool, 24)
	if tool == "" {
		tool = "scanner"
	}
	shown := printable(strings.TrimSpace(product), 80)
	lower := strings.ToLower(shown)
	named := ""
	for _, word := range strings.FieldsFunc(lower, func(r rune) bool {
		return !(r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	}) {
		if name, ok := honeypotProducts[word]; ok {
			named = name
			break
		}
	}
	if named == "" && !strings.Contains(lower, "honeypot") && !strings.EqualFold(strings.TrimSpace(service), "honeypot") {
		return nil
	}
	// The product string is the target's banner as the tool read it, so none
	// of it goes into the wording: only the name from the list above does.
	evidence := tool + " identified the service as a honeypot"
	if named != "" {
		evidence += " (" + named + ")"
	}
	return []Signal{{ID: "scanner." + tool, Family: FamilyScanner, Product: named, Weight: 0.85, Evidence: evidence}}
}
