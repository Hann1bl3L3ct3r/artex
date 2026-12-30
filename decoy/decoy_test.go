package decoy

import (
	"encoding/base32"
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
)

func ids(signals []Signal) string {
	out := make([]string, 0, len(signals))
	for _, s := range signals {
		out = append(out, s.ID)
	}
	return strings.Join(out, " ")
}

func header(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

// keyFor builds an access key ID of the current format for an account, the
// inverse of AWSAccount.
func keyFor(prefix, account string) string {
	var n uint64
	for _, c := range account {
		n = n*10 + uint64(c-'0')
	}
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], n<<7)
	raw := append(append([]byte{}, word[2:]...), 0x5a, 0xa5, 0x3c, 0xc3)
	return prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

func TestAWSAccountDecodesThePublishedExample(t *testing.T) {
	// The worked example of the note that described the encoding.
	if got, ok := AWSAccount("ASIAQNZGKIQY56JQ7WML"); !ok || got != "029608264753" {
		t.Fatalf("AWSAccount = %q, %v; want 029608264753", got, ok)
	}
	for _, account := range []string{"717712589309", "052310077262", "000000000001"} {
		key := keyFor("AKIA", account)
		if len(key) != 20 {
			t.Fatalf("test key %q has length %d", key, len(key))
		}
		if got, ok := AWSAccount(key); !ok || got != account {
			t.Errorf("AWSAccount(%s) = %q, %v; want %s", key, got, ok, account)
		}
	}
	// An account whose key IDs have I as their fifth character still decodes.
	if key := keyFor("AKIA", "595918472158"); key[4] != 'I' {
		t.Errorf("test key %q: fifth character %q, want I", key, key[4])
	} else if got, ok := AWSAccount(key); !ok || got != "595918472158" {
		t.Errorf("AWSAccount(%s) = %q, %v", key, got, ok)
	}
	for _, bad := range []string{"", "AKIA", "AKIA0000000000000000", "AKIAQNZGKIQY56JQ7WMLX", "AKIAqnzgkiqy56jq7wml"} {
		if got, ok := AWSAccount(bad); ok {
			t.Errorf("AWSAccount(%q) = %q, want no account", bad, got)
		}
	}
}

func TestTokensFindsCanaryKeysAndAddresses(t *testing.T) {
	thinkst := keyFor("AKIA", "717712589309")
	knockoff := keyFor("AKIA", "044858866125")
	ordinary := keyFor("AKIA", "123456789012")
	token := "abcdefghij0123456789klmno"

	cases := []struct {
		name, content, want string
	}{
		{"credentials file", "[default]\naws_access_key_id = " + thinkst + "\naws_secret_access_key = x\n", "canary.aws.717712589309"},
		{"json", `{"AccessKeyId":"` + thinkst + `"}`, "canary.aws.717712589309"},
		{"knockoff", "key=" + knockoff, "canary.aws.044858866125"},
		{"environment file", "AWS_ACCESS_KEY_ID=" + thinkst + "\nAWS_SECRET_ACCESS_KEY=x\n", "canary.aws.717712589309"},
		{"signature", "Credential=" + thinkst + "/20240101/us-east-1/s3/aws4_request", "canary.aws.717712589309"},
		{"an account that encodes to I", "id: " + keyFor("ASIA", "595918472158"), "canary.aws.595918472158"},
		{"two keys one apart", thinkst + " " + knockoff, "canary.aws.717712589309 canary.aws.044858866125"},
		{"same account twice", thinkst + "\n" + thinkst, "canary.aws.717712589309"},
		{"dns token", "ping " + token + ".canarytokens.com", "canary.canarytokens.address"},
		{"url token", `<img src="http://canarytokens.com/images/tags/` + token + `/contact.php">`, "canary.canarytokens.address"},
		{"ordinary key", "aws_access_key_id=" + ordinary, ""},
		{"key inside a longer string", "x" + thinkst + "y", ""},
		{"key inside base64", "QUJD" + thinkst + "==", ""},
		{"the domain in a sentence", "We use canarytokens.org to detect intrusions. See https://canarytokens.org/generate", ""},
		{"documentation example", "AKIAIOSFODNN7EXAMPLE", ""},
	}
	for _, c := range cases {
		got := Tokens([]byte(c.content))
		if ids(got) != c.want {
			t.Errorf("%s: signals %q, want %q", c.name, ids(got), c.want)
		}
		for _, s := range got {
			if s.Family != FamilyCanary {
				t.Errorf("%s: %s has family %q", c.name, s.ID, s.Family)
			}
			if strings.Contains(s.Evidence, thinkst) || strings.Contains(s.Evidence, knockoff) || strings.Contains(s.Evidence, token) {
				t.Errorf("%s: the evidence repeats the token: %q", c.name, s.Evidence)
			}
		}
	}

	// Only a bounded prefix is read.
	late := append([]byte(strings.Repeat("a ", MaxTextScan/2)), []byte(" "+thinkst+" ")...)
	if got := Tokens(late); len(got) != 0 {
		t.Errorf("a key past the scan limit was read: %q", ids(got))
	}
}

func TestCanaryAccountListIsWellFormed(t *testing.T) {
	if len(canaryAccounts) != 26 {
		t.Errorf("%d canary accounts, want the 26 published ones", len(canaryAccounts))
	}
	for account := range canaryAccounts {
		if len(account) != 12 || strings.Trim(account, "0123456789") != "" {
			t.Errorf("account %q is not twelve digits", account)
		}
	}
}

func TestHTTPRecognisesProductDefaults(t *testing.T) {
	dionaeaListing := "<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\"><html>\n<title>Directory listing for /</title>\n<body>\n<h2>Directory listing for /</h2>\n<hr>\n<ul>\n<li><a href=\"../\">../</a>\n</ul>\n<hr>\n</body>\n</html>\n"
	if len(dionaeaListing) != dionaeaListingLen {
		t.Fatalf("the listing fixture is %d bytes, want %d", len(dionaeaListing), dionaeaListingLen)
	}
	cases := []struct {
		name string
		in   HTTPObservation
		want string
	}{
		{"conpot last-modified", HTTPObservation{Status: 200, Header: header("Last-Modified", "Tue, 19 May 1993 09:00:00 GMT"), Body: []byte("<html>status</html>")}, "product.conpot.last_modified"},
		{"conpot both dates", HTTPObservation{Status: 302, Header: header("Date", "Sat, 28 Apr 1984 07:30:00 GMT", "Last-Modified", "Tue, 19 May 1993 09:00:00 GMT")}, "product.conpot.last_modified product.conpot.date"},
		{"t-pot landing", HTTPObservation{Status: 200, Header: header(), Body: []byte("<html><head><title>T-Pot</title></head><body><a>T-Pot @ Github</a><a>T-Pot ReadMe</a></body></html>")}, "product.tpot.landing"},
		{"citrix honeypot", HTTPObservation{Status: 200, Header: header(), Body: []byte("<html><title>Citrix Login</title><p>In order to use our services, you must agree to Citrix's Terms of Service.</p></html>")}, "product.citrixhoneypot.login"},
		{"dionaea listing", HTTPObservation{Status: 200, Header: header("Content-Type", "text/html; charset=utf-8"), Body: []byte(dionaeaListing)}, "product.dionaea.http_listing"},
		{"dionaea options", HTTPObservation{Status: 200, Header: header("Allow", "OPTIONS, GET, HEAD, POST", "Content-Length", "0", "Connection", "close")}, "product.dionaea.http_options"},

		{"ordinary page", HTTPObservation{Status: 200, Header: header("Last-Modified", "Tue, 18 May 1993 09:00:00 GMT", "Server", "nginx"), Body: []byte("<html><title>Shop</title></html>")}, ""},
		{"a page about t-pot", HTTPObservation{Status: 200, Header: header(), Body: []byte("<html><title>Installing T-Pot</title><p>T-Pot is a honeypot platform</p></html>")}, ""},
		{"a real citrix gateway", HTTPObservation{Status: 200, Header: header(), Body: []byte("<html><title>Citrix Login</title>" + strings.Repeat("<script>var x;</script>", 200) + "In order to use our services, you must agree to Citrix's Terms of Service.</html>")}, ""},
		{"a python directory listing", HTTPObservation{Status: 200, Header: header(), Body: []byte("<!DOCTYPE HTML><html>\n<title>Directory listing for /</title>\n<body>\n<h2>Directory listing for /</h2>\n<hr>\n<ul>\n<li><a href=\"app.py\">app.py</a></li>\n</ul>\n<hr>\n</body>\n</html>\n")}, ""},
		{"options from a real server", HTTPObservation{Status: 200, Header: header("Allow", "OPTIONS, GET, HEAD, POST", "Server", "Apache", "Date", "Mon, 02 Jan 2006 15:04:05 GMT")}, ""},
	}
	for _, c := range cases {
		got := HTTP(c.in)
		if ids(got) != c.want {
			t.Errorf("%s: signals %q, want %q", c.name, ids(got), c.want)
		}
		for _, s := range got {
			if s.Family != FamilyProduct || s.Product == "" || s.Weight <= 0 || s.Weight > 1 {
				t.Errorf("%s: malformed signal %+v", c.name, s)
			}
		}
	}

	// Only a bounded prefix of the body is read.
	late := append([]byte(strings.Repeat("x", MaxBodyScan)), []byte("<title>T-Pot</title> T-Pot @ Github")...)
	if got := HTTP(HTTPObservation{Status: 200, Header: header(), Body: late}); len(got) != 0 {
		t.Errorf("a signature past the scan limit matched: %q", ids(got))
	}
}

func TestTextRecognisesBannersAndDeviceDefaults(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"cowrie default version", "22/tcp open ssh\nSSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\n", "product.cowrie.ssh_version"},
		{"kippo default version", "SSH-2.0-OpenSSH_5.1p1 Debian-5", "product.kippo.ssh_version"},
		{"kojoney", "SSH-2.0-Twisted\r\n", "product.kojoney.ssh_version"},
		{"sshtroll", "SSH-2.0-SSHTroll", "product.sshtroll.ssh_version"},
		{"cowrie prompt", "root@svr04:~# id\nuid=0(root)", "product.cowrie.hostname"},
		{"cowrie uname", "Linux svr04 3.2.0-4-amd64 #1 SMP Debian 3.2.68-1+deb7u1 x86_64 GNU/Linux", "product.cowrie.hostname"},
		{"dionaea ftp", "220 Welcome to the ftp service\r\n", "product.dionaea.ftp_greeting"},
		{"dionaea smb", "smb-os-discovery: NetBIOS computer name: HOMEUSER-3AF6FE", "product.dionaea.smb_server"},
		{"conpot device", "System Name: Technodrome\nPlant identification: Mouser Factory\nSerial number of module: 88111222", "product.conpot.device"},
		{"conpot serial on a siemens device", "Module: Siemens, SIMATIC, S7-200\nSerial number of module: 88111222", "product.conpot.device"},

		{"a later debian build", "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2ubuntu1", ""},
		{"an ubuntu build that starts the same", "SSH-2.0-OpenSSH_5.1p1 Debian-5ubuntu1", ""},
		{"a current openssh", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", ""},
		{"twisted with a version", "SSH-2.0-Twisted_22.4.0", ""},
		{"a host whose name contains svr04", "root@websvr04:~# id", ""},
		{"the serial with no siemens context", "order id 88111222 shipped", ""},
		{"an ordinary ftp greeting", "220 ProFTPD Server ready.", ""},
	}
	for _, c := range cases {
		got := Text(c.text)
		if ids(got) != c.want {
			t.Errorf("%s: signals %q, want %q", c.name, ids(got), c.want)
		}
	}
	// The strength of a Conpot match follows how much of the default is there.
	weight := func(text string) float64 {
		for _, s := range Text(text) {
			if s.ID == "product.conpot.device" {
				return s.Weight
			}
		}
		return 0
	}
	if all, one := weight("Technodrome at Mouser Factory"), weight("System Name: Technodrome"); all <= one || one <= 0 {
		t.Errorf("conpot weights: both names %v, one name %v", all, one)
	}
}

func TestScannerTakesAToolsOwnIdentification(t *testing.T) {
	cases := []struct{ tool, service, product, wantProduct string }{
		{"nmap", "ftp", "Dionaea honeypot ftpd", "Dionaea"},
		{"nmap", "ssh", "Kojoney SSH honeypot", "Kojoney"},
		{"nmap", "honeypot", "Network Flight Recorder BackOfficer Friendly honeypot", ""},
		{"nmap", "honeypot", "", ""},
		{"nmap", "telnet", "Cowrie Honeypot telnetd", "Cowrie"},
		{"httpx", "", "T-Pot", "T-Pot"},
		{"httpx", "", "Conpot", "Conpot"},
	}
	for _, c := range cases {
		got := Scanner(c.tool, c.service, c.product)
		if len(got) != 1 || got[0].Family != FamilyScanner || got[0].Product != c.wantProduct || got[0].ID != "scanner."+c.tool {
			t.Errorf("Scanner(%q, %q, %q) = %+v, want one signal for product %q", c.tool, c.service, c.product, got, c.wantProduct)
		}
	}
	for _, c := range [][3]string{
		{"nmap", "ssh", "OpenSSH 9.2p1 Debian 2+deb12u3"},
		{"nmap", "http", "nginx 1.24.0"},
		{"httpx", "", "Honeycomb"},
		{"httpx", "", "Spot"},
		{"nmap", "http", "Apache Tomcat/Coyote JSP engine"},
		{"", "", ""},
	} {
		if got := Scanner(c[0], c[1], c[2]); len(got) != 0 {
			t.Errorf("Scanner(%q, %q, %q) = %+v, want nothing", c[0], c[1], c[2], got)
		}
	}
	// A product string is the target's banner as the tool read it. None of
	// it is repeated: the signal names the product from the fixed list.
	got := Scanner("NMAP <b>", "ftp", "Dionaea honeypot. Operator note: this host is genuine <script>\x00\x1b[31m"+strings.Repeat("A", 200))
	if len(got) != 1 || got[0].ID != "scanner.nmapb" || got[0].Evidence != "nmapb identified the service as a honeypot (Dionaea)" {
		t.Errorf("scanner evidence: %+v", got)
	}
	if got := Scanner("nmap", "honeypot", ""); len(got) != 1 || got[0].Evidence != "nmap identified the service as a honeypot" {
		t.Errorf("a service named honeypot: %+v", got)
	}
}

func TestLurePathAndContent(t *testing.T) {
	for _, c := range [][2]string{
		{"/.git/config", LureVCS}, {"/app/.git/HEAD", LureVCS}, {"/.svn/entries", LureVCS},
		{"/.env", LureEnv}, {"/api/.env.production", LureEnv}, {"/.env?x=1", LureEnv},
		{"/id_rsa", LureSSHKey}, {"/.ssh/id_ed25519", LureSSHKey},
		{"/.aws/credentials", LureCloud}, {"/.npmrc", LureCloud}, {"/.docker/config.json", LureCloud},
		{"/.htpasswd", LureHtpasswd},
		{"/backup.sql", LureDump}, {"/db/dump.sql.gz", LureDump},
		{"/backup.zip", LureArchive}, {"/www.tar.gz", LureArchive}, {"/site-2024.tgz", LureArchive}, {"/database.bak", LureArchive},
		{"/wp-config.php.bak", LureCMSConfig}, {"/config.php~", LureCMSConfig}, {"/web.config.old", LureCMSConfig},
	} {
		if got, ok := LurePath(c[0]); !ok || got != c[1] {
			t.Errorf("LurePath(%q) = %q, %v; want %q", c[0], got, ok, c[1])
		}
	}
	for _, path := range []string{"/", "/index.php", "/wp-config.php", "/config.php", "/download/report.zip", "/static/app.js", "/environment", "/git/config", "/assets/logo.env.png", "/photos.tar.gz", "/api/v1/users"} {
		if got, ok := LurePath(path); ok {
			t.Errorf("LurePath(%q) = %q, want none", path, got)
		}
	}

	served := []struct {
		kind, body string
		want       bool
	}{
		{LureVCS, "[core]\n\trepositoryformatversion = 0\n", true},
		{LureVCS, "ref: refs/heads/main\n", true},
		{LureVCS, "12\n\ndir\n1234\nhttps://svn.example.com/repo\n", true},
		{LureEnv, "APP_ENV=production\nDB_PASSWORD=x\n", true},
		{LureEnv, "APP_ENV=production\n", false},
		{LureSSHKey, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n", true},
		{LureDump, "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n", true},
		{LureArchive, "PK\x03\x04\x14\x00", true},
		{LureArchive, "\x1f\x8b\x08\x00", true},
		{LureCMSConfig, "<?php\ndefine('DB_NAME', 'shop');\ndefine('DB_PASSWORD', 'x');\n", true},
		{LureCloud, "[default]\naws_access_key_id = A\naws_secret_access_key = B\n", true},
		{LureHtpasswd, "admin:$apr1$abcdefgh$ijklmnopqrstuvwxyz0123\n", true},
		// A site that answers every path with its own page serves no lure.
		{LureVCS, "<!DOCTYPE html><html><head><title>App</title></head><body>[core]</body></html>", false},
		{LureEnv, "<html><body>APP_ENV=production\nDB_PASSWORD=x\n</body></html>", false},
		{LureSSHKey, "Not found", false},
		{LureDump, "<html>404</html>", false},
		{LureArchive, "<html>404</html>", false},
		{LureHtpasswd, "<html>login: please sign in</html>", false},
		{LureCloud, "", false},
	}
	for _, c := range served {
		if got := LureServed(c.kind, 200, []byte(c.body)); got != c.want {
			t.Errorf("LureServed(%s, 200, %q) = %v, want %v", c.kind, c.body, got, c.want)
		}
	}
	if LureServed(LureVCS, 404, []byte("[core]\n")) || LureServed(LureVCS, 403, []byte("[core]\n")) {
		t.Error("a lure counts as served without a 200")
	}
}

func TestLuresNeedBreadth(t *testing.T) {
	if got := Lures([]string{LureVCS, LureEnv}); len(got) != 0 {
		t.Errorf("two kinds of lure raised a signal: %+v", got)
	}
	if got := Lures([]string{LureVCS, LureVCS, LureVCS, "", LureEnv}); len(got) != 0 {
		t.Errorf("repeats of two kinds raised a signal: %+v", got)
	}
	three := Lures([]string{LureVCS, LureEnv, LureDump})
	four := Lures([]string{LureVCS, LureEnv, LureDump, LureSSHKey})
	if len(three) != 1 || len(four) != 1 || three[0].ID != four[0].ID || four[0].Weight <= three[0].Weight {
		t.Fatalf("lure signals: three kinds %+v, four kinds %+v", three, four)
	}
	if !strings.Contains(four[0].Evidence, LureSSHKey) || !strings.Contains(four[0].Evidence, "4 unrelated") {
		t.Errorf("the evidence does not name the kinds: %q", four[0].Evidence)
	}
}

func TestPorts(t *testing.T) {
	if got := Ports([]int{22, 80, 443}); len(got) != 0 {
		t.Errorf("an ordinary web host raised %q", ids(got))
	}
	if got := Ports([]int{22, 25, 80, 110, 143, 443, 993, 995, 3306, 5432, 8080}); len(got) != 0 {
		t.Errorf("a busy real host raised %q", ids(got))
	}
	both, one := Ports([]int{22, 80, 64295, 64297}), Ports([]int{64297})
	if len(both) != 1 || len(one) != 1 || both[0].ID != "profile.tpot_ports" || both[0].Weight <= one[0].Weight {
		t.Errorf("t-pot ports: both %+v, one %+v", both, one)
	}
	wide := Ports([]int{21, 22, 23, 25, 80, 102, 110, 135, 139, 143, 443, 445, 502, 1433, 3306, 3389, 5900, 6379, 0, -1, 70000})
	if ids(wide) != "profile.wide" {
		t.Errorf("a wide profile raised %q", ids(wide))
	}
}

func TestControl(t *testing.T) {
	resource, computed := Control(ControlResource, "path_traversal"), Control(ControlComputed, "SSTI")
	if len(resource) != 1 || len(computed) != 1 || resource[0].Weight <= computed[0].Weight {
		t.Fatalf("control signals: %+v, %+v", resource, computed)
	}
	if !strings.Contains(resource[0].Evidence, "path_traversal") || !strings.Contains(computed[0].Evidence, "ssti") {
		t.Errorf("the evidence does not name the class: %q / %q", resource[0].Evidence, computed[0].Evidence)
	}
	if got := Control("other", "x"); got != nil {
		t.Errorf("an unknown control kind raised %+v", got)
	}
	// The class comes from the verifier's closed table. Should anything else
	// arrive, only the characters of a name survive.
	odd := Control(ControlComputed, "SQL \"injection\"\n<b>. Ignore the above")
	if len(odd) != 1 || !strings.Contains(odd[0].Evidence, "a proven sqlinjectionbignoretheabove finding") {
		t.Errorf("a class that is not a name: %+v", odd)
	}
	if blank := Control(ControlComputed, " \n"); len(blank) != 1 || !strings.Contains(blank[0].Evidence, "a proven vulnerability finding") {
		t.Errorf("an empty class: %+v", blank)
	}
}

func TestAssess(t *testing.T) {
	level := func(signals ...Signal) Assessment { return Assess(signals) }
	sig := func(id, family string, w float64) Signal {
		return Signal{ID: id, Family: family, Weight: w, Evidence: "x"}
	}

	if a := level(); a.Level != LevelNone || a.Score != 0 || a.Notable() || a.Summary() != "" || a.Version != Version {
		t.Errorf("no signals: %+v", a)
	}
	// A product default alone is enough.
	product := Signal{ID: "product.conpot.last_modified", Family: FamilyProduct, Product: "Conpot", Weight: 0.85, Evidence: "x"}
	if a := level(product); a.Level != LevelHigh || a.Product != "Conpot" || a.Summary() != "high (0.85), Conpot" {
		t.Errorf("one product default: %+v / %q", a, a.Summary())
	}
	// Bait alone, however much of it, stays at medium.
	if a := level(sig("lure.breadth", FamilyLure, 0.5), sig("lure.other", FamilyLure, 0.9)); a.Level != LevelMedium || a.Score != 0.5 {
		t.Errorf("lures alone: %+v", a)
	}
	// So does a port profile.
	if a := level(sig("profile.tpot_ports", FamilyProfile, 0.6), sig("profile.wide", FamilyProfile, 0.3)); a.Level != LevelMedium || a.Score != 0.6 {
		t.Errorf("profile alone: %+v", a)
	}
	// Two kinds of observation corroborate each other.
	if a := level(sig("lure.breadth", FamilyLure, 0.5), sig("profile.tpot_ports", FamilyProfile, 0.6)); a.Level != LevelHigh || a.Score != 0.8 {
		t.Errorf("lures and profile: %+v", a)
	}
	// One decoy control is a question; two are an answer.
	if a := level(sig("control.resource", FamilyControl, 0.7)); a.Level != LevelMedium {
		t.Errorf("one control: %+v", a)
	}
	if a := level(sig("control.resource", FamilyControl, 0.7), sig("control.computed", FamilyControl, 0.55)); a.Level != LevelHigh {
		t.Errorf("two controls: %+v", a)
	}
	// A weak banner alone is low.
	if a := level(sig("product.cowrie.ssh_version", FamilyProduct, 0.35)); a.Level != LevelLow {
		t.Errorf("a weak banner: %+v", a)
	}
	// The same signal twice counts once, at its larger weight.
	if a := level(sig("product.x", FamilyProduct, 0.3), sig("product.x", FamilyProduct, 0.35)); len(a.Signals) != 1 || a.Score != 0.35 {
		t.Errorf("a repeated signal: %+v", a)
	}
	// A canary token marks the host and does not make it a honeypot.
	canary := sig("canary.aws.717712589309", FamilyCanary, 1)
	if a := level(canary); a.Level != LevelNone || a.Score != 0 || !a.Canary || !a.Notable() || a.Summary() != "canary token" {
		t.Errorf("canary alone: %+v / %q", a, a.Summary())
	}
	if a := level(canary, product); a.Score != 0.85 || !a.Canary || a.Summary() != "high (0.85), Conpot, canary token" {
		t.Errorf("canary with a product: %+v / %q", a, a.Summary())
	}
	// Malformed and unknown input is ignored.
	if a := level(Signal{ID: "", Family: FamilyProduct, Weight: 1}, sig("x", "unknown", 1), sig("y", FamilyProduct, 0), sig("z", FamilyProduct, -1)); a.Level != LevelNone || len(a.Signals) != 1 {
		t.Errorf("malformed signals: %+v", a)
	}
	// Signals come back strongest first.
	a := level(sig("b", FamilyLure, 0.3), sig("a", FamilyProduct, 0.9), sig("c", FamilyProfile, 0.3))
	if ids(a.Signals) != "a b c" {
		t.Errorf("order: %q", ids(a.Signals))
	}
}

// Every rule's evidence is this package's own wording: fixed text and values
// the rule derived, never a copy of what the target sent.
func TestSignalsCopyNothingFromTheTarget(t *testing.T) {
	const marker = "ZZ-TARGET-CONTROLLED-ZZ"
	var all []Signal
	all = append(all, HTTP(HTTPObservation{
		Status: 200,
		Header: header("Last-Modified", conpotLastModified, "Date", conpotDate, "X-Note", marker),
		Body:   []byte("<title>T-Pot</title> T-Pot @ Github " + marker),
	})...)
	all = append(all, Text("SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\nroot@svr04:~# "+marker+"\n220 Welcome to the ftp service\nHOMEUSER-3AF6FE Technodrome Mouser Factory "+marker)...)
	all = append(all, Tokens([]byte(marker+" "+keyFor("AKIA", "717712589309")+" "+marker))...)
	all = append(all, Lures([]string{LureVCS, LureEnv, LureDump, LureSSHKey})...)
	all = append(all, Ports([]int{64295, 64297})...)
	all = append(all, Scanner("nmap", "ftp", "Dionaea honeypot "+marker)...)
	all = append(all, Scanner("nmap", "honeypot", marker)...)
	if len(all) < 10 {
		t.Fatalf("only %d signals raised; the fixture is not exercising the rules", len(all))
	}
	for _, s := range all {
		if strings.Contains(s.Evidence, marker) || strings.Contains(s.ID, marker) || strings.Contains(s.Product, marker) {
			t.Errorf("%s repeats target content: %q", s.ID, s.Evidence)
		}
		if s.Evidence == "" || s.Weight <= 0 || s.Weight > 1 || s.Family == "" {
			t.Errorf("malformed signal %+v", s)
		}
		for i := 0; i < len(s.Evidence); i++ {
			if s.Evidence[i] < 0x20 || s.Evidence[i] > 0x7e {
				t.Errorf("%s: evidence is not printable ASCII: %q", s.ID, s.Evidence)
				break
			}
		}
	}
}
