package offline

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The example token of RFC 7519 section 3.1 with its signature from appendix
// A.1 of RFC 7515: HS256 with a key that is not a word.
const rfcToken = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func signHS256(t *testing.T, header, claims map[string]any, secret string) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signed))
	return signed + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyHS256(token, secret string) bool {
	i := strings.LastIndex(token, ".")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(token[:i]))
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	return err == nil && hmac.Equal(sig, mac.Sum(nil))
}

func TestParseJWT(t *testing.T) {
	j, err := ParseJWT("  Bearer " + rfcToken + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if j.Algorithm() != "HS256" || j.Claims["iss"] != "joe" || j.Claims["exp"].(json.Number).String() != "1300819380" {
		t.Errorf("parsed = %+v %+v", j.Header, j.Claims)
	}
	bad := map[string]string{
		"one segment":      "abc",
		"four segments":    "a.b.c.d",
		"encrypted":        "a.b.c.d.e",
		"header not json":  base64.RawURLEncoding.EncodeToString([]byte("nope")) + ".e30.x",
		"header an array":  base64.RawURLEncoding.EncodeToString([]byte("[]")) + ".e30.x",
		"payload not json": "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte("plain text")) + ".x",
		"not base64":       "!!!.e30.x",
		"too long":         strings.Repeat("a", MaxToken+1),
	}
	for name, token := range bad {
		if _, err := ParseJWT(token); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseJWT("a.b.c.d.e"); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("a JWE was not named as one: %v", err)
	}
	// Padding and the standard alphabet are tolerated.
	padded := base64.URLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.StdEncoding.EncodeToString([]byte(`{"a":"??>"}`)) + "."
	if j, err := ParseJWT(padded); err != nil || j.Claims["a"] != "??>" {
		t.Errorf("padded token: %v", err)
	}
}

func TestInspect(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	j, _ := ParseJWT(rfcToken)
	r := j.Inspect(now)
	if r.Algorithm != "HS256" || !r.SignaturePresent || r.State != "expired" || r.Times["exp"] != "2011-03-22T18:43:00Z" {
		t.Errorf("report = %+v", r)
	}
	all := strings.Join(r.Tests, "\n")
	for _, want := range []string{"shared secret", "without a signature", "expired"} {
		if !strings.Contains(all, want) {
			t.Errorf("tests lack %q:\n%s", want, all)
		}
	}

	rs := signHS256(t, map[string]any{"alg": "RS256", "kid": "k1", "jku": "https://example.org/jwks.json", "jwk": map[string]any{}},
		map[string]any{"sub": "1", "user_password": "x", "exp": now.Add(90 * 24 * time.Hour).Unix()}, "irrelevant")
	j, err := ParseJWT(rs)
	if err != nil {
		t.Fatal(err)
	}
	r = j.Inspect(now)
	all = strings.Join(r.Tests, "\n")
	for _, want := range []string{"key confusion", "kid", "jku", "embeds a key (jwk)", "another 90 days", "user_password"} {
		if !strings.Contains(all, want) {
			t.Errorf("tests lack %q:\n%s", want, all)
		}
	}
	if r.State != "valid by its times" {
		t.Errorf("state = %q", r.State)
	}

	none, _ := ParseJWT(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1","nbf":1900000000}`)) + ".")
	r = none.Inspect(now)
	if r.SignaturePresent || r.State != "not yet valid" || !strings.Contains(strings.Join(r.Tests, "\n"), "unsigned") || !strings.Contains(strings.Join(r.Tests, "\n"), "no exp claim") {
		t.Errorf("unsigned token: %+v", r)
	}
}

func TestForgeNone(t *testing.T) {
	j, _ := ParseJWT(rfcToken)
	forged, err := j.Forge(ForgeOptions{Mode: ForgeNone})
	if err != nil || len(forged) != 5 {
		t.Fatalf("%d tokens, %v", len(forged), err)
	}
	payload := strings.Split(rfcToken, ".")[1]
	for i, alg := range []string{"none", "None", "NONE", "nOnE"} {
		parts := strings.Split(forged[i].Token, ".")
		if len(parts) != 3 || parts[2] != "" {
			t.Errorf("%s: not an unsigned token: %s", alg, forged[i].Token)
		}
		// The payload is the original, byte for byte, white space included.
		if parts[1] != payload {
			t.Errorf("%s: the payload was rewritten", alg)
		}
		back, err := ParseJWT(forged[i].Token)
		if err != nil || back.Algorithm() != alg || back.Header["typ"] != "JWT" {
			t.Errorf("%s: %v %+v", alg, err, back)
		}
	}
	if !strings.HasSuffix(forged[4].Token, "."+strings.Split(rfcToken, ".")[2]) || !strings.Contains(forged[4].Label, "original signature") {
		t.Errorf("the variant with the old signature: %+v", forged[4])
	}
}

func TestForgeChangesClaimsAndKeepsNumbers(t *testing.T) {
	token := signHS256(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": "a"}, map[string]any{"sub": "42", "role": "user", "exp": 1900000000, "tmp": true}, "s3")
	j, err := ParseJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := j.Forge(ForgeOptions{
		Mode: ForgeHMAC, Secret: []byte("s3"),
		SetClaims: map[string]any{"role": "admin", "tmp": nil, "note": "<b>&"},
		SetHeader: map[string]any{"kid": "../../dev/null"},
	})
	if err != nil || len(forged) != 1 {
		t.Fatalf("%+v %v", forged, err)
	}
	if !verifyHS256(forged[0].Token, "s3") {
		t.Fatal("the forged token does not verify with the secret")
	}
	back, _ := ParseJWT(forged[0].Token)
	if back.Claims["role"] != "admin" || back.Claims["sub"] != "42" || back.Header["kid"] != "../../dev/null" {
		t.Errorf("claims %+v header %+v", back.Claims, back.Header)
	}
	if _, kept := back.Claims["tmp"]; kept {
		t.Error("a claim set to null was kept")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(forged[0].Token, ".")[1])
	if !strings.Contains(string(raw), `"exp":1900000000`) {
		t.Errorf("the timestamp was rewritten: %s", raw)
	}
	if !strings.Contains(string(raw), `"note":"<b>&"`) {
		t.Errorf("characters were escaped that the original would not escape: %s", raw)
	}

	// HS512 with a PEM text as the secret (key confusion): the algorithm in
	// the header follows.
	forged, err = j.Forge(ForgeOptions{Mode: ForgeHMAC, Secret: []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), Algorithm: "hs512"})
	if err != nil {
		t.Fatal(err)
	}
	if back, _ := ParseJWT(forged[0].Token); back.Algorithm() != "HS512" {
		t.Errorf("alg = %s", back.Algorithm())
	}
	for name, o := range map[string]ForgeOptions{
		"no secret":   {Mode: ForgeHMAC},
		"bad alg":     {Mode: ForgeHMAC, Secret: []byte("x"), Algorithm: "RS256"},
		"unknown":     {Mode: "sign"},
		"unwritable":  {Mode: ForgeNone, SetClaims: map[string]any{"f": func() {}}},
		"bad headers": {Mode: ForgeNone, SetHeader: map[string]any{"f": make(chan int)}},
	} {
		if _, err := j.Forge(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCrackJWT(t *testing.T) {
	ctx := context.Background()
	token := signHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "1"}, "hunter2")
	j, _ := ParseJWT(token)

	res, err := j.Crack(ctx, &SliceWords{Words: []string{"a", "b", "hunter2", "c"}}, 0)
	if err != nil || !res.Found || res.Secret != "hunter2" || res.Tested != 3 {
		t.Errorf("found: %+v %v", res, err)
	}
	res, _ = j.Crack(ctx, &SliceWords{Words: []string{"a", "b"}}, 0)
	if res.Found || res.Tested != 2 || res.Stopped != "" {
		t.Errorf("exhausted: %+v", res)
	}
	res, _ = j.Crack(ctx, &SliceWords{Words: []string{"a", "b", "hunter2"}}, 2)
	if res.Found || res.Tested != 2 || res.Stopped != "limit" {
		t.Errorf("limit: %+v", res)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	res, _ = j.Crack(done, &SliceWords{Words: []string{"hunter2"}}, 0)
	if res.Found || res.Stopped != "time" {
		t.Errorf("cancelled: %+v", res)
	}

	// The default secrets include the ones tutorials use, and the empty one.
	for _, secret := range []string{"secret", "your-256-bit-secret", ""} {
		k, _ := ParseJWT(signHS256(t, map[string]any{"alg": "HS256"}, map[string]any{"sub": "1"}, secret))
		if res, _ := k.Crack(ctx, &SliceWords{Words: CommonJWTSecrets}, 0); !res.Found || res.Secret != secret {
			t.Errorf("default secret %q was not found", secret)
		}
	}
	// The RFC's key is not a word.
	rfc, _ := ParseJWT(rfcToken)
	if res, _ := rfc.Crack(ctx, &SliceWords{Words: CommonJWTSecrets}, 0); res.Found {
		t.Error("the RFC example was cracked with a default secret")
	}

	rs, _ := ParseJWT(signHS256(t, map[string]any{"alg": "RS256"}, map[string]any{}, "x"))
	if _, err := rs.Crack(ctx, &SliceWords{}, 0); err == nil {
		t.Error("an RS256 token was accepted for cracking")
	}
	unsigned, _ := ParseJWT(strings.TrimSuffix(token, token[strings.LastIndex(token, "."):]) + ".")
	if _, err := unsigned.Crack(ctx, &SliceWords{}, 0); err == nil {
		t.Error("a token without a signature was accepted for cracking")
	}
}

func TestIdentifyHash(t *testing.T) {
	first := func(h string) string {
		f := IdentifyHash(h)
		if len(f) == 0 {
			return ""
		}
		return f[0].Name + "/" + f[0].Mode
	}
	cases := map[string]string{
		"5f4dcc3b5aa765d61d8327deb882cf99":                                                       "MD5/0",
		"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8":                                               "SHA-1/100",
		"5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8":                       "SHA-256/1400",
		"*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19":                                              "MySQL 4.1 and later/300",
		"$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy":                           "bcrypt/3200",
		"$6$rounds=5000$saltsalt$abcdefghijklmnop":                                               "sha512crypt (Unix $6$)/1800",
		"$1$salt$abcdefghijklmnopqrstuv":                                                         "md5crypt (Unix $1$, Cisco IOS type 5)/500",
		"$apr1$salt$abcdefghijklmnopqrstuv":                                                      "Apache apr1 MD5/1600",
		"$P$B12345678abcdefghijklmnopqrstuv":                                                     "phpass (WordPress, phpBB3)/400",
		"pbkdf2_sha256$260000$salt$aGFzaA==":                                                     "Django PBKDF2-SHA256/10000",
		"$krb5tgs$23$*user$REALM$spn*$abcdef$0123":                                               "Kerberos TGS-REP etype 23 (Kerberoasting)/13100",
		"$krb5asrep$23$user@REALM:abcdef$0123":                                                   "Kerberos AS-REP etype 23 (AS-REP roasting)/18200",
		"admin::CORP:1122334455667788:0123456789abcdef0123456789abcdef:0101000000000000":         "NetNTLMv2/5600",
		"Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::": "SAM or NTDS dump line (user:rid:LM:NT)/1000",
		"5f4dcc3b5aa765d61d8327deb882cf99:salt":                                                  "MD5 with a salt: md5(password.salt)/10",
		"{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=":                                                     "LDAP salted SHA-1 ({SSHA})/111",
		"$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA":                                      "Argon2/",
	}
	for h, want := range cases {
		if got := first(h); got != want {
			t.Errorf("IdentifyHash(%q) starts with %q, want %q", h, got, want)
		}
	}
	// 32 hex characters are ambiguous, and NTLM is among the candidates.
	names := ""
	for _, f := range IdentifyHash("31d6cfe0d16ae931b73c59d7e0c089c0") {
		names += f.Name + " "
	}
	if !strings.Contains(names, "MD5") || !strings.Contains(names, "NTLM") {
		t.Errorf("candidates for 32 hex characters: %s", names)
	}
	for _, h := range []string{"", "   ", "not a hash", "zz", strings.Repeat("a", MaxHash+1)} {
		if f := IdentifyHash(h); len(f) != 0 {
			t.Errorf("IdentifyHash(%q) = %+v", h, f)
		}
	}
}

func TestCrackHash(t *testing.T) {
	ctx := context.Background()
	words := func() Words { return &SliceWords{Words: []string{"letmein", "password", "Password1", "p\u00e4ssword"}} }
	cases := []struct{ hash, word, format string }{
		{"5f4dcc3b5aa765d61d8327deb882cf99", "password", "MD5"},
		{"8846F7EAEE8FB117AD06BDD830B7586C", "password", "NTLM"},
		{"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", "password", "SHA-1"},
		{"*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19", "password", "MySQL 4.1 and later"},
		{"5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "password", "SHA-256"},
		{"b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86", "password", "SHA-512"},
	}
	for _, c := range cases {
		res := CrackHash(ctx, c.hash, words(), 0)
		if !res.Testable || !res.Found || res.Word != c.word || res.Format != c.format {
			t.Errorf("%s: %+v", c.format, res)
		}
	}
	if res := CrackHash(ctx, "00000000000000000000000000000000", words(), 0); !res.Testable || res.Found || res.Tested != 4 {
		t.Errorf("no match: %+v", res)
	}
	if res := CrackHash(ctx, "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", words(), 0); res.Testable || res.Tested != 0 {
		t.Errorf("a slow format was tested: %+v", res)
	}
	if res := CrackHash(ctx, "5f4dcc3b5aa765d61d8327deb882cf99", words(), 1); res.Found || res.Stopped != "limit" {
		t.Errorf("limit: %+v", res)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if res := CrackHash(done, "5f4dcc3b5aa765d61d8327deb882cf99", words(), 0); res.Found || res.Stopped != "time" {
		t.Errorf("cancelled: %+v", res)
	}
}

func TestLineWords(t *testing.T) {
	long := strings.Repeat("x", 200<<10)
	text := "one\r\ntwo\n\n" + long + "\nthree\n" + strings.Repeat("y", maxWordLen+1) + "\nfour"
	w := NewLineWords(strings.NewReader(text))
	var got []string
	for {
		word, ok := w.Next()
		if !ok {
			break
		}
		got = append(got, word)
	}
	if strings.Join(got, ",") != "one,two,three,four" {
		t.Errorf("words = %d: %.80q", len(got), got)
	}
	chain := &ChainWords{Sources: []Words{&SliceWords{Words: []string{"a"}}, &SliceWords{}, NewLineWords(strings.NewReader("b\nc"))}}
	got = nil
	for {
		word, ok := chain.Next()
		if !ok {
			break
		}
		got = append(got, word)
	}
	if strings.Join(got, ",") != "a,b,c" {
		t.Errorf("chain = %q", got)
	}
}

func TestTransform(t *testing.T) {
	cases := []struct {
		text  string
		steps []string
		want  string
	}{
		{"<script>alert(1)</script>", []string{"url"}, "%3Cscript%3Ealert%281%29%3C%2Fscript%3E"},
		{"a b/c", []string{"url_path"}, "a%20b%2Fc"},
		{"../", []string{"url", "url"}, "..%252F"},
		{"../", []string{"url_all"}, "%2E%2E%2F"},
		{"%2E%2E%2F", []string{"url_decode"}, "../"},
		{"admin:admin", []string{"base64"}, "YWRtaW46YWRtaW4="},
		{"YWRtaW46YWRtaW4=", []string{"base64_decode"}, "admin:admin"},
		{"YWRt aW46\nYWRtaW4", []string{"base64_decode"}, "admin:admin"},
		{"??>", []string{"base64url"}, "Pz8-"},
		{"Pz8-", []string{"base64url_decode"}, "??>"},
		{"AB", []string{"hex"}, "4142"},
		{"0x41 0x42", []string{"hex_decode"}, "AB"},
		{`\x41\x42`, []string{"hex_decode"}, "AB"},
		{`<a href="x">`, []string{"html"}, "&lt;a href=&#34;x&#34;&gt;"},
		{"<a", []string{"html_decimal"}, "&#60;&#97;"},
		{"<a", []string{"html_hex"}, "&#x3c;&#x61;"},
		{"&lt;&#x61;&#97;&amp;", []string{"html_decode"}, "<aa&"},
		{"<\u00e9", []string{"unicode"}, `\u003c\u00e9`},
		{"\U0001F600", []string{"unicode"}, `\ud83d\ude00`},
		{`\u003cb\u003e \ud83d\ude00 \x41 \n \u00zz`, []string{"unicode_decode"}, "<b> \U0001F600 A \\n \\u00zz"},
		{"<s", []string{"js_hex"}, `\x3c\x73`},
		{"Hello", []string{"rot13"}, "Uryyb"},
		{"Hello", []string{"rot13", "rot13"}, "Hello"},
		{"SeLeCt", []string{"upper"}, "SELECT"},
		{"SeLeCt", []string{" LOWER "}, "select"},
		{"password", []string{"md5"}, "5f4dcc3b5aa765d61d8327deb882cf99"},
		{"password", []string{"sha1"}, "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"},
		{"password", []string{"sha256"}, "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"},
		{"JTNDc2NyaXB0JTNF", []string{"base64_decode", "url_decode"}, "<script>"},
	}
	for _, c := range cases {
		got, err := Transform(c.text, c.steps)
		if err != nil || got.Text != c.want || got.Hex != "" {
			t.Errorf("Transform(%q, %v) = %q (hex %q), %v; want %q", c.text, c.steps, got.Text, got.Hex, err, c.want)
		}
	}
	// Bytes that are not text come back as hex.
	if got, err := Transform("/w==", []string{"base64_decode"}); err != nil || got.Text != "" || got.Hex != "ff" {
		t.Errorf("binary result: %+v %v", got, err)
	}
	bad := []struct {
		text  string
		steps []string
	}{
		{"x", nil},
		{"x", []string{"rot47"}},
		{"!!!", []string{"base64_decode"}},
		{"xyz", []string{"hex_decode"}},
		{"%zz", []string{"url_decode"}},
		{"x", make([]string, MaxSteps+1)},
		{strings.Repeat("a", MaxTransform+1), []string{"hex"}},
		{strings.Repeat("a", MaxTransform), []string{"hex"}}, // grows past the bound
	}
	for _, c := range bad {
		if _, err := Transform(c.text, c.steps); err == nil {
			t.Errorf("Transform(%.20q, %v) was accepted", c.text, c.steps)
		}
	}
	if len(Transforms()) != len(transforms) {
		t.Error("Transforms does not list every step")
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// fake builds a value in the form of a secret without the source holding a
// string a secret scanner of this repository would flag.
func fake(prefix string, n int) string { return prefix + strings.Repeat("Ab3", n)[:n] }

func TestScanSecrets(t *testing.T) {
	root := t.TempDir()
	gh := fake("ghp_", 36)
	aws := "AKIA" + strings.Repeat("Q", 16)
	canary := "AKIAKOGYBAH6QBNKKPGD" // encodes an account that issues canarytokens.org keys; not a credential
	writeTree(t, root, map[string]string{
		"app/.env": "DB_PASSWORD=Sup3r-S3cret-Value\nAPI_KEY=${API_KEY}\nSECRET_KEY=changeme\nDEBUG=true\n" +
			"DATABASE_URL=postgres://app:" + fake("pw", 12) + "@10.0.0.5:5432/app\n",
		"app/config.yml":      "github_token: " + gh + "\naws_access_key_id: " + aws + "\n",
		"app/id_rsa":          "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
		"backup/creds.txt":    "aws_access_key_id = " + canary + "\n",
		"docs/readme.md":      "Set password = <your password> and token: YOUR_TOKEN_HERE\nNothing else here.\n",
		"bin/tool":            "\x7fELF\x00\x00password=NotScannedBecauseBinary\n",
		".git/config":         "password = InsideGitDirectory1\n",
		"node_modules/x/a.js": "const password = 'InsideNodeModules1'\n",
		"min.js":              "var a=1;" + strings.Repeat("x", 100<<10) + ";password='PastTheLineCap99'\nvar token = '" + fake("glpat-", 26) + "'\n",
	})
	if err := os.WriteFile(filepath.Join(root, "big.log"), make([]byte, ScanMaxFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	scan, err := ScanSecrets(root)
	if err != nil {
		t.Fatal(err)
	}
	type key struct{ file, kind string }
	got := map[key]SecretHit{}
	for _, h := range scan.Hits {
		got[key{h.File, h.Kind}] = h
	}
	want := []struct {
		file, kind string
		line       int
	}{
		{"app/.env", "assigned_secret", 1},
		{"app/.env", "url_with_password", 5},
		{"app/config.yml", "github_token", 1},
		{"app/config.yml", "aws_access_key_id", 2},
		{"app/id_rsa", "private_key", 1},
		{"backup/creds.txt", "aws_access_key_id", 1},
		{"min.js", "gitlab_token", 2},
	}
	for _, w := range want {
		h, ok := got[key{w.file, w.kind}]
		if !ok || h.Line != w.line {
			t.Errorf("missing %s in %s line %d (got %+v)", w.kind, w.file, w.line, h)
		}
	}
	if len(scan.Hits) != len(want) {
		t.Errorf("%d hits, want %d: %+v", len(scan.Hits), len(want), scan.Hits)
	}
	// Values are masked, and a canary is named as one.
	for _, h := range scan.Hits {
		if strings.Contains(h.Preview, gh[8:30]) || strings.Contains(h.Preview, "S3cret-Value") || !strings.Contains(h.Preview, "****") {
			t.Errorf("the preview shows the value: %+v", h)
		}
		if isCanary := h.File == "backup/creds.txt"; (h.Canary != "") != isCanary {
			t.Errorf("canary marking of %s: %q", h.File, h.Canary)
		}
	}
	if scan.Files != 6 || scan.Skipped != 2 || scan.Truncated {
		t.Errorf("read %d, skipped %d, truncated %v; want 6, 2 (the binary and the large file), false", scan.Files, scan.Skipped, scan.Truncated)
	}

	// One file can be scanned on its own; its name is the file name.
	one, err := ScanSecrets(filepath.Join(root, "app", "config.yml"))
	if err != nil || len(one.Hits) != 2 || one.Hits[0].File != "config.yml" {
		t.Errorf("single file: %+v %v", one, err)
	}
	if _, err := ScanSecrets(filepath.Join(root, "missing")); err == nil {
		t.Error("a missing path was accepted")
	}
}

func TestScanSecretsDoesNotFollowLinks(t *testing.T) {
	outside := t.TempDir()
	writeTree(t, outside, map[string]string{"secret.txt": "password = OutsideTheScannedRoot1\n"})
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("links cannot be made here: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
		t.Skipf("links cannot be made here: %v", err)
	}
	scan, err := ScanSecrets(root)
	if err != nil || len(scan.Hits) != 0 || scan.Files != 0 {
		t.Errorf("a link was followed: %+v %v", scan, err)
	}
	if _, err := ScanSecrets(filepath.Join(root, "link.txt")); err == nil {
		t.Error("a link given as the path was read")
	}
}

func TestScanSecretsStopsAtItsLimit(t *testing.T) {
	root := t.TempDir()
	var sb strings.Builder
	for i := 0; i < ScanMaxHits+50; i++ {
		sb.WriteString("password = Sup3r-S3cret-Value\n")
	}
	writeTree(t, root, map[string]string{"a.txt": sb.String(), "b.txt": "password = Sup3r-S3cret-Value\n"})
	scan, err := ScanSecrets(root)
	if err != nil || len(scan.Hits) != ScanMaxHits || !scan.Truncated {
		t.Errorf("%d hits, truncated %v, %v", len(scan.Hits), scan.Truncated, err)
	}
}

func TestMaskSecret(t *testing.T) {
	cases := map[string]string{"": "****", "abcd": "****", "abcdefgh": "ab****", "abcdefghijklm": "abcd****jklm"}
	for in, want := range cases {
		if got := maskSecret(in); got != want {
			t.Errorf("maskSecret(%q) = %q, want %q", in, got, want)
		}
	}
}
