package offline

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"regexp"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// HashFormat is one format a hash may be in. Mode and John are the numbers
// and names the two common cracking programs know the format by, for the
// operator's notes; "" where there is none.
type HashFormat struct {
	Name string `json:"name"`
	Mode string `json:"hashcat_mode,omitempty"`
	John string `json:"john_format,omitempty"`
	Note string `json:"note,omitempty"`
}

type hashRule struct {
	re      *regexp.Regexp
	formats []HashFormat
}

func rule(pattern string, formats ...HashFormat) hashRule {
	return hashRule{re: regexp.MustCompile(pattern), formats: formats}
}

// hashRules are tried in order; every rule that matches adds its formats.
// Formats with a marker of their own come first, then the bare digests, where
// only the length is known and several formats share it.
var hashRules = []hashRule{
	rule(`^\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}$`, HashFormat{Name: "bcrypt", Mode: "3200", John: "bcrypt", Note: "slow by design: test a short list of likely passwords"}),
	rule(`^\$argon2(id|i|d)\$`, HashFormat{Name: "Argon2", John: "argon2", Note: "memory-hard: test a short list of likely passwords"}),
	rule(`^\$6\$`, HashFormat{Name: "sha512crypt (Unix $6$)", Mode: "1800", John: "sha512crypt"}),
	rule(`^\$5\$`, HashFormat{Name: "sha256crypt (Unix $5$)", Mode: "7400", John: "sha256crypt"}),
	rule(`^\$1\$`, HashFormat{Name: "md5crypt (Unix $1$, Cisco IOS type 5)", Mode: "500", John: "md5crypt"}),
	rule(`^\$apr1\$`, HashFormat{Name: "Apache apr1 MD5", Mode: "1600", John: "md5crypt"}),
	rule(`^\$y\$`, HashFormat{Name: "yescrypt (Unix $y$)", Note: "memory-hard: test a short list of likely passwords"}),
	rule(`^\$[PH]\$[./A-Za-z0-9]{31}$`, HashFormat{Name: "phpass (WordPress, phpBB3)", Mode: "400", John: "phpass"}),
	rule(`^\$S\$[./A-Za-z0-9]{52}$`, HashFormat{Name: "Drupal 7", Mode: "7900", John: "drupal7"}),
	rule(`^pbkdf2_sha256\$\d+\$`, HashFormat{Name: "Django PBKDF2-SHA256", Mode: "10000", John: "django"}),
	rule(`^sha1\$[^$]+\$[0-9a-f]{40}$`, HashFormat{Name: "Django SHA-1", Mode: "124"}),
	rule(`^\$pbkdf2-sha256\$`, HashFormat{Name: "passlib PBKDF2-SHA256", Mode: "20300"}),
	rule(`^\$8\$`, HashFormat{Name: "Cisco IOS type 8 (PBKDF2-SHA256)", Mode: "9200"}),
	rule(`^\$9\$`, HashFormat{Name: "Cisco IOS type 9 (scrypt)", Mode: "9300"}),
	rule(`^\{SSHA\}`, HashFormat{Name: "LDAP salted SHA-1 ({SSHA})", Mode: "111"}),
	rule(`^\{SHA\}`, HashFormat{Name: "LDAP SHA-1 ({SHA})", Mode: "101"}),
	rule(`^\$krb5tgs\$23\$`, HashFormat{Name: "Kerberos TGS-REP etype 23 (Kerberoasting)", Mode: "13100", John: "krb5tgs"}),
	rule(`^\$krb5tgs\$17\$`, HashFormat{Name: "Kerberos TGS-REP etype 17 (Kerberoasting, AES128)", Mode: "19600"}),
	rule(`^\$krb5tgs\$18\$`, HashFormat{Name: "Kerberos TGS-REP etype 18 (Kerberoasting, AES256)", Mode: "19700"}),
	rule(`^\$krb5asrep\$23\$`, HashFormat{Name: "Kerberos AS-REP etype 23 (AS-REP roasting)", Mode: "18200", John: "krb5asrep"}),
	rule(`^\$krb5pa\$23\$`, HashFormat{Name: "Kerberos AS-REQ pre-authentication etype 23", Mode: "7500"}),
	rule(`^\$DCC2\$`, HashFormat{Name: "Domain Cached Credentials 2 (mscash2)", Mode: "2100", John: "mscash2"}),
	rule(`^[^:\s]+::[^:\s]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+$`, HashFormat{Name: "NetNTLMv2", Mode: "5600", John: "netntlmv2"}),
	rule(`^[^:\s]+::[^:\s]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}$`, HashFormat{Name: "NetNTLMv1", Mode: "5500", John: "netntlm"}),
	rule(`^[^:\s]*:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:`, HashFormat{Name: "SAM or NTDS dump line (user:rid:LM:NT)", Mode: "1000", John: "nt", Note: "the fourth field is the NT hash; it can also be passed as it is (pass the hash)"}),
	rule(`^\*[0-9A-Fa-f]{40}$`, HashFormat{Name: "MySQL 4.1 and later", Mode: "300", John: "mysql-sha1"}),
	rule(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`, HashFormat{Name: "JSON Web Token (HMAC signature)", Mode: "16500", Note: "use the JWT helper: it reads the token and tests the secret"}),
	rule(`^[0-9a-fA-F]{32}:[^:]+$`, HashFormat{Name: "MD5 with a salt: md5(password.salt)", Mode: "10"}, HashFormat{Name: "MD5 with a salt: md5(salt.password)", Mode: "20"}),
	rule(`^[0-9a-fA-F]{40}:[^:]+$`, HashFormat{Name: "SHA-1 with a salt: sha1(password.salt)", Mode: "110"}, HashFormat{Name: "SHA-1 with a salt: sha1(salt.password)", Mode: "120"}),
	rule(`^[0-9a-fA-F]{64}:[^:]+$`, HashFormat{Name: "SHA-256 with a salt: sha256(password.salt)", Mode: "1410"}, HashFormat{Name: "SHA-256 with a salt: sha256(salt.password)", Mode: "1420"}),
	rule(`^[0-9a-fA-F]{16}$`, HashFormat{Name: "MySQL before 4.1", Mode: "200"}, HashFormat{Name: "half of an MD5", Mode: "5100"}),
	rule(`^[0-9a-fA-F]{32}$`, HashFormat{Name: "MD5", Mode: "0", John: "raw-md5"}, HashFormat{Name: "NTLM", Mode: "1000", John: "nt", Note: "likely when it comes from Windows or Active Directory"}, HashFormat{Name: "MD4", Mode: "900"}, HashFormat{Name: "LM", Mode: "3000", John: "lm"}),
	rule(`^[0-9a-fA-F]{40}$`, HashFormat{Name: "SHA-1", Mode: "100", John: "raw-sha1"}, HashFormat{Name: "RIPEMD-160", Mode: "6000"}),
	rule(`^[0-9a-fA-F]{56}$`, HashFormat{Name: "SHA-224", Mode: "1300"}),
	rule(`^[0-9a-fA-F]{64}$`, HashFormat{Name: "SHA-256", Mode: "1400", John: "raw-sha256"}, HashFormat{Name: "SHA3-256", Mode: "17400"}),
	rule(`^[0-9a-fA-F]{96}$`, HashFormat{Name: "SHA-384", Mode: "10800"}),
	rule(`^[0-9a-fA-F]{128}$`, HashFormat{Name: "SHA-512", Mode: "1700", John: "raw-sha512"}, HashFormat{Name: "SHA3-512", Mode: "17600"}, HashFormat{Name: "Whirlpool", Mode: "6100"}),
}

// MaxHash bounds the hash that is read.
const MaxHash = 4096

// IdentifyHash names the formats a hash may be in, the likeliest first. An
// empty result means the form matches nothing known.
func IdentifyHash(h string) []HashFormat {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > MaxHash {
		return nil
	}
	var out []HashFormat
	for _, r := range hashRules {
		if r.re.MatchString(h) {
			out = append(out, r.formats...)
		}
	}
	return out
}

// digest is a fast, unsalted format the words of a list can be tested against
// here.
type digest struct {
	name string
	size int // hex characters
	sum  func(word string) []byte
}

func ntlm(word string) []byte {
	units := utf16.Encode([]rune(word))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[2*i], buf[2*i+1] = byte(u), byte(u>>8)
	}
	h := md4.New()
	h.Write(buf)
	return h.Sum(nil)
}

var digests = []digest{
	{"MD5", 32, func(w string) []byte { s := md5.Sum([]byte(w)); return s[:] }},
	{"NTLM", 32, ntlm},
	{"SHA-1", 40, func(w string) []byte { s := sha1.Sum([]byte(w)); return s[:] }},
	{"MySQL 4.1 and later", 40, func(w string) []byte { a := sha1.Sum([]byte(w)); b := sha1.Sum(a[:]); return b[:] }},
	{"SHA-224", 56, func(w string) []byte { s := sha256.Sum224([]byte(w)); return s[:] }},
	{"SHA-256", 64, func(w string) []byte { s := sha256.Sum256([]byte(w)); return s[:] }},
	{"SHA-384", 96, func(w string) []byte { s := sha512.Sum384([]byte(w)); return s[:] }},
	{"SHA-512", 128, func(w string) []byte { s := sha512.Sum512([]byte(w)); return s[:] }},
}

// HashCrack is the outcome of testing words against a digest.
type HashCrack struct {
	Testable bool   `json:"testable"` // the hash is one of the fast unsalted formats
	Found    bool   `json:"found"`
	Word     string `json:"word,omitempty"`
	Format   string `json:"format,omitempty"`
	Tested   int    `json:"tested"`
	Stopped  string `json:"stopped,omitempty"` // "time", "limit" or ""
}

// CrackHash tests words against a hash in every fast unsalted format of its
// length: MD5, NTLM, SHA-1, MySQL, SHA-2. Salted and deliberately slow
// formats are not tested here.
func CrackHash(ctx context.Context, h string, words Words, limit int) HashCrack {
	var res HashCrack
	h = strings.TrimSpace(h)
	mysql := strings.HasPrefix(h, "*")
	raw, err := hex.DecodeString(strings.TrimPrefix(h, "*"))
	if err != nil || len(raw) == 0 {
		return res
	}
	var candidates []digest
	for _, d := range digests {
		if d.size != len(raw)*2 || (mysql && d.name != "MySQL 4.1 and later") {
			continue
		}
		candidates = append(candidates, d)
	}
	if len(candidates) == 0 {
		return res
	}
	res.Testable = true
	want := string(raw)
	for {
		if res.Tested&0x3ff == 0 && ctx.Err() != nil {
			res.Stopped = "time"
			return res
		}
		if limit > 0 && res.Tested >= limit {
			res.Stopped = "limit"
			return res
		}
		word, more := words.Next()
		if !more {
			return res
		}
		res.Tested++
		for _, d := range candidates {
			if string(d.sum(word)) == want {
				res.Found, res.Word, res.Format = true, word, d.name
				return res
			}
		}
	}
}

// maxWordLen bounds one word of a list. A longer line is skipped: it is not a
// password, and a list must not be able to exhaust memory with one line.
const maxWordLen = 256

// LineWords yields the lines of a word list. Lines that are not valid UTF-8
// are yielded as their bytes; a carriage return at the end is dropped.
type LineWords struct {
	r    *bufio.Reader
	done bool
}

// NewLineWords reads words from r, one to a line.
func NewLineWords(r io.Reader) *LineWords { return &LineWords{r: bufio.NewReaderSize(r, 64<<10)} }

// Next implements Words.
func (l *LineWords) Next() (string, bool) {
	for !l.done {
		line, err := l.r.ReadSlice('\n')
		long := false
		for err == bufio.ErrBufferFull {
			long = true
			line, err = l.r.ReadSlice('\n')
		}
		if err != nil {
			l.done = true
		}
		if long {
			continue
		}
		word := strings.TrimRight(string(line), "\r\n")
		if word == "" || len(word) > maxWordLen {
			continue
		}
		return word, true
	}
	return "", false
}

// ChainWords yields the words of several sources in turn.
type ChainWords struct{ Sources []Words }

// Next implements Words.
func (c *ChainWords) Next() (string, bool) {
	for len(c.Sources) > 0 {
		if word, ok := c.Sources[0].Next(); ok {
			return word, true
		}
		c.Sources = c.Sources[1:]
	}
	return "", false
}
