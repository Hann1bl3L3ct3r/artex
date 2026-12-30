package decoy

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"regexp"
)

// A canary token is a credential or an address that exists only to be found.
// Using it does nothing for the finder and tells the owner at once that
// somebody is inside. An AWS access key says which account issued it without
// a single request being sent: the account number is encoded in the key ID.
// Keys issued by the public canary-token services come from a small, known
// set of accounts.

// canaryAccounts are the AWS accounts that issue canary-token keys, as the
// TruffleHog project publishes them (pkg/detectors/aws/access_keys/canary.go).
// The first set belongs to canarytokens.org; the second to services that copy
// it.
var canaryAccounts = map[string]string{
	"052310077262": "canarytokens.org", "171436882533": "canarytokens.org",
	"534261010715": "canarytokens.org", "595918472158": "canarytokens.org",
	"717712589309": "canarytokens.org", "819147034852": "canarytokens.org",
	"992382622183": "canarytokens.org", "730335385048": "canarytokens.org",
	"266735846894": "canarytokens.org", "893192397702": "canarytokens.org",

	"044858866125": "", "251535659677": "", "344043088457": "", "351906852752": "",
	"390477818340": "", "426127672474": "", "427150556519": "", "439872796651": "",
	"445142720921": "", "465867158099": "", "637958123769": "", "693412236332": "",
	"732624840810": "", "735421457923": "", "959235150393": "", "982842642351": "",
}

var (
	// An access key ID: a four-letter type and sixteen base32 characters.
	// Tokens also requires it to stand alone.
	reAWSKeyID = regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}`)
	// A canarytokens address that carries a token: as a host label, or in
	// the path. The bare domain in a sentence is not one.
	reCanaryHost = regexp.MustCompile(`(?i)(?:^|[^a-z0-9.-])[a-z0-9]{25}\.canarytokens\.(?:com|org|net)(?:[^a-z0-9-]|$)`)
	reCanaryURL  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9.-])canarytokens\.(?:com|org|net)/[a-z0-9/_.~-]*[a-z0-9]{25}(?:[^a-z0-9]|$)`)
)

// AWSAccount returns the account number an access key ID encodes. Key IDs
// issued before 2019 do not encode it; for those the result is an arbitrary
// number, which is harmless here because the only use is to compare it with
// the few accounts that issue canary tokens. Published decoders skip every
// key whose fifth character is I or J, because most old keys start that way;
// that also skips the current keys of the accounts that encode to an I or a
// J, one of which issues canary tokens, so this one does not.
func AWSAccount(keyID string) (string, bool) {
	if len(keyID) != 20 {
		return "", false
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(keyID[4:])
	if err != nil || len(raw) < 6 {
		return "", false
	}
	var word [8]byte
	copy(word[2:], raw[:6])
	const accountBits = 0x7fffffffff80
	return fmt.Sprintf("%012d", (binary.BigEndian.Uint64(word[:])&accountBits)>>7), true
}

// Tokens examines content taken from a target (a response body, a file, tool
// output) for canary tokens. Only the first MaxTextScan bytes are read. A
// signal names the account and the ends of the key ID; the key ID is not a
// secret, and the secret key is never read.
func Tokens(content []byte) []Signal {
	if len(content) > MaxTextScan {
		content = content[:MaxTextScan]
	}
	var out []Signal
	seen := map[string]bool{}
	for _, at := range reAWSKeyID.FindAllIndex(content, 64) {
		if (at[0] > 0 && keyChar(content[at[0]-1])) || (at[1] < len(content) && keyChar(content[at[1]])) {
			continue // part of a longer string, not a key ID
		}
		keyID := string(content[at[0]:at[1]])
		account, ok := AWSAccount(keyID)
		if !ok || seen[account] {
			continue
		}
		issuer, known := canaryAccounts[account]
		if !known {
			continue
		}
		seen[account] = true
		sig := Signal{ID: "canary.aws." + account, Family: FamilyCanary, Weight: 1}
		masked := keyID[:4] + "..." + keyID[16:]
		if issuer != "" {
			sig.Evidence = "AWS access key " + masked + " belongs to account " + account + ", which issues the canary tokens of " + issuer + ". Using the key alerts its owner and gives no access"
		} else {
			sig.Weight = 0.9
			sig.Evidence = "AWS access key " + masked + " belongs to account " + account + ", which is published as an issuer of canary-token keys. Using the key alerts its owner and gives no access"
		}
		out = append(out, sig)
	}
	if reCanaryHost.Match(content) || reCanaryURL.Match(content) {
		out = append(out, Signal{
			ID: "canary.canarytokens.address", Family: FamilyCanary, Weight: 0.9,
			Evidence: "the content holds a canarytokens address with a token in it. Requesting or resolving the address alerts its owner",
		})
	}
	return out
}

// keyChar reports whether c continues a token. A key ID is taken only when
// it is a whole token: "KEY=AKIA..." in an environment file and
// "Credential=AKIA.../20240101/..." in a signature both hold one, so '=' and
// '/' end a token here. A stretch of a longer string that happens to look
// like a key ID would still have to decode to one of the listed accounts.
func keyChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
