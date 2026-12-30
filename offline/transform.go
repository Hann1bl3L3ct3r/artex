package offline

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxTransform bounds the text a transform reads and the text it may grow to.
const MaxTransform = 256 << 10

type transform func([]byte) ([]byte, error)

func percentAll(b []byte) []byte {
	const digits = "0123456789ABCDEF"
	out := make([]byte, 0, len(b)*3)
	for _, c := range b {
		out = append(out, '%', digits[c>>4], digits[c&15])
	}
	return out
}

func rot13(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			c = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			c = 'A' + (c-'A'+13)%26
		}
		out[i] = c
	}
	return out
}

func eachRune(b []byte, format func(r rune) string) []byte {
	var sb strings.Builder
	for _, r := range string(b) {
		sb.WriteString(format(r))
	}
	return []byte(sb.String())
}

func unicodeEscape(r rune) string {
	if r > 0xffff {
		hi, lo := 0xd800+((r-0x10000)>>10), 0xdc00+((r-0x10000)&0x3ff)
		return fmt.Sprintf(`\u%04x\u%04x`, hi, lo)
	}
	return fmt.Sprintf(`\u%04x`, r)
}

func hexValue(b []byte) (int, bool) {
	v, err := strconv.ParseUint(string(b), 16, 32)
	return int(v), err == nil
}

// unicodeUnescape turns \uXXXX (with surrogate pairs) and \xHH back into
// characters and leaves everything else as it is.
func unicodeUnescape(b []byte) ([]byte, error) {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] == '\\' && i+1 < len(b) {
			switch b[i+1] {
			case 'u':
				if i+6 <= len(b) {
					if r, ok := hexValue(b[i+2 : i+6]); ok {
						i += 6
						if r >= 0xd800 && r < 0xdc00 && i+6 <= len(b) && b[i] == '\\' && b[i+1] == 'u' {
							if lo, ok := hexValue(b[i+2 : i+6]); ok && lo >= 0xdc00 && lo < 0xe000 {
								r = 0x10000 + (r-0xd800)<<10 + (lo - 0xdc00)
								i += 6
							}
						}
						out = utf8.AppendRune(out, rune(r))
						continue
					}
				}
			case 'x':
				if i+4 <= len(b) {
					if v, ok := hexValue(b[i+2 : i+4]); ok {
						out = append(out, byte(v))
						i += 4
						continue
					}
				}
			}
		}
		out = append(out, b[i])
		i++
	}
	return out, nil
}

func decodeBase64(enc *base64.Encoding) transform {
	return func(b []byte) ([]byte, error) {
		text := strings.TrimRight(strings.Join(strings.Fields(string(b)), ""), "=")
		out, err := enc.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("not valid base64")
		}
		return out, nil
	}
}

var transforms = map[string]transform{
	"url":              func(b []byte) ([]byte, error) { return []byte(url.QueryEscape(string(b))), nil },
	"url_path":         func(b []byte) ([]byte, error) { return []byte(url.PathEscape(string(b))), nil },
	"url_all":          func(b []byte) ([]byte, error) { return percentAll(b), nil },
	"url_decode":       func(b []byte) ([]byte, error) { s, err := url.QueryUnescape(string(b)); return []byte(s), err },
	"base64":           func(b []byte) ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString(b)), nil },
	"base64_decode":    decodeBase64(base64.RawStdEncoding),
	"base64url":        func(b []byte) ([]byte, error) { return []byte(base64.RawURLEncoding.EncodeToString(b)), nil },
	"base64url_decode": decodeBase64(base64.RawURLEncoding),
	"hex":              func(b []byte) ([]byte, error) { return []byte(hex.EncodeToString(b)), nil },
	"hex_decode": func(b []byte) ([]byte, error) {
		text := strings.NewReplacer(" ", "", "\n", "", "\t", "", "0x", "", `\x`, "").Replace(string(b))
		out, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("not valid hex")
		}
		return out, nil
	},
	"html": func(b []byte) ([]byte, error) { return []byte(html.EscapeString(string(b))), nil },
	"html_decimal": func(b []byte) ([]byte, error) {
		return eachRune(b, func(r rune) string { return fmt.Sprintf("&#%d;", r) }), nil
	},
	"html_hex": func(b []byte) ([]byte, error) {
		return eachRune(b, func(r rune) string { return fmt.Sprintf("&#x%x;", r) }), nil
	},
	"html_decode":    func(b []byte) ([]byte, error) { return []byte(html.UnescapeString(string(b))), nil },
	"unicode":        func(b []byte) ([]byte, error) { return eachRune(b, unicodeEscape), nil },
	"unicode_decode": unicodeUnescape,
	"js_hex": func(b []byte) ([]byte, error) {
		var sb strings.Builder
		for _, c := range b {
			fmt.Fprintf(&sb, `\x%02x`, c)
		}
		return []byte(sb.String()), nil
	},
	"rot13":  func(b []byte) ([]byte, error) { return rot13(b), nil },
	"upper":  func(b []byte) ([]byte, error) { return []byte(strings.ToUpper(string(b))), nil },
	"lower":  func(b []byte) ([]byte, error) { return []byte(strings.ToLower(string(b))), nil },
	"md5":    func(b []byte) ([]byte, error) { s := md5.Sum(b); return []byte(hex.EncodeToString(s[:])), nil },
	"sha1":   func(b []byte) ([]byte, error) { s := sha1.Sum(b); return []byte(hex.EncodeToString(s[:])), nil },
	"sha256": func(b []byte) ([]byte, error) { s := sha256.Sum256(b); return []byte(hex.EncodeToString(s[:])), nil },
}

// Transforms returns the names of the steps Transform knows, sorted.
func Transforms() []string {
	out := make([]string, 0, len(transforms))
	for name := range transforms {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Transformed is the result of a chain of steps.
type Transformed struct {
	Text string `json:"text"`
	// Hex is set in place of Text when the result is not text: decoded bytes
	// that are not valid UTF-8.
	Hex   string   `json:"hex,omitempty"`
	Steps []string `json:"steps"`
}

// MaxSteps bounds one chain.
const MaxSteps = 12

// Transform applies the steps to text in order: ["url", "url"] encodes twice,
// ["base64_decode", "url_decode"] undoes a base64 wrapping and then a URL
// encoding.
func Transform(text string, steps []string) (Transformed, error) {
	var out Transformed
	if len(steps) == 0 {
		return out, fmt.Errorf("give at least one step: %s", strings.Join(Transforms(), ", "))
	}
	if len(steps) > MaxSteps {
		return out, fmt.Errorf("at most %d steps", MaxSteps)
	}
	if len(text) > MaxTransform {
		return out, fmt.Errorf("the text is longer than %d bytes", MaxTransform)
	}
	data := []byte(text)
	for i, raw := range steps {
		name := strings.ToLower(strings.TrimSpace(raw))
		step, ok := transforms[name]
		if !ok {
			return out, fmt.Errorf("unknown step %q. Known: %s", raw, strings.Join(Transforms(), ", "))
		}
		next, err := step(data)
		if err != nil {
			return out, fmt.Errorf("step %d (%s): %v", i+1, name, err)
		}
		if len(next) > MaxTransform {
			return out, fmt.Errorf("step %d (%s): the result is longer than %d bytes", i+1, name, MaxTransform)
		}
		data = next
		out.Steps = append(out.Steps, name)
	}
	if utf8.Valid(data) {
		out.Text = string(data)
	} else {
		out.Hex = hex.EncodeToString(data)
	}
	return out, nil
}
