package verify

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
)

// markerPrimes holds the primes ${A} and ${B} are drawn from. The upper bound
// keeps every product below 2^31, so a target that evaluates the payload with
// 32-bit signed integers (Java expression languages, for one) still returns
// the value the verifier expects.
var markerPrimes = sievePrimes(10007, 46337)

func sievePrimes(low, high int) []int {
	composite := make([]bool, high+1)
	var out []int
	for n := 2; n <= high; n++ {
		if composite[n] {
			continue
		}
		if n >= low {
			out = append(out, n)
		}
		for m := n * n; m <= high; m += n {
			composite[m] = true
		}
	}
	return out
}

type randSource struct{ r io.Reader }

func (s randSource) read(buf []byte) {
	if s.r != nil {
		if _, err := io.ReadFull(s.r, buf); err == nil {
			return
		}
	}
	// crypto/rand does not fail on supported platforms; an injected reader
	// that runs dry falls back to it rather than producing predictable values.
	_, _ = crand.Read(buf)
}

// intn returns a uniform value in [0, n).
func (s randSource) intn(n int) int {
	if n <= 1 {
		return 0
	}
	limit := (1 << 32) - ((1 << 32) % uint64(n))
	var buf [4]byte
	for {
		s.read(buf[:])
		v := uint64(binary.BigEndian.Uint32(buf[:]))
		if v < limit {
			return int(v % uint64(n))
		}
	}
}

// primes returns two different marker primes.
func (s randSource) primes() (a, b int) {
	a = markerPrimes[s.intn(len(markerPrimes))]
	for {
		b = markerPrimes[s.intn(len(markerPrimes))]
		if b != a {
			return a, b
		}
	}
}

// numbers returns two different six-digit integers.
func (s randSource) numbers() (n, m int) {
	n = 100000 + s.intn(900000)
	for {
		m = 100000 + s.intn(900000)
		if m != n {
			return n, m
		}
	}
}

const nonceAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// nonce returns length lowercase alphanumerics, starting with a letter so the
// value is also a valid DNS label and identifier.
func (s randSource) nonce(length int) string {
	var b strings.Builder
	b.WriteByte(nonceAlphabet[s.intn(26)])
	for b.Len() < length {
		b.WriteByte(nonceAlphabet[s.intn(len(nonceAlphabet))])
	}
	return b.String()
}

// hexToken returns nbytes random bytes as lowercase hex, for a control value
// that must have the shape of a hash.
func (s randSource) hexToken(nbytes int) string {
	buf := make([]byte, nbytes)
	s.read(buf)
	return hex.EncodeToString(buf)
}

// shuffled returns the values in random order.
func (s randSource) shuffled(values []int) []int {
	out := append([]int(nil), values...)
	for i := len(out) - 1; i > 0; i-- {
		j := s.intn(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// render fills the placeholders of a template. Every value is made of
// characters that need no escaping in a URL, JSON or XML context, so the
// encoding the agent chose for the rest of the template is preserved.
func render(template string, values map[string]string) string {
	if len(values) == 0 {
		return template
	}
	pairs := make([]string, 0, len(values)*2)
	for placeholder, value := range values {
		pairs = append(pairs, placeholder, value)
	}
	return strings.NewReplacer(pairs...).Replace(template)
}

func itoa(n int) string { return strconv.Itoa(n) }
