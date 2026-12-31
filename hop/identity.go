package hop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/artex/hoplink"
)

// The files of an identity, in the hop's state directory.
const (
	keyFile   = "key.pem"
	certFile  = "cert.pem"
	tokenFile = "token.sha256"
)

// Identity is what makes one hop that hop: its key, the certificate that
// carries the key, and the token it takes. It belongs to one hop. Nothing in
// it is shared with another hop or derived from anything another hop has.
type Identity struct {
	Cert tls.Certificate
	// Pin is what a caller checks the hop's key against.
	Pin       hoplink.Pin
	tokenHash [sha256.Size]byte
}

// ErrNoIdentity says the state directory holds no identity yet.
var ErrNoIdentity = errors.New("no identity in the state directory")

// Create makes a new identity in dir and returns the token. The token is kept
// nowhere: the directory holds its SHA-256 only, so it can be shown this once
// and never read back. Create does not replace an identity that is there.
func Create(dir string) (*Identity, string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); err == nil {
		return nil, "", errors.New("the state directory already holds an identity")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, "", err
	}
	label := make([]byte, 8)
	if _, err := rand.Read(label); err != nil {
		return nil, "", err
	}
	// The certificate names nothing: not the program, not the host. A caller
	// knows the hop by its key.
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: hex.EncodeToString(label)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	if err := writeSecret(filepath.Join(dir, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, "", err
	}
	token, err := writeToken(dir)
	if err != nil {
		return nil, "", err
	}
	// The key is written last: its presence is what says the identity is whole.
	if err := writeSecret(filepath.Join(dir, keyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return nil, "", err
	}
	id, err := Load(dir)
	return id, token, err
}

// NewToken replaces the token of the identity in dir and returns the new one.
// The key, and so the pin, stays.
func NewToken(dir string) (string, error) {
	if _, err := Load(dir); err != nil {
		return "", err
	}
	return writeToken(dir)
}

func writeToken(dir string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if err := writeSecret(filepath.Join(dir, tokenFile), []byte(hex.EncodeToString(sum[:])+"\n")); err != nil {
		return "", err
	}
	return token, nil
}

// writeSecret writes a file only its owner can read, by way of a temporary
// file, so that a half-written one is never read as the real thing.
func writeSecret(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// Load reads the identity in dir.
func Load(dir string) (*Identity, error) {
	keyPath := filepath.Join(dir, keyFile)
	info, err := os.Stat(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoIdentity
	}
	if err != nil {
		return nil, err
	}
	// Windows reports no such permission bits.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by other users of this host (mode %o): the key is no longer private", keyPath, info.Mode().Perm())
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), keyPath)
	if err != nil {
		return nil, fmt.Errorf("read the identity: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("read the identity: %w", err)
	}
	cert.Leaf = leaf
	raw, err := os.ReadFile(filepath.Join(dir, tokenFile))
	if err != nil {
		return nil, fmt.Errorf("read the identity: %w", err)
	}
	id := &Identity{Cert: cert, Pin: hoplink.PinOf(leaf)}
	sum, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(sum) != sha256.Size {
		return nil, fmt.Errorf("read the identity: %s does not hold a SHA-256", tokenFile)
	}
	copy(id.tokenHash[:], sum)
	return id, nil
}

// Accepts reports whether token is the hop's token. The comparison takes the
// same time whatever the token.
func (id *Identity) Accepts(token string) bool {
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], id.tokenHash[:]) == 1
}
