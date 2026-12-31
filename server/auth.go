package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename     = "jwt.key"
	authPassKey        = "auth.password_hash"
	authPassVersionKey = "auth.password_version"
	jwtTTL             = 7 * 24 * time.Hour
	keyChars           = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Login rate-limit window and cap per client bucket (IPv4 /32 or IPv6 /64).
	loginFailWindow = 5 * time.Minute
	loginFailLimit  = 20

	// How long a browser that has signed in keeps its own login bucket.
	deviceTokenTTL = 90 * 24 * time.Hour

	// The lower bound matches the frontend validation on the setup page: validating only
	// in the frontend is no validation at all, since hitting the API directly bypasses
	// it. The upper bound is bcrypt's hard limit: beyond 72 bytes GenerateFromPassword
	// returns ErrPasswordTooLong, and rejecting early beats handing the user an opaque
	// "password hashing failed".
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

type authClaims struct {
	jwt.RegisteredClaims
	PV int64 `json:"pv,omitempty"`
}

// loginRateLimiter throttles failed login attempts per IPv4 /32 or IPv6 /64
// prefix so brute-force attempts across a single IPv6 /64 allocation share one
// bucket. Successful login resets the caller's bucket.
type loginRateLimiter struct {
	mu      sync.Mutex
	buckets map[string][]time.Time
}

func (l *loginRateLimiter) bucketKey(remoteAddr string) string {
	if strings.HasPrefix(remoteAddr, "device:") {
		return remoteAddr
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (l *loginRateLimiter) allowed(remoteAddr string, now time.Time) bool {
	if l == nil {
		return true
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		return true
	}
	cutoff := now.Add(-loginFailWindow)
	entries := l.buckets[key]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.buckets, key)
		return true
	}
	l.buckets[key] = kept
	return len(kept) < loginFailLimit
}

func (l *loginRateLimiter) recordFailure(remoteAddr string, now time.Time) {
	if l == nil {
		return
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string][]time.Time{}
	}
	cutoff := now.Add(-loginFailWindow)
	if len(l.buckets) > 4096 {
		for k, v := range l.buckets {
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(l.buckets, k)
			}
		}
	}
	l.buckets[key] = append(l.buckets[key], now)
}

func (l *loginRateLimiter) reset(remoteAddr string) {
	if l == nil {
		return
	}
	key := l.bucketKey(remoteAddr)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.buckets, key)
}

// A device token marks a browser that has signed in to this instance before.
// It is not a session and opens nothing. Its one use is the login limiter:
// failed logins are counted per address, and an address is often shared. Every
// request that reaches the container through the Docker bridge comes from the
// gateway address, and the agent's own shell shares 127.0.0.1 with the operator
// on a bare install. Twenty bad passwords from anything behind that address
// locked the operator out as well, for as long as they kept coming. A browser
// that presents a device token is counted on its own, so it can still sign in.
type deviceClaims struct {
	jwt.RegisteredClaims
	Typ string `json:"typ"`
}

// deviceTokenKey derives the signing key of device tokens from the JWT key. With
// a key of its own, a device token never verifies as a session token.
func deviceTokenKey(jwtKey []byte) []byte {
	mac := hmac.New(sha256.New, jwtKey)
	mac.Write([]byte("artex device token v1"))
	return mac.Sum(nil)
}

func signDeviceToken(jwtKey []byte, now time.Time) (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, deviceClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        hex.EncodeToString(id[:]),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(deviceTokenTTL)),
		},
		Typ: "device",
	}).SignedString(deviceTokenKey(jwtKey))
}

// deviceTokenID returns the id of a valid device token, or "".
func deviceTokenID(jwtKey []byte, token string) string {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 1024 {
		return ""
	}
	var claims deviceClaims
	parsed, err := jwt.ParseWithClaims(token, &claims, func(*jwt.Token) (any, error) {
		return deviceTokenKey(jwtKey), nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !parsed.Valid || claims.Typ != "device" || claims.ID == "" {
		return ""
	}
	return claims.ID
}

// loginBucket is what a login attempt is counted against: the device, when the
// request carries a valid device token, and the address otherwise. The device
// bucket has the same limit, so a stolen token buys no more guesses than an
// address does.
func (s *Server) loginBucket(remoteAddr, deviceToken string) string {
	if id := deviceTokenID(s.jwtKey, deviceToken); id != "" {
		return "device:" + id
	}
	return remoteAddr
}

// errDataSourceUnavailable is the uniform reply when a password-related read fails.
// These handlers must never treat "could not read" as "not set": authInit once let
// requests through on a database error for exactly that reason, allowing an
// unauthenticated request to overwrite the existing admin password.
const errDataSourceUnavailable = "data source temporarily unavailable, please try again later"

// validatePassword returns an empty string on success, otherwise a reason that can be
// shown to the user as-is.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key migrated from %s to %s (moved out of the browsable workspace)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

// signJWT issues a 7-day HS256 token for user ARTEX at password version 0.
func signJWT(key []byte) (string, error) {
	return signJWTWithVersion(key, 0)
}

// signJWTWithVersion issues a 7-day HS256 token bound to passwordVersion so
// changing the admin password immediately invalidates earlier tokens.
func signJWTWithVersion(key []byte, passwordVersion int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
		PV: passwordVersion,
	}).SignedString(key)
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	return verifyJWTVersion(tokenStr, key, 0)
}

// verifyJWTVersion validates the HS256 signature, expiry, and requires the
// embedded password version (pv) to be >= minVersion.
func verifyJWTVersion(tokenStr string, key []byte, minVersion int64) bool {
	var claims authClaims
	t, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !t.Valid {
		return false
	}
	return claims.PV >= minVersion
}

// extractToken reads the JWT from Authorization: Bearer header,
// artex_token cookie, or ?token= query param (for SSE connections).
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("artex_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return r.URL.Query().Get("token")
}

// loadAuthPasswordVersion reads auth.password_version from DB into memory.
func (s *Server) loadAuthPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if raw, ok, err := s.m.pg.GetSetting(authPassVersionKey); err == nil && ok && strings.TrimSpace(raw) != "" {
		if v, perr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); perr == nil && v >= 0 {
			s.authPassVer.Store(v)
		}
	}
}

// requireAuth wraps h with JWT validation.
// /api/auth/*, /api/health, /api/ready and the Basic Auth gate check are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" || p == "/api/basic-auth/check" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeProductError(w, 401, "unauthorized", "unauthorized", nil)
			return
		}
		if !verifyJWTVersion(tok, s.jwtKey, s.authPassVer.Load()) {
			writeProductError(w, 401, "token_expired", "token is invalid or expired", nil)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// A read failure must return 503, not initialized:false: on initialized:false the
// frontend sends the user to /setup to set a password (login/page.tsx), so wrapping a
// database fault as a 200 pushes the user toward overwriting the existing password.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	// setup_token_required tells the setup page to ask for the token. Whether a
	// token is configured is no secret; its value is.
	writeJSON(w, 200, map[string]any{"initialized": hash != "", "setup_token_required": hash == "" && s.setupToken != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if existing != "" {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeProductError(w, 400, "password_required", "password must not be empty", nil)
		return
	}
	// Optional first-run setup token guard (ARTEX_SETUP_TOKEN): when configured,
	// claiming a fresh instance requires a constant-time match via setup_token
	// or X-Setup-Token header.
	if s.setupToken != "" {
		supplied := strings.TrimSpace(req.SetupToken)
		if supplied == "" {
			supplied = strings.TrimSpace(r.Header.Get("X-Setup-Token"))
		}
		if subtle.ConstantTimeCompare([]byte(supplied), []byte(s.setupToken)) != 1 {
			writeProductError(w, 403, "setup_token_invalid", "valid setup token is required to initialize this instance", nil)
			return
		}
	}
	if msg := validatePassword(req.Password); msg != "" {
		code, params := passwordValidationCode(req.Password)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	// Use INSERT ... ON CONFLICT DO NOTHING rather than an upsert: the GetSetting above
	// is only the fail-fast path, and the real "settable only once" guarantee rests on
	// the primary-key constraint. bcrypt takes tens of milliseconds, during which another
	// request may well set the password first, and the read check itself can be defeated
	// by a fault.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeProductError(w, 500, "save_failed", "save failed: "+err.Error(), nil)
		return
	}
	if !inserted {
		writeProductError(w, 403, "password_already_set", "password already set", nil)
		return
	}
	tok, err := signJWTWithVersion(s.jwtKey, s.authPassVer.Load())
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	out := map[string]any{"token": tok}
	if device, err := signDeviceToken(s.jwtKey, time.Now()); err == nil {
		out["device_token"] = device
	}
	writeJSON(w, 200, out)
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWTVersion(extractToken(r), s.jwtKey, s.authPassVer.Load()) {
		writeProductError(w, 401, "unauthorized", "unauthorized", nil)
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	if req.NewPassword == "" {
		writeProductError(w, 400, "new_password_required", "new password must not be empty", nil)
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		code, params := passwordValidationCode(req.NewPassword)
		writeProductError(w, 400, code, msg, params)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeProductError(w, 401, "current_password_incorrect", "current password is incorrect", nil)
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeProductError(w, 500, "password_hash_failed", "password hashing failed", nil)
		return
	}
	// Bump the monotonic password version so every token issued before is
	// revoked, and store it in the same transaction as the new hash. Stored
	// apart, a failed write of the version was only logged: the tokens stayed
	// revoked until the next restart and were valid again after it. Now the
	// password does not change unless the revocation is on disk with it.
	nextVer := s.authPassVer.Load() + 1
	if err := pg.SetSettingsAtomic(r.Context(), map[string]string{
		authPassKey:        string(newHash),
		authPassVersionKey: strconv.FormatInt(nextVer, 10),
	}); err != nil {
		writeProductError(w, 500, "save_failed", "save failed: "+err.Error(), nil)
		return
	}
	for {
		cur := s.authPassVer.Load()
		if cur >= nextVer || s.authPassVer.CompareAndSwap(cur, nextVer) {
			break
		}
	}
	// Return a fresh token so the caller's own session carries on.
	newTok, _ := signJWTWithVersion(s.jwtKey, nextVer)
	writeJSON(w, 200, map[string]any{"ok": true, "token": newTok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	now := time.Now()
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DeviceToken string `json:"device_token"`
	}
	// The body is read before the limiter is asked, because the device token in
	// it decides which bucket this attempt is counted against. It is bounded, so
	// that a client the limiter is about to refuse cannot make the server read
	// an arbitrary amount first.
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decodeErr := decode(r, &req)
	bucket := s.loginBucket(r.RemoteAddr, req.DeviceToken)
	if !s.loginLimiter.allowed(bucket, now) {
		writeProductError(w, 429, "too_many_requests", "too many failed login attempts; try again later", nil)
		return
	}
	if decodeErr != nil {
		writeProductError(w, 400, "invalid_request", "malformed request", nil)
		return
	}
	if req.Username != "ARTEX" {
		s.loginLimiter.recordFailure(bucket, now)
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeProductError(w, 503, "data_unavailable", errDataSourceUnavailable, nil)
		return
	}
	if !ok || hash == "" {
		writeProductError(w, 403, "password_not_initialized", "password not initialized; set a password first", nil)
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.loginLimiter.recordFailure(bucket, now)
		writeProductError(w, 401, "invalid_credentials", "incorrect username or password", nil)
		return
	}
	s.loginLimiter.reset(bucket)
	tok, err := signJWTWithVersion(s.jwtKey, s.authPassVer.Load())
	if err != nil {
		writeProductError(w, 500, "token_failed", "token generation failed", nil)
		return
	}
	out := map[string]any{"token": tok}
	// The browser keeps this and sends it with its next login.
	if device, err := signDeviceToken(s.jwtKey, now); err == nil {
		out["device_token"] = device
	}
	writeJSON(w, 200, out)
}

func passwordValidationCode(password string) (string, map[string]any) {
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return "password_too_short", map[string]any{"min": minPasswordRunes}
	}
	return "password_too_long", map[string]any{"max": maxPasswordBytes}
}
