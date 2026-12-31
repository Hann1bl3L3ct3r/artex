package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// A device token names a browser for the login limiter and nothing else.
func TestADeviceTokenIsNotASession(t *testing.T) {
	key := []byte("test-signing-key-32-characters!!")
	device, err := signDeviceToken(key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if deviceTokenID(key, device) == "" {
		t.Fatal("a fresh device token does not verify")
	}
	if verifyJWT(device, key) || verifyJWTVersion(device, key, 0) {
		t.Fatal("a device token verifies as a session token")
	}
	session, err := signJWTWithVersion(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if deviceTokenID(key, session) != "" {
		t.Fatal("a session token verifies as a device token")
	}
	if deviceTokenID([]byte("another-signing-key-32-characters"), device) != "" {
		t.Fatal("a device token verifies under another key")
	}
	expired, err := signDeviceToken(key, time.Now().Add(-deviceTokenTTL-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if deviceTokenID(key, expired) != "" {
		t.Fatal("an expired device token verifies")
	}
	for _, junk := range []string{"", "x", strings.Repeat("a", 2000), device + "x"} {
		if deviceTokenID(key, junk) != "" {
			t.Errorf("%.20q verifies", junk)
		}
	}
}

// Failed logins from an address shared with the operator do not lock out a
// browser that has signed in before, and a device has the same limit itself.
func TestAKnownBrowserIsCountedApartFromItsAddress(t *testing.T) {
	s := &Server{jwtKey: []byte("test-signing-key-32-characters!!")}
	now := time.Now()
	const addr = "172.17.0.1:50122" // the bridge gateway: every client outside the container
	device, err := signDeviceToken(s.jwtKey, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loginFailLimit; i++ {
		s.loginLimiter.recordFailure(s.loginBucket(addr, ""), now)
	}
	if s.loginLimiter.allowed(s.loginBucket(addr, ""), now) {
		t.Fatal("the address is not throttled")
	}
	if !s.loginLimiter.allowed(s.loginBucket(addr, device), now) {
		t.Fatal("a browser that signed in before is locked out with its address")
	}
	// A token that does not verify gets no bucket of its own.
	forged, _ := signDeviceToken([]byte("another-signing-key-32-characters"), now)
	if s.loginLimiter.allowed(s.loginBucket(addr, forged), now) {
		t.Fatal("a forged device token left the throttled address")
	}
	for i := 0; i < loginFailLimit; i++ {
		s.loginLimiter.recordFailure(s.loginBucket(addr, device), now)
	}
	if s.loginLimiter.allowed(s.loginBucket(addr, device), now) {
		t.Fatal("a device token buys unlimited guesses")
	}
}

// The whole path against a database: a login hands out a device token, and
// with it the operator signs in while the address is throttled.
func TestLoginWithADeviceTokenWhileTheAddressIsThrottled(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()
	for _, key := range []string{basicAuthKey, authPassKey} {
		old, exists, err := m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		defer func(key, old string, exists bool) {
			if exists {
				_ = m.pg.SetSetting(key, old)
			} else {
				_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", key)
			}
		}(key, old, exists)
	}
	if err := m.pg.SetSetting(basicAuthKey, `{"enabled":false}`); err != nil {
		t.Fatal(err)
	}
	const password = "lab-only-password-7"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(authPassKey, string(hash)); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("test-only-signing-key-32-characters")}
	if err := s.basicAuth.load(m.pg); err != nil {
		t.Fatal(err)
	}
	login := func(pass, device string) (int, map[string]any) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": "ARTEX", "password": pass, "device_token": device})
		r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(string(body)))
		r.RemoteAddr = "172.17.0.1:50122"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	code, out := login(password, "")
	device, _ := out["device_token"].(string)
	if code != 200 || device == "" || out["token"] == "" {
		t.Fatalf("first login: %d %v", code, out)
	}
	for i := 0; i < loginFailLimit; i++ {
		if code, _ := login("wrong-"+password, ""); code != 401 {
			t.Fatalf("bad password %d: %d", i, code)
		}
	}
	if code, _ := login(password, ""); code != 429 {
		t.Fatalf("the address is not throttled: %d", code)
	}
	if code, out := login(password, device); code != 200 || out["token"] == "" {
		t.Fatalf("the known browser cannot sign in while its address is throttled: %d %v", code, out)
	}

	// The setup page is told when a setup token is needed, and only before a password exists.
	status := func() map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/auth/status", nil))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	s.setupToken = "lab-setup-token"
	if out := status(); out["initialized"] != true || out["setup_token_required"] != false {
		t.Fatalf("status with a password set: %v", out)
	}
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", authPassKey); err != nil {
		t.Fatal(err)
	}
	if out := status(); out["initialized"] != false || out["setup_token_required"] != true {
		t.Fatalf("status of a fresh instance with a setup token: %v", out)
	}
	s.setupToken = ""
	if out := status(); out["setup_token_required"] != false {
		t.Fatalf("status of a fresh instance without one: %v", out)
	}
}
