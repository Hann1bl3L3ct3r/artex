package agent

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

	actool "github.com/Autumn-27/norma/tool"
)

func callWithRun(t *testing.T, tool actool.CoreTool, info RunInfo, input any) (map[string]any, string) {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(WithRunInfo(context.Background(), info), raw, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	text := res.Flatten()
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return out, text
}

func testJWT(t *testing.T, alg, secret string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"7","role":"user","exp":1900000000}`))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(header + "." + claims))
	return header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// helperDirs gives a run a working directory, a word list directory and a
// directory outside both.
func helperDirs(t *testing.T) (info RunInfo, lists, outside string) {
	t.Helper()
	base := t.TempDir()
	// The tools compare real paths; on some systems the temporary directory
	// is itself reached through a link.
	if real, err := filepath.EvalSymlinks(base); err == nil {
		base = real
	}
	work := filepath.Join(base, "task", "work")
	lists = filepath.Join(base, "wordlists")
	outside = filepath.Join(base, "outside")
	for _, dir := range []string{work, lists, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prev := WordlistDir
	WordlistDir = lists
	t.Cleanup(func() { WordlistDir = prev })
	return RunInfo{WorkDir: work, TaskRoot: filepath.Join(base, "task")}, lists, outside
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestJWTTokenTool(t *testing.T) {
	info, lists, outside := helperDirs(t)
	ts := &ToolSet{}
	token := testJWT(t, "HS256", "winter-is-coming")

	out, text := callWithRun(t, ts.jwtToken(), info, map[string]any{"token": "Bearer " + token})
	if out["algorithm"] != "HS256" || out["signature_present"] != true || out["state"] != "valid by its times" {
		t.Fatalf("inspect: %s", text)
	}
	// A timestamp is shown as the number it is, not in exponent form.
	if !strings.Contains(text, "1900000000") {
		t.Errorf("the exp claim was rewritten: %s", text)
	}

	out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "forge", "set_claims": map[string]any{"role": "admin", "exp": 2000000000}})
	tokens, _ := out["tokens"].([]any)
	if len(tokens) != 5 {
		t.Fatalf("forge none: %s", text)
	}
	first := tokens[0].(map[string]any)["token"].(string)
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(first, ".")[1])
	if !strings.Contains(string(payload), `"role":"admin"`) || !strings.Contains(string(payload), `"exp":2000000000`) || !strings.HasSuffix(first, ".") {
		t.Errorf("forged payload = %s", payload)
	}

	// A secret without a mode means sign with it.
	out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "forge", "secret": "k"})
	if tokens, _ := out["tokens"].([]any); len(tokens) != 1 || !strings.Contains(text, "HS256 signed") {
		t.Errorf("forge hmac: %s", text)
	}

	// The secret is not a common one: without a list it is not found.
	out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "crack"})
	if out["found"] != false || out["source"] != "common secrets" {
		t.Errorf("crack without a list: %s", text)
	}
	mustWrite(t, filepath.Join(lists, "small.txt"), "alpha\nwinter-is-coming\nomega\n")
	out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "crack", "wordlist": "small.txt"})
	if out["found"] != true || out["secret"] != "winter-is-coming" {
		t.Errorf("crack with a list from the list directory: %s", text)
	}
	mustWrite(t, filepath.Join(info.WorkDir, "loot", "words.txt"), "winter-is-coming\n")
	out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "crack", "wordlist": "loot/words.txt", "seconds": 5})
	if out["found"] != true {
		t.Errorf("crack with a list from the working directory: %s", text)
	}

	// A list outside both directories is refused, however it is named.
	secret := filepath.Join(outside, "secret.txt")
	mustWrite(t, secret, "winter-is-coming\n")
	refused := []string{secret, "../../outside/secret.txt", "..", "loot/../../../outside/secret.txt"}
	if err := os.Symlink(secret, filepath.Join(info.WorkDir, "link.txt")); err == nil {
		refused = append(refused, "./link.txt")
	}
	if err := os.Symlink(secret, filepath.Join(lists, "link.txt")); err == nil {
		refused = append(refused, "link.txt")
	}
	for _, name := range refused {
		out, text = callWithRun(t, ts.jwtToken(), info, map[string]any{"token": token, "action": "crack", "wordlist": name})
		if out["found"] == true || strings.Contains(text, "winter-is-coming") {
			t.Errorf("wordlist %q was read: %s", name, text)
		}
	}

	for name, args := range map[string]map[string]any{
		"not a token":    {"token": "hello"},
		"unknown action": {"token": token, "action": "verify"},
		"hmac no secret": {"token": token, "action": "forge", "mode": "hmac"},
		"crack rs256":    {"token": testJWT(t, "RS256", "x"), "action": "crack"},
		"missing list":   {"token": token, "action": "crack", "wordlist": "nope.txt"},
	} {
		if out, text := callWithRun(t, ts.jwtToken(), info, args); out != nil && (out["tokens"] != nil || out["found"] != nil || out["algorithm"] != nil) {
			t.Errorf("%s was accepted: %s", name, text)
		}
	}
}

func TestHashIdentifyTool(t *testing.T) {
	info, lists, _ := helperDirs(t)
	ts := &ToolSet{}
	const ntlm = "8846F7EAEE8FB117AD06BDD830B7586C" // "password"

	out, text := callWithRun(t, ts.hashIdentify(), info, map[string]any{"hash": ntlm})
	if !strings.Contains(text, `"NTLM"`) || !strings.Contains(text, `"MD5"`) || out["wordlist_test"] != nil {
		t.Errorf("identify: %s", text)
	}
	mustWrite(t, filepath.Join(lists, "top.txt"), "123456\npassword\n")
	out, text = callWithRun(t, ts.hashIdentify(), info, map[string]any{"hash": ntlm, "wordlist": "top.txt"})
	test, _ := out["wordlist_test"].(map[string]any)
	if test["found"] != true || test["word"] != "password" || test["format"] != "NTLM" {
		t.Errorf("test against a list: %s", text)
	}
	out, text = callWithRun(t, ts.hashIdentify(), info, map[string]any{"hash": "$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "wordlist": "top.txt"})
	test, _ = out["wordlist_test"].(map[string]any)
	if !strings.Contains(text, "bcrypt") || test["found"] != false || test["note"] == nil {
		t.Errorf("a slow format: %s", text)
	}
	out, text = callWithRun(t, ts.hashIdentify(), info, map[string]any{"hash": "hello world"})
	if list, _ := out["candidates"].([]any); len(list) != 0 || out["note"] == nil {
		t.Errorf("not a hash: %s", text)
	}
	if _, text := callWithRun(t, ts.hashIdentify(), info, map[string]any{"hash": "  "}); !strings.Contains(text, "hash is required") {
		t.Errorf("empty hash: %s", text)
	}
}

func TestEncodePayloadTool(t *testing.T) {
	ts := &ToolSet{}
	out, text := callWithRun(t, ts.encodePayload(), RunInfo{}, map[string]any{"text": "<svg onload=alert(1)>", "steps": []string{"url", "url"}})
	if out["text"] != "%253Csvg%2Bonload%253Dalert%25281%2529%253E" {
		t.Errorf("double encoding: %s", text)
	}
	if _, text := callWithRun(t, ts.encodePayload(), RunInfo{}, map[string]any{"text": "x", "steps": []string{"rot47"}}); !strings.Contains(text, "unknown step") || !strings.Contains(text, "base64url_decode") {
		t.Errorf("unknown step: %s", text)
	}
	for _, step := range []string{"url_all", "html_decimal", "unicode", "js_hex", "sha256"} {
		if !strings.Contains(EncodePayloadDescription, step) {
			t.Errorf("the description does not name %s", step)
		}
	}
}

func TestSecretScanTool(t *testing.T) {
	info, _, outside := helperDirs(t)
	ts := &ToolSet{}
	mustWrite(t, filepath.Join(info.WorkDir, "dump", ".env"), "DB_PASSWORD=Sup3r-S3cret-Value\n")
	mustWrite(t, filepath.Join(info.WorkDir, "dump", "aws", "credentials"), "aws_access_key_id = "+testCanaryKeyID+"\n")
	mustWrite(t, filepath.Join(outside, "server.env"), "DB_PASSWORD=TheServersOwnSecret1\n")

	out, text := callWithRun(t, ts.secretScan(), info, map[string]any{})
	hits, _ := out["hits"].([]any)
	if len(hits) != 2 || out["files_read"] != float64(2) {
		t.Fatalf("scan of the working directory: %s", text)
	}
	if strings.Contains(text, "S3cret-Value") {
		t.Errorf("the value is shown: %s", text)
	}
	if warning, _ := out["canary_warning"].(string); !strings.Contains(warning, "1 hit(s) are canary tokens") {
		t.Errorf("canary warning = %q", warning)
	}
	out, text = callWithRun(t, ts.secretScan(), info, map[string]any{"path": "dump/.env"})
	if hits, _ := out["hits"].([]any); len(hits) != 1 || out["canary_warning"] != nil {
		t.Errorf("scan of one file: %s", text)
	}

	refused := []string{outside, "../../outside", filepath.Join(outside, "server.env"), "/etc"}
	if err := os.Symlink(outside, filepath.Join(info.WorkDir, "out")); err == nil {
		refused = append(refused, "out", "out/server.env")
	}
	for _, path := range refused {
		out, text = callWithRun(t, ts.secretScan(), info, map[string]any{"path": path})
		if out["hits"] != nil || strings.Contains(text, "TheS") {
			t.Errorf("path %q was scanned: %s", path, text)
		}
	}
	if _, text := callWithRun(t, ts.secretScan(), RunInfo{}, map[string]any{}); !strings.Contains(text, "no working directory") {
		t.Errorf("a run without a working directory: %s", text)
	}
}

func TestHelperToolsAreInTheDefaultSets(t *testing.T) {
	ts := &ToolSet{}
	for _, name := range []string{"jwt_token", "hash_identify", "encode_payload", "secret_scan"} {
		if !strings.Contains(" "+toolNames(ts.WorkerTools())+" ", " "+name+" ") {
			t.Errorf("the worker does not have %s", name)
		}
		if !strings.Contains(" "+toolNames(ts.MainAgentTools())+" ", " "+name+" ") {
			t.Errorf("the main agent does not have %s", name)
		}
	}
}
