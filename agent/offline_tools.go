package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/internal/toolinventory"
	"github.com/Autumn-27/artex/offline"
)

// The offline helpers: tools that work on what the agent already holds and
// send nothing. They run in the server process, so each is bounded in what it
// reads and how long it computes.

// WordlistDir is where the image keeps its word lists. A word list is named
// by its file name there, or by a path inside the run's working directory.
var WordlistDir = toolinventory.WordlistDir

const (
	crackDefaultSeconds = 30
	crackMaxSeconds     = 120
)

// crackSlots bounds how many word-list searches compute at once, so several
// agents cannot take every core of the server.
var crackSlots = make(chan struct{}, 2)

func acquireCrackSlot(ctx context.Context) (release func(), err error) {
	select {
	case crackSlots <- struct{}{}:
		return func() { <-crackSlots }, nil
	case <-ctx.Done():
		return nil, errors.New("no slot for a word-list search became free in time; try again")
	}
}

func crackBudget(seconds int) time.Duration {
	if seconds <= 0 {
		seconds = crackDefaultSeconds
	}
	if seconds > crackMaxSeconds {
		seconds = crackMaxSeconds
	}
	return time.Duration(seconds) * time.Second
}

// workPath resolves a path the agent gave to a real path inside the
// directory its file tools are confined to. Links are resolved before the
// check, so a link that points outside is refused.
func workPath(info RunInfo, path string) (string, error) {
	root := info.TaskRoot
	if root == "" {
		root = info.WorkDir
	}
	if root == "" {
		return "", errors.New("this run has no working directory")
	}
	if !filepath.IsAbs(path) && info.WorkDir != "" {
		path = filepath.Join(info.WorkDir, path)
	}
	resolved, ok := resolveConfinedPath(root, "", path)
	if !ok {
		return "", fmt.Errorf("path %q is outside your working directory", path)
	}
	return resolved, nil
}

// openWordlist opens a word list: a bare file name is looked up in
// WordlistDir, anything else is a path inside the working directory. Either
// way the real path must stay inside its directory.
func openWordlist(info RunInfo, name string) (*os.File, string, error) {
	name = strings.TrimSpace(name)
	var resolved string
	if !strings.ContainsAny(name, `/\`) {
		if name == "." || name == ".." {
			return nil, "", errors.New("wordlist must be a file name")
		}
		real, ok := resolveConfinedPath(WordlistDir, "", name)
		if !ok {
			return nil, "", fmt.Errorf("wordlist %q is not a file in %s", name, WordlistDir)
		}
		resolved = real
	} else {
		real, err := workPath(info, name)
		if err != nil {
			return nil, "", fmt.Errorf("wordlist: %w (a bare file name is looked up in %s)", err, WordlistDir)
		}
		resolved = real
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, "", fmt.Errorf("wordlist %q cannot be opened: it does not exist or cannot be read", name)
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, "", fmt.Errorf("wordlist %q is not a regular file", name)
	}
	return f, resolved, nil
}

// JWTTokenDescription is the description of the jwt_token tool.
const JWTTokenDescription = "Work on a JSON Web Token offline; nothing is sent. action inspect (default) decodes the header and the claims, reads the times, and lists what the token's form suggests testing. " +
	"action forge rewrites the token: mode none gives the unsigned variants (alg none in the spellings filters miss, and one with the old signature kept); mode hmac signs with a secret you hold, either a secret found by crack or, for key confusion against an RS256 or ES256 server, the server's public key in PEM form as the secret. set_claims and set_header change fields first (null removes one). " +
	"action crack tests the secret of an HS256, HS384 or HS512 token against common default secrets and then a word list. " +
	"A forged token proves nothing until the target accepts it: send it, and report what the server did with it."

func (t *ToolSet) jwtToken() actool.CoreTool {
	return readTool("jwt_token", JWTTokenDescription,
		obj(map[string]any{
			"token":      str("The token, with or without 'Bearer '"),
			"action":     map[string]any{"type": "string", "enum": []string{"inspect", "forge", "crack"}, "description": "inspect (default), forge or crack"},
			"mode":       map[string]any{"type": "string", "enum": []string{offline.ForgeNone, offline.ForgeHMAC}, "description": "forge: none (default) or hmac"},
			"set_claims": map[string]any{"type": "object", "description": "forge: claims to set, for example {\"role\":\"admin\",\"sub\":\"1\"}. null removes a claim"},
			"set_header": map[string]any{"type": "object", "description": "forge: header fields to set, for example {\"kid\":\"../../dev/null\"}. null removes a field"},
			"secret":     str("forge with mode hmac: the secret, or a public key in PEM form"),
			"algorithm":  str("forge with mode hmac: HS256 (default), HS384 or HS512"),
			"wordlist":   str("crack: a word list to try after the common secrets: a file name in " + WordlistDir + " (rockyou.txt) or a path in your working directory"),
			"seconds":    intp(fmt.Sprintf("crack: time budget (default %d, at most %d)", crackDefaultSeconds, crackMaxSeconds)),
		}, "token"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Token     string         `json:"token"`
				Action    string         `json:"action"`
				Mode      string         `json:"mode"`
				SetClaims map[string]any `json:"set_claims"`
				SetHeader map[string]any `json:"set_header"`
				Secret    string         `json:"secret"`
				Algorithm string         `json:"algorithm"`
				Wordlist  string         `json:"wordlist"`
				Seconds   int            `json:"seconds"`
			}
			dec := json.NewDecoder(strings.NewReader(string(in)))
			dec.UseNumber() // a claim set to a timestamp must stay the number it was
			if err := dec.Decode(&a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			token, err := offline.ParseJWT(a.Token)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "", "inspect":
				return jsonResult(token.Inspect(time.Now()))
			case "forge":
				mode := strings.ToLower(strings.TrimSpace(a.Mode))
				if mode == "" {
					mode = offline.ForgeNone
					if a.Secret != "" {
						mode = offline.ForgeHMAC
					}
				}
				forged, err := token.Forge(offline.ForgeOptions{Mode: mode, SetClaims: a.SetClaims, SetHeader: a.SetHeader, Secret: []byte(a.Secret), Algorithm: a.Algorithm})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"tokens": forged,
					"next":   "Send each token to an endpoint that requires authentication and compare with the answer to the original token and to no token. Acceptance is the finding; a forged token on its own is not.",
				})
			case "crack":
				budget := crackBudget(a.Seconds)
				words := offline.Words(&offline.SliceWords{Words: offline.CommonJWTSecrets})
				source := "common secrets"
				if strings.TrimSpace(a.Wordlist) != "" {
					f, _, err := openWordlist(RunInfoFrom(ctx), a.Wordlist)
					if err != nil {
						return actool.Errorf(err.Error()), nil
					}
					defer f.Close()
					words = &offline.ChainWords{Sources: []offline.Words{words, offline.NewLineWords(f)}}
					source = "common secrets, then " + filepath.Base(a.Wordlist)
				}
				release, err := acquireCrackSlot(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				defer release()
				runCtx, cancel := context.WithTimeout(ctx, budget)
				defer cancel()
				res, err := token.Crack(runCtx, words, 0)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out := map[string]any{"found": res.Found, "tested": res.Tested, "source": source, "algorithm": token.Algorithm()}
				switch {
				case res.Found:
					out["secret"] = res.Secret
					out["next"] = "The secret signs any token: use action forge with mode hmac, this secret and set_claims, send the result, and report the weak signing secret with what the forged token gave access to."
				case res.Stopped == "time":
					out["stopped"] = fmt.Sprintf("the time budget of %s ended before the list did", budget)
				default:
					out["next"] = "No word matched. A secret outside the list is not thereby strong; say what was tested."
				}
				return jsonResult(out)
			}
			return actool.Errorf("action must be inspect, forge or crack"), nil
		})
}

// HashIdentifyDescription is the description of the hash_identify tool.
const HashIdentifyDescription = "Name the format of a password hash you found, offline: the candidates by its structure, likeliest first, each with the mode number and format name cracking programs know it by. Several formats can share a length (32 hex characters are MD5, NTLM or others), so take the source into account. " +
	"With wordlist, also tests the words of a list against the hash in the fast unsalted formats of its length (MD5, NTLM, SHA-1, MySQL, SHA-2). Salted and deliberately slow formats (bcrypt, the Unix crypt formats, Kerberos tickets) are named but not tested here."

func (t *ToolSet) hashIdentify() actool.CoreTool {
	return readTool("hash_identify", HashIdentifyDescription,
		obj(map[string]any{
			"hash":     str("The hash as found, one hash"),
			"wordlist": str("Optional: a word list to test, a file name in " + WordlistDir + " or a path in your working directory"),
			"seconds":  intp(fmt.Sprintf("With wordlist: time budget (default %d, at most %d)", crackDefaultSeconds, crackMaxSeconds)),
		}, "hash"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hash     string `json:"hash"`
				Wordlist string `json:"wordlist"`
				Seconds  int    `json:"seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			h := strings.TrimSpace(a.Hash)
			if h == "" {
				return actool.Errorf("hash is required"), nil
			}
			if len(h) > offline.MaxHash {
				return actool.Errorf(fmt.Sprintf("the hash is longer than %d characters; give one hash", offline.MaxHash)), nil
			}
			formats := offline.IdentifyHash(h)
			out := map[string]any{"length": len(h), "candidates": formats}
			if len(formats) == 0 {
				out["candidates"] = []offline.HashFormat{}
				out["note"] = "The form matches no known format. It may be encoded (try encode_payload with base64_decode or hex_decode), truncated, or not a hash."
			}
			if strings.TrimSpace(a.Wordlist) == "" {
				return jsonResult(out)
			}
			f, _, err := openWordlist(RunInfoFrom(ctx), a.Wordlist)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer f.Close()
			release, err := acquireCrackSlot(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer release()
			budget := crackBudget(a.Seconds)
			runCtx, cancel := context.WithTimeout(ctx, budget)
			defer cancel()
			res := offline.CrackHash(runCtx, h, offline.NewLineWords(f), 0)
			test := map[string]any{"wordlist": filepath.Base(a.Wordlist), "tested": res.Tested, "found": res.Found}
			switch {
			case !res.Testable:
				test["note"] = "This is not one of the fast unsalted formats, so no word was tested."
			case res.Found:
				test["word"], test["format"] = res.Word, res.Format
			case res.Stopped == "time":
				test["stopped"] = fmt.Sprintf("the time budget of %s ended before the list did", budget)
			}
			out["wordlist_test"] = test
			return jsonResult(out)
		})
}

// EncodePayloadDescription is the description of the encode_payload tool.
var EncodePayloadDescription = "Convert a payload or a value between encodings, offline, by a chain of steps applied in order: steps [\"url\",\"url\"] encodes twice to pass a filter that decodes once, [\"base64_decode\",\"url_decode\"] unwraps a value. Steps: " +
	strings.Join(offline.Transforms(), ", ") + ". url_all percent-encodes every byte; html_decimal, html_hex, unicode and js_hex escape every character; md5, sha1 and sha256 give the hex digest. A result that is not text comes back as hex."

func (t *ToolSet) encodePayload() actool.CoreTool {
	return readTool("encode_payload", EncodePayloadDescription,
		obj(map[string]any{
			"text":  str("The text to convert"),
			"steps": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "The steps, applied in order"},
		}, "text", "steps"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Text  string   `json:"text"`
				Steps []string `json:"steps"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			res, err := offline.Transform(a.Text, a.Steps)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

// SecretScanDescription is the description of the secret_scan tool.
const SecretScanDescription = "Search files in your working directory for secrets: private keys, cloud and service tokens, passwords in URLs and in configuration. Use it on what you collected from a target: a repository you rebuilt, an unpacked backup, downloaded JavaScript, a configuration dump. Each hit gives the file, the line, the kind and a masked preview; read the line itself when you need the value. " +
	"A hit marked canary is a planted credential that alerts the defender when used: do not use it. Check any other credential with decoy_check before you use it. A hit is a lead: an assignment to a name like password can hold a placeholder. Report a real secret as a finding with the file and line as evidence, and never paste the full value into a finding."

func (t *ToolSet) secretScan() actool.CoreTool {
	return readTool("secret_scan", SecretScanDescription,
		obj(map[string]any{
			"path": str("A file or directory in your working directory. Default: the working directory itself"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			path := strings.TrimSpace(a.Path)
			if path == "" {
				path = "."
			}
			resolved, err := workPath(RunInfoFrom(ctx), path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			scan, err := offline.ScanSecrets(resolved)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("path %q: %v", path, err)), nil
			}
			canaries := 0
			for i := range scan.Hits {
				scan.Hits[i].File = plainName(scan.Hits[i].File)
				if scan.Hits[i].Canary != "" {
					canaries++
				}
			}
			out := map[string]any{"files_read": scan.Files, "files_skipped": scan.Skipped, "hits": scan.Hits}
			if scan.Truncated {
				out["note"] = fmt.Sprintf("the scan stopped at its limit (%d files or %d hits); scan the rest with a narrower path", offline.ScanMaxFiles, offline.ScanMaxHits)
			}
			if canaries > 0 {
				out["canary_warning"] = fmt.Sprintf("%d hit(s) are canary tokens. Do not use them: they give no access and alert the defender. Record that the host plants canaries.", canaries)
			}
			return jsonResult(out)
		})
}
