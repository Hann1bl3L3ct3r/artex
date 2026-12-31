package offline

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Autumn-27/artex/decoy"
)

// SecretHit is one secret found in a file. The value is shown masked: enough
// to recognise it in the file, not enough to use it.
type SecretHit struct {
	File    string `json:"file"` // relative to the scanned root, with forward slashes
	Line    int    `json:"line"`
	Kind    string `json:"kind"`
	Preview string `json:"preview"`
	// Canary is set when the value is a known canary token: a credential
	// planted to raise an alarm when it is used.
	Canary string `json:"canary,omitempty"`
}

// SecretScan is the outcome of scanning a directory.
type SecretScan struct {
	Files     int         `json:"files_read"`
	Skipped   int         `json:"files_skipped"` // too large, binary, a link, or unreadable
	Truncated bool        `json:"truncated"`     // a limit ended the scan early
	Hits      []SecretHit `json:"hits"`
}

// Limits of one scan.
const (
	ScanMaxFiles    = 3000
	ScanMaxFileSize = 2 << 20
	ScanMaxHits     = 300
	scanMaxLine     = 16 << 10
)

type secretRule struct {
	kind string
	re   *regexp.Regexp
	// group is the submatch that holds the secret; 0 is the whole match.
	group int
}

var secretRules = []secretRule{
	{"private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`), 0},
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 0},
	{"aws_secret_access_key", regexp.MustCompile(`(?i)aws.{0,20}secret.{0,20}?[=:]\s*["']?([A-Za-z0-9/+]{40})\b`), 1},
	{"github_token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`), 0},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), 0},
	{"slack_token", regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{10,}`), 0},
	{"slack_webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}`), 0},
	{"stripe_key", regexp.MustCompile(`\b(?:sk|rk)_live_[A-Za-z0-9]{16,}|\bwhsec_[A-Za-z0-9]{16,}`), 0},
	{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), 0},
	{"sendgrid_key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`), 0},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), 0},
	{"azure_storage_key", regexp.MustCompile(`(?i)AccountKey=([A-Za-z0-9/+]{60,}={0,2})`), 1},
	{"llm_api_key", regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}`), 0},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), 0},
	{"url_with_password", regexp.MustCompile(`\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@"']{1,64}:([^/\s:@"']{3,})@[A-Za-z0-9.\-\[\]:]+`), 1},
	{"assigned_secret", regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|connection[_-]?string)\w{0,24}["']?\s*[:=]\s*["']?([^\s"'#;,<>]{8,})`), 1},
}

// placeholders are values an assignment holds in documentation and templates.
var rePlaceholder = regexp.MustCompile(`(?i)^(?:[x*.]{6,}|<[^>]*>?|\$\{[^}]*\}?|\{\{.*|%[a-z_]+%|changeme|change_me|your[_-].*|example.*|placeholder.*|redacted.*|null|none|true|false|undefined|process\.env\..*|os\.environ.*|getenv.*|env\(.*|secrets?\..*)$`)

// skipDirs are directories whose content is not what a target handed over.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "__pycache__": true, ".venv": true, "venv": true, ".tox": true}

func maskSecret(s string) string {
	if len(s) <= 12 {
		if len(s) <= 4 {
			return "****"
		}
		return s[:2] + "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// scanLine returns the secrets of one line.
func scanLine(line []byte) []SecretHit {
	var hits []SecretHit
	covered := func(start, end int, spans [][2]int) bool {
		for _, s := range spans {
			if start < s[1] && end > s[0] {
				return true
			}
		}
		return false
	}
	var spans [][2]int
	for _, r := range secretRules {
		for _, m := range r.re.FindAllSubmatchIndex(line, 8) {
			start, end := m[2*r.group], m[2*r.group+1]
			if start < 0 || covered(start, end, spans) {
				continue // a more specific rule already took this text
			}
			value := string(line[start:end])
			if r.kind == "assigned_secret" && rePlaceholder.MatchString(value) {
				continue
			}
			spans = append(spans, [2]int{start, end})
			hits = append(hits, SecretHit{Kind: r.kind, Preview: maskSecret(value)})
		}
	}
	if len(hits) > 0 {
		for _, sig := range decoy.Tokens(line) {
			if sig.Family == decoy.FamilyCanary {
				for i := range hits {
					hits[i].Canary = sig.Evidence
				}
				break
			}
		}
	}
	return hits
}

// ScanSecrets reads the files under root and returns the secrets in them.
// root may be a file. Links are not followed, binary files and files larger
// than ScanMaxFileSize are skipped, and the scan ends at ScanMaxFiles files or
// ScanMaxHits hits. The caller decides that root may be read.
func ScanSecrets(root string) (SecretScan, error) {
	var scan SecretScan
	info, err := os.Lstat(root)
	if err != nil {
		return scan, errors.New("the path does not exist")
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return scan, errors.New("the path is a link")
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	errStop := errors.New("stop")
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			scan.Skipped++
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			scan.Skipped++
			return nil
		}
		if scan.Files >= ScanMaxFiles || len(scan.Hits) >= ScanMaxHits {
			scan.Truncated = true
			return errStop
		}
		rel, rerr := filepath.Rel(base, path)
		if rerr != nil {
			rel = d.Name()
		}
		if !scanFile(path, filepath.ToSlash(rel), &scan) {
			scan.Skipped++
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, errStop) {
		return scan, walkErr
	}
	if scan.Hits == nil {
		scan.Hits = []SecretHit{}
	}
	return scan, nil
}

// scanFile reads one file. It reports false when the file was skipped.
func scanFile(path, rel string, scan *SecretScan) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > ScanMaxFileSize {
		return false
	}
	r := bufio.NewReaderSize(io.LimitReader(f, ScanMaxFileSize), 64<<10)
	if head, _ := r.Peek(2048); bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	scan.Files++
	for n := 1; ; n++ {
		line, err := r.ReadSlice('\n')
		if len(line) > scanMaxLine {
			line = line[:scanMaxLine]
		}
		if err == bufio.ErrBufferFull {
			// The start of a very long line is scanned and the rest is read
			// past. The next read reuses the buffer, so the start is copied.
			line = append([]byte(nil), line...)
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
		}
		for _, hit := range scanLine(bytes.TrimRight(line, "\r\n")) {
			if len(scan.Hits) >= ScanMaxHits {
				scan.Truncated = true
				return true
			}
			hit.File, hit.Line = rel, n
			scan.Hits = append(scan.Hits, hit)
		}
		if err != nil {
			return true
		}
	}
}
