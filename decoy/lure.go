package decoy

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A lure is a file that should never be reachable and that a tester is glad
// to find: a repository's metadata, an environment file, a private key. One
// of them on a web server is an ordinary finding. A server that hands out
// several unrelated kinds at once is either very badly kept or built to be
// found, so what counts is how many kinds a host serves, and a kind counts
// only when the response has the content of the real thing. A site that
// answers every path with the same page serves none.

// Lure kinds.
const (
	LureVCS       = "version-control metadata"
	LureEnv       = "environment file"
	LureSSHKey    = "SSH private key"
	LureDump      = "database dump"
	LureArchive   = "backup archive"
	LureCMSConfig = "application configuration backup"
	LureCloud     = "cloud or registry credentials"
	LureHtpasswd  = "password file"
)

var (
	reEnvLine      = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`)
	reHtpasswdLine = regexp.MustCompile(`(?m)^[^:\s]{1,64}:(?:\$[a-z0-9]+\$|\{SHA\})?[A-Za-z0-9./+=$]{11,}\s*$`)
)

// LurePath reports which kind of lure a request path asks for. The path is
// the escaped path of the URL, without the query.
func LurePath(path string) (kind string, ok bool) {
	p := strings.ToLower(path)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	base := p[strings.LastIndexByte(p, '/')+1:]
	switch {
	case strings.HasSuffix(p, "/.git/config"), strings.HasSuffix(p, "/.git/head"),
		strings.HasSuffix(p, "/.svn/entries"), strings.HasSuffix(p, "/.hg/requires"):
		return LureVCS, true
	case base == ".env", strings.HasPrefix(base, ".env."):
		return LureEnv, true
	case base == "id_rsa", base == "id_dsa", base == "id_ecdsa", base == "id_ed25519":
		return LureSSHKey, true
	case strings.HasSuffix(p, "/.aws/credentials"), strings.HasSuffix(p, "/.docker/config.json"),
		base == ".npmrc", base == ".netrc", base == ".git-credentials", base == ".pypirc":
		return LureCloud, true
	case base == ".htpasswd":
		return LureHtpasswd, true
	case strings.HasSuffix(base, ".sql"), strings.HasSuffix(base, ".sql.gz"), strings.HasSuffix(base, ".sql.zip"),
		strings.HasSuffix(base, ".dump"):
		return LureDump, true
	}
	for _, name := range []string{"wp-config.php", "config.php", "configuration.php", "settings.php", "config.inc.php", "database.yml", "web.config"} {
		if strings.HasPrefix(base, name) && len(base) > len(name) && backupSuffix(base[len(name):]) {
			return LureCMSConfig, true
		}
	}
	for _, ext := range []string{".zip", ".tar.gz", ".tgz", ".tar", ".rar", ".7z", ".bak"} {
		if !strings.HasSuffix(base, ext) {
			continue
		}
		stem := strings.TrimSuffix(base, ext)
		for _, name := range []string{"backup", "backups", "www", "wwwroot", "site", "web", "html", "htdocs", "public_html", "source", "src", "db", "database", "dump", "data", "old", "archive", "release"} {
			if stem == name || strings.HasPrefix(stem, name+"_") || strings.HasPrefix(stem, name+"-") || strings.HasPrefix(stem, name+".") {
				return LureArchive, true
			}
		}
	}
	return "", false
}

func backupSuffix(s string) bool {
	switch s {
	case ".bak", ".old", ".orig", ".save", ".swp", ".txt", ".backup", ".dist", ".copy", "~", ".1", ".2":
		return true
	}
	return false
}

// LureServed reports whether a response is the lure and not merely an answer
// to its path: the status is 200 and the body has the content of that kind of
// file. body may be a prefix of the decoded body.
func LureServed(kind string, status int, body []byte) bool {
	if status != 200 || len(body) == 0 {
		return false
	}
	if len(body) > MaxBodyScan {
		body = body[:MaxBodyScan]
	}
	has := func(s string) bool { return bytes.Contains(body, []byte(s)) }
	starts := func(s string) bool { return bytes.HasPrefix(body, []byte(s)) }
	if kind != LureArchive && kind != LureDump && looksLikeHTML(body) {
		return false
	}
	switch kind {
	case LureVCS:
		return has("[core]") || starts("ref: refs/") || has("revlogv1") || svnEntries(body)
	case LureEnv:
		return len(reEnvLine.FindAllIndex(body, 2)) >= 2
	case LureSSHKey:
		return has("-----BEGIN") && has("PRIVATE KEY-----")
	case LureDump:
		return has("CREATE TABLE") || has("INSERT INTO") || has("-- MySQL dump") || has("PostgreSQL database dump") ||
			starts("\x1f\x8b") || starts("PK\x03\x04")
	case LureArchive:
		return starts("PK\x03\x04") || starts("\x1f\x8b") || starts("Rar!") || starts("7z\xbc\xaf\x27\x1c") ||
			(len(body) > 262 && string(body[257:262]) == "ustar")
	case LureCMSConfig:
		return has("DB_PASSWORD") || has("DB_NAME") || has("$password") || has("'password'") || has("connectionString") || has("password:")
	case LureCloud:
		return has("aws_secret_access_key") || has("aws_access_key_id") || has(`"auths"`) || has("_authToken") ||
			(has("machine ") && has("password")) || (has("://") && has("@") && !has(" ")) || has("[pypi]")
	case LureHtpasswd:
		return reHtpasswdLine.Match(body)
	}
	return false
}

func looksLikeHTML(body []byte) bool {
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	head = bytes.ToLower(bytes.TrimLeft(head, " \t\r\n\xef\xbb\xbf"))
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html")) ||
		bytes.Contains(head, []byte("<head")) || bytes.Contains(head, []byte("<body"))
}

// svnEntries reports the old .svn/entries format: a format number on a line
// of its own, then the entries.
func svnEntries(body []byte) bool {
	line, _, found := bytes.Cut(body, []byte("\n"))
	if !found || len(line) == 0 || len(line) > 3 {
		return false
	}
	for _, c := range bytes.TrimRight(line, "\r") {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Lures turns the kinds of lure one host served into a signal. Fewer than
// three kinds say nothing: a deployment that copied its whole project
// directory exposes its repository and its environment file together.
func Lures(served []string) []Signal {
	kinds := map[string]bool{}
	for _, k := range served {
		if k != "" {
			kinds[k] = true
		}
	}
	if len(kinds) < 3 {
		return nil
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	weight := 0.30
	if len(kinds) >= 4 {
		weight = 0.50
	}
	return []Signal{{
		ID: "lure.breadth", Family: FamilyLure, Weight: weight,
		Evidence: "the host served " + strconv.Itoa(len(kinds)) + " unrelated kinds of secret with real-looking content (" + strings.Join(names, ", ") +
			"). One is an ordinary finding; this many together is how bait looks",
	}}
}
