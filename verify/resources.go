package verify

import (
	"bytes"
	"encoding/json"
	"html"
	"regexp"
	"sort"
	"strings"
)

// A resource is something a file-read or request-forgery finding makes the
// target return. Each has a structural predicate: it looks for the shape of
// the real content, not for a word an error message or a help page could
// contain.
type resource struct {
	describe string
	match    func(body []byte) bool
}

var resources = map[string]resource{
	"etc_passwd":        {"a Unix passwd file (a root entry with UID 0 and at least two more account lines)", matchPasswd},
	"win_ini":           {"a Windows win.ini file (the 16-bit app support comment and its section headers)", matchWinIni},
	"proc_self_environ": {"a /proc/self/environ dump (NUL-separated NAME=value entries including PATH)", matchEnviron},
	"cloud_metadata":    {"a cloud instance metadata document (temporary credentials, an instance identity document, or the metadata index)", matchCloudMetadata},
}

// Resources returns the resource names content_match accepts, sorted.
func Resources() []string {
	out := make([]string, 0, len(resources))
	for name := range resources {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// A passwd entry has seven colon-separated fields; the third and fourth are
// numeric and the sixth is an absolute path. An entry may start a line or
// follow markup, because the file is often returned inside HTML or JSON.
var (
	passwdLine = regexp.MustCompile(`(?m)(?:^|[>"'\s])[A-Za-z_][A-Za-z0-9_.-]*:[^:\n]*:[0-9]+:[0-9]+:[^:\n]*:/[^:\n]*:[^:\n<"']*`)
	passwdRoot = regexp.MustCompile(`(?m)(?:^|[>"'\s])root:[^:\n]*:0:0:[^:\n]*:/[^:\n]*:[^:\n<"']*`)
	envEntry   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// unwrapText undoes the wrappers a file's text commonly arrives in: escaped
// line breaks inside a JSON string, HTML line breaks and entities.
func unwrapText(body []byte) []byte {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	text = strings.NewReplacer(`\r\n`, "\n", `\n`, "\n", "<br>", "\n", "<br/>", "\n", "<br />", "\n", `\/`, "/").Replace(text)
	return []byte(html.UnescapeString(text))
}

func matchPasswd(body []byte) bool {
	text := unwrapText(body)
	return passwdRoot.Match(text) && len(passwdLine.FindAll(text, 3)) >= 3
}

func matchWinIni(body []byte) bool {
	lower := bytes.ToLower(body)
	if !bytes.Contains(lower, []byte("for 16-bit app support")) {
		return false
	}
	sections := 0
	for _, name := range []string{"[fonts]", "[extensions]", "[mci extensions]", "[files]", "[mail]"} {
		if bytes.Contains(lower, []byte(name)) {
			sections++
		}
	}
	return sections >= 2
}

func matchEnviron(body []byte) bool {
	entries, hasPath := 0, false
	for _, entry := range bytes.Split(body, []byte{0}) {
		if !envEntry.Match(entry) {
			continue
		}
		entries++
		if bytes.HasPrefix(entry, []byte("PATH=")) {
			hasPath = true
		}
	}
	return hasPath && entries >= 3
}

// metadataIndexEntries are names the AWS instance metadata index lists, one
// per line.
var metadataIndexEntries = []string{
	"ami-id", "ami-launch-index", "hostname", "instance-action", "instance-id", "instance-type",
	"local-hostname", "local-ipv4", "mac", "placement/", "reservation-id", "security-groups",
}

func matchCloudMetadata(body []byte) bool {
	var doc map[string]json.RawMessage
	if json.Unmarshal(bytes.TrimSpace(body), &doc) == nil {
		has := func(keys ...string) bool {
			for _, k := range keys {
				if _, ok := doc[k]; !ok {
					return false
				}
			}
			return true
		}
		switch {
		case has("AccessKeyId", "SecretAccessKey", "Token"): // AWS role credentials
			return true
		case has("accountId", "instanceId", "region"): // AWS instance identity document
			return true
		case has("access_token", "expires_in", "token_type"): // GCP and Azure identity tokens
			return true
		case has("compute") && bytes.Contains(doc["compute"], []byte(`"subscriptionId"`)): // Azure instance document
			return true
		}
	}
	lines := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
		lines[strings.TrimSpace(line)] = true
	}
	found := 0
	for _, entry := range metadataIndexEntries {
		if lines[entry] {
			found++
		}
	}
	return found >= 4
}
