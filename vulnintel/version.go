package vulnintel

import "strings"

// Version comparison for the ranges of an applicability statement. Versions
// are compared part by part: runs of digits as numbers, runs of letters as
// words. It is the comparison NVD's own ranges assume for the products in
// this package's table; it is not semantic versioning.

type versionPart struct {
	numeric bool
	text    string // digits without leading zeros, or lower-case letters
}

// preRelease lists the words that put a version before the release they
// belong to: 2.0.0-rc1 comes before 2.0.0. Any other word comes after, as in
// OpenSSL's 1.0.2k or OpenSSH's 8.2p1.
var preRelease = map[string]bool{
	"alpha": true, "beta": true, "rc": true, "pre": true, "preview": true, "dev": true,
	"snapshot": true, "milestone": true, "m": true, "cr": true, "ea": true, "nightly": true, "canary": true,
}

func versionParts(v string) []versionPart {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	var parts []versionPart
	for i := 0; i < len(v); {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			digits := strings.TrimLeft(v[i:j], "0")
			if digits == "" {
				digits = "0"
			}
			parts = append(parts, versionPart{numeric: true, text: digits})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			parts = append(parts, versionPart{text: v[i:j]})
			i = j
		default:
			i++
		}
	}
	return parts
}

// comparableVersion reports whether v is a version this package can order:
// it starts with a digit (after an optional "v") and is short enough to be
// one.
func comparableVersion(v string) bool {
	parts := versionParts(v)
	return len(v) <= 64 && len(parts) > 0 && parts[0].numeric
}

func compareNumbers(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// compareVersions returns -1, 0 or 1 as a is before, equal to or after b.
func compareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		switch {
		case i >= len(pa):
			return -tailOrder(pb[i:])
		case i >= len(pb):
			return tailOrder(pa[i:])
		}
		x, y := pa[i], pb[i]
		switch {
		case x.numeric && y.numeric:
			if c := compareNumbers(x.text, y.text); c != 0 {
				return c
			}
		case !x.numeric && !y.numeric:
			if preRelease[x.text] != preRelease[y.text] {
				if preRelease[x.text] {
					return -1
				}
				return 1
			}
			if c := strings.Compare(x.text, y.text); c != 0 {
				return c
			}
		case x.numeric:
			// A number against a word: 1.0.1 is after 1.0.rc1 and after 1.0a.
			return 1
		default:
			return -1
		}
	}
	return 0
}

// tailOrder says how a version that goes on after the other has ended
// compares with it: 1.0.0 equals 1.0, 2.0.0-rc1 is before 2.0.0, and 1.0.2k
// is after 1.0.2.
func tailOrder(rest []versionPart) int {
	for _, p := range rest {
		if p.numeric {
			if p.text != "0" {
				return 1
			}
			continue
		}
		if preRelease[p.text] {
			return -1
		}
		return 1
	}
	return 0
}

// cpeFields splits a CPE 2.3 formatted string on its unescaped colons.
func cpeFields(cpe string) []string {
	var (
		fields []string
		start  int
	)
	for i := 0; i < len(cpe); i++ {
		switch cpe[i] {
		case '\\':
			i++
		case ':':
			fields = append(fields, cpe[start:i])
			start = i + 1
		}
	}
	return append(fields, cpe[start:])
}

// cpeMatch is one match criterion of an applicability statement.
type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// product returns the vendor and product of the criterion.
func (m cpeMatch) product() (vendor, product string) {
	f := cpeFields(m.Criteria)
	if len(f) < 5 || f[0] != "cpe" || f[1] != "2.3" {
		return "", ""
	}
	return f[3], f[4]
}

// covers reports whether the criterion includes version. known is false when
// the criterion or the version cannot be read.
func (m cpeMatch) covers(version string) (covered, known bool) {
	f := cpeFields(m.Criteria)
	if len(f) < 6 || !comparableVersion(version) {
		return false, false
	}
	hasRange := m.VersionStartIncluding != "" || m.VersionStartExcluding != "" || m.VersionEndIncluding != "" || m.VersionEndExcluding != ""
	switch own := f[5]; {
	case own == "-":
		return false, false
	case own != "*" && own != "":
		// One named version. The update field holds what some products write
		// into the version itself: openssh 8.2 with update p1 is 8.2p1.
		full := own
		if len(f) > 6 && f[6] != "*" && f[6] != "-" && f[6] != "" {
			full = own + f[6]
		}
		return compareVersions(version, own) == 0 || compareVersions(version, full) == 0, true
	case !hasRange:
		return true, true // every version
	}
	if s := m.VersionStartIncluding; s != "" && compareVersions(version, s) < 0 {
		return false, true
	}
	if s := m.VersionStartExcluding; s != "" && compareVersions(version, s) <= 0 {
		return false, true
	}
	if s := m.VersionEndIncluding; s != "" && compareVersions(version, s) > 0 {
		return false, true
	}
	if s := m.VersionEndExcluding; s != "" && compareVersions(version, s) >= 0 {
		return false, true
	}
	return true, true
}

// describe renders the criterion for a reader: "http_server 2.4.49" or
// "http_server >= 2.4.0, < 2.4.52".
func (m cpeMatch) describe() string {
	f := cpeFields(m.Criteria)
	if len(f) < 6 {
		return ""
	}
	name := strings.ReplaceAll(f[4], `\`, "")
	var bounds []string
	if s := m.VersionStartIncluding; s != "" {
		bounds = append(bounds, ">= "+s)
	}
	if s := m.VersionStartExcluding; s != "" {
		bounds = append(bounds, "> "+s)
	}
	if s := m.VersionEndIncluding; s != "" {
		bounds = append(bounds, "<= "+s)
	}
	if s := m.VersionEndExcluding; s != "" {
		bounds = append(bounds, "< "+s)
	}
	switch {
	case len(bounds) > 0:
		return name + " " + strings.Join(bounds, ", ")
	case f[5] == "*" || f[5] == "":
		return name + " (all versions)"
	case f[5] == "-":
		return name
	case len(f) > 6 && f[6] != "*" && f[6] != "-" && f[6] != "":
		return name + " " + f[5] + " " + f[6]
	}
	return name + " " + f[5]
}
