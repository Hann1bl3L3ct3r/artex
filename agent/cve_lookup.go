package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// VulnLookup is the server's lookup of published vulnerabilities. The server
// holds the API key and decides the egress path; an agent never sees either.
type VulnLookup interface {
	// Enabled reports whether the operator has the lookup switched on.
	Enabled() bool
	Lookup(ctx context.Context, q vulnintel.Query) (vulnintel.Result, error)
}

// CVELookup is wired by the server. Nil means the tool is not offered.
var CVELookup VulnLookup

func cveLookupEnabled() bool { return CVELookup != nil && CVELookup.Enabled() }

// cveLookupTools is applied after ToolResolve. It removes the tool when the
// lookup is switched off; a tool the agent is not bound to is never added.
func cveLookupTools(tools []actool.CoreTool) []actool.CoreTool {
	if cveLookupEnabled() {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool.Name() != "cve_lookup" {
			out = append(out, tool)
		}
	}
	return out
}

// CVELookupDescription is the description of the cve_lookup tool.
const CVELookupDescription = "Look up the published vulnerabilities (CVE records) of a product, of one version of it, or by CVE ID, in the National Vulnerability Database. Give what you observed: technology (a banner or header exactly as the target sent it, for example 'Apache/2.4.49 (Unix) OpenSSL/1.1.1f' or 'OpenSSH_8.2p1 Ubuntu-4ubuntu0.5'), or product and version, or cve to read the details of records you already know, or keyword. " +
	"The answer lists candidates, the most urgent first: known to be exploited in the wild (CISA KEV), then with a public exploit reference, then by CVSS score. Each has its CVSS vector, its EPSS probability of exploitation, and affects_version: whether the published ranges include the version you gave. " +
	"A candidate is not a finding. A distribution package is often patched without a change of version (the answer says when the banner names one), and the vulnerable feature may be switched off. Confirm on the target before you report, and name the CVE in the finding. " +
	"Only product names, versions and CVE IDs leave the server. Never put a target's host name, its address or the client's name in a query; such a query is refused. Without an API key in the server settings, lookups are spaced about seven seconds apart, so ask for what you need and not for everything."

const (
	cveLookupMaxTechnologies = 3
	cveLookupReading         = "These are candidates from published version ranges, not findings. Confirm on the target before reporting. affects_version 'unknown' means the record gives no range for this product that could be compared."
)

func (t *ToolSet) cveLookup() actool.CoreTool {
	return readTool("cve_lookup", CVELookupDescription,
		obj(map[string]any{
			"technology":           str("A banner, a Server or X-Powered-By header, or a scanner's product column, as observed. Up to three products are read from it"),
			"product":              str("The product name ('nginx', 'Apache Tomcat', 'OpenSSH'). With vendor, both as the CPE dictionary writes them ('apache', 'http_server')"),
			"vendor":               str("The vendor as the CPE dictionary writes it. Only together with product"),
			"version":              str("The version observed ('2.4.49', '8.2p1'). Without it every version of the product is listed, newest records first"),
			"cve":                  str("One or more CVE IDs, separated by commas, to read their details"),
			"cpe":                  str("A CPE 2.3 name or its start: cpe:2.3:a:apache:http_server:2.4.49"),
			"keyword":              str("Words to search the descriptions for, when the product has no CPE name you know"),
			"only_known_exploited": map[string]any{"type": "boolean", "description": "Only records in CISA's catalogue of vulnerabilities exploited in the wild"},
			"limit":                intp(fmt.Sprintf("How many candidates to return for each product (default %d, at most %d)", vulnintel.DefaultLimit, vulnintel.MaxLimit)),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Technology string `json:"technology"`
				Product    string `json:"product"`
				Vendor     string `json:"vendor"`
				Version    string `json:"version"`
				CVE        string `json:"cve"`
				CPE        string `json:"cpe"`
				Keyword    string `json:"keyword"`
				OnlyKEV    bool   `json:"only_known_exploited"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if !cveLookupEnabled() {
				return actool.Errorf("the CVE lookup is switched off in the server settings"), nil
			}
			queries, notes, err := cveQueries(a.Technology, a.Product, a.Vendor, a.Version, a.CVE, a.CPE, a.Keyword)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var scope []db.TaskScope
			if t.as != nil && t.taskID > 0 {
				// A scope that cannot be read must not let a query through
				// unchecked.
				if scope, err = t.as.ListTaskScope(t.taskID); err != nil {
					return actool.Errorf("the task's scope could not be read, so the query was not sent: " + err.Error()), nil
				}
			}
			for i := range queries {
				if term := scopeTermIn(queries[i], scope); term != "" {
					return actool.Errorf(fmt.Sprintf("the query names %q, which belongs to this task's scope. Queries go to a public service: give only the product name and version", term)), nil
				}
				queries[i].OnlyKEV, queries[i].Limit = a.OnlyKEV, a.Limit
			}
			results := make([]vulnintel.Result, 0, len(queries))
			for _, q := range queries {
				res, err := CVELookup.Lookup(ctx, q)
				if err != nil {
					var qe *vulnintel.QueryError
					if errors.As(err, &qe) || len(results) == 0 {
						return actool.Errorf(err.Error()), nil
					}
					// Part of a banner was answered: keep it and say what failed.
					notes = append(notes, "A later lookup failed: "+err.Error())
					break
				}
				results = append(results, res)
			}
			out := map[string]any{"results": results, "reading": cveLookupReading}
			if len(notes) > 0 {
				out["notes"] = notes
			}
			return jsonResult(out)
		})
}

// cveQueries turns the tool's arguments into the lookups to run.
func cveQueries(technology, product, vendor, version, cve, cpe, keyword string) ([]vulnintel.Query, []string, error) {
	var notes []string
	switch {
	case strings.TrimSpace(cve) != "":
		ids := strings.FieldsFunc(cve, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' || r == '\t' })
		return []vulnintel.Query{{CVEs: ids}}, nil, nil
	case strings.TrimSpace(cpe) != "":
		return []vulnintel.Query{{CPE: cpe, Version: version}}, nil, nil
	case strings.TrimSpace(product) != "":
		return []vulnintel.Query{{Product: product, Vendor: vendor, Version: version}}, nil, nil
	case strings.TrimSpace(technology) != "":
		techs := vulnintel.ParseTechnology(technology)
		var queries []vulnintel.Query
		for _, tech := range techs {
			if len(queries) == cveLookupMaxTechnologies {
				notes = append(notes, fmt.Sprintf("Only the first %d products of the banner were looked up.", cveLookupMaxTechnologies))
				break
			}
			q := vulnintel.Query{Version: tech.Version}
			if tech.Known {
				q.CPE = tech.Product.CPE()
			} else {
				q.Product = tech.Name
			}
			queries = append(queries, q)
		}
		if len(techs) > 0 && techs[0].Packaged {
			notes = append(notes, "The banner names a distribution's package. Distributions fix vulnerabilities without changing the upstream version, so a version match here may already be patched: check the package revision against the distribution's security tracker before you rely on it.")
		}
		if len(queries) == 0 {
			return nil, nil, errors.New("no product could be read from technology. Give product and version")
		}
		return queries, notes, nil
	case strings.TrimSpace(keyword) != "":
		return []vulnintel.Query{{Keyword: keyword}}, nil, nil
	}
	return nil, nil, errors.New("give technology (a banner as observed), or product and version, or cve, or cpe, or keyword")
}

var (
	reIPv4Token = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	reWordEdge  = regexp.MustCompile(`[a-z0-9]`)
)

// scopeTermIn returns the term of the task's scope that the query would send
// to the public service: a domain, an address inside a scoped network, or the
// client's name. The version is not searched for addresses, since a version
// can have four numbers.
func scopeTermIn(q vulnintel.Query, scope []db.TaskScope) string {
	if len(scope) == 0 {
		return ""
	}
	free := strings.ToLower(strings.Join([]string{q.Keyword, q.Product, q.Vendor, q.CPE}, " "))
	all := free + " " + strings.ToLower(q.Version)
	// Free text is what a name can hide in. A product given by vendor and
	// product or by CPE is a dictionary name and is not searched for names.
	text := strings.ToLower(q.Keyword)
	if strings.TrimSpace(q.Vendor) == "" && strings.TrimSpace(q.CPE) == "" {
		text += " " + strings.ToLower(q.Product)
	}
	var addrs []net.IP
	for _, m := range reIPv4Token.FindAllString(free, 16) {
		if ip := net.ParseIP(m); ip != nil {
			addrs = append(addrs, ip)
		}
	}
	for _, s := range scope {
		if d := strings.ToLower(strings.TrimSpace(s.Domain)); len(d) >= 4 && strings.Contains(d, ".") && strings.Contains(all, d) {
			return d
		}
		if n := strings.TrimSpace(s.Net); n != "" && len(addrs) > 0 {
			if _, network, err := net.ParseCIDR(n); err == nil {
				for _, ip := range addrs {
					if network.Contains(ip) {
						return ip.String()
					}
				}
			}
		}
		for _, name := range []string{s.CompanyName, s.Value} {
			name = strings.ToLower(strings.TrimSpace(name))
			if len(name) >= 4 && containsWord(text, name) {
				return name
			}
		}
	}
	return ""
}

// containsWord reports whether text holds word with no letter or digit on
// either side of it.
func containsWord(text, word string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(word)
		before := start == 0 || !reWordEdge.MatchString(text[start-1:start])
		after := end == len(text) || !reWordEdge.MatchString(text[end:end+1])
		if before && after {
			return true
		}
		from = start + 1
	}
}
