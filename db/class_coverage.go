package db

import (
	"database/sql"
	"sort"
	"strings"
)

// ClassDimensionCoverage is the aggregate across in-scope assets: how many
// assets a problem domain applies to, and how many have a fact or finding
// anchored to them that names it (including negative test results).
type ClassDimensionCoverage struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// AssetClassCoverage is one asset's problem-domain ledger. Tested lists
// dimensions examined on this asset; Missing lists the remaining applicable
// dimensions (not a claim that any missing dimension is vulnerable).
type AssetClassCoverage struct {
	AssetID int64    `json:"asset_id"`
	Label   string   `json:"label"`
	Type    string   `json:"type"`
	Tested  []string `json:"tested"`
	Missing []string `json:"missing"`
}

// ClassCoverage is the per-asset problem-domain matrix used for gap-driven
// planning and operator visibility.
type ClassCoverage struct {
	Dimensions     []ClassDimensionCoverage `json:"dimensions"`
	Assets         []AssetClassCoverage     `json:"assets"`
	AssetsTotal    int                      `json:"assets_total"`
	AssetsWithGaps int                      `json:"assets_with_gaps"`
	Truncated      bool                     `json:"truncated"`
}

type testDimension struct {
	key     string
	label   string
	aliases []string
}

// Aliases are matched case-insensitively on ASCII word boundaries so short
// tokens like "rce" do not match "source".
var (
	dimAuth = testDimension{
		key: "auth", label: "Authentication & Sessions",
		aliases: []string{
			"auth", "authentication", "login", "sign in", "signin", "session", "sessions",
			"jwt", "token", "tokens", "oauth", "oidc", "sso", "saml", "cookie", "cookies",
			"password", "weak password", "default password", "credential", "credentials",
			"2fa", "mfa", "totp", "captcha", "brute force", "bruteforce", "lockout",
			"registration", "reset password", "forgot password", "account takeover",
		},
	}
	dimAuthz = testDimension{
		key: "authz", label: "Access Control & Authorization",
		aliases: []string{
			"authz", "authorization", "access control", "idor", "bola", "bfla",
			"broken access", "unauthenticated", "unauthorized", "privilege",
			"privilege escalation", "horizontal", "vertical", "rbac", "abac",
			"tenant", "cross-tenant", "bypass auth", "admin access", "diff_identity",
		},
	}
	dimInjection = testDimension{
		key: "injection", label: "Injection & Code Execution",
		aliases: []string{
			"injection", "sqli", "sql injection", "nosql", "command injection", "cmdi",
			"code execution", "rce", "ssti", "template injection", "ldap injection",
			"xpath", "expression injection", "ognl", "spel", "crlf", "header injection",
			"log4j", "jndi", "eval", "os command",
		},
	}
	dimXSS = testDimension{
		key: "xss", label: "Cross-Site Scripting",
		aliases: []string{
			"xss", "cross-site scripting", "cross site scripting", "dom xss",
			"reflected xss", "stored xss", "script injection", "<script", "csp",
		},
	}
	dimSSRF = testDimension{
		key: "ssrf", label: "Server-Side Request Forgery",
		aliases: []string{
			"ssrf", "server-side request forgery", "server side request forgery",
			"cloud metadata", "imds", "169.254.169.254", "oast", "out-of-band",
			"blind ssrf", "internal request", "url fetch",
		},
	}
	dimFile = testDimension{
		key: "file", label: "File & Deserialization",
		aliases: []string{
			"upload", "file upload", "download", "file download", "path traversal",
			"directory traversal", "lfi", "rfi", "file inclusion", "xxe",
			"external entity", "arbitrary file", "file read", "file write",
			"deserialization", "unserialize", "pickle", "yaml load", "zip slip",
		},
	}
	dimLogic = testDimension{
		key: "logic", label: "Business Logic & Race Conditions",
		aliases: []string{
			"business logic", "logic flaw", "race condition", "toctou",
			"mass assignment", "parameter pollution", "hpp", "payment", "checkout",
			"coupon", "price manipulation", "replay", "rate limit", "concurrency",
			"workflow bypass", "state machine", "negative quantity",
		},
	}
	dimExposure = testDimension{
		key: "exposure", label: "Information Exposure & Misconfiguration",
		aliases: []string{
			"information disclosure", "sensitive data", "exposure", "leak", "leaked",
			"backup", ".git", ".env", "swagger", "openapi", "actuator", "debug",
			"directory listing", "robots.txt", "source code", "misconfiguration",
			"cors", "host header", "cache poisoning", "open redirect", "stack trace",
			"graphql introspection", "default page", "error page", "headers",
		},
	}
	dimService = testDimension{
		key: "service", label: "Service Surface & Known CVEs",
		aliases: []string{
			"port scan", "open ports", "service fingerprint", "banner", "version",
			"cve", "known vulnerability", "default credentials", "unauthenticated service",
			"redis", "mongodb", "mysql", "postgres", "ftp", "smb", "rdp", "ssh",
			"ldap", "snmp", "docker", "kubernetes", "jenkins", "tomcat", "tls", "ssl",
		},
	}
)

var allTestDimensions = []testDimension{
	dimAuth, dimAuthz, dimInjection, dimXSS, dimSSRF, dimFile, dimLogic, dimExposure, dimService,
}

var dimByKey = map[string]testDimension{
	dimAuth.key: dimAuth, dimAuthz.key: dimAuthz, dimInjection.key: dimInjection,
	dimXSS.key: dimXSS, dimSSRF.key: dimSSRF, dimFile.key: dimFile,
	dimLogic.key: dimLogic, dimExposure.key: dimExposure, dimService.key: dimService,
}

func pickDimensions(keys ...string) []testDimension {
	out := make([]testDimension, 0, len(keys))
	for _, key := range keys {
		out = append(out, dimByKey[key])
	}
	return out
}

// dimensionsForAsset decides which problem domains apply to a given asset type.
// HTTP-facing assets get the full web set; host-only assets get service and
// exposure checks; apps get identity and business-logic checks.
func dimensionsForAsset(assetType, rawURL, serviceType string) []testDimension {
	switch {
	case assetType == "endpoint":
		return pickDimensions("authz", "injection", "xss", "ssrf", "file", "logic")
	case rawURL != "" || serviceType == "http" || serviceType == "https":
		return pickDimensions("auth", "authz", "injection", "xss", "ssrf", "file", "logic", "exposure")
	case assetType == "app":
		return pickDimensions("auth", "authz", "logic", "exposure")
	default:
		return pickDimensions("service", "exposure")
	}
}

func isASCIINameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// mentionsDimension reports whether lowercased text mentions alias on ASCII
// word boundaries (so "rce" never matches "source").
func mentionsDimension(text, alias string) bool {
	for offset := 0; ; {
		i := strings.Index(text[offset:], alias)
		if i < 0 {
			return false
		}
		i += offset
		startOK := alias[0] >= 0x80 || i == 0 || !isASCIINameByte(text[i-1])
		end := i + len(alias)
		endOK := true
		if alias[len(alias)-1] < 0x80 {
			endOK = end >= len(text) || !isASCIINameByte(text[end])
		}
		if startOK && endOK {
			return true
		}
		offset = i + 1
	}
}

func testedDimensions(text string, dims []testDimension) []string {
	lower := strings.ToLower(text)
	tested := make([]string, 0, len(dims))
	for _, dim := range dims {
		for _, alias := range dim.aliases {
			if mentionsDimension(lower, alias) {
				tested = append(tested, dim.key)
				break
			}
		}
	}
	return tested
}

const classCoverageAssetCap = 10

type classAssetAgg struct {
	id          int64
	typ         string
	label       string
	rawURL      string
	serviceType string
	text        strings.Builder
}

func buildClassCoverage(items []*classAssetAgg) *ClassCoverage {
	dimTotals := make(map[string]*ClassDimensionCoverage, len(allTestDimensions))
	for _, d := range allTestDimensions {
		dimTotals[d.key] = &ClassDimensionCoverage{Key: d.key, Label: d.label}
	}

	assetRows := make([]AssetClassCoverage, 0, len(items))
	assetsWithGaps := 0
	for _, item := range items {
		dims := dimensionsForAsset(item.typ, item.rawURL, item.serviceType)
		tested := testedDimensions(item.text.String(), dims)
		testedSet := make(map[string]bool, len(tested))
		for _, k := range tested {
			testedSet[k] = true
		}
		missing := make([]string, 0, len(dims)-len(tested))
		for _, d := range dims {
			dimTotals[d.key].Total++
			if testedSet[d.key] {
				dimTotals[d.key].Tested++
			} else {
				missing = append(missing, d.key)
			}
		}
		if len(missing) > 0 {
			assetsWithGaps++
		}
		assetRows = append(assetRows, AssetClassCoverage{
			AssetID: item.id,
			Label:   item.label,
			Type:    item.typ,
			Tested:  tested,
			Missing: missing,
		})
	}

	// Prioritize assets with the most untested domains first, then stable by ID.
	sort.Slice(assetRows, func(i, j int) bool {
		if len(assetRows[i].Missing) != len(assetRows[j].Missing) {
			return len(assetRows[i].Missing) > len(assetRows[j].Missing)
		}
		return assetRows[i].AssetID < assetRows[j].AssetID
	})

	truncated := false
	if len(assetRows) > classCoverageAssetCap {
		assetRows = assetRows[:classCoverageAssetCap]
		truncated = true
	}

	dimsOut := make([]ClassDimensionCoverage, 0, len(allTestDimensions))
	for _, d := range allTestDimensions {
		if agg := dimTotals[d.key]; agg.Total > 0 {
			dimsOut = append(dimsOut, *agg)
		}
	}
	return &ClassCoverage{
		Dimensions:     dimsOut,
		Assets:         assetRows,
		AssetsTotal:    len(items),
		AssetsWithGaps: assetsWithGaps,
		Truncated:      truncated,
	}
}

// TaskClassCoverage computes the per-asset problem-domain coverage matrix for a
// task and its direct source tasks using existing exploration fact/finding
// anchors (no extra schema tables required).
func (s *AssetStore) TaskClassCoverage(taskID int64) (*ClassCoverage, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return &ClassCoverage{Dimensions: []ClassDimensionCoverage{}, Assets: []AssetClassCoverage{}}, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT t.id, t.type, t.label, COALESCE(a.url,''), COALESCE(a.service_type,''),
       COALESCE(en.payload::text, '')
FROM target t
JOIN assets a ON a.id = t.id
LEFT JOIN exploration_anchors ea ON ea.asset_id = t.id
LEFT JOIN exploration_nodes en ON en.id = ea.node_id
  AND en.kind IN ('fact', 'finding')
  AND en.exploration_id IN (SELECT exploration_id FROM context_tasks)
ORDER BY t.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byID := make(map[int64]*classAssetAgg)
	order := make([]*classAssetAgg, 0)
	for rows.Next() {
		var (
			id          int64
			typ, label  string
			rawURL      string
			serviceType string
			payload     sql.NullString
		)
		if err := rows.Scan(&id, &typ, &label, &rawURL, &serviceType, &payload); err != nil {
			return nil, err
		}
		agg := byID[id]
		if agg == nil {
			agg = &classAssetAgg{id: id, typ: typ, label: label, rawURL: rawURL, serviceType: serviceType}
			byID[id] = agg
			order = append(order, agg)
		}
		if payload.Valid && payload.String != "" {
			if agg.text.Len() > 0 {
				agg.text.WriteByte('\n')
			}
			agg.text.WriteString(payload.String)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return buildClassCoverage(order), nil
}
