package server

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/llmhttp"
	"github.com/Autumn-27/artex/vulnintel"
)

// The CVE lookup: the server side of the cve_lookup tool. The server holds
// the NVD API key and makes the requests itself, so an agent never sees the
// key and cannot choose where a query goes.
const (
	settingCVELookupOn = "cve_lookup_enabled"
	settingNVDKey      = "nvd_api_key"
	defaultCVELookupOn = true
)

// cveLookup implements agent.VulnLookup. One client lives as long as the key
// and the proxy stay the same, because the client holds the pacing against
// NVD's rate limit and the cache.
type cveLookup struct {
	m *Manager

	mu     sync.Mutex
	client *vulnintel.Client
	key    string
	proxy  string
}

func (s *Server) cveLookups() *cveLookup {
	s.cveOnce.Do(func() { s.cve = &cveLookup{m: s.m} })
	return s.cve
}

func (l *cveLookup) Enabled() bool {
	return l != nil && l.m != nil && l.m.pg != nil && l.m.pg.GetBool(settingCVELookupOn, defaultCVELookupOn)
}

func (l *cveLookup) nvdKey() string {
	key, _, _ := l.m.pg.GetSetting(settingNVDKey)
	return strings.TrimSpace(key)
}

// current returns the client for the settings as they are now. Lookups leave
// through the proxy configured for web search when there is one: both are the
// operator's reference traffic, not traffic to a target.
func (l *cveLookup) current() (*vulnintel.Client, error) {
	key := l.nvdKey()
	_, _, _, _, proxy := l.m.WebSearch()
	proxy = strings.TrimSpace(proxy)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client != nil && key == l.key && proxy == l.proxy {
		return l.client, nil
	}
	// The client refuses redirects to another origin, so the key in the
	// request header is never replayed anywhere else.
	httpClient, err := llmhttp.NewClient(proxy)
	if err != nil {
		return nil, errors.New("the proxy configured for web search is not usable: " + maskSecrets(err.Error()))
	}
	l.client = &vulnintel.Client{HTTP: httpClient, APIKey: key, Header: httpidentity.Apply}
	l.key, l.proxy = key, proxy
	return l.client, nil
}

func (l *cveLookup) Lookup(ctx context.Context, q vulnintel.Query) (vulnintel.Result, error) {
	if !l.Enabled() {
		return vulnintel.Result{}, errors.New("the CVE lookup is switched off in the server settings")
	}
	client, err := l.current()
	if err != nil {
		return vulnintel.Result{}, err
	}
	res, err := client.Lookup(ctx, q)
	if err != nil {
		var qe *vulnintel.QueryError
		if errors.As(err, &qe) {
			return res, err
		}
		// A transport error can quote the proxy URL with its credentials.
		return res, errors.New(maskSecrets(err.Error()))
	}
	return res, nil
}

var _ agent.VulnLookup = (*cveLookup)(nil)
