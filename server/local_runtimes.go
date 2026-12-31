package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// A local runtime is a model server on the operator's own machine. Running
// the agents on one keeps a client's data on that machine, which some
// engagements require. The list is fixed: runtimes that serve the OpenAI
// chat API on a well-known port. It is a convenience for filling in a
// profile; any other server is added as a custom profile, as before.
//
// The preset idea comes from the ARTEX-Ultra fork (see
// audit/artex-ultra-audit.md). This list holds self-hosted runtimes only: no
// hosted relay and no commercial router.
type localRuntime struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Format     string   `json:"format"`
	BaseURL    string   `json:"base_url"`
	Detected   bool     `json:"detected"`
	ModelCount int      `json:"model_count,omitempty"`
	Models     []string `json:"models,omitempty"`

	port int
	path string
}

func localRuntimeCatalog() []localRuntime {
	return []localRuntime{
		{ID: "ollama", Name: "Ollama", port: 11434, path: "/v1"},
		{ID: "lm-studio", Name: "LM Studio", port: 1234, path: "/v1"},
		{ID: "llama-cpp", Name: "llama.cpp server / LocalAI", port: 8080, path: "/v1"},
		{ID: "vllm", Name: "vLLM", port: 8000, path: "/v1"},
		{ID: "litellm", Name: "LiteLLM Proxy", port: 4000, path: "/v1"},
		{ID: "jan", Name: "Jan", port: 1337, path: "/v1"},
		{ID: "koboldcpp", Name: "KoboldCpp", port: 5001, path: "/v1"},
		{ID: "text-generation-webui", Name: "Text generation web UI", port: 5000, path: "/v1"},
	}
}

const (
	localRuntimeTimeout   = 900 * time.Millisecond
	localRuntimeBodyLimit = 256 << 10
	localRuntimeModelCap  = 20
	// dockerHostName is how a container reaches the machine it runs on. It
	// exists on Docker Desktop, and on Linux when the compose file maps it.
	dockerHostName = "host.docker.internal"
)

// localRuntimeHosts returns the hosts to look on: this machine, and the
// Docker host when its name resolves to an address that is not public.
func localRuntimeHosts(ctx context.Context, lookup func(context.Context, string) ([]string, error)) []string {
	hosts := []string{"127.0.0.1"}
	addrs, err := lookup(ctx, dockerHostName)
	if err != nil {
		return hosts
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return append(hosts, dockerHostName)
		}
	}
	return hosts
}

// localRuntimeClient talks to a local runtime: no proxy, no redirect, no
// connection kept. A redirect is not followed, so a local service cannot
// point the probe at another address.
func localRuntimeClient() *http.Client {
	return &http.Client{
		Timeout: localRuntimeTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 400 * time.Millisecond}).DialContext,
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: localRuntimeTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probeLocalRuntime asks one address for its model list. It sends no
// credential. ok is true only for an answer in the OpenAI list form, so
// another program on the same port is not taken for a model server.
func probeLocalRuntime(ctx context.Context, client *http.Client, baseURL string) (models []string, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, localRuntimeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/models", nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, localRuntimeBodyLimit))
	if err != nil {
		return nil, false
	}
	var parsed struct {
		Data *[]struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &parsed) != nil || parsed.Data == nil {
		return nil, false
	}
	models = []string{}
	for _, m := range *parsed.Data {
		if id := cleanModelID(m.ID); id != "" {
			models = append(models, id)
		}
	}
	return models, true
}

// cleanModelID keeps a model name that can be shown and stored as it is. The
// name comes from whatever answered on the port.
func cleanModelID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 128 {
		return ""
	}
	for _, r := range id {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return id
}

// detectLocalRuntimes fills in which of runtimes answer on hosts. An entry
// that does not answer keeps the address on the first host, so it can still
// be chosen as a preset.
func detectLocalRuntimes(ctx context.Context, client *http.Client, hosts []string, runtimes []localRuntime) []localRuntime {
	var wg sync.WaitGroup
	for i := range runtimes {
		rt := &runtimes[i]
		rt.Format = "openai"
		rt.BaseURL = "http://" + net.JoinHostPort(hosts[0], strconv.Itoa(rt.port)) + rt.path
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, host := range hosts {
				base := "http://" + net.JoinHostPort(host, strconv.Itoa(rt.port)) + rt.path
				models, ok := probeLocalRuntime(ctx, client, base)
				if !ok {
					continue
				}
				rt.Detected, rt.BaseURL, rt.ModelCount = true, base, len(models)
				if len(models) > localRuntimeModelCap {
					models = models[:localRuntimeModelCap]
				}
				rt.Models = models
				return
			}
		}()
	}
	wg.Wait()
	return runtimes
}

// GET /api/llm/local-runtimes
// Lists the known local model runtimes and says which of them answer now.
func (s *Server) localRuntimes(w http.ResponseWriter, r *http.Request) {
	hosts := localRuntimeHosts(r.Context(), net.DefaultResolver.LookupHost)
	found := detectLocalRuntimes(r.Context(), localRuntimeClient(), hosts, localRuntimeCatalog())
	writeJSON(w, 200, map[string]any{"runtimes": found})
}
