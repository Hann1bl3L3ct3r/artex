package server

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// LocalGatewayPreset describes one well-known local/loopback LLM gateway that
// operators can apply with one click in System -> LLM. Discovery probes only
// these fixed 127.0.0.1 URLs; arbitrary hosts and ports are never scanned and
// no credentials are ever imported.
type LocalGatewayPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Format      string `json:"format"`
	BaseURL     string `json:"base_url"`
	ProbeURL    string `json:"-"`
	ModelHint   string `json:"model_hint,omitempty"`
	Note        string `json:"note,omitempty"`
	Reachable   bool   `json:"reachable"`
	ProbeStatus int    `json:"probe_status,omitempty"`
}

var defaultLocalGatewayPresets = []LocalGatewayPreset{
	{
		ID:        "ollama",
		Name:      "Ollama",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:11434/v1",
		ProbeURL:  "http://127.0.0.1:11434/v1/models",
		ModelHint: "qwen3:32b",
		Note:      "OpenAI-compatible endpoint on port 11434",
	},
	{
		ID:        "lm-studio",
		Name:      "LM Studio",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:1234/v1",
		ProbeURL:  "http://127.0.0.1:1234/v1/models",
		ModelHint: "local-model",
		Note:      "LM Studio local server on port 1234",
	},
	{
		ID:        "vllm",
		Name:      "vLLM",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:8000/v1",
		ProbeURL:  "http://127.0.0.1:8000/v1/models",
		ModelHint: "served-model-name",
		Note:      "vLLM OpenAI server on port 8000",
	},
	{
		ID:        "litellm",
		Name:      "LiteLLM Proxy",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:4000/v1",
		ProbeURL:  "http://127.0.0.1:4000/v1/models",
		ModelHint: "gpt-4o",
		Note:      "LiteLLM gateway on port 4000",
	},
	{
		ID:        "localai",
		Name:      "LocalAI",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:8080/v1",
		ProbeURL:  "http://127.0.0.1:8080/v1/models",
		ModelHint: "local-model",
		Note:      "LocalAI server on port 8080",
	},
	{
		ID:        "llamacpp",
		Name:      "llama.cpp server",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:8081/v1",
		ProbeURL:  "http://127.0.0.1:8081/v1/models",
		ModelHint: "local-model",
		Note:      "llama-server OpenAI API on port 8081",
	},
	{
		ID:        "oneapi",
		Name:      "One API / New API",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:3000/v1",
		ProbeURL:  "http://127.0.0.1:3000/v1/models",
		ModelHint: "gpt-4o",
		Note:      "Self-hosted gateway on port 3000",
	},
	{
		ID:        "jan",
		Name:      "Jan",
		Format:    "openai",
		BaseURL:   "http://127.0.0.1:1337/v1",
		ProbeURL:  "http://127.0.0.1:1337/v1/models",
		ModelHint: "local-model",
		Note:      "Jan local API server on port 1337",
	},
}

const localGatewayProbeTimeout = 400 * time.Millisecond

func probeLocalGateways(ctx context.Context, presets []LocalGatewayPreset, client *http.Client) []LocalGatewayPreset {
	out := make([]LocalGatewayPreset, len(presets))
	copy(out, presets)
	if client == nil {
		client = &http.Client{
			Timeout: localGatewayProbeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	var wg sync.WaitGroup
	for i := range out {
		if out[i].ProbeURL == "" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, localGatewayProbeTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(pctx, http.MethodGet, out[idx].ProbeURL, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			resp.Body.Close()
			out[idx].ProbeStatus = resp.StatusCode
			// 2xx or 401/403 (auth required) means a gateway is listening here.
			if (resp.StatusCode >= 200 && resp.StatusCode < 300) ||
				resp.StatusCode == http.StatusUnauthorized ||
				resp.StatusCode == http.StatusForbidden {
				out[idx].Reachable = true
			}
		}(i)
	}
	wg.Wait()
	return out
}

func (s *Server) llmLocalGateways(w http.ResponseWriter, r *http.Request) {
	probe := r.URL.Query().Get("probe") == "1" || r.URL.Query().Get("probe") == "true"
	var list []LocalGatewayPreset
	if probe {
		list = probeLocalGateways(r.Context(), defaultLocalGatewayPresets, nil)
	} else {
		list = make([]LocalGatewayPreset, len(defaultLocalGatewayPresets))
		copy(list, defaultLocalGatewayPresets)
	}
	writeJSON(w, 200, map[string]any{"gateways": list, "probed": probe})
}
