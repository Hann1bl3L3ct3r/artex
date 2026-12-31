package server

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/mcpcatalog"
)

// mcpCatalogEntry is a catalogue entry as the console gets it: the entry, the
// address its server would have from here, whether something listens there
// now, and whether a server of that name is configured already.
type mcpCatalogEntry struct {
	mcpcatalog.Entry
	URL       string `json:"url"`
	Listening bool   `json:"listening"`
	Added     bool   `json:"added"`
}

// mcpCatalogDialTimeout bounds the look at one address. The addresses are on
// this machine or on the Docker host, where a closed port answers at once.
const mcpCatalogDialTimeout = 400 * time.Millisecond

// dialListening reports whether a TCP connection to addr is accepted. It
// sends nothing: a server of the catalogue may act on the first request it
// reads, and Burp asks its operator about some of them.
func dialListening(ctx context.Context, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, mcpCatalogDialTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// resolveMCPCatalog gives each entry its address. hosts are the places a
// server can be, as localRuntimeHosts returns them: this machine, then the
// Docker host when this process runs in a container. An entry gets the first
// host where its port accepts a connection. One that listens nowhere gets the
// last host: in a container that is the machine around it, which is where the
// program the server belongs to runs.
func resolveMCPCatalog(ctx context.Context, hosts []string, listening func(context.Context, string) bool, configured map[string]bool) []mcpCatalogEntry {
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	catalog := mcpcatalog.Entries()
	out := make([]mcpCatalogEntry, len(catalog))
	var wg sync.WaitGroup
	for i, e := range catalog {
		out[i] = mcpCatalogEntry{
			Entry: e,
			URL:   e.URL(hosts[len(hosts)-1]),
			Added: configured[strings.ToLower(e.Name)],
		}
		wg.Add(1)
		go func(entry *mcpCatalogEntry) {
			defer wg.Done()
			for _, host := range hosts {
				if listening(ctx, net.JoinHostPort(host, strconv.Itoa(entry.Port))) {
					entry.URL, entry.Listening = entry.Entry.URL(host), true
					return
				}
			}
		}(&out[i])
	}
	wg.Wait()
	return out
}

// GET /api/mcp/catalog
// Lists the MCP servers the catalogue knows how to connect. It changes
// nothing: the console fills the form for a new server from an entry, and the
// operator saves it.
func (s *Server) mcpCatalog(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	servers, err := pg.ListMCP()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	configured := make(map[string]bool, len(servers))
	for _, m := range servers {
		configured[strings.ToLower(m.Name)] = true
	}
	hosts := localRuntimeHosts(r.Context(), net.DefaultResolver.LookupHost)
	writeJSON(w, 200, map[string]any{"entries": resolveMCPCatalog(r.Context(), hosts, dialListening, configured)})
}
