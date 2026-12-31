package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// An agent can neither change the built-in browser server nor give its name
// to another server: the tools of that name are outside the MCP class of the
// rule system.
func TestBrowserMCPRefusal(t *testing.T) {
	if browserMCPName != intercept.BuiltinBrowserMCP {
		t.Fatalf("the server calls the built-in browser %q and the rule system exempts %q", browserMCPName, intercept.BuiltinBrowserMCP)
	}
	servers := []*db.MCPServer{{ID: 1, Name: browserMCPName}, {ID: 2, Name: "kali"}}
	refused := []struct {
		name string
		id   int64
	}{
		{browserMCPName, 0}, // create under the name
		{browserMCPName, 1}, // change the server itself
		{"playwright", 1},   // rename it, which is also a change to it
		{browserMCPName, 2}, // rename another server to the name
	}
	for _, c := range refused {
		if got := browserMCPRefusal(c.name, c.id, servers); !strings.Contains(got, "managed by the platform") {
			t.Errorf("browserMCPRefusal(%q, %d) = %q, want a refusal", c.name, c.id, got)
		}
	}
	allowed := []struct {
		name string
		id   int64
	}{
		{"kali", 0}, {"kali", 2}, {"c2", 2}, {"Browser", 0}, {"browser2", 0}, {"my-browser", 3}, {"kali", 99},
	}
	for _, c := range allowed {
		if got := browserMCPRefusal(c.name, c.id, servers); got != "" {
			t.Errorf("browserMCPRefusal(%q, %d) = %q, want it allowed", c.name, c.id, got)
		}
	}
}
