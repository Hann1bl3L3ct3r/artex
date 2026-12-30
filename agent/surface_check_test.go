package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/probe"
	"github.com/Autumn-27/artex/verify"
)

type fakeProber struct {
	result *probe.Result
	err    error
	taskID int64
	in     probe.Input
	calls  int
}

func (f *fakeProber) Run(_ context.Context, taskID int64, in probe.Input) (*probe.Result, error) {
	f.calls++
	f.taskID, f.in = taskID, in
	return f.result, f.err
}

func withProber(t *testing.T, f *fakeProber) {
	t.Helper()
	prev := SurfaceProbe
	if f == nil {
		SurfaceProbe = nil
	} else {
		SurfaceProbe = f
	}
	t.Cleanup(func() { SurfaceProbe = prev })
}

func TestSurfaceCheckPassesTheRequestAndTheResult(t *testing.T) {
	claim := verify.Claim{
		Class: "cors_misconfiguration", Oracle: verify.OracleCORSGrant, ProofTrafficID: "1700000000-0001",
		Inject: &verify.Inject{Find: "abcdefghijkl.example.org", Template: "${ORIGIN_HOST}"},
	}
	f := &fakeProber{result: &probe.Result{
		Check: probe.CheckCORS, Target: "https://app.example.com/api/me", Verdict: probe.VerdictFinding,
		Summary: "The page grants a foreign origin access with credentials.",
		Steps:   []*probe.Step{{What: "a foreign origin", Status: 200, Seen: "granted", TrafficID: "1700000000-0001", Hit: true}},
		Claims:  []probe.ReadyClaim{{Title: "Any origin is granted access", Claim: claim}},
		Notes:   []string{"A claim above is ready for report_finding."},
	}}
	withProber(t, f)
	ts := &ToolSet{}
	ts.SetTaskID(42)

	out, text := callWithRun(t, ts.surfaceCheck(), RunInfo{TaskID: 42}, map[string]any{
		"check": "cors", "url": "https://app.example.com/api/me", "headers": map[string]string{"Cookie": "sid=1"},
	})
	if f.taskID != 42 || f.in.Check != "cors" || f.in.URL != "https://app.example.com/api/me" || f.in.Headers["Cookie"] != "sid=1" {
		t.Fatalf("the check got task %d, input %+v", f.taskID, f.in)
	}
	if out["verdict"] != "finding" || out["target"] != "https://app.example.com/api/me" {
		t.Fatalf("output = %s", text)
	}
	claims, _ := out["claims"].([]any)
	if len(claims) != 1 {
		t.Fatalf("claims = %s", text)
	}
	// The claim is in the form report_finding takes.
	got, _ := claims[0].(map[string]any)["claim"].(map[string]any)
	if got["oracle"] != "cors_grant" || got["proof_traffic_id"] != "1700000000-0001" {
		t.Errorf("claim = %v", got)
	}
	if _, ok := out["zones"]; ok {
		t.Errorf("a check without a zone shows zones: %s", text)
	}

	// Every parameter reaches the check.
	callWithRun(t, ts.surfaceCheck(), RunInfo{}, map[string]any{
		"check": "zone_transfer", "host": "corp.example.com", "nameserver": "ns1.example.net", "param": "next", "bucket": "assets",
	})
	if f.in.Host != "corp.example.com" || f.in.NameServer != "ns1.example.net" || f.in.Param != "next" || f.in.Bucket != "assets" {
		t.Errorf("input = %+v", f.in)
	}
}

func TestSurfaceCheckRefusals(t *testing.T) {
	ts := &ToolSet{}

	t.Run("outside a task", func(t *testing.T) {
		f := &fakeProber{result: &probe.Result{}}
		withProber(t, f)
		_, text := callWithRun(t, ts.surfaceCheck(), RunInfo{}, map[string]any{"check": "tls", "host": "mail.example.com"})
		if !strings.Contains(text, "inside a task") || f.calls != 0 {
			t.Errorf("text = %q, calls = %d", text, f.calls)
		}
		// The run's own task is used when the tool set has none.
		callWithRun(t, ts.surfaceCheck(), RunInfo{TaskID: 7}, map[string]any{"check": "tls", "host": "mail.example.com"})
		if f.calls != 1 || f.taskID != 7 {
			t.Errorf("calls = %d, task = %d", f.calls, f.taskID)
		}
	})

	t.Run("a request the check cannot act on", func(t *testing.T) {
		withProber(t, &fakeProber{err: &probe.InputError{Detail: "url is required for check cors"}})
		_, text := callWithRun(t, ts.surfaceCheck(), RunInfo{TaskID: 7}, map[string]any{"check": "cors"})
		if !strings.Contains(text, "url is required for check cors") {
			t.Errorf("text = %q", text)
		}
		withProber(t, &fakeProber{err: errors.New("boom")})
		_, text = callWithRun(t, ts.surfaceCheck(), RunInfo{TaskID: 7}, map[string]any{"check": "cors"})
		if !strings.Contains(text, "the check could not run: boom") {
			t.Errorf("text = %q", text)
		}
	})

	t.Run("not wired", func(t *testing.T) {
		withProber(t, nil)
		_, text := callWithRun(t, ts.surfaceCheck(), RunInfo{TaskID: 7}, map[string]any{"check": "cors"})
		if !strings.Contains(text, "not available") {
			t.Errorf("text = %q", text)
		}
		res, err := ts.surfaceCheck().Call(context.Background(), []byte(`{"check":7}`), nil)
		if err != nil || !strings.Contains(res.Flatten(), "invalid arguments") {
			t.Errorf("bad arguments: %v %q", err, res.Flatten())
		}
	})
}

func TestSurfaceCheckWritesAZoneToTheWorkingDirectory(t *testing.T) {
	info, _, outside := helperDirs(t)
	records := []verify.ZoneRecord{{Name: "corp.example.com.", TTL: 3600, Type: "SOA", Data: "ns1.corp.example.com. root.corp.example.com. 7"}}
	for i := 0; i < 40; i++ {
		records = append(records, verify.ZoneRecord{Name: fmt.Sprintf("host%d.corp.example.com.", i), TTL: 60, Type: "A", Data: fmt.Sprintf("10.0.0.%d", i)})
	}
	records = append(records, verify.ZoneRecord{Name: "empty.corp.example.com.", TTL: 60, Type: "TYPE999"})
	zone := probe.Zone{Zone: "corp.example.com", Server: "ns1.example.net:53", Records: records}
	result := func() *probe.Result {
		return &probe.Result{Check: probe.CheckZoneTransfer, Target: "corp.example.com", Verdict: probe.VerdictFinding, Zones: []probe.Zone{zone}}
	}
	withProber(t, &fakeProber{result: result()})
	ts := &ToolSet{}
	ts.SetTaskID(3)

	out, text := callWithRun(t, ts.surfaceCheck(), info, map[string]any{"check": "zone_transfer", "host": "corp.example.com"})
	zones, _ := out["zones"].([]any)
	if len(zones) != 1 {
		t.Fatalf("zones = %s", text)
	}
	got := zones[0].(map[string]any)
	const name = "zone_corp.example.com_ns1.example.net_53.txt"
	if got["file"] != name || got["records"] != float64(42) || got["server"] != "ns1.example.net:53" {
		t.Fatalf("zone = %v", got)
	}
	if types := got["types"].(map[string]any); types["A"] != float64(40) || types["SOA"] != float64(1) {
		t.Errorf("types = %v", types)
	}
	sample := got["sample"].([]any)
	if len(sample) != zoneSampleRecords || sample[1] != "host0.corp.example.com. 60 A 10.0.0.0" || !strings.Contains(fmt.Sprint(got["note"]), "first 30 of 42") {
		t.Errorf("sample = %v, note = %v", sample, got["note"])
	}
	written, err := os.ReadFile(filepath.Join(info.WorkDir, name))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(written), "\n"), "\n")
	if len(lines) != 42 || lines[41] != "empty.corp.example.com. 60 TYPE999" {
		t.Errorf("file has %d lines, last %q", len(lines), lines[len(lines)-1])
	}
	if stat, err := os.Stat(filepath.Join(info.WorkDir, name)); err != nil || stat.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("mode = %v, err = %v", stat.Mode(), err)
	}

	// A second transfer does not write over the first.
	out, _ = callWithRun(t, ts.surfaceCheck(), info, map[string]any{"check": "zone_transfer", "host": "corp.example.com"})
	if file := out["zones"].([]any)[0].(map[string]any)["file"]; file != "zone_corp.example.com_ns1.example.net_53_2.txt" {
		t.Errorf("second file = %v", file)
	}

	// A link of the expected name that points outside is not written through.
	victim := filepath.Join(outside, "victim.txt")
	mustWrite(t, victim, "untouched")
	other := probe.Zone{Zone: "other.example.com", Server: "ns1.example.net:53", Records: records[:2]}
	link := filepath.Join(info.WorkDir, "zone_other.example.com_ns1.example.net_53.txt")
	if err := os.Symlink(victim, link); err == nil {
		withProber(t, &fakeProber{result: &probe.Result{Check: probe.CheckZoneTransfer, Verdict: probe.VerdictFinding, Zones: []probe.Zone{other}}})
		out, _ = callWithRun(t, ts.surfaceCheck(), info, map[string]any{"check": "zone_transfer", "host": "other.example.com"})
		if file := out["zones"].([]any)[0].(map[string]any)["file"]; file != "zone_other.example.com_ns1.example.net_53_2.txt" {
			t.Errorf("file next to a link = %v", file)
		}
		if b, _ := os.ReadFile(victim); string(b) != "untouched" {
			t.Errorf("the file outside was written: %q", b)
		}
	}

	// Without a working directory the sample is still shown.
	withProber(t, &fakeProber{result: result()})
	out, _ = callWithRun(t, ts.surfaceCheck(), RunInfo{}, map[string]any{"check": "zone_transfer", "host": "corp.example.com"})
	bare := out["zones"].([]any)[0].(map[string]any)
	if _, ok := bare["file"]; ok || len(bare["sample"].([]any)) != zoneSampleRecords {
		t.Errorf("zone without a directory = %v", bare)
	}

	for in, want := range map[string]string{
		"corp.example.com":   "corp.example.com",
		"ns1.example.net:53": "ns1.example.net_53",
		"../../etc/passwd":   "_._.__etc_passwd",
		"a b\x00c.":          "a_b_c",
		"[2001:db8::1]:53":   "_2001_db8__1__53",
	} {
		if got := fileWord(in); got != want {
			t.Errorf("fileWord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSurfaceCheckIsOfferedOnlyWhenWired(t *testing.T) {
	ts := &ToolSet{}
	tools := []actool.CoreTool{ts.decoyCheck(), ts.surfaceCheck()}
	withProber(t, nil)
	if got := toolNames(surfaceCheckTools(tools)); got != "decoy_check" {
		t.Errorf("not wired: %q", got)
	}
	withProber(t, &fakeProber{})
	if got := toolNames(surfaceCheckTools(tools)); got != "decoy_check surface_check" {
		t.Errorf("wired: %q", got)
	}
	if got := toolNames(surfaceCheckTools(tools[:1])); got != "decoy_check" {
		t.Errorf("a tool the agent is not bound to was added: %q", got)
	}
	for _, list := range [][]actool.CoreTool{ts.WorkerTools(), ts.MainAgentTools()} {
		if !strings.Contains(" "+toolNames(list)+" ", " surface_check ") {
			t.Errorf("surface_check is missing from a default set")
		}
	}
	if strings.Contains(" "+toolNames(ts.PlannerTools())+" ", " surface_check ") {
		t.Errorf("the planner sends no requests and does not get surface_check")
	}
}
