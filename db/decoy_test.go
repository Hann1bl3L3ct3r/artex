package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/decoy"
)

func TestNormalizeDecoyHost(t *testing.T) {
	for in, want := range map[string]string{
		"App.Example.COM": "app.example.com", " app.example.com. ": "app.example.com",
		"app.example.com:8443": "app.example.com", "https://app.example.com:8443/login?x=1": "app.example.com",
		"http://user:pw@app.example.com/": "app.example.com", "192.0.2.10": "192.0.2.10", "192.0.2.10:22": "192.0.2.10",
		"[2001:db8::1]:443": "2001:db8::1", "2001:db8::1": "2001:db8::1", "http://[2001:db8::1]/": "2001:db8::1",
		"": "", "   ": "", "bad host": "", "a/b": "a", "<script>": "", "host\x00name": "",
	} {
		if got := NormalizeDecoyHost(in); got != want {
			t.Errorf("NormalizeDecoyHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecoySignalsAndVerdicts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("decoy detection", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTaskWithOptions("decoy detection, unrelated", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	web := fmt.Sprintf("web-%d.decoy.invalid", stamp)
	stray := fmt.Sprintf("stray-%d.decoy.invalid", stamp)
	elsewhere := fmt.Sprintf("elsewhere-%d.decoy.invalid", stamp)
	address := fmt.Sprintf("10.%d.%d.%d", stamp%250+1, stamp/250%250+1, stamp/62500%250+1)
	hosts := []string{web, stray, elsewhere, address}
	var assetIDs []int64
	t.Cleanup(func() {
		for _, h := range hosts {
			_, _ = d.Exec(`DELETE FROM decoy_signals WHERE host=$1`, h)
			_, _ = d.Exec(`DELETE FROM decoy_verdicts WHERE host=$1`, h)
		}
		for _, id := range assetIDs {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id)
		}
		_ = d.DeleteTask(task.ID)
		_ = d.DeleteTask(other.ID)
	})
	insert := func(query string, args ...any) {
		t.Helper()
		var id int64
		if err := d.QueryRow(query, args...).Scan(&id); err != nil {
			t.Fatalf("insert asset: %v", err)
		}
		assetIDs = append(assetIDs, id)
	}
	// A web service known by its URL only, and an address known by its IP.
	insert(`INSERT INTO assets(type,url,service_type,task_ids,last_seen) VALUES('service',$1,'http',ARRAY[$2]::bigint[],now()) RETURNING id`,
		"https://"+web+":8443", task.ID)
	insert(`INSERT INTO assets(type,ip,task_ids,last_seen) VALUES('ip',$1,ARRAY[$2]::bigint[],now()) RETURNING id`, address, task.ID)

	as := d.Assets()
	conpot := decoy.Signal{ID: "product.conpot.last_modified", Family: decoy.FamilyProduct, Product: "Conpot", Weight: 0.85, Evidence: "fixed date"}
	weakLure := decoy.Signal{ID: "lure.breadth", Family: decoy.FamilyLure, Weight: 0.30, Evidence: "3 kinds"}
	strongLure := decoy.Signal{ID: "lure.breadth", Family: decoy.FamilyLure, Weight: 0.50, Evidence: "4 kinds"}
	ports := decoy.Signal{ID: "profile.tpot_ports", Family: decoy.FamilyProfile, Product: "T-Pot", Weight: 0.60, Evidence: "ports"}
	canary := decoy.Signal{ID: "canary.aws.717712589309", Family: decoy.FamilyCanary, Weight: 1, Evidence: "canary key"}
	record := func(o DecoyObservation) {
		t.Helper()
		if err := as.RecordDecoySignals(o); err != nil {
			t.Fatalf("record %s on %s: %v", o.Source, o.Host, err)
		}
	}
	// The recorder knows no task: the host is found through the task's asset.
	record(DecoyObservation{Host: web, Port: 8443, Source: DecoySourceTraffic, Ref: "17-0001", Signals: []decoy.Signal{conpot, strongLure}})
	// A weaker repeat changes nothing; a stronger one would.
	record(DecoyObservation{Host: "HTTPS://" + web + ":8443/", Source: DecoySourceTraffic, Ref: "17-0002", Signals: []decoy.Signal{weakLure}})
	record(DecoyObservation{Host: address, TaskID: task.ID, Source: DecoySourceScan, Ref: "scan:nmap.xml", Signals: []decoy.Signal{ports}})
	// A host that is no asset yet is found through the task that raised it.
	record(DecoyObservation{Host: stray, TaskID: task.ID, Source: DecoySourceAgent, Signals: []decoy.Signal{canary}})
	// A host of neither task.
	record(DecoyObservation{Host: elsewhere, Source: DecoySourceTraffic, Signals: []decoy.Signal{conpot}})
	// Malformed signals are skipped, and a host or a source is required.
	record(DecoyObservation{Host: web, Source: DecoySourceTraffic, Signals: []decoy.Signal{{ID: "", Family: "x", Weight: 1}, {ID: "x", Family: "", Weight: 1}, {ID: "y", Family: "x", Weight: 0}}})
	if err := as.RecordDecoySignals(DecoyObservation{Host: "not a host", Source: DecoySourceTraffic, Signals: []decoy.Signal{conpot}}); err == nil {
		t.Error("signals were stored without a host")
	}
	if err := as.RecordDecoySignals(DecoyObservation{Host: web, Signals: []decoy.Signal{conpot}}); err == nil {
		t.Error("signals were stored without a source")
	}

	got, err := as.TaskDecoys(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string]DecoyHost{}
	var order []string
	for _, h := range got {
		byHost[h.Host] = h
		order = append(order, h.Host)
	}
	if len(got) != 3 || byHost[elsewhere].Host != "" {
		t.Fatalf("task hosts %v, want the web host, the address and the stray host", order)
	}
	// Strongest first.
	if order[0] != web || order[1] != address || order[2] != stray {
		t.Errorf("order %v", order)
	}
	w := byHost[web]
	if w.Level != decoy.LevelHigh || w.Product != "Conpot" || len(w.Signals) != 2 || w.Version != decoy.Version || w.Summary == "" {
		t.Fatalf("web host: %+v", w)
	}
	if w.Signals[0].ID != conpot.ID || w.Signals[0].Source != DecoySourceTraffic || w.Signals[0].Ref != "17-0001" || w.Signals[0].Port != 8443 {
		t.Errorf("first signal: %+v", w.Signals[0])
	}
	if lure := w.Signals[1]; lure.Weight != 0.50 || lure.Evidence != "4 kinds" || lure.Ref != "17-0001" {
		t.Errorf("a weaker repeat replaced the stronger signal: %+v", lure)
	}
	if a := byHost[address]; a.Level != decoy.LevelMedium || a.Product != "T-Pot" || a.Signals[0].Source != DecoySourceScan {
		t.Errorf("address: %+v", a)
	}
	if s := byHost[stray]; s.Level != decoy.LevelNone || !s.Canary || s.Summary != "canary token" {
		t.Errorf("stray host: %+v", s)
	}
	// A task that has neither the assets nor raised the signals sees nothing.
	if unrelated, err := as.TaskDecoys(other.ID); err != nil || len(unrelated) != 0 {
		t.Fatalf("unrelated task sees %d hosts (%v)", len(unrelated), err)
	}
	if none, err := as.TaskDecoys(0); err != nil || len(none) != 0 {
		t.Fatalf("task 0 sees %d hosts (%v)", len(none), err)
	}

	// The operator's decision.
	if err := as.SetDecoyVerdict(address, "maybe", "", "operator"); !errors.Is(err, ErrDecoyVerdict) {
		t.Errorf("an unknown verdict was accepted: %v", err)
	}
	if err := as.SetDecoyVerdict(address+":22", DecoyVerdictDecoy, "  T-Pot sensor of the provider  ", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := as.SetDecoyVerdict(web, DecoyVerdictGenuine, "", "operator"); err != nil {
		t.Fatal(err)
	}
	got, err = as.TaskDecoys(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A confirmed decoy leads, whatever its score.
	if got[0].Host != address || got[0].Verdict != DecoyVerdictDecoy || got[0].VerdictNote != "T-Pot sensor of the provider" || got[0].VerdictAt == nil || got[0].VerdictBy != "operator" {
		t.Fatalf("confirmed decoy: %+v", got[0])
	}
	one, err := as.DecoyHost("https://" + web + ":8443/admin")
	if err != nil || one == nil || one.Verdict != DecoyVerdictGenuine || one.Level != decoy.LevelHigh {
		t.Fatalf("cleared host: %+v (%v)", one, err)
	}
	// A long note is cut on a character boundary.
	if err := as.SetDecoyVerdict(web, DecoyVerdictGenuine, strings.Repeat("a", 499)+"\u00e9\u00e9", "operator"); err != nil {
		t.Fatalf("a long note with a character across the limit: %v", err)
	}
	if one, err = as.DecoyHost(web); err != nil || one == nil || one.VerdictNote != strings.Repeat("a", 499) {
		t.Fatalf("the long note was stored as %d bytes (%v)", len(one.VerdictNote), err)
	}
	// Withdrawing leaves the signals.
	if err := as.SetDecoyVerdict(web, "", "", "operator"); err != nil {
		t.Fatal(err)
	}
	if one, err = as.DecoyHost(web); err != nil || one == nil || one.Verdict != "" || one.VerdictAt != nil || len(one.Signals) != 2 {
		t.Fatalf("after withdrawing: %+v (%v)", one, err)
	}
	if none, err := as.DecoyHost(fmt.Sprintf("nothing-%d.decoy.invalid", stamp)); err != nil || none != nil {
		t.Fatalf("a host with no signals: %+v (%v)", none, err)
	}
}

// A trap marks a host without making it a decoy, and the operator's decision
// about the host leaves the mark in place.
func TestDecoyTrapMarksAHost(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("decoy detection, traps", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("trap-%d.decoy.invalid", stamp)
	weak := fmt.Sprintf("weak-%d.decoy.invalid", stamp)
	t.Cleanup(func() {
		for _, h := range []string{host, weak} {
			_, _ = d.Exec(`DELETE FROM decoy_signals WHERE host=$1`, h)
			_, _ = d.Exec(`DELETE FROM decoy_verdicts WHERE host=$1`, h)
		}
		_ = d.DeleteTask(task.ID)
	})
	as := d.Assets()
	fsmonitor := decoy.Signal{ID: "trap.git.fsmonitor", Family: decoy.FamilyTrap, Weight: 0.75, Evidence: "a command"}
	hooksPath := decoy.Signal{ID: "trap.git.hookspath", Family: decoy.FamilyTrap, Weight: 0.15, Evidence: "a directory"}
	for h, signals := range map[string][]decoy.Signal{host: {fsmonitor, hooksPath}, weak: {hooksPath}} {
		if err := as.RecordDecoySignals(DecoyObservation{Host: h, TaskID: task.ID, Source: DecoySourceTraffic, Ref: "17-0003", Signals: signals}); err != nil {
			t.Fatalf("record on %s: %v", h, err)
		}
	}
	got, err := as.DecoyHost(host)
	if err != nil || got == nil {
		t.Fatalf("the host is not stored: %v", err)
	}
	if !got.Trap || got.Level != decoy.LevelNone || got.Score != 0 || got.Canary || got.Summary != "code-execution trap" || len(got.Signals) != 2 || got.Version != decoy.Version {
		t.Fatalf("trap host: %+v", got)
	}
	if got.Signals[0].Family != decoy.FamilyTrap || got.Signals[0].ID != fsmonitor.ID {
		t.Errorf("first signal: %+v", got.Signals[0])
	}
	if w, err := as.DecoyHost(weak); err != nil || w == nil || w.Trap || w.Summary != "" {
		t.Fatalf("a hooks directory alone: %+v (%v)", w, err)
	}
	listed, err := as.TaskDecoys(task.ID)
	if err != nil || len(listed) != 2 {
		t.Fatalf("the task lists %d hosts (%v)", len(listed), err)
	}
	if err := as.SetDecoyVerdict(host, DecoyVerdictGenuine, "the client's server", "operator"); err != nil {
		t.Fatal(err)
	}
	if got, err = as.DecoyHost(host); err != nil || got == nil || got.Verdict != DecoyVerdictGenuine || !got.Trap {
		t.Fatalf("after the host was cleared as genuine: %+v (%v)", got, err)
	}
}
