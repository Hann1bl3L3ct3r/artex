package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/decoy"
)

// A key ID of the current format that encodes account 717712589309, one of
// the accounts that issue canarytokens.org keys. It is not a credential.
const testCanaryKeyID = "AKIAKOGYBAH6QBNKKPGD"

func callDecoyCheck(t *testing.T, ts *ToolSet, payload map[string]any) (map[string]any, string) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := ts.decoyCheck().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("decoy_check: %v", err)
	}
	text := res.Flatten()
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return out, text
}

func TestParseNmapKeepsTheProductOfAService(t *testing.T) {
	parsed, err := parseScanOutput([]byte(`<?xml version="1.0"?>
<nmaprun><host>
  <address addr="198.51.100.77" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="Dionaea honeypot ftpd"/></port>
    <port protocol="tcp" portid="64295"><state state="open"/><service name="ssh" product="OpenSSH" version="9.2p1"/></port>
    <port protocol="tcp" portid="64297"><state state="open"/><service name="http" product="nginx"/></port>
  </ports>
</host></nmaprun>`), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	var ftp, ip *assetInputItem
	for i := range parsed.assets {
		switch item := &parsed.assets[i]; {
		case item.Type == "service" && item.Port == 21:
			ftp = item
		case item.Type == "ip":
			ip = item
		}
	}
	if ftp == nil || ftp.scanProduct != "Dionaea honeypot ftpd" {
		t.Fatalf("the product of the FTP service was dropped: %+v", ftp)
	}
	if ip == nil || len(ip.OpenPorts) != 3 {
		t.Fatalf("the address and its ports: %+v", ip)
	}
	// The product is not part of what an agent may send to insert_assets.
	raw, _ := json.Marshal(ftp)
	if strings.Contains(string(raw), "Dionaea") {
		t.Fatalf("the scanner's product leaked into the insert_assets form: %s", raw)
	}
}

func TestDecoyCheckWithoutAStore(t *testing.T) {
	ts := NewToolSet(nil, "")

	out, text := callDecoyCheck(t, ts, map[string]any{
		"host":    "https://files.example.com/home/deploy/.aws/credentials",
		"content": "[default]\naws_access_key_id = " + testCanaryKeyID + "\naws_secret_access_key = x\n",
	})
	matched, _ := out["matched"].([]any)
	if out["host"] != "files.example.com" || len(matched) != 1 || !strings.Contains(fmt.Sprint(out["advice"]), "Do not use the credential") {
		t.Fatalf("a canary key was not recognised: %s", text)
	}
	if strings.Contains(text, testCanaryKeyID) {
		t.Fatalf("the answer repeats the key ID: %s", text)
	}

	out, text = callDecoyCheck(t, ts, map[string]any{"host": "198.51.100.77", "port": 22, "content": "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2\nroot@svr04:~# "})
	if matched, _ := out["matched"].([]any); len(matched) != 2 || !strings.Contains(fmt.Sprint(out["advice"]), "signal, not proof") {
		t.Fatalf("honeypot defaults were not recognised: %s", text)
	}

	out, text = callDecoyCheck(t, ts, map[string]any{"host": "198.51.100.78", "content": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"})
	if matched, _ := out["matched"].([]any); len(matched) != 0 || !strings.Contains(fmt.Sprint(out["advice"]), "does not mean the host is genuine") {
		t.Fatalf("an ordinary banner: %s", text)
	}

	for _, bad := range []map[string]any{
		{"host": "", "content": "x"},
		{"host": "not a host", "content": "x"},
		{"host": "198.51.100.78", "content": "  "},
	} {
		if _, text := callDecoyCheck(t, ts, bad); !strings.Contains(text, "is required") {
			t.Errorf("decoy_check(%v) = %s, want a refusal", bad, text)
		}
	}
}

func TestDecoyStatus(t *testing.T) {
	cases := []struct {
		host db.DecoyHost
		want string
	}{
		{db.DecoyHost{Level: decoy.LevelHigh}, "possible decoy"},
		{db.DecoyHost{Level: decoy.LevelLow, Canary: true}, "possible decoy"},
		{db.DecoyHost{Canary: true}, "canary token found"},
		{db.DecoyHost{Level: decoy.LevelLow, Verdict: db.DecoyVerdictDecoy}, "confirmed decoy"},
		{db.DecoyHost{Verdict: db.DecoyVerdictDecoy}, "confirmed decoy"},
		{db.DecoyHost{Level: decoy.LevelHigh, Canary: true, Verdict: db.DecoyVerdictGenuine}, ""},
		{db.DecoyHost{}, ""},
		// A trap is about the content, whatever the host turns out to be.
		{db.DecoyHost{Trap: true}, "serves a code-execution trap"},
		{db.DecoyHost{Trap: true, Canary: true}, "serves a code-execution trap"},
		{db.DecoyHost{Level: decoy.LevelMedium, Trap: true}, "possible decoy, serves a code-execution trap"},
		{db.DecoyHost{Trap: true, Verdict: db.DecoyVerdictGenuine}, "genuine host that serves a code-execution trap"},
		{db.DecoyHost{Level: decoy.LevelHigh, Trap: true, Verdict: db.DecoyVerdictDecoy}, "confirmed decoy"},
	}
	for _, c := range cases {
		if got := decoyStatus(c.host); got != c.want {
			t.Errorf("decoyStatus(%+v) = %q, want %q", c.host, got, c.want)
		}
	}
}

func TestDecoySignalsReachTheOverview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("decoy overview", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UnixNano()
	address := fmt.Sprintf("10.%d.%d.%d", stamp%250+1, stamp/250%250+1, stamp/62500%250+1)
	bait := fmt.Sprintf("bait-%d.decoy.invalid", stamp)
	t.Cleanup(func() {
		for _, h := range []string{address, bait} {
			_, _ = d.Exec(`DELETE FROM decoy_signals WHERE host=$1`, h)
			_, _ = d.Exec(`DELETE FROM decoy_verdicts WHERE host=$1`, h)
		}
		_, _ = d.Exec(`DELETE FROM assets WHERE ip=$1`, address)
		_ = d.DeleteTask(task.ID)
	})

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.taskID = task.ID

	// A scan: nmap names the FTP service as a honeypot, and the address has
	// the two ports of a honeypot platform open.
	parsed, err := parseScanOutput([]byte(`<?xml version="1.0"?>
<nmaprun><host>
  <address addr="`+address+`" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="Dionaea honeypot ftpd"/></port>
    <port protocol="tcp" portid="64295"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="64297"><state state="open"/><service name="unknown"/></port>
  </ports>
</host></nmaprun>`), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	var sum scanSummary
	ts.persistParsedScanAssets(parsed.assets, parsed.format, "out/nmap.xml", &sum)
	if len(sum.Errors) != 0 || sum.InsertedAssets == 0 {
		t.Fatalf("scan ingest: %+v", sum)
	}
	host, err := d.Assets().DecoyHost(address)
	if err != nil || host == nil {
		t.Fatalf("no signals were recorded for the scanned address (%v)", err)
	}
	found := map[string]db.DecoySignal{}
	for _, sig := range host.Signals {
		found[sig.ID] = sig
	}
	if found["scanner.nmap"].Product != "Dionaea" || found["scanner.nmap"].Source != db.DecoySourceScan || found["scanner.nmap"].Ref != "scan:nmap.xml" {
		t.Errorf("the scanner's identification: %+v", found["scanner.nmap"])
	}
	if found["profile.tpot_ports"].Weight == 0 || host.Level != decoy.LevelHigh {
		t.Errorf("the port profile, or what the two add up to: %+v", host)
	}

	// A canary token an agent checked, on a host that is no asset.
	out, text := callDecoyCheck(t, ts, map[string]any{"host": bait, "content": "aws_access_key_id=" + testCanaryKeyID})
	if out["host_status"] != "canary token found" || out["store_error"] != nil {
		t.Fatalf("decoy_check did not record the token: %s", text)
	}

	rows, total, err := ts.decoyOverview()
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("overview: %d of %d rows (%v): %v", len(rows), total, err, rows)
	}
	if rows[0]["host"] != address || rows[0]["status"] != "possible decoy" || rows[0]["product"] != "Dionaea" {
		t.Errorf("first row: %v", rows[0])
	}
	if rows[1]["host"] != bait || rows[1]["status"] != "canary token found" || rows[1]["level"] != nil {
		t.Errorf("second row: %v", rows[1])
	}
	if signals, _ := rows[0]["signals"].([]string); len(signals) == 0 {
		t.Errorf("the row carries no reasons: %v", rows[0])
	}

	// The operator's decision changes what agents are told.
	if err := d.Assets().SetDecoyVerdict(address, db.DecoyVerdictDecoy, "provider sensor", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().SetDecoyVerdict(bait, db.DecoyVerdictGenuine, "", "operator"); err != nil {
		t.Fatal(err)
	}
	rows, total, err = ts.decoyOverview()
	if err != nil || total != 1 || rows[0]["status"] != "confirmed decoy" || rows[0]["operator_note"] != "provider sensor" {
		t.Fatalf("after the operator decided: %d rows (%v): %v", total, err, rows)
	}
}
