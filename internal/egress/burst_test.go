package egress

import (
	"context"
	"testing"
	"time"
)

// A burst takes one slot for all of its requests and pays for them afterwards.
func TestBurstLeavesTogetherAndPaysAfterwards(t *testing.T) {
	g := New(ProfileAggressive) // 15 requests a second: one slot is about 66 ms
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	release, err := g.Burst(ctx, "app.example.com", 6)
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited > 50*time.Millisecond {
		t.Fatalf("the first burst waited %s for a host nothing had been sent to", waited)
	}
	snap := g.Snapshot()
	if len(snap.Hosts) != 1 || snap.Hosts[0].Requests != 6 || snap.Hosts[0].InFlight != 6 {
		t.Fatalf("during the burst: %+v", snap.Hosts)
	}
	release()
	release() // giving it back twice must not count twice
	if snap = g.Snapshot(); snap.Hosts[0].InFlight != 0 {
		t.Fatalf("after the burst: %+v", snap.Hosts)
	}

	// Six requests went out in one slot, so the next one waits about six slots.
	next := time.Now()
	release, err = g.Burst(ctx, "app.example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if waited := time.Since(next); waited < 300*time.Millisecond {
		t.Fatalf("the request after a burst of six waited %s; the burst was not paid for", waited)
	}
}

func TestBurstIsFreeWhenTheGovernorIsOff(t *testing.T) {
	g := New(ProfileOff)
	for i := 0; i < 3; i++ {
		start := time.Now()
		release, err := g.Burst(context.Background(), "app.example.com", 20)
		if err != nil {
			t.Fatal(err)
		}
		release()
		if time.Since(start) > 20*time.Millisecond {
			t.Fatal("a burst waited with the governor off")
		}
	}
	if hosts := g.Snapshot().Hosts; len(hosts) != 0 {
		t.Fatalf("the governor tracked a host while off: %+v", hosts)
	}
}

func TestBurstStopsWaitingWhenTheContextEnds(t *testing.T) {
	g := New(ProfileQuiet)
	release, err := g.Burst(context.Background(), "app.example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	release()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := g.Burst(ctx, "app.example.com", 1); err == nil {
		t.Fatal("a burst that could not get its slot in time returned without an error")
	}
}
