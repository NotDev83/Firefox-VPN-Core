package warp

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// fakeEngine makes this test binary stand in for the engine: run with it
// set, it says no gateway answers after a moment, as a whole failed scan
// does, and waits to be ended.
const fakeEngine = "ARMAN_VPN_TEST_FAKE_WARP"

func TestMain(m *testing.M) {
	if os.Getenv(fakeEngine) == "no-gateway" {
		time.Sleep(300 * time.Millisecond)
		fmt.Println("[2026-12-02T12:00:00Z WARN  aether::masque] [-] no usable MASQUE gateway found: test")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// superviseWay runs supervise on the fake engine with two ways, calls
// during while the first scan runs, and returns the way the engine is on
// a moment after that scan failed.
func superviseWay(t *testing.T, during func()) int32 {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, "no-gateway")
	ways := []evasion.Tunnel{{Name: "plain"}, {Name: "fragment"}}
	e := &Engine{}
	e.ways.Store(&ways)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go e.supervise(ctx, bin, t.TempDir(), "127.0.0.1:1", ways, 0, done, make(chan struct{}))
	time.Sleep(100 * time.Millisecond)
	during()
	time.Sleep(time.Second) // the scan fails at 300 ms; the next way would start at once
	way := e.way.Load()
	cancel()
	<-done
	return way
}

// A scan that found no gateway moves on to the next way, unless the
// network went away meanwhile: then the same way is tried again.
func TestSuperviseWayAfterNetworkLoss(t *testing.T) {
	if way := superviseWay(t, func() {}); way != 1 {
		t.Fatalf("no gateway on a steady network: way %d, want the next one", way)
	}
	if way := superviseWay(t, NoteNetworkLost); way != 0 {
		t.Fatalf("no gateway while the network was away: way %d, want the same one", way)
	}
}
