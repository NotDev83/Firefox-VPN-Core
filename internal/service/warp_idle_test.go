package service

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// fakeWarp makes this test binary stand in for the WARP engine: "ready"
// has a tunnel and keeps it; "drop" loses it a moment later.
const fakeWarp = "ARMAN_VPN_TEST_FAKE_WARP"

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeWarp); mode != "" {
		fmt.Println("[2026-12-02T12:00:00Z INFO  aether::socks] [+] socks5 server listening on 127.0.0.1:1")
		if mode == "drop" {
			time.Sleep(400 * time.Millisecond)
			fmt.Println("[2026-12-02T12:00:01Z WARN  aether::masque] [-] MASQUE tunnel ended: test; reconnecting")
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// startFakeWarp runs the fake engine as WARP, carrying the connections,
// with a short grace.
func startFakeWarp(t *testing.T, mode string, grace time.Duration) *Daemon {
	t.Helper()
	d := newTestDaemon(t)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeWarp, mode)
	warp.SetBinary(bin)
	oldGrace, oldCheck := warpIdleGrace, warpIdleCheck
	warpIdleGrace, warpIdleCheck = grace, 50*time.Millisecond
	t.Cleanup(func() {
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpIdleGrace, warpIdleCheck = oldGrace, oldCheck
	})
	if _, err := warp.Default.StartWith(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true)
	return d
}

// waitWarp reports whether the engine runs after up to wait, as running
// expects: it returns as soon as it does.
func waitWarp(running bool, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if (warp.Default.Address() != "") == running {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Turned off, WARP's tunnel is kept for the grace: on again within it, it
// stays; off for longer, it stops.
func TestWarpKeptWhileBrieflyOff(t *testing.T) {
	d := startFakeWarp(t, "ready", 600*time.Millisecond)
	d.setOn(false)
	time.Sleep(200 * time.Millisecond)
	d.setOn(true)
	if waitWarp(false, time.Second) {
		t.Fatal("WARP stopped although the proxy was on again within the grace")
	}
	d.setOn(false)
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("WARP still runs after the grace")
	}
	if warpActive.Load() {
		t.Fatal("still marked as carrying the connections")
	}
}

// A tunnel that ends while the proxy is off is not searched for again:
// the engine stops at once, whatever is left of the grace.
func TestWarpStopsWhenTunnelEndsWhileOff(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	d.setOn(false)
	if !waitWarp(false, 3*time.Second) {
		t.Fatal("WARP still runs after its tunnel ended while off")
	}
}

// A network change while the proxy is off stops the WARP kept for it.
func TestWarpStopsOnNetworkChangeWhileOff(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Minute)
	d.setOn(false)
	d.networkChange(true)
	if !waitWarp(false, time.Second) {
		t.Fatal("WARP still runs after the network changed while off")
	}
}

// A connection while WARP carries the connections but has no tunnel does
// not wait on that engine: it is stopped, and the connection decides anew.
func TestWarpWithoutTunnelStartsAgain(t *testing.T) {
	d := startFakeWarp(t, "drop", time.Minute)
	deadline := time.Now().Add(3 * time.Second)
	for warp.Default.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("the fake tunnel did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.cfg.Network.WarpEnabled = true
	var throughWarp bool
	_, err := d.connectWithWarp(context.Background(), func() (*proxy.Controller, error) {
		throughWarp = warpActive.Load()
		return nil, nil
	})
	if err != nil || throughWarp {
		t.Fatalf("connected through the engine without a tunnel: err=%v", err)
	}
	if warp.Default.Address() != "" {
		t.Fatal("the engine without a tunnel still runs")
	}
}

// Back from "always through WARP" to Automatic, the next connection tries
// directly first again: the WARP the other mode used is not kept on.
func TestWarpAlwaysToAutomaticTriesDirectly(t *testing.T) {
	startFakeWarp(t, "ready", time.Minute)
	n := config.Network{WarpEnabled: true, WarpAlways: true}
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	warpActive.Store(true) // the "always" connection went through WARP
	if err := configureAPIRelay(n); err != nil || !warpActive.Load() {
		t.Fatalf("the same mode applied again dropped WARP: err=%v", err)
	}
	n.WarpAlways = false
	if err := configureAPIRelay(n); err != nil {
		t.Fatal(err)
	}
	if warpActive.Load() {
		t.Fatal("back on Automatic, the connections still go through WARP")
	}
	if warp.Default.Address() == "" {
		t.Fatal("the engine was stopped; it stays for a direct connection that fails")
	}
	t.Cleanup(func() { _ = configureAPIRelay(config.Network{}) })
}

// A stop forgets that WARP carried the connections: the phone's process
// hosts the next start, which found it set with no engine, never started
// one, and sent every connection to its closed port.
func TestWarpForgottenAfterShutdown(t *testing.T) {
	d := newTestDaemon(t)
	d.mu.Lock()
	d.cfg.Dashboard.Listen = "127.0.0.1:0"
	d.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- d.Run() }()
	warpActive.Store(true)
	t.Cleanup(func() { warpActive.Store(false) })
	d.Shutdown()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return")
	}
	if warpActive.Load() {
		t.Fatal("WARP is still taken for carrying the connections")
	}
}
