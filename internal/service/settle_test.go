package service

import (
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
)

// A test that fails while the network settles runs again until it passes;
// once the network has settled, a failure stays.
func TestSettleTest(t *testing.T) {
	old := testSettleRetry
	testSettleRetry = time.Millisecond
	t.Cleanup(func() { testSettleRetry = old })
	failed := proxy.ConnectionTestResult{Error: "the test site did not answer"}
	passed := proxy.ConnectionTestResult{OK: true}

	runs := 0
	got := settleTest(failed, func() bool { return true }, func() (proxy.ConnectionTestResult, bool) {
		runs++
		if runs < 3 {
			return failed, true
		}
		return passed, true
	})
	if !got.OK || runs != 3 {
		t.Fatalf("while settling: ok=%t after %d runs", got.OK, runs)
	}

	runs = 0
	got = settleTest(failed, func() bool { return false }, func() (proxy.ConnectionTestResult, bool) {
		runs++
		return passed, true
	})
	if got.OK || runs != 0 {
		t.Fatalf("settled: ok=%t after %d runs", got.OK, runs)
	}

	settling := 2
	got = settleTest(failed, func() bool { settling--; return settling >= 0 }, func() (proxy.ConnectionTestResult, bool) {
		return failed, true
	})
	if got.OK {
		t.Fatal("a failure that outlasts the settling passed")
	}

	got = settleTest(failed, func() bool { return true }, func() (proxy.ConnectionTestResult, bool) {
		return proxy.ConnectionTestResult{}, false
	})
	if got.Error != failed.Error {
		t.Fatalf("given up: %+v", got)
	}
}
