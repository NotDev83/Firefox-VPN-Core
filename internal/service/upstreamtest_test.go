package service

import "testing"

// A failure is said in a few words, whatever the layers around it.
func TestUpstreamTestReason(t *testing.T) {
	for in_, want := range map[string]string{
		`Get "https://www.cloudflare.com/cdn-cgi/trace": socks connect tcp 127.0.0.1:10804->www.cloudflare.com:443: dial tcp 127.0.0.1:10804: connectex: No connection could be made because the target machine actively refused it.`: "connection refused",
		`dial tcp 10.0.0.1:1080: i/o timeout`: "timed out",
		`socks connect tcp 127.0.0.1:1080->www.cloudflare.com:443: username/password authentication failed`:                     "wrong username or password",
		`HTTP proxy 127.0.0.1:8080: the proxy wants a username and password, or other ones (407 Proxy Authentication Required)`: "wrong username or password",
		`not a SOCKS5 or HTTP proxy`: "not a SOCKS5 or HTTP proxy",
		`something: odd`:             "odd",
	} {
		if got := upstreamTestReason(in_); got != want {
			t.Errorf("%q: %q", in_, got)
		}
	}
}

// A WARP test's failure is said in a few words too.
func TestWarpTestReason(t *testing.T) {
	for in_, want := range map[string]string{
		`Get "https://www.cloudflare.com/cdn-cgi/trace": socks connect tcp 127.0.0.1:10830->www.cloudflare.com:443: unknown error general SOCKS server failure`:            "WARP's tunnel did not carry the request",
		`Get "https://www.cloudflare.com/cdn-cgi/trace": dial tcp 127.0.0.1:10830: connectex: No connection could be made because the target machine actively refused it.`: "the WARP engine is not running",
		`Get "https://www.cloudflare.com/cdn-cgi/trace": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`:                                       "timed out",
	} {
		if got := warpTestReason(in_); got != want {
			t.Errorf("%q: %q", in_, got)
		}
	}
}
