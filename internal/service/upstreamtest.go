package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/resolver"
)

// The upstream proxy's health test (POST /api/upstream-proxy/test): the
// proxy the app's form holds, saved or not, is asked which of SOCKS5 and
// HTTP CONNECT it speaks, and then for Cloudflare's trace through it: does
// it carry anything, where does it leave, and how fast.

const upstreamTestTimeout = 40 * time.Second

type upstreamTestRequest struct {
	Type     string `json:"type"`
	Address  string `json:"address"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type upstreamTestResult struct {
	OK bool `json:"ok"`
	// Stage is where it failed: "address" (not a proxy's address) or
	// "proxy" (nothing came back through it).
	Stage string `json:"stage,omitempty"`
	// Error is why, in a few words (upstreamTestReason).
	Error string `json:"error,omitempty"`
	// Kinds are what the proxy speaks: "socks5", "http", or both.
	Kinds []string `json:"kinds,omitempty"`
	// MS is the trace's time through the proxy; IP and Country where the
	// proxy's traffic leaves.
	MS      int64  `json:"ms,omitempty"`
	IP      string `json:"ip,omitempty"`
	Country string `json:"country,omitempty"`
}

func (s *dashboardServer) handleUpstreamTest(w http.ResponseWriter, r *http.Request) {
	var in upstreamTestRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	cfg := s.d.config()
	// As saving it would: cleaned, and a pasted socks5:// or http:// says
	// its kind.
	n := config.SettleUpstreamProxy(config.Network{}, config.Network{
		UpstreamProxyType:     in.Type,
		UpstreamProxy:         in.Address,
		UpstreamProxyUsername: in.Username,
		UpstreamProxyPassword: in.Password,
	})
	if n.UpstreamProxy == "" {
		writeJSON(w, http.StatusOK, upstreamTestResult{Stage: "address", Error: "no address"})
		return
	}
	if err := config.ValidateUpstreamProxy(n, cfg.Proxy.Listen); err != nil {
		writeJSON(w, http.StatusOK, upstreamTestResult{Stage: "address", Error: err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), upstreamTestTimeout)
	defer cancel()
	out := testUpstream(ctx, n)
	logx.Info("upstream proxy test proxy=%s kinds=%s ok=%t ms=%d err=%s", n.UpstreamProxy, strings.Join(out.Kinds, ","), out.OK, out.MS, out.Error)
	writeJSON(w, http.StatusOK, out)
}

// testUpstream tests the proxy n names.
func testUpstream(ctx context.Context, n config.Network) upstreamTestResult {
	socks5, httpProxy, err := resolver.DetectProxy(ctx, n.UpstreamProxy, n.UpstreamProxyUsername, n.UpstreamProxyPassword)
	if err != nil {
		return upstreamTestResult{Stage: "proxy", Error: upstreamTestReason(err.Error())}
	}
	var out upstreamTestResult
	if socks5 {
		out.Kinds = append(out.Kinds, config.UpstreamSOCKS5)
	}
	if httpProxy {
		out.Kinds = append(out.Kinds, config.UpstreamHTTP)
	}
	// The kind the proxy will be used as: the one named, else SOCKS5 first.
	kind := n.UpstreamProxyKind()
	if kind == "" || !slices.Contains(out.Kinds, kind) {
		kind = out.Kinds[0]
	}
	dial, err := resolver.NewProxyDialer(kind, n.UpstreamProxy, n.UpstreamProxyUsername, n.UpstreamProxyPassword)
	if err != nil {
		out.Stage, out.Error = "address", err.Error()
		return out
	}
	trace := traceThrough(ctx, dial.DialContext)
	out.MS, out.IP, out.Country = trace.MS, trace.IP, trace.Country
	if !trace.OK {
		out.Stage, out.Error = "proxy", upstreamTestReason(trace.Error)
		return out
	}
	out.OK = true
	return out
}

// upstreamTestReason is a failure in a few words, the gist of the error's
// last part: the app shows it under its own sentence.
func upstreamTestReason(err string) string {
	low := strings.ToLower(err)
	switch {
	case strings.Contains(low, "refused"):
		return "connection refused"
	case strings.Contains(low, "timeout"), strings.Contains(low, "deadline exceeded"):
		return "timed out"
	case strings.Contains(low, "authentication"), strings.Contains(low, "407"), strings.Contains(low, "username and password"):
		return "wrong username or password"
	case strings.Contains(low, "no such host"):
		return "unknown host"
	case strings.Contains(low, "forcibly closed"), strings.Contains(low, "reset"), strings.Contains(low, "eof"):
		return "connection closed by the proxy"
	case strings.Contains(low, resolver.ErrNotAProxy.Error()):
		return resolver.ErrNotAProxy.Error()
	}
	if i := strings.LastIndex(err, ": "); i >= 0 {
		err = err[i+2:]
	}
	if len(err) > 80 {
		err = err[:80]
	}
	return err
}
