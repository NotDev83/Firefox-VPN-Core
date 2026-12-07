package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/egress"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/guardian"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/tun"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
	xproxy "golang.org/x/net/proxy"
)

// WARP as the way to Mozilla when Mozilla's servers do not answer directly
// (network.warp_enabled, on by default). A connection is tried directly
// first; when it has not got through within warpHeadStart, the WARP engine
// starts beside it, and when the direct one fails, the connection is made
// again through WARP (warpActive), which then carries everything until the
// network changes. What the build's profile keeps of the networks
// (evasion.Networks) may send one through WARP from the start. An upstream
// proxy the user set takes precedence.

var (
	// warpDir is where the WARP engine keeps its identity and last gateway,
	// and the profile what it keeps of the networks (LoadConfig sets it).
	warpDir string
	// warpActive is set while the connections to Mozilla go through WARP,
	// and warpStarting while a connection waits for WARP to come up.
	warpActive   atomic.Bool
	warpStarting atomic.Bool
)

const (
	// warpHeadStart is how long a direct connection is given before the
	// WARP engine starts beside it: on most networks it has connected by
	// then, and the engine's first search costs a few dozen connections.
	warpHeadStart = 5 * time.Second
	// warpReadyWait bounds the wait for the engine: on a network where its
	// last gateway no longer answers it searches anew, for up to 120 s.
	warpReadyWait = 130 * time.Second
)

var (
	// warpIdleGrace is how long WARP's tunnel is kept after the proxy is
	// turned off, so turning it on again within it (a site that opens only
	// directly, for a moment) needs no new tunnel (idleWarp).
	warpIdleGrace = 5 * time.Minute
	// warpIdleCheck is how often a kept tunnel is looked at.
	warpIdleCheck = 2 * time.Second
)

// warpWanted reports whether WARP may carry the connections now.
func warpWanted(n config.Network) bool {
	return n.WarpEnabled && n.UpstreamProxyInUse() == "" && warp.Available()
}

// warpAlways reports whether Mozilla is reached through WARP from the
// start (network.warp_always).
func warpAlways(n config.Network) bool { return n.WarpAlways && warpWanted(n) }

// warpOnly reports whether everything goes through WARP alone, never
// Mozilla (network.warp_only).
func warpOnly(n config.Network) bool {
	return n.WarpOnly && warp.Available()
}

// warpRoute is the upstream proxy the resolver should use: the WARP engine
// while WARP carries the connections, else the user's own (or none).
func warpRoute(n config.Network) (kind, address, username, password string, viaWarp bool) {
	if (warpWanted(n) || warpOnly(n)) && warpActive.Load() {
		if addr := warp.Default.Address(); addr != "" {
			return config.UpstreamSOCKS5, addr, "", "", true
		}
	}
	return n.UpstreamProxyKind(), n.UpstreamProxyInUse(), n.UpstreamProxyUsername, n.UpstreamProxyPassword, false
}

// connectWithWarp connects as connect does, through WARP when the direct
// connection fails (and from the start on a network that needed it).
func (d *Daemon) connectWithWarp(ctx context.Context, connect func() (*proxy.Controller, error)) (*proxy.Controller, error) {
	n := d.config().Network
	if warpWanted(n) && warpActive.Load() && !warp.Default.Ready() {
		// The engine carries the connections but has no tunnel: it may be
		// stuck in a search on a way that does not fit this network. It
		// starts again from what worked on the network, as after a start.
		resetWarp(n, "it has no tunnel")
	}
	if !warpWanted(n) || warpActive.Load() {
		return connect()
	}
	if warpAlways(n) {
		// Never directly: WARP or nothing.
		logx.Info("WARP: Mozilla is reached through WARP alone (network.warp_always)")
		if !d.useWarp(ctx, n) {
			return nil, &proxy.WarpError{Err: errors.New("WARP did not connect")}
		}
		return connect()
	}
	memory := evasion.NetworkMemory()
	network := d.operator(ctx).key
	if memory.Needed(warpDir, network) {
		logx.Info("WARP: this network needed WARP before; connecting through it network=%q", network)
		if d.useWarp(ctx, n) {
			return connect()
		}
	}
	// The direct connection first; WARP starts beside it when it has not
	// got through in warpHeadStart.
	var prewarm atomic.Bool
	timer := time.AfterFunc(warpHeadStart, func() {
		if _, err := d.startWarp(ctx); err == nil {
			prewarm.Store(true)
		}
	})
	controller, err := connect()
	timer.Stop()
	if err == nil || ctx.Err() != nil {
		if prewarm.Load() && !warpActive.Load() {
			warp.Default.Stop() // not needed after all
		}
		return controller, err
	}
	logx.Warn("Mozilla did not connect directly; trying through WARP err=%s", logx.Err(err))
	if !d.useWarp(ctx, n) {
		return nil, err
	}
	memory.Note(warpDir, network)
	return connect()
}

// useWarp starts the WARP engine, waits for its tunnel, and sends the
// connections to Mozilla through it; false when it did not come up.
func (d *Daemon) useWarp(ctx context.Context, n config.Network) bool {
	// Said while it lasts (WarpStatus.Starting): the app tells the user to
	// wait, which a search on a new network makes long.
	warpStarting.Store(true)
	defer warpStarting.Store(false)
	if _, err := d.startWarp(ctx); err != nil {
		logx.Warn("WARP: %s", logx.Err(err))
		return false
	}
	wait, cancel := context.WithTimeout(ctx, warpReadyWait)
	defer cancel()
	if err := warp.Default.WaitReady(wait); err != nil {
		logx.Warn("WARP: the engine did not get a tunnel in time err=%s", logx.Err(err))
		return false
	}
	warpActive.Store(true)
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: routing through it failed err=%s", logx.Err(err))
		warpActive.Store(false)
		return false
	}
	return true
}

// dropWarp sends the connections directly again and stops the engine: on
// another network, or when WARP is turned off.
func dropWarp(n config.Network) {
	if !warpActive.Swap(false) {
		warp.Default.Stop()
		return
	}
	warp.Default.Stop()
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: going back to direct connections failed err=%s", logx.Err(err))
	}
	logx.Info("WARP: connections go directly again")
}

// resetWarp stops the engine and sends the connections directly until WARP
// is started again (the next connection decides).
func resetWarp(n config.Network, why string) {
	if warp.Default.Address() == "" && !warpActive.Load() {
		return
	}
	logx.Info("WARP: stopping it; %s", why)
	warpActive.Store(false)
	warp.Default.Stop()
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: going back to direct connections failed err=%s", logx.Err(err))
	}
}

// idleWarp runs when the proxy is turned off: WARP's tunnel is kept for
// warpIdleGrace, and the engine stopped once it is over, or sooner when
// the tunnel ends. A tunnel is never searched for while the proxy is off:
// on a phone asleep no gateway answers, and the engine would go on to ways
// that do not fit the network and stay on them (seen on 1.0.21: an hour
// off, then no connection until the app was stopped).
func (d *Daemon) idleWarp() {
	gen := d.warpIdle.Add(1)
	if warp.Default.Address() == "" {
		return
	}
	go func() {
		deadline := time.Now().Add(warpIdleGrace)
		tick := time.NewTicker(warpIdleCheck)
		defer tick.Stop()
		for {
			select {
			case <-d.stop:
				return
			case <-tick.C:
			}
			var why string
			switch {
			case d.warpIdle.Load() != gen:
				return // turned on again, or stopped already
			case !warp.Default.Ready():
				why = "its tunnel ended while the proxy is off"
			case time.Now().After(deadline):
				why = fmt.Sprintf("the proxy has been off for %s", warpIdleGrace)
			default:
				continue
			}
			d.endIdleWarp(gen, why)
			return
		}
	}()
}

// endIdleWarp stops WARP kept by idleWarp (gen), unless the proxy was
// turned on again since.
func (d *Daemon) endIdleWarp(gen uint64, why string) {
	if d.warpIdle.Load() != gen || !d.isOff() {
		return
	}
	d.warpIdle.Add(1)
	resetWarp(d.config().Network, why)
}

// operatorLookup is how long the operator lookup may take.
const operatorLookup = 4 * time.Second

// netOperator is a network's operator as the profile names it
// (evasion.Networks.Operator): key, what the network is kept by; name and
// country, how the app's WARP page shows it.
type netOperator struct{ key, name, country string }

// operatorCache keeps the operator found for the local network
// (netstate.RouteIdentity), so it is asked once per network.
type operatorCache struct {
	mu    sync.Mutex
	local string
	op    netOperator
}

// operator is the network's operator as the profile names it, asked once
// per local network; the local network's own description (as the key
// alone) when it names none.
func (d *Daemon) operator(ctx context.Context) netOperator {
	local := netstate.RouteIdentity()
	d.operatorCache.mu.Lock()
	if d.operatorCache.local == local && d.operatorCache.op.key != "" {
		op := d.operatorCache.op
		d.operatorCache.mu.Unlock()
		netstate.SetLabel(op.key)
		return op
	}
	d.operatorCache.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, operatorLookup)
	defer cancel()
	key, name, country := evasion.NetworkMemory().Operator(ctx, fetchDirect)
	if key == "" {
		return netOperator{key: local}
	}
	op := netOperator{key: key, name: name, country: country}
	// The network's name for what is remembered of it elsewhere (the
	// Guardian route), stable where local addresses are not.
	netstate.SetLabel(key)
	d.operatorCache.mu.Lock()
	d.operatorCache.local, d.operatorCache.op = local, op
	d.operatorCache.mu.Unlock()
	return op
}

// forgetOperator drops the operator found: the network changed, and on
// Android, where the local network's description is not readable, the
// cache's key would not tell.
func (d *Daemon) forgetOperator() {
	d.operatorCache.mu.Lock()
	d.operatorCache.local, d.operatorCache.op = "", netOperator{}
	d.operatorCache.mu.Unlock()
}

// currentOperator is this network's operator as found, zero before any
// lookup.
func (d *Daemon) currentOperator() netOperator {
	d.operatorCache.mu.Lock()
	defer d.operatorCache.mu.Unlock()
	if d.operatorCache.local != netstate.RouteIdentity() {
		return netOperator{}
	}
	return d.operatorCache.op
}

// fetchDirect gets url outside the VPN, the TUN, and WARP: the network's
// own answer.
func fetchDirect(ctx context.Context, url string) ([]byte, error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: egress.ClientDialer(0).DialContext,
		Proxy:       nil,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024))
}

// handleWarp answers the WARP engine's state for the app's WARP page:
// {available, on, active, ready, gateway, exit, lines}.
func (s *dashboardServer) handleWarp(w http.ResponseWriter, r *http.Request) {
	n := s.d.config().Network
	info := warp.Default.Info()
	if s.d.currentOperator().key == "" && warpWanted(n) {
		go s.d.operator(context.Background()) // for the next look
	}
	op := s.d.currentOperator()
	writeJSON(w, http.StatusOK, struct {
		WarpStatus
		warp.Info
		Network        string `json:"network,omitempty"`
		NetworkCountry string `json:"network_country,omitempty"`
	}{warpStatus(n), info, op.name, op.country})
}

// warpStatus is WARP's state in GET /api/status.
func warpStatus(n config.Network) WarpStatus {
	return WarpStatus{
		Available: warp.Available(),
		Only:      warpOnly(n),
		On:        n.WarpEnabled,
		Active:    warpActive.Load(),
		Ready:     warp.Default.Ready(),
		Starting:  warpStarting.Load(),
	}
}

// warpTestResult is POST /api/warp/test's answer: whether a request went
// through WARP, how long it took, and where Cloudflare saw it come from.
type warpTestResult struct {
	OK       bool   `json:"ok"`
	MS       int64  `json:"ms,omitempty"`
	IP       string `json:"ip,omitempty"`
	Colo     string `json:"colo,omitempty"`
	ColoCity string `json:"colo_city,omitempty"`
	Country  string `json:"country,omitempty"`
	Error    string `json:"error,omitempty"`
}

// handleWarpTest sends one request through the WARP engine, starting it for
// the test when it does not run, and stopping it again afterwards when it
// is not carrying the connections.
func (s *dashboardServer) handleWarpTest(w http.ResponseWriter, r *http.Request) {
	if !warp.Available() {
		writeError(w, http.StatusConflict, "the WARP engine is not part of this build")
		return
	}
	if _, err := s.d.startWarp(r.Context()); err != nil {
		writeJSON(w, http.StatusOK, warpTestResult{Error: err.Error()})
		return
	}
	// The engine stays a while for another test, then goes when it does
	// not carry the connections.
	defer warpIdleStop()
	ctx, cancel := context.WithTimeout(r.Context(), warpReadyWait)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		writeJSON(w, http.StatusOK, warpTestResult{Error: "WARP did not connect in time"})
		return
	}
	writeJSON(w, http.StatusOK, testWarp(ctx, warp.Default.Address()))
}

// testWarp fetches Cloudflare's trace through the engine's SOCKS5 port.
func testWarp(ctx context.Context, socks string) warpTestResult {
	dialer, err := xproxy.SOCKS5("tcp", socks, nil, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		return warpTestResult{Error: err.Error()}
	}
	contextDialer, _ := dialer.(xproxy.ContextDialer)
	return traceThrough(ctx, contextDialer.DialContext)
}

// traceThrough fetches Cloudflare's trace with dial: where the traffic
// leaves (ip, country, Cloudflare's data center) and how long it took.
func traceThrough(ctx context.Context, dial func(ctx context.Context, network, address string) (net.Conn, error)) warpTestResult {
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: dial,
		Proxy:       nil,
	}}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return warpTestResult{Error: err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return warpTestResult{Error: warpTestReason(logx.Err(err))}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	out := warpTestResult{OK: resp.StatusCode == http.StatusOK, MS: max(time.Since(start).Milliseconds(), 1)}
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ip":
			out.IP = value
		case "colo":
			out.Colo = value
			if c, ok := warp.ColoOf(value); ok {
				out.ColoCity = c.City
			}
		case "loc":
			out.Country = value
		}
	}
	if !out.OK {
		out.Error = resp.Status
	}
	return out
}

// warpTestReason is a WARP test's failure in a few words, for the app
// to show under its own sentence.
func warpTestReason(err string) string {
	low := strings.ToLower(err)
	switch {
	case strings.Contains(low, "general socks server failure"):
		// The engine took the request and its tunnel did not carry it: lost
		// a moment ago, or the gateway lets nothing through.
		return "WARP's tunnel did not carry the request"
	case strings.Contains(low, "refused"):
		return "the WARP engine is not running"
	case strings.Contains(low, "timeout"), strings.Contains(low, "deadline exceeded"):
		return "timed out"
	case strings.Contains(low, "forcibly closed"), strings.Contains(low, "reset"), strings.Contains(low, "eof"):
		return "the connection was cut"
	}
	return upstreamTestReason(err)
}

// socksDial connects through the SOCKS5 proxy at address, the name resolved
// there.
func socksDial(address string) func(ctx context.Context, network, target string) (net.Conn, error) {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		dialer, err := xproxy.SOCKS5("tcp", address, nil, &net.Dialer{Timeout: 10 * time.Second})
		if err != nil {
			return nil, err
		}
		if d, ok := dialer.(xproxy.ContextDialer); ok {
			return d.DialContext(ctx, network, target)
		}
		return dialer.Dial(network, target)
	}
}

// warpTunnelHold is how long a connection through WARP waits for WARP to
// have its tunnel again (it lost it, and searches): a short loss then
// costs the connection a wait, not a failure. After it, the connection is
// tried anyway.
const warpTunnelHold = 10 * time.Second

// warpDialer is socksDial to the WARP engine, after waiting up to
// warpTunnelHold for its tunnel.
func warpDialer(address string) func(ctx context.Context, network, target string) (net.Conn, error) {
	dial := socksDial(address)
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		waitWarpTunnel(ctx, warpTunnelHold)
		return dial(ctx, network, target)
	}
}

// warpUDPOpener opens UDP to one destination through the WARP engine's
// SOCKS5 port (UDP ASSOCIATE), after waiting up to warpTunnelHold for its
// tunnel: an association for each client socket and destination, as a
// tunnel through Mozilla is.
func warpUDPOpener(address string) func(ctx context.Context, authority string) (proxy.UDPTunnel, error) {
	return func(ctx context.Context, authority string) (proxy.UDPTunnel, error) {
		waitWarpTunnel(ctx, warpTunnelHold)
		assoc, err := tun.SOCKS5Associate(ctx, address, "", "")
		if err != nil {
			return nil, err
		}
		return &warpUDPTunnel{assoc: assoc, target: authority}, nil
	}
}

// warpUDPTunnel is a client socket's packets to one destination through
// WARP.
type warpUDPTunnel struct {
	assoc  *tun.UDPAssociation
	target string
}

func (t *warpUDPTunnel) ReadPacket(p []byte) (int, error) {
	n, _, err := t.assoc.Recv(p)
	return n, err
}

// WritePacket drops a packet that cannot go, as UDP does; only a closed
// association ends the tunnel.
func (t *warpUDPTunnel) WritePacket(p []byte) error {
	if err := t.assoc.Send(t.target, p); errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (t *warpUDPTunnel) Close() error {
	t.assoc.Close()
	return nil
}

// waitWarpTunnel returns once WARP has a tunnel, after hold, or when ctx
// ends.
func waitWarpTunnel(ctx context.Context, hold time.Duration) {
	if warp.Default.Ready() || warp.Default.Address() == "" {
		return
	}
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	limit := time.NewTimer(hold)
	defer limit.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-limit.C:
			return
		case <-tick.C:
			if warp.Default.Ready() {
				return
			}
		}
	}
}

// warpTestLinger is how long the engine a test started stays for the next
// test: starting it again takes several seconds.
const warpTestLinger = 2 * time.Minute

var warpIdle struct {
	mu    sync.Mutex
	timer *time.Timer
}

// warpIdleStop stops the engine warpTestLinger from now, unless WARP then
// carries the connections; another call starts the wait again.
func warpIdleStop() {
	warpIdle.mu.Lock()
	defer warpIdle.mu.Unlock()
	if warpIdle.timer != nil {
		warpIdle.timer.Stop()
	}
	warpIdle.timer = time.AfterFunc(warpTestLinger, func() {
		if !warpActive.Load() {
			warp.Default.Stop()
		}
	})
}

// handleWarpClear forgets the WARP engine's log lines.
func (s *dashboardServer) handleWarpClear(w http.ResponseWriter, r *http.Request) {
	warp.Default.ClearLines()
	w.WriteHeader(http.StatusNoContent)
}

// startWarp starts the WARP engine, unless it runs, readied for this
// network's operator by the profile (evasion.Networks.Start), which may
// put what worked there before in front.
func (d *Daemon) startWarp(ctx context.Context) (string, error) {
	if addr := warp.Default.Address(); addr != "" {
		return addr, nil
	}
	// A preparation ahead of time gives way: the engine registers by
	// itself when it has to.
	d.stopWarpProvision()
	key := d.operator(ctx).key
	d.warpKey.Store(&key)
	way := evasion.NetworkMemory().Start(warpDir, key)
	return warp.Default.StartWith(warpDir, way)
}

// warpReady runs each time the WARP engine has a tunnel (warp.SetOnReady):
// the profile keeps what works for the operator and, while WARP carries the
// connections, tests them again, so a failure from while WARP searched
// (a lost tunnel, a new network) does not stay on screen. With Mozilla
// through WARP, only a failed test is run again.
func (d *Daemon) warpReady() {
	if key := d.warpKey.Load(); key != nil && *key != "" {
		evasion.NetworkMemory().Ready(warpDir, *key, warp.Default.Way())
	}
	if !warpActive.Load() {
		return
	}
	engine := d.currentEngine()
	if engine == nil {
		return
	}
	if !warpOnly(d.config().Network) {
		d.mu.Lock()
		failed := d.lastTest != nil && !d.lastTest.OK
		d.mu.Unlock()
		if !failed {
			return
		}
	}
	d.autoTest(engine, "WARP connected")
}

// connectWarpOnly makes the engine's controller run on WARP alone, never
// Mozilla (network.warp_only): WARP comes up, and every tunnel opens
// through it.
func (d *Daemon) connectWarpOnly(ctx context.Context, e *proxyEngine) (*proxy.Controller, error) {
	n := d.config().Network
	warpStarting.Store(true)
	defer warpStarting.Store(false)
	if warp.Default.Address() != "" && !warp.Default.Ready() {
		// Running without a tunnel (see connectWithWarp): from the start.
		resetWarp(n, "it has no tunnel")
	}
	if _, err := d.startWarp(ctx); err != nil {
		return nil, err
	}
	wait, cancel := context.WithTimeout(ctx, warpReadyWait)
	defer cancel()
	if err := warp.Default.WaitReady(wait); err != nil {
		return nil, fmt.Errorf("WARP did not connect: %w", err)
	}
	warpActive.Store(true)
	if err := configureAPIRelay(n); err != nil {
		return nil, err
	}
	server := proxy.Candidate{Addr: "warp", CountryName: "WARP"}
	target, _ := url.Parse("https://warp.invalid:443")
	cfg := e.upstream
	cfg.WarpOnly, cfg.ProxyURL, cfg.Server = true, target, server
	cfg.Failover, cfg.Location, cfg.Fallback, cfg.Accounts, cfg.Auth = nil, nil, nil, nil, nil
	// A placeholder: no pass is used, or renewed.
	cfg.Pass = &guardian.ProxyPassInfo{RawToken: "warp", Claims: guardian.ProxyPassClaims{Exp: time.Now().AddDate(10, 0, 0).Unix()}, ReceivedAt: time.Now()}
	controller, err := proxy.NewController(cfg)
	if err != nil {
		return nil, err
	}
	e.connected = true
	e.idle.mu.Lock()
	e.selected, e.selectionSource = server, "warp_only"
	e.idle.mu.Unlock()
	logx.Info("connected through WARP alone, without Mozilla")
	return controller, nil
}

// restartWarp starts WARP again on a new network, for WARP alone: its
// tunnel belonged to the network that is gone. A later change does it
// instead (the network is still settling).
func (d *Daemon) restartWarp(change uint64) {
	d.warpRestart.Lock()
	defer d.warpRestart.Unlock()
	if d.networkChanges.Load() != change {
		return
	}
	logx.Info("WARP: starting again on the new network")
	warp.Default.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), warpReadyWait)
	defer cancel()
	if _, err := d.startWarp(ctx); err != nil {
		logx.Warn("WARP: starting again on the new network failed err=%s", logx.Err(err))
		return
	}
	n := d.config().Network
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: routing through it failed err=%s", logx.Err(err))
	}
}
