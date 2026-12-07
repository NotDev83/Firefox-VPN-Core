package service

import (
	"fmt"
	"slices"
	"strings"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
)

// settingsSummary is the one log line that says how the connection is set
// up, so a user's log shows at once a setting that keeps them from
// connecting. Only modes and switches: no address, name, or login (a
// relay's or upstream proxy's address is reported as set, not shown).
func settingsSummary(cfg config.Config) string {
	n := cfg.Network
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	orDefault := func(value, fallback string) string {
		if value == "" {
			return fallback
		}
		return value
	}

	warpMode := "auto"
	switch {
	case warpOnly(n):
		warpMode = "only"
	case !n.WarpEnabled:
		warpMode = "off"
	case n.UpstreamProxyInUse() != "":
		warpMode = "off(upstream_proxy)"
	case !warpWanted(n):
		warpMode = "unavailable"
	case warpAlways(n):
		warpMode = "always"
	}

	relay := "off"
	switch {
	case n.APIRelayInUse() != "":
		relay = "own"
	case strings.TrimSpace(n.APIRelay) != "":
		relay = "off(own_saved)"
	}

	upstream := "off"
	if n.UpstreamProxyInUse() != "" {
		upstream = orDefault(n.UpstreamProxyKind(), "auto")
	}

	dns := "custom"
	switch {
	case len(cfg.DNS.Servers) == 0:
		dns = "system"
	case slices.Equal(cfg.DNS.Servers, config.DefaultDNSServers):
		dns = "default"
	}

	routingMode := "off"
	if cfg.Routing.Enabled {
		routingMode = orDefault(cfg.Routing.Region, "on")
	}

	return fmt.Sprintf("location=%s transport=%s ip=%s fragment=%s edge=%s relay=%s shared_relay=%s ech=%s"+
		" warp=%s upstream_proxy=%s dns=%s dns_fallback=%s routing=%s mode=%s mtu=%d quic=%s",
		orDefault(cfg.Proxy.Country, "auto"),
		orDefault(cfg.Proxy.Transport, "h2"),
		orDefault(cfg.Proxy.IPVersion, "auto"),
		orDefault(n.HelloSplit, "off"),
		onOff(strings.TrimSpace(n.Edge) != ""),
		relay,
		onOff(n.SharedRelayInUse()),
		orDefault(n.APIRelayECH, "on"),
		warpMode,
		upstream,
		dns,
		onOff(cfg.DNS.FallbackToSystem || len(cfg.DNS.Servers) == 0),
		routingMode,
		orDefault(cfg.SystemProxy.Mode, "clear"),
		cfg.Tun.MTU,
		onOff(cfg.Tun.QUIC),
	)
}
