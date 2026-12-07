// Package evasion holds the client's connection profile: the knobs the
// transport layer consults when a network refuses ordinary traffic. The
// built-in profile is the default and is what this repository builds and
// ships from source. A build may register a different profile at startup
// (Register) when it is put together with its own tuning, which keeps
// profile choices out of the transport code and out of user settings.
package evasion

import (
	"context"
	"net/netip"
	"net/url"
)

// Profile is the active connection profile. It is deliberately narrow, and
// its methods say what is needed rather than how it is produced.
type Profile interface {
	// Name identifies the active profile. The daemon logs it at startup so
	// a build plainly reports which profile it is running.
	Name() string

	// Authorize returns the query parameters that let a shared endpoint
	// accept one request for method and target, or nil when this build has
	// nothing to offer. A build assembled from this repository alone
	// returns nil, so it simply does not use shared endpoints.
	Authorize(method, target string) url.Values
}

// builtin is the profile compiled from this repository.
type builtin struct{}

func (builtin) Name() string { return "base" }

func (builtin) Authorize(string, string) url.Values { return nil }

var active Profile = builtin{}

// Register installs a profile in place of the built-in one, or restores the
// built-in one when given nil. It is called from an init during startup,
// before any connection is made.
func Register(p Profile) {
	if p == nil {
		active = builtin{}
		return
	}
	active = p
}

// Active returns the profile in force.
func Active() Profile { return active }

// Name is the active profile's identifier.
func Name() string { return active.Name() }

// Authorize asks the active profile to authorize one request for a shared
// endpoint. A nil result means this build does not use them.
func Authorize(method, target string) url.Values { return active.Authorize(method, target) }

// GuardianAlternateAddress returns an optional TCP address for Guardian.
func GuardianAlternateAddress() string {
	if profile, ok := active.(interface{ GuardianAlternateAddress() string }); ok {
		return profile.GuardianAlternateAddress()
	}
	return ""
}

// Addresses are other addresses at which the servers this build connects to
// may answer, tried when a server's own address does not. The built-in
// profile knows none, so a server is reached only at the addresses its name
// resolves to.
type Addresses struct {
	// Spares are tried for the recommended location before a search found
	// spares of its own.
	Spares []netip.Addr
	// Candidates are what a search for the recommended location's spares
	// picks from: Sample of them at most, keeping the first Want that
	// answer. None means no search.
	Candidates   []netip.Addr
	Sample, Want int
	// LastResort are tried for the recommended location after its spares.
	LastResort []netip.Addr
	// Others are a server's other addresses, by its name.
	Others func(host string) []netip.Addr
}

// ServerAddresses returns what the active profile knows of the servers'
// other addresses.
func ServerAddresses() Addresses {
	var a Addresses
	if p, ok := active.(interface{ Spares() []netip.Addr }); ok {
		a.Spares = p.Spares()
	}
	if p, ok := active.(interface {
		SpareCandidates() ([]netip.Addr, int, int)
	}); ok {
		a.Candidates, a.Sample, a.Want = p.SpareCandidates()
	}
	if p, ok := active.(interface{ LastResort() []netip.Addr }); ok {
		a.LastResort = p.LastResort()
	}
	if p, ok := active.(interface {
		OtherAddresses(host string) []netip.Addr
	}); ok {
		a.Others = p.OtherAddresses
	} else {
		a.Others = func(string) []netip.Addr { return nil }
	}
	return a
}

// Tunnel is how the WARP engine reaches its gateways: a name, and the
// arguments and environment it runs with beside its own.
type Tunnel struct {
	Name string
	Args []string
	Env  []string
}

// Tunnels are the ways the WARP engine reaches its gateways, in the order
// they are tried when none answers. The built-in profile has the engine's
// own way alone.
func Tunnels() []Tunnel {
	if p, ok := active.(interface {
		Tunnels() []struct {
			Name      string
			Args, Env []string
		}
	}); ok {
		var out []Tunnel
		for _, t := range p.Tunnels() {
			out = append(out, Tunnel{Name: t.Name, Args: t.Args, Env: t.Env})
		}
		if len(out) > 0 {
			return out
		}
	}
	return []Tunnel{{Name: "plain"}}
}

// Fetch gets a URL directly, outside any tunnel; for Networks.Operator.
type Fetch func(ctx context.Context, url string) ([]byte, error)

// Networks is what the active profile keeps of the networks the WARP
// engine ran on, in the engine's folder dir, by a key that names the
// network. The built-in profile keeps nothing.
type Networks interface {
	// Operator is the network's operator: the key it is kept by, a name
	// for people, and its country; empty when it cannot tell.
	Operator(ctx context.Context, fetch Fetch) (key, name, country string)
	// Needed reports whether the network needed the engine lately.
	Needed(dir, key string) bool
	// Note records that the network needed it now.
	Note(dir, key string)
	// Start readies the engine's folder for the network before it starts,
	// and returns the tunnel (Tunnel.Name) to start with; "" for the first.
	Start(dir, key string) string
	// Ready keeps what the engine works with now, which tunnel included.
	Ready(dir, key, tunnel string)
}

type noNetworks struct{}

func (noNetworks) Operator(context.Context, Fetch) (string, string, string) { return "", "", "" }
func (noNetworks) Needed(string, string) bool                               { return false }
func (noNetworks) Note(string, string)                                      {}
func (noNetworks) Start(string, string) string                              { return "" }
func (noNetworks) Ready(string, string, string)                             {}

// networkProfile is Networks as a profile carries it, with plain types.
type networkProfile interface {
	NetworkOperator(ctx context.Context, fetch func(ctx context.Context, url string) ([]byte, error)) (string, string, string)
	NetworkNeeded(dir, key string) bool
	NetworkNote(dir, key string)
	NetworkStart(dir, key string) string
	NetworkReady(dir, key, tunnel string)
}

type profileNetworks struct{ p networkProfile }

func (n profileNetworks) Operator(ctx context.Context, fetch Fetch) (string, string, string) {
	return n.p.NetworkOperator(ctx, fetch)
}
func (n profileNetworks) Needed(dir, key string) bool   { return n.p.NetworkNeeded(dir, key) }
func (n profileNetworks) Note(dir, key string)          { n.p.NetworkNote(dir, key) }
func (n profileNetworks) Start(dir, key string) string  { return n.p.NetworkStart(dir, key) }
func (n profileNetworks) Ready(dir, key, tunnel string) { n.p.NetworkReady(dir, key, tunnel) }

// NetworkMemory returns what the active profile keeps of the networks.
func NetworkMemory() Networks {
	if p, ok := active.(networkProfile); ok {
		return profileNetworks{p}
	}
	return noNetworks{}
}

// Prepare readies the WARP engine ahead of time, while the connections go
// another way, through the active profile: register is the engine's
// registration, through the proxy URL upstream when one is given, and
// upstream the proxy the program offers now ("" when none). It returns how
// it went ("" when the profile does nothing of the kind) and an error.
func Prepare(ctx context.Context, register func(ctx context.Context, upstream string) error, upstream string) (string, error) {
	if p, ok := active.(interface {
		Prepare(ctx context.Context, register func(ctx context.Context, upstream string) error, upstream string) (string, error)
	}); ok {
		return p.Prepare(ctx, register, upstream)
	}
	return "", nil
}

// Prepares reports whether the active profile readies the engine ahead of
// time.
func Prepares() bool {
	_, ok := active.(interface {
		Prepare(ctx context.Context, register func(ctx context.Context, upstream string) error, upstream string) (string, error)
	})
	return ok
}
