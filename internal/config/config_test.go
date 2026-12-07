package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
)

func TestLoadCreatesDefaultConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", FileName)
	cfg, created, err := Load(path)
	if err != nil || !created {
		t.Fatalf("expected a created default config, got created=%v err=%v", created, err)
	}
	if cfg.Proxy.Listen != DefaultProxyListen || cfg.Dashboard.Listen != DefaultDashboardListen || !cfg.Dashboard.Enabled {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.Accounts.SwitchThresholdPercent != 95 {
		t.Fatalf("unexpected account defaults: %+v", cfg.Accounts)
	}

	again, created, err := Load(path)
	if err != nil || created {
		t.Fatalf("expected the saved config to load, got created=%v err=%v", created, err)
	}
	if again.Proxy.Listen != cfg.Proxy.Listen || again.Proxy.Transport != cfg.Proxy.Transport {
		t.Fatalf("round trip changed values: %+v vs %+v", again.Proxy, cfg.Proxy)
	}
}

func TestLoadKeepsDefaultsForOmittedFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"proxy":{"listen":"127.0.0.1:2080","country":"DE"},"accounts":{"switch_threshold_percent":80}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy.Listen != "127.0.0.1:2080" || cfg.Proxy.Country != "DE" || cfg.Accounts.SwitchThresholdPercent != 80 {
		t.Fatalf("explicit values not applied: %+v", cfg)
	}
	if cfg.Proxy.Transport != "h2" {
		t.Fatalf("defaults not kept for omitted fields: %+v", cfg)
	}
	if cfg.SystemProxy.Mode != SystemProxyClear {
		t.Fatalf("system_proxy.mode defaults to clear (proxy only), got %q", cfg.SystemProxy.Mode)
	}
	if cfg.Proxy.IdleSleep.Duration() != DefaultIdleSleep {
		t.Fatalf("idle sleep defaults to 15 minutes, got %s", cfg.Proxy.IdleSleep.Duration())
	}
	if len(cfg.DNS.Servers) != len(DefaultDNSServers) || !cfg.DNS.FallbackToSystem {
		t.Fatalf("a config without a dns section must use the system resolver with fallback: %+v", cfg.DNS)
	}
}

// A saved personal relay stays configured but is disabled until the user
// explicitly enables it.
func TestRelayDisabledByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"network":{"api_relay":"https://relay.example/"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Network.APIRelayEnabled || cfg.Network.APIRelayInUse() != "" || cfg.Network.APIRelay != "https://relay.example/" {
		t.Fatalf("a configured relay must remain saved but disabled by default: %+v", cfg.Network)
	}
	cfg.Network.APIRelayEnabled = true
	if cfg.Network.APIRelayInUse() != "https://relay.example/" {
		t.Fatalf("an explicitly enabled relay must be in use: %+v", cfg.Network)
	}
}

func TestSharedRelayDefaultDoesNotInheritDisabledPersonalRelay(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"network":{"api_relay_enabled":false,"api_relay":"https://personal.example/"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Network.APIRelayEnabled || !cfg.Network.SharedRelayInUse() {
		t.Fatal("an old disabled personal relay disabled the new shared relay default")
	}
	cfg.Network.SharedRelayEnabled = false
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Network.SharedRelayEnabled || saved.Network.APIRelayEnabled || saved.Network.APIRelay != cfg.Network.APIRelay {
		t.Fatal("independent switches and the saved personal address did not survive reload")
	}
}

func TestPersonalAndSharedRelaySelectionAreIndependent(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		personal, shared         bool
		address                  string
		wantPersonal, wantShared bool
	}{
		{"shared without personal address", false, true, "", false, true},
		{"disabled personal retains address", false, true, "https://personal.example/", false, true},
		{"empty personal does not block shared", true, true, "", false, true},
		{"enabled personal takes priority", true, true, "https://personal.example/", true, false},
		{"shared off keeps personal", true, false, "https://personal.example/", true, false},
		{"both off", false, false, "https://personal.example/", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := Network{APIRelayEnabled: tc.personal, SharedRelayEnabled: tc.shared, APIRelay: tc.address}
			if (n.APIRelayInUse() != "") != tc.wantPersonal || n.SharedRelayInUse() != tc.wantShared {
				t.Fatal("one relay switch changed the other relay's availability")
			}
		})
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	for name, body := range map[string]string{
		"country and server":     `{"proxy":{"country":"US","server":"us.example:443"}}`,
		"bad transport":          `{"proxy":{"transport":"h4"}}`,
		"bad ip version":         `{"proxy":{"ip_version":"ipv5"}}`,
		"threshold too high":     `{"accounts":{"switch_threshold_percent":120}}`,
		"duration as number":     `{"proxy":{"idle_sleep":20}}`,
		"duplicate account":      `{"accounts":{"order":[{"id":"a","enabled":true},{"id":"a","enabled":true}]}}`,
		"user without hash":      `{"dashboard":{"username":"admin"}}`,
		"bad dashboard listen":   `{"dashboard":{"listen":"10820"}}`,
		"bad dns server":         `{"dns":{"servers":["dns.google"]}}`,
		"unknown region":         `{"routing":{"region":"xx"}}`,
		"pac system proxy":       `{"system_proxy":{"mode":"pac"}}`,
		"unchanged system proxy": `{"system_proxy":{"mode":"unchanged"}}`,
		"empty system proxy":     `{"system_proxy":{"mode":""}}`,
	} {
		path := filepath.Join(t.TempDir(), FileName)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Load(path); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestDefaultDataDirIsNextToExecutable(t *testing.T) {
	dir, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if want := filepath.Join(filepath.Dir(exe), DataDirName); dir != want {
		t.Fatalf("expected %s, got %s", want, dir)
	}
}

func TestCheckWritableCreatesFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "data")
	if err := CheckWritable(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected an empty writable folder, got %v %v", entries, err)
	}
	if err := CheckWritable(filepath.Join(dir, "missing-parent-file", strings.Repeat("x", 3))); err != nil {
		t.Fatalf("nested creation should succeed: %v", err)
	}
}

func TestLoadDropsRemovedSettingsAndNormalizesRecommended(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"proxy":{"country":"REC","firefox_version":"150.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	Warn = func(m string) { warnings = append(warnings, m) }
	defer func() { Warn = nil }()
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("an unknown setting must not stop loading: %v", err)
	}
	if cfg.Proxy.Country != "" {
		t.Fatalf("REC is the recommended location (empty country), got %q", cfg.Proxy.Country)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "firefox_version") {
		t.Fatalf("warnings = %v", warnings)
	}
	data, _ := securefile.ReadProtected(path)
	if strings.Contains(string(data), "firefox_version") || strings.Contains(string(data), `"REC"`) {
		t.Fatalf("the file must be rewritten: %s", data)
	}
	if _, _, err := Load(path); err != nil || len(warnings) != 1 {
		t.Fatalf("a clean file loads without warnings: %v %v", err, warnings)
	}
}

// allow_locked is ignored: a file that carries it loads without a warning
// and is rewritten without it.
func TestLoadIgnoresAllowLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"proxy":{"country":"GB","allow_locked":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	Warn = func(m string) { warnings = append(warnings, m) }
	defer func() { Warn = nil }()
	cfg, _, err := Load(path)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("allow_locked must still load: %v %v", err, warnings)
	}
	if cfg.Proxy.AllowLocked || cfg.Proxy.Country != "GB" {
		t.Fatalf("proxy = %+v", cfg.Proxy)
	}
	data, _ := securefile.ReadProtected(path)
	if strings.Contains(string(data), "allow_locked") {
		t.Fatalf("the file must be rewritten without allow_locked: %s", data)
	}
}

// The core now supports only system proxy set/clear; NotDev owns its TUN.
func TestSystemProxyModes(t *testing.T) {
	cfg := Default()
	if cfg.SystemProxy.Mode != SystemProxyClear {
		t.Fatalf("default system proxy mode %q", cfg.SystemProxy.Mode)
	}
	for _, mode := range []string{SystemProxySet, SystemProxyClear} {
		cfg.SystemProxy.Mode = mode
		if err := cfg.Validate(); err != nil {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
	for _, mode := range []string{"pac", "unchanged", "", "Set", "tun"} {
		cfg.SystemProxy.Mode = mode
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "system_proxy.mode") || !strings.Contains(err.Error(), `"set" or "clear"`) {
			t.Errorf("mode %q must be refused naming the accepted values: %v", mode, err)
		}
	}
}

func TestLegacyTunModeMigratesToClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	raw := `{"system_proxy":{"mode":"tun"},"tun":{"mtu":1500,"programs":[]}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SystemProxy.Mode != SystemProxyClear {
		t.Fatalf("legacy TUN mode was not migrated: %q", cfg.SystemProxy.Mode)
	}
	data, err := securefile.ReadProtected(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"tun"`) {
		t.Fatalf("legacy TUN settings were not removed: %s", data)
	}
}

// Routing defaults to the Iran region// Routing defaults to the Iran region with its preset rules in the Direct
// list and the Chocolate4U lists; an explicit empty region means none.
func TestRoutingRegionDefaultsAndValues(t *testing.T) {
	cfg := Default()
	if cfg.Routing.Enabled || cfg.Routing.Region != "ir" || strings.Join(cfg.Routing.Direct, " ") != "geosite:ir ext:iran.dat:ir geoip:ir geoip:private" {
		t.Fatalf("routing defaults: %+v", cfg.Routing)
	}
	for _, u := range []string{cfg.Routing.GeoSiteURL, cfg.Routing.GeoIPURL} {
		if !strings.Contains(u, "Chocolate4U/Iran-v2ray-rules") {
			t.Errorf("default list %s", u)
		}
	}
	for _, region := range []string{"ir", "cn", "ru", "af", "tr", "id", "br", ""} {
		cfg.Routing.Region = region
		if err := cfg.Validate(); err != nil {
			t.Errorf("region %q: %v", region, err)
		}
	}
	cfg.Routing.Region = "IR"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "routing.region") {
		t.Errorf("an unknown region must name the field: %v", err)
	}

	path := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(path, []byte(`{"routing":{"enabled":true,"region":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Routing.Region != "" || !loaded.Routing.Enabled {
		t.Fatalf("an explicit empty region is kept: %+v", loaded.Routing)
	}
	// No Direct list in the file: the region's presets, not Iran's.
	if strings.Join(loaded.Routing.Direct, " ") != "geoip:private" {
		t.Fatalf("direct of a file without one: %v", loaded.Routing.Direct)
	}

	// Version 1 added the presets by itself: they move into the list once,
	// before the user's own rules.
	if err := os.WriteFile(path, []byte(`{"version":1,"routing":{"enabled":true,"region":"tr","direct":["domain:my.example"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, _, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if strings.Join(loaded.Routing.Direct, " ") != "domain:tr geoip:tr geoip:private domain:my.example" {
		t.Fatalf("version 1 direct: %v", loaded.Routing.Direct)
	}
	if again, _, err := Load(path); err != nil || strings.Join(again.Routing.Direct, " ") != strings.Join(loaded.Routing.Direct, " ") {
		t.Fatalf("the move happens once: %v %v", again.Routing.Direct, err)
	}
}

func TestDefaultDataDirFollowsTheApp(t *testing.T) {
	env := map[string]string{"LOCALAPPDATA": `C:\Users\u\AppData\Local`, "HOME": "/home/u"}
	getenv := func(k string) string { return env[k] }
	files := map[string]bool{}
	exists := func(p string) bool { return files[filepath.Base(p)] }
	dir := filepath.Join("opt", "vpn")

	// On its own: user-data beside the core (not Flutter's "data").
	if got := defaultDataDirFor(dir, "linux", getenv, exists); got != filepath.Join(dir, "user-data") {
		t.Fatalf("alone: %s", got)
	}
	// Beside the desktop app on Windows: user-data beside both.
	files["arman-vpn.exe"] = true
	if got := defaultDataDirFor(dir, "windows", getenv, exists); got != filepath.Join(dir, "user-data") {
		t.Fatalf("beside the app on Windows: %s", got)
	}
	// On macOS: the app's folder in the user's data location.
	files["Arman VPN"] = true
	if got := defaultDataDirFor(dir, "darwin", getenv, exists); got != filepath.Join("/home/u", "Library", "Application Support", "Arman VPN") {
		t.Fatalf("beside the app on macOS: %s", got)
	}
	// A portable app keeps user-data beside it.
	files["portable"] = true
	if got := defaultDataDirFor(dir, "darwin", getenv, exists); got != filepath.Join(dir, "user-data") {
		t.Fatalf("portable: %s", got)
	}
}

func TestAppDir(t *testing.T) {
	// Files by their full path, so the parent folder counts.
	files := map[string]bool{}
	exists := func(p string) bool { return files[p] }
	app := filepath.Join("opt", "Arman VPN")
	core := filepath.Join(app, "core")
	if got := appDir(app, exists); got != "" {
		t.Fatalf("a core on its own belongs to %q", got)
	}
	for _, name := range []string{"arman-vpn.exe", "arman-vpn", "Arman VPN"} {
		files = map[string]bool{filepath.Join(app, name): true}
		if got := appDir(app, exists); got != app {
			t.Fatalf("beside %s: %q", name, got)
		}
		// In the app's core folder: the app's folder.
		if got := appDir(core, exists); got != app {
			t.Fatalf("in the core folder of %s: %q", name, got)
		}
	}
	// The parent counts only from a folder named core.
	files = map[string]bool{filepath.Join(app, "arman-vpn.exe"): true}
	if got := appDir(filepath.Join(app, "tools"), exists); got != "" {
		t.Fatalf("a core in another folder belongs to %q", got)
	}
	// The data folder of a core in the core folder is the app's.
	if got := defaultDataDirFor(core, "windows", func(string) string { return "" }, exists); got != filepath.Join(app, "user-data") {
		t.Fatalf("data folder from the core folder: %s", got)
	}
}

// A config.json that cannot be read (empty after a power cut, or broken
// JSON) no longer stops the program: it starts with the defaults and keeps
// the broken file beside it.
func TestLoadRecoversFromACorruptFile(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "cut short": `{"proxy": {"listen": "127.0`} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			var warned string
			defer func(old func(string)) { Warn = old }(Warn)
			Warn = func(s string) { warned = s }
			cfg, _, err := Load(path)
			if err != nil {
				t.Fatalf("a corrupt config must not stop the program: %v", err)
			}
			if cfg.Proxy.Listen != Default().Proxy.Listen {
				t.Fatalf("want the defaults, got %+v", cfg.Proxy)
			}
			if !strings.Contains(warned, "default settings") {
				t.Fatalf("no warning: %q", warned)
			}
			kept, err := securefile.ReadProtected(path + ".corrupt")
			if content == "" {
				if err == nil {
					t.Fatal("an empty file needs no copy")
				}
			} else if err != nil || string(kept) != content {
				t.Fatalf("the broken file must be kept: %v %q", err, kept)
			}
			if _, _, err := Load(path); err != nil {
				t.Fatalf("the rewritten file must load: %v", err)
			}
		})
	}
}

func TestValidateUpstreamProxy(t *testing.T) {
	const listen = "127.0.0.1:10810"
	for _, tc := range []struct {
		name string
		n    Network
		ok   bool
	}{
		{"none", Network{}, true},
		{"address", Network{UpstreamProxy: "127.0.0.1:10808"}, true},
		{"name", Network{UpstreamProxy: "proxy.example:1080"}, true},
		{"ipv6", Network{UpstreamProxy: "[2001:db8::1]:1080"}, true},
		{"login", Network{UpstreamProxy: "10.0.0.1:1080", UpstreamProxyUsername: "u", UpstreamProxyPassword: "p"}, true},
		{"HTTP CONNECT", Network{UpstreamProxyType: UpstreamHTTP, UpstreamProxy: "proxy.example:8080"}, true},
		{"SOCKS5 explicit", Network{UpstreamProxyType: UpstreamSOCKS5, UpstreamProxy: "proxy.example:1080"}, true},
		{"unknown proxy type", Network{UpstreamProxyType: "socks4", UpstreamProxy: "proxy.example:1080"}, false},
		// Another machine on this port is another proxy.
		{"another machine's same port", Network{UpstreamProxy: "10.0.0.1:10810"}, true},
		{"no port", Network{UpstreamProxy: "127.0.0.1"}, false},
		{"bad port", Network{UpstreamProxy: "127.0.0.1:70000"}, false},
		{"port zero", Network{UpstreamProxy: "127.0.0.1:0"}, false},
		{"no host", Network{UpstreamProxy: ":1080"}, false},
		{"username alone", Network{UpstreamProxy: "127.0.0.1:1080", UpstreamProxyUsername: "u"}, false},
		{"password alone", Network{UpstreamProxy: "127.0.0.1:1080", UpstreamProxyPassword: "p"}, false},
		{"long login", Network{UpstreamProxy: "127.0.0.1:1080", UpstreamProxyUsername: strings.Repeat("u", 256), UpstreamProxyPassword: "p"}, false},
		{"its own port", Network{UpstreamProxyEnabled: true, UpstreamProxy: "127.0.0.1:10810"}, false},
		{"its own port, by name", Network{UpstreamProxyEnabled: true, UpstreamProxy: "localhost:10810"}, false},
		{"its own port, any address", Network{UpstreamProxyEnabled: true, UpstreamProxy: "0.0.0.0:10810"}, false},
		// While off it blocks nothing, such as moving this program to that port.
		{"its own port, off", Network{UpstreamProxy: "127.0.0.1:10810"}, true},
		{"no port, off", Network{UpstreamProxy: "127.0.0.1"}, false},
	} {
		if err := ValidateUpstreamProxy(tc.n, listen); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestUpstreamProxyInUse(t *testing.T) {
	n := Network{UpstreamProxy: "127.0.0.1:1080"}
	if got := n.UpstreamProxyInUse(); got != "" {
		t.Errorf("off: %q", got)
	}
	n.UpstreamProxyEnabled = true
	if got := n.UpstreamProxyInUse(); got != "127.0.0.1:1080" {
		t.Errorf("on: %q", got)
	}
}

func TestSettleUpstreamProxy(t *testing.T) {
	const a, b = "127.0.0.1:1080", "127.0.0.1:1081"
	for _, tc := range []struct {
		name       string
		prev, next Network
		on         bool
	}{
		{"filled in", Network{}, Network{UpstreamProxy: a}, true},
		{"emptied", Network{UpstreamProxy: a, UpstreamProxyEnabled: true}, Network{UpstreamProxyEnabled: true}, false},
		{"on without an address", Network{}, Network{UpstreamProxyEnabled: true}, false},
		{"turned off", Network{UpstreamProxy: a, UpstreamProxyEnabled: true}, Network{UpstreamProxy: a}, false},
		{"turned on", Network{UpstreamProxy: a}, Network{UpstreamProxy: a, UpstreamProxyEnabled: true}, true},
		{"edited while off", Network{UpstreamProxy: a}, Network{UpstreamProxy: b}, false},
		{"edited while on", Network{UpstreamProxy: a, UpstreamProxyEnabled: true}, Network{UpstreamProxy: b, UpstreamProxyEnabled: true}, true},
	} {
		if got := SettleUpstreamProxy(tc.prev, tc.next); got.UpstreamProxyEnabled != tc.on {
			t.Errorf("%s: on = %v", tc.name, got.UpstreamProxyEnabled)
		}
	}
	got := SettleUpstreamProxy(Network{}, Network{UpstreamProxy: " socks5://127.0.0.1:1080/ ", UpstreamProxyUsername: " u ", UpstreamProxyPassword: " p "})
	if got.UpstreamProxy != a || got.UpstreamProxyType != UpstreamSOCKS5 || got.UpstreamProxyUsername != "u" || got.UpstreamProxyPassword != "p" {
		t.Errorf("not cleaned or scheme not detected: %+v", got)
	}
	http := SettleUpstreamProxy(Network{}, Network{UpstreamProxy: " http://proxy.example:8080/ "})
	if http.UpstreamProxy != "proxy.example:8080" || http.UpstreamProxyType != UpstreamHTTP {
		t.Errorf("HTTP scheme not detected: %+v", http)
	}
	auto := SettleUpstreamProxy(Network{}, Network{UpstreamProxy: "proxy.example:1080"})
	if auto.UpstreamProxyType != "" {
		t.Errorf("an address without a scheme must stay auto-detected: %+v", auto)
	}
}

func TestCleanUpstreamProxy(t *testing.T) {
	for in_, want := range map[string]string{
		"":                         "",
		"127.0.0.1:1080":           "127.0.0.1:1080",
		"  127.0.0.1:1080\n":       "127.0.0.1:1080",
		"127. 0.0.1 : 1080":        "127.0.0.1:1080",
		"socks5://127.0.0.1:1080/": "127.0.0.1:1080",
		" socks5h://[::1]:1080 ":   "[::1]:1080",
	} {
		if got := CleanUpstreamProxy(in_); got != want {
			t.Errorf("%q: %q, want %q", in_, got, want)
		}
	}
}

func TestIPVersionDefaultsToAuto(t *testing.T) {
	if got := Default().Proxy.IPVersion; got != "auto" {
		t.Fatalf("default ip_version = %q, want auto", got)
	}
	for _, v := range []string{"", "auto", "dual", "ipv6_first", "ipv4", "ipv6"} {
		cfg := Default()
		cfg.Proxy.IPVersion = v
		if err := cfg.Validate(); err != nil {
			t.Errorf("%q refused: %v", v, err)
		}
	}
}

func TestLegacyRelaySecretMovesOutOfURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	raw := `{"network":{"api_relay":"https://relay.example/r/abc?secret=legacy&keep=yes"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Network.APIRelaySecret != "legacy" {
		t.Fatalf("legacy secret was not migrated: %+v", cfg.Network)
	}
	if cfg.Network.APIRelay != "https://relay.example/r/abc?keep=yes" {
		t.Fatalf("relay URL still contains legacy secret or lost other query values: %q", cfg.Network.APIRelay)
	}
}
