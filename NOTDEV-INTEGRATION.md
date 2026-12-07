# NotDev host integration contract

This repository's desktop host is NotDev VPN. The core must preserve the
existing host contract so the host application does not need to be rewritten
to accommodate a core update.

## Process and local interfaces

- Executable name: `Firefox-VPN-Core.exe`.
- Start arguments: `-app -data-dir <private-data-directory>`.
- The host keeps stdin open for the process lifetime; closing it stops the core.
- The host supplies `NOTDEV_FIREFOX_DASHBOARD_LISTEN` with its selected
  loopback address. The core must honor that value when creating its dashboard.
- The host uses the authenticated local API at that address with
  `X-Local-Token`.
- The Firefox SOCKS5 listener is `127.0.0.1:10810`; the host configures
  this value through `config.proxy.listen`.

## API compatibility

Keep the existing endpoints and JSON shapes used by the host, including:

- `GET /api/status`, `GET /api/accounts`, `GET /api/settings`,
  `PUT /api/settings`.
- `GET /api/locations`, `POST /api/locations/ping`,
  `POST /api/location`.
- Account activation, enable/disable, quota refresh, deletion and ordering.
- Sign-in start/poll/answer/cancel and browser sign-in routes.
- `POST /api/power`.

Do not rename response fields or change the request payloads without first
proving the host does not consume them.

## NotDev-owned behavior

- NotDev owns the user interface, setup, account controls, settings screens,
  connection orchestration, and integration with its Xray/Aether networking.
- The core owns Firefox account authentication, Mozilla control-plane access,
  region/server selection, quota management, and its local SOCKS5 service.
- The host turns off the core's system-proxy mode, internal routing, shared
  relay pool, and upstream-proxy options. Those are not host-facing features.
- This Core 1.0.20 base has no bundled WARP engine. Do not reintroduce
  WARP-specific code: NotDev provides its own Aether/MASQUE and Xray paths.
- The core no longer ships its own desktop/mobile TUN service or TUN
  system-proxy mode; NotDev owns the system-wide TUN.
- Keep the core's local SOCKS5 UDP support. The shared FakeDNS and UDP
  helpers under `internal/tun` are retained; they are separate from the
  removed TUN service.

## Change policy

Prefer changes in this repository that preserve the above contract. Do not
require unrelated edits to NotDev's UI, host process, API bridge, or routing
code just to fit an upstream core update. Keep NotDev-specific compatibility
changes here, and test the core against these documented interfaces before
changing the NotDev build pin.
