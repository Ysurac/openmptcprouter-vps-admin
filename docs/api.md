# OpenMPTCProuter Server API

`omradmin.py` is the REST API used by OpenMPTCProuter routers to configure and query
their VPS. It is built on [FastAPI](https://fastapi.tiangolo.com/) and served over
HTTPS by uvicorn (MPTCP-aware listening socket in single-worker mode).

- Default listen address: `0.0.0.0` (or `::` when IPv6 is available)
- Default port: `65500`
- TLS certificate/key: `/etc/openmptcprouter-vps-admin/cert.pem` / `key.pem`
- Main configuration file: `/etc/openmptcprouter-vps-admin/omr-admin-config.json`

## Running

```
python3 omradmin.py [--host HOST] [--port PORT] [--workers N]
```

Defaults come from `omr-admin-config.json` (`port`, `host`, `workers` keys). With
`--workers 1` the server uses an MPTCP listening socket; with more workers it falls
back to standard TCP sockets (uvicorn multi-process mode).

On startup ("lifespan") the server:

1. Registers MPTCP BPF schedulers from `/usr/share/bpf/scheduler` (if present) and
   re-applies the configured `net.mptcp.scheduler` sysctl.
2. Synchronizes Shadowsocks-Go users from the config.
3. Starts the optional `omr_metrics` auto-learning loop (no-op unless enabled, see
   [omr-decision-engine.md](omr-decision-engine.md)).
4. Starts the optional `omr_bgp` loop (no-op until `omr-bgp.json` exists).
5. With `"mqvpn_auto_fixed_ip": true` in `omr-admin-config.json` (off by
   default, `POST /global_options`), gives every MQVPN user without a fixed IP
   one (see `/mqvpn_user`).

Additionally, importing `omradmin` — which happens once per uvicorn worker,
before the `lifespan` startup step above runs — replays two pieces of state
that have no persistence of their own: GRE tunnels are re-added from the
`gre_tunnels` config, and the dynamic nftables chains (`user_accept`,
`user_dnat`, `gre_snat`, `client2client`, `dscp_mark`, `ct_helpers`) are
rebuilt from `omr-admin-config.json`. Neither GRE interfaces nor nft rule
*contents* survive a reboot/ruleset-reload on their own, so this replay is
what makes them do so. The packaged `debian/omr-admin.service` is ordered
after `nftables.service`, and the `debian/omr-admin-resync.conf` drop-in
installed under `nftables.service.d/` try-restarts omr-admin after every
nftables start or reload (both re-run `/etc/nftables.conf`, which begins with
`flush ruleset`), so the replay is re-triggered whoever reloaded the firewall,
instead of relying on them to also restart omr-admin by hand.

## Authentication

All endpoints except `/`, `/token`, `/login_basic`, `/clienthost` and `/mptcpsupport`
require a JWT bearer token.

- `POST /token` — OAuth2 password flow (`username` / `password` form fields).
  Returns `{"access_token": "...", "token_type": "bearer"}`. Users are stored in
  `omr-admin-config.json` under `users`.
- `GET /login_basic` — HTTP Basic login that sets the token as an `Authorization`
  cookie and redirects to `/docs` (used to access the Swagger UI from a browser).
- `GET /logout` — clears the `Authorization` cookie.

The token is accepted either as an `Authorization: Bearer <token>` header or as the
`Authorization` cookie. The cookie's token (30 minutes) works only as that cookie,
from the address that logged in, and for same-origin requests: a browser sends the
cookie to every HTTPS port of the VPS.

### Permissions

Each user has one of three permission levels:

| Level   | Meaning |
|---------|---------|
| `ro`    | Read-only: configuration-changing endpoints return `{'result': 'permission'}` |
| `rw`    | Read/write on the user's own configuration |
| `admin` | Full access, including user management endpoints |

### Response conventions

Configuration endpoints return a JSON object of the form:

```json
{"result": "done|error|warning|permission", "reason": "...", "route": "<endpoint>"}
```

`warning` is typically returned when the target software is not installed on the VPS.

A route that moves a service to a new port (`/shadowsocks`, `/shadowsocks-go`, `/glorytun`, `/dsvpn`, `/mqvpn`, `/openvpn`, `/xray` turning Reality on) answers `error` / `Port not opened: <why>` when the firewall refuses the new port (`No more than 1024 firewall entries per user`, `Firewall rule refused`); the old port then stays open. The next call opens it again, even with nothing else changed. `/openvpn` refuses a new port another user's DNAT takes (`Port redirected by: ...`) or the server uses (`Port used by the server`), as `/mqvpn` and `/shadowsocks-go` do.

## Endpoints

### General / status

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Welcome banner (no auth) |
| GET | `/status` | Server load average, uptime, release, traffic counters |
| GET | `/config` | Full configuration for the current user (keys, ports, VPN/proxy settings…) |
| GET | `/clienthost` | Client IP as seen by the server (no auth) |
| GET | `/mptcpsupport` | Check whether the current connection uses MPTCP (no auth) |
| GET | `/update` | Trigger the VPS update script (`omr-update` service), in a transient `omr-update-run` unit that stops `omr` and starts it again however the update ends |
| GET | `/openapi.json` | OpenAPI schema (auth required) |
| GET | `/docs` | Swagger UI (auth required, see `/login_basic`) |
| GET | `/speedtest?size=N` | Download speed test: streams N MiB (1–100, default 10) of zeroes; `X-MPTCP` header reports MPTCP status. At most 8 running per user and 16 per worker (429 beyond) |
| POST | `/speedtest` | Upload speed test: measures the received request body, returns bytes/duration/speed. Measured over 300 s at most; an upload with nothing received for 30 s is answered 408 and gives its slot back |

### Proxy configuration

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| POST | `/proxy` | `Proxy` | Select the proxy used by the current user. Accepts exactly the names `GET /config` advertises in `proxy.available` and `/proxy_list` returns: `shadowsocks`, `shadowsocks-go`, `shadowsocks-rust`, `v2ray[-vless/vmess/socks/trojan]`, `xray[-vless/vless-reality/vmess/socks/trojan/shadowsocks]`, `none` |
| GET | `/proxy_list` | – | Proxy names installed on this server (same list as `proxy.available` in `GET /config`) |
| POST | `/shadowsocks` | `ShadowsocksConfigparams` | Shadowsocks-libev settings: port, method, key, fast_open, reuse_port, no_delay, MPTCP, obfs (v2ray/obfs plugin, tls/http). A new port a user's VXLAN has enabled is refused (`Port used by the VXLAN of: ...`), and so is one the server uses: what listens (sshd, this API...), a proxy's or MQVPN's configured port, a suspended user's (`Port already used on the server`) |
| POST | `/shadowsocks-go` | `ShadowsocksGoConfigparams` | Shadowsocks-Go settings: port, method (`2022-blake3-aes-256-gcm`, or `2022-blake3-aes-128-gcm` written as aes-256; any other is `Invalid method`), fast_open, reuse_port, MPTCP. A new port a router redirects, a user's VXLAN has, or the server uses (a shadowsocks-libev port of any user, a proxy, MQVPN, a listener) is refused. Server-wide: the administrator or the main router only |
| POST | `/v2ray` | `V2rayconfig` | Refresh V2Ray key/port in the user config |
| POST | `/xray` | `Xrayconfig` | XRay settings: VLESS Reality toggle (auto-heals an empty/placeholder x25519 key pair), Shadowsocks 2022 method (`2022-blake3-aes-256-gcm` or `2022-blake3-chacha20-poly1305`; `2022-blake3-aes-128-gcm` is set as aes-256, the keys being 32 bytes; anything else is refused), transport (`tcp`, `grpc`, `xhttp`); also ensures the `omrin-tunnel` inbound carries a VLESS Reverse Proxy client (`reverse_key` in the response) used for VPS→LAN port forwarding. Turning Reality on is refused while tcp/443 is in use on the server or redirected (DNAT) by a user on the shared IPs |
| POST | `/v2rayredirect` / `/xrayredirect` | `V2rayparams` / `Xrayparams` | Redirect a server port to the router through V2Ray/XRay (name, port, proto, optional destip/destport). Refused on a port another user's DNAT or the main router's bulk redirect takes on the shared IPs, an enabled VXLAN port, and one the same user already redirects elsewhere (`Port already redirected by this user`: a moved forward is taken at the router's next sync, once it has removed the old one) |
| POST | `/v2rayunredirect` / `/xrayunredirect` | idem | Remove such a redirection; without `destip`, the redirection of that port and protocol whatever its destination |

### VPN configuration

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| POST | `/vpn` | `Vpn` | Select the VPN used by the current user (`openvpn`, `openvpn_bonding`, `glorytun_tcp`, `glorytun_udp`, `dsvpn`, `mlvpn`, `mqvpn`, `softether`, `none`) |
| POST | `/glorytun` | `GlorytunConfig` | Glorytun key, port, chacha20 toggle. A router other than the main one can't take another user's port, a server port, or the default port of another userid (65000-65063, 65400-65463). A new port a user's VXLAN has enabled is refused to everyone (`Port used by the VXLAN of: ...`) |
| POST | `/dsvpn` | `DSVPN` | DSVPN key and port, with the same port restrictions as `/glorytun` |
| POST | `/mlvpn` | `MLVPN` | MLVPN password, timeout, reorder buffer, loss tolerance, cleartext |
| POST | `/mqvpn` | `MQVPN` | MQVPN scheduler (`minrtt`, `wlb`, `backup`, `backup_fec`, `rap`, `wlb_udp_pin`, `wrtt`, `wrr`, `redundant`, `dscp`), port (default 443), FEC (xor/reed_solomon/…), reinjection (`default`, `deadline`; `dgram`, removed from mqvpn 0.18.0, is written as `default`), congestion control (bbr2/bbr/cubic/…), mqvpn 0.18.0's `path_mtu` (0 or 1280-9000) and `pmtud` (both have to match the router's) and `tun_offload`/`tun_gro` (in server.json's `advanced` object), each left as it is when not sent, reorder (`enabled` `on`, `off`, `auto` or a boolean, written as the JSON boolean mqvpn 0.19.0 requires, also when no reorder is sent, and reported by `/config` as `on` or `off`; `cap_packets` a power of two) and up to 16 per-port reorder rules (`proto` udp/tcp, `port` 0-65535, `profile` cellular_bond/fiber_lte/quic_bulk/low_latency/default_udp). The `key` sent is ignored. A new port a user redirects (DNAT on the shared IPs), has enabled for its VXLAN, or another service listens on is refused |
| POST | `/mqvpn_user` | `MQVPNUser` | Admin only: set or clear a fixed IP for an MQVPN user. The fixed IP of a suspended (disabled) user is refused to the others. With `"mqvpn_auto_fixed_ip": true` in `omr-admin-config.json` (off by default, set with `POST /global_options`, read at each use), omr-admin picks one itself for each new MQVPN user and, at startup, for each user without one: the address its router reports using (`vpnremoteip`, so a connected router keeps it), else subnet + userid + 2, else the first free one, never another user's fixed IP (a suspended one's too) or reported address. It is set live over the control socket; an address the router's own session uses is pinned from mqvpn's next start, and one mqvpn refuses for a new user leaves it without a fixed IP, as before |
| POST | `/mqvpn_routed` | `MQVPNRouted` | Read-write users: `{"enabled": true}` routes the user's LANs (its `lanips` of a router range) through MQVPN, the router no longer masquerading them: they go to `server.json`'s `user_routes` and to the running daemon (`set_user_routes`), omr-service routes them to `mqvpn0` and the VPS masquerades them. MQVPN sends a LAN address to the session that last sent from it, so the routers of one LAN (an HA pair, each its own user, put in one `lan_group` by the administrator with `/modify_user`) can all route that same network; a LAN overlapping another routed user's, the same network too outside its `lan_group`, is refused (`conflict`), here and by `/lan`. A user without a routable LAN (none set with `/lan` yet, or none in a private range), or with one overlapping the VPS's own networks (see `/lan`), gets an `error`. `false` removes them. Reported by `/config` as `mqvpn.routed`. The routes are written again at startup (a VPS update reinstalls `server.json` without them) and when a suspended user is enabled again |
| GET | `/mqvpn_users` | — | Admin only: list MQVPN users with, per name, `configured` (present in `/etc/mqvpn/server.json`, plus its `fixed_ip`), `known` (accepted by the running daemon, from the control socket's `list_users`) and `connected` (has a live session, from `get_status`); `known`/`connected` are `null` and `control.error` is set when the control socket can't be reached. Sessions authenticated with the server-wide `auth_key` (reported by the daemon as user `(global)`) are not listed as users but counted in `global_key_clients`. The control socket address is read from `control_listen` in `server.json` (default `127.0.0.1:9090`, wildcard binds reached via loopback) and echoed as `control.address`; warns if MQVPN isn't installed |
| POST | `/mqvpn_dscp` | `MQVPNDscpParams` | Sync the current user's per-WAN DSCP class assignments (`pins: [{iface, dscp: [...]}]`) into MQVPN's per-path `dscp_mask`, pushed live over the control socket and persisted in `/etc/mqvpn/server.json`'s `path_policy` so it survives a restart/reconnect; warns if MQVPN isn't installed |
| POST | `/mqvpn_weight` | `MQVPNWeightParams` | Sync the current user's per-WAN weights (`weights: [{iface, weight}]`) into MQVPN's per-path `weight`, same live + persisted push as `/mqvpn_dscp`; warns if MQVPN isn't installed |
| POST | `/openvpn` | `OpenVPN` | OpenVPN TCP port and cipher |
| POST | `/softethervpn` | `SoftEtherVPN` | SoftEther cipher and password; an error, nothing saved, when SoftEther refuses them |
| POST | `/wireguard` | `WireGuard` | Replace the caller's WireGuard peers (`[{ip, key}]`). An `ip` that isn't an address or prefix refuses the list (`Invalid ip`); peers whose `ip` is not a single router address of `10.255.247.0/24` are left out before the rest is checked; an invalid key on a remaining peer refuses the list. Routers from this release on send only their tunnels to this server (its endpoint one of the server's addresses) |
| POST | `/vxlan` | `Vxlan` | VXLAN tunnel over the VPN: enable, mode (`l3` routed P2P, default, or `l2` bridged — clients sharing a VNI land on the same server-side bridge), VNI, UDP port (default 4789), local/remote IPv4+IPv6, MTU. Non-admin users may not set `vni` (admin-assigned only, see below). Returns `result: conflict` when the resulting VNI + port pair is already held by another user: Linux accepts a single VXLAN device per VNI and port, so users sharing a VNI must each have their own port. The UDP port of every enabled user is dropped when it doesn't come from a VPN interface, `client-wg*` or `lo` (the `vxlan_input` chain, hooked before the base input chain), whatever port the base ruleset or a user opens; a port one of the server's UDP services has is never dropped. A new port one of those services has (shadowsocks, glorytun, WireGuard, OpenVPN and MLVPN over UDP, MQVPN, a proxy), running or not, or glorytun's 65000–65063 of any userid, is refused, admin or not (`Port used by the server`); another user's VXLAN port is shared. A `localip`/`localip6` in another userid's default slice is refused, that userid given or not, unless the user already has it. A VNI another enabled user has is refused (`result: conflict`) unless the administrator merged them on purpose (`/vxlan_user` with `force: true`, recorded as `vni_shared`) or gave that VNI to each of them: a user's default VNI (userid + 1) given to another user no longer puts its router on that user's L2 bridge. Default L3 addresses derive from the userid: `10.255.249.0/24` in /30 slices for userids 0–63, `10.255.224.0/20` for 64–1087, `fd00::b0<hex>:1/126` below 256 and `fd00::b<hex>:1/126` up to 4095; past those set `localip`/`remoteip`/`localip6`/`remoteip6` explicitly |
| GET | `/vxlan_vnis` | — | Admin only: list every user's VNI/port/mode/enabled state, to review assignments and spot collisions before assigning one |
| POST | `/vxlan_user` | `VxlanUser` | Admin only: assign a specific user's VNI, UDP port, mode or enabled state. Rejects a VNI already used by another user unless `force: true` is passed to deliberately merge them into the same L2 segment; the merge is recorded (`vni_shared`) on this user and the users it is merged with, so their `/vxlan` accepts it. A VNI + port pair already held by another user is always rejected, force or not, since the kernel refuses the second device (`A VXLAN device with the specified VNI already exists`); the one exception is a request that merely disables an already colliding user. A new port one of the server's UDP services has (shadowsocks, glorytun, WireGuard, MQVPN, a proxy) is refused, as with `/vxlan` |
| POST | `/vpnips` | `VPNips` | Set the user's VPN local/remote IPs (RFC1918 IPv4, optional IPv6/ULA). The same addresses again are accepted, and rewrite the user's 6in4 file when it differs. `ula` is a /48 to /64 of fc00::/7, or for the main router also a public prefix the provider routes to the VPS (with no address of the VPS in it). A refused `ula` is left out: the tunnel addresses are applied all the same, and the answer is still `error` / `Invalid ula` |

Port changes update the matching VPN service's config file and restart the
service when the on-disk file actually changed (MD5 comparison); the firewall
rules needed to reach that port are handled separately by the nftables engine
described below.

### Firewall (nftables)

Firewall enforcement is nftables-based (migrated from Shorewall). All state
lives in `omr-admin-config.json` — per-user `fw_ports` entries plus global
`bulk_redirect_v4`/`bulk_redirect_v6`/`client2client`/`sipalg` flags — and
every change is re-rendered into the relevant dynamic chain of the `inet omr`
table (`user_accept`, `user_dnat`, `gre_snat`, `client2client`, `dscp_mark`,
`ct_helpers`) and applied as one atomic `nft -f -` transaction, so there's no
MD5-diff-then-reload dance and no partial-apply window. The static base
ruleset/chain declarations ship separately (`nftables` package plus the
sibling `openmptcprouter-vps` repo's `nftables/omr.nft`); these endpoints
only ever flush/repopulate chain *contents*. The `/firewall*` endpoints have
`/shorewall*` aliases, the historical names older routers still call, even
though Shorewall itself is no longer used.

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| POST | `/firewall` (alias `/shorewall`) | `ShorewallAllparams` | Enable/disable the "redirect all ports (1–64999) to the router" DNAT rules (`redirect_ports`: `enable`/`disable`, `ipproto`: `ipv4`/`ipv6`/`any`), stored as `bulk_redirect_v4`/`bulk_redirect_v6`. The ports the proxies and MQVPN are configured to listen on (MQVPN's udp/443, Reality's tcp/443) are left out of it. Server-wide: the administrator or the main router only |
| POST | `/firewalllist` (alias `/shorewalllist`) | `ShorewallListparams` | List the OMR-managed rules for the current user, read back from `fw_ports` and rendered in the Shorewall rules-file line layout (`DNAT\t\tnet\t\tvpn:...\tproto\tport\t# OMR user redirect name port proto`), which the router's `openmptcprouter-vps` init script greps and awk-splits to reconcile its port forwards |
| GET | `/firewall_rules` | — | Admin only: list every user's rules (the administrator's own service ports included), each with the fields `/firewallclose` takes to remove it |
| POST | `/firewallopen` (alias `/shorewallopen`) | `Firewallparams` | Open/redirect a port (name, port, proto, fwtype `ACCEPT`/`DNAT`, optional source_dip/source_ip/comment). A rule nft refuses is not kept and is reported (`Firewall rule refused`). When nft refuses the rules without it too (another entry, or nft itself), it is kept and loaded once nft takes them |
| POST | `/firewallclose` (alias `/shorewallclose`) | `Firewallparams` | Remove a previously added rule. The administrator gives `username` to these three routes to act on a router's rules, refused as that router's own would be (port of another user, port used by the server); anyone else giving another user gets `permission`. A router closes at its next sync the rules named `router ...` it doesn't have itself: use another name for a rule to keep |
| POST | `/sipalg` | `SipALGparams` | Enable/disable SIP ALG via an nft `ct helper` object for SIP plus a rule assigning it (`ct_helpers` chain), replacing Shorewall's AUTOHELPERS/DONT_LOAD toggle |

`ipproto` accepts `ipv4`, `ipv6` and `any` on the four firewall endpoints.
`any` means both families: LuCI's "Restrict to address family = IPv4 and
IPv6" stores `family='any'` in uci and the router's
`_vps_firewall_redirect_port` passes that value through untouched, so
anything else here is a rule the router believes it pushed and the VPS never
applied (the router doesn't look at the API result). With `any`, an address
restriction pins the rule to the family of that literal; with `ipv4` or
`ipv6`, an address of the other family is refused (`Address of the other IP
family`): an IPv4 `source_dip` on a v6 rule would render nft syntax that
doesn't parse, and the chain is flushed in a single transaction.

### Filtering by country or network (omr-geoban)

Wrappers around `/usr/local/bin/omr-geoban` (sibling `openmptcprouter-vps`
repo), which filters the new connections arriving from the internet by the
country or network (ASN) of their source, in its own `inet omr_geoban` table.
The script does the work and the checks; omr-admin only writes to
`omr-geoban.conf` the keys the script has no command to replace (`EXEMPT`,
`OPEN_PORTS`, the MaxMind credentials), always 0600, and puts the file back
as it was when the script refuses. Server-wide: the administrator or the main
router only. Every endpoint warns if omr-geoban isn't installed.

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| GET | `/geoban` | — | The configuration (`mode`, `countries`, `exempt`, `open_ports`, `source`, `maxmind_account_id`, `maxmind_license_key_set`: never the key), whether the table is loaded (`active`), the packets it `dropped`, what is `applied` (`/var/lib/omr-geoban/applied`) and the country `groups` |
| POST | `/geoban` | `Geoban` | `mode` (`off`/`allow`/`deny`), `countries` (ISO codes, groups and AS numbers, `-` to take one out: `["europe", "-ru", "-as16276"]`), `exempt` and `open_ports` (`tcp/<port>`, `udp/<first>-<last>`; `tcp/65222`, SSH, by default, `[]` filters it too), each replacing the list, `force`. Left out, a field keeps its value; changing `exempt` or `open_ports` re-applies the current list. `allow`/`deny` are refused (`conflict`, with the `blocked` peers) when they would block a peer connected now, a router WAN or an SSH session, unless `force`; nothing changes then |
| POST | `/geoban_source` | `GeobanSource` | `source`: `dbip` or `maxmind` (with `maxmind_account_id` and `maxmind_license_key`, written to the file, never on a command line), `force`. Downloads and applies from the new source first, refused like `/geoban` |
| POST | `/geoban_check` | `GeobanCheck` | `addresses` (at most 64): the country, AS number, organisation and verdict of each |
| GET | `/geoban_asn?name=...` | — | The networks whose name contains `name` (matched whole) or whose number it is, the largest first, with their country and IPv4 address count |

### Network settings

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| POST | `/mptcp` | `MPTCPparams` | Server MPTCP settings: checksum, path manager, scheduler, syn retries, congestion control, and protocol-version specific knobs. `pm_type`, `close_timeout`, `stale_loss_cnt` and `syn_retrans_before_tcp_fallback` left blank or out keep the VPS's value; `0` is applied as a value (for `pm_type`, the in-kernel path manager). A value the kernel refuses is not saved in sysctl.d and is reported (`Refused by the kernel: <key>`). Only the sysctls it sets are rewritten in sysctl.d, the installer's other `net.mptcp` lines are kept. `bbr_loss_thresh` (1-255, in 1/256: the BBRv3 loss rate above which bandwidth probing stops, kernel default 5 = 2%) sets `tcp_bbr.loss_thresh` on a kernel with the OMR patch, kept across reboots in `/etc/tmpfiles.d/omr-bbr-loss-thresh.conf`; blank or out keeps the VPS's value, and `/config` reports it as `mptcp.bbr_loss_thresh` (empty without the patch) |
| POST | `/mptcp_dscp` | `MPTCPDscpParams` | Sync the router's per-WAN DSCP pins (`pins: [{dscp, remote_id}]`) into bpf_dscp's `dscp_remote_id` map via `mptcp-scheduler-dscp.sh`; keyed by MPTCP remote endpoint id since every subflow shares one local IP on the VPS. Warns if `mptcp-dscp-manager` isn't installed, an error naming the classes whose pin could not be set |
| POST | `/mptcp_weight` | `MPTCPWeightParams` | Sync the router's per-WAN weights (`weights: [{remote_id, weight}]`) into bpf_weight(_rr)'s `weight_remote_id` map via `mptcp-scheduler-weight.sh`, cleaning up remote ids dropped since the previous sync. Warns if `mptcp-weight-manager` isn't installed |
| POST | `/dscp_classify` | `DscpClassifyParams` | Mirror the router's destination→DSCP classification (`entries: [{dscp, cidr}]`) into native per-class/family nft sets plus the `dscp_mark` chain's `ip[6] dscp set` rules, so the VPS's own outbound traffic to a proxied destination carries the same DSCP as the router→VPS leg. Every set is replaced in one nft transaction. Warns if `nft` isn't installed |
| POST | `/bypass` | `ByPass` | IPs to bypass (direct out via `intf` instead of the tunnel) |
| POST | `/wan` | `Wanips` | Router WAN IPs (written to the Shadowsocks ACL white list) |
| POST | `/lan` | `Lanips` | Current user LAN subnets (also updates OpenVPN iroutes when client2client is enabled). `/config` gives the other routers only a LAN this would accept with client2client on, never one stored while it was off. A router other than the main one has at most 16, none wider than a /16 of 10.0.0.0/8, 172.16.0.0/12 or 100.64.0.0/10, or a /20 of 192.168.0.0/16. A LAN overlapping one of the VPS's own networks (an interface's that is not a tunnel, a Docker bridge's too, its default gateway, a DNS server) is an `error`, the main router's too: routed to the router, the VPS lost it |

### Backup

| Method | Path | Description |
|--------|------|-------------|
| POST | `/backuppost` | Upload the router backup (`data`: tar.gz encoded in base64); keeps the 10 most recent timestamped copies. The administrator gives `username` here and to the two routes below to act on a router's backups; anyone else giving another user gets `permission` |
| GET | `/backupget[?filename=...][&username=...]` | Download the latest (or a specific) backup for the current user, base64-encoded |
| GET | `/backuplist[?username=...]` | List available backups with modification times, and the `username` they are of |

### User management (admin only)

| Method | Path | Body model | Description |
|--------|------|------------|-------------|
| POST | `/add_user` | `NewUser` | Create a user: username, permission, default VPN/proxy, optional userid, keys, Shadowsocks port, public exit IP. The userid is 2 to 253 (253 users with the main router's 0, plus admin); only userids up to 63 get Glorytun TCP/UDP and DSVPN tunnels, which `/config` then leaves out of `vpn.available`. Without a Shadowsocks port, it gets the lowest free one from 65101 (none in use by a user, a listener or the server's configs); an error when none is left. `DEFAULT`, `ipp_tcp.txt`, `ipp_udp.txt`, `server` (the CN of OpenVPN's own certificate), `ca` (`pki/private/ca.key` is the CA's key) a name starting with `-` and one longer than 63 characters (MQVPN's limit: it refuses its whole config over a longer one) are refused, and so are `omr-reverse` and a name that differs from an existing one only by case (`User already exists`: Xray compares its clients' emails lowercased and refuses its whole config over a duplicate) |
| POST | `/modify_user` | `ModifyUser` | Change password, enabled/disabled state, VPN, proxy or `lan_group` of a user. Users of one `lan_group` (an HA pair) may have the same LAN, with `/client2client` and through `/mqvpn_routed`; an empty `lan_group` takes the user out of its group, refused (`conflict`) while it shares a routed LAN with it. Disabling also cuts the user's access: its xray/v2ray clients, shadowsocks ports, shadowsocks-go and MQVPN users and SoftEther account are taken out, its glorytun/DSVPN units stopped, OpenVPN refuses it (`disable` in its ccd, and its certificate revoked: the UDP instance has no ccd; `/config` issues it none while it is suspended, and its certificate is valid again once it is enabled, a new one issued at the next `/config` if it can't be) and its WireGuard peers are left out of wg0.conf. What was taken is kept under `access_suspended` and put back when the user is enabled again (an MQVPN fixed IP applies at mqvpn's next start). Its GRE tunnels are left as they are while suspended and updated when it is enabled again; its shadowsocks ports and MQVPN fixed IP are not given to another user meanwhile. Users disabled by an older release are suspended at startup, or when disabled again. An administrator can't disable its own account (every later call, the one enabling it again too, would be refused) |
| POST | `/remove_user` | `RemoveUser` | Delete a user and all its per-user service configuration, and forget its metrics (a user created again under the name does not see them) |
| POST | `/add_user_note` | `ExistingUser` | Attach a free-form note to a user |
| GET | `/list_users` | — | Dump the full user table |
| GET | `/get-number-of-users` | — | Count of users (excluding the admin) |
| POST | `/client2client` | `ClienttoClient` | Enable/disable client-to-client communication |
| POST | `/serialenforce` | `SerialEnforce` | Enable/disable router serial-number enforcement. Once a router's serial is recorded, its token is only taken by the other routes after it was shown with that serial to `/config` or `/status` (403 `Serial not verified` before) |
| GET | `/global_options` | — | The server-wide options of `omr-admin-config.json` with their current value (the default when not set): `mqvpn_auto_fixed_ip` (false), `gre_tunnels` (true), `6in4` (true), `internet` (true), `serial_enforce` (false), `sipalg` (false), `client2client` (false), `debug` (false), `glorytun_tcp_type` and `glorytun_udp_type` (`static`, or `dhcp`) |
| POST | `/global_options` | `GlobalOptions` | Set some of those options: only the ones sent change, an unknown option or value is refused (422). `sipalg` and `client2client` are applied as their own routes do, `mqvpn_auto_fixed_ip` turned on gives the MQVPN users without a fixed IP one right away, and `debug` changes the log level of the worker answering (the others' at omr-admin's next start). `gre_tunnels` applies to the next users created and at omr-admin's next start, `6in4` at the routers' next `/vpnips`, the others at their next use. The listening `port`/`host`/`workers`, the secrets and the values omr-admin looks up itself are not options |

### Metrics and decision engine (`omr_metrics` module)

These routes are provided by the optional [omr_metrics.py](../omr_metrics.py) module
and mounted at startup when the module is importable. See
[omr-decision-engine.md](omr-decision-engine.md) for the full description of the
learning engine.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/metrics` | Stored router metrics for the current user |
| POST | `/metrics` | Store metrics for one WAN interface; one sample per interface every 2 s at most (429) |
| GET | `/metrics/all` | Metrics of all users (admin only) |
| GET | `/metrics/user` | Current user profile and metrics DB statistics |
| GET | `/metrics/history` | Historical metrics (requires InfluxDB); 429 when two history or report reads already run on that worker |
| GET | `/metrics/report` | Availability report per WAN interface (requires InfluxDB); 503 when the query fails, 429 as `/metrics/history` |
| GET | `/metrics/decision` | Model-assigned weight for each WAN interface |
| GET | `/metrics/quality/forecast` | Link-quality forecast; 10000 history rows at most over all interfaces |
| POST | `/metrics/decision/train` | Train the decision model |
| POST | `/metrics/decision/reset` | Reset the decision model |
| GET/POST | `/metrics/decision/auto` | Get/set the auto-learning state |
| GET | `/metrics/prometheus` | Prometheus-format metrics export |
| GET | `/metrics/engine` | Decision engine status |

`/metrics` adds lightweight latest-snapshot `confidence` and `anomalies` fields
per interface. `/metrics/decision` also returns per-interface `confidence` and
`anomalies`; with InfluxDB history enabled those flags can include trend-based
conditions such as rising loss, rising jitter, rising congestion, flapping, and
gateway changes. `/metrics/prometheus` exposes current anomaly flags as
`omr_interface_anomaly{username,interface,anomaly}` gauges.

### Public IP pool over BGP (`omr_bgp` module)

Provided by the optional [omr_bgp.py](../omr_bgp.py) module, mounted at startup
when importable. Each router gets one IPv4 and/or one IPv6 of pools routed to
the VPS, mapped 1:1 (nft DNAT/SNAT, table `inet omr_bgp`) on its MQVPN fixed IP
or its 6in4 tunnel endpoint; its LANs routed through MQVPN (`/mqvpn_routed`)
leave with its public IPv4 too. BIRD 3 announces `<ip>/32` or `/128` to the
neighbors of the same family only while the router has a live MQVPN session,
checked every 10 s. See [omr-bgp.md](omr-bgp.md) for the setup
(`install_omr-bgp.sh`) and the details. Config in
`/etc/openmptcprouter-vps-admin/omr-bgp.json`, generated BIRD protocols in
`/etc/bird/omr-bgp.conf` (included from `/etc/bird/bird.conf`). All admin only.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/bgp` | Config, each router's public IPv4/IPv6 and routed `prefix4`/`prefix6`, inner addresses, connected and announced state, `birdc show protocols` |
| POST | `/bgp` | Set `local_as`, `neighbors` (`name`, IPv4 or IPv6 `address`, `as`, optional `password`, `multihop`) and IPv4/IPv6 `pools` |
| POST | `/bgp/router` | Give `username` a `public_ip` of the pools, or the first free one of `family` (4 or 6, default 4); IPv4 needs an MQVPN `fixed_ip`, IPv6 the router's 6in4 tunnel |
| POST | `/bgp/router/remove` | Take `username`'s public IP of `family` back, both without it (also done by `/remove_user`) |
| POST | `/bgp/prefix` | Route `username` a public `prefix` of the pools (IPv4 /24 to /30, IPv6 /48 to /64), or the first free one of `family` (4 or 6, default 4) and `prefixlen` (default 29, 64 in IPv6); needs an MQVPN account, in IPv6 the router's 6in4 tunnel too |
| POST | `/bgp/prefix/remove` | Take `username`'s routed prefix of `family` back, both without it (also done by `/remove_user`) |

`/metrics/report?since=7d&interface=wan` (default 7 days, at most 30) sums up
each interface over the window: `availability_pct` (share of samples where the
link was online and reachable), `outages` (`count`, `total_s`, `longest_s`,
`mean_s`, `mtbf_s` and the `recent` ones, newest first, at most 50; one still
going has `"end": null, "ongoing": true` and lasts until the last sample) and
`avg`/`p50`/`p95`/`max` of `latency`, `loss` and `jitter` over the samples where
the link was up. InfluxDB computes the aggregates; at most 2000 state changes
are read per interface, beyond that `outages.truncated` is true and the oldest
outages are left out. Returns 501 with the JSON backend.
