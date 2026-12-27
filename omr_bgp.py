# Copyright (C) 2026 Ycarus (Yannick Chabanois) <ycarus@zugaina.org> for OpenMPTCProuter
# SPDX-License-Identifier: AGPL-3.0
#
# Optional module: public IPv4 and IPv6 pools, routed to the VPS by BGP,
# shared out to the routers with BIRD 3. Loaded by omradmin.py when present.
# To disable it, see Uninstall in docs/omr-bgp.md: removed alone, the last
# routes stay announced and the nft table loaded.
#
# Each router (user) can be given one IPv4 and one IPv6 of the pools, mapped
# 1:1 on its inner addresses: its MQVPN fixed IP for IPv4, its 6in4 tunnel
# endpoint (REMOTEIP6 of omr-6in4/user<id>) for IPv6. While the router has a
# live MQVPN session, the VPS:
#   - announces <public ip>/32 or /128 to its BGP neighbors (BIRD static
#     protocols omr_routers and omr_routers6, exported by every
#     omr_<neighbor> BGP protocol of the same family as its address)
#   - DNATs the traffic to the public IP to the inner address, and SNATs
#     what the router sends from it (and from its routed LANs in IPv4, its
#     ULA prefix in IPv6) to
#     the public IP (nft table inet omr_bgp, ahead of the VPS's own nat chains)
# so the router enters and exits by its public IP, and only through a VPS
# it is connected to: with several VPS announcing the same pool, the
# upstream follows the router. A lost session is withdrawn within
# BGP_INTERVAL seconds. Setup (install_omr-bgp.sh) and details: docs/omr-bgp.md
#
# A router can also be given a public prefix of the pools per family (IPv4
# /24 to /30, IPv6 /48 to /64), routed to it without NAT for its LAN hosts:
# announced while it is connected, routed (kernel route, proto ROUTE_PROTO)
# to the MQVPN tun and to its session (MQVPN user_routes, written by
# omradmin) in IPv4, to its 6in4 tunnel in IPv6, and let in by the forward
# chain bgp_forward of table inet omr (nftables/omr.nft jumps to it).
#
# Files
# -----
# /etc/openmptcprouter-vps-admin/omr-bgp.json  config, written by the endpoints
# /etc/bird/omr-bgp.conf                       generated, included from
#                                              /etc/bird/bird.conf (the include
#                                              line is appended when missing)
# Nothing on the VPS is touched until omr-bgp.json exists.
#
# Endpoints (admin only)
# ----------------------
# GET  /bgp                config, each router's state, `birdc show protocols`
# POST /bgp                {"local_as": 65001,
#                           "neighbors": [{"name": "up1", "address": "192.0.2.1",
#                                          "as": 64500, "password": "...",
#                                          "multihop": 2}],
#                           "pools": ["203.0.113.0/28", "2001:db8:1::/48"]}
#                          neighbor address IPv4 or IPv6, password and
#                          multihop optional
# POST /bgp/router         {"username": "router1", "public_ip": "203.0.113.5"}
#                          or {"username": "router1", "family": 6}: first free
#                          address of the pools of that family (default 4).
#                          IPv4 needs an MQVPN fixed_ip (POST /mqvpn_user),
#                          IPv6 the router's 6in4 tunnel (POST /vpnips)
# POST /bgp/router/remove  {"username": "router1", "family": 6}
#                          family optional: both addresses
# POST /bgp/prefix         {"username": "router1", "prefix": "203.0.113.8/29"}
#                          or {"username": "router1", "family": 6,
#                          "prefixlen": 64}: first free prefix of that length
#                          (default 29 in IPv4, 64 in IPv6) and family
#                          (default 4). Needs an MQVPN user, and in IPv6 the
#                          router's 6in4 tunnel
# POST /bgp/prefix/remove  {"username": "router1", "family": 6}
#                          family optional: both prefixes

import asyncio
import contextlib
import fcntl
import functools
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

LOG = logging.getLogger('uvicorn.error')

# asyncio.to_thread() is Python 3.9+; the installer still runs omr-admin on
# Python 3.8 (Ubuntu 20.04 kept on its own release), where the sync loop below
# would otherwise die at once with AttributeError. run_in_executor offloads to
# the same default thread pool.
if hasattr(asyncio, "to_thread"):
    _to_thread = asyncio.to_thread
else:
    async def _to_thread(func, *args, **kwargs):
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, functools.partial(func, *args, **kwargs))

BGP_FILE = '/etc/openmptcprouter-vps-admin/omr-bgp.json'
BIRD_CONF = '/etc/bird/bird.conf'
BIRD_INCLUDE = '/etc/bird/omr-bgp.conf'
MQVPN_FILE = '/etc/mqvpn/server.json'
OMR_CONFIG_FILE = '/etc/openmptcprouter-vps-admin/omr-admin-config.json'
OMR_6IN4_DIR = '/etc/openmptcprouter-vps-admin/omr-6in4'
NET_CLASS_DIR = '/sys/class/net'
BGP_INTERVAL = 10
# Consecutive get_status failures before every route is withdrawn: one
# control socket timeout must not flap all the announcements
MQVPN_FAILURES_MAX = 3
# Rounds before the same refused config is tried again (5 min): BIRD down
# or refusing it, every round rewrote it, reloaded the nft table and logged,
# 8640 warnings a day. A changed config is tried at once.
APPLY_RETRY_ROUNDS = 30
# Kernel routes of the routed prefixes: their own protocol number, so the
# ones of a prefix taken back are found again and deleted
ROUTE_PROTO = '77'
# A /32 is the 1:1 address; past /24, ask the upstream for a routed pool
PREFIX4_MIN, PREFIX4_MAX = 24, 30
# A LAN is a /64: longer, no SLAAC
PREFIX6_MIN, PREFIX6_MAX = 48, 64

# fullmatch: with match, '$' also took a trailing newline into BIRD's config
_NAME_RE = re.compile(r'[A-Za-z0-9_]{1,32}')
# Printable ASCII but space, " and \ : the password is a BIRD string
_PASSWORD_RE = re.compile(r'[!#-\[\]-~]{1,80}')
_ULA_NET = ipaddress.IPv6Network('fc00::/7')
_IFACE_RE = re.compile(r'[A-Za-z0-9_.-]{1,15}')

_mqvpn_status = None     # omradmin's _mqvpn_status, set by create_router()
_vps_addresses = None    # every address of the VPS's interfaces, as str
_sync_routes = None      # omradmin's: rewrites a user's MQVPN user_routes
_task = None
_leader_fd = None
_applied = None
_failed = None           # (the config _apply refused, rounds before retrying it)
_mqvpn_failures = 0


# ---- config ----------------------------------------------------------------

def _load_cfg():
    """Raises FileNotFoundError without a config, ValueError on a broken one."""
    with open(BGP_FILE) as f:
        cfg = json.load(f)
    if not isinstance(cfg, dict):
        raise ValueError('not a JSON object')
    return cfg


def _read_cfg():
    try:
        return _load_cfg()
    except FileNotFoundError:
        return {}
    except ValueError:
        # Every endpoint answered 500 for good: POST /bgp writes it again
        LOG.warning("omr_bgp: %s is not valid JSON, read as empty", BGP_FILE)
        return {}


def _write_cfg(cfg):
    # mkstemp creates it 0600: the file holds the BGP passwords
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(BGP_FILE), prefix='.omr-bgp.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, BGP_FILE)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


@contextlib.contextmanager
def _cfg_lock():
    # Every uvicorn worker serves these endpoints
    with open(BGP_FILE + '.lock', 'a') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _family(addr):
    return 'ipv%d' % ipaddress.ip_address(addr).version


def _user_ids():
    """{username: userid} of omr-admin's users."""
    try:
        with open(OMR_CONFIG_FILE) as f:
            # a trailing comma, as omr-admin reads it
            users = json.loads(re.sub(r',\s*}', '}', f.read()))['users'][0].items()
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        return {}
    ids = {}
    for name, u in users:
        with contextlib.suppress(TypeError, KeyError, ValueError):
            ids[name] = int(u['userid'])
    return ids


def _inner_addresses(routed=()):
    """{username: {'ipv4': [fixed ip, routed lans], 'ipv6': [6in4 endpoint, ula]}}: the
    first one is the DNAT target, all are SNAT sources. Checked here: they
    end up in the nft ruleset. *routed*: the public prefixes routed to the
    routers, in user_routes too but leaving with their own addresses."""
    inner = {}
    try:
        with open(MQVPN_FILE) as f:
            mqvpn = json.load(f)
        users, routes = mqvpn.get('users', []), mqvpn.get('user_routes', [])
    except (OSError, ValueError, AttributeError):
        users, routes = [], []
    for u in users:
        with contextlib.suppress(TypeError, KeyError, ValueError):
            inner.setdefault(u['name'], {})['ipv4'] = [str(ipaddress.IPv4Address(u['fixed_ip']))]
    # A routed LAN (/mqvpn_routed) reaches the VPS unmasqueraded by the
    # router: left out, it went out with the VPS's own address
    for r in routes if isinstance(routes, list) else []:
        with contextlib.suppress(TypeError, KeyError, ValueError, AttributeError):
            v4 = inner[r['user']]['ipv4']
            net = str(ipaddress.IPv4Network(r['prefix']))
            if net not in v4 and net not in routed:
                v4.append(net)
    for name, userid in _user_ids().items():
        try:
            with open(os.path.join(OMR_6IN4_DIR, 'user%d' % userid)) as f:
                kv = dict(line.strip().split('=', 1) for line in f if '=' in line)
            v6 = [str(ipaddress.IPv6Interface(kv['REMOTEIP6']).ip)]
        except (OSError, KeyError, ValueError):
            continue
        # On its own: 'auto' (the router picks it) dropped the endpoint too.
        # A ULA only: the main router's may be a global prefix (_valid_ula),
        # which its LAN uses as is, not to be NATed onto one address.
        with contextlib.suppress(ValueError):
            ula = ipaddress.IPv6Network(kv.get('ULA', ''))
            if ula.subnet_of(_ULA_NET):
                v6.append(str(ula))
        inner.setdefault(name, {})['ipv6'] = v6
    return inner


def _connected_users():
    """MQVPN users with a live session, None if the daemon can't tell."""
    status = _mqvpn_status() if _mqvpn_status else None
    if status is None:
        return None
    return {c['user'] for c in status.get('clients') or []
            if isinstance(c, dict) and isinstance(c.get('user'), str)}


def _mqvpn_info():
    """(MQVPN user names, its tun interface), from server.json."""
    try:
        with open(MQVPN_FILE) as f:
            mqvpn = json.load(f)
        names = {u['name'] for u in mqvpn.get('users', []) if isinstance(u, dict) and isinstance(u.get('name'), str)}
        tun = mqvpn.get('tun_name') or 'mqvpn0'
    except (OSError, ValueError, AttributeError, TypeError):
        return set(), 'mqvpn0'
    # checked: it ends up in ip route and nft
    return names, tun if isinstance(tun, str) and _IFACE_RE.fullmatch(tun) else 'mqvpn0'


def _prefixes(cfg):
    """{routed prefix: username}. Checked here: they end up in BIRD, nft and
    ip route, and a prefix with host bits set routed none of its own."""
    out = {}
    for user, ips in (cfg.get('routers') or {}).items():
        for key, network in (('prefix4', ipaddress.IPv4Network), ('prefix6', ipaddress.IPv6Network)):
            with contextlib.suppress(TypeError, KeyError, ValueError, AttributeError):
                out[str(network(ips[key]))] = user
    return out


def _prefix_routes(prefixes):
    """{routed prefix: the interface to its router}: the MQVPN tun in IPv4,
    the router's 6in4 tunnel in IPv6, left out while that one is not there."""
    tun, ids = _mqvpn_info()[1], _user_ids()
    out = {}
    for p, user in sorted(prefixes.items()):
        dev = tun if '.' in p else '6in4-user%d' % ids.get(user, -1)
        if dev == tun or os.path.isdir(os.path.join(NET_CLASS_DIR, dev)):
            out[p] = dev
    return out


def router_prefixes(username):
    """{'ipv4': prefix, 'ipv6': prefix} routed to *username* (omradmin: its
    /config, and its MQVPN user_routes), without the family it has none of."""
    return {_family(p.split('/')[0]): p for p, user in _prefixes(_read_cfg()).items() if user == username}


def active_routes(cfg, connected, inner):
    """{public ip: inner addresses} of the connected routers' public IPs
    that have inner addresses of their family."""
    return {pub: inner[user][fam] for user, ips in cfg.get('routers', {}).items() if user in connected
            for fam, pub in ips.items() if fam in inner.get(user, {})}


# ---- generated configs -----------------------------------------------------

# family: (BIRD static protocol, announced prefix length)
_STATIC = {'ipv4': ('omr_routers', 32), 'ipv6': ('omr_routers6', 128)}
_NFT = {'ipv4': 'ip', 'ipv6': 'ip6'}


def render_bird(cfg, active, prefixes=()):
    """*prefixes*: the routed prefixes to announce (their router connected)."""
    lines = ['# Generated by omr-admin (omr_bgp.py): overwritten on every change']
    for fam, (proto, plen) in _STATIC.items():
        # blackhole: the route only carries the announcement, nft table
        # omr_bgp forwards the traffic (even with a kernel protocol exporting it)
        lines += ['', 'protocol static %s {' % proto, '\t%s;' % fam]
        lines += ['\troute %s/%d blackhole;' % (pub, plen) for pub in sorted(active) if _family(pub) == fam]
        lines += ['\troute %s blackhole;' % p for p in sorted(prefixes) if _family(p.split('/')[0]) == fam]
        lines.append('}')
    for n in cfg.get('neighbors', []):
        fam = _family(n['address'])
        lines += ['', 'protocol bgp omr_%s {' % n['name'],
                  '\tlocal as %d;' % cfg['local_as'],
                  '\tneighbor %s as %d;' % (n['address'], n['as'])]
        if n.get('multihop'):
            lines.append('\tmultihop %d;' % n['multihop'])
        if n.get('password'):
            lines += ['\tauthentication md5;', '\tpassword "%s";' % n['password']]
        # A session carries its own family: IPv6 routes over an IPv4
        # session would need an IPv6 next hop configured by hand
        lines += ['\t%s {' % fam, '\t\timport none;', '\t\texport where proto = "%s";' % _STATIC[fam][0], '\t};', '}']
    return '\n'.join(lines) + '\n'


def render_nft(active):
    # One nft -f transaction: the table is replaced, never seen half-built
    dnat = snat = ''
    for pub, inner in sorted(active.items()):
        nf = _NFT[_family(pub)]
        dnat += '\t\t%s daddr %s dnat %s to %s\n' % (nf, pub, nf, inner[0])
        snat += '\t\t%s saddr { %s } snat %s to %s\n' % (nf, ', '.join(inner), nf, pub)
    return ('table inet omr_bgp\ndelete table inet omr_bgp\ntable inet omr_bgp {\n'
            '\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat - 10; policy accept;\n'
            + dnat + '\t}\n'
            '\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat - 10; policy accept;\n'
            + snat + '\t}\n}\n')


def render_forward(routes):
    """*routes*: {routed prefix assigned: interface to let it through to}."""
    # The routed prefixes go to the router as they are: only inet omr's
    # forward chain can let them in (an accept here, in another table, did
    # not stop its trailing reject). It jumps to bgp_forward
    # (nftables/omr.nft); "add chain" creates it on an older ruleset, which
    # has no jump yet. A public prefix is never in the VPS's masquerade
    # (private and VPN sources only): no NAT exemption needed.
    fwd = 'add chain inet omr bgp_forward\nflush chain inet omr bgp_forward\n'
    for p, dev in sorted(routes.items()):
        fwd += 'add rule inet omr bgp_forward %s daddr %s oifname "%s" accept comment "omr_bgp"\n' % (
            _NFT[_family(p.split('/')[0])], p, dev)
    return fwd


def _nft(script):
    r = subprocess.run(['nft', '-f', '-'], input=script, capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        LOG.warning("omr_bgp: nft failed: %s", (r.stderr or '').strip())
    return r.returncode == 0


def _apply(bird, nft, routes):
    """True once all are live. The NAT is applied whatever BIRD does (it
    serves a pool routed to the VPS without BGP): a config BIRD refused, or
    BIRD stopped, kept every DNAT as it was."""
    ok = _apply_bird(bird)
    if not _nft(nft):
        return False
    # On its own: in the NAT's transaction, a VPS without table inet omr (its
    # base ruleset not loaded) lost the NAT too. Without a prefix there is
    # nothing to let in, its failure is not one.
    if not _nft(render_forward(routes)) and routes:
        ok = False
    return _apply_routes(routes) and ok


def _kernel_routes():
    """{prefix: device} of omr_bgp's kernel routes, None if unreadable."""
    have = {}
    for fam in ('-4', '-6'):
        r = subprocess.run(['ip', fam, 'route', 'show', 'proto', ROUTE_PROTO],
                           capture_output=True, text=True, timeout=10, check=False)
        if r.returncode == 0:
            have.update({w[0]: w[2] for w in (line.split() for line in (r.stdout or '').splitlines())
                         if len(w) >= 3 and w[1] == 'dev'})
        elif fam == '-4':
            # in IPv6, a kernel without it: no route of ours
            return None
    return have


def _apply_routes(routes, have=None):
    """The routed prefixes' kernel routes, *routes* {prefix: device}; those
    of a prefix taken back deleted. omr-service routes only the LANs
    omr-admin knows, and mqvpn none."""
    if have is None:
        have = _kernel_routes()
    if have is None:
        LOG.warning("omr_bgp: ip route show failed")
        return False
    ok = True
    for p in sorted(set(have) - set(routes)):
        ok &= _ip_route('del', p, 'proto', ROUTE_PROTO)
    for p, dev in routes.items():
        if have.get(p) != dev:
            ok &= _ip_route('replace', p, 'dev', dev, 'proto', ROUTE_PROTO)
    return ok


def _ip_route(*args):
    r = subprocess.run(['ip', 'route', *args], capture_output=True, text=True, timeout=10, check=False)
    if r.returncode != 0:
        LOG.warning("omr_bgp: ip route %s failed: %s", ' '.join(args), (r.stderr or '').strip())
    return r.returncode == 0


def _apply_bird(bird):
    if shutil.which('birdc'):
        # Rewritten in place: the root:bird 0640 install_omr-bgp.sh gives it
        # is kept (it holds the BGP passwords, and omr-admin can't chown)
        with open(BIRD_INCLUDE, 'w', opener=lambda p, fl: os.open(p, fl, 0o640)) as f:
            f.write(bird)
        include = 'include "%s";' % BIRD_INCLUDE
        with open(BIRD_CONF, 'a+') as f:
            f.seek(0)
            if include not in f.read():
                f.write('\n' + include + '\n')
        r = subprocess.run(['birdc', 'configure'], capture_output=True, text=True, timeout=30, check=False)
        # birdc exits 0 on a refused config too: BIRD keeps the previous one
        if 'Reconfigur' not in (r.stdout or ''):
            LOG.warning("omr_bgp: birdc configure failed: %s", (r.stdout or r.stderr or '').strip())
            return False
    else:
        LOG.warning("omr_bgp: birdc not found, routes not announced")
    return True


def _leader():
    """Only one uvicorn worker applies: the one holding this flock (kept
    until exit, retried by the others every round)."""
    global _leader_fd
    if _leader_fd is None:
        fd = os.open(BGP_FILE + '.leader', os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        _leader_fd = fd
    return True


def sync_once():
    global _applied, _failed, _mqvpn_failures
    if not os.path.isfile(BGP_FILE):
        # Removed (Uninstall), what was live may be gone too: the same
        # config written again was taken as applied and skipped
        _applied = _failed = None
        return
    if not _leader():
        return
    connected = _connected_users()
    if connected is None:
        _mqvpn_failures += 1
        # At startup too: omr-admin up before mqvpn's control socket withdrew
        # every route BIRD announced from its last config, at each boot
        if _mqvpn_failures < MQVPN_FAILURES_MAX:
            return
        connected = set()
    else:
        _mqvpn_failures = 0
    try:
        cfg = _load_cfg()
    except (FileNotFoundError, ValueError) as e:
        # Read as empty, a typo of a hand edit withdrew every router's IP
        LOG.warning("omr_bgp: %s not read (%s), what is live is kept", BGP_FILE, e)
        return
    prefixes = _prefixes(cfg)
    active = active_routes(cfg, connected, _inner_addresses(prefixes))
    # Announced while connected; routed and let in while assigned (with no
    # session, mqvpn has nowhere to send it and drops it)
    routes = _prefix_routes(prefixes)
    announced = sorted(p for p in routes if prefixes[p] in connected)
    wanted = (render_bird(cfg, active, announced), render_nft(active), routes)
    # nftables.service restarts omr-admin on a ruleset reload (its drop-in),
    # so _applied is reset whenever the table was flushed
    if wanted == _applied:
        if routes:
            # mqvpn or a 6in4 tunnel restarted: the new one came without them
            have = _kernel_routes()
            if have is not None and have != routes:
                _apply_routes(routes, have=have)
        return
    if _failed is not None and _failed[0] == wanted and _failed[1] > 0:
        _failed = (wanted, _failed[1] - 1)
        return
    if _apply(*wanted):
        _applied, _failed = wanted, None
        LOG.info("omr_bgp: %d route(s) announced", len(active) + len(announced))
    else:
        # nft may be live with it all the same: going back to _applied
        # was skipped, and the DNAT it had stayed removed
        _applied, _failed = None, (wanted, APPLY_RETRY_ROUNDS)


async def _loop():
    while True:
        try:
            await _to_thread(sync_once)
        except Exception:  # pylint: disable=broad-except
            LOG.exception("omr_bgp: sync failed")
        await asyncio.sleep(BGP_INTERVAL)


def start():
    global _task
    if _task is None or _task.done():
        _task = asyncio.get_running_loop().create_task(_loop())


def stop():
    global _task, _leader_fd
    if _task is not None:
        _task.cancel()
        _task = None
    if _leader_fd is not None:
        with contextlib.suppress(OSError):
            os.close(_leader_fd)
        _leader_fd = None


def purge_user(username: str, family: Optional[str] = None) -> None:
    """Take back *username*'s public IP of *family* ('ipv4', 'ipv6') or its
    routed prefix ('prefix4', 'prefix6'), all of them without one."""
    if not os.path.isfile(BGP_FILE):
        return
    with _cfg_lock():
        cfg = _read_cfg()
        routers = cfg.get('routers', {})
        ips = routers.get(username)
        if ips is None or (family and family not in ips):
            return
        if family:
            del ips[family]
        if not family or not ips:
            del routers[username]
        _write_cfg(cfg)


# ---- endpoints -------------------------------------------------------------

class Neighbor(BaseModel):
    name: str
    address: str
    as_: int = Field(alias='as', ge=1, le=4294967295)
    password: Optional[str] = None
    multihop: Optional[int] = Field(None, ge=1, le=255)


class BgpConfig(BaseModel):
    local_as: int = Field(ge=1, le=4294967295)
    neighbors: List[Neighbor] = []
    pools: List[str]


class BgpRouter(BaseModel):
    username: str
    public_ip: Optional[str] = None
    family: Optional[Literal[4, 6]] = None


class BgpRouterRemove(BaseModel):
    username: str
    family: Optional[Literal[4, 6]] = None


class BgpPrefix(BaseModel):
    username: str
    prefix: Optional[str] = None
    prefixlen: Optional[int] = Field(None, ge=PREFIX4_MIN, le=PREFIX6_MAX)
    family: Optional[Literal[4, 6]] = None


def _ip(value):
    """ip_address(*value*), without an IPv6 scope: '%' and any text after
    it, newlines included, went as is into BIRD's config and nft's, and
    past the string compares with the other routers' and the VPS's."""
    if '%' in value:
        raise ValueError(value)
    return ipaddress.ip_address(value)


def _first_free(pool, used, routed):
    """The first host address of *pool* out of *used* and of the *routed*
    prefixes, None without one. A prefix is jumped over: tried one by one,
    a /64's addresses never ended."""
    addr = next(iter(pool.hosts()))
    while addr in pool:
        inside = next((n for n in routed if addr in n), None)
        if inside:
            addr = inside.broadcast_address + 1
        elif str(addr) in used or (pool.version == 4 and pool.prefixlen < 31 and addr == pool.broadcast_address):
            addr += 1
        else:
            return addr
    return None


def _in_pools(addr, pools):
    # an address is never in a network of the other family
    return any(addr in ipaddress.ip_network(p) for p in pools)


def _assigned_in_pools(value, pools):
    """True if a router's address or prefix *value* is inside *pools*."""
    net = ipaddress.ip_network(value)   # an address: its /32 or /128
    return any(net.version == pool.version and net.subnet_of(pool) for pool in map(ipaddress.ip_network, pools))


def create_router(get_current_active_user, User, mqvpn_status, vps_addresses, sync_routes=None) -> APIRouter:
    global _mqvpn_status, _vps_addresses, _sync_routes
    _mqvpn_status = mqvpn_status
    _vps_addresses = vps_addresses
    _sync_routes = sync_routes
    router = APIRouter()

    def _admin(user, route):
        if user.permissions != 'admin':
            return {'result': 'permission', 'reason': 'Admin only', 'route': route}
        return None

    def _error(reason, route):
        return {'result': 'error', 'reason': reason, 'route': route}

    @router.get('/bgp', summary="BGP config, routers' public IPs and state, BIRD protocols")
    def get_bgp(current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp')):
            return refused
        cfg = _read_cfg()
        connected = _connected_users()
        inner = _inner_addresses()
        active = active_routes(cfg, connected or set(), inner)
        prefixes = _prefixes(cfg)
        routes = _prefix_routes(prefixes)
        routers = [{'username': user, 'ipv4': ips.get('ipv4'), 'ipv6': ips.get('ipv6'),
                    'prefix4': ips.get('prefix4'), 'prefix6': ips.get('prefix6'),
                    'fixed_ip': inner.get(user, {}).get('ipv4', [None])[0],
                    'ipv6_endpoint': inner.get(user, {}).get('ipv6', [None])[0],
                    'connected': (user in connected) if connected is not None else None,
                    'announced': sorted(pub for pub in ips.values() if pub in active or
                                        (pub in routes and user in (connected or ())))}
                   for user, ips in sorted(cfg.get('routers', {}).items())]
        bird = None
        if shutil.which('birdc'):
            r = subprocess.run(['birdc', 'show', 'protocols'], capture_output=True, text=True, timeout=10, check=False)
            bird = r.stdout
        return {'result': 'done', 'route': 'bgp', 'config': cfg, 'routers': routers, 'bird': bird}

    @router.post('/bgp', summary="Set the BGP AS, neighbors and public IP pools")
    def set_bgp(params: BgpConfig, current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp')):
            return refused
        neighbors = []
        for n in params.neighbors:
            try:
                address = _ip(n.address)
            except ValueError:
                return _error('Invalid neighbor address', 'bgp')
            if address.is_link_local:
                # BIRD refuses it without an interface
                return _error('Invalid neighbor address', 'bgp')
            # omr_routers and omr_routers6 are the static protocols: BIRD
            # refused the whole config over a second one of the same name
            if not _NAME_RE.fullmatch(n.name) or n.name in ('routers', 'routers6') \
                    or any(x['name'] == n.name for x in neighbors):
                return _error('Invalid or duplicate neighbor name', 'bgp')
            if n.password is not None and not _PASSWORD_RE.fullmatch(n.password):
                return _error('Invalid neighbor password', 'bgp')
            neighbors.append({'name': n.name, 'address': str(address), 'as': n.as_,
                              'password': n.password, 'multihop': n.multihop})
        try:
            pools = [str(ipaddress.ip_network(p, strict=False)) for p in params.pools]
        except ValueError:
            return _error('Invalid pool', 'bgp')
        if any(ipaddress.ip_network(p).prefixlen == 0 for p in pools):
            return _error('Invalid pool', 'bgp')
        with _cfg_lock():
            try:
                cfg = _load_cfg()
            except FileNotFoundError:
                cfg = {}
            except ValueError as e:
                # The routers' addresses in it are lost to the new one: kept
                # aside to be put back by hand
                LOG.warning("omr_bgp: %s is broken (%s), kept as %s.broken", BGP_FILE, e, BGP_FILE)
                os.replace(BGP_FILE, BGP_FILE + '.broken')
                cfg = {}
            if any(not _assigned_in_pools(pub, pools)
                   for ips in cfg.get('routers', {}).values() for pub in ips.values()):
                return _error('A router public IP is out of the new pools', 'bgp')
            cfg.update(local_as=params.local_as, neighbors=neighbors, pools=pools)
            _write_cfg(cfg)
        return {'result': 'done', 'route': 'bgp'}

    @router.post('/bgp/router', summary="Give a router a public IP of the pools")
    def set_bgp_router(params: BgpRouter, current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp/router')):
            return refused
        addr = None
        if params.public_ip:
            try:
                addr = _ip(params.public_ip)
            except ValueError:
                return _error('Invalid public_ip', 'bgp/router')
            if params.family and params.family != addr.version:
                return _error('public_ip is not of that family', 'bgp/router')
        version = addr.version if addr else (params.family or 4)
        fam = 'ipv%d' % version
        if fam not in _inner_addresses().get(params.username, {}):
            return _error('User has no MQVPN fixed_ip' if version == 4 else 'User has no 6in4 tunnel', 'bgp/router')
        with _cfg_lock():
            cfg = _read_cfg()
            pools = cfg.get('pools', [])
            routers = cfg.setdefault('routers', {})
            used = {pub for user, ips in routers.items() if user != params.username for pub in ips.values()}
            # a routed prefix's address: DNATed to one router, routed to another
            routed = [ipaddress.ip_network(p) for p in _prefixes(cfg)]
            # the VPS's own address: its DNAT sent SSH, this API and MQVPN
            # itself to the router, whose session then dropped
            vps = {str(ipaddress.ip_address(a)) for a in _vps_addresses()}
            if addr:
                if not _in_pools(addr, pools):
                    return _error('public_ip is out of the pools', 'bgp/router')
                if str(addr) in used:
                    return _error('public_ip already used by another router', 'bgp/router')
                if any(addr in n for n in routed):
                    return _error('public_ip is in a routed prefix', 'bgp/router')
                if str(addr) in vps:
                    return _error('public_ip is an address of the VPS', 'bgp/router')
            else:
                free = (_first_free(p, used | vps, routed) for p in map(ipaddress.ip_network, pools)
                        if p.version == version)
                addr = next((a for a in free if a), None)
                if addr is None:
                    return _error('No free address in the pools', 'bgp/router')
            routers.setdefault(params.username, {})[fam] = str(addr)
            _write_cfg(cfg)
        return {'result': 'done', 'route': 'bgp/router', 'public_ip': str(addr)}

    @router.post('/bgp/router/remove', summary="Take a router's public IP back")
    def remove_bgp_router(params: BgpRouterRemove, current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp/router/remove')):
            return refused
        # without a family both addresses, not the routed prefix (/bgp/prefix/remove)
        for family in (params.family,) if params.family else (4, 6):
            purge_user(params.username, 'ipv%d' % family)
        return {'result': 'done', 'route': 'bgp/router/remove'}

    @router.post('/bgp/prefix', summary="Route a public prefix of the pools to a router, without NAT")
    def set_bgp_prefix(params: BgpPrefix, current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp/prefix')):
            return refused
        net = None
        if params.prefix:
            try:
                # strict: a prefix with host bits set
                _ip(params.prefix.split('/')[0])
                net = ipaddress.ip_network(params.prefix)
            except ValueError:
                return _error('Invalid prefix', 'bgp/prefix')
            if params.family and params.family != net.version:
                return _error('prefix is not of that family', 'bgp/prefix')
        version = net.version if net else (params.family or 4)
        plen = net.prefixlen if net else (params.prefixlen or (29 if version == 4 else 64))
        low, high = (PREFIX4_MIN, PREFIX4_MAX) if version == 4 else (PREFIX6_MIN, PREFIX6_MAX)
        if not low <= plen <= high:
            return _error('Prefix length must be /%d to /%d' % (low, high), 'bgp/prefix')
        if params.username not in _mqvpn_info()[0]:
            # IPv4 is routed to its MQVPN session; announced while it has one
            return _error('User has no MQVPN account', 'bgp/prefix')
        if version == 6 and 'ipv6' not in _inner_addresses().get(params.username, {}):
            return _error('User has no 6in4 tunnel', 'bgp/prefix')
        with _cfg_lock():
            cfg = _read_cfg()
            pools = [n for n in map(ipaddress.ip_network, cfg.get('pools', [])) if n.version == version]
            routers = cfg.setdefault('routers', {})
            others = [ipaddress.ip_network(p) for p, user in _prefixes(cfg).items() if user != params.username]
            # any router's 1:1 address, its own included: DNATed, not routed
            singles = [ipaddress.ip_address(ips[fam]) for ips in routers.values() for fam in _STATIC if ips.get(fam)]
            vps = [ipaddress.ip_address(a) for a in _vps_addresses()]

            def free(n):
                return not any(n.overlaps(o) for o in others) and not any(a in n for a in singles + vps)
            if net:
                if not any(net.subnet_of(p) for p in pools):
                    return _error('prefix is out of the pools', 'bgp/prefix')
                if not free(net):
                    return _error('prefix overlaps another router\'s prefix or public IP, or the VPS', 'bgp/prefix')
            else:
                net = next((n for p in pools if p.prefixlen <= plen
                            for n in p.subnets(new_prefix=plen) if free(n)), None)
                if net is None:
                    return _error('No free prefix of that length in the pools', 'bgp/prefix')
            routers.setdefault(params.username, {})['prefix%d' % version] = str(net)
            _write_cfg(cfg)
        # out of the lock: omradmin's takes its config lock
        if _sync_routes:
            _sync_routes(params.username)
        return {'result': 'done', 'route': 'bgp/prefix', 'prefix': str(net)}

    @router.post('/bgp/prefix/remove', summary="Take a router's routed prefix back")
    def remove_bgp_prefix(params: BgpRouterRemove, current_user: User = Depends(get_current_active_user)):
        if (refused := _admin(current_user, 'bgp/prefix/remove')):
            return refused
        # without a family both prefixes, not the public IPs (/bgp/router/remove)
        for family in (params.family,) if params.family else (4, 6):
            purge_user(params.username, 'prefix%d' % family)
        if _sync_routes:
            _sync_routes(params.username)
        return {'result': 'done', 'route': 'bgp/prefix/remove'}

    return router
