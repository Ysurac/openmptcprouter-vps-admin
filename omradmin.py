#!/usr/bin/env python3
#
# Copyright (C) 2018-2026 Ycarus (Yannick Chabanois) <ycarus@zugaina.org> for OpenMPTCProuter
#
# This is free software, licensed under the GNU General Public License v3.0.
# See /LICENSE for more information.
#

import json
import base64
import binascii
import secrets
import uuid
import configparser
import ipaddress
import argparse
import subprocess
import os
import sys
sys.path.insert(0, '/usr/share/omr-admin')
import platform
import glob
import socket
import socket as _socket
import ssl
import functools
from operator import itemgetter
import re
import hashlib
import hmac
import urllib.parse
#import pathlib
import shutil
import stat
import tempfile
import time
import copy
import types
import io
#from pprint import pprint
from datetime import datetime, timedelta, timezone
from typing import List, Literal, Optional
from shutil import move
from enum import Enum
from os import path
from ipaddress import ip_address, IPv4Address, IPv6Address
import logging
import asyncio
import contextlib

# asyncio.to_thread() is Python 3.9+. The installer still runs omr-admin on
# Ubuntu 20.04 (Python 3.8) when the OS is kept on its own release
# (UPDATE_OS=no), where /speedtest otherwise raises AttributeError. This is the
# same default-executor offload; contextvars are not propagated, which the call
# sites here (_mptcp_status_for_ip) do not use.
if hasattr(asyncio, "to_thread"):
    _to_thread = asyncio.to_thread
else:
    async def _to_thread(func, *args, **kwargs):
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, functools.partial(func, *args, **kwargs))

import itertools
import fcntl
import threading
import uvicorn
import jwt
import requests
from jwt import PyJWTError
from netaddr import *
import psutil
#from netjsonconfig import OpenWrt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import OAuth2PasswordRequestForm, OAuth2
from fastapi.encoders import jsonable_encoder
from fastapi.security.base import SecurityBase
from fastapi.security.utils import get_authorization_scheme_param
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.models import OAuthFlows as OAuthFlowsModel
from fastapi.openapi.utils import get_openapi
from fastapi.openapi.models import SecurityBase as SecurityBaseModel
from pydantic import BaseModel, ConfigDict, Field, field_validator # pylint: disable=E0611
from starlette.status import HTTP_403_FORBIDDEN
from starlette.responses import RedirectResponse, Response, JSONResponse, StreamingResponse
#from starlette.requests import Request
import netifaces

#logging.basicConfig(filename='/tmp/omr-admin.log', encoding='utf-8', level=logging.DEBUG)
LOG = logging.getLogger('api')


logging.basicConfig(level=logging.INFO,
                    format="%(levelname)s: "
                           "%(module)s:%(funcName)s:%(lineno)d - %(message)s")
#LOG = logging.getLogger('OMR-Admin')
LOG = logging.getLogger('uvicorn.error')

class _MetricsAccessFilter(logging.Filter):
    def filter(self, record):
        msg = record.getMessage()
        return '"/metrics' not in msg and '127.0.0.1' not in msg

logging.getLogger('uvicorn.access').addFilter(_MetricsAccessFilter())

PERMANENT_SESSION_LIFETIME = timedelta(hours=24)
ACCESS_TOKEN_EXPIRE_MINUTES = 1440
ALGORITHM = "HS256"
# Usernames end up in file names (OpenVPN ccd/PKI, backups), so a leading dot
# is refused: it would allow '.' and '..' as usernames.
USERNAME_PATTERN = r'^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,255}$'
# For a new user: the name is in file names (backups, keys, NAME_MAX 255),
# and mqvpn takes 63 bytes at most (name[64]): a longer one in server.json
# and mqvpn refused its whole config at its next start, for every router.
USERNAME_MAX_LEN = 63
# Userid 0 (the main router) and 2..253: 253 users, admin has none.
USERID_MAX = 253
# Glorytun and DSVPN give a userid a /30 of a /24 and its port 650NN/654NN:
# past 63 there is none, these users go without.
GLORYTUN_USERID_MAX = 63

def safe_path_join(base_dir, *parts):
    """Join parts onto base_dir, refusing any result that escapes base_dir."""
    base = os.path.normpath(base_dir)
    fullpath = os.path.normpath(os.path.join(base, *parts))
    if not fullpath.startswith(base + os.sep):
        raise ValueError('Path outside of ' + base)
    return fullpath

def log_safe(value):
    """Neutralise line breaks so user supplied values can't forge log lines."""
    return str(value).replace('\r', '\\r').replace('\n', '\\n')

OMR_CONFIG_FILE = '/etc/openmptcprouter-vps-admin/omr-admin-config.json'
OMR_CONFIG_LOCK_FILE = os.path.join(os.path.dirname(OMR_CONFIG_FILE), '.omr-admin-config.lock')
_omr_config_thread_lock = threading.RLock()
_omr_config_lock_state = threading.local()


@contextlib.contextmanager
def _omr_config_lock(exclusive=True):
    """Serialise config access across threads and uvicorn worker processes."""
    depth = getattr(_omr_config_lock_state, 'depth', 0)
    if depth:
        _omr_config_lock_state.depth = depth + 1
        try:
            yield
        finally:
            _omr_config_lock_state.depth -= 1
        return

    deferred = []   # (action, unit) of _systemctl_after_lock, run once the lock is released
    try:
        with _omr_config_thread_lock:
            lock_file = None
            lock_acquired = False
            try:
                lock_file = open(OMR_CONFIG_LOCK_FILE, 'a+')
                try:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
                    lock_acquired = True
                except (OSError, ValueError, AttributeError):
                    # Some tests use in-memory file objects without a file descriptor.
                    pass
                _omr_config_lock_state.depth = 1
                _omr_config_lock_state.deferred = deferred
                _omr_config_lock_state.sockets = {}
                try:
                    yield
                finally:
                    _omr_config_lock_state.depth = 0
                    _omr_config_lock_state.deferred = None
                    _omr_config_lock_state.sockets = None
            finally:
                if lock_file is not None:
                    try:
                        if lock_acquired:
                            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                    finally:
                        lock_file.close()
    finally:
        # Each on its own: one that raised skipped the others, and replaced
        # what the request returned (or raised)
        for action, unit in deferred:
            try:
                if action == 'restart':
                    _restart_service_now(unit)
                else:
                    _systemctl_now(action, unit)
            except Exception:   # pylint: disable=broad-except
                LOG.exception("systemctl %s %s failed", action, unit)


def _drop_deferred(unit):
    """Drop what waits for the config lock to be released for *unit*, and
    return its name without '.service': under both spellings, one unit was
    restarted twice, or stopped and restarted anyway."""
    unit = unit[:-len('.service')] if unit.endswith('.service') else unit
    deferred = getattr(_omr_config_lock_state, 'deferred', None)
    if deferred:
        deferred[:] = [entry for entry in deferred if entry[1] != unit]
    return unit


def _systemctl_after_lock(action, unit):
    """systemctl *action* *unit*, once the config lock is released when it
    is held: every request of every router (its token check included)
    waited for the unit to stop, up to systemd's timeout. The last action
    asked for a unit wins: one restarted then stopped (user removed,
    suspended) was started again once the lock was released. True if it
    did, None when it is deferred."""
    unit = _drop_deferred(unit)
    deferred = getattr(_omr_config_lock_state, 'deferred', None)
    if getattr(_omr_config_lock_state, 'depth', 0) and deferred is not None:
        deferred.append((action, unit))
        return None
    if action == 'restart':
        return _restart_service_now(unit)
    return _systemctl_now(action, unit)


def _serialise_config_write(func):
    """Hold the config lock across a multi-step user lifecycle operation."""
    @functools.wraps(func)
    def wrapped(*args, **kwargs):
        with _omr_config_lock(exclusive=True):
            return func(*args, **kwargs)
    return wrapped


def _json_loads(content):
    """json.loads, and if that fails, again without the trailing commas of a
    hand edit ({"a": 1,}). Only then: the fix-up applied to every read also
    rewrote the stored strings holding ",}" (a forward named "web,}" read
    back as "web}", never matched again by the router's re-posts)."""
    try:
        return json.loads(content)
    except ValueError:
        return json.loads(re.sub(r",\s*}", "}", content))  # pylint: disable=W1401


def _read_omr_config_unlocked():
    with open(OMR_CONFIG_FILE) as f:
        content = f.read()
    return _json_loads(content)


def _owner_only_opener(file, flags):
    """open() opener creating the file 0600 from the start: the config holds
    every user's password and the VPN keys, so its temp copy must not be
    group/world readable even in the moment before it is chmod-ed."""
    return os.open(file, flags, 0o600)


def _atomic_write(path, fill, new_mode=0o600):
    """Replace *path* with what fill(f) writes to f, atomically.

    The daemon configs were truncated then rewritten in place, so a crash, a
    full disk or an exception halfway through left an empty or half-written
    file, which the daemon then failed to parse at its next restart, for
    every user. The temp copy is written and fsynced next to the file, then
    renamed over it: readers see the old file or the new one, never a part.
    It is created 0600 (most of these files hold keys) and then gets the mode
    and owner of the file it replaces, e.g. the installer's 0600 on
    xray-server.json, or *new_mode* if there was none. A symlink (v2ray's
    config.json) is followed, not replaced."""
    path = os.path.realpath(path)
    tmp = '{}.tmp.{}.{}'.format(path, os.getpid(), threading.get_ident())
    try:
        with open(tmp, 'w', opener=_owner_only_opener) as f:
            fill(f)
            try:
                f.flush()
                os.fsync(f.fileno())
            except (OSError, ValueError, AttributeError):
                pass  # fsync is best effort
        try:
            st = os.stat(path)
        except FileNotFoundError:
            os.chmod(tmp, new_mode)
        else:
            os.chmod(tmp, st.st_mode & 0o7777)
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass  # not root: the file stays ours
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _atomic_write_json(path, data, indent=4, new_mode=0o600):
    _atomic_write(path, lambda f: json.dump(data, f, indent=indent), new_mode)


def _atomic_write_text(path, text, new_mode=0o644):
    _atomic_write(path, lambda f: f.write(text), new_mode)


def _write_omr_config_unlocked(data):
    """Atomically replace the config; caller must hold the exclusive lock."""
    tmp = '{}.tmp.{}.{}'.format(OMR_CONFIG_FILE, os.getpid(), threading.get_ident())
    try:
        with open(tmp, 'w', opener=_owner_only_opener) as outfile:
            json.dump(data, outfile, indent=4)
            outfile.write('\n')
            try:
                outfile.flush()
                os.fsync(outfile.fileno())
            except (OSError, ValueError, AttributeError):
                pass  # fsync is best effort
        # The config holds every user's password and the VPN keys, and only
        # root (omr-admin and the root-run helper scripts) ever reads it, so
        # write it owner-only. Enforcing 0600 here rather than preserving the
        # current mode also repairs a file another writer left world-readable:
        # once widened, a preserved mode would otherwise stay 0644 for good.
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass  # keep the default mode of the temp file
        move(tmp, OMR_CONFIG_FILE)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def _mutate_omr_config(mutator, *, make_backup=True):
    """Apply *mutator* to the latest config without losing concurrent updates."""
    with _omr_config_lock(exclusive=True):
        data = _read_omr_config_unlocked()
        initial = copy.deepcopy(data)
        result = mutator(data)
        if data != initial:
            if make_backup:
                backup_config()
            _write_omr_config_unlocked(data)
        return result

# Get main net interface(s) -- the WAN interface used both for traffic
# accounting (get_bytes()/`ip addr show` calls further down) and, since the
# Shorewall->nftables migration, as NET_IFACE in the rendered nft rules
# (see the nft engine block below shorewall_add_port). Detected from the
# default route rather than Shorewall's params.net (which no longer ships
# once a box is on nftables/omr.nft) -- falls back to that file if present,
# for boxes still mid-migration with Shorewall still installed.
def _detect_default_iface(family):
    try:
        entry = netifaces.gateways().get('default', {}).get(family)
        if entry:
            return entry[1]
    except (OSError, ValueError, KeyError):
        pass  # no usable default route, fall back below
    return None

def _detect_iface_legacy(params_net_path):
    try:
        with open(params_net_path, "r") as FILE:
            for line in FILE.read().splitlines():
                if 'NET_IFACE=' in line:
                    return line.split('=', 1)[1]
    except OSError:
        pass  # no params file, fall back below
    return None

IFACE = _detect_default_iface(netifaces.AF_INET) or _detect_iface_legacy('/etc/shorewall/params.net')
IFACE6 = _detect_default_iface(netifaces.AF_INET6) or _detect_iface_legacy('/etc/shorewall6/params.net')

# Read one global address off an interface, or '' when we cannot.
#
# Both detectors above return None when there is no default route for that
# family and the legacy Shorewall params file is gone (it is, on every
# nftables box) -- so IFACE6 is None on any VPS without an IPv6 default route.
# Passing that None straight to subprocess raised
# "TypeError: expected str, bytes or os.PathLike object, not NoneType", which
# the callers' `except (subprocess.SubprocessError, OSError)` does not catch:
# GET /config then answered 500 on every single call. The router treats any
# non-empty body as a config, so it silently applied nothing -- no MQVPN key,
# no Shadowsocks password -- leaving the tunnel on the placeholder key and a
# 403 from the MQVPN server (https://github.com/Ysurac/openmptcprouter/issues/4367).
# TypeError stays in the except tuple as defence in depth.
def _iface_global_addr(iface, family):
    if not iface:
        # Re-detect. IFACE/IFACE6 are module constants evaluated at import, so
        # an omr-admin that started before the default route for this family
        # existed (RA/DHCPv6 still pending at boot) would otherwise report no
        # address for the whole process lifetime -- and once
        # set_global_param() has persisted the empty value there is nothing to
        # correct it. Cheap: netifaces reads the kernel routing table.
        iface = _detect_default_iface(netifaces.AF_INET6 if family == 6
                                      else netifaces.AF_INET)
    if not iface:
        return ''
    flag = '-6' if family == 6 else '-4'
    pattern = r'inet6 (\S+) scope global' if family == 6 else r'inet (\d+\.\d+\.\d+\.\d+)/'
    try:
        out = subprocess.check_output(['ip', flag, 'addr', 'show', iface], timeout=2,
                                      stderr=subprocess.DEVNULL).decode()
    except (subprocess.SubprocessError, OSError, TypeError):
        return ''
    match = re.search(pattern, out)
    return match.group(1) if match else ''

def delete_oldest_files(path, keep = 10, match=None):
    """Remove all but the *keep* newest files of glob *path* (of those whose
    name *match* accepts, when given)."""
    files = glob.glob(path)
    if match is not None:
        files = [fname for fname in files if match(os.path.basename(fname))]
    fileData = {}
    # Another request rotating the same files at once: a 500
    for fname in files:
        with contextlib.suppress(FileNotFoundError):
            fileData[fname] = os.stat(fname).st_mtime
    sorted_files = sorted(fileData.items(), key = itemgetter(1))
    if len(sorted_files) > keep:
        delete = len(sorted_files) - keep
        for x in range(0, delete):
            with contextlib.suppress(FileNotFoundError):
                os.remove(sorted_files[x][0])

def backup_config():
    # Not to the second: the writes of one /add_user, within a second,
    # replaced the copy from before it with one from halfway through
    backup = OMR_CONFIG_FILE + '.' + str(time.time_ns())
    # Created 0600: copy2() created it with the umask, readable until the
    # chmod below.
    with open(OMR_CONFIG_FILE, 'rb') as src, open(backup, 'wb', opener=_owner_only_opener) as dst:
        shutil.copyfileobj(src, dst)
    # The config holds every user's password and VPN keys: a backup of it must
    # not be left group/world readable even if the live file somehow was.
    try:
        os.chmod(backup, 0o600)
    except OSError:
        pass
    # Rotate only our own timestamped backups. The glob must not match the
    # installer's pre-upgrade `omr-admin-config.json.bak`, or this -- which
    # runs on every config change, so its `.<epoch>` backups are always the
    # newest -- would evict that recovery copy within ten writes.
    delete_oldest_files(OMR_CONFIG_FILE + '.[0-9]*')

def _config_if_usable(path):
    """Parse *path* the way the runtime reader does (tolerating a trailing
    comma) and return it only if it carries at least one user; None otherwise.
    A config with no users would let omr-admin start but reject every router."""
    try:
        with open(path) as f:
            content = f.read()
        data = _json_loads(content)
    except (OSError, ValueError):
        return None
    users = data.get('users') if isinstance(data, dict) else None
    if isinstance(users, list) and users and isinstance(users[0], dict) and users[0]:
        return data
    return None

def _tighten_config_backups():
    """chmod 0600 the config backups an older release (or the installer's
    `mv` of a widened live file to `.bak`) left group/world readable. They
    hold the same passwords and VPN keys as the live file, and the installer's
    `.bak` is no longer rotated away, so it would otherwise stay readable."""
    for backup in glob.glob(OMR_CONFIG_FILE + '.bak*') + glob.glob(OMR_CONFIG_FILE + '.[0-9]*'):
        try:
            if os.stat(backup).st_mode & 0o077:
                os.chmod(backup, 0o600)
        except OSError:
            pass

TUNNEL_KEY_GLOBS = ('/etc/glorytun-tcp/tun*.key', '/etc/glorytun-udp/tun*.key', '/etc/dsvpn/dsvpn*.key')

# The routers' backups (/backuppost)
BACKUP_DIR = '/var/opt/openmptcprouter'

def _sysctl_set(key, value):
    """sysctl -w key=value; True if the kernel took it."""
    result = subprocess.run(["sysctl", "-qw", f"{key}={value}"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        LOG.warning("sysctl %s=%s refused: %s", key, log_safe(str(value)),
                    (result.stderr or '').strip()[:300] if isinstance(result.stderr, str) else '')
        return False
    return True

# BBRv3 loss threshold, in 1/256: a module parameter added by an OMR kernel
# patch, absent from other kernels. Not a sysctl, so it is kept across boots
# by systemd-tmpfiles rather than in sysctl.d.
_BBR_LOSS_THRESH = '/sys/module/tcp_bbr/parameters/loss_thresh'
_BBR_LOSS_THRESH_TMPFILES = '/etc/tmpfiles.d/omr-bbr-loss-thresh.conf'

def _bbr_loss_thresh_set(value):
    """Apply and persist tcp_bbr.loss_thresh; True if the kernel took it."""
    try:
        with open(_BBR_LOSS_THRESH, 'w') as f:
            f.write(str(value))
    except OSError as exc:
        LOG.warning("tcp_bbr loss_thresh=%s refused: %s", log_safe(str(value)), exc)
        return False
    line = f'w {_BBR_LOSS_THRESH} - - - - {value}\n'
    if read_proc(_BBR_LOSS_THRESH_TMPFILES) != line.strip():
        _atomic_write_text(_BBR_LOSS_THRESH_TMPFILES, line)
    return True

def _restart_service(unit):
    """systemctl restart *unit*, once the config lock is released (see
    _systemctl_after_lock)."""
    return _systemctl_after_lock('restart', unit)

def _stop_service(unit, disable=False, defer=True):
    """systemctl stop (and disable) *unit*, dropping a restart of it asked
    for meanwhile. The stop waits for the config lock to be released when
    *defer*: not when what the unit reads is removed right after, by its
    ExecStop (omr-vxlan@, omr6in4@), its EnvironmentFile (glorytun-udp@) or
    the restart of Restart=always (glorytun, dsvpn), nor when its
    interface is (gt-udp-tunN, recreated by a restart in between)."""
    if disable:
        subprocess.run(["systemctl", "-q", "disable", unit], check=False)
    if defer:
        return _systemctl_after_lock('stop', unit)
    return _systemctl_now('stop', _drop_deferred(unit))

def _restart_service_now(unit):
    """systemctl restart *unit*; True if it did. A unit that fails to start
    (a config it refuses, a port taken) was not even logged."""
    return _systemctl_now('restart', unit)

def _systemctl_now(action, unit):
    """systemctl *action* *unit*; True if it did, the failure logged."""
    result = subprocess.run(["systemctl", "-q", action, unit], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        LOG.warning("systemctl %s %s failed (%s): %s", action, unit, result.returncode,
                    (result.stderr or '').strip()[:300] if isinstance(result.stderr, str) else '')
        return False
    return True

def _tighten_router_backups():
    """chmod 0600 the router backups an older release left world readable
    (written with the umask, 0644): they hold the routers' keys and
    passwords."""
    try:
        names = os.listdir(BACKUP_DIR)
    except OSError:
        return
    for name in names:
        path = os.path.join(BACKUP_DIR, name)
        try:
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and st.st_mode & 0o077:
                os.chmod(path, 0o600)
        except OSError:
            pass

def _tighten_tunnel_keys():
    """chmod 0600 the glorytun and dsvpn keys an older release left world
    readable: it wrote each user's key with the process umask (0644), and the
    installer never hardened dsvpn0.key. Their daemons run as root."""
    for key in [k for pattern in TUNNEL_KEY_GLOBS for k in glob.glob(pattern)]:
        try:
            if os.stat(key).st_mode & 0o077:
                os.chmod(key, 0o600)
        except OSError:
            pass

def load_startup_config():
    """Read the config at startup, recovering from a backup if the live file
    is missing, empty, truncated, carries a trailing comma or has lost its
    users. Without this a single bad write (or a hand edit) makes omr-admin --
    Restart=always, and poked by omr-service -- crash-loop on json.load and
    never fall back to the rotated backups it keeps. The newest usable backup
    is also written back, so later config changes (which read the live file)
    don't fail in turn. Raises RuntimeError if nothing is usable, so the
    failure is one clear log line, not a silent user-less start."""
    _tighten_config_backups()
    data = _config_if_usable(OMR_CONFIG_FILE)
    if data is not None:
        # The live file is fine: just make sure a copy another writer (or an
        # older release) left world-readable is tightened now, not only at the
        # next config change. It holds every user's password and the VPN keys.
        try:
            if os.stat(OMR_CONFIG_FILE).st_mode & 0o077:
                os.chmod(OMR_CONFIG_FILE, 0o600)
        except OSError:
            pass
        return data
    backups = sorted(
        glob.glob(OMR_CONFIG_FILE + '.bak*') + glob.glob(OMR_CONFIG_FILE + '.[0-9]*'),
        key=lambda p: os.stat(p).st_mtime, reverse=True)
    for backup in backups:
        data = _config_if_usable(backup)
        if data is None:
            continue
        LOG.warning("config %s is unusable, recovering from backup %s", OMR_CONFIG_FILE, backup)
        try:
            with _omr_config_lock(exclusive=True):
                _write_omr_config_unlocked(data)
        except (OSError, ValueError):
            LOG.warning("could not rewrite %s from %s; using the backup in memory", OMR_CONFIG_FILE, backup)
        return data
    raise RuntimeError(f"config {OMR_CONFIG_FILE} is unusable and no backup could be read")

# Get interface rx/tx
def get_bytes(t, iface='eth0'):
    try:
        stat_file = safe_path_join('/sys/class/net', iface, 'statistics', t + '_bytes')
    except ValueError:
        return 0
    if path.exists(stat_file):
        with open(stat_file, 'r') as f:
            data = f.read()
        return int(data)
    return 0

def _pki_index_line_is(line, username):
    """True if a line of easyrsa's index.txt is the certificate of *username*.
    Its subject ends the line (/CN=<name>, maybe more /fields): a substring
    test also matched, and removed, the entries of every user whose name
    starts with this one."""
    subject = line.rstrip('\r\n').split('\t')[-1]
    return re.search(r'/CN=' + re.escape(username) + r'(?:/|$)', subject) is not None

PKI_DIR = '/etc/openvpn/ca/pki'

def _pki_retire_user_certs(username):
    """Mark the still valid certificates of *username* revoked in easyrsa's
    index.txt, so build-client-full can issue a new one (openssl refuses a
    second valid certificate for a subject). The caller regenerates the CRL
    (_openvpn_gen_crl), and decides what its failure means.
    The lines used to be deleted instead: a revoked certificate then left
    the next CRL and worked again, and a valid one could never be revoked.
    The serials of the certificates revoked, empty if none was."""
    index_file = os.path.join(PKI_DIR, 'index.txt')
    if not os.path.isfile(index_file):
        return []
    with open(index_file, 'r') as f:
        lines = f.readlines()
    revoked_at = time.strftime('%y%m%d%H%M%SZ', time.gmtime())
    serials = []
    for i, line in enumerate(lines):
        fields = line.rstrip('\r\n').split('\t')
        if len(fields) >= 6 and fields[0] == 'V' and _pki_index_line_is(line, username):
            fields[0] = 'R'
            fields[2] = revoked_at
            lines[i] = '\t'.join(fields) + '\n'
            serials.append(fields[3])
    if serials:
        LOG.debug("Revoking the previous certificate of %s", log_safe(username))
        _atomic_write_text(index_file, ''.join(lines))
    return serials

def _pki_user_has_valid_cert(username):
    """True if easyrsa's index.txt has a valid certificate of *username*."""
    try:
        with open(os.path.join(PKI_DIR, 'index.txt'), 'r') as f:
            return any(line.startswith('V\t') and _pki_index_line_is(line, username) for line in f)
    except OSError:
        return False

def _pki_restore_user_certs(username, serials):
    """Valid again, the newest certificate of *username* among *serials*
    that _pki_retire_user_certs() revoked, and the CRL regenerated: the
    router connects again with the certificate it has. Not when its files
    are gone or another one is valid (openssl refuses two valid ones for a
    subject). The serial restored, None if none was."""
    index_file = os.path.join(PKI_DIR, 'index.txt')
    if not serials or not os.path.isfile(index_file) or \
       not os.path.isfile(safe_path_join(os.path.join(PKI_DIR, 'issued'), username + '.crt')) or \
       not os.path.isfile(safe_path_join(os.path.join(PKI_DIR, 'private'), username + '.key')):
        return None
    if _pki_user_has_valid_cert(username):
        return None
    with open(index_file, 'r') as f:
        lines = f.readlines()
    for i in reversed(range(len(lines))):
        fields = lines[i].rstrip('\r\n').split('\t')
        if len(fields) >= 6 and fields[0] == 'R' and fields[3] in serials and _pki_index_line_is(lines[i], username):
            fields[0] = 'V'
            fields[2] = ''
            lines[i] = '\t'.join(fields) + '\n'
            _atomic_write_text(index_file, ''.join(lines))
            _openvpn_gen_crl()
            return fields[3]
    return None

def _openvpn_gen_crl():
    """True if the CRL was regenerated. A failure was silent: crl.pem kept
    the old list, and the UDP instance, kept out by the CRL only, let a
    suspended or removed router in."""
    env = os.environ.copy()
    env['EASYRSA_CRL_DAYS'] = '3650'
    try:
        result = subprocess.run(["./easyrsa", "gen-crl"], cwd="/etc/openvpn/ca", env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        LOG.error("OpenVPN CRL not regenerated: %s", e)
        return False
    if result.returncode != 0:
        LOG.error("OpenVPN CRL not regenerated: %s", log_safe(result.stderr.decode(errors='replace')[-300:]))
        return False
    subprocess.run(["chmod", "644", os.path.join(PKI_DIR, 'crl.pem')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    return True

def _openvpn_status():
    """The lines of OpenVPN's management `status` (format 1), None if it
    can't be read."""
    try:
        ovpn_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ovpn_socket.settimeout(2)
        ovpn_socket.connect(("127.0.0.1", 65302))
        fd = ovpn_socket.makefile('rb')
        line = fd.readline()
        if not line.startswith('>INFO:OpenVPN'.encode()):
            ovpn_socket.close()
            LOG.debug("OpenVPN error")
            return None
        ovpn_socket.send('status\r\n'.encode())
        ovpn_stats = []
        while True:
            line = fd.readline()
            if not line:
                # closed before END (OpenVPN restarting): readline() then
                # returns b'' forever, this looped at 100% CPU
                break
            ovpn_stats.append(line.decode(errors='replace'))
            if line.strip() == 'END'.encode():
                break
        ovpn_socket.close()
    except socket.timeout as err:
        LOG.debug("OpenVPN stats timeout (" + str(err) + ")")
        return None
    except socket.error as err:
        LOG.debug("OpenVPN stats error (" + str(err) + ")")
        return None
    return ovpn_stats

def _openvpn_leases():
    """{tunnel address: common name} of the connected OpenVPN clients, from
    the ROUTING TABLE rows (Virtual Address,Common Name,...); the subnets of
    their iroutes are left out. Empty if OpenVPN can't be asked."""
    leases = {}
    in_table = False
    for data in (_openvpn_status() or []):
        fields = data.strip().split(',')
        if fields[0] in ('ROUTING TABLE', 'GLOBAL STATS', 'END'):
            in_table = fields[0] == 'ROUTING TABLE'
            continue
        if in_table and len(fields) >= 2 and fields[1]:
            try:
                leases[str(ipaddress.IPv4Address(fields[0]))] = fields[1]
            except ValueError:
                continue
    return leases

def get_bytes_openvpn(user):
    ovpn_stats = _openvpn_status()
    if ovpn_stats is None:
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    for data in ovpn_stats:
        # A CLIENT LIST row: Common Name,Real Address,Bytes Received,Bytes
        # Sent,... -- the name exactly: 'user in data' also took the counters
        # of a user whose name contains this one, or a header line (HTTP 500).
        stats = data.strip().split(',')
        if len(stats) >= 4 and stats[0] == user and stats[2].isdigit() and stats[3].isdigit():
            return { 'downlinkBytes': int(stats[2]), 'uplinkBytes': int(stats[3]) }
    return { 'downlinkBytes': 0, 'uplinkBytes': 0 }


def get_bytes_ss(port):
    try:
        ss_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ss_socket.settimeout(1)
        ss_socket.sendto('ping'.encode(), ("127.0.0.1", 8839))
        # one datagram, the stats of every port: 1024 bytes cut it at about
        # 50 ports, and the truncated JSON made /status answer 500
        ss_recv = ss_socket.recv(65535)
    except socket.timeout as err:
        LOG.debug("Shadowsocks stats timeout (" + str(err) + ")")
        return 0
    except socket.error as err:
        LOG.debug("Shadowsocks stats error (" + str(err) + ")")
        return 0
    json_txt = ss_recv.decode("utf-8", errors='replace').replace('stat: ', '')
    try:
        result = json.loads(json_txt)
    except ValueError:
        LOG.debug("Shadowsocks stats unreadable")
        return 0
    if isinstance(result, dict) and str(port) in result:
        return result[str(port)]
    return 0

def get_bytes_ss_go(user):
    try:
        #r = requests.get(url="http://127.0.0.1:65279/v1/servers/ss-2022/stats")
        r = requests.get(url="http://127.0.0.1:65279/api/ssm/v1/servers/ss-2022/stats", timeout=5)
    except requests.exceptions.Timeout:
        LOG.debug("Shadowsocks go stats timeout")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    except requests.exceptions.RequestException as err:
        LOG.debug("Shadowsocks go stats error (" + str(err) + ")")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    try:
        if 'error' in r.json():
            return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    except requests.exceptions.JSONDecodeError:
        try:
            r = requests.get(url="http://127.0.0.1:65279/v1/servers/ss-2022/stats", timeout=5)
            #r = requests.get(url="http://127.0.0.1:65279/api/ssm/v1/servers/ss-2022/stats")
        except requests.exceptions.Timeout:
            LOG.debug("Shadowsocks go stats timeout")
            return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
        except requests.exceptions.RequestException as err:
            LOG.debug("Shadowsocks go stats error (" + str(err) + ")")
            return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    try:
        if 'error' in r.json():
            return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    except requests.exceptions.JSONDecodeError as err:
        LOG.debug("Shadowsocks go stats error (" + str(err) + ")")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    if 'users' in r.json():
        for userdata in r.json()['users']:
            if isinstance(userdata, dict) and userdata.get('username') == user:
                return { 'downlinkBytes': userdata.get('downlinkBytes') or 0, 'uplinkBytes': userdata.get('uplinkBytes') or 0 }
    return { 'downlinkBytes': 0, 'uplinkBytes': 0 }

def get_bytes_v2ray(t,user):
    if t == "tx":
        side="downlink"
    else:
        side="uplink"
    stat_name = f"user>>>{user}>>>traffic>>>{side}"
    try:
        data = subprocess.run(
            ["/usr/bin/v2ray", "api", "stats", "--server=127.0.0.1:10085", "-json", stat_name],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return 0
    if data.returncode != 0 or data.stdout.strip() == '':
        return 0
    try:
        payload = json.loads(data.stdout)
    except ValueError:
        return 0
    stats = payload.get('stat', [])
    if not stats:
        return 0
    value = stats[0].get('value')
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def get_bytes_xray(t,user):
    if t == "tx":
        side="downlink"
    else:
        side="uplink"
    stat_name = f"user>>>{user}>>>traffic>>>{side}"
    try:
        data = subprocess.run(
            ["/usr/bin/xray", "api", "stats", "--server=127.0.0.1:10086", "-name", stat_name],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return 0
    if data.returncode != 0 or data.stdout.strip() == '':
        return 0
    try:
        payload = json.loads(data.stdout)
    except ValueError:
        return 0
    stat = payload.get('stat', {})
    value = stat.get('value')
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def get_bytes_softether(user):
    createBytesPayload = {
        "jsonrpc": "2.0",
        "id": "rpc_call_id",
        "method": "GetUser",
        "params": {
            "HubName_str": "OMRVPN",
            "Name_str": user,
        },
    }
    try:
        r = requests.post(url="http://127.0.0.1:65390/api", json=createBytesPayload, headers=softethervpnPassword, timeout=5)
    except requests.exceptions.Timeout:
        LOG.debug("SoftEther VPN get bytes timeout")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    except requests.exceptions.RequestException as err:
        LOG.debug("SoftEther VPN get bytes error (" + str(err) + ")")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    try:
        if 'error' in r.json():
            return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    except requests.exceptions.JSONDecodeError as err:
        LOG.debug("Shadowsocks go stats error (" + str(err) + ")")
        return { 'downlinkBytes': 0, 'uplinkBytes': 0 }
    return { 'downlinkBytes': r.json()['result']['Recv.UnicastBytes_u64'], 'uplinkBytes': r.json()['result']['Send.UnicastBytes_u64'] }

def checkIfProcessRunning(processName):
    for proc in psutil.process_iter():
        try:
            if processName.lower() in proc.name().lower():
                return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass  # process went away while iterating
    return False

def file_as_bytes(path):
    with open(path, 'rb') as f:
        return f.read()

def read_first_line(path):
    with open(path) as f:
        return f.readline().rstrip()

def read_proc(path):
    """Read a /proc or /sys/fs file and return stripped string, '' on error."""
    try:
        with open(path, 'r') as f:
            return f.read().strip()
    except OSError:
        return ''

def read_omr_config():
    """Read and parse omr-admin-config.json, tolerating trailing commas."""
    try:
        with _omr_config_lock(exclusive=False):
            return _read_omr_config_unlocked()
    except (OSError, ValueError):
        return {}

_OMR_VERSION_CACHE: Optional[str] = None
# The version token must start with a digit -- see get_omr_version().
_OMR_VERSION_RE = re.compile(r'OpenMPTCProuter VPS\s+(\d[^\s>]*)')

def get_omr_version():
    """The release in the motd, '' if none says it. Found or not, looked for
    once: not found (a motd of the administrator's own), each /status and
    /config of each router read every file of /etc."""
    global _OMR_VERSION_CACHE
    if _OMR_VERSION_CACHE is not None:
        return _OMR_VERSION_CACHE
    seen = set()
    for filepath in ['/etc/motd.head', '/etc/motd'] + sorted(glob.glob('/etc/*')):
        if filepath in seen:
            continue
        seen.add(filepath)
        if not os.path.isfile(filepath):
            continue
        try:
            with open(filepath, 'r', errors='ignore') as f:
                for line in f:
                    match = _OMR_VERSION_RE.search(line)
                    if match:
                        _OMR_VERSION_CACHE = match.group(1)
                        return _OMR_VERSION_CACHE
        except OSError:
            pass  # version file unreadable, try the next one
    _OMR_VERSION_CACHE = ''
    return ''

def get_username_from_userid(userid):
    if userid == 0:
        return 'openmptcprouter'
    data = read_omr_config()
    if not data:
        return {'error': 'Config file not readable', 'route': 'get_username'}
    for user in data['users'][0]:
        if 'userid' in data['users'][0][user] and int(data['users'][0][user]['userid']) == userid:
            return user
    return ''

def get_userid_from_username(username):
    if username == 'openmptcprouter':
        return 0
    data = read_omr_config()
    if not data:
        return {'error': 'Config file not readable', 'route': 'get_username'}
    users = (data.get('users') or [{}])[0]
    if username not in users:
        return {'error': 'Unknown user', 'route': 'get_username'}
    try:
        return int(users[username]['userid'])
    except (KeyError, TypeError, ValueError):
        # the admin: /status?username=admin answered 500
        return {'error': 'User has no userid', 'route': 'get_username'}

# The tokens a router showed its serial with, per user: with serial_enforce,
# the other routes take only those. Credentials from another device, or
# from none, gave every route but /config and /status (backups with all
# the router's keys, its shadowsocks key...); the routers send their serial
# there only. The last few: a router logs in again every day.
SERIAL_TOKENS_MAX = 8
SERIAL_CHECK_ROUTES = ('/config', '/status')

def _token_fingerprint(token):
    return hmac.new(str(SECRET_KEY).encode(), str(token).encode(), hashlib.sha256).hexdigest()[:32]

def _serial_unverified(omr_config_data, user, token, path):
    """True if *user*'s *token* has to show its router's serial first."""
    if not omr_config_data.get('serial_enforce') or user.permissions == 'admin' or path in SERIAL_CHECK_ROUTES:
        return False
    entry = ((omr_config_data.get('users') or [{}])[0]).get(user.username) or {}
    if 'serial' not in entry:
        return False   # its router never sent one: nothing to check against yet
    return _token_fingerprint(token) not in (entry.get('serial_tokens') or [])

def check_username_serial(username, serial, token=None, token_user=None):
    """True if a router of *username* sending *serial* (None if it sent
    none) may go on. With serial_enforce, a router sending no serial was
    never checked. *token*, of *token_user*, is then good for the other
    routes too."""
    data = read_omr_config()
    if not data or not data.get('serial_enforce'):
        return bool(data)
    if serial is None:
        return False

    def mutate(data):
        if not data or 'serial_enforce' not in data or data['serial_enforce'] is False:
            return bool(data)
        user = data.get('users', [{}])[0].get(username)
        if user is None:
            return False
        if 'serial' not in user:
            user['serial'] = serial
        elif user['serial'] != serial:
            user['serial_error'] = int(user.get('serial_error', 0)) + 1
            return False
        holder = data['users'][0].get(token_user or username)
        if token is not None and isinstance(holder, dict):
            fingerprint = _token_fingerprint(token)
            known = holder.get('serial_tokens') or []
            if fingerprint not in known:
                holder['serial_tokens'] = (known + [fingerprint])[-SERIAL_TOKENS_MAX:]
        return True

    try:
        # A counter, not a change worth a backup: ten wrong serials rotated
        # every dated backup away.
        return _mutate_omr_config(mutate, make_backup=False)
    except (OSError, ValueError, KeyError, TypeError):
        return False

def set_global_param(key, value):
    def mutate(data):
        if not data:
            raise ValueError('Config file not readable')
        data[key] = value

    try:
        _mutate_omr_config(mutate)
    except (OSError, ValueError):
        LOG.debug("Can't read file for set_global_param")
        return {'error': 'Config file not readable', 'route': 'global_param'}
    return None

def modif_config_user(user, changes):
    def mutate(content):
        content['users'][0][user].update(changes)

    _mutate_omr_config(mutate)

# Default VXLAN L3 (routed P2P) tunnel addresses, one /30 (v4) and one /126
# (v6) per userid, server side .1 / router side .2. Userids 0..63 keep the
# original 10.255.249.0/24 slicing (renumbering them would break tunnels
# already in use); 64..1087 continue into 10.255.224.0/20, which no other
# OMR component uses. Before this, userid 64 produced 10.255.249.257.
VXLAN_V4_POOL_LEGACY = IPNetwork('10.255.249.0/24')
VXLAN_V4_POOL_EXT = IPNetwork('10.255.224.0/20')

def _vxlan_default_v4(userid):
    """(localip, remoteip) /30 slice for *userid*, or (None, None) past the pools."""
    legacy_slices = VXLAN_V4_POOL_LEGACY.size // 4
    if 0 <= userid < legacy_slices:
        net = VXLAN_V4_POOL_LEGACY.ip + userid * 4
    elif 0 <= userid - legacy_slices < VXLAN_V4_POOL_EXT.size // 4:
        net = VXLAN_V4_POOL_EXT.ip + (userid - legacy_slices) * 4
    else:
        return None, None
    return str(net + 1) + '/30', str(net + 2) + '/30'

def _vxlan_default_v6(userid):
    """(localip6, remoteip6) /126 slice for *userid*, or (None, None) past 4095.

    Userids below 256 keep the historical fd00::b0<hex>:x group (b00..b0ff);
    256..4095 use fd00::b<hex>:x (b100..bfff), which never overlaps it. The
    old formula grew a fifth hex digit (fd00::b0100:1) from userid 256 on.
    """
    if 0 <= userid < 0x100:
        group = 'b0' + hex(userid)[2:]
    elif 0x100 <= userid < 0x1000:
        group = 'b' + hex(userid)[2:]
    else:
        return None, None
    return 'fd00::' + group + ':1/126', 'fd00::' + group + ':2/126'

# The tunnel addresses /vxlan accepts: a /30 (/126) slice of the pools the
# defaults above come from. omr-vxlan-run adds LOCALTUNIP to the device as is,
# so 1.0.0.1/1 installed a 0.0.0.0/1 route over it, taking half of the VPS's
# IPv4 away from every user, and any address of the VPS or of another
# tunnel could be claimed.
# The v6 groups are b00-b0f for userids 0-15, b010-b0ff up to 255 and
# b100-bfff up to 4095 (_vxlan_default_v6).
_VXLAN_TUNNEL_POOLS = {
    4: (ipaddress.ip_network(str(VXLAN_V4_POOL_LEGACY)), ipaddress.ip_network(str(VXLAN_V4_POOL_EXT))),
    6: (ipaddress.ip_network('fd00::b00:0/108'), ipaddress.ip_network('fd00::b000:0/100')),
}
_VXLAN_TUNNEL_PREFIX = {4: 30, 6: 126}

def _vxlan_tunnel_net(value, family):
    """The /30 (/126) network of a VXLAN tunnel address of the pools, None
    if *value* isn't one."""
    if _addr_family(value) != family:
        return None
    iface = ipaddress.ip_interface(value)
    if iface.network.prefixlen != _VXLAN_TUNNEL_PREFIX[family] or iface.ip == iface.network.network_address:
        return None
    if not any(iface.network.subnet_of(pool) for pool in _VXLAN_TUNNEL_POOLS[family]):
        return None
    if family == 4 and iface.ip == iface.network.broadcast_address:
        return None
    return iface.network

def _vxlan_bridge_name(vni):
    """br-vxlan<VNI>, or br-vx<VNI in hex> when that is longer than the 15
    characters of an interface name (a VNI of 10000000 and more): the
    bridge could not be created."""
    name = 'br-vxlan' + str(vni)
    return name if len(name) <= 15 else 'br-vx{:06x}'.format(int(vni))

VXLAN_DEFAULT_PORT = 4789

def _user_vxlan_stored(username, data=None):
    """The user's stored 'vxlan' entry, as is ({} without), from *data*
    when the config is parsed already."""
    if data is None:
        data = read_omr_config()
    udata = (data.get('users') or [{}])[0].get(username)
    return (udata.get('vxlan') or {}) if isinstance(udata, dict) else {}

def _vxlan_port_users(port, data=None):
    """Sorted users whose enabled VXLAN has UDP *port*: vxlan_input drops it
    from outside the VPN, and their kernel socket takes it once their tunnel
    is up. A service moved there while that tunnel was down (no socket to
    see) was unreachable for every router."""
    if data is None:
        data = read_omr_config()
    return sorted(username for username, udata in ((data.get('users') or [{}])[0]).items()
                  if isinstance(udata, dict) and _vxlan_enabled_port(udata.get('vxlan')) == _vxlan_as_int(port))

def _vxlan_enabled_port(vxlan_config):
    """The UDP port (int) of a stored 'vxlan' entry the omr-vxlan@ unit
    binds, None when it is disabled or its port isn't one."""
    if not isinstance(vxlan_config, dict) or not vxlan_config.get('enabled', False):
        return None
    try:
        port = int(vxlan_config.get('port', VXLAN_DEFAULT_PORT))
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None

def get_vxlan_config(username, userid, omr_config_data=None):
    """The user's VXLAN settings, defaults filled in, from *omr_config_data*
    when the caller has it parsed already: the loops over every user parsed
    the config file once per user, under the config lock."""
    if omr_config_data is None:
        omr_config_data = read_omr_config()
    user_config = omr_config_data['users'][0].get(username, {})
    vxlan_config = user_config.get('vxlan') or {}
    mode = vxlan_config.get('mode', 'l3')
    if mode not in ('l2', 'l3'):
        mode = 'l3'
    default_localip, default_remoteip = _vxlan_default_v4(userid)
    default_localip6, default_remoteip6 = _vxlan_default_v6(userid)
    return {
        'enabled': bool(vxlan_config.get('enabled', False)),
        'mode': mode,
        'vni': vxlan_config.get('vni', userid + 1),
        'port': vxlan_config.get('port', VXLAN_DEFAULT_PORT),
        'localip': vxlan_config.get('localip', default_localip),
        'remoteip': vxlan_config.get('remoteip', default_remoteip),
        'localip6': vxlan_config.get('localip6', default_localip6),
        'remoteip6': vxlan_config.get('remoteip6', default_remoteip6),
        'mtu': vxlan_config.get('mtu', 1380),
        # merged on purpose by the admin (/vxlan_user force) with the
        # users sharing its VNI
        'vni_shared': bool(vxlan_config.get('vni_shared', False)),
    }

def write_vxlan_conf(username, userid):
    userid = int(userid)
    omr_config_data = read_omr_config()
    vxlan_config = get_vxlan_config(username, userid, omr_config_data)
    vxlan_file = '/etc/openmptcprouter-vps-admin/omr-vxlan/user' + str(userid)
    if not vxlan_config['enabled']:
        if os.path.isfile(vxlan_file):
            # Now: its ExecStop reads the file removed below
            _stop_service(f"omr-vxlan@user{userid}", disable=True, defer=False)
            os.remove(vxlan_file)
        return
    user_config = omr_config_data['users'][0].get(username, {})
    underlay_localip = user_config.get('vpnlocalip', '')
    underlay_remoteip = user_config.get('vpnremoteip', '')
    if not underlay_localip or not underlay_remoteip:
        LOG.debug("No VPN IPs known for user %s, vxlan config not written", log_safe(username))
        return
    n = io.StringIO()
    n.write('VNI=' + str(vxlan_config['vni']) + "\n")
    n.write('PORT=' + str(vxlan_config['port']) + "\n")
    n.write('LOCALIP=' + underlay_localip.split('/')[0] + "\n")
    n.write('REMOTEIP=' + underlay_remoteip.split('/')[0] + "\n")
    n.write('MODE=' + vxlan_config['mode'] + "\n")
    if vxlan_config['mode'] == 'l2':
        # Bridge name is derived from the VNI so every client sharing that
        # VNI lands on the same server-side bridge (shared L2 segment)
        n.write('BRIDGE=' + _vxlan_bridge_name(vxlan_config['vni']) + "\n")
    else:
        # Stored values are written again on every call, and older
        # releases stored them unchecked: never let one that isn't an
        # address into the file omr-vxlan-run reads as root.
        for key, family in (('localip', 4), ('localip6', 6)):
            if vxlan_config[key] and _vxlan_tunnel_net(vxlan_config[key], family) is None:
                LOG.warning("Ignoring invalid VXLAN %s of user %s", key, log_safe(username))
                vxlan_config[key] = None
        if vxlan_config['localip']:
            n.write('LOCALTUNIP=' + vxlan_config['localip'] + "\n")
        if vxlan_config['localip6']:
            n.write('LOCALTUNIP6=' + vxlan_config['localip6'] + "\n")
        if not vxlan_config['localip'] and not vxlan_config['localip6']:
            LOG.warning("No VXLAN L3 tunnel address for user %s: userid %d is past the derived pools, set localip/localip6 explicitly", log_safe(username), userid)
    n.write('MTU=' + str(vxlan_config['mtu']) + "\n")
    # Written only when it changes, and replaced at once: each router sync
    # (/vpnips) truncated and rewrote it in place, and omr-vxlan-run (root)
    # starting meanwhile could read it empty or half written
    if os.path.isfile(vxlan_file) and file_as_bytes(vxlan_file) == n.getvalue().encode():
        return
    os.makedirs('/etc/openmptcprouter-vps-admin/omr-vxlan', exist_ok=True)
    _atomic_write_text(vxlan_file, n.getvalue())
    subprocess.run(["systemctl", "-q", "enable", f"omr-vxlan@user{userid}"], check=False)
    _restart_service(f"omr-vxlan@user{userid}")

SS_FIRST_PORT = 65101

def _ss_free_port(table):
    """The lowest port from 65101 no user's shadowsocks-libev has (*table*,
    manager.json's, a suspended user's), nothing listens on and the server
    is not configured for. It was the highest + 1: with users added and
    removed, onto the installer's 65201, sshd's 65222, and past 65535."""
    used = _ss_ports_in_use((read_omr_config().get('users') or [{}])[0])
    used |= {int(port) for port in table if str(port).isdigit()}
    # What listens is in _ss_ports_in_use(): _server_ports() listed the
    # sockets a second time, under the config lock
    for proto in ('tcp', 'udp'):
        used |= {port for first, last in _configured_server_ports(proto) for port in range(first, last + 1)}
    port = next((port for port in range(SS_FIRST_PORT, 65536) if port not in used), None)
    if port is None:
        raise ValueError('No free shadowsocks port left')
    return port

def add_ss_user(port, key, userid=0, ip=''):
    # manager.json is read, changed and written back: under the lock, as
    # every other writer of it.
    with _omr_config_lock():
        return _add_ss_user_locked(port, key, userid, ip)

def _add_ss_user_locked(port, key, userid, ip):
    try:
        f_ss = open('/etc/shadowsocks-libev/manager.json')
    except FileNotFoundError:
        return port
    with f_ss as f:
        content = f.read()
    data = _json_loads(content)
    if ip == '' and 'port_key' in data:
        if port is None or port == '' or port == 0 or port == 'None':
            port = _ss_free_port(data['port_key'])
        data['port_key'][str(port)] = key
    else:
        if 'port_conf' not in data:
            data['port_conf'] = {}
        if 'port_key' in data:
            for old_port in data['port_key']:
                data['port_conf'][old_port] = {'key': data['port_key'][old_port]}
            del data['port_key']
        if port == '' or port == "None" or port is None or port == 0:
            port = _ss_free_port(data['port_conf'])
        if ip != '':
            data['port_conf'][str(port)] = {'key': key, 'local_address': ip, 'userid': userid}
        else:
            data['port_conf'][str(port)] = {'key': key, 'userid': userid}
    _atomic_write_json('/etc/shadowsocks-libev/manager.json', data)
    try:
        ss_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # json.dumps: a '"' in the key would have changed the command.
        command = {'server_port': int(port) if str(port).isdigit() else port, 'key': key}
        if ip != '':
            command['local_addr'] = ip
        data = 'add: ' + json.dumps(command)
        ss_socket.settimeout(1)
        ss_socket.sendto(data.encode(), ("127.0.0.1", 8839))
    except socket.timeout as err:
        LOG.debug("Shadowsocks add timeout (" + str(err) + ")")
    except socket.error as err:
        LOG.debug("Shadowsocks add error (" + str(err) + ")")
    return port

def remove_ss_user(port):
    with _omr_config_lock():
        _remove_ss_user_locked(port)

def _remove_ss_user_locked(port):
    try:
        f_ss = open('/etc/shadowsocks-libev/manager.json')
    except FileNotFoundError:
        return
    with f_ss as f:
        content = f.read()
    data = _json_loads(content)
    if 'port_key' in data:
        data['port_key'].pop(str(port), None)
    else:
        data['port_conf'].pop(str(port), None)
    _atomic_write_json('/etc/shadowsocks-libev/manager.json', data)
    try:
        ss_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        data = 'remove: {"server_port": ' + str(port) + '}'
        ss_socket.settimeout(1)
        ss_socket.sendto(data.encode(), ("127.0.0.1", 8839))
    except socket.timeout as err:
        LOG.debug("Shadowsocks remove timeout (" + str(err) + ")")
    except socket.error as err:
        LOG.debug("Shadowsocks remove error (" + str(err) + ")")

# The users API of shadowsocks-go, then the path an older release has
SS_GO_USERS_URLS = ('http://127.0.0.1:65279/api/ssm/v1/servers/ss-2022/users',
                    'http://127.0.0.1:65279/v1/servers/ss-2022/users')

def _ss_go_users_request(call, suffix='', **kwargs):
    """*call* (requests.post, requests.delete) on the users API, the older
    path when the current one answers 404: that answer raises nothing, so
    the older path, tried on an exception only, never was."""
    not_found = None
    for url in SS_GO_USERS_URLS:
        try:
            r = call(url=url + suffix, timeout=5, **kwargs)
        except requests.exceptions.Timeout:
            LOG.debug("Shadowsocks go API timeout")
            return None
        except requests.exceptions.RequestException as err:
            LOG.debug("Shadowsocks go API error (" + str(err) + ")")
            continue
        if r.status_code == 404:
            not_found = r
            continue
        if not r.ok:
            LOG.debug("Shadowsocks go API answered %s", r.status_code)
        return r
    # 404 on every path: no such route, or no such user
    return not_found

def _unit_enabled(unit):
    """True if systemd starts *unit*: the installer run again with its
    option off (SHADOWSOCKS_GO=no...) stops and disables it, its config
    left in place."""
    try:
        return subprocess.run(["systemctl", "-q", "is-enabled", unit], check=False).returncode == 0
    except OSError:
        return False

def add_ss_go_user(user, key=''):
    """*key*, raises if shadowsocks-go, enabled, did not take the user: its
    answer was dropped, /add_user answered done and /config gave the router
    an empty uPSK, never added again."""
    if not os.path.exists('/etc/shadowsocks-go/server.json'):
        return key
    r = _ss_go_users_request(requests.post, json={'username': user, 'uPSK': key})
    if (r is None or not r.ok) and _unit_enabled('shadowsocks-go'):
        raise RuntimeError('shadowsocks-go user not added')
    return key

def remove_ss_go_user(user):
    """True once shadowsocks-go has no such user (removed now, or never
    had it). Its answer was dropped: a timeout left a suspended or removed
    router its uPSK, and the suspension was saved as complete."""
    if not os.path.exists('/etc/shadowsocks-go/server.json'):
        return True
    if not re.fullmatch(USERNAME_PATTERN, user):
        LOG.debug("Shadowsocks go remove: invalid username")
        return True
    r = _ss_go_users_request(requests.delete, '/' + urllib.parse.quote(user, safe=''))
    if r is not None and (r.ok or r.status_code == 404):
        return True
    LOG.warning("Shadowsocks go: user %s not removed", log_safe(user))
    return False

def _softether_rpc(method, params, timeout=5, ok_codes=()):
    """SoftEther's JSON-RPC *method*; True if it did it, or answered an
    error code of *ok_codes*. Its answer was not read: a password it refused
    (no such user in the hub, a wrong admin password) was saved all the
    same, and given to the router by /config."""
    payload = {"jsonrpc": "2.0", "id": "rpc_call_id", "method": method, "params": params}
    try:
        r = requests.post(url="http://127.0.0.1:65390/api", json=payload, headers=softethervpnPassword, timeout=timeout)
        answer = r.json() if r.ok else {}
        error = answer.get('error') if isinstance(answer, dict) else None
        if r.ok and (error is None or (isinstance(error, dict) and error.get('code') in ok_codes)):
            return True
        LOG.warning("SoftEther VPN %s refused: %s", method, log_safe(r.text[:300]))
    except (requests.exceptions.RequestException, ValueError) as err:
        LOG.warning("SoftEther VPN %s failed (%s)", method, err)
    return False

def add_softether_user(user, password):
    """*password*, raises if SoftEther, enabled, refused the user: /config
    gave the router a password the hub did not have."""
    if not _softether_rpc("CreateUser", {"HubName_str": "OMRVPN", "Name_str": user,
                                         "AuthType_u32": 1, "Auth_Password_str": password}) \
            and _unit_enabled('softether-vpnserver'):
        raise RuntimeError('SoftEther VPN user not added')
    return password

# SoftEther's ERR_OBJECT_NOT_FOUND
SOFTETHER_ERR_NOT_FOUND = 29

def remove_softether_user(user):
    """True once the hub has no such user. Its answer was dropped: SoftEther
    down or slow left a suspended or removed router its account, and the
    suspension was saved as complete."""
    return _softether_rpc("DeleteUser", {"HubName_str": "OMRVPN", "Name_str": user},
                          ok_codes=(SOFTETHER_ERR_NOT_FOUND,))

def _v2ray_api_adi(config):
    """v2ray api adi of *config* (a dict), passed in a private temporary
    file. It was /etc/v2ray/newconfig.json, world readable, which kept the
    keys of every user of the inbound."""
    path = None
    try:
        with tempfile.NamedTemporaryFile('w', prefix='omr-v2ray-api-', suffix='.json', delete=False) as f:
            path = f.name
            json.dump(config, f)
        subprocess.run(["v2ray", "api", "adi", "--server=127.0.0.1:10085", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except OSError as exception:
        LOG.debug("v2ray api adi not run (%s)", exception)
    finally:
        if path:
            try:
                os.remove(path)
            except OSError:
                pass

def v2ray_add_user(user, v2rayuuid='', restart=1):
    # Read, changed and written back under the lock: two uvicorn workers
    # syncing the users at startup each added them with their own uuid.
    with _omr_config_lock(exclusive=True):
        return _v2ray_add_user_locked(user, v2rayuuid, restart)

def _v2ray_add_user_locked(user, v2rayuuid, restart):
    if v2rayuuid == '':
        v2rayuuid = str(uuid.uuid1())
    if not shutil.which('v2ray') and not os.path.isfile('/usr/bin/v2ray'):
        return v2rayuuid
    if not os.path.isfile('/etc/v2ray/v2ray-server.json'):
        return v2rayuuid
    initial_md5 = hashlib.md5(file_as_bytes('/etc/v2ray/v2ray-server.json')).hexdigest()
    with open('/etc/v2ray/v2ray-server.json') as f:
        data = json.load(f)
        for inbounds in data['inbounds']:
            custominbounds = {"inbounds": []}
            if inbounds['tag'] == 'omrin-tunnel':
                inbounds['settings']['clients'].append({'id': v2rayuuid, 'level': 0, 'alterId': 0, 'email': user})
                #os.system("xray api rmi --server=127.0.0.1:65080 omrin-tunnel")
                custominbounds['inbounds'].append(inbounds)
                _v2ray_api_adi(custominbounds)
            if inbounds['tag'] == 'omrin-vmess-tunnel':
                inbounds['settings']['clients'].append({'id': v2rayuuid, 'level': 0, 'alterId': 0, 'email': user})
                #os.system("v2ray api rmi --server=127.0.0.1:65080 omrin-vmess-tunnel")
                custominbounds['inbounds'].append(inbounds)
                _v2ray_api_adi(custominbounds)
            if inbounds['tag'] == 'omrin-trojan-tunnel':
                inbounds['settings']['clients'].append({'password': v2rayuuid, 'email': user})
                #os.system("v2ray api rmi --server=127.0.0.1:65080 omrin-trojan-tunnel")
                custominbounds['inbounds'].append(inbounds)
                _v2ray_api_adi(custominbounds)
            if inbounds['tag'] == 'omrin-socks-tunnel':
                inbounds['settings']['accounts'].append({'pass': v2rayuuid, 'user': user})
                #os.system("v2ray api rmi --server=127.0.0.1:65080 omrin-socks-tunnel")
                custominbounds['inbounds'].append(inbounds)
                _v2ray_api_adi(custominbounds)
    _atomic_write_json('/etc/v2ray/v2ray-server.json', data)
    final_md5 = hashlib.md5(file_as_bytes('/etc/v2ray/v2ray-server.json')).hexdigest()
    if initial_md5 != final_md5:
        if restart == 1:
            _restart_service("v2ray")
    return v2rayuuid

XRAY_API_SERVER = '--server=127.0.0.1:10086'

def _xray_api(cmd, *args, config=None):
    """Run "xray api <args>" against the running xray; *config*: a dict
    passed as the JSON file of the command (adi, adu). The file is a private
    temporary one: /etc/xray/newconfig.json, world readable, kept every
    user's key of the inbound once the command was done."""
    path = None
    try:
        if config is not None:
            # 0600: the users' keys
            with tempfile.NamedTemporaryFile('w', prefix='omr-xray-api-', suffix='.json', delete=False) as f:
                path = f.name
                json.dump(config, f)
        # The server flag first: the flags end at the first argument
        result = subprocess.run(["/usr/bin/xray", "api", cmd, XRAY_API_SERVER, *args] + ([path] if path else []),
                                capture_output=True, text=True, check=False)
        if result.returncode != 0:
            LOG.debug("xray api %s failed: %s", cmd, (result.stderr or result.stdout or '').strip())
    except OSError as exception:
        LOG.debug("xray api %s not run (%s)", cmd, exception)
    finally:
        if path:
            try:
                os.remove(path)
            except OSError:
                pass

def _xray_live_user(inbound, user, client=None):
    """Push a change of one user of *inbound* (from xray-server.json, already
    changed) to the running xray: rmu, then adu with that user alone
    (*client*, None to remove it). The users were pushed with "adi" of the
    whole inbound, which xray refuses for an inbound it already has
    ("existing tag found"): a new user only worked after a restart. SOCKS is
    not a user manager in xray: that inbound is replaced as it is now."""
    tag = inbound.get('tag', '')
    if inbound.get('protocol') == 'socks':
        _xray_api('rmi', tag)
        _xray_api('adi', config={'inbounds': [inbound]})
        return
    _xray_api('rmu', '-tag=' + tag, user)
    if client is not None:
        settings = dict(inbound.get('settings') or {}, clients=[client])
        _xray_api('adu', config={'inbounds': [dict(inbound, settings=settings)]})

def _xray_reality_clients_from_tunnel(xray_config, reality_inbound):
    """Add to *reality_inbound* a VLESS client for each user of omrin-tunnel
    (its uuid, its email) it has not. True if one was added."""
    added = False
    clients = reality_inbound.setdefault('settings', {}).setdefault('clients', [])
    ids = {c.get('id') for c in clients}
    emails = {c.get('email') for c in clients}
    for ib in xray_config.get('inbounds', []):
        if ib.get('tag') != 'omrin-tunnel':
            continue
        for c in (ib.get('settings') or {}).get('clients', []):
            if c.get('reverse') or not c.get('id') or not c.get('email') or c['id'] in ids or c['email'] in emails:
                continue
            clients.append({'id': c['id'], 'flow': 'xtls-rprx-vision', 'email': c['email']})
            ids.add(c['id'])
            emails.add(c['email'])
            added = True
    return added

def xray_add_user(user,xrayuuid='',ukeyss2022=''):
    with _omr_config_lock(exclusive=True):
        return _xray_add_user_locked(user, xrayuuid, ukeyss2022)

def _xray_add_user_locked(user,xrayuuid, ukeyss2022):
    if xrayuuid == '':
        xrayuuid = str(uuid.uuid1())
    if ukeyss2022 == '':
        ukeyss2022 = base64.urlsafe_b64encode(secrets.token_hex(16).encode()).decode('utf-8')
    if not shutil.which('xray') and not os.path.isfile('/usr/bin/xray'):
        return xrayuuid
    if not os.path.isfile('/etc/xray/xray-server.json'):
        return xrayuuid
    clients = {
        'omrin-tunnel': {'id': xrayuuid, 'level': 0, 'alterId': 0, 'email': user},
        'omrin-vmess-tunnel': {'id': xrayuuid, 'level': 0, 'alterId': 0, 'email': user},
        'omrin-trojan-tunnel': {'password': xrayuuid, 'email': user},
        'omrin-shadowsocks-tunnel': {'password': ukeyss2022, 'email': user},
        # Its router logs in with its omrin-tunnel uuid there too: only the
        # main router's (the installer's) and the GRE tunnels' were in, the
        # others' routers were refused on Reality, which /config offers them
        'omrin-vless-reality': {'id': xrayuuid, 'flow': 'xtls-rprx-vision', 'email': user},
    }
    with open('/etc/xray/xray-server.json') as f:
        data = json.load(f)
    pushed = []
    for inbound in data['inbounds']:
        tag = inbound.get('tag')
        settings = inbound.setdefault('settings', {})
        # Replaced, not added once more: /add_user with several public IPs
        # listed the user once per IP. A reverse tunnel client is left alone.
        if tag == 'omrin-socks-tunnel':
            settings['accounts'] = [a for a in settings.get('accounts', []) if a.get('user') != user] \
                + [{'pass': xrayuuid, 'user': user}]
            pushed.append((inbound, None))
        elif tag in clients:
            settings['clients'] = [c for c in settings.get('clients', [])
                                   if c.get('email') != user or c.get('reverse')] + [clients[tag]]
            pushed.append((inbound, clients[tag]))
    # Before the live push: a restart meanwhile reads the users from the file
    _atomic_write_json('/etc/xray/xray-server.json', data)
    for inbound, client in pushed:
        _xray_live_user(inbound, user, client)
    # No xray restart: users are pushed live through the xray API above
    return xrayuuid

def v2ray_del_user(user, restart=1):
    with _omr_config_lock(exclusive=True):
        return _v2ray_del_user_locked(user, restart)

def _v2ray_del_user_locked(user, restart):
    if not shutil.which('v2ray') and not os.path.isfile('/usr/bin/v2ray'):
        return
    if not os.path.isfile('/etc/v2ray/v2ray-server.json'):
        return
    with open('/etc/v2ray/v2ray-server.json') as f:
        data = json.load(f)
        # The content, not the file: a file written with another layout was
        # rewritten, and v2ray restarted for every user, for a user it never had.
        initial = copy.deepcopy(data)
        _proxy_drop_user('v2ray', data, user)
        for inbounds in data['inbounds']:
            if inbounds['tag'] == 'omrin-tunnel':
                for v2rayuser in list(inbounds['settings']['clients']):
                    if v2rayuser['email'] == user:
                        inbounds['settings']['clients'].remove(v2rayuser)
            if inbounds['tag'] == 'omrin-vmess-tunnel':
                for v2rayuser in list(inbounds['settings']['clients']):
                    if v2rayuser['email'] == user:
                        inbounds['settings']['clients'].remove(v2rayuser)
            if inbounds['tag'] == 'omrin-trojan-tunnel':
                for v2rayuser in list(inbounds['settings']['clients']):
                    if v2rayuser['email'] == user:
                        inbounds['settings']['clients'].remove(v2rayuser)
            if inbounds['tag'] == 'omrin-socks-tunnel':
                for v2rayuser in list(inbounds['settings']['accounts']):
                    if v2rayuser['user'] == user:
                        inbounds['settings']['accounts'].remove(v2rayuser)
    if data == initial:
        return
    _atomic_write_json('/etc/v2ray/v2ray-server.json', data)
    if restart == 1:
        _restart_service("v2ray")

def xray_del_user(user, restart=1):
    with _omr_config_lock(exclusive=True):
        return _xray_del_user_locked(user, restart)

def _xray_del_user_locked(user, restart):
    if not shutil.which('xray') and not os.path.isfile('/usr/bin/xray'):
        return
    if not os.path.isfile('/etc/xray/xray-server.json'):
        return
    with open('/etc/xray/xray-server.json') as f:
        data = json.load(f)
    # Before the users are pushed live below; the redirects removed need
    # the restart.
    redirects_dropped = _proxy_drop_user('xray', data, user)
    pushed = []
    for inbound in data['inbounds']:
        tag = inbound.get('tag')
        settings = inbound.get('settings') or {}
        if tag == 'omrin-socks-tunnel':
            accounts = settings.get('accounts', [])
            kept = [a for a in accounts if a.get('user') != user]
            if len(kept) != len(accounts):
                settings['accounts'] = kept
                pushed.append(inbound)
        elif tag in ('omrin-tunnel', 'omrin-vmess-tunnel', 'omrin-trojan-tunnel', 'omrin-shadowsocks-tunnel'):
            clients = settings.get('clients', [])
            kept = [c for c in clients if c.get('email') != user or c.get('reverse')]
            if len(kept) != len(clients):
                settings['clients'] = kept
                pushed.append(inbound)
    reality_dropped = _xray_drop_reality_client(data, user)
    _atomic_write_json('/etc/xray/xray-server.json', data)
    # Only the inbounds that had the user, and that user only: every one
    # was removed and added back whole, cutting the connections of all its
    # users, for a user it may not even have had
    for inbound in pushed:
        _xray_live_user(inbound, user)
    # The Reality inbound is not pushed live, so a client removed from it
    # needs a restart.
    if restart and (redirects_dropped or reality_dropped):
        _schedule_proxy_restart('xray')

def _xray_drop_reality_client(data, user):
    """Remove *user*'s client from the VLESS Reality inbound of *data*.
    True if it changed."""
    changed = False
    for ib in data.get('inbounds', []):
        if ib.get('tag') == 'omrin-vless-reality':
            clients = ib.get('settings', {}).get('clients', [])
            kept = [c for c in clients if c.get('email') != user]
            if len(kept) != len(clients):
                ib['settings']['clients'] = kept
                changed = True
    return changed

def _proxy_gre_user_sync(data, user, puuid, tag, inbounds=None):
    """Make the user of a GRE tunnel (public IP) usable whatever protocol the
    router picked, in *data* (xray-server.json or v2ray-server.json): a
    client on a VLESS Reality inbound, which xray_add_user leaves out, and
    one routing rule sending it to the tunnel's outbound from every tunnel
    inbound (*inbounds*, xray's by default). Rules that predate it only
    matched omrin-tunnel. True if it changed.

    The rule goes after the "blocked" ones: inserted first, it let the user
    of a public IP reach the VPS's own 127.0.0.0/8 and localhost services
    (the proxy's API among them) through the proxy."""
    changed = False
    for ib in data.get('inbounds', []) if puuid else []:
        if ib.get('tag') == 'omrin-vless-reality':
            clients = ib.setdefault('settings', {}).setdefault('clients', [])
            if not any(c.get('email') == user and c.get('id') == puuid for c in clients):
                clients[:] = [c for c in clients if c.get('email') != user]
                clients.append({'id': puuid, 'flow': 'xtls-rprx-vision', 'email': user})
                changed = True
    rules = data.setdefault('routing', {}).setdefault('rules', [])
    wanted = {'type': 'field', 'inboundTag': list(inbounds or XRAY_TUNNEL_INBOUNDS), 'user': [ user ], 'outboundTag': tag}
    # This user's rule only: the users of a same public IP share its outbound
    def mine(rule):
        return rule.get('outboundTag') == tag and rule.get('user') in (user, [ user ])
    at = [i for i, r in enumerate(rules) if mine(r)]
    blocked = [i for i, r in enumerate(rules) if r.get('outboundTag') == 'blocked']
    if not (len(at) == 1 and rules[at[0]] == wanted and at[0] > max(blocked, default=-1)):
        rules[:] = [r for r in rules if not mine(r)]
        rules.append(wanted)
        changed = True
    return changed

# Every inbound a router reaches xray through, one per protocol it can pick
# (xray.omrout.protocol on the router)
XRAY_TUNNEL_INBOUNDS = ('omrin-tunnel', 'omrin-vmess-tunnel', 'omrin-trojan-tunnel',
                        'omrin-socks-tunnel', 'omrin-shadowsocks-tunnel', 'omrin-vless-reality')

# The /30 of each GRE tunnel (a public IP of the VPS for a router), server
# side .1, router side .2. They were taken from 10.255.249.0/24 in order,
# which is also where the default VXLAN L3 /30 of each userid is
# (VXLAN_V4_POOL_LEGACY): the first tunnels had the VXLAN addresses of
# userids 0, 1... A tunnel still in there is moved once.
GRE_V4_POOL = IPNetwork('10.255.240.0/22')
GRE_INTF_DIR = '/etc/openmptcprouter-vps-admin/intf'
GRE_DEFAULT_USER = 'openmptcprouter'
# How long a public IP the VPS no longer has keeps its GRE tunnels
GRE_MISSING_GRACE = 24 * 3600

def _vps_ipv4_addresses():
    """Every IPv4 address of the VPS's interfaces, tunnels included."""
    addrs = set()
    for intf in netifaces.interfaces():
        try:
            addrs |= {info.get('addr', '') for info in netifaces.ifaddresses(intf).get(netifaces.AF_INET, [])}
        except (ValueError, OSError):
            continue  # an interface gone while listed
    addrs.discard('')
    return addrs

def _vps_ipv6_addresses():
    """Every IPv6 address of the VPS's interfaces, as ipaddress objects."""
    addrs = set()
    for intf in netifaces.interfaces():
        try:
            infos = netifaces.ifaddresses(intf).get(netifaces.AF_INET6, [])
        except (ValueError, OSError):
            continue  # an interface gone while listed
        for info in infos:
            try:
                addrs.add(ipaddress.IPv6Address(info.get('addr', '').split('%')[0]))
            except ValueError:
                continue
    return addrs

def _vps_public_ipv4s():
    """(interface, address, netmask) of each public IPv4 address of the VPS.
    With the stdlib: netaddr 1.x has no IPAddress.is_private(), every address
    raised and a VPS on Debian 13 had no tunnel at all."""
    res = []
    for intf in netifaces.interfaces():
        try:
            for ip_info in netifaces.ifaddresses(intf).get(netifaces.AF_INET, []):
                addr = ip_info.get('addr', '')
                if ipaddress.ip_address(addr).is_global:
                    res.append((intf.split(':')[0], addr, ip_info.get('netmask', '')))
        except (ValueError, OSError):
            continue  # an interface gone while listed, an address that is not one
    return res

def _gre_network(tunnel):
    """The /30 of a stored tunnel, None if it has none. Entries older than
    the network field have local_ip, the .1 of it."""
    try:
        if tunnel.get('network'):
            return IPNetwork(tunnel['network']).cidr
        if tunnel.get('local_ip'):
            return IPNetwork(tunnel['local_ip'] + '/30').cidr
    except (AddrFormatError, ValueError, TypeError):
        pass
    return None

def _gre_write_intf(gre_intf, iface, addr, netmask, network, user, userid):
    """Write the file omr-service creates the tunnel from, when it changed.
    omr-service only recreates a tunnel whose remote address changed: one
    with new addresses is removed here and comes back with them."""
    os.makedirs(GRE_INTF_DIR, exist_ok=True)
    path = safe_path_join(GRE_INTF_DIR, gre_intf)
    text = ('INTF=' + iface + "\n"
            + 'INTFADDR=' + addr + "\n"
            + 'INTFNETMASK=' + str(netmask) + "\n"
            + 'NETWORK=' + str(network) + "\n"
            + 'LOCALIP=' + str(network[1]) + "\n"
            + 'REMOTEIP=' + str(network[2]) + "\n"
            + 'NETMASK=255.255.255.252' + "\n"
            + 'BROADCASTIP=' + str(network.broadcast) + "\n"
            # the key of the user in the config: omr-service looks its
            # vpnremoteip up with it
            + 'USERNAME=' + str(user) + "\n"
            + 'USERID=' + str(userid) + "\n")
    try:
        with open(path) as f:
            old = f.read()
    except OSError:
        old = None
    if old == text:
        return
    _atomic_write_text(path, text)
    if old is not None and ('NETWORK=' + str(network) + "\n" not in old or 'INTFADDR=' + addr + "\n" not in old):
        subprocess.run(["ip", "link", "del", gre_intf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

def _gre_ss_port(addr, userid, udata):
    """The shadowsocks-libev port of *userid* bound to public IP *addr*:
    the one manager.json has, or a new one with the user's key. (port, added)
    or (None, False). Any port bound to the address was taken before, the
    one of another user on it as well."""
    try:
        with open('/etc/shadowsocks-libev/manager.json') as f:
            data = _json_loads(f.read())
    except (OSError, ValueError):
        return None, False
    port_conf = data.get('port_conf') or {}
    for port, conf in port_conf.items():
        if isinstance(conf, dict) and conf.get('local_address') == addr \
                and str(conf.get('userid', userid)) == str(userid):
            return str(port), False
    main_port = str(udata.get('shadowsocks_port'))
    key = (data.get('port_key') or {}).get(main_port) or (port_conf.get(main_port) or {}).get('key')
    if not key:
        return None, False
    return str(add_ss_user('', key, userid, addr)), True

def _proxy_gre_outbound_sync(data, tag, addr):
    """One freedom outbound *tag* leaving from public IP *addr* in *data*
    (xray-server.json), shared by every user of the address. True if it
    changed."""
    outbounds = data.setdefault('outbounds', [])
    wanted = {'protocol': 'freedom', 'settings': { 'userLevel': 0 }, 'tag': tag, 'sendThrough': addr}
    if [o for o in outbounds if o.get('tag') == tag] == [wanted]:
        return False
    outbounds[:] = [o for o in outbounds if o.get('tag') != tag]
    outbounds.append(wanted)
    return True

def _gre_drop_stale_intf(userid, tunnels):
    """Remove the tunnel files of *userid* no tunnel of it names, and their
    tunnels. The renaming runs left some: two files for one public IP gave
    omr-service two tunnels with the same ends, which the kernel refuses."""
    try:
        names = os.listdir(GRE_INTF_DIR)
    except OSError:
        return
    pattern = re.compile(r'gre-user{}-ip[0-9]+'.format(int(userid)))
    for name in names:
        if pattern.fullmatch(name) and name not in tunnels:
            LOG.info("Remove the GRE tunnel %s, of no public IP of its user", name)
            os.remove(safe_path_join(GRE_INTF_DIR, name))
            subprocess.run(["ip", "link", "del", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

def _gre_drop_proxy_users(udata, user, gre_intf):
    """Remove the xray and v2ray users of one GRE tunnel of *user*. Not
    restarted here: the caller's _proxy_gre_sync_all() restarts what
    changed, once for all its tunnels."""
    proxy_user = str(udata.get('username', user)) + gre_intf
    if os.path.isfile('/etc/xray/xray-server.json'):
        xray_del_user(proxy_user, restart=0)
    if os.path.isfile('/etc/v2ray/v2ray-server.json'):
        v2ray_del_user(proxy_user, restart=0)

def _gre_drop_tunnel(udata, user, gre_intf, tunnel):
    """Remove the proxy users and the shadowsocks port of one GRE tunnel of
    *user*; its file goes with _gre_drop_stale_intf()."""
    _gre_drop_proxy_users(udata, user, gre_intf)
    port = tunnel.get('shadowsocks_port')
    # Not the user's own port, bound to its first public IP (/add_user ips)
    if port is not None and str(port).isdigit() and str(port) != str(udata.get('shadowsocks_port')) \
            and os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        remove_ss_user(str(port))

_GRE_PROXY_USER_RE = re.compile(r'.+gre-user[0-9]+-ip[0-9]+')

# The proxies a router can reach a public IP through, as the user of that IP
V2RAY_TUNNEL_INBOUNDS = ('omrin-tunnel', 'omrin-vmess-tunnel', 'omrin-trojan-tunnel', 'omrin-socks-tunnel')
GRE_PROXIES = {
    'xray': {'file': '/etc/xray/xray-server.json', 'inbounds': None},
    'v2ray': {'file': '/etc/v2ray/v2ray-server.json', 'inbounds': V2RAY_TUNNEL_INBOUNDS},
}

def _proxy_gre_sync_all(service, users, md5=None):
    """The *service* (xray, v2ray) side of the GRE tunnels of *users*: the
    outbound of each public IP, the routing of each tunnel user to it, and
    nothing for a tunnel no user has anymore (a removed user's rule stayed,
    and its outbound with it). Restarts the service when its config changed
    since *md5* (now when not given)."""
    xray_file = GRE_PROXIES[service]['file']
    if not os.path.isfile(xray_file):
        return
    xray_md5 = md5 if md5 else hashlib.md5(file_as_bytes(xray_file)).hexdigest()
    try:
        with open(xray_file) as f:
            data = json.load(f)
        changed = False
        emails = set()
        for user, udata in users.items():
            if not isinstance(udata, dict):
                continue
            for gre_intf, tunnel in (udata.get('gre_tunnels') or {}).items():
                gre_xray = (tunnel.get(service) or {}) if isinstance(tunnel, dict) else {}
                if not gre_xray.get('uuid') or not tunnel.get('public_ip'):
                    continue
                email = str(udata.get('username', user)) + gre_intf
                emails.add(email)
                tag = 'output-' + tunnel['public_ip']
                changed = _proxy_gre_outbound_sync(data, tag, tunnel['public_ip']) or changed
                # A suspended user keeps its rule, not its VLESS Reality
                # client: put back, it gave the router its access again
                puuid = None if _user_access_cut(udata) else gre_xray['uuid']
                changed = _proxy_gre_user_sync(data, email, puuid, tag,
                                               GRE_PROXIES[service]['inbounds']) or changed
        rules = data.get('routing', {}).get('rules', [])
        def stale(rule):
            names = rule.get('user')
            names = [names] if isinstance(names, str) else (names or [])
            return str(rule.get('outboundTag', '')).startswith('output-') and names \
                and all(_GRE_PROXY_USER_RE.fullmatch(str(n)) and n not in emails for n in names)
        kept = [r for r in rules if not stale(r)]
        if len(kept) != len(rules):
            data['routing']['rules'] = kept
            changed = True
        used = {r.get('outboundTag') for r in data.get('routing', {}).get('rules', [])}
        outbounds = data.get('outbounds', [])
        kept = [o for o in outbounds if not (str(o.get('tag', '')).startswith('output-') and o.get('tag') not in used)]
        if len(kept) != len(outbounds):
            data['outbounds'] = kept
            changed = True
        if changed:
            _atomic_write_json(xray_file, data)
    except (OSError, ValueError) as exception:
        LOG.debug("%s of the GRE tunnels not synced (%s)", service, exception)
    # The routing and outbounds need a restart, as v2ray's users (xray's
    # are pushed live)
    if hashlib.md5(file_as_bytes(xray_file)).hexdigest() != xray_md5:
        _restart_service(service)

def add_gre_tunnels(only_user=None):
    """A GRE tunnel, carried in the user's VPN, for each public IP of the VPS
    a user gets: every one for the default user, those of its public_ips for
    another. A tunnel keeps its name and /30 from one run to the next, found
    by its public IP: they were given in the order of the addresses and of
    the users, so a new user or address renamed and renumbered the others.
    *only_user*: that user only (/add_user)."""
    LOG.debug("Add gre-tunnels now...")
    public = _vps_public_ipv4s()
    allips = [addr for _, addr, _ in public]
    # Tunnels are made with more than one public IPv4 only. Down to one,
    # those of the address gone were kept for good (their proxy users,
    # shadowsocks port, SNAT and /config entry): still removed then.
    multi = len(public) > 1
    content = read_omr_config()
    if multi or any(isinstance(udata, dict) and udata.get('gre_tunnels')
                    for udata in ((content.get('users') or [{}])[0]).values()):
        xray_file = '/etc/xray/xray-server.json'
        v2ray_file = '/etc/v2ray/v2ray-server.json'
        md5s = {service: hashlib.md5(file_as_bytes(conf['file'])).hexdigest()
                for service, conf in GRE_PROXIES.items() if os.path.isfile(conf['file'])}
        ss_added = False
        users = (content.get('users') or [{}])[0]
        used = {str(net) for udata in users.values() if isinstance(udata, dict)
                for net in (_gre_network(t) for t in (udata.get('gre_tunnels') or {}).values() if isinstance(t, dict))
                if net is not None and net in GRE_V4_POOL}
        free = (net for net in GRE_V4_POOL.subnet(30) if str(net) not in used)
        for user, udata in users.items():
            if only_user is not None and user != only_user:
                continue
            if user == 'admin' or not isinstance(udata, dict):
                continue
            # Left as they are while its access is cut: a new tunnel added
            # proxy users and a shadowsocks port the suspension had not
            # taken, and a dropped one was not there to put back.
            # _resume_user_access() runs this again for it.
            if _user_access_cut(udata):
                continue
            try:
                userid = int(udata['userid'])
            except (KeyError, TypeError, ValueError):
                continue
            if user == GRE_DEFAULT_USER:
                wanted = allips
            else:
                wanted = [addr for addr in allips if addr in (udata.get('public_ips') or [])]
            stored = udata.get('gre_tunnels') or {}
            if not multi:
                # no new one: those it has on the address left are kept
                wanted = [addr for addr in wanted
                          if any(isinstance(t, dict) and t.get('public_ip') == addr for t in stored.values())]
            if not wanted and not stored:
                continue
            # Deep: the xray email set below went into the stored tunnel as
            # well, the two compared equal and it was never saved.
            tunnels = {name: copy.deepcopy(t) for name, t in stored.items() if isinstance(t, dict)}
            for iface, addr, netmask in public:
                if addr not in wanted:
                    continue
                try:
                    gre_intf = next((name for name, t in tunnels.items() if t.get('public_ip') == addr), None)
                    if gre_intf is None:
                        n = 0
                        while 'gre-user{}-ip{}'.format(userid, n) in tunnels or \
                                os.path.exists(os.path.join(GRE_INTF_DIR, 'gre-user{}-ip{}'.format(userid, n))):
                            n += 1
                        gre_intf = 'gre-user{}-ip{}'.format(userid, n)
                    tunnel = tunnels.get(gre_intf, {})
                    network = _gre_network(tunnel)
                    if network is None or network not in GRE_V4_POOL:
                        network = next(free, None)
                        if network is None:
                            LOG.warning("No /30 left for the GRE tunnel of %s to %s", log_safe(user), addr)
                            continue
                    tunnel.update(local_ip=str(network[1]), remote_ip=str(network[2]),
                                  public_ip=addr, iface=iface, network=str(network))
                    _gre_write_intf(gre_intf, iface, addr, netmask, network, user, userid)
                    if os.path.isfile('/etc/shadowsocks-libev/manager.json') and not tunnel.get('shadowsocks_port'):
                        port, added = _gre_ss_port(addr, userid, udata)
                        if port:
                            tunnel['shadowsocks_port'] = port
                            ss_added = ss_added or added
                    xray_user = str(udata.get('username', user)) + gre_intf
                    if os.path.isfile(xray_file) and not (tunnel.get('xray') or {}).get('uuid'):
                        xrayuuid = str(uuid.uuid1())
                        ukeyss2022 = base64.urlsafe_b64encode(secrets.token_hex(16).encode()).decode('utf-8')
                        xray_del_user(xray_user)
                        xray_add_user(xray_user, xrayuuid, ukeyss2022)
                        tunnel['xray'] = {'uuid': xrayuuid, 'ss2022': ukeyss2022}
                    if tunnel.get('xray') and not tunnel['xray'].get('email'):
                        # The router's SOCKS outbound logs in with it
                        tunnel['xray']['email'] = xray_user
                    if os.path.isfile(v2ray_file) and not (tunnel.get('v2ray') or {}).get('uuid'):
                        # Same user name: one v2ray-server.json, one xray-server.json
                        v2rayuuid = str(uuid.uuid1())
                        v2ray_del_user(xray_user, restart=0)
                        v2ray_add_user(xray_user, v2rayuuid, restart=0)
                        tunnel['v2ray'] = {'uuid': v2rayuuid, 'email': xray_user}
                    tunnels[gre_intf] = tunnel
                except Exception as exception:
                    LOG.debug("GRE tunnel of %s to %s not set up (%s)", log_safe(user), addr, exception)
            # The tunnels of an address the user no longer has (out of its
            # public_ips, or of the VPS) were kept, with their proxy users
            # and shadowsocks port. One the VPS has not (yet) is only
            # dropped once missing for GRE_MISSING_GRACE: an address up
            # after omr-admin at boot lost its tunnels, and the routers the
            # settings they had for them.
            now = int(time.time())
            for gre_intf, tunnel in list(tunnels.items()):
                addr = tunnel.get('public_ip')
                if addr in wanted:
                    tunnel.pop('missing_since', None)
                    continue
                if addr and addr not in allips:
                    try:
                        since = int(tunnel.setdefault('missing_since', now))
                    except (TypeError, ValueError):
                        since = tunnel['missing_since'] = now
                    if now - since < GRE_MISSING_GRACE:
                        continue
                LOG.info("Remove the GRE tunnel %s of %s, %s is no longer its",
                         gre_intf, log_safe(user), addr)
                _gre_drop_tunnel(udata, user, gre_intf, tunnel)
                del tunnels[gre_intf]
            if tunnels != stored:
                modif_config_user(user, {'gre_tunnels': tunnels})
            _gre_drop_stale_intf(userid, tunnels)
        latest = (read_omr_config().get('users') or [{}])[0]
        for service, md5 in md5s.items():
            _proxy_gre_sync_all(service, latest, md5)
        _nft_sync_gre_snat()
        if ss_added:
            _restart_service("shadowsocks-libev-manager@manager")
    set_global_param('allips', allips)

def _add_glorytun(kind, userid, net, port_key):
    """Glorytun-<kind>'s tun<userid>, from its tun0 template: port
    650<userid>, the /30 <userid> of *net*, and its key."""
    userid = int(userid)
    base = f'/etc/glorytun-{kind}/tun'
    if userid > GLORYTUN_USERID_MAX or not os.path.isfile(base + '0'):
        return
    network = list(IPNetwork(net).subnet(30))[userid]
    lines = []
    with open(base + '0', 'r') as f:
        for line in f:
            if port_key in line:
                lines.append(f'{port_key}=650{userid:02d}\n')
            elif 'DEV' in line:
                lines.append(f'DEV=tun{userid}\n')
            elif (not 'LOCALIP' in line
                  and not 'REMOTEIP' in line
                  and not 'BROADCASTIP' in line
                  and not line == "\n"):
                lines.append(line)
    lines.append("\n" + 'LOCALIP=' + str(list(network)[1]) + "\n")
    lines.append('REMOTEIP=' + str(list(network)[2]) + "\n")
    lines.append('BROADCASTIP=' + str(network.broadcast) + "\n")
    _atomic_write_text(base + str(userid), ''.join(lines))
    # UDP: the same key as glorytun-tcp (/config sends one); on a VPS
    # without glorytun-tcp there is none to copy, and every /add_user failed.
    tcp_key = f'/etc/glorytun-tcp/tun{userid}.key'
    if kind == 'udp' and os.path.isfile(tcp_key):
        with open(tcp_key, 'r') as f:
            key = f.read()
    else:
        key = secrets.token_hex(32).upper()
    _atomic_write_text(base + str(userid) + '.key', key, new_mode=0o600)
    subprocess.run(["systemctl", "-q", "enable", f"glorytun-{kind}@tun{userid}"], check=False)
    _restart_service(f"glorytun-{kind}@tun{userid}")

def _remove_glorytun(kind, userid):
    userid = int(userid)
    base = f'/etc/glorytun-{kind}/tun{userid}'
    # tun0 is the template every user's config is built from.
    if userid == 0 or not os.path.isfile(base + '.key'):
        return
    # Now: its files (and gt-udp link) are removed below, Restart=always
    _stop_service(f"glorytun-{kind}@tun{userid}", disable=True, defer=False)
    if kind == 'udp':
        # glorytun-udp runs with OPTIONS="persist", so its interface outlives the
        # service (glorytun-udp-run names it gt-udp-<config name>).
        subprocess.run(["ip", "link", "del", f"gt-udp-tun{userid}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    # The config too: /config kept reading the removed user's tunnel
    # addresses from it.
    for name in (base + '.key', base):
        if os.path.isfile(name):
            os.remove(name)

def add_glorytun_tcp(userid):
    _add_glorytun('tcp', userid, '10.255.255.0/24', 'PORT')

def remove_glorytun_tcp(userid):
    _remove_glorytun('tcp', userid)

def add_glorytun_udp(userid):
    _add_glorytun('udp', userid, '10.255.254.0/24', 'BIND_PORT')

def remove_glorytun_udp(userid):
    _remove_glorytun('udp', userid)


def add_dsvpn(userid):
    userid = int(userid)
    if userid > GLORYTUN_USERID_MAX or not os.path.isfile('/etc/dsvpn/dsvpn0'):
        return
    port = '654{:02d}'.format(userid)
    ip = IPNetwork('10.255.251.0/24')
    subnets = ip.subnet(30)
    network = list(subnets)[userid]
    lines = []
    with open('/etc/dsvpn/dsvpn0', 'r') as f:
        for line in f:
            if 'PORT' in line:
                lines.append('PORT=' + port + "\n")
            elif 'DEV' in line:
                lines.append('DEV=dsvpn' + str(userid) + "\n")
            elif 'LOCALTUNIP' in line:
                lines.append('LOCALTUNIP=' + str(list(network)[1]) + "\n")
            elif 'REMOTETUNIP' in line:
                lines.append('REMOTETUNIP=' + str(list(network)[2]) + "\n")
            else:
                lines.append(line)
    _atomic_write_text('/etc/dsvpn/dsvpn' + str(userid), ''.join(lines))
    dsvpn_key = secrets.token_hex(32)
    _atomic_write_text('/etc/dsvpn/dsvpn' + str(userid) + '.key', dsvpn_key.upper(), new_mode=0o600)
    _restart_service(f"dsvpn-server@dsvpn{userid}")
    subprocess.run(["systemctl", "-q", "enable", f"dsvpn-server@dsvpn{userid}"], check=False)
def remove_dsvpn(userid):
    userid = int(userid)
    # dsvpn0 is the template every user's config is built from.
    if userid == 0 or not os.path.isfile('/etc/dsvpn/dsvpn' + str(userid)):
        return
    # Now: its files (and gt-udp link) are removed below, Restart=always
    _stop_service(f"dsvpn-server@dsvpn{userid}", disable=True, defer=False)
    for name in ('/etc/dsvpn/dsvpn' + str(userid), '/etc/dsvpn/dsvpn' + str(userid) + '.key'):
        if os.path.isfile(name):
            os.remove(name)

_mqvpn_pin_cache = {}

def mqvpn_server_pin(cert_file='/etc/mqvpn/server.crt'):
    """The pin a router keeps for this server's MQVPN (mqvpn PinnedPubkey):
    base64 SHA-256 of the certificate's DER SubjectPublicKeyInfo, the value
    the installer's omr_api_pin prints for it. With it the router's mqvpn
    accepts only a server holding this key instead of any server, which got
    the user's key with Insecure (GHSA-qq6x-5r9f-2w3m). '' when there is no
    readable certificate. Cached on the file's mtime and size: /config runs
    on every router sync."""
    try:
        st = os.stat(cert_file)
    except OSError:
        return ''
    stamp = (st.st_mtime_ns, st.st_size)
    cached = _mqvpn_pin_cache.get(cert_file)
    if cached and cached[0] == stamp:
        return cached[1]
    pin = ''
    try:
        out = subprocess.run(["openssl", "x509", "-in", cert_file, "-pubkey", "-noout"],
                             capture_output=True, text=True, timeout=10, check=True).stdout
        # The PEM PUBLIC KEY body is the DER SubjectPublicKeyInfo
        m = re.search(r'-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----', out, re.S)
        if m:
            spki = base64.b64decode(''.join(m.group(1).split()))
            pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    except (OSError, subprocess.SubprocessError, binascii.Error) as e:
        LOG.debug("MQVPN pin of " + cert_file + " failed (" + str(e) + ")")
    _mqvpn_pin_cache[cert_file] = (stamp, pin)
    return pin

def add_mqvpn(username, fixed_ip=None):
    # server.json is read, changed and written back by several routes: a
    # writer racing another brought a removed user's key back, or lost a
    # new one's.
    with _omr_config_lock():
        _add_mqvpn_locked(username, fixed_ip)

MQVPN_SERVER_FILE = '/etc/mqvpn/server.json'

def _mqvpn_server_cfg():
    """MQVPN's server.json, parsed. Raises as open() and json.load() do:
    the callers that write it back must not take a broken file for none."""
    with open(MQVPN_SERVER_FILE) as f:
        return json.load(f)

def _mqvpn_listen_port():
    """The UDP port MQVPN is configured to listen on, None if unknown."""
    try:
        return int(str(_mqvpn_server_cfg().get('listen', '0.0.0.0:443')).rsplit(':', 1)[-1])
    except (OSError, ValueError, AttributeError):
        return None

def _add_mqvpn_locked(username, fixed_ip):
    try:
        mqvpn_config = _mqvpn_server_cfg()
        users = mqvpn_config.get('users', [])
        if not any(u.get('name') == username for u in users):
            mqvpn_user_key = secrets.token_urlsafe(32)
            if fixed_ip is None and _mqvpn_auto_fixed_ip_enabled():
                fixed_ip = _mqvpn_pick_fixed_ip(mqvpn_config, username)
            add_cmd = {'cmd': 'add_user', 'name': username, 'key': mqvpn_user_key}
            if fixed_ip:
                add_cmd['fixed_ip'] = fixed_ip
            api_result = mqvpn_api(add_cmd)
            if fixed_ip and api_result.get('error') == 'fixed_ip invalid or unavailable':
                # Live for a client that reported no address: added without
                # one, as before mqvpn_auto_fixed_ip
                LOG.warning("MQVPN refused fixed IP %s for %s, added without one", fixed_ip, log_safe(username))
                fixed_ip = None
                del add_cmd['fixed_ip']
                api_result = mqvpn_api(add_cmd)
            if not api_result.get('ok'):
                # the user is still persisted below, but the running daemon
                # will reject this client until it learns the key via the
                # control API (check control_listen in /etc/mqvpn/server.json)
                LOG.warning("MQVPN control API add_user failed for %s: %s",
                            log_safe(username), log_safe(api_result.get('error', api_result)))
            entry = {'name': username, 'key': mqvpn_user_key}
            if fixed_ip:
                entry['fixed_ip'] = fixed_ip
            users.append(entry)
            mqvpn_config['users'] = users
            _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_config, indent=2)
    except Exception as e:
        # Raised: /add_user answered done with no MQVPN key for the router
        LOG.warning("MQVPN user %s not added (%s)", log_safe(username), e)
        raise

def _mqvpn_auto_fixed_ip_enabled():
    """mqvpn_auto_fixed_ip of omr-admin-config.json: off unless true."""
    return read_omr_config().get('mqvpn_auto_fixed_ip') is True

def _mqvpn_pick_fixed_ip(mqvpn_config, username):
    """A free address of MQVPN's subnet for *username*, None if there is
    none: the one its router reports using now (vpnremoteip, so a connected
    router keeps it), else subnet + userid + 2 (the same on every VPS with
    the same users), else the first free one. Free: no other user's fixed IP
    (a suspended one's too) nor reported address, the dynamic ones mqvpn
    handed out."""
    try:
        subnet = ipaddress.ip_network(mqvpn_config.get('subnet', '10.255.220.0/24'), strict=False)
    except (TypeError, ValueError):
        return None
    if subnet.version != 4:
        return None
    users = (read_omr_config().get('users') or [{}])[0]
    taken = {u.get('fixed_ip') for u in mqvpn_config.get('users', [])
             if isinstance(u, dict) and u.get('name') != username}
    taken |= {addr for addr, name in _mqvpn_suspended_fixed_ips().items() if name != username}
    taken |= {u.get('vpnremoteip') for name, u in users.items() if name != username and isinstance(u, dict)}
    own = users.get(username) if isinstance(users.get(username), dict) else {}
    hosts = subnet.hosts()
    reserved = (subnet.network_address, subnet.broadcast_address, next(hosts, None))   # the first: mqvpn's own
    candidates = [own.get('vpnremoteip')]
    with contextlib.suppress(TypeError, ValueError):
        candidates.append(subnet.network_address + int(own.get('userid')) + 2)
    for candidate in itertools.chain(candidates, hosts):
        try:
            addr = ipaddress.IPv4Address(str(candidate))
        except ValueError:
            continue
        if addr in subnet and addr not in reserved and str(addr) not in taken:
            return str(addr)
    return None

def mqvpn_auto_fixed_ips():
    """At startup, with mqvpn_auto_fixed_ip: a fixed IP (_mqvpn_pick_fixed_ip)
    for each MQVPN user without one, set live when mqvpn can. It can't for
    an address in use by a session. The router's own (it keeps its
    address): pinned from mqvpn's next start. Another router's (a dynamic
    one it has not reported yet): not saved, or that router's /vpnips was
    refused as using another user's address; tried again at the next start.
    Picked under the config lock, set live once it is released: held, a
    wedged mqvpn stopped every request for 5 s per user."""
    if not os.path.isfile(MQVPN_SERVER_FILE) or not _mqvpn_auto_fixed_ip_enabled():
        return
    picks = []
    with _omr_config_lock():
        mqvpn_config = _mqvpn_server_cfg()
        users = (read_omr_config().get('users') or [{}])[0]
        for entry in mqvpn_config.get('users', []):
            if not isinstance(entry, dict) or not isinstance(entry.get('name'), str) or entry.get('fixed_ip'):
                continue
            addr = _mqvpn_pick_fixed_ip(mqvpn_config, entry['name'])
            if addr is None:
                LOG.warning("No free MQVPN address for %s's fixed IP", log_safe(entry['name']))
                continue
            entry['fixed_ip'] = addr   # taken for the next ones
            own = users.get(entry['name']) if isinstance(users.get(entry['name']), dict) else {}
            picks.append((entry['name'], addr, own.get('vpnremoteip') == addr))
    keep = {}
    deadline = time.monotonic() + MQVPN_PUSH_DEADLINE
    for name, addr, own_session in picks:
        live = mqvpn_api({'cmd': 'set_user_fixed_ip', 'name': name, 'fixed_ip': addr}) \
            if time.monotonic() <= deadline else {}
        if live.get('ok') or own_session:
            keep[name] = addr
            LOG.info("MQVPN fixed IP %s given to %s%s", addr, log_safe(name),
                     '' if live.get('ok') else ', from mqvpn\'s next start')
        else:
            LOG.warning("MQVPN fixed IP %s for %s not set (%s), tried again at the next start",
                        addr, log_safe(name), log_safe(live.get('error', 'control API too slow')))
    if not keep:
        return
    with _omr_config_lock():
        # Read again: changed meanwhile by another route
        mqvpn_config = _mqvpn_server_cfg()
        taken = {u.get('fixed_ip') for u in mqvpn_config.get('users', []) if isinstance(u, dict)}
        changed = False
        for entry in mqvpn_config.get('users', []):
            addr = keep.get(entry.get('name')) if isinstance(entry, dict) else None
            if addr and not entry.get('fixed_ip') and addr not in taken:
                entry['fixed_ip'] = addr
                taken.add(addr)
                changed = True
        if changed:
            _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_config, indent=2)

def _mqvpn_drop_user_auth_key(mqvpn_config, keys=None):
    """Remove the server-wide auth_key of *mqvpn_config* when it is one of
    the users' keys (or of *keys*): /mqvpn wrote the router's own key there."""
    if keys is None:
        keys = [u.get('key') for u in mqvpn_config.get('users', []) if isinstance(u, dict)]
    if mqvpn_config.get('auth_key') and mqvpn_config['auth_key'] in keys:
        del mqvpn_config['auth_key']

def _mqvpn_reorder_enabled(value):
    """The reorder "enabled" *value* as a boolean, None if it is none of
    on, off, auto (run as on by mqvpn before 0.19.0), true or false."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ('on', 'auto', 'true'):
        return True
    if isinstance(value, str) and value.lower() in ('off', 'false'):
        return False
    return None

def _mqvpn_reorder_enabled_bool(mqvpn_config):
    """Write the reorder "enabled" of *mqvpn_config* as a JSON boolean, True
    if it changed: mqvpn 0.19.0 refuses its config, for every user, on the
    "on", "off" or "auto" a release wrote there. Not one it can't read."""
    reorder = mqvpn_config.get('reorder')
    if not isinstance(reorder, dict) or isinstance(reorder.get('enabled'), bool):
        return False
    enabled = _mqvpn_reorder_enabled(reorder.get('enabled'))
    if enabled is None:
        return False
    reorder['enabled'] = enabled
    return True

def mqvpn_reorder_enabled_bool():
    """At startup: the reorder "enabled" of /etc/mqvpn/server.json as a JSON
    boolean (see _mqvpn_reorder_enabled_bool), and mqvpn started again when
    it is enabled and stopped: it stopped on it at its upgrade to 0.19.0.
    One still running (before 0.19.0) keeps its sessions."""
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return
    with _omr_config_lock():
        mqvpn_config = _mqvpn_server_cfg()
        if not isinstance(mqvpn_config, dict) or not _mqvpn_reorder_enabled_bool(mqvpn_config):
            return
        _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_config, indent=2)
    LOG.info("MQVPN reorder enabled written as a boolean in /etc/mqvpn/server.json")
    if (subprocess.run(["systemctl", "-q", "is-enabled", "mqvpn"], check=False).returncode == 0
            and subprocess.run(["systemctl", "-q", "is-active", "mqvpn"], check=False).returncode != 0):
        # its start limit was reached on the refused config
        _systemctl_now('reset-failed', 'mqvpn')
        _restart_service_now('mqvpn')

def remove_mqvpn(username):
    api_result = mqvpn_api({'cmd': 'remove_user', 'name': username})
    if not api_result.get('ok'):
        LOG.warning("MQVPN control API remove_user failed for %s: %s",
                    log_safe(username), log_safe(api_result.get('error', api_result)))
    try:
        with _omr_config_lock():
            mqvpn_config = _mqvpn_server_cfg()
            removed = [u.get('key') for u in mqvpn_config.get('users', []) if u.get('name') == username]
            mqvpn_config['users'] = [u for u in mqvpn_config.get('users', []) if u.get('name') != username]
            # its key as the server-wide one would still let it in
            _mqvpn_drop_user_auth_key(mqvpn_config, removed)
            # its per-path policy too: a re-added name got it back
            if 'path_policy' in mqvpn_config:
                mqvpn_config['path_policy'] = [e for e in mqvpn_config['path_policy'] if e.get('user') != username]
            if 'user_routes' in mqvpn_config:
                mqvpn_config['user_routes'] = [e for e in mqvpn_config['user_routes'] if e.get('user') != username]
            _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_config, indent=2)
    except Exception as e:
        LOG.debug("MQVPN remove user json error (" + str(e) + ")")
        return False
    # "user not found": the running mqvpn has no such user (one suspended
    # before, an /add_user rollback), and the restart dropped every router's
    # session for nothing.
    if not api_result.get('ok') and api_result.get('error') != 'user not found':
        # The running mqvpn still had its key: a removed or suspended user
        # kept its session, and could reconnect, until mqvpn restarted for
        # another reason. It reloads server.json; not started if stopped.
        return _systemctl_now('try-restart', _drop_deferred('mqvpn'))
    return True


def ordered(obj):
    if isinstance(obj, dict):
        return sorted((k, ordered(v)) for k, v in obj.items())
    if isinstance(obj, list):
        return sorted(ordered(x) for x in obj)
    else:
        return obj

#
# --- V2Ray/XRay port redirects -------------------------------------------
#
# A port forward of a router in V2Ray or XRay mode is a dokodemo-door inbound
# on the VPS whose connections go back through the router's reverse tunnel
# (outbound OMRLan, OMRLan-<username> but for the primary router: see
# _proxy_isolate_reverse) to destip:destport. The router sends port, and destport,
# as a single port or, for a range forward, as an a-b range (vps#85).

PROXY_REDIRECT_CONFIGS = {
    'v2ray': '/etc/v2ray/v2ray-server.json',
    'xray': '/etc/xray/xray-server.json',
}

# v2ray and xray listen on every port of a range separately (twice for a
# "tcp udp" forward), and a single port already in use makes the daemon fail
# to start, for every user. A DMZ is sent as 2-64999: refuse ranges that wide
# rather than take the proxy down.
PROXY_REDIRECT_MAX_PORTS = 1024

# The router re-sends every forward on each sync, one request each, and a
# restart drops every proxied connection of every user: a burst of changes is
# applied by one restart once the requests have stopped for this long. The
# requests land on any of the uvicorn workers, so the pending restart is a
# marker file they share (in /run: a reboot restarts the daemons anyway).
PROXY_RESTART_DELAY = 5.0
PROXY_RESTART_MARKER = '/run/omr-admin-{}-restart-pending'

_proxy_restart_lock = threading.Lock()
_proxy_restart_timers = {}

def _proxy_port_range(value):
    """(first, last) for a port or an a-b / a:b range within 1-65535, else None."""
    m = _FW_PORT_RE.fullmatch(str(value))
    if not m:
        return None
    first = int(m.group(1))
    last = int(m.group(2) or first)
    if not 1 <= first <= last <= 65535:
        return None
    return first, last

def _proxy_redirect_error(port, proto, destip, destport):
    """None if a /v2rayredirect or /xrayredirect request can be applied, else
    the reason it can't: int() on a range made it an HTTP 500 (vps#85), and a
    malformed value written to the server config stops the daemon."""
    src = _proxy_port_range(port)
    if src is None:
        return 'Invalid port'
    if src[1] > FW_DNAT_MAX_PORT:
        return "Ports >= 65000 can't be redirected, they are needed by OpenMPTCProuter server part"
    if src[1] - src[0] >= PROXY_REDIRECT_MAX_PORTS:
        return "Port ranges of more than {} ports can't be redirected with V2Ray/XRay".format(PROXY_REDIRECT_MAX_PORTS)
    if proto not in ('tcp', 'udp'):
        return 'Invalid protocol'
    if destip and (_addr_family(destip) is None or '/' in destip):
        return 'Invalid address'
    if destport != '':
        dest = _proxy_port_range(destport)
        if dest is None:
            return 'Invalid destination port'
        if dest[0] != dest[1] and dest[1] - dest[0] != src[1] - src[0]:
            return 'The destination port range must be as wide as the port range'
    return None

def _proxy_unredirect_error(port, proto, destip, destport):
    """None if a /v2rayunredirect or /xrayunredirect request names a
    redirect, else why it doesn't. The values build the tag of the inbounds
    to remove, which starts with the username: a free proto or destip could
    spell the tag of another user whose name starts with this one's
    (a_redir_tcp_80...). Looser than _proxy_redirect_error, so that a
    redirect an older release accepted can still be removed."""
    if _proxy_port_range(port) is None:
        return 'Invalid port'
    if proto not in ('tcp', 'udp'):
        return 'Invalid protocol'
    if destip and (_addr_family(destip) is None or '/' in destip):
        return 'Invalid address'
    if destport != '' and _proxy_port_range(destport) is None:
        return 'Invalid destination port'
    return None

def _proxy_redirect_tag(user, port, proto, destip, destport, with_dest):
    # The router sends an a-b range, but a:b must name the same redirect. An
    # unredirect without destip names it without its destination, as it
    # always has; a redirect always has one, even an empty one.
    tag = user.username + '_redir_' + proto + '_' + str(port).replace(':', '-')
    if with_dest:
        tag = tag + '_to_' + destip + ':' + str(destport).replace(':', '-')
    return tag

def _proxy_tag_matches(inbound_tag, tag):
    """A redirect is one inbound tagged *tag*, or one per port tagged tag#port."""
    return inbound_tag == tag or inbound_tag.startswith(tag + '#')

def _proxy_redirect_inbounds(service, tag, port, proto, destip, destport):
    """The dokodemo-door inbounds redirecting *port* to destip:destport.

    A single port, or a range sent to a single port, is one inbound. A range
    kept as is (destport the same range, or empty) is one range inbound with
    destination port 0 for xray, whose dokodemo-door then uses the port each
    connection came in on; v2ray has no such fallback and would dial port 0,
    so there, as for a range moved to another range, each port gets an
    inbound of its own."""
    first, last = _proxy_port_range(port)
    dest = _proxy_port_range(destport) if str(destport) != '' else (first, last)
    def inbound(inbound_tag, listen, to):
        return {'tag': inbound_tag, 'port': listen, 'protocol': 'dokodemo-door',
                'settings': {'network': proto, 'port': to, 'address': destip}}
    if first == last:
        return [inbound(tag, first, dest[0])]
    if dest[0] == dest[1]:
        return [inbound(tag, '{}-{}'.format(first, last), dest[0])]
    if service == 'xray' and dest[0] == first:
        return [inbound(tag, '{}-{}'.format(first, last), 0)]
    return [inbound('{}#{}'.format(tag, p), p, dest[0] + p - first) for p in range(first, last + 1)]

def _arm_proxy_restart(service, delay):
    with _proxy_restart_lock:
        pending = _proxy_restart_timers.get(service)
        if pending is not None:
            pending.cancel()
        timer = threading.Timer(delay, _proxy_restart_if_quiet, args=(service,))
        timer.daemon = True
        _proxy_restart_timers[service] = timer
        timer.start()

def _proxy_restart_if_quiet(service):
    """Timer callback: restart *service* if a restart is still pending and no
    worker changed a redirect for PROXY_RESTART_DELAY seconds, else wait for
    the rest of that delay. Whichever worker gets here first after the quiet
    period restarts it; the others then find no marker."""
    with _proxy_restart_lock:
        if _proxy_restart_timers.get(service) is threading.current_thread():
            del _proxy_restart_timers[service]
    marker = PROXY_RESTART_MARKER.format(service)
    with _omr_config_lock(exclusive=True):
        try:
            quiet = time.time() - os.stat(marker).st_mtime
        except OSError:
            return
        if 0 <= quiet < PROXY_RESTART_DELAY:
            _arm_proxy_restart(service, PROXY_RESTART_DELAY - quiet)
            return
        os.remove(marker)
    _restart_service(service)

def _schedule_proxy_restart(service):
    """Restart *service* once no redirect changed for PROXY_RESTART_DELAY
    seconds, so that the forwards of one router sync cost one restart."""
    if PROXY_RESTART_DELAY <= 0:
        _restart_service(service)
        return
    marker = PROXY_RESTART_MARKER.format(service)
    try:
        with open(marker, 'a'):
            pass
        os.utime(marker)
    except OSError as e:
        LOG.warning("can't delay the %s restart (%s), restarting it now", service, e)
        _restart_service(service)
        return
    _arm_proxy_restart(service, PROXY_RESTART_DELAY)

def resume_proxy_restarts():
    """At startup, finish a restart left pending by a stopped omr-admin: the
    router's next sync re-sends its forwards, but as no-ops."""
    for service in PROXY_REDIRECT_CONFIGS:
        if os.path.exists(PROXY_RESTART_MARKER.format(service)):
            _arm_proxy_restart(service, PROXY_RESTART_DELAY)

# The redirected ports of one user, all forwards of a config together: each
# one is a listener (v2ray: one per port of a range) of the daemon every user
# shares.
PROXY_REDIRECT_MAX_USER_PORTS = 4096

_PROXY_REDIRECT_TAG_RE = re.compile(r'(?P<user>.+)_redir_(?P<proto>tcp|udp)_\d+(?:-\d+)?_to_[^_]*?(?:#\d+)?')

def _proxy_inbound_ports(inbound):
    """[(first, last)] of the ports an inbound listens on: a port, an a-b
    range, or a comma-separated list of them. A form this doesn't know (an
    env: port) counts as none."""
    ranges = []
    for part in str(inbound.get('port', '')).split(','):
        span = _proxy_port_range(part.strip())
        if span:
            ranges.append(span)
    return ranges

def _proxy_inbound_networks(inbound):
    """The protocols an inbound listens with: a redirect's dokodemo-door, as
    a shadowsocks inbound, says so in settings.network; the other proxies
    are tcp, plus udp for a socks inbound with udp on."""
    settings = inbound.get('settings') or {}
    network = settings.get('network')
    if isinstance(network, str) and network:
        return {n.strip() for n in network.split(',')}
    networks = {'tcp'}
    if settings.get('udp') is True:
        networks.add('udp')
    return networks

def _proxy_redirect_owner(inbound_tag):
    """The username a redirect inbound tag was made for, None for any other
    inbound. The address and port of the destination have no '_', so the
    last '_redir_' of a tag is the one after the username."""
    m = _PROXY_REDIRECT_TAG_RE.fullmatch(inbound_tag)
    return m.group('user') if m else None

def _proxy_port_elsewhere(service, proto, first, last):
    """The tag of an inbound of the *other* proxies (v2ray for xray and the
    other way round) listening on a port of first-last with *proto*, or
    'mqvpn' for MQVPN's udp port, None if none: both daemons listen on every
    address, and a port taken by one stopped the other, for every user."""
    for other, config in PROXY_REDIRECT_CONFIGS.items():
        if other == service or not os.path.isfile(config):
            continue
        try:
            with open(config) as f:
                inbounds = json.load(f).get('inbounds', [])
        except (OSError, ValueError, AttributeError):
            continue
        for inbound in inbounds:
            if proto in _proxy_inbound_networks(inbound) and \
               any(a <= last and first <= b for a, b in _proxy_inbound_ports(inbound)):
                return '{} {}'.format(other, inbound.get('tag', ''))
    if proto == 'udp' and os.path.isfile(MQVPN_SERVER_FILE):
        mqvpn_port = _mqvpn_listen_port()
        if mqvpn_port is not None and first <= mqvpn_port <= last:
            return 'mqvpn'
    return None

def _proxy_add_port(service, user, port, proto, destip, destport):
    """Add the redirect, None once done (or if already there), else why it
    can't be."""
    config = PROXY_REDIRECT_CONFIGS[service]
    if not os.path.isfile(config):
        return None
    tag = _proxy_redirect_tag(user, port, proto, destip, destport, True)
    first, last = _proxy_port_range(port)
    # Shared with the other uvicorn workers.
    with _omr_config_lock(exclusive=True):
        with open(config) as f:
            data = json.load(f)
        if any(_proxy_tag_matches(inbound.get('tag', ''), tag) for inbound in data['inbounds']):
            return None
        elsewhere = _proxy_port_elsewhere(service, proto, first, last)
        if elsewhere:
            LOG.warning("refusing the %s redirect of %s/%s for user %s: in use by %s",
                        service, proto, port, log_safe(user.username), log_safe(elsewhere))
            return 'Port already in use on the server'
        # Nor one another user's DNAT, or the main router's bulk redirect,
        # takes on the shared IPs before the proxy sees it ("done", and no
        # connection ever came), nor an enabled VXLAN port: the omr-vxlan@
        # socket or the proxy failed to bind it.
        omr_config_data = read_omr_config()
        if set(_port_redirected_by(omr_config_data, first, proto, last)) - {user.username} or \
           (not _is_primary_userid(_router_userid(user)) and _bulk_redirect_takes(omr_config_data, first)):
            return 'Port already redirected by another user'
        if proto == 'udp' and any(port is not None and first <= port <= last
                                  for port in (_vxlan_enabled_port(udata.get('vxlan'))
                                               for udata in ((omr_config_data.get('users') or [{}])[0]).values()
                                               if isinstance(udata, dict))):
            return 'Port already in use on the server'
        # Nor a port another daemon of the VPS listens on (pihole's 53, a
        # web server's 80...): the delayed restart couldn't bind it and the
        # proxy went down for every user. The proxies' own sockets are left
        # to their configs, checked here and above: a redirect removed a
        # moment ago still listens until that restart.
        listening = next((a for a, b in _listening_ports(proto, PROXY_REDIRECT_CONFIGS)
                          if a <= last and first <= b), None)
        if listening is not None:
            LOG.warning("refusing the %s redirect of %s/%s for user %s: %s/%d used by the server",
                        service, proto, port, log_safe(user.username), proto, listening)
            return 'Port used by the server'
        # Two listeners on one port stop the daemon, for every user: refuse a
        # port another user, or the server itself (the proxies, VLESS Reality
        # on 443, the API inbound), already listens on. The same user's
        # redirect of that port to another destination too: replaced, two
        # forwards the router keeps (one port to two hosts, a range and a
        # port in it) replaced each other at every sync, the proxy restarted
        # each time. A moved forward is taken at the next sync, the router
        # removing the old one at the end of each.
        for inbound in data['inbounds']:
            inbound_tag = inbound.get('tag', '')
            if proto not in _proxy_inbound_networks(inbound) or \
               not any(a <= last and first <= b for a, b in _proxy_inbound_ports(inbound)):
                continue
            owner = _proxy_redirect_owner(inbound_tag)
            LOG.warning("refusing the %s redirect of %s/%s for user %s: in use by %s",
                        service, proto, port, log_safe(user.username), log_safe(owner or inbound_tag))
            if owner != user.username:
                return 'Port already in use on the server'
            return 'Port already redirected by this user'
        user_ports = last - first + 1
        for inbound in data['inbounds']:
            if _proxy_redirect_owner(inbound.get('tag', '')) == user.username:
                user_ports += sum(b - a + 1 for a, b in _proxy_inbound_ports(inbound))
        if user_ports > PROXY_REDIRECT_MAX_USER_PORTS:
            return "No more than {} ports can be redirected with V2Ray/XRay".format(PROXY_REDIRECT_MAX_USER_PORTS)
        reverse_tag = _proxy_ensure_reverse(service, data, user.username, _router_userid(user))[0]
        inbounds = _proxy_redirect_inbounds(service, tag, port, proto, destip, destport)
        data['inbounds'].extend(inbounds)
        data['routing']['rules'].append({'type': 'field', 'inboundTag': [inbound['tag'] for inbound in inbounds], 'outboundTag': reverse_tag})
        _atomic_write_json(config, data)
    _schedule_proxy_restart(service)
    return None

def _proxy_del_port(service, user, port, proto, destip, destport):
    config = PROXY_REDIRECT_CONFIGS[service]
    if not os.path.isfile(config):
        return
    tags = {_proxy_redirect_tag(user, port, proto, destip, destport, destip != '')}
    # Removed without destip (the router's IPv6 cleanup sends none): the
    # redirect of this port whatever its destination. Every redirect is
    # tagged "..._to_<destip>:<destport>", it was looked for without it and
    # stayed, forwarding into the user's LAN.
    any_dest = _proxy_redirect_tag(user, port, proto, '', '', False) + '_to_' if destip == '' else None
    def removed(inbound_tag):
        # Its own only: a user named "<user>_redir_tcp_80_to_x" had its
        # redirects matched by the prefix as well
        return any(_proxy_tag_matches(inbound_tag, tag) for tag in tags) or \
            (any_dest is not None and inbound_tag.startswith(any_dest)
             and _proxy_redirect_owner(inbound_tag) == user.username)
    with _omr_config_lock(exclusive=True):
        with open(config) as f:
            data = json.load(f)
        inbounds = [inbound for inbound in data['inbounds'] if not removed(inbound.get('tag', ''))]
        rules = [rule for rule in data['routing']['rules'] if not removed((rule.get('inboundTag') or [''])[0])]
        if len(inbounds) == len(data['inbounds']) and len(rules) == len(data['routing']['rules']):
            return
        data['inbounds'] = inbounds
        data['routing']['rules'] = rules
        _atomic_write_json(config, data)
    _schedule_proxy_restart(service)

def v2ray_add_port(user, port, proto, name, destip, destport):
    return _proxy_add_port('v2ray', user, port, proto, destip, destport)

def xray_add_port(user, port, proto, name, destip, destport):
    return _proxy_add_port('xray', user, port, proto, destip, destport)

def v2ray_del_port(user, port, proto, name, destip, destport):
    _proxy_del_port('v2ray', user, port, proto, destip, destport)

def xray_del_port(user, port, proto, name, destip, destport):
    _proxy_del_port('xray', user, port, proto, destip, destport)

#
# --- nftables engine ---------------------------------------------------
#
# Replaces Shorewall as the firewall enforcement mechanism (see
# docs/api.md and the sibling openmptcprouter-vps repo's nftables/omr.nft
# for the static/base ruleset this plugs into). Design:
#
#   1. State lives entirely in omr-admin-config.json (per-user `fw_ports`/
#      `gre_tunnels` entries, global `bulk_redirect_v4/v6`/`client2client`/
#      `sipalg` flags) -- the same file/helpers (read_omr_config,
#      modif_config_user, set_global_param) every other feature already
#      uses, instead of a second parallel state store.
#   2. Each `_render_*` function is a PURE function of that state -> a list
#      of nft rule-body strings, with no system access, so it's directly
#      unit-testable (see test/test_nft.py).
#   3. Each `_nft_sync_*` function re-reads state, renders, and atomically
#      replaces one regular chain's contents via `nft -f -` (flush + add,
#      all in one transaction -- no partial-apply window, and no more
#      MD5-diff-then-reload dance: a full regenerate+apply is cheap).
#
# The five chains below (plus ct_helpers) are declared empty in the base
# ruleset and jumped into from its base chains -- this file only ever
# flushes/repopulates their *contents*, never touches table/chain/hook
# declarations, so a live sync here can't perturb the base policy.
NFT_FAMILY = 'inet'
NFT_TABLE = 'omr'
NFT_BIN = '/usr/sbin/nft'

# Must stay in sync with openmptcprouter-vps's nftables/omr-vars.nft
# VPN_IFACES/VPNCL_IFACES defines. Duplicated here because every `nft -f -`
# call below is a separate nft invocation from the one that loaded
# /etc/nftables.conf at boot -- nft's own `define` is parse-time text
# substitution local to one invocation/file, not a runtime object, so it
# doesn't carry over between separate `nft` calls.
NFT_VPN_IFACES = ('gt-tun*', 'gt-udp-tun*', 'mlvpn*', 'tun*', 'wg*', 'dsvpn*',
                   'mqvpn*', 'gre-user*', 'vx-user*', '6in4-user*', 'omr-6in4-user*',
                   'omr-bonding', 'tap_softether')

def _nft_iface_set(patterns):
    return '{ ' + ', '.join(f'"{p}"' for p in patterns) + ' }'

def _nft_comment(text):
    """nft rule comments are a quoted string (max 128 bytes) -- keep ours
    short and strip anything that would break out of the quotes, or out of
    the line: the scripts are fed to `nft -f -`, one command per line.
    Printable ASCII only, so that 128 characters are 128 bytes (nft refuses
    a longer comment, failing the whole transaction) and a lone surrogate
    from the JSON body can't make the script fail to encode."""
    return re.sub(r'[^\x20-\x7e]|\\', ' ', text).replace('"', "'")[:128]

_NFT_ERR_LOCATION = re.compile(r'^\S*:\d+:\d+(?:-\d+)?:\s*')

def _nft_error_summary(stderr):
    """Collapse nft's stderr to a single journal line.

    nft prints three lines per problem (the diagnostic, the offending input
    line echoed back, a caret line), and one of our scripts can carry a
    problem per element -- the DSCP set declarations alone are 10 -- so a
    single failed apply used to spam 30+ journal lines. Keep the
    diagnostics only, deduplicated on their text with the
    file:line:col prefix stripped, so N identical errors read as "(x N)".
    """
    lines = [l.strip() for l in stderr.splitlines() if l.strip()]
    diags = [l for l in lines if ': Error:' in l or ': Warning:' in l] or lines
    counts = {}
    for diag in diags:
        text = _NFT_ERR_LOCATION.sub('', diag)
        counts[text] = counts.get(text, 0) + 1
    summary = '; '.join(t if n == 1 else f'{t} (x{n})' for t, n in counts.items())
    return summary[:500] or 'unknown error'

def _nft_base_table_exists():
    """Is the base ruleset present?

    Every apply below only ever flushes/repopulates chains and sets *inside*
    the `inet omr` table declared by the sibling openmptcprouter-vps repo's
    nftables/omr.nft (loaded from /etc/nftables.conf), so with that table
    absent they all fail with the same ENOENT. That's an expected transient
    rather than a fault: during a VPS install/update this service is
    (re)started by its own deb before the new ruleset is loaded, and
    nftables.service's omr-admin-resync drop-in restarts us right after the
    load -- which is the pass that actually lands the state.
    """
    try:
        result = subprocess.run([NFT_BIN, 'list', 'table', NFT_FAMILY, NFT_TABLE],
                                 capture_output=True, check=False)
    except FileNotFoundError:
        return False
    return result.returncode == 0

def _nft_run(script):
    """Apply an nft script as one atomic transaction via `nft -f -`.
    Returns True on success; on failure (nft not installed yet, a bad
    reference, ...) logs and returns False without raising, matching this
    file's usual subprocess.run(check=False) convention for system tools."""
    try:
        result = subprocess.run([NFT_BIN, '-f', '-'], input=script.encode(errors='replace'),
                                 capture_output=True, check=False)
    except FileNotFoundError:
        LOG.warning("nft binary not found, firewall change not applied")
        return False
    if result.returncode != 0:
        stderr = result.stderr.decode(errors='replace')
        if not _nft_base_table_exists():
            # See _nft_base_table_exists(): the base ruleset isn't loaded
            # (yet) -- nothing actionable, and a restart is already queued.
            LOG.debug("table %s %s absent, firewall change not applied", NFT_FAMILY, NFT_TABLE)
            return False
        LOG.warning("nft apply failed: %s", _nft_error_summary(stderr))
        return False
    return True

def _nft_flush_chain(chain, rule_lines):
    script = f'flush chain {NFT_FAMILY} {NFT_TABLE} {chain}\n'
    for line in rule_lines:
        script += f'add rule {NFT_FAMILY} {NFT_TABLE} {chain} {line}\n'
    return _nft_run(script)

# --- per-user opened/redirected ports (user_accept / user_dnat chains) ---

# An address, optionally with a decimal /prefix: ipaddress also takes the
# netmask/hostmask forms (1.2.3.4/255.255.255.0, 1.2.3.4/0.0.0.255) and a
# prefix with leading zeros, which nft refuses, or reads as octal (/024 is
# a /20 there) -- one such entry fails the whole user_accept/user_dnat flush.
_IP_LITERAL_RE = re.compile(r'[0-9A-Fa-f:.]+(?:/(?:0|[1-9][0-9]{0,2}))?')

def _ip_network(value):
    """ipaddress network for a plain IP address or CIDR literal, None for
    anything else. ipaddress also accepts an IPv6 scope ID (fe80::1%eth0)
    whose text after '%' may be anything, newlines included, and str()
    keeps it -- so such a value would carry arbitrary text into the
    `nft -f -` scripts these literals are rendered into."""
    if not isinstance(value, str) or not _IP_LITERAL_RE.fullmatch(value):
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None

def _addr_family(value):
    """4 or 6 for an IP address or CIDR literal, None for anything else
    (empty, hostname, interface name, comma-separated list, scope ID...)."""
    net = _ip_network(value)
    return net.version if net else None

def _ip_field_error(fields, route):
    """API error for the first of `fields` ((name, value, family) tuples) that
    is set but isn't an IPv<family> address, with or without a /prefix --
    these end up as KEY=value lines of files root scripts read, so anything
    else could carry more than an address. None if they are all fine."""
    for name, value, family in fields:
        if value and _addr_family(value) != family:
            return {'result': 'error', 'reason': f'Invalid {name}', 'route': route}
    return None

# Ports from 65000 up carry the server's own services (Glorytun 65001,
# Shadowsocks 65101, SSH 65222, this API 65500...): a redirect there would
# send them to the router and lock the VPS out. The router refuses them too
# (_vps_firewall_redirect_port), and the /shorewall bulk redirect stops at
# 64999 for the same reason. Opening (ACCEPT) them stays allowed: that is
# how the services themselves are opened.
FW_DNAT_MAX_PORT = 64999
FW_MAX_USER_ENTRIES = 1024
FW_NAME_MAX_LEN = 128
# No leading zero: nft reads 0673 as octal (443) where int() reads 673, so
# a port checked against the server's and the other users' ports here was
# another one in the rule.
_FW_PORT_RE = re.compile(r'([1-9]\d{0,4})(?:[-:]([1-9]\d{0,4}))?')
_FW_PROTOS = ('tcp', 'udp', 'sctp')

def _fw_entry_error(port, proto, fwtype, source_dip='', dest_ip=''):
    """None if a firewall entry is safe to render, else the reason it isn't.
    Every one of these values ends up verbatim in the `nft -f -` script
    _render_fw_ports feeds, one command per line, so anything but a port or
    range, a known protocol and an IP/CIDR literal would either break the
    whole user_accept/user_dnat flush or inject commands of its own."""
    m = _FW_PORT_RE.fullmatch(str(port))
    if not m:
        return 'Invalid port'
    first = int(m.group(1))
    last = int(m.group(2) or first)
    if not 1 <= first <= last <= 65535:
        return 'Invalid port'
    if fwtype == 'DNAT' and last > FW_DNAT_MAX_PORT:
        return "Ports >= 65000 can't be redirected, they are needed by OpenMPTCProuter server part"
    if proto not in _FW_PROTOS:
        return 'Invalid protocol'
    if any(addr and _addr_family(addr) is None for addr in (source_dip, dest_ip)):
        return 'Invalid address'
    return None

def _user_tunnel_ip6(userid, host):
    """fd00::a0<hex userid>:<host>, the IPv6 tunnel address of a router (host
    2) or of its VPS end (host 1), or None when there is none. /add_user
    stores the userid as a string, which '{:x}' refuses, and past 255 the
    group gets five hex digits, which no address has."""
    try:
        userid = int(userid or 0)
    except (TypeError, ValueError):
        return None
    if not 0 <= userid <= 0xff:
        return None
    return 'fd00::a0{:x}:{}'.format(userid, host)

# DNAT what reaches the VPS from the internet only, as Shorewall's `DNAT net
# vpn:...` did: the nat_prerouting hook sees the tunnels too, and a user's
# redirect of e.g. udp/53 would otherwise send the connections every other
# router makes through its own tunnel, to any destination, to that user.
NFT_VPNCL_IFACES = ('client-wg*',)
def _nft_from_net(extra=()):
    """The match of what doesn't come from a VPN interface (the routers',
    the client-wg* clients'), nor from *extra*."""
    return 'iifname != ' + _nft_iface_set(NFT_VPN_IFACES + NFT_VPNCL_IFACES + tuple(extra))

_NFT_FROM_NET = _nft_from_net()

def _dedicated_ips(config_data):
    """{username: [network]} of the public IPs each user has to itself
    (/add_user ips)."""
    dedicated = {}
    for username, udata in ((config_data.get('users') or [{}])[0]).items():
        nets = [_ip_network(ip) if isinstance(ip, str) else None for ip in udata.get('public_ips') or []]
        dedicated[username] = [net for net in nets if net is not None]
    return dedicated

def _nft_daddr_exclusion(nets, family):
    """` ip daddr != { ... }` leaving out *nets* of *family*, '' if none."""
    nets = [str(net) for net in nets if net.version == family]
    if not nets:
        return ''
    return f' {"ip" if family == 4 else "ip6"} daddr != {{ {", ".join(nets)} }}'

def _render_fw_ports(config_data):
    """Pure: (accept_rules, dnat_rules) from every user's fw_ports entries."""
    accept_rules, dnat_rules = [], []
    users = config_data.get('users', [{}])[0]
    dedicated = _dedicated_ips(config_data)
    # The first DNAT rule matching a connection wins: the main router's
    # come first, as nobody else can take a port from it.
    ordered = sorted(users.items(), key=lambda item: not _is_primary_userid(item[1].get('userid')))
    for username, udata in ordered:
        # A redirect without an address is on every public IP of the VPS,
        # but those another user has to itself: it took that user's traffic.
        others = [net for other, nets in dedicated.items() if other != username for net in nets]
        for entry in udata.get('fw_ports', []):
            try:
                rule = _render_fw_entry(username, udata, entry, others)
            except Exception:
                # The chains are flushed in one transaction for every user,
                # and this also runs at startup: an entry this can't render
                # must not take every other port down, nor stop omr-admin.
                LOG.exception("skipping a firewall entry of user %s", log_safe(username))
                continue
            if rule:
                (accept_rules if rule[0] == 'accept' else dnat_rules).append(rule[1])
    return accept_rules, dnat_rules

def _fw_dnat_target(udata, family, source_dip, vpn):
    """The router address a DNAT entry of *udata* goes to, '' if none."""
    if vpn != 'default':
        # The GRE tunnel of source_dip as it is now: the remote address
        # stored when the entry was added went, once that tunnel was
        # dropped and its /30 reused, to another router.
        source_net = _ip_network(source_dip) if source_dip else None
        return next((t['remote_ip'] for t in (udata.get('gre_tunnels') or {}).values()
                     if isinstance(t, dict) and t.get('remote_ip') and source_net is not None
                     and _ip_network(t.get('public_ip') or '') == source_net), '')
    if family == 4:
        return udata.get('vpnremoteip', '')
    return _user_tunnel_ip6(udata.get('userid'), 2) or ''

def _render_fw_entry(username, udata, entry, exclude=()):
    """('accept' or 'dnat', rule) for one fw_ports entry, None if it renders
    nothing. A DNAT leaves out the addresses *exclude*."""
    name = entry.get('name', '')
    port = entry.get('port', '')
    proto = entry.get('proto', 'tcp')
    fwtype = entry.get('fwtype', 'ACCEPT')
    family = entry.get('family', 4)
    source_dip = entry.get('source_dip', '')
    dest_ip = entry.get('dest_ip', '')
    vpn = entry.get('vpn', 'default')
    comment = entry.get('comment', '')
    error = _fw_entry_error(port, proto, fwtype, source_dip, dest_ip)
    if error:
        # Stored by a release that did not validate entries: skip it
        # rather than fail (or extend) the single nft transaction.
        LOG.warning("skipping firewall entry %s %s/%s of user %s: %s",
                    log_safe(name), log_safe(proto), log_safe(port), log_safe(username), error)
        return None
    # Shorewall's a:b range is nft's a-b (the router already sends a-b),
    # written from the ports checked above, never the text as sent.
    first, last = _proxy_port_range(port)
    port = str(first) if first == last else f'{first}-{last}'
    if any(af not in (None, family) for af in (_addr_family(source_dip), _addr_family(dest_ip))):
        # An address restriction from the other family renders nft
        # syntax that does not parse (`meta nfproto ipv6 ip6 daddr
        # 1.2.3.4`), and the chain is flushed in a single nft
        # transaction: one such entry would drop every other port of
        # every user. Skip just this one.
        LOG.warning("skipping firewall entry %s %s/%s of user %s: IPv%d rule restricted to %s",
                    name, proto, port, username, family, source_dip or dest_ip)
        return None
    match = f'meta nfproto {"ipv4" if family == 4 else "ipv6"}'
    # source_dip/dest_ip are Shorewall's own confusing legacy naming:
    # source_dip is actually the pre-NAT/original destination (which
    # public IP the connection arrived on, ORIGDEST in Shorewall
    # terms), dest_ip is a source-host restriction (Shorewall's
    # SOURCE zone sub-host syntax) -- kept as-is for continuity with
    # every existing caller (shorewallopen etc).
    if source_dip:
        match += f' {"ip" if family == 4 else "ip6"} daddr {source_dip}'
    if dest_ip:
        match += f' {"ip" if family == 4 else "ip6"} saddr {dest_ip}'
    tag = _nft_comment(f'OMR {username} {"open" if fwtype == "ACCEPT" else "redirect"} {name} {proto}{comment}')
    if fwtype == 'ACCEPT':
        return 'accept', f'{match} {proto} dport {port} accept comment "{tag}"'
    elif fwtype == 'DNAT':
        target = _fw_dnat_target(udata, family, source_dip, vpn)
        if not target and vpn != 'default':
            # Its GRE tunnel gone (GRE disabled, the IP given back): the
            # port forward went with no word
            LOG.warning("skipping firewall entry %s %s/%s of user %s: no GRE tunnel with a remote address on %s",
                        log_safe(name), log_safe(proto), log_safe(port), log_safe(username), log_safe(source_dip))
            return None
        if not target:
            return None  # no known tunnel address yet -- nothing to redirect to
        if _addr_family(target) != family or '/' in target:
            LOG.warning("skipping firewall entry %s %s/%s of user %s: invalid redirect target",
                        log_safe(name), log_safe(proto), log_safe(port), log_safe(username))
            return None
        # With an address too: a network as source_dip (0.0.0.0/0) also
        # covers the other users' dedicated IPs.
        match += _nft_daddr_exclusion(exclude, family)
        return 'dnat', f'{_NFT_FROM_NET} {match} {proto} dport {port} dnat {"ip" if family == 4 else "ip6"} to {target} comment "{tag}"'
    return None

def _render_bulk_redirect(config_data):
    """The old `/shorewall` bulk "redirect ports 1-64999" toggle, targeting
    userid 0 (the primary/default user) same as before."""
    lines = []
    default_user = config_data.get('users', [{}])[0].get('openmptcprouter', {})
    # Not on the public IPs the other users have to themselves.
    others = [net for username, nets in _dedicated_ips(config_data).items()
              if username != 'openmptcprouter' for net in nets]
    target = default_user.get('vpnremoteip', '') if config_data.get('bulk_redirect_v4') else ''
    target6 = _user_tunnel_ip6(default_user.get('userid'), 2) if config_data.get('bulk_redirect_v6') else ''
    for proto in ('tcp', 'udp') if target or target6 else ():
        # Nor the ports the proxies and MQVPN listen on (MQVPN's udp/443,
        # Reality's tcp/443): sent to the main router, they were down for
        # every user
        spans = sorted({span for span in _configured_server_ports(proto) if span[0] <= 64999})
        keep = f' {proto} dport != {{ {", ".join(str(a) if a == b else f"{a}-{b}" for a, b in spans)} }}' if spans else ''
        if target:
            lines.append(f'{_NFT_FROM_NET} meta nfproto ipv4{_nft_daddr_exclusion(others, 4)} {proto} dport 1-64999{keep} dnat ip to {target} comment "OMR bulk redirect {proto}"')
        if target6:
            lines.append(f'{_NFT_FROM_NET} meta nfproto ipv6{_nft_daddr_exclusion(others, 6)} {proto} dport 1-64999{keep} dnat ip6 to {target6} comment "OMR bulk redirect {proto}6"')
    return lines

# The _nft_sync_* functions read the config and load its rules under the
# lock: a worker starting up (_nft_resync_all) read the config, another
# worker saved a change and loaded its rules, then the first loaded the
# rules of before over them.
def _nft_sync_ports():
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        if not config_data:
            return False
        accept_rules, dnat_rules = _render_fw_ports(config_data)
        dnat_rules = _render_bulk_redirect(config_data) + dnat_rules
        accept_ok = _nft_flush_chain('user_accept', accept_rules)
        # Whatever user_accept: skipped, the DNATs of a removed user or entry
        # stayed live, to an address that may be another router's now
        return _nft_flush_chain('user_dnat', dnat_rules) and accept_ok

def _fw_port_key(entry):
    return (entry.get('name'), str(entry.get('port')), entry.get('proto'),
            entry.get('fwtype'), entry.get('family'),
            entry.get('source_dip', ''), entry.get('dest_ip', ''))

def _fw_port_add(username, port, proto, name, fwtype, family, source_dip, dest_ip, vpn, comment):
    if fwtype not in ('ACCEPT', 'DNAT'):
        # The Shorewall implementation only ever wrote ACCEPT/DNAT lines and
        # silently dropped anything else (routers push e.g. "REDIRECT" for a
        # traffic rule saved without a target); storing those here rendered
        # nothing but bloated fw_ports forever.
        LOG.debug("ignoring firewall entry with unsupported fwtype %s (%s %s/%s)",
                  log_safe(fwtype), log_safe(name), log_safe(proto), log_safe(port))
        return None
    error = _fw_entry_error(port, proto, fwtype, source_dip, dest_ip)
    if error is None and any(af not in (None, family) for af in (_addr_family(source_dip), _addr_family(dest_ip))):
        # Saved and reported done, then skipped at every render
        # (_render_fw_entry): an IPv4 rule can't match an IPv6 address.
        error = 'Address of the other IP family'
    if error:
        LOG.warning("refusing firewall entry %s %s/%s of user %s: %s",
                    log_safe(name), log_safe(proto), log_safe(port), log_safe(username), error)
        return error
    key = (name, str(port), proto, fwtype, family, source_dip, dest_ip)
    entry = {'name': name, 'port': port, 'proto': proto, 'fwtype': fwtype, 'family': family,
             'source_dip': source_dip, 'dest_ip': dest_ip, 'vpn': vpn, 'comment': comment}
    # Read and written under the lock: two requests of a router, on two
    # workers, each wrote back its own copy of the list, losing the other's
    # entry.
    with _omr_config_lock():
        data = read_omr_config()
        if username not in data.get('users', [{}])[0]:
            return None
        ports = data['users'][0][username].get('fw_ports', [])
        # Routers re-POST every port they know on each reconciliation pass; an
        # identical entry already present means nothing to write or resync.
        supported = [p for p in ports if p.get('fwtype') in ('ACCEPT', 'DNAT')]
        if entry in ports and supported == ports:
            return None
        # also prune entries with unsupported fwtypes accumulated before the
        # check above existed -- they render nothing and only bloat the config
        ports = [p for p in supported if _fw_port_key(p) != key]
        if len(ports) >= FW_MAX_USER_ENTRIES:
            # Each entry is in the config every request parses, and in the
            # chains every change of any user flushes and rebuilds.
            return 'No more than {} firewall entries per user'.format(FW_MAX_USER_ENTRIES)
        previous = data['users'][0][username].get('fw_ports', [])
        ports.append(entry)
        modif_config_user(username, {'fw_ports': ports})
        if not _nft_sync_ports() and _nft_base_table_exists():
            # nft refused the chains with it: kept, it was reported done,
            # and every later change of any user failed the same way.
            modif_config_user(username, {'fw_ports': previous})
            if _nft_sync_ports():
                LOG.warning("firewall entry %s %s/%s of user %s refused by nft, not kept",
                            log_safe(name), log_safe(proto), log_safe(port), log_safe(username))
                return 'Firewall rule refused'
            # Refused without it too: another entry (any user's) or nft
            # itself, not this one. Refusing it refused every new entry of
            # every user until that was found by hand. Kept, loaded with
            # the others once nft takes them.
            LOG.error("nft refuses the firewall chains, with or without entry %s %s/%s of user %s",
                      log_safe(name), log_safe(proto), log_safe(port), log_safe(username))
            modif_config_user(username, {'fw_ports': ports})
    return None

def _fw_port_del(username, port, proto, name, fwtype, family, source_dip='', dest_ip=''):
    with _omr_config_lock():
        data = read_omr_config()
        if username not in data.get('users', [{}])[0]:
            return
        ports = data['users'][0][username].get('fw_ports', [])
        key = (name, str(port), proto, fwtype, family, source_dip, dest_ip)
        new_ports = [p for p in ports if _fw_port_key(p) != key and p.get('fwtype') in ('ACCEPT', 'DNAT')]
        if new_ports != ports:
            modif_config_user(username, {'fw_ports': new_ports})
            _nft_sync_ports()
            # unless another of its redirects still has that port
            if fwtype == 'DNAT' and any(_fw_port_key(p) == key for p in ports) and \
               not any(p.get('fwtype') == 'DNAT' and str(p.get('port')) == str(port) and p.get('proto') == proto
                       and p.get('family') == family for p in new_ports):
                udata = data['users'][0][username]
                _flush_conntrack_dnat(_fw_dnat_target(udata, family, source_dip, next(
                    (p.get('vpn', 'default') for p in ports if _fw_port_key(p) == key), 'default')),
                    family, proto, port)

# --- GRE-tunnel-per-public-IP SNAT (gre_snat chain) ---------------------

def _render_gre_snat(config_data):
    lines = []
    users = config_data.get('users', [{}])[0]
    for username, udata in users.items():
        for gre_intf, tunnel in udata.get('gre_tunnels', {}).items():
            public_ip, network, iface, local_ip = (tunnel.get(k) for k in ('public_ip', 'network', 'iface', 'local_ip'))
            if not (public_ip and network and iface and local_ip):
                continue  # entry predates the iface/network fields (below); nothing to render yet
            tag = _nft_comment(f'OMR GRE ip {public_ip} user {username}')
            lines.append(f'ip saddr {network} oifname "{iface}" snat ip to {public_ip} comment "{tag}"')
            lines.append(f'oifname "{gre_intf}" snat ip to {local_ip} comment "{tag}"')
    return lines

_GRE_IFACE_RE = re.compile(r'[A-Za-z0-9_.-]{1,15}')

def _render_gre_forward(config_data):
    """Forward chain rules of the GRE tunnels. The base forward chain only
    lets the tunnels out through NET_IFACE (and DNAT replies back in from
    it): a public address on another interface got its SNAT from gre_snat
    but every packet was rejected before reaching it."""
    lines = []
    users = config_data.get('users', [{}])[0]
    for username, udata in users.items():
        for gre_intf, tunnel in udata.get('gre_tunnels', {}).items():
            public_ip, iface = tunnel.get('public_ip'), tunnel.get('iface')
            if not (public_ip and iface and _GRE_IFACE_RE.fullmatch(iface) and _GRE_IFACE_RE.fullmatch(gre_intf)):
                continue
            tag = _nft_comment(f'OMR GRE ip {public_ip} user {username}')
            lines.append(f'iifname "{gre_intf}" oifname "{iface}" accept comment "{tag}"')
            lines.append(f'meta nfproto ipv4 iifname "{iface}" oifname "{gre_intf}" ct status dnat accept comment "{tag}"')
    return lines

def _nft_sync_gre_snat():
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        if not config_data:
            return False
        snat_ok = _nft_flush_chain('gre_snat', _render_gre_snat(config_data))
        # gre_forward is newer than the ruleset of an installed VPS: "add chain"
        # creates it there (and does nothing when it exists), nftables/omr.nft
        # jumps to it once the VPS is updated.
        script = f'add chain {NFT_FAMILY} {NFT_TABLE} gre_forward\n'
        script += f'flush chain {NFT_FAMILY} {NFT_TABLE} gre_forward\n'
        for line in _render_gre_forward(config_data):
            script += f'add rule {NFT_FAMILY} {NFT_TABLE} gre_forward {line}\n'
        return _nft_run(script) and snat_ok

# --- client-to-client policy (client2client chain) -----------------------

def _render_client2client(enabled):
    if not enabled:
        return []
    vpn_set = _nft_iface_set(NFT_VPN_IFACES)
    return [f'iifname {vpn_set} oifname {vpn_set} accept comment "OMR client2client"']

def _nft_sync_client2client():
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        enabled = bool(config_data.get('client2client', False)) if config_data else False
        return _nft_flush_chain('client2client', _render_client2client(enabled))

# --- VXLAN ports from the VPN only (vxlan_input chain) -------------------

# The kernel binds a VXLAN port on every address and takes a packet of its
# VNI from any source: reaching it from the internet (a port of the base
# 65000-65535 accept, or one a user opened in user_accept) put frames into
# that router's tunnel, or its L2 bridge. The tunnels run over the VPN, so
# what reaches these ports from elsewhere is dropped, in a chain of its own
# hooked before the base input chain: a drop there is final, whatever the
# base chain or user_accept accept after it.
NFT_VXLAN_INPUT_PRIORITY = -1

def _render_vxlan_input(config_data, reserved=()):
    """Pure: the vxlan_input rules dropping the VXLAN ports of every
    enabled user when they don't come from a VPN interface (lo and the
    client-wg* clients too, the base input chain accepts both first).
    *reserved* [(first, last)]: ports of the VPS's own services, never
    dropped: a VXLAN port stored on one (before /vxlan checked it) took
    that service from every router."""
    ports = set()
    for udata in (config_data.get('users') or [{}])[0].values():
        port = _vxlan_enabled_port(udata.get('vxlan')) if isinstance(udata, dict) else None
        if port is not None and not any(a <= port <= b for a, b in reserved):
            ports.add(port)
    if not ports:
        return []
    port_set = '{ ' + ', '.join(str(port) for port in sorted(ports)) + ' }'
    from_net = _nft_from_net(('lo',))
    return [f'{from_net} udp dport {port_set} drop comment "OMR VXLAN from the VPN only"']

def _wireguard_listen_ports():
    """[(port, port)] of the ListenPort of every WireGuard config: a kernel
    socket, with no process to see it by. AmneziaWG's too: with wg-awg0
    down, a /vxlan took its port and AmneziaWG could not come up again."""
    spans = []
    for conf in glob.glob('/etc/wireguard/*.conf') + glob.glob('/etc/amnezia/amneziawg/*.conf'):
        try:
            with open(conf) as f:
                for line in f:
                    key, sep, value = line.partition('=')
                    if sep and key.strip().lower() == 'listenport' and value.strip().isdigit():
                        spans.append((int(value.strip()),) * 2)
        except OSError:
            continue
    return spans

def _tunnel_udp_config_ports():
    """[(port, port)] the UDP instances of OpenVPN (tun1, bonding*: UDP
    unless 'proto tcp*', on 'port'/'lport' or 1194, OpenVPN's defaults; a
    client config, with 'client' or 'remote', listens on none) and MLVPN
    (its 'bindport's) are configured on."""
    spans = []
    for conf in glob.glob('/etc/openvpn/*.conf') + glob.glob('/etc/mlvpn/*.conf'):
        openvpn = conf.startswith('/etc/openvpn/')
        udp, client, ports = True, False, []   # MLVPN is UDP only
        try:
            with open(conf) as f:
                for line in f:
                    words = line.replace('=', ' ').split()
                    if not words:
                        continue
                    if openvpn and words[0] in ('client', 'remote'):
                        client = True
                    elif len(words) < 2:
                        continue
                    elif openvpn and words[0] == 'proto':
                        udp = words[1].startswith('udp')
                    elif words[0] in ('port', 'lport', 'bindport') and words[1].isdigit():
                        ports.append((int(words[1]),) * 2)
        except OSError:
            continue
        if openvpn and not ports:
            ports = [(1194, 1194)]
        if udp and not client:
            spans += ports
    return spans

def _vxlan_service_ports(config_data, listening=None):
    """[(first, last)] of the UDP ports of the VPS's own services a VXLAN
    port must not take: what a process listens on (*listening*, the
    kernel's VXLAN sockets have none), what the proxies, MQVPN,
    shadowsocks-libev, glorytun-udp, OpenVPN's and MLVPN's UDP instances
    and WireGuard (a kernel socket too) are configured on, running or not, and the glorytun 650NN of every
    userid, given or not. Only what listened at the time was: WireGuard,
    a daemon not started yet, or a userid given later lost their port."""
    if listening is None:
        listening = _listening_ports('udp', skip_kernel=True)
    spans = listening + _configured_server_ports('udp') + _wireguard_listen_ports() + _tunnel_udp_config_ports()
    spans += [(port, port) for port in _ss_configured_ports((config_data.get('users') or [{}])[0])]
    for conf in glob.glob('/etc/glorytun-udp/tun*'):
        if not conf.endswith('.key'):
            spans += [(port, port) for port in _tunnel_file_ports(conf)]
    glorytun_base = TUNNEL_DEFAULT_PORT_BASES[0]
    spans.append((glorytun_base, glorytun_base + GLORYTUN_USERID_MAX))
    return spans

def _nft_sync_vxlan_input():
    listening = _listening_ports('udp', skip_kernel=True)   # sockets, outside the lock when not held yet
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        if not config_data:
            return False
        reserved = _vxlan_service_ports(config_data, listening)
        # Not in the base ruleset: "add chain" creates it (and does nothing
        # when it exists), and it goes with the `flush ruleset` of every
        # ruleset load, before nftables.service restarts us.
        script = (f'add chain {NFT_FAMILY} {NFT_TABLE} vxlan_input'
                  f' {{ type filter hook input priority {NFT_VXLAN_INPUT_PRIORITY}; policy accept; }}\n')
        script += f'flush chain {NFT_FAMILY} {NFT_TABLE} vxlan_input\n'
        for line in _render_vxlan_input(config_data, reserved):
            script += f'add rule {NFT_FAMILY} {NFT_TABLE} vxlan_input {line}\n'
        return _nft_run(script)

def _sync_openvpn_client2client(enabled):
    """Reapply the persisted client2client choice to OpenVPN's own
    `client-to-client` directive in tun0.conf.

    Needed for the same reason _nft_sync_client2client() exists: the sibling
    openmptcprouter-vps repo's debian9-x86_64.sh unconditionally regenerates
    /etc/openvpn/tun0.conf from its shipped template on every VPS install
    *and* update run, which silently drops any 'client-to-client' line this
    added previously. omr-admin-config.json's `client2client` flag is the
    only durable copy of that choice, so this re-derives the file from it --
    called both right after the /client2client endpoint flips the flag, and
    from _nft_resync_all() at every omr-admin startup (which the update path
    already triggers right after it rewrites tun0.conf, so this is enough to
    survive an update with no changes needed on the VPS-script side).
    Idempotent: only rewrites/restarts openvpn@tun0 if the line's presence
    doesn't already match `enabled`.
    """
    path = '/etc/openvpn/tun0.conf'
    if not os.path.isfile(path):
        return False
    with _omr_config_lock(exclusive=True):   # tun0.conf, see /lan
        return _sync_openvpn_client2client_locked(path, enabled)

def _sync_openvpn_client2client_locked(path, enabled):
    initial_md5 = hashlib.md5(file_as_bytes(path)).hexdigest()
    n = io.StringIO()
    with open(path, 'r') as f:
        for line in f:
            if 'client-to-client' not in line:
                n.write(line)
        if enabled:
            n.write('client-to-client' + "\n")
    _atomic_write_text(path, n.getvalue())
    final_md5 = hashlib.md5(file_as_bytes(path)).hexdigest()
    if initial_md5 != final_md5:
        _restart_service("openvpn@tun0")
        return True
    return False

# --- destination DSCP classification (dscp_mark chain + native nft sets) -

def _nft_dscp_set_name(dscp, family):
    return f'omr_dscp_classify_{dscp}_{family}'

def _nft_ensure_dscp_sets():
    """Declare the sets that replace the old per-class/family ipsets --
    `add` (unlike `create`) is idempotent, a no-op if the set already
    exists with the same spec, so this is safe to call on every sync."""
    script = ''
    for dscp in DSCP_CLASSIFY_CLASSES:
        script += f'add set {NFT_FAMILY} {NFT_TABLE} {_nft_dscp_set_name(dscp, 4)} {{ type ipv4_addr; flags interval; }}\n'
        script += f'add set {NFT_FAMILY} {NFT_TABLE} {_nft_dscp_set_name(dscp, 6)} {{ type ipv6_addr; flags interval; }}\n'
    return _nft_run(script)

def _nft_refresh_dscp_sets(sets):
    """Atomically replace the contents of the sets of *sets* ({(dscp,
    family): cidrs}): flush+add-element of every set in one transaction,
    so no set is ever empty/partial, and one set nft refused no longer
    left the sets before it new and the ones after it old (while the
    config kept the old list)."""
    script = ''
    for (dscp, family), cidrs in sets.items():
        name = _nft_dscp_set_name(dscp, family)
        script += f'flush set {NFT_FAMILY} {NFT_TABLE} {name}\n'
        if cidrs:
            script += f'add element {NFT_FAMILY} {NFT_TABLE} {name} {{ {", ".join(cidrs)} }}\n'
    return _nft_run(script)

def _render_dscp_mark():
    lines = []
    for dscp in DSCP_CLASSIFY_CLASSES:
        tag = _nft_comment(f'OMR DSCP classify {dscp}')
        lines.append(f'ip daddr @{_nft_dscp_set_name(dscp, 4)} ip dscp set {dscp} comment "{tag}"')
        lines.append(f'ip6 daddr @{_nft_dscp_set_name(dscp, 6)} ip6 dscp set {dscp} comment "{tag}"')
    return lines

def _nft_sync_dscp_mark():
    return _nft_flush_chain('dscp_mark', _render_dscp_mark())

def _dscp_classify_by_class(entries):
    """`entries` (a persisted list of {'dscp':.., 'cidr':..} dicts, the same
    shape as the /dscp_classify request) -> {dscp: {4: [cidr,...], 6: [...]}}
    Silently skips anything that doesn't validate -- the live endpoint is
    the strict-validation gate; this only ever replays that endpoint's own
    already-validated input back from omr-admin-config.json."""
    by_class = {dscp: {4: [], 6: []} for dscp in DSCP_CLASSIFY_CLASSES}
    for entry in entries:
        dscp = entry.get('dscp')
        cidr = entry.get('cidr')
        if dscp not in DSCP_CLASSIFY_CLASSES:
            continue
        net = _ip_network(cidr)
        if net is None:
            continue
        by_class[dscp][net.version].append(str(net))
    return by_class

def _nft_apply_dscp_classify(by_class):
    """True if nft took every set. The networks of a set are merged first:
    an interval set refuses overlapping elements (10.0.0.0/8 and
    10.1.0.0/16, or one network twice), and the whole update of that set
    with them."""
    ok = bool(_nft_ensure_dscp_sets())
    sets = {(dscp, family): [str(net) for net in ipaddress.collapse_addresses(
                ipaddress.ip_network(cidr) for cidr in by_class[dscp][family])]
            for dscp in DSCP_CLASSIFY_CLASSES for family in (4, 6)}
    ok = bool(_nft_refresh_dscp_sets(sets)) and ok
    return bool(_nft_sync_dscp_mark()) and ok

def _nft_resync_dscp_classify():
    """Reapply the router's last-pushed destination->DSCP classification.

    Unlike user_accept/user_dnat/gre_snat/client2client/sipalg, this state's
    source of truth is the router (openmptcprouter-feeds' omr-dscp
    post-tracking hook), not omr-admin's own API -- the /dscp_classify
    endpoint below just persists the router's last push into
    omr-admin-config.json so this can replay it. Without this, an nftables
    restart (e.g. the VPS update path -- see debian9-x86_64.sh) empties
    these sets and they'd stay empty until the router's classification
    content next *changes*: its resync is a periodic, content-diffed push
    that has no way to notice the VPS lost state with nothing on the router
    side having changed.
    """
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        entries = config_data.get('dscp_classify', []) if config_data else []
        _nft_apply_dscp_classify(_dscp_classify_by_class(entries))

# --- SIP ALG (ct_helpers chain) ------------------------------------------
#
# Modern kernels require an explicit `ct helper` object + a rule assigning
# it, rather than the old global auto-attach flag Shorewall's
# DONT_LOAD/AUTOHELPERS toggled (netfilter's automatic-helper-assignment
# was disabled by default years ago regardless of iptables/nftables).
# The base ruleset jumps ct_helpers from chains at priority filter: `ct
# helper set` needs the connection conntrack (-200) creates, so at priority
# raw it did nothing (openmptcprouter#4365).
def _nft_load_sip_module():
    # The installer blacklists nf_conntrack_sip (SIP ALG off by default), and
    # a blacklist entry also stops the kernel's alias autoload when the ct
    # helper object is created -- so the `add ct helper` lines fail with
    # ENOENT unless the module is loaded explicitly first (an explicit
    # modprobe ignores blacklists). See openmptcprouter#4361.
    # modprobe needs CAP_SYS_MODULE in omr-admin.service's
    # CapabilityBoundingSet: without it, it fails with EPERM and the only
    # trace left would be that misleading nft ENOENT, so log it here.
    result = subprocess.run(['modprobe', 'nf_conntrack_sip'], capture_output=True, check=False)
    if result.returncode != 0:
        LOG.warning("SIP ALG not applied, can't load nf_conntrack_sip: %s",
                    result.stderr.decode(errors='replace').strip())
        return False
    # nf_nat_sip, the NAT half: the ct helper object only autoloads the
    # conntrack half, and without it nothing rewrites the SDP addresses of a
    # DNATed call. The helper still tracks the call without it, so go on.
    result = subprocess.run(['modprobe', 'nf_nat_sip'], capture_output=True, check=False)
    if result.returncode != 0:
        LOG.warning("SIP ALG without NAT, can't load nf_nat_sip: %s",
                    result.stderr.decode(errors='replace').strip())
    return True

def _nft_ensure_ct_helpers():
    script = (f'add ct helper {NFT_FAMILY} {NFT_TABLE} sip_udp {{ type "sip" protocol udp; }}\n'
              f'add ct helper {NFT_FAMILY} {NFT_TABLE} sip_tcp {{ type "sip" protocol tcp; }}\n')
    return _nft_run(script)

def _render_ct_helpers(enabled):
    if not enabled:
        return []
    return ['udp dport 5060 ct helper set "sip_udp" comment "OMR sipalg"',
            'tcp dport 5060 ct helper set "sip_tcp" comment "OMR sipalg"']

def _nft_sync_sipalg(enabled):
    if not enabled:
        # Don't touch the helper objects on disable: with the module absent
        # (the shipped default) the modprobe and `add ct helper` can only fail, and
        # the router re-POSTs /sipalg on every sync cycle -- that was the
        # recurring "Could not process rule" journal spam of issue 4361.
        return _nft_flush_chain('ct_helpers', [])
    # A re-add of an already-existing helper object may EEXIST-fail depending
    # on kernel; ignore it -- the flush below referencing the helpers by name
    # is the real success signal either way.
    if not _nft_load_sip_module():
        return False  # the helper objects and the rules could only fail too
    _nft_ensure_ct_helpers()
    return _nft_flush_chain('ct_helpers', _render_ct_helpers(True))

def _nft_resync_all():
    """Rebuild every dynamic chain (plus OpenVPN's client-to-client
    directive and the router-pushed DSCP classify sets) from persisted
    state. Needed because nft itself has no persistence across a ruleset
    reload/reboot -- only omr-admin-config.json does -- mirrors
    add_gre_tunnels() already running at import time for the same reason.
    Also covers /etc/openvpn/tun0.conf getting regenerated from its shipped
    template on every VPS update (see _sync_openvpn_client2client()).
    Called once at process startup."""
    if _nft_base_table_exists():
        _nft_sync_ports()
        _nft_sync_gre_snat()
        _nft_sync_client2client()
        _nft_sync_vxlan_input()
        _nft_resync_dscp_classify()
        # sipalg defaults to *off*: the router's own default is off (uci
        # openmptcprouter.settings.sipalg unset) and the installer blacklists
        # nf_conntrack_sip, so defaulting to on just made every fresh install
        # log ct-helper failures at startup (issue 4361).
        # Read with the lock held, as the syncs above: read before them, a
        # /sipalg meanwhile was undone, the config saying otherwise.
        with _omr_config_lock(exclusive=True):
            config_data = read_omr_config()
            _nft_sync_sipalg(bool(config_data.get('sipalg', False)) if config_data else False)
    else:
        # Install/update path: our deb (re)starts this service before the new
        # base ruleset is loaded, so there's nothing to repopulate yet -- see
        # _nft_base_table_exists(). nftables.service's omr-admin-resync
        # drop-in restarts us once it is up, and that pass does the work;
        # attempting it here would only be a few dozen ENOENT journal lines.
        LOG.info("base nftables table %s %s not loaded yet, skipping firewall resync "
                 "(it runs again when nftables.service restarts this service)",
                 NFT_FAMILY, NFT_TABLE)
    # Unrelated to nftables state (a plain config file), so always resync.
    with _omr_config_lock(exclusive=True):
        config_data = read_omr_config()
        _sync_openvpn_client2client(bool(config_data.get('client2client', False)) if config_data else False)

def _fw_service_port_del(port, proto, name):
    """Close the old port of a server-wide service (mqvpn, openvpn...) in
    both families, whoever opened it: the installer opened it as the main
    router, the last change as whoever made it."""
    users = (read_omr_config().get('users') or [{}])[0]
    for username, udata in users.items():
        if any(entry.get('name') == name and str(entry.get('port')) == str(port) and entry.get('proto') == proto
               for entry in udata.get('fw_ports') or []):
            shorewall_del_port(username, str(port), proto, name)
            shorewall6_del_port(username, str(port), proto, name)

def _fw_open_service_port(user, port, name, opens):
    """Open *port* of a service for each (proto, family) of *opens*. The
    first refusal ('Port not opened: ...'), None once open in all: its old
    port was closed whatever the answer, the service unreachable from then
    on while the route answered done. What is open already, by whoever,
    is left as it is: called at every call of the route, not only when its
    config changed, so a refused port is tried again (the next call found
    the config unchanged and answered done, the port never opened)."""
    users = (read_omr_config().get('users') or [{}])[0]
    for proto, family in opens:
        if any(_fw_port_key(entry) == (name, str(port), proto, 'ACCEPT', family, '', '')
               for udata in users.values() for entry in udata.get('fw_ports') or []):
            continue
        error = (shorewall_add_port if family == 4 else shorewall6_add_port)(user, str(port), proto, name)
        if error:
            return 'Port not opened: ' + error
    return None

def shorewall_add_port(user, port, proto, name, fwtype='ACCEPT', source_dip='', dest_ip='', vpn='default', gencomment=''):
    return _fw_port_add(user.username, str(port), proto, name, fwtype, 4, source_dip, dest_ip, vpn, gencomment)

def shorewall_del_port(username, port, proto, name, fwtype='ACCEPT', source_dip='', dest_ip='', gencomment=''):
    _fw_port_del(username, str(port), proto, name, fwtype, 4, source_dip, dest_ip)

def shorewall6_add_port(user, port, proto, name, fwtype='ACCEPT', source_dip='', dest_ip='', vpn='default', gencomment=''):
    return _fw_port_add(user.username, str(port), proto, name, fwtype, 6, source_dip, dest_ip, vpn, gencomment)

def shorewall6_del_port(username, port, proto, name, fwtype='ACCEPT', source_dip='', dest_ip='', gencomment=''):
    _fw_port_del(username, str(port), proto, name, fwtype, 6, source_dip, dest_ip)

def set_lastchange(sync=0):
    def mutate(data):
        if not data:
            raise ValueError('Config file not readable')
        data["lastchange"] = time.time() + sync

    try:
        _mutate_omr_config(mutate)
    except (OSError, ValueError):
        return {'error': 'Config file not readable', 'route': 'lastchange'}
    return None


# The passwords of the omr-admin-config.json template, which the installer
# replaces: a user still having one logs in with what anyone can read in
# the repository, so it can't log in at all.
TEMPLATE_PASSWORDS = ('MySecretKey', 'AdminMySecretKey')

def _has_template_password(user_password):
    return user_password in TEMPLATE_PASSWORDS

USER_PASSWORD_MIN_LEN = 8

def _user_password_error(user_password):
    """Why a password can't be given to a user, None if it can. An empty
    one logged in with an empty password (`user:` in /login_basic), and a
    template one can never log in."""
    if not isinstance(user_password, str) or len(user_password) < USER_PASSWORD_MIN_LEN:
        return 'Password too short, {} characters at least'.format(USER_PASSWORD_MIN_LEN)
    if _has_template_password(user_password):
        return 'Template password'
    return None

def warn_template_passwords(config_data):
    """At startup: name the users that can't log in for having the template's
    password, so that the reason shows in the journal."""
    for username, udata in ((config_data.get('users') or [{}])[0]).items():
        if isinstance(udata, dict) and _has_template_password(udata.get('user_password')):
            LOG.warning("user %s still has the password of the config template and can't log in:"
                        " set its user_password in %s (the installer does it)", log_safe(username), OMR_CONFIG_FILE)

omr_config_data = load_startup_config()
if 'debug' in omr_config_data and omr_config_data['debug']:
    LOG.setLevel(logging.DEBUG)
warn_template_passwords(omr_config_data)

fake_users_db = omr_config_data['users'][0]

# Generate a random secret key
if 'secret_key' in omr_config_data:
    SECRET_KEY = omr_config_data['secret_key']
else:
    SECRET_KEY = uuid.uuid4().hex
    set_global_param('secret_key',SECRET_KEY)

softethervpnPassword = {}
if 'softethervpn_admin_password' in omr_config_data:
    softethervpnPassword = { "X-VPNADMIN-PASSWORD": omr_config_data['softethervpn_admin_password'] }


def verify_password(plain_password, user_password):
    # As bytes: compare_digest() raises TypeError on a str that isn't ASCII.
    if secrets.compare_digest(plain_password.encode('utf-8', 'surrogatepass'),
                              user_password.encode('utf-8', 'surrogatepass')):
        LOG.debug("password true")
        return True
    return False

def get_password_hash(password):
    return password

def get_user(db, username: str):
    if username in db:
        user_dict = db[username]
        return UserInDB(**user_dict)
    return None

def authenticate_user(fake_db, username: str, password: str):
    user = get_user(fake_db, username)
    if not user:
        LOG.debug("user doesn't exist")
        return False
    if _has_template_password(user.user_password):
        LOG.debug("template password")
        return False
    if not user.user_password:
        # an empty stored password matched an empty one
        LOG.debug("empty password")
        return False
    if not verify_password(password, user.user_password):
        LOG.debug("wrong password")
        return False
    return user

# One fixed line per rejected credential pair, for fail2ban's "omradmin" jail
# to count (failregex lives in fail2ban-filter-omradmin.conf, openmptcprouter-vps
# repo -- keep the marker text and the two accepted log prefixes in step with
# it). Nothing user-supplied goes into the line on purpose: a username echoed
# here could carry a newline and forge a second line matching the failregex
# with an <HOST> of the attacker's choosing, which would turn this jail into a
# way to have any address banned.
#
# Only a genuine guess is logged, i.e. one where both halves of the pair were
# actually filled in. A router polls POST /token with an empty password for as
# long as it has no VPS key (freshly flashed, or mid-wizard) and must not ban
# itself out of the API it is being configured from; a browser opening /docs
# gets the Basic challenge before it can prompt, and must not ban the operator.
def log_auth_failure(request):
    client = None
    try:
        if request is not None and request.client is not None:
            client = request.client.host
    except Exception:  # pragma: no cover - never break a request over logging
        client = None
    if client:
        LOG.warning("omr-admin: authentication failure from %s", client)

def _no_userid_error(route):
    """A non-admin user always has a userid (/add_user gives one, the
    installer's user is 0): one without, from a hand-edited config, used to
    be taken for userid 0 and so read the main router's config and keys and
    write its tunnel files. The admin user has none, and still acts as the
    main router, as a router logged in with it always has."""
    return {'result': 'error', 'reason': 'User has no userid', 'route': route}

def _is_server_admin(user):
    """True for who may change what every user of the VPS shares (the
    shadowsocks, xray, mqvpn, OpenVPN... server settings, MPTCP and the
    kernel, the bulk redirect, an update): the administrator, and the main
    router, userid 0, which the installer creates without admin rights and
    which owns the VPS on a single-user install. Any other router changing
    them changed (and restarted) them for every user."""
    return user.permissions == 'admin' or _is_primary_userid(user.userid)

def _server_wide_refusal(route):
    return {'result': 'permission',
            'reason': 'Server-wide setting, only the administrator or the main router can change it',
            'route': route}

def _target_user(current_user, username, route):
    """(the user a request is about, None), or (None, the answer refusing
    it): *username* when the administrator gives one, the caller without.
    What the caller may do is checked on *current_user* (a ro router's ports
    are the administrator's to open), what the user may have on this one (its
    ports against the other users', its userid)."""
    if username is None or username == current_user.username:
        return current_user, None
    if current_user.permissions != 'admin':
        # Not ignored: the caller's own ports changed instead, answered done
        return None, {'result': 'permission', 'reason': 'Need admin user', 'route': route}
    udata = (read_omr_config().get('users') or [{}])[0].get(username)
    if not isinstance(udata, dict):
        return None, {'result': 'error', 'reason': 'User doesnt exist', 'route': route}
    return User(**{**udata, 'username': username}), None

def inactive_user_exception():
    return HTTPException(status_code=400, detail="Inactive user")

class Token(BaseModel):
    access_token: str = None
    token_type: str = None


class TokenData(BaseModel):
    username: str = None

class User(BaseModel):
    username: str
    vpn: str = None
    vpn_port: int = None
    vpn_client_ip: str = None
    permissions: str = 'rw'
    shadowsocks_port: int = None
    disabled: bool = False
    userid: int = None


class UserInDB(User):
    user_password: str

# Add support for auth before seeing doc
DOCS_COOKIE_MAX_AGE = 1800

def _cookie_auth_allowed(request):
    """True if the /login_basic cookie may authenticate *request*. A browser
    sends it with any request to the VPS, a link or a form on another site
    included: GET /update or a POST of the admin's would have been made for
    whoever lured the admin there. The docs pages themselves only read, and
    their "Try it out" requests are made from the page, same origin."""
    if request.url.path in ('/docs', '/openapi.json'):
        return True
    site = request.headers.get('sec-fetch-site')
    if site is not None:
        return site == 'same-origin'
    # A browser too old for Fetch Metadata: the page the request comes from.
    referer = urllib.parse.urlsplit(request.headers.get('referer', ''))
    return bool(referer.netloc) and referer.netloc == request.headers.get('host')

def _docs_token_usable(request, payload):
    """True if the token of the /login_basic cookie (*payload*) may
    authenticate *request*. A cookie is not kept to the port that set it:
    the browser sends it to every HTTPS port of the VPS, a port redirected
    to another user's router included, which could then use it as the
    admin. Only as that cookie, then, and from the address it was given to:
    the router has the token, not the admin's address."""
    header_scheme, _ = get_authorization_scheme_param(request.headers.get("Authorization"))
    if header_scheme.lower() == "bearer":
        return False
    return bool(request.client) and payload.get("ip") == request.client.host

class OAuth2PasswordBearerCookie(OAuth2):
    def __init__(
            self,
            tokenUrl: str,
            scheme_name: str = None,
            scopes: dict = None,
            auto_error: bool = True,
    ):
        if not scopes:
            scopes = {}
        flows = OAuthFlowsModel(password={"tokenUrl": tokenUrl, "scopes": scopes})
        super().__init__(flows=flows, scheme_name=scheme_name, auto_error=auto_error)

    async def __call__(self, request: Request) -> Optional[str]:
        header_authorization: str = request.headers.get("Authorization")
        cookie_authorization: str = request.cookies.get("Authorization")

        header_scheme, header_param = get_authorization_scheme_param(
            header_authorization
        )
        cookie_scheme, cookie_param = get_authorization_scheme_param(
            cookie_authorization
        )

        if header_scheme.lower() == "bearer":
            authorization = True
            scheme = header_scheme
            param = header_param

        elif cookie_scheme.lower() == "bearer" and _cookie_auth_allowed(request):
            authorization = True
            scheme = cookie_scheme
            param = cookie_param

        else:
            authorization = False
            scheme, param = '', None

        if not authorization or scheme.lower() != "bearer":
            if self.auto_error:
                raise HTTPException(
                    status_code=HTTP_403_FORBIDDEN, detail="Not authenticated"
                )
            else:
                return None
        return param

class BasicAuth(SecurityBase):
    def __init__(self, scheme_name: str = None, auto_error: bool = True):
        self.scheme_name = scheme_name or self.__class__.__name__
        self.model = SecurityBaseModel(type="http")
        self.auto_error = auto_error

    async def __call__(self, request: Request) -> Optional[str]:
        authorization: str = request.headers.get("Authorization")
        scheme, param = get_authorization_scheme_param(authorization)
        if not authorization or scheme.lower() != "basic":
            if self.auto_error:
                raise HTTPException(
                    status_code=HTTP_403_FORBIDDEN, detail="Not authenticated"
                )
            else:
                raise HTTPException(
                    status_code=401,
                    detail="Not authenticated",
                    headers={"WWW-Authenticate": "Basic"},
                )
        return param

basic_auth = BasicAuth(auto_error=False)


oauth2_scheme = OAuth2PasswordBearerCookie(tokenUrl="/token")
# The same token, for a route that only records it (get_current_user has
# already refused a request without one)
oauth2_scheme_optional = OAuth2PasswordBearerCookie(tokenUrl="/token", auto_error=False)

_MPTCP_BPF_SCHED_PREFIX = 'mptcp_'

def _available_mptcp_bpf_schedulers(bpf_dir='/usr/share/bpf/scheduler'):
    """Map each BPF scheduler .o file's basename to the scheduler name the
    kernel actually registers it under.

    The .o files in bpf_dir are named 'mptcp_<name>.o' (e.g. 'mptcp_bpf_red.o')
    so they're recognizable at a glance in that directory, but the
    struct_ops '.name' field baked into the compiled object -- the name
    'net.mptcp.scheduler' actually looks up -- is just '<name>' (e.g.
    'bpf_red'), without the 'mptcp_' prefix. Returns {filename-stem:
    canonical-name}, e.g. {'mptcp_bpf_red': 'bpf_red'}.
    """
    available = {}
    try:
        fnames = os.listdir(bpf_dir)
    except OSError:
        return available
    for fname in fnames:
        if not fname.endswith('.o'):
            continue
        stem = fname[:-2]
        canonical = stem[len(_MPTCP_BPF_SCHED_PREFIX):] if stem.startswith(_MPTCP_BPF_SCHED_PREFIX) else stem
        available[stem] = canonical
    return available


def normalize_mptcp_scheduler(scheduler, bpf_dir='/usr/share/bpf/scheduler'):
    """Correct a scheduler name given as a BPF .o filename stem (e.g.
    'mptcp_bpf_red', as a naive file listing would show it) to the name the
    kernel actually registers it under (e.g. 'bpf_red'), so a stale or
    mistaken 'mptcp_'-prefixed value self-heals instead of permanently
    failing 'sysctl -w net.mptcp.scheduler=...' with ENOENT. Non-BPF
    scheduler names (bbr, default, ...) and already-correct BPF scheduler
    names pass through unchanged.
    """
    if not scheduler:
        return scheduler
    canonical = _available_mptcp_bpf_schedulers(bpf_dir).get(scheduler)
    if canonical and canonical != scheduler:
        LOG.warning("Normalizing MPTCP scheduler '%s' to '%s' (BPF object filename vs. "
                    "registered struct_ops name)", log_safe(scheduler), canonical)
        return canonical
    return scheduler



# Mainline MPTCP registers exactly two path managers -- 'kernel' (the in-kernel
# netlink PM, the one that actually creates the extra subflows) and
# 'userspace' -- and net.mptcp.path_manager rejects any other name with ENOENT.
# The router's uci network.globals.mptcp_path_manager still carries the
# out-of-tree v0.95 vocabulary (default/fullmesh/ndiffports/binder/netlink), so
# a router that has always sent 'fullmesh' leaves a
# 'net.mptcp.path_manager=fullmesh' line in 90-shadowsocks.conf that fails at
# every boot ("Couldn't write 'fullmesh' ... ignoring: No such file or
# directory") while the live value silently stays 'kernel'. Every v0 path
# manager is an in-kernel one, so they all map onto 'kernel' here.
_MPTCP_V0_PATH_MANAGERS = ('default', 'fullmesh', 'ndiffports', 'binder', 'netlink')
_MPTCP_AVAILABLE_PM_PROC = '/proc/sys/net/mptcp/available_path_managers'

def _available_mptcp_path_managers(proc_path=_MPTCP_AVAILABLE_PM_PROC):
    """Path manager names the running kernel accepts, [] when it advertises
    no list (a v0 kernel, or a v1 kernel predating the path_manager sysctl)."""
    return read_proc(proc_path).split()


def normalize_mptcp_path_manager(path_manager, proc_path=_MPTCP_AVAILABLE_PM_PROC):
    """Map an out-of-tree path manager name onto the mainline path manager
    that implements it, so 'sysctl -w net.mptcp.path_manager=...' doesn't fail
    with ENOENT. A name the kernel does advertise passes through unchanged, and
    so does every name on a kernel that advertises no list at all -- notably
    the v0 net.mptcp.mptcp_path_manager sysctl, where 'fullmesh' is valid.
    """
    if not path_manager:
        return path_manager
    available = _available_mptcp_path_managers(proc_path)
    if not available or path_manager in available:
        return path_manager
    if path_manager in _MPTCP_V0_PATH_MANAGERS and 'kernel' in available:
        LOG.warning("Normalizing MPTCP path manager '%s' to 'kernel' (out-of-tree name, "
                    "this kernel registers only: %s)", log_safe(path_manager), ' '.join(available))
        return 'kernel'
    LOG.warning("MPTCP path manager '%s' is not registered by this kernel (available: %s), "
                "keeping it as-is", log_safe(path_manager), ' '.join(available))
    return path_manager


def normalize_persisted_mptcp_path_manager(sysctl_conf='/etc/sysctl.d/90-shadowsocks.conf'):
    """Repair a net.mptcp.path_manager line an earlier /mptcp call persisted
    with an out-of-tree name. sysctl.d is applied at boot, long before this
    service starts, so such a line just fails there at every boot and nothing
    ever rewrites it -- do it once at startup, and apply the corrected value
    now instead of waiting for the router's next /mptcp push.
    """
    if not os.path.isfile(sysctl_conf) or not os.path.exists('/proc/sys/net/mptcp/path_manager'):
        return
    key = 'net.mptcp.path_manager'
    try:
        with open(sysctl_conf, 'r') as f:
            conf_lines = f.readlines()
    except OSError as e:
        LOG.warning('Failed to read ' + sysctl_conf + ': ' + str(e))
        return
    for line in conf_lines:
        line = line.strip()
        if not line.startswith(key + '='):
            continue
        value = line.partition('=')[2].strip()
        normalized = normalize_mptcp_path_manager(value)
        if normalized != value:
            _rewrite_sysctl_conf_line(sysctl_conf, key, normalized)
            subprocess.run(['sysctl', '-qw', key + '=' + normalized], check=False)
            LOG.info('Fixed persisted MPTCP path manager in %s: %s -> %s',
                     sysctl_conf, value, normalized)
        break

# A kernel built without MPTCP BPF scheduler support has neither the
# struct_ops type nor the kfuncs the shipped objects reference in its BTF.
# Every .o then fails the same way, for a reason that's a property of the
# kernel and not of the file -- so report it once for the set instead of a
# multi-line libbpf warning per object per worker at every startup.
_MPTCP_BPF_UNSUPPORTED_MARKERS = ('is not found in kernel BTF',
                                  'not found in kernel or module BTFs')

def _mptcp_bpf_kernel_unsupported(stderr):
    return any(marker in stderr for marker in _MPTCP_BPF_UNSUPPORTED_MARKERS)

def load_mptcp_bpf_schedulers():
    bpf_dir = '/usr/share/bpf/scheduler'
    bpf_pin_dir = '/sys/fs/bpf/mptcp'
    if not os.path.isdir(bpf_dir):
        return
    os.makedirs(bpf_pin_dir, exist_ok=True)
    loaded = False
    unsupported = []
    for fname in os.listdir(bpf_dir):
        if not fname.endswith('.o'):
            continue
        obj_path = os.path.join(bpf_dir, fname)
        try:
            result = subprocess.run(
                ['bpftool', 'struct_ops', 'register', obj_path, bpf_pin_dir],
                capture_output=True, text=True
            )
            stderr = str(result.stderr or '').strip()
            if result.returncode == 0:
                LOG.info('Loaded MPTCP BPF scheduler: ' + fname)
                loaded = True
            elif 'File exists' in stderr:
                LOG.debug('MPTCP BPF scheduler already registered: ' + fname)
                loaded = True
            elif _mptcp_bpf_kernel_unsupported(stderr):
                unsupported.append(fname)
                LOG.debug('MPTCP BPF scheduler %s unsupported by this kernel: %s', fname, stderr)
            else:
                LOG.warning('Failed to load MPTCP BPF scheduler %s: %s',
                            fname, '; '.join(l.strip() for l in stderr.splitlines() if l.strip()))
        except Exception as e:
            LOG.warning('Error loading MPTCP BPF scheduler ' + fname + ': ' + str(e))
    if unsupported:
        LOG.info('Kernel has no MPTCP BPF scheduler support, skipped %d shipped scheduler(s): %s',
                 len(unsupported), ', '.join(sorted(unsupported)))
    if loaded:
        # sysctl.d is applied before this service starts, so BPF schedulers aren't loaded yet at
        # that point — re-apply the configured scheduler now that BPF programs are registered.
        sysctl_conf = '/etc/sysctl.d/90-shadowsocks.conf'
        if os.path.isfile(sysctl_conf):
            with open(sysctl_conf, 'r') as f:
                conf_lines = f.readlines()
            for line in conf_lines:
                line = line.strip()
                if line.startswith('net.mptcp.mptcp_scheduler=') or line.startswith('net.mptcp.scheduler='):
                    key, _, value = line.partition('=')
                    normalized = normalize_mptcp_scheduler(value, bpf_dir)
                    line = key + '=' + normalized
                    proc_path = '/proc/sys/' + key.replace('.', '/')
                    if os.path.exists(proc_path):
                        # Retry briefly: the BPF struct_ops may not be visible to the
                        # MPTCP scheduler lookup immediately after bpftool register.
                        for attempt in range(5):
                            result = subprocess.run(['sysctl', '-qw', line], check=False, capture_output=True, text=True)
                            if result.returncode == 0:
                                LOG.info('Re-applied scheduler after BPF load: ' + line)
                                if normalized != value:
                                    _rewrite_sysctl_conf_line(sysctl_conf, key, normalized)
                                break
                            time.sleep(0.1 * (2 ** attempt))
                        else:
                            LOG.warning('Failed to re-apply scheduler after BPF load: ' + line + ' — ' + result.stderr.strip())
                    break


def _rewrite_sysctl_conf_line(sysctl_conf, key, value):
    """Persist a corrected 'key=value' line into sysctl_conf so future
    boots (sysctl.d is applied long before this service starts) and restarts
    don't need to re-normalize it."""
    try:
        with open(sysctl_conf, 'r') as f:
            lines = f.readlines()
        _atomic_write_text(sysctl_conf, ''.join(
            key + '=' + value + "\n" if line.strip().startswith(key + '=') else line
            for line in lines))
    except Exception as e:
        LOG.warning('Failed to persist normalized ' + key + ' into ' + sysctl_conf + ': ' + str(e))


@contextlib.asynccontextmanager
async def _lifespan(app):
    # Each on its own: one that raised (bpffs not mountable, a proxy config
    # it can't parse) stopped the worker's start, and systemd restarted it
    # into the same failure. The API is how what broke it gets fixed.
    for step in (_startup_sync, load_mptcp_bpf_schedulers, normalize_persisted_mptcp_path_manager, sync_ss_go_users,
                 resume_proxy_restarts, proxy_isolate_reverse_tunnels, _tighten_tunnel_keys,
                 _tighten_router_backups, mqvpn_reorder_enabled_bool, mqvpn_auto_fixed_ips,
                 mqvpn_routed_resync):
        try:
            step()
        except Exception:
            LOG.exception("startup step %s failed", getattr(step, "__name__", step))
    # Optional omr_metrics module: start the background auto-learning loop
    # (no-op unless enabled in config with PyTorch + InfluxDB available).
    try:
        import omr_metrics as _omr_metrics
        _omr_metrics.start_auto_learning()
    except ImportError:
        _omr_metrics = None
    except Exception as e:
        LOG.warning("omr_metrics auto-learning start failed: " + str(e))
        _omr_metrics = None
    if _omr_bgp_router is not None:
        _omr_bgp_router.start()
    yield
    if _omr_metrics is not None:
        _omr_metrics.stop_auto_learning()
    if _omr_bgp_router is not None:
        _omr_bgp_router.stop()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="OpenMPTCProuter Server API", lifespan=_lifespan)


# A router backup (sysupgrade -k -b) is a few hundred KB; each user keeps 11
# (/backuppost). The body is read whole before the endpoint runs:
# _BodySizeLimit refuses a bigger one as it comes in.
BACKUP_MAX_SIZE = 16 * 1024 * 1024

# pyjwt < 2.14 (trixie has 2.10.1) json-loads the token header before
# checking the signature and lets the RecursionError of a deeply nested one
# through (CVE-2026-102265): without a token of ours, a 500.
_JWT_DECODE_ERRORS = (PyJWTError, ValueError, RecursionError)

def _bearer_token_signed(scope):
    """True if the request carries an Authorization: Bearer token signed with
    our key and not expired. Only that: get_current_user still checks its
    user and password, this needs no config read."""
    for name, value in scope.get('headers', []):
        if name != b'authorization':
            continue
        scheme, _, token = value.decode('latin-1').partition(' ')
        if scheme.lower() != 'bearer':
            return False
        try:
            jwt.decode(token.strip(), SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
        except _JWT_DECODE_ERRORS:
            return False
        return True
    return False

class _BodySizeLimit:
    """Refuse, with a 413, a request body bigger than the limit of its path:
    FastAPI reads a JSON body whole, and then decodes it, before the endpoint
    can look at its size. That happens before the authentication dependency
    runs, so every path has a limit: without a token, a multi-GB body was
    still read and parsed, in a root process."""
    def __init__(self, app, limits, default=None):
        self.app = app
        self.limits = limits
        self.default = default

    async def __call__(self, scope, receive, send):
        limit = self.limits.get(scope.get('path'), self.default) if scope['type'] == 'http' else None
        if limit is not None and self.default is not None and limit > self.default and \
           not _bearer_token_signed(scope):
            # The bigger limits only with a token of ours: anyone could
            # otherwise have each connection hold a 21 MB body, and its
            # parsed copies, in memory until the authentication refused it.
            limit = self.default
        if limit is None:
            await self.app(scope, receive, send)
            return
        for name, value in scope.get('headers', []):
            if name == b'content-length' and (not value.isdigit() or int(value) > limit):
                await JSONResponse({'detail': 'Request body too large'}, status_code=413)(scope, receive, send)
                return
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message['type'] == 'http.request':
                received += len(message.get('body', b''))
                if received > limit:
                    raise HTTPException(status_code=413, detail='Request body too large')
            return message

        await self.app(scope, limited_receive, send)

# base64 is 4/3 of the data, plus the JSON around it. /dscp_classify carries
# the router's bypass destination lists, which can be long. The upload
# speedtest (None: no limit) streams the body, only counted, and only once
# the caller is authenticated. /token, the only form, is parsed by
# python-multipart before the login: 1 MB of "a;a;..." took about a second
# of CPU in the event loop, with no account (CVE-2026-53539, and about as
# much with "&" in a fixed version). A username and a password are far
# from 8 KB.
REQUEST_MAX_SIZE = 1024 * 1024
TOKEN_MAX_SIZE = 8 * 1024
app.add_middleware(_BodySizeLimit, limits={'/backuppost': BACKUP_MAX_SIZE * 4 // 3 + 64 * 1024,
                                           '/dscp_classify': 16 * 1024 * 1024,
                                           '/token': TOKEN_MAX_SIZE,
                                           '/speedtest': None},
                   default=REQUEST_MAX_SIZE)


def sync_ss_go_users():
    # Every worker runs this at startup: under the lock, the next one finds
    # the users the one before added, instead of adding them again with
    # their own uuids.
    with _omr_config_lock(exclusive=True):
        _sync_ss_go_users_locked()

def _sync_ss_go_users_locked():
    if not os.path.isfile('/etc/shadowsocks-go/upsks.json'):
        return
    try:
        with open('/etc/shadowsocks-go/upsks.json') as f:
            upsks = json.load(f)
    except Exception as e:
        LOG.debug("sync_ss_go_users: failed to read upsks.json: " + str(e))
        return

    xray_users = set()
    if os.path.isfile('/etc/xray/xray-server.json'):
        try:
            with open('/etc/xray/xray-server.json') as f:
                xray_data = json.load(f)
            for inbound in xray_data.get('inbounds', []):
                settings = inbound.get('settings', {})
                for client in settings.get('clients', []):
                    if 'email' in client:
                        xray_users.add(client['email'])
                for account in settings.get('accounts', []):
                    if 'user' in account:
                        xray_users.add(account['user'])
        except Exception as e:
            LOG.debug("sync_ss_go_users: failed to read xray config: " + str(e))

    mqvpn_users = set()
    if os.path.isfile(MQVPN_SERVER_FILE):
        try:
            mqvpn_data = _mqvpn_server_cfg()
            for u in mqvpn_data.get('users', []):
                if 'name' in u:
                    mqvpn_users.add(u['name'])
        except Exception as e:
            LOG.debug("sync_ss_go_users: failed to read mqvpn config: " + str(e))

    users = (read_omr_config().get('users') or [{}])[0]
    for username, upsk in upsks.items():
        # A name no user has any more (its remove_ss_go_user failed): put back
        # in xray with its old uPSK, its removed router logged in again.
        # Kept in shadowsocks-go, it did all the same: removed again here.
        if username not in users:
            LOG.warning("sync_ss_go_users: %s is no user, removed from shadowsocks-go", log_safe(username))
            remove_ss_go_user(username)
            continue
        if _user_access_cut(users.get(username)):
            continue   # its access is suspended (/modify_user)
        if os.path.isfile('/etc/xray/xray-server.json') and username not in xray_users:
            LOG.info("sync_ss_go_users: adding %s to xray", username)
            xray_add_user(username, '', upsk)
        if os.path.isfile(MQVPN_SERVER_FILE) and username not in mqvpn_users:
            LOG.info("sync_ss_go_users: adding %s to mqvpn", username)
            add_mqvpn(username)


def _password_fingerprint(user_password):
    """Ties a token to the password it was given for (in the 'pwd' claim):
    once the password is changed, or the user removed and added again, the
    tokens of before are refused instead of staying valid for their 24 h.
    An HMAC, so that the token tells nothing about the password."""
    return hmac.new(str(SECRET_KEY).encode(), user_password.encode('utf-8', 'surrogatepass'),
                    hashlib.sha256).hexdigest()[:32]

def create_access_token(*, data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=60)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# Not async: the config lock below would block the event loop, so every
# request of the worker, while a route holding it ran easyrsa, systemctl or
# the MQVPN control API. A plain def runs in the threadpool.
def get_current_user(request: Request, token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=HTTP_403_FORBIDDEN,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        # exp required: a token made without one was valid for good
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
        username: str = payload.get("sub")
        if username is None:
            LOG.debug("get_current_user: Username not found")
            raise credentials_exception
        token_data = TokenData(username=username)
    except _JWT_DECODE_ERRORS:
        LOG.debug("PyJWTError")
        raise credentials_exception
    if payload.get("use") == "docs" and not _docs_token_usable(request, payload):
        LOG.debug("get_current_user: docs cookie token not from its cookie or its address")
        raise credentials_exception
    # The reader startup and every route use: a config with a trailing comma
    # started, then every login and every call answered 500.
    omr_config_data = read_omr_config()
    users = omr_config_data.get('users')
    if not users:
        raise credentials_exception
    fake_users_db = users[0]
    LOG.debug('token user: ' + token_data.username)
    user = get_user(fake_users_db, username=token_data.username)
    if user is None:
        LOG.debug("user is none")
        raise credentials_exception
    if _has_template_password(user.user_password) or \
       not hmac.compare_digest(str(payload.get("pwd", "")), _password_fingerprint(user.user_password)):
        LOG.debug("get_current_user: token of another password")
        raise credentials_exception
    if user.disabled:
        raise inactive_user_exception()
    if _serial_unverified(omr_config_data, user, token, request.url.path):
        LOG.debug("get_current_user: token of %s not shown with its router's serial", log_safe(user.username))
        raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail="Serial not verified")
    return user

async def get_current_active_user(current_user: User = Depends(get_current_user)):
    if current_user.disabled:
        raise inactive_user_exception()
    return current_user

_omr_metrics_router = None
try:
    import omr_metrics as _omr_metrics_router
    app.include_router(_omr_metrics_router.create_router(get_current_user, get_current_active_user, User))
    LOG.info("omr_metrics module loaded")
except ImportError:
    pass  # metrics module is optional
except Exception:  # pylint: disable=broad-except
    # Optional, so a broken one (a truncated download, a dependency raising
    # something else than ImportError) must not stop the API at import, in
    # a crash loop systemd gives up on.
    LOG.exception("omr_metrics module not loaded")

_omr_bgp_router = None
try:
    import omr_bgp
    # _mqvpn_status is defined further down: looked up at call time
    app.include_router(omr_bgp.create_router(get_current_active_user, User, lambda: _mqvpn_status(),
                                             lambda: _vps_ipv4_addresses() | {str(a) for a in _vps_ipv6_addresses()}))
    _omr_bgp_router = omr_bgp
    LOG.info("omr_bgp module loaded")
except ImportError:
    pass  # BGP module is optional
except Exception:  # pylint: disable=broad-except
    LOG.exception("omr_bgp module not loaded")

# Show something at homepage
@app.get("/")
async def homepage():
    return "Welcome to OpenMPTCProuter Server part"

# Provide a method to create access tokens. The create_jwt()
# function is used to actually generate the token
@app.post('/token', response_model=Token)
def login_for_access_token(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    fake_users_db = (read_omr_config().get('users') or [{}])[0]
    if not fake_users_db:
        # The config can't be read (a typo in a hand edit): every router
        # logging in with its right password was a failure for fail2ban,
        # each banned for longer than the fix took
        raise HTTPException(status_code=503, detail="Configuration not readable")

    user = authenticate_user(fake_users_db, form_data.username, form_data.password)
    if not user:
        LOG.debug("Incorrect username or password")
        if form_data.username and form_data.password:
            log_auth_failure(request)
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    if user.disabled:
        raise inactive_user_exception()

    # Identity can be any data that is json serializable
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": form_data.username, "pwd": _password_fingerprint(user.user_password)},
        expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/logout")
async def route_logout_and_remove_cookie():
    response = RedirectResponse(url="/")
    response.delete_cookie("Authorization")
    return response


# Login for doc
@app.get("/login_basic")
def login_basic(request: Request, auth: BasicAuth = Depends(basic_auth)):
    if not auth:
        response = Response(headers={"WWW-Authenticate": "Basic"}, status_code=401)
        return response

    try:
        decoded = base64.b64decode(auth).decode("ascii")
        username, _, password = decoded.partition(":")
        fake_users_db = (read_omr_config().get('users') or [{}])[0]

        user = authenticate_user(fake_users_db, username, password)
        if not user:
            # as /token: an unreadable config is no failure of the caller's
            if username and password and fake_users_db:
                log_auth_failure(request)
            raise HTTPException(status_code=400, detail="Incorrect email or password")
        if user.disabled:
            raise inactive_user_exception()

        # As long as the cookie: a token taken from it (any port of the VPS
        # gets the cookie) was valid for a day.
        access_token_expires = timedelta(seconds=DOCS_COOKIE_MAX_AGE)
        access_token = create_access_token(
            data={"sub": username, "pwd": _password_fingerprint(user.user_password),
                  "use": "docs", "ip": request.client.host if request.client else ''},
            expires_delta=access_token_expires
        )

        token = jsonable_encoder(access_token)

        response = RedirectResponse(url="/docs")
        response.set_cookie(
            "Authorization",
            value=f"Bearer {token}",
            httponly=True,
            max_age=DOCS_COOKIE_MAX_AGE,
            expires=DOCS_COOKIE_MAX_AGE,
            secure=(request.url.scheme == "https"),
            samesite="lax",
        )
        return response

    except Exception:
        response = Response(headers={"WWW-Authenticate": "Basic"}, status_code=401)
        return response


@app.get("/openapi.json")
async def get_open_api_endpoint(current_user: User = Depends(get_current_active_user)):
    return JSONResponse(get_openapi(title="OpenMPTCProuter Server API", version="2.0.0", routes=app.routes))


@app.get("/docs")
async def get_documentation(current_user: User = Depends(get_current_active_user)):
    return get_swagger_ui_html(openapi_url="/openapi.json", title="docs")

# Get Client IP
@app.get('/clienthost')
async def clienthost(request: Request):
    client_host = request.client.host
    return {"client_host": client_host}

# Check if MPTCP is enabled on this connection
# /mptcpsupport needs no login (the router asks it before it has one): what
# it reads is read at most once per MPTCP_SUPPORT_CACHE seconds whatever the
# number of requests, instead of an `ss -M` run each, on the event loop.
MPTCP_SUPPORT_CACHE = 2.0
_mptcp_support_lock = threading.Lock()
_mptcp_support_cache = {'time': None, 'proc': None, 'ss': b''}

def _mptcp_connections():
    """(contents of /proc/net/mptcp_net/mptcp or None, `ss -M` output)."""
    with _mptcp_support_lock:
        now = time.monotonic()
        cache = _mptcp_support_cache
        if cache['time'] is not None and 0 <= now - cache['time'] < MPTCP_SUPPORT_CACHE:
            return cache['proc'], cache['ss']
        proc, ss_output = None, b''
        if path.exists('/proc/net/mptcp_net/mptcp'):
            with open('/proc/net/mptcp_net/mptcp') as f:
                proc = f.read()
        else:
            try:
                mptcpcheck = subprocess.Popen(["ss", "-M"], stdout=subprocess.PIPE)
                try:
                    ss_output, _ = mptcpcheck.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    mptcpcheck.kill()
                    mptcpcheck.communicate()
            except OSError as e:
                LOG.debug("ss -M failed: %s", e)
        cache.update(time=time.monotonic(), proc=proc, ss=ss_output)
        return proc, ss_output

def _mptcp_peer_present(ip):
    """True if an MPTCP connection with IPv4 address *ip* (a string) is
    open. The address itself: a substring test also found 1.2.3.4 in
    11.2.3.45, and its hex form in a longer hex field."""
    proc, ss_output = _mptcp_connections()
    if proc is not None:
        iptohex = '{:02X}{:02X}{:02X}{:02X}'.format(*map(int, reversed(ip.split('.'))))
        return re.search(r'(?<![0-9A-Fa-f])' + iptohex + r':', proc) is not None
    text = ss_output.decode(errors='replace') if isinstance(ss_output, bytes) else str(ss_output)
    # a.b.c.d:port, or [::ffff:a.b.c.d]:port for an IPv4 client of a v6 socket
    return re.search(r'(?<![0-9.])' + re.escape(ip) + r'\]?:', text) is not None

@app.get('/mptcpsupport')
def mptcpsupport(request: Request):
    ip = request.client.host
    try:
        ip_address(ip)
    except ValueError:
        return {"mptcp": "check only support IPv4"}
    if type(ip_address(ip)) is IPv6Address:
        mapped = ip_address(ip).ipv4_mapped
        if mapped is None:
            return {"mptcp": "check only support IPv4"}
        ip = str(mapped)
    if type(ip_address(ip)) is IPv4Address:
        return {"mptcp": "working" if _mptcp_peer_present(ip) else "not working"}
    return {"mptcp": "check only support IPv4"}

def _user_vpn(udata):
    """The VPN of a user, as /config tells its router (vpn.current): /status
    defaulted to glorytun_tcp, and counted another VPN's bytes."""
    return udata.get('vpn', 'openvpn')

def _user_vpn_traffic(username, userid, vpn):
    """(rx, tx) bytes of *vpn* for the user, for /status and /config."""
    iface = {'glorytun_tcp': 'gt-tun', 'glorytun_udp': 'gt-udp-tun', 'mlvpn': 'mlvpn', 'dsvpn': 'dsvpn'}.get(vpn)
    if iface:
        return get_bytes('rx', iface + str(userid)), get_bytes('tx', iface + str(userid))
    if vpn == 'mqvpn':
        return _mqvpn_user_bytes(username)
    if vpn == 'openvpn_bonding':
        return get_bytes('rx', 'omr-bonding'), get_bytes('tx', 'omr-bonding')
    if vpn in ('openvpn', 'softether'):
        txrx = get_bytes_openvpn(username) if vpn == 'openvpn' else get_bytes_softether(username)
        return txrx['uplinkBytes'], txrx['downlinkBytes']
    return 0, 0

# Get VPS status
@app.get('/status', summary="Get current server load average, uptime and release")
def status(userid: Optional[int] = Query(None), username: Optional[str] = Query(None), serial: Optional[str] = Query(None), current_user: User = Depends(get_current_user), token: Optional[str] = Depends(oauth2_scheme_optional)):
    LOG.debug('Get status...')
    if not current_user.permissions == "admin":
        userid = current_user.userid
        if userid is None:
            # Not userid 0's, the main router's.
            return {'error': 'User has no userid', 'route': 'status'}
    elif username is not None:
        userid = get_userid_from_username(username)
        if isinstance(userid, dict):
            return {'error': 'Unknown user', 'route': 'status'}
    if userid is None:
        userid = 0
    userid = int(userid)
    username = get_username_from_userid(userid)
    if not isinstance(username, str) or not username:
        return {'error': 'Unknown user', 'route': 'status'}
    if not current_user.permissions == "admin":
        if not check_username_serial(username, serial, token, current_user.username):
            return {'error': 'False serial number'}
    vps_loadavg = ' '.join(read_proc('/proc/loadavg').split()[:3])
    vps_cpu_count = os.cpu_count()
    vps_memory = psutil.virtual_memory()
    vps_memory_total = vps_memory.total
    vps_memory_available = vps_memory.available
    vps_memory_percent = vps_memory.percent
    vps_memory_used = vps_memory.used
    vps_memory_free = vps_memory.free
    vps_disk = psutil.disk_usage('/')
    vps_disk_total = vps_disk.total
    vps_disk_used = vps_disk.used
    vps_disk_free = vps_disk.free
    vps_disk_percent = vps_disk.percent
    try:
        vps_cpu_freq = psutil.cpu_freq().current
    except Exception:
        vps_cpu_freq = None
    vps_cpu_model = ''
    with open('/proc/cpuinfo', 'r') as _f:
        for _line in _f:
            if _line.startswith('model name'):
                vps_cpu_model = _line.split(':', 1)[1].strip()
                break
    vps_uptime = read_proc('/proc/uptime').split()[0]
    vps_hostname = socket.gethostname()
    vps_current_time = time.time()
    vps_kernel = platform.uname().release
    vps_omr_version = get_omr_version()
    mptcp_enabled = "0"
    if path.exists("/proc/sys/net/mptcp/mptcp_enabled"):
        mptcp_enabled = read_proc('/proc/sys/net/mptcp/mptcp_enabled')
    elif path.exists("/proc/sys/net/mptcp/enabled"):
        mptcp_enabled = read_proc('/proc/sys/net/mptcp/enabled')
    omr_config_data = read_omr_config()
    user_config = omr_config_data['users'][0][username]
    proxy = 'shadowsocks'
    if 'proxy' in user_config:
        proxy = user_config['proxy']
    shadowsocks_port = user_config.get('shadowsocks_port')
    if shadowsocks_port is not None and proxy == 'shadowsocks':
        ss_traffic = get_bytes_ss(shadowsocks_port)
    else:
        ss_traffic = 0
    ss_go_tx = 0
    ss_go_rx = 0
    if os.path.isfile('/etc/shadowsocks-go/server.json') and ('shadowsocks-go' in proxy or 'shadowsocks-rust' in proxy) and checkIfProcessRunning('shadowsocks-go'):
        ss_go_txrx = get_bytes_ss_go(username)
        ss_go_tx = ss_go_txrx['downlinkBytes']
        ss_go_rx = ss_go_txrx['uplinkBytes']
    v2ray_tx = 0
    v2ray_rx = 0
    if os.path.isfile('/etc/v2ray/v2ray-server.json') and 'v2ray' in proxy and checkIfProcessRunning('v2ray'):
        v2ray_tx = get_bytes_v2ray('tx',username)
        v2ray_rx = get_bytes_v2ray('rx',username)
    xray_tx = 0
    xray_rx = 0
    if os.path.isfile('/etc/xray/xray-server.json') and 'xray' in proxy and checkIfProcessRunning('xray'):
        xray_tx = get_bytes_xray('tx',username)
        xray_rx = get_bytes_xray('rx',username)
    vpn = _user_vpn(omr_config_data['users'][0][username])
    vpn_traffic_rx, vpn_traffic_tx = _user_vpn_traffic(username, userid, vpn)

    LOG.debug('Get status: done')
    if IFACE:
        return {'vps': {'time': vps_current_time, 'loadavg': vps_loadavg,'cpu_model': vps_cpu_model, 'cpu_count': vps_cpu_count, 'memory_total': vps_memory_total, 'memory_available': vps_memory_available, 'memory_percent': vps_memory_percent, 'memory_used': vps_memory_used, 'memory_free': vps_memory_free,'disk_total': vps_disk_total, 'disk_used': vps_disk_used, 'disk_free': vps_disk_free, 'disk_percent': vps_disk_percent, 'cpu_freq': vps_cpu_freq, 'uptime': vps_uptime, 'mptcp': mptcp_enabled, 'hostname': vps_hostname, 'kernel': vps_kernel, 'omr_version': vps_omr_version}, 'network': {'tx': get_bytes('tx', IFACE), 'rx': get_bytes('rx', IFACE)}, 'shadowsocks': {'traffic': ss_traffic}, 'vpn': {'tx': vpn_traffic_tx, 'rx': vpn_traffic_rx}, 'v2ray': {'tx': v2ray_tx, 'rx': v2ray_rx},'xray': {'tx': xray_tx, 'rx': xray_rx},'shadowsocks_go': {'tx': ss_go_tx, 'rx': ss_go_rx}}
    else:
        return {'error': 'No iface defined', 'route': 'status'}

# Get VPS config
# The VPS's public IPv4 and name, asked once to these services and kept in the
# config: over HTTPS, as the name goes into shadowsocks' plugin_opts, which
# ss-manager writes unescaped into each ss-server's JSON config.
PUBLIC_IPV4_URLS = ('https://ip.openmptcprouter.com', 'https://ifconfig.me')
PUBLIC_HOSTNAME_URLS = ('https://hostname.openmptcprouter.com',)
_HOSTNAME_RE = re.compile(r'(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
                          r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?')

def _is_ipv4_address(value):
    return isinstance(value, str) and '/' not in value and _addr_family(value) == 4

def _is_hostname(value):
    return isinstance(value, str) and bool(_HOSTNAME_RE.fullmatch(value))

class _IPv4Adapter(requests.adapters.HTTPAdapter):
    """Connections from 0.0.0.0, so over IPv4 only, as the `wget -4` of
    before: over IPv6, hostname.openmptcprouter.com answered the VPS's IPv6
    address, refused as a name, and ifconfig.me the IPv6 one for the IPv4."""
    def init_poolmanager(self, *args, **kwargs):
        kwargs['source_address'] = ('0.0.0.0', 0)
        super().init_poolmanager(*args, **kwargs)

def _public_lookup(urls, valid):
    """The first answer of *urls* that *valid* accepts, '' if none: an
    error page (5xx, a captive portal's HTML) was kept as the address."""
    with requests.Session() as session:
        session.mount('https://', _IPv4Adapter())
        for url in urls:
            try:
                response = session.get(url, timeout=2)
            except requests.RequestException:
                continue  # try the next service
            if not response.ok:
                continue
            value = response.text.strip()
            if len(value) <= 253 and valid(value):
                return value
    return ''

# key -> when its lookup last failed, in this worker: retried hourly, it was
# redone at each /config of each router (up to 2 s each)
_public_lookup_failed = {}
# username -> when /config last failed to issue its OpenVPN certificate, in
# this worker
_openvpn_issue_failed = {}
OPENVPN_ISSUE_RETRY_S = 600

def _vps_public_param(omr_config_data, key, valid, urls, offline):
    """omr_config_data[key] if it is set and *valid* (or set empty), else
    looked up on *urls* and kept, or offline() when the VPS has no internet.
    A value an older release kept unchecked is looked up again."""
    value = omr_config_data.get(key)
    if key in omr_config_data and (value == '' or valid(value)):
        return value
    if 'internet' in omr_config_data and not omr_config_data['internet']:
        return offline()
    failed = _public_lookup_failed.get(key)
    if failed is not None and time.monotonic() - failed < 3600:
        return ''
    value = _public_lookup(urls, valid)
    if value:
        _public_lookup_failed.pop(key, None)
        set_global_param(key, value)
    else:
        _public_lookup_failed[key] = time.monotonic()
    return value

def _vps_ipv4(omr_config_data):
    return _vps_public_param(omr_config_data, 'ipv4', _is_ipv4_address, PUBLIC_IPV4_URLS,
                             lambda: _iface_global_addr(IFACE, 4))

def _vps_hostname(omr_config_data):
    return _vps_public_param(omr_config_data, 'hostname', _is_hostname, PUBLIC_HOSTNAME_URLS, lambda: '')

@app.get('/config', summary="Get full server configuration for current user")
def config(userid: Optional[int] = Query(None), username: Optional[str] = Query(None), serial: Optional[str] = Query(None), current_user: User = Depends(get_current_user), token: Optional[str] = Depends(oauth2_scheme_optional)):
    LOG.debug('Get config...')
    if not current_user.permissions == "admin":
        userid = current_user.userid
        username = None
        if userid is None:
            # Not userid 0's config, the main router's keys.
            return {'error': 'User has no userid', 'route': 'config'}
    if username is not None:
        userid = get_userid_from_username(username)
        if isinstance(userid, dict):
            return userid
    if userid is None:
        userid = 0
    userid = int(userid)
    username = get_username_from_userid(userid)
    # An error dict when the config can't be read: a KeyError further on
    if not isinstance(username, str) or not username:
        return {'error': 'Unknown user', 'route': 'config'}
    if not current_user.permissions == "admin":
        if not check_username_serial(username, serial, token, current_user.username):
            return {'error': 'False serial number'}
    omr_config_data = read_omr_config()
    user_config = omr_config_data['users'][0][username]
    LOG.debug('Get config... shadowsocks')
    proxy = 'shadowsocks'
    if 'proxy' in user_config:
        proxy = user_config['proxy']

    if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        with open('/etc/shadowsocks-libev/manager.json') as f:
            content = f.read()
        try:
            data = _json_loads(content)
        except ValueError as e:
            data = {'server_port': 65101, 'method': 'chacha20'}
    else:
        data = {'server_port': 65101, 'method': 'chacha20'}
    #shadowsocks_port = data["server_port"]
    shadowsocks_port = user_config.get('shadowsocks_port')
    shadowsocks_key = ''
    # .get: a port manager.json does not have (any more), or no method in
    # it, was a 500 at every sync of that router.
    if shadowsocks_port is not None:
        if 'port_key' in data:
            shadowsocks_key = (data.get('port_key') or {}).get(str(shadowsocks_port), '')
        elif 'port_conf' in data:
            port_conf = (data.get('port_conf') or {}).get(str(shadowsocks_port))
            shadowsocks_key = port_conf.get('key', '') if isinstance(port_conf, dict) else ''
    shadowsocks_method = data.get('method', 'chacha20')
    if 'fast_open' in data:
        shadowsocks_fast_open = data["fast_open"]
    else:
        shadowsocks_fast_open = False
    if 'reuse_port' in data:
        shadowsocks_reuse_port = data["reuse_port"]
    else:
        shadowsocks_reuse_port = False
    if 'no_delay' in data:
        shadowsocks_no_delay = data["no_delay"]
    else:
        shadowsocks_no_delay = False
    if 'mptcp' in data:
        shadowsocks_mptcp = data["mptcp"]
    else:
        shadowsocks_mptcp = False
    if 'ebpf' in data:
        shadowsocks_ebpf = data["ebpf"]
    else:
        shadowsocks_ebpf = False
    if "plugin" in data:
        shadowsocks_obfs = True
        if 'v2ray' in data["plugin"]:
            shadowsocks_obfs_plugin = 'v2ray'
        else:
            shadowsocks_obfs_plugin = 'obfs'
        if 'tls' in str(data.get('plugin_opts', '')):
            shadowsocks_obfs_type = 'tls'
        else:
            shadowsocks_obfs_type = 'http'
    else:
        shadowsocks_obfs = False
        shadowsocks_obfs_plugin = ''
        shadowsocks_obfs_type = ''
    shadowsocks_port = user_config.get('shadowsocks_port')
    if shadowsocks_port is not None and proxy == 'shadowsocks':
        ss_traffic = get_bytes_ss(shadowsocks_port)
    else:
        ss_traffic = 0

    LOG.debug('Get config... glorytun')
    if os.path.isfile('/etc/glorytun-tcp/tun' + str(userid) +'.key'):
        glorytun_key = read_first_line('/etc/glorytun-tcp/tun' + str(userid) + '.key')
    elif os.path.isfile('/etc/glorytun-udp/tun' + str(userid) +'.key'):
        glorytun_key = read_first_line('/etc/glorytun-udp/tun' + str(userid) + '.key')
    else:
        glorytun_key = ''
    glorytun_port = '65001'
    glorytun_chacha = False
    glorytun_tcp_host_ip = ''
    glorytun_tcp_client_ip = ''
    glorytun_udp_host_ip = ''
    glorytun_udp_client_ip = ''
    if os.path.isfile('/etc/glorytun-tcp/tun' + str(userid)):
        with open('/etc/glorytun-tcp/tun' + str(userid), "r") as glorytun_file:
            for line in glorytun_file:
                if 'PORT=' in line:
                    glorytun_port = line.replace(line[:5], '').rstrip()
                if 'LOCALIP=' in line:
                    glorytun_tcp_host_ip = line.replace(line[:8], '').rstrip()
                if 'REMOTEIP=' in line:
                    glorytun_tcp_client_ip = line.replace(line[:9], '').rstrip()
                if 'chacha' in line:
                    glorytun_chacha = True
    if userid == 0 and glorytun_tcp_host_ip == '':
        if 'glorytun_tcp_type' in omr_config_data:
            if omr_config_data['glorytun_tcp_type'] == 'static':
                glorytun_tcp_host_ip = '10.255.255.1'
                glorytun_tcp_client_ip = '10.255.255.2'
            else:
                glorytun_tcp_host_ip = 'dhcp'
                glorytun_tcp_client_ip = 'dhcp'
        else:
            glorytun_tcp_host_ip = '10.255.255.1'
            glorytun_tcp_client_ip = '10.255.255.2'
    if os.path.isfile('/etc/glorytun-udp/tun' + str(userid)):
        with open('/etc/glorytun-udp/tun' + str(userid), "r") as glorytun_file:
            for line in glorytun_file:
                if 'LOCALIP=' in line:
                    glorytun_udp_host_ip = line.replace(line[:8], '').rstrip()
                if 'REMOTEIP=' in line:
                    glorytun_udp_client_ip = line.replace(line[:9], '').rstrip()

    if userid == 0 and glorytun_udp_host_ip == '':
        if 'glorytun_udp_type' in omr_config_data:
            if omr_config_data['glorytun_udp_type'] == 'static':
                glorytun_udp_host_ip = '10.255.254.1'
                glorytun_udp_client_ip = '10.255.254.2'
            else:
                glorytun_udp_host_ip = 'dhcp'
                glorytun_udp_client_ip = 'dhcp'
        else:
            glorytun_udp_host_ip = '10.255.254.1'
            glorytun_udp_client_ip = '10.255.254.2'
    available_vpn = ["glorytun_tcp", "glorytun_udp"] if userid <= GLORYTUN_USERID_MAX else []
    LOG.debug('Get config... dsvpn')
    if os.path.isfile('/etc/dsvpn/dsvpn' + str(userid) + '.key'):
        dsvpn_key = read_first_line('/etc/dsvpn/dsvpn' + str(userid) + '.key')
        available_vpn.append("dsvpn")
    else:
        dsvpn_key = ''
    dsvpn_port = '65401'
    dsvpn_host_ip = ''
    dsvpn_client_ip = ''
    if os.path.isfile('/etc/dsvpn/dsvpn' + str(userid)):
        with open('/etc/dsvpn/dsvpn' + str(userid), "r") as dsvpn_file:
            for line in dsvpn_file:
                if 'PORT=' in line:
                    dsvpn_port = line.replace(line[:5], '').rstrip()
                if 'LOCALTUNIP=' in line:
                    dsvpn_host_ip = line.replace(line[:11], '').rstrip()
                if 'REMOTETUNIP=' in line:
                    dsvpn_client_ip = line.replace(line[:12], '').rstrip()

    if userid == 0 and dsvpn_host_ip == '':
        dsvpn_host_ip = '10.255.251.1'
        dsvpn_client_ip = '10.255.251.2'

    LOG.debug('Get config... iperf3')
    if os.path.isfile('/etc/iperf3/public.pem'):
        with open('/etc/iperf3/public.pem', "rb") as iperfkey_file:
            iperf_keyb = base64.b64encode(iperfkey_file.read())
            iperf3_key = iperf_keyb.decode('utf-8')
    else:
        iperf3_key = ''

    # Pi-hole v6 keeps its settings in pihole.toml, and has no setupVars.conf
    # (its migration from v5 moves that file away). Pi-hole's own installer
    # takes either file as "Pi-hole is installed".
    if os.path.isfile('/etc/pihole/pihole.toml') or os.path.isfile('/etc/pihole/setupVars.conf'):
        pihole = True
    else:
        pihole = False

    LOG.debug('Get config... openvpn')
    openvpn_key = ''
    def openvpn_cert_missing():
        return not os.path.isfile('/etc/openvpn/ca/pki/private/' + username + '.key') or \
            not os.path.isfile('/etc/openvpn/ca/pki/issued/' + username + '.crt')
    # Not to a suspended user: revoked at its suspension, a new certificate
    # let its router back into tun1, that has no ccd and only the CRL.
    # Nor again within OPENVPN_ISSUE_RETRY_S of a failure: with a broken CA,
    # each /config of the router reran easyrsa under the exclusive lock,
    # every other request of every worker waiting.
    issue_failed = _openvpn_issue_failed.get(username)
    if openvpn_cert_missing() and os.path.isfile('/etc/openvpn/tun0.conf') and \
       not _user_access_cut(user_config) and \
       (issue_failed is None or time.monotonic() - issue_failed >= OPENVPN_ISSUE_RETRY_S):
        # Under the lock, as /add_user and /remove_user: easyrsa's
        # index.txt and serial are read and rewritten by each run, two at
        # once (two workers, a router syncing while a user is added) lost
        # a revocation or gave two certificates one serial.
        with _omr_config_lock(exclusive=True):
            # The user as it is now: removed or suspended since user_config
            # was read (its certificate revoked and dropped meanwhile), a new
            # one let the router back in, with no way left to revoke it
            try:
                latest = ((_read_omr_config_unlocked().get('users') or [{}])[0]).get(username)
            except (OSError, ValueError):
                latest = None
            # made meanwhile by another worker's /config
            if latest is not None and not _user_access_cut(latest) and openvpn_cert_missing():
                LOG.debug("OpenVPN cert missing for %s, creating it", username)
                if _pki_retire_user_certs(username):
                    _openvpn_gen_crl()
                _openvpn_drop_cert_files(username)
                env = os.environ.copy()
                env['EASYRSA_CERT_EXPIRE'] = '3650'
                try:
                    result = subprocess.run(["./easyrsa", "--batch", "build-client-full", username, "nopass"], cwd="/etc/openvpn/ca",
                                            env=env, capture_output=True, check=False, timeout=60)
                    error = result.stderr.decode(errors='replace') if result.returncode != 0 else None
                except (OSError, subprocess.TimeoutExpired) as e:
                    error = str(e)
                if error is None:
                    _openvpn_issue_failed.pop(username, None)
                else:
                    _openvpn_issue_failed[username] = time.monotonic()
                    LOG.error("easyrsa failed for %s: %s", log_safe(username), log_safe(error[-300:]))
    if os.path.isfile('/etc/openvpn/ca/pki/private/' + username + '.key'):
        with open('/etc/openvpn/ca/pki/private/' + username + '.key', "rb") as ovpnkey_file:
            openvpn_keyb = base64.b64encode(ovpnkey_file.read())
            openvpn_client_key = openvpn_keyb.decode('utf-8')
    else:
        openvpn_client_key = ''
    if os.path.isfile('/etc/openvpn/ca/pki/issued/' + username + '.crt'):
        with open('/etc/openvpn/ca/pki/issued/' + username + '.crt', "rb") as ovpnkey_file:
            openvpn_keyb = base64.b64encode(ovpnkey_file.read())
            openvpn_client_crt = openvpn_keyb.decode('utf-8')
        available_vpn.append("openvpn")
    else:
        openvpn_client_crt = ''
    if os.path.isfile('/etc/openvpn/ca/pki/ca.crt'):
        with open('/etc/openvpn/ca/pki/ca.crt', "rb") as ovpnkey_file:
            openvpn_keyb = base64.b64encode(ovpnkey_file.read())
            openvpn_client_ca = openvpn_keyb.decode('utf-8')
    else:
        openvpn_client_ca = ''
    openvpn_port = '65301'
    openvpn_cipher = 'AES-256-GCM'
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        with open('/etc/openvpn/tun0.conf', "r") as openvpn_file:
            for line in openvpn_file:
                words = line.split()
                if len(words) > 1 and words[0] == 'port':
                    openvpn_port = words[1]
                if len(words) > 1 and words[0] == 'cipher':
                    openvpn_cipher = words[1]
    openvpn_host_ip = '10.255.252.1'
    #openvpn_client_ip = '10.255.252.2'
    openvpn_client_ip = 'dhcp'

    if os.path.isfile('/etc/openvpn/bonding1.conf'):
        available_vpn.append("openvpn_bonding")

    softether = False
    if os.path.isfile('/var/lib/softether/vpn_server.config'):
        available_vpn.append("softether")
        softether = True
    softether_password = _softether_password(omr_config_data['users'][0][username]) or ''
    softether_port = '65390'
    softether_cipher = 'AES-256-GCM'
    softether_host_ip = '10.255.210.1'
    softether_client_ip = 'dhcp'

    LOG.debug('Get config... mlvpn')
    # mlvpn0 is the only MLVPN instance, the openmptcprouter router's: its
    # password is the whole authentication, any other router given it could
    # connect as that one.
    if username == 'openmptcprouter' and os.path.isfile('/etc/mlvpn/mlvpn0.conf'):
        mlvpn_config = configparser.ConfigParser()
        with open(r'/etc/mlvpn/mlvpn0.conf') as conf_file:
            mlvpn_config.read_file(conf_file)
        mlvpn_key = mlvpn_config.get('general', 'password').strip('"')
        mlvpn_timeout = mlvpn_config.get('general', 'timeout')
        mlvpn_reorder_buffer_size = mlvpn_config.get('general', 'reorder_buffer_size')
        mlvpn_loss_tolerence = mlvpn_config.get('general', 'loss_tolerence')
        if mlvpn_config.has_option('general', 'cleartext_data'):
            mlvpn_cleartext_data = mlvpn_config.get('general', 'cleartext_data')
        else:
            mlvpn_cleartext_data = ''
        available_vpn.append("mlvpn")
    else:
        mlvpn_key = ''
        mlvpn_timeout = ''
        mlvpn_reorder_buffer_size = ''
        mlvpn_loss_tolerence = ''
        mlvpn_cleartext_data = ''
    mlvpn_host_ip = '10.255.253.1'
    mlvpn_client_ip = '10.255.253.2'

    LOG.debug('Get config... mqvpn')
    if os.path.isfile(MQVPN_SERVER_FILE):
        try:
            mqvpn_cfg = _mqvpn_server_cfg()
        except ValueError:
            mqvpn_cfg = {}
        mqvpn_users = mqvpn_cfg.get('users', [])
        mqvpn_user_entry = next((u for u in mqvpn_users if u.get('name') == username), None)
        mqvpn_key = mqvpn_user_entry.get('key', '') if mqvpn_user_entry else ''
        mqvpn_fixed_ip = mqvpn_user_entry.get('fixed_ip', '') if mqvpn_user_entry else ''
        mqvpn_routed = bool(omr_config_data['users'][0].get(username, {}).get('mqvpn_routed'))
        mqvpn_scheduler = mqvpn_cfg.get('scheduler', 'wlb')
        mqvpn_listen = mqvpn_cfg.get('listen', '0.0.0.0:443')
        mqvpn_port = mqvpn_listen.split(':')[-1] if ':' in mqvpn_listen else '443'
        mqvpn_fec_enable = mqvpn_cfg.get('fec_enable', False)
        mqvpn_fec_scheme = mqvpn_cfg.get('fec_scheme', 'xor')
        mqvpn_reinjection_control = mqvpn_cfg.get('reinjection_control', False)
        mqvpn_reinjection_mode = mqvpn_cfg.get('reinjection_mode', 'default')
        if mqvpn_reinjection_mode == 'dgram':
            # Gone from mqvpn 0.18.0, which runs it as default
            mqvpn_reinjection_mode = 'default'
        mqvpn_cc = mqvpn_cfg.get('cc', 'bbr2')
        mqvpn_path_mtu = mqvpn_cfg.get('path_mtu', 0)
        mqvpn_pmtud = mqvpn_cfg.get('pmtud', False)
        mqvpn_advanced = mqvpn_cfg.get('advanced')
        if not isinstance(mqvpn_advanced, dict):
            mqvpn_advanced = {}
        mqvpn_tun_offload = mqvpn_advanced.get('tun_offload', True)
        mqvpn_tun_gro = mqvpn_advanced.get('tun_gro', True)
        mqvpn_reorder = mqvpn_cfg.get('reorder', {'enabled': False, 'max_wait_ms': 30, 'cap_packets': 1024})
        if isinstance(mqvpn_reorder, dict) and 'enabled' in mqvpn_reorder:
            # "on" or "off", as a router compares its own: one that got
            # true pushed its "on" back at every sync
            mqvpn_reorder = dict(mqvpn_reorder, enabled='on' if _mqvpn_reorder_enabled(mqvpn_reorder['enabled']) else 'off')
        mqvpn_reorder_rules = mqvpn_cfg.get('reorder_rules', [])
        mqvpn_subnet = mqvpn_cfg.get('subnet', '10.255.220.0/24')
        mqvpn_net = ipaddress.ip_network(mqvpn_subnet, strict=False)
        mqvpn_hosts = list(mqvpn_net.hosts())
        mqvpn_host_ip = str(mqvpn_hosts[0]) if mqvpn_hosts else '10.255.220.1'
        mqvpn_client_ip = mqvpn_fixed_ip if mqvpn_fixed_ip else (str(mqvpn_hosts[1]) if len(mqvpn_hosts) > 1 else '10.255.220.2')
        mqvpn_pinned_pubkey = mqvpn_server_pin(mqvpn_cfg.get('cert_file') or '/etc/mqvpn/server.crt')
        available_vpn.append("mqvpn")
    else:
        mqvpn_key = ''
        mqvpn_fixed_ip = ''
        mqvpn_routed = False
        mqvpn_scheduler = ''
        mqvpn_port = ''
        mqvpn_fec_enable = False
        mqvpn_fec_scheme = ''
        mqvpn_reinjection_control = False
        mqvpn_reinjection_mode = ''
        mqvpn_cc = ''
        mqvpn_path_mtu = 0
        mqvpn_pmtud = False
        mqvpn_tun_offload = True
        mqvpn_tun_gro = True
        mqvpn_reorder = {'enabled': 'off', 'max_wait_ms': 30, 'cap_packets': 1024}
        mqvpn_reorder_rules = []
        mqvpn_host_ip = '10.255.220.1'
        mqvpn_client_ip = '10.255.220.2'
        mqvpn_pinned_pubkey = ''

    LOG.debug('Get config... wireguard')
    if os.path.isfile('/etc/wireguard/vpn-server-public.key'):
        with open('/etc/wireguard/vpn-server-public.key', "rb") as wgkey_file:
            wireguard_key = wgkey_file.read()
    else:
        wireguard_key = ''
    wireguard_host_ip = '10.255.247.1'
    wireguard_port = '65311'

    LOG.debug('Get config... amneziawg')
    amneziawg = _amneziawg_config()

    LOG.debug('Get config... wireguard for external clients')
    # The single external client peer (client-wg0), which reaches the
    # routers' tunnels: only the openmptcprouter router hands it out.
    if username == 'openmptcprouter' and os.path.isfile('/etc/wireguard/vpn-client-private.key'):
        with open('/etc/wireguard/vpn-client-private.key', "rb") as wgkey_file:
            wireguard_client_key = wgkey_file.read()
    else:
        wireguard_client_key = ''
    wireguard_client_ip = '10.255.246.2'
    wireguard_client_port = '65312'

    gre_tunnel = False
    gre_tunnel_conf = []

    if 'gre_tunnels' in omr_config_data['users'][0][username]:
    #if 'gre_tunnels' in current_user:
        gre_tunnel = True
        gre_tunnel_conf = omr_config_data['users'][0][username]['gre_tunnels']
        #gre_tunnel_conf = current_user.gre_tunnels

    if 'vpnremoteip' in omr_config_data['users'][0][username]:
        vpn_remote_ip = omr_config_data['users'][0][username]['vpnremoteip']
    else:
        vpn_remote_ip = ''
    if 'vpnlocalip' in omr_config_data['users'][0][username]:
        vpn_local_ip = omr_config_data['users'][0][username]['vpnlocalip']
    else:
        vpn_local_ip = ''

    v2ray = False
    v2ray_conf = []
    v2ray_tx = 0
    v2ray_rx = 0
    if os.path.isfile('/etc/v2ray/v2ray-server.json'):
        v2ray = True
        if not 'v2ray' in omr_config_data['users'][0][username]:
            with open('/etc/v2ray/v2ray-server.json') as _f:
                _v2 = json.load(_f)
            v2ray_key = next((c.get('id', '') for c in _v2['inbounds'][0].get('settings', {}).get('clients', []) if c.get('email') == username), '')
            v2ray_port = str(_v2['inbounds'][0].get('port', ''))
            v2ray_conf = { 'key': v2ray_key, 'port': v2ray_port}
            LOG.debug("modif_config_user for v2ray")
            modif_config_user(username, {'v2ray': v2ray_conf})
        else:
            v2ray_conf = omr_config_data['users'][0][username]['v2ray']
        # Every v2ray-* variant is served by the same v2ray process, so match
        # the name like /status does instead of only the bare 'v2ray'
        if checkIfProcessRunning('v2ray') and 'v2ray' in proxy:
            v2ray_tx = get_bytes_v2ray('tx',username)
            v2ray_rx = get_bytes_v2ray('rx',username)

    xray = False
    xray_conf = []
    xray_tx = 0
    xray_rx = 0
    if os.path.isfile('/etc/xray/xray-server.json'):
        xray = True
        stored_xray = omr_config_data['users'][0][username].get('xray')
        xray_conf = stored_xray if isinstance(stored_xray, dict) else {}
        # Read from xray-server.json each time, as shadowsocks-go: the copy
        # kept per user was only refreshed for whoever called /xray, and
        # every other router kept the transport, method and Reality of
        # before.
        try:
            with open('/etc/xray/xray-server.json') as _f:
                xray_conf = dict(xray_conf, **_xray_user_conf(username, json.load(_f)))
        except (OSError, ValueError, AttributeError) as e:
            LOG.debug("xray settings of %s not read (%s)", log_safe(username), e)
        xray_conf.setdefault('reverse_key', '')
        if xray_conf != stored_xray:
            LOG.debug("modif_config_user for xray")
            modif_config_user(username, {'xray': xray_conf})
        # Stored before each user had a reverse tunnel of its own (and the
        # primary's was replaced): give the router the uuid xray now has.
        if isinstance(xray_conf, dict):
            try:
                reverse_key = xray_user_reverse_key(username, omr_config_data['users'][0][username].get('userid'))
            except (OSError, ValueError, KeyError) as e:
                LOG.debug("xray reverse key of %s not available (%s)", log_safe(username), e)
                reverse_key = xray_conf.get('reverse_key', '')
            if reverse_key and xray_conf.get('reverse_key') != reverse_key:
                xray_conf = dict(xray_conf, reverse_key=reverse_key)
                modif_config_user(username, {'xray': xray_conf})
        # Same for xray-vless-reality, xray-vmess, xray-shadowsocks, ...
        if checkIfProcessRunning('xray') and 'xray' in proxy:
            xray_tx = get_bytes_xray('tx',username)
            xray_rx = get_bytes_xray('rx',username)

    shadowsocks_go = False
    shadowsocks_go_conf = []
    ss_go_tx = 0
    ss_go_rx = 0
    if os.path.isfile('/etc/shadowsocks-go/server.json'):
        shadowsocks_go = True
        # Read from server.json each time: a copy kept per user was only
        # refreshed for whoever called /shadowsocks-go, and every other
        # router kept being given the old port and protocol.
        try:
            with open('/etc/shadowsocks-go/server.json') as _f:
                _sg = json.load(_f)
        except (OSError, ValueError):
            _sg = {}
        _srv = next((s for s in _sg.get('servers', []) if s.get('name') == 'ss-2022'), {})
        shadowsocks_go_psk = _srv.get('psk', '')
        _listeners = _srv.get('tcpListeners', [{}])
        shadowsocks_go_port = _listeners[0].get('address', ':').rsplit(':', 1)[-1] if _listeners else ''
        shadowsocks_go_protocol = _srv.get('protocol', '')
        shadowsocks_go_upsk = ''
        if os.path.isfile('/etc/shadowsocks-go/upsks.json'):
            with open('/etc/shadowsocks-go/upsks.json') as _f:
                shadowsocks_go_upsk = json.load(_f).get(username, '')
        shadowsocks_go_conf= { 'password': shadowsocks_go_psk + ':' + shadowsocks_go_upsk, 'port': shadowsocks_go_port, 'protocol': shadowsocks_go_protocol }
        ss_go_txrx = get_bytes_ss_go(username)
        ss_go_tx = int(ss_go_txrx['downlinkBytes'])
        ss_go_rx = int(ss_go_txrx['uplinkBytes'])

    LOG.debug('Get config... mptcp')
    mptcp_version = mptcp_enabled = mptcp_checksum = '0'
    mptcp_path_manager = mptcp_scheduler = mptcp_syn_retries = ''
    mptcp_close_timeout = mptcp_pm_type = mptcp_stale_loss_cnt = mptcp_syn_retrans_before_tcp_fallback = ''
    if path.exists('/proc/sys/net/mptcp/mptcp_enabled'):
        mptcp_enabled = read_proc('/proc/sys/net/mptcp/mptcp_enabled')
        mptcp_checksum = read_proc('/proc/sys/net/mptcp/mptcp_checksum')
        mptcp_path_manager = read_proc('/proc/sys/net/mptcp/mptcp_path_manager')
        mptcp_scheduler = read_proc('/proc/sys/net/mptcp/mptcp_scheduler')
        mptcp_syn_retries = read_proc('/proc/sys/net/mptcp/mptcp_syn_retries')
        mptcp_version = read_proc('/proc/sys/net/mptcp/mptcp_version')
    elif path.exists('/proc/sys/net/mptcp/enabled'):
        mptcp_enabled = read_proc('/proc/sys/net/mptcp/enabled')
        mptcp_checksum = read_proc('/proc/sys/net/mptcp/checksum_enabled')
        if path.exists('/proc/sys/net/mptcp/scheduler'):
            mptcp_scheduler = read_proc('/proc/sys/net/mptcp/scheduler')
        if path.exists('/proc/sys/net/mptcp/path_manager'):
            mptcp_path_manager = read_proc('/proc/sys/net/mptcp/path_manager')
        if path.exists('/proc/sys/net/mptcp/pm_type'):
            mptcp_pm_type = read_proc('/proc/sys/net/mptcp/pm_type')
        if path.exists('/proc/sys/net/mptcp/syn_retries'):
            mptcp_syn_retries = read_proc('/proc/sys/net/mptcp/syn_retries')
        if path.exists('/proc/sys/net/mptcp/close_timeout'):
            mptcp_close_timeout = read_proc('/proc/sys/net/mptcp/close_timeout')
        if path.exists('/proc/sys/net/mptcp/stale_loss_cnt'):
            mptcp_stale_loss_cnt = read_proc('/proc/sys/net/mptcp/stale_loss_cnt')
        if path.exists('/proc/sys/net/mptcp/syn_retrans_before_tcp_fallback'):
            mptcp_syn_retrans_before_tcp_fallback = read_proc('/proc/sys/net/mptcp/syn_retrans_before_tcp_fallback')
        mptcp_version = '1'

    congestion_control = read_proc('/proc/sys/net/ipv4/tcp_congestion_control')

    LOG.debug('Get config... ipv6')
    # Stored only when missing: written again at every /config, each router
    # sync took the exclusive lock twice, every request of every worker waiting
    if 'ipv6_network' in omr_config_data:
        ipv6_network = omr_config_data['ipv6_network']
    else:
        ipv6_network = _iface_global_addr(IFACE6, 6)
        if ipv6_network != '':
            set_global_param('ipv6_network', ipv6_network)
    if 'ipv6_addr' in omr_config_data:
        ipv6_addr = omr_config_data['ipv6_addr']
    else:
        ipv6_addr = ipv6_network.split('/')[0] if ipv6_network else ''
        if ipv6_addr != '':
            set_global_param('ipv6_addr', ipv6_addr)
    LOG.debug('get server IPv4')
    ipv4_addr = _vps_ipv4(omr_config_data)

    with open('/proc/cpuinfo', 'r') as _f:
        vps_aes = 'aes' in _f.read()
    _uname = platform.uname()
    vps_kernel = _uname.release
    vps_machine = _uname.machine
    vps_omr_version = get_omr_version()
    vps_loadavg = ' '.join(read_proc('/proc/loadavg').split()[:3])
    vps_uptime = read_proc('/proc/uptime').split()[0]
    LOG.debug('get hostname')
    vps_domain = _vps_hostname(omr_config_data)
    #vps_domain = os.popen('dig -4 +short +times=3 +tries=1 -x ' + ipv4_addr + " | sed 's/\.$//'").read().rstrip()
    user_permissions = user_config.get('permissions', current_user.permissions)

    internet = True
    if 'internet' in omr_config_data and not omr_config_data['internet']:
        internet = False

    # Every user's own pair and ULA, as /vpnips wrote them. Users other than
    # userid 0 used to get userid 0's pair (fd00::a00:1|2) and no ULA: their
    # router took the other tunnel's addresses, and its set_vpn_ip, seeing
    # its ULA missing, POSTed /vpnips on every run. Until the router's first
    # /vpnips there is no file, and all three stay empty: the router keeps
    # what it has.
    localip6 = ''
    remoteip6 = ''
    ula = ''
    if os.path.isfile('/etc/openmptcprouter-vps-admin/omr-6in4/user' + str(userid)):
        with open('/etc/openmptcprouter-vps-admin/omr-6in4/user' + str(userid), "r") as omr6in4_file:
            for line in omr6in4_file:
                if 'LOCALIP6=' in line:
                    localip6 = line.replace(line[:9], '').rstrip()
                if 'REMOTEIP6=' in line:
                    remoteip6 = line.replace(line[:10], '').rstrip()
                if 'ULA=' in line:
                    ula = line.replace(line[:4], '').rstrip()

    vpn = _user_vpn(omr_config_data['users'][0][username])
    vpn_traffic_rx, vpn_traffic_tx = _user_vpn_traffic(username, userid, vpn)

    #vpn = current_user.vpn
    # Same list as /proxy_list: the router picks a name from here and posts it
    # straight back to /proxy, so it has to be built from the PROXY enum or a
    # name added on one side gets a 422 on the other (xray-vless-reality was
    # advertised here for two years while /proxy did not know it at all).
    available_proxy = _installed_proxy_types()
    if user_permissions == 'ro':
        del available_vpn
        available_vpn = [vpn]
        del available_proxy
        available_proxy = [proxy]

    localvpn = ""
    try:
        if any(iface.startswith('vpn') for iface in netifaces.interfaces()):
            localvpn = "vpn1"
    except OSError as exc:
        LOG.debug("config: could not enumerate interfaces for localvpn: %s", exc)

    lanips = ""
    if 'lanips' in omr_config_data['users'][0][username]:
        lanips = omr_config_data['users'][0][username]['lanips']

    alllanips = []
    client2client = False
    if 'client2client' in omr_config_data and omr_config_data['client2client']:
        client2client = True
        for users in omr_config_data['users'][0]:
            # [0] of an empty list was a 500 for every other router
            other_lanips = omr_config_data['users'][0][users].get('lanips') or []
            # Only a LAN /lan takes with client2client on: one stored while
            # it was off (0.0.0.0/0, 10.0.0.0/8) became a route on every router
            lan = _lan_network(other_lanips[0]) if other_lanips else None
            if lan is not None and not _lan_too_wide(lan) and users != username \
               and other_lanips[0] not in alllanips:
                alllanips.append(other_lanips[0])

    shorewall_redirect = "enable" if omr_config_data.get('bulk_redirect_v4') else "disable"
    LOG.debug('Get config: done')
    return {'vps': {'kernel': vps_kernel, 'machine': vps_machine, 'omr_version': vps_omr_version, 'loadavg': vps_loadavg, 'uptime': vps_uptime, 'aes': vps_aes}, 'lan': {'ips': lanips}, 'shadowsocks': {'traffic': ss_traffic, 'key': shadowsocks_key, 'port': shadowsocks_port, 'method': shadowsocks_method, 'fast_open': shadowsocks_fast_open, 'reuse_port': shadowsocks_reuse_port, 'no_delay': shadowsocks_no_delay, 'mptcp': shadowsocks_mptcp, 'ebpf': shadowsocks_ebpf, 'obfs': shadowsocks_obfs, 'obfs_plugin': shadowsocks_obfs_plugin, 'obfs_type': shadowsocks_obfs_type}, 'glorytun': {'key': glorytun_key, 'udp': {'host_ip': glorytun_udp_host_ip, 'client_ip': glorytun_udp_client_ip}, 'tcp': {'host_ip': glorytun_tcp_host_ip, 'client_ip': glorytun_tcp_client_ip}, 'port': glorytun_port, 'chacha': glorytun_chacha}, 'dsvpn': {'key': dsvpn_key, 'host_ip': dsvpn_host_ip, 'client_ip': dsvpn_client_ip, 'port': dsvpn_port}, 'openvpn': {'key': openvpn_key, 'client_key': openvpn_client_key, 'client_crt': openvpn_client_crt, 'client_ca': openvpn_client_ca, 'host_ip': openvpn_host_ip, 'client_ip': openvpn_client_ip, 'port': openvpn_port, 'cipher': openvpn_cipher},'wireguard': {'key': wireguard_key, 'host_ip': wireguard_host_ip, 'port': wireguard_port, 'psk': True, 'client_key': wireguard_client_key, 'client_ip': wireguard_client_ip, 'client_port': wireguard_client_port}, 'amneziawg': amneziawg, 'mlvpn': {'key': mlvpn_key, 'host_ip': mlvpn_host_ip, 'client_ip': mlvpn_client_ip,'timeout': mlvpn_timeout,'reorder_buffer_size': mlvpn_reorder_buffer_size,'loss_tolerence': mlvpn_loss_tolerence,'cleartext_data': mlvpn_cleartext_data}, 'mqvpn': {'key': mqvpn_key, 'host_ip': mqvpn_host_ip, 'client_ip': mqvpn_client_ip, 'fixed_ip': mqvpn_fixed_ip, 'routed': mqvpn_routed, 'port': mqvpn_port, 'scheduler': mqvpn_scheduler, 'fec_enable': mqvpn_fec_enable, 'fec_scheme': mqvpn_fec_scheme, 'reinjection_control': mqvpn_reinjection_control, 'reinjection_mode': mqvpn_reinjection_mode, 'cc': mqvpn_cc, 'path_mtu': mqvpn_path_mtu, 'pmtud': mqvpn_pmtud, 'tun_offload': mqvpn_tun_offload, 'tun_gro': mqvpn_tun_gro, 'reorder': mqvpn_reorder, 'reorder_rules': mqvpn_reorder_rules, 'pinned_pubkey': mqvpn_pinned_pubkey}, 'shorewall': {'redirect_ports': shorewall_redirect}, 'mptcp': {'enabled': mptcp_enabled, 'checksum': mptcp_checksum, 'path_manager': mptcp_path_manager, 'scheduler': mptcp_scheduler, 'syn_retries': mptcp_syn_retries, 'version': mptcp_version, 'close_timeout': mptcp_close_timeout, 'pm_type': mptcp_pm_type, 'stale_loss_cnt': mptcp_stale_loss_cnt, 'syn_retrans_before_tcp_fallback': mptcp_syn_retrans_before_tcp_fallback, 'bbr_loss_thresh': read_proc(_BBR_LOSS_THRESH)}, 'network': {'congestion_control': congestion_control, 'ipv6_network': ipv6_network, 'ipv6': ipv6_addr, 'ipv4': ipv4_addr, 'domain': vps_domain, 'internet': internet}, 'vpn': {'available': available_vpn, 'current': vpn, 'remoteip': vpn_remote_ip, 'localip': vpn_local_ip, 'rx': vpn_traffic_rx, 'tx': vpn_traffic_tx}, 'iperf': {'user': 'openmptcprouter', 'password': 'openmptcprouter', 'key': iperf3_key}, 'pihole': {'state': pihole}, 'user': {'name': username, 'permission': user_permissions}, 'ip6in4': {'localip': localip6, 'remoteip': remoteip6, 'ula': ula}, 'vxlan': get_vxlan_config(username, userid, omr_config_data), 'client2client': {'enabled': client2client, 'lanips': alllanips}, 'gre_tunnel': {'enabled': gre_tunnel, 'config': gre_tunnel_conf}, 'v2ray': {'enabled': v2ray, 'config': v2ray_conf, 'tx': v2ray_tx, 'rx': v2ray_rx},'xray': {'enabled': xray, 'config': xray_conf, 'tx': xray_tx, 'rx': xray_rx},'shadowsocks_go': {'enabled': shadowsocks_go, 'config': shadowsocks_go_conf,'tx': ss_go_tx, 'rx': ss_go_rx}, 'proxy': {'available': available_proxy, 'current': proxy}, 'softethervpn': {'enabled': softether, 'port': softether_port, 'password': softether_password, 'cipher': softether_cipher, 'host_ip': softether_host_ip, 'client_ip': softether_client_ip},'localvpn': localvpn}

# Set shadowsocks config
class OBFSPLUGIN(str, Enum):
    v2ray = "v2ray"
    obfs = "obfs"

class OBFSTYPE(str, Enum):
    tls = "tls"
    http = "http"


class ShadowsocksConfigparams(BaseModel):
    port: int = Query(..., gt=0, le=65535)
    method: str
    fast_open: bool
    reuse_port: bool
    no_delay: bool
    mptcp: bool = Query(True, title="Enable/Disable MPTCP support")
    obfs: bool = Query(False, title="Enable/Disable obfuscation support")
    obfs_plugin: OBFSPLUGIN = Query("v2ray", title="Choose obfuscation plugin")
    obfs_type: OBFSTYPE = Query("tls", title="Choose obfuscation method")
    key: str

def _shadowsocks_port_error(data, user, port):
    """Why *user* can't set the key of shadowsocks-libev port *port* (data:
    manager.json), None if it can. The port of another user would have taken
    over its key, and been recorded as this user's: removing this user then
    removed the other's port. Only the main router (or the administrator)
    picks a new port, another user keeps the one /add_user gave it."""
    omr_config_data = read_omr_config()
    users = (omr_config_data.get('users') or [{}])[0]
    for other, ucfg in users.items():
        if other != user.username and str(ucfg.get('shadowsocks_port')) == str(port):
            return 'Port already used by another user'
    # A new port only: a key posted again for the one it has stays accepted
    if str(port) != str((users.get(user.username) or {}).get('shadowsocks_port')):
        vxlan_users = _vxlan_port_users(port, omr_config_data) if str(port).isdigit() else []
        if vxlan_users:
            return 'Port used by the VXLAN of: ' + ', '.join(vxlan_users)
        # As /add_user checks it: sshd's, this API's, a proxy's or MQVPN's
        # port, or a suspended user's, and ss-server could not bind it (the
        # main router's shadowsocks down). Not the ports manager.json gives
        # ss-server already (port_key's, its own port_conf ones).
        mine = set(data.get('port_key') or {}) | {
            p for p, c in (data.get('port_conf') or {}).items()
            if isinstance(c, dict) and str(c.get('userid')) == str(user.userid)}
        if str(port).isdigit() and str(port) not in mine:
            busy = _ss_ports_in_use(users)
            for proto in ('tcp', 'udp'):
                busy |= {p for first, last in _configured_server_ports(proto) for p in range(first, last + 1)}
            if int(port) in busy:
                return 'Port already used on the server'
    conf = (data.get('port_conf') or {}).get(str(port))
    if isinstance(conf, dict) and conf.get('userid') is not None and str(conf['userid']) != str(user.userid):
        return 'Port already used by another user'
    if not _is_server_admin(user):
        own = users.get(user.username, {}).get('shadowsocks_port')
        if own is None or str(own) != str(port):
            return 'Only the administrator or the main router can change the Shadowsocks port'
        if 'port_conf' in data and conf is None:
            return 'Port not set up for this user'
    return None

def _ss_manager_command(command):
    """Send one command to ss-manager's UDP control socket."""
    try:
        ss_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ss_socket.settimeout(1)
        ss_socket.sendto(command.encode(), ("127.0.0.1", 8839))
    except socket.timeout as err:
        LOG.debug("Shadowsocks manager timeout (" + str(err) + ")")
    except socket.error as err:
        LOG.debug("Shadowsocks manager error (" + str(err) + ")")

def _ss_manager_readd(port, conf):
    """Restart the ss-server of one port with its new key (conf: its
    port_conf entry, or just the key), not ss-manager and every user's."""
    if not isinstance(conf, dict):
        conf = {'key': conf}
    _ss_manager_command('remove: ' + json.dumps({'server_port': int(port)}))
    command = {'server_port': int(port), 'key': conf.get('key', '')}
    if conf.get('local_address'):
        command['local_addr'] = conf['local_address']
    _ss_manager_command('add: ' + json.dumps(command))

# OMR's ss-manager writes the key back into each ss-server's JSON config
# without escaping it: a '"' would add keys (plugin, acl...) of its own.
_SS_KEY_RE = re.compile(r'[^"\\\x00-\x1f\x7f]{1,256}')
# The method too, and the cipher names are all like this.
_SS_METHOD_RE = re.compile(r'[A-Za-z0-9-]{1,64}')

@app.post('/shadowsocks', summary="Modify Shadowsocks-libev configuration")
def shadowsocks(*, params: ShadowsocksConfigparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'shadowsocks'}
    if not os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        return {'result': 'warning', 'reason': 'Shadowsocks-lib not installed', 'route': 'shadowsocks'}
    if params.key is not None and not _SS_KEY_RE.fullmatch(params.key):
        return {'result': 'error', 'reason': 'Invalid key', 'route': 'shadowsocks'}
    if params.method is not None and not _SS_METHOD_RE.fullmatch(params.method):
        return {'result': 'error', 'reason': 'Invalid method', 'route': 'shadowsocks'}
    # manager.json is every user's, and /add_user, /remove_user write it
    # too: two writers each lost the other's key or port.
    with _omr_config_lock():
        return _shadowsocks_locked(params, current_user)

def _shadowsocks_locked(params, current_user):
    ipv6_network = _iface_global_addr(IFACE6, 6)
    initial_md5 = hashlib.md5(file_as_bytes('/etc/shadowsocks-libev/manager.json')).hexdigest()
    with open('/etc/shadowsocks-libev/manager.json') as f:
        content = f.read()
    try:
        data = _json_loads(content)
    except ValueError as e:
        data = {'timeout': 600, 'verbose': 0, 'prefer_ipv6': False}
    #key = data["key"]
    if 'timeout' in data:
        timeout = data["timeout"]
    else:
        timeout = 600
    if 'verbose' in data:
        verbose = data["verbose"]
    else:
        verbose = 0
    # Older manager configurations do not contain this optional setting.
    prefer_ipv6 = data.get("prefer_ipv6", False)
    port = params.port
    method = params.method
    fast_open = params.fast_open
    reuse_port = params.reuse_port
    no_delay = params.no_delay
    mptcp = params.mptcp
    obfs = params.obfs
    obfs_plugin = params.obfs_plugin
    obfs_type = params.obfs_type
    ebpf = 0
    key = params.key
    error = _shadowsocks_port_error(data, current_user, port)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'shadowsocks'}
    if 'port_key' in data:
        portkey = data["port_key"]
        portkey[str(port)] = key
    if 'port_conf' in data:
        portconf = data["port_conf"]
        portconf.setdefault(str(port), {'userid': current_user.userid})['key'] = key
    if not _is_server_admin(current_user):
        # The key of its own port only: the method, plugin and options of
        # manager.json are every user's.
        if 'port_key' not in data and 'port_conf' not in data:
            return {'result': 'error', 'reason': 'Config file not readable', 'route': 'shadowsocks'}
        _atomic_write_json('/etc/shadowsocks-libev/manager.json', data)
        if hashlib.md5(file_as_bytes('/etc/shadowsocks-libev/manager.json')).hexdigest() == initial_md5:
            return {'result': 'done', 'reason': 'no changes', 'route': 'shadowsocks'}
        # Its own port only: a restart of ss-manager cut every user's
        # connections, as often as a router posted a new key.
        _ss_manager_readd(port, (data.get('port_conf') or {}).get(str(port)) or key)
        return {'result': 'done', 'reason': 'changes applied', 'route': 'shadowsocks'}
    if port is None or method is None or fast_open is None or reuse_port is None or no_delay is None or key is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'shadowsocks'}
    if 'port_key' not in data and 'port_conf' not in data:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'shadowsocks'}
    omr_config_data = read_omr_config()
    users = (omr_config_data.get('users') or [{}])[0]
    old_port = (users.get(current_user.username) or {}).get('shadowsocks_port')
    if old_port is not None and str(old_port) != str(port) and \
       not any(other != current_user.username and str(ucfg.get('shadowsocks_port')) == str(old_port)
               for other, ucfg in users.items()):
        # The old port kept listening with the old key.
        if 'port_key' in data:
            portkey.pop(str(old_port), None)
        if 'port_conf' in data:
            old_conf = portconf.get(str(old_port))
            if isinstance(old_conf, dict) and str(old_conf.get('userid')) in ('None', str(current_user.userid)):
                portconf.pop(str(old_port), None)
    else:
        old_port = None
    LOG.debug("modif_config_user for shadowsocks_port")
    modif_config_user(current_user.username, {'shadowsocks_port': port})

    #ipv4_addr = os.popen('wget -4 -qO- -T 2 http://ip.openmptcprouter.com').read().rstrip()
    vps_domain = _vps_hostname(omr_config_data)

    if 'port_key' in data:
        if ipv6_network == '':
            if obfs:
                if obfs_plugin == "v2ray":
                    if obfs_type == "tls":
                        if vps_domain == '':
                            shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls'}
                        else:
                            shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server'}
                else:
                    if obfs_type == 'tls':
                        if vps_domain == '':
                            shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400'}
                        else:
                            shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=http;mptcp;fast-open;t=400'}
            else:
                shadowsocks_config = {'server': '0.0.0.0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl'}
        else:
            if obfs:
                if obfs_plugin == "v2ray":
                    if obfs_type == "tls":
                        if vps_domain == '':
                            shadowsocks_config = {'server': '::0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls'}
                        else:
                            shadowsocks_config = {'server': '::0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '::0', 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server'}
                else:
                    if obfs_type == 'tls':
                        if vps_domain == '':
                            shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400'}
                        else:
                            shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=http;mptcp;fast-open;t=400'}
            else:
                shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_key': portkey, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl'}
    else:
        if ipv6_network == '':
            if obfs:
                if obfs_plugin == "v2ray":
                    if obfs_type == "tls":
                        if vps_domain == '':
                            shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls'}
                        else:
                            shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server'}
                else:
                    if obfs_type == 'tls':
                        if vps_domain == '':
                            shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400'}
                        else:
                            shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=http;mptcp;fast-open;t=400'}
            else:
                shadowsocks_config = {'server': '0.0.0.0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl'}
        else:
            if obfs:
                if obfs_plugin == "v2ray":
                    if obfs_type == "tls":
                        if vps_domain == '':
                            shadowsocks_config = {'server': '::0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls'}
                        else:
                            shadowsocks_config = {'server': '::0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server;tls;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': '::0', 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/v2ray-plugin', 'plugin_opts': 'server'}
                else:
                    if obfs_type == 'tls':
                        if vps_domain == '':
                            shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400'}
                        else:
                            shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=tls;mptcp;fast-open;t=400;host=' + vps_domain}
                    else:
                        shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl', 'plugin': '/usr/local/bin/obfs-server', 'plugin_opts': 'obfs=http;mptcp;fast-open;t=400'}
            else:
                shadowsocks_config = {'server': ('[::0]', '0.0.0.0'), 'port_conf': portconf, 'local_port': 1081, 'mode': 'tcp_and_udp', 'timeout': timeout, 'method': method, 'verbose': verbose, 'ipv6_first': True, 'prefer_ipv6': prefer_ipv6, 'fast_open': fast_open, 'no_delay': no_delay, 'reuse_port': reuse_port, 'mptcp': mptcp, 'ebpf': ebpf, 'acl': '/etc/shadowsocks-libev/local.acl'}

    _atomic_write_json('/etc/shadowsocks-libev/manager.json', shadowsocks_config)
    final_md5 = hashlib.md5(file_as_bytes('/etc/shadowsocks-libev/manager.json')).hexdigest()
    if initial_md5 != final_md5:
        _restart_service("shadowsocks-libev-manager@manager.service")
    error = _fw_open_service_port(current_user, port, 'shadowsocks', (('tcp', 4), ('udp', 4)))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'shadowsocks'}
    if old_port is not None and str(old_port) != str(port):
        shorewall_del_port(current_user.username, str(old_port), 'tcp', 'shadowsocks')
        shorewall_del_port(current_user.username, str(old_port), 'udp', 'shadowsocks')
    if initial_md5 != final_md5:
        return {'result': 'done', 'reason': 'changes applied', 'route': 'shadowsocks'}
    return {'result': 'done', 'reason': 'no changes', 'route': 'shadowsocks'}

class ShadowsocksGoConfigparams(BaseModel):
    port: int = Query(..., gt=0, le=65535)
    method: str
    fast_open: bool
    reuse_port: bool
    mptcp: bool = Query(True, title="Enable/Disable MPTCP support")
    #key: str

# The 2022 methods shadowsocks-go has, for the 32-byte keys of the installer
SS_GO_METHODS = {
    '2022-blake3-aes-256-gcm': '2022-blake3-aes-256-gcm',
    '2022-blake3-aes-128-gcm': '2022-blake3-aes-256-gcm',
}

@app.post('/shadowsocks-go', summary="Modify Shadowsocks-Go configuration")
@_serialise_config_write   # the port checks and the write, as one step
def shadowsocks_go(*, params: ShadowsocksGoConfigparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'shadowsocks-go'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('shadowsocks-go')
    if not os.path.isfile('/etc/shadowsocks-go/server.json'):
        return {'result': 'warning', 'reason': 'Shadowsocks-go not installed', 'route': 'shadowsocks-go'}

    initial_md5 = hashlib.md5(file_as_bytes('/etc/shadowsocks-go/server.json')).hexdigest()
    with open('/etc/shadowsocks-go/server.json') as f:
        content = f.read()
    try:
        data = _json_loads(content)
    except ValueError as e:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'shadowsocks-go'}
    port = params.port
    # If method is aes 128 then key need to be length 16 instead of 32, so force aes-256-gcm for now.
    # Any other written as is: shadowsocks-go refused its config, down for every router
    method = SS_GO_METHODS.get(params.method)
    if method is None:
        return {'result': 'error', 'reason': 'Invalid method', 'route': 'shadowsocks-go'}
    try:
        old_port = str(data["servers"][0]["tcpListeners"][0].get("address", ":")).rsplit(':', 1)[-1]
    except (KeyError, IndexError, TypeError, AttributeError):
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'shadowsocks-go'}
    if str(port) != old_port:
        # Moved onto a port ss-server, a proxy, MQVPN or a VXLAN has, or a
        # router redirects: it could not bind it, or never got a connection
        omr_config_data = read_omr_config()
        users = (omr_config_data.get('users') or [{}])[0]
        for proto in ('tcp', 'udp'):
            redirected = _port_redirected_by(omr_config_data, port, proto)
            if redirected:
                return {'result': 'error', 'reason': 'Port redirected by: ' + ', '.join(redirected), 'route': 'shadowsocks-go'}
        vxlan_users = _vxlan_port_users(port, omr_config_data)
        if vxlan_users:
            return {'result': 'error', 'reason': 'Port used by the VXLAN of: ' + ', '.join(vxlan_users), 'route': 'shadowsocks-go'}
        if port in _ss_configured_ports(users) or any(
                a <= port <= b for proto in ('tcp', 'udp')
                for a, b in _listening_ports(proto, ('shadowsocks-go',)) + _configured_server_ports(proto)):
            return {'result': 'error', 'reason': 'Port used by the server', 'route': 'shadowsocks-go'}
    fast_open = params.fast_open
    reuse_port = params.reuse_port
    mptcp = params.mptcp
    #key = params.key
    LOG.debug("modif_config_user for shadowsocks-go port")
    _srv = next((s for s in data.get('servers', []) if s.get('name') == 'ss-2022'), {})
    shadowsocks_go_psk = _srv.get('psk', '')
    shadowsocks_go_upsk = ''
    if os.path.isfile('/etc/shadowsocks-go/upsks.json'):
        with open('/etc/shadowsocks-go/upsks.json') as _f:
            shadowsocks_go_upsk = json.load(_f).get(current_user.username, '')
    shadowsocks_go_conf= { 'password': shadowsocks_go_psk + ':' + shadowsocks_go_upsk, 'port': port, 'protocol': method }
    modif_config_user(current_user.username, {'shadowsocks-go': shadowsocks_go_conf})
    data["servers"][0]["tcpListeners"][0]["address"] = ":" + str(port)
    data["servers"][0]["tcpListeners"][0]["fastOpen"] = fast_open
    data["servers"][0]["listenerTFO"] = fast_open
    data["servers"][0]["tcpListeners"][0]["reusePort"] = reuse_port
    data["servers"][0]["tcpListeners"][0]["multipath"] = mptcp
    data["servers"][0]["protocol"] = method
    #data.servers[0].psk = key
    _atomic_write_json('/etc/shadowsocks-go/server.json', data)
    final_md5 = hashlib.md5(file_as_bytes('/etc/shadowsocks-go/server.json')).hexdigest()
    if initial_md5 != final_md5:
        _restart_service("shadowsocks-go.service")
    error = _fw_open_service_port(current_user, port, 'shadowsocks-go', (('tcp', 4), ('udp', 4)))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'shadowsocks-go'}
    if old_port.isdigit() and old_port != str(port):
        _fw_service_port_del(old_port, 'tcp', 'shadowsocks-go')
        _fw_service_port_del(old_port, 'udp', 'shadowsocks-go')
    if initial_md5 != final_md5:
        return {'result': 'done', 'reason': 'changes applied', 'route': 'shadowsocks-go'}
    return {'result': 'done', 'reason': 'no changes', 'route': 'shadowsocks-go'}

# Firewall config (nftables-backed -- see the nft engine block above
# shorewall_add_port; Shorewall itself no longer creates any firewall
# rules). New code should use these /firewall* routes; the /shorewall*
# routes below are kept as deprecated aliases so older routers/clients
# still calling them keep working.
class IPPROTO(str, Enum):
    ipv4 = "ipv4"
    ipv6 = "ipv6"
    any = "any"

def _fw_families(ipproto):
    """Address families an `ipproto` value covers.

    LuCI's "Restrict to address family = IPv4 and IPv6" stores family='any'
    in uci and the router's `_vps_firewall_redirect_port` passes that value
    straight to us, so 'any' has to be accepted here and mean *both*. It
    used to be rejected by the enum with a 422 nobody checked (the router
    never looks at the API result), so the port was silently never opened.
    Everything below also used to read "not ipv4" as IPv6, which made 'any'
    consult the wrong family even where it got that far."""
    if ipproto == IPPROTO.any:
        return (4, 6)
    if ipproto == IPPROTO.ipv6:
        return (6,)
    return (4,)

class FirewallAllparams(BaseModel):
    redirect_ports: str = Query(..., title="Port or ports range")
    ipproto: IPPROTO = Query("ipv4", title="Protocol IP to apply changes")

ShorewallAllparams = FirewallAllparams  # deprecated alias, kept for compatibility

def _firewall_set(params, current_user, route):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': route}
    if not _is_server_admin(current_user):
        return _server_wide_refusal(route)
    state = params.redirect_ports
    if state is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': route}
    for family in _fw_families(params.ipproto):
        set_global_param('bulk_redirect_v4' if family == 4 else 'bulk_redirect_v6', state == 'enable')
    _nft_sync_ports()
    return {'result': 'done', 'reason': 'changes applied'}

@app.post('/firewall', summary="Redirect all ports from Server to router")
def firewall(*, params: FirewallAllparams, current_user: User = Depends(get_current_user)):
    return _firewall_set(params, current_user, 'firewall')

@app.post('/shorewall', summary="Redirect all ports from Server to router (deprecated alias for /firewall, kept for compatibility)")
def shorewall(*, params: ShorewallAllparams, current_user: User = Depends(get_current_user)):
    return _firewall_set(params, current_user, 'shorewall')

class FirewallListparams(BaseModel):
    name: str
    ipproto: IPPROTO = Query("ipv4", title="Protocol IP to list")
    username: Optional[str] = Query(None, pattern=USERNAME_PATTERN, title="Admin only: the user to list the rules of")

ShorewallListparams = FirewallListparams  # deprecated alias, kept for compatibility

def _legacy_fw_line(username, entry):
    """Render one fw_ports entry in the exact line layout the Shorewall-era
    omr-admin wrote to /etc/shorewall/rules (and /shorewalllist returned
    verbatim).

    The router's openmptcprouter-vps init script still parses that layout:
    `_vps_firewall_redirect_port` looks for the substring
    "<port>\t# OMR <user> redirect router <port> port <proto>" to know a
    port is already handled, and `_vps_firewall_close_port` reads the awk
    columns ($1 type, $2 net[:source-host], $4 proto, $5 port, $6 "-",
    $7 original-destination, " --- " comment) to decide what to close. The
    nftables migration replaced this with a free-form summary line, so the
    router never recognised its own ports: every set_vps_firewall pass
    re-issued /shorewallopen for every port (config rewrite + user_dnat/
    user_accept chain flush each time) and then fired a /shorewallclose
    with garbage columns for every line, while ports removed on the router
    were never closed here. Keep this byte-compatible."""
    fwtype = entry.get('fwtype', 'ACCEPT')
    if fwtype not in ('ACCEPT', 'DNAT'):
        return None
    name = entry.get('name', '')
    port = str(entry.get('port', ''))
    proto = entry.get('proto', 'tcp')
    source_dip = entry.get('source_dip', '') or ''
    dest_ip = entry.get('dest_ip', '') or ''
    vpn = entry.get('vpn', 'default') or 'default'
    gencomment = entry.get('comment', '') or ''
    verb = 'open' if fwtype == 'ACCEPT' else 'redirect'
    dest = '$FW\t' if fwtype == 'ACCEPT' else ('vpn:$OMR_ADDR' if vpn == 'default' else 'vpn:' + vpn)
    if source_dip == '' and dest_ip == '':
        return f'{fwtype}\t\tnet\t\t{dest}\t{proto}\t{port}\t# OMR {username} {verb} {name} port {proto}{gencomment}\n'
    net = 'net'
    comment = ''
    if source_dip != '':
        comment = ' to ' + source_dip
    if dest_ip != '':
        comment = comment + ' from ' + dest_ip
        net = 'net:' + dest_ip
    return f'{fwtype}\t\t{net}\t\t{dest}\t{proto}\t{port}\t-\t{source_dip}\t# OMR {username} {verb} {name} port {proto}{comment}{gencomment}\n'

def _firewall_list(params, current_user, route):
    name = params.name
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': route}
    user, error = _target_user(current_user, params.username, route)
    if error:
        return error
    # `name` here is historically the verb ("open" or "redirect"), not a
    # service name -- matches shorewall_add_port's fwtype ('ACCEPT'/'DNAT').
    families = _fw_families(params.ipproto)
    config_data = read_omr_config()
    entries = config_data.get('users', [{}])[0].get(user.username, {}).get('fw_ports', []) if config_data else []
    # Same selection the Shorewall-era implementation did on the rules file:
    # keep every line carrying "# OMR <user> <name>", where <name> is the
    # verb + name prefix the router asks for ("redirect router", "open
    # router"), so installer-opened services with other names never end up
    # in the router's "close what I don't know" pass.
    needle = f'# OMR {user.username} {name}'
    fwlist = []
    for entry in entries:
        if entry.get('family', 4) not in families:
            continue
        line = _legacy_fw_line(user.username, entry)
        # ipproto='any' walks both families and the legacy line layout has
        # no family column, so a port opened for both renders twice: keep
        # the list as the router expects it, one line per rule it knows.
        if line and needle in line and line not in fwlist:
            fwlist.append(line)
    return {'list': fwlist}

@app.post('/firewalllist', summary="Display all OpenMPTCProuter firewall rules")
def firewall_list(*, params: FirewallListparams, current_user: User = Depends(get_current_user)):
    return _firewall_list(params, current_user, 'firewalllist')

@app.post('/shorewalllist', summary="Display all OpenMPTCProuter rules in Shorewall config (deprecated alias for /firewalllist, kept for compatibility)")
def shorewall_list(*, params: ShorewallListparams, current_user: User = Depends(get_current_user)):
    return _firewall_list(params, current_user, 'shorewalllist')

@app.get('/firewall_rules', summary="Admin: list every user's port redirections and open ports")
def firewall_rules(current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'firewall_rules'}
    data = read_omr_config()
    if not data or 'users' not in data:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'firewall_rules'}
    # Each as /firewallclose takes it back: /firewalllist's lines have no
    # family, and a name or a comment in them can look like the rest.
    users = {}
    # The administrator's too: the service ports /openvpn, /mqvpn... open
    # for it (_fw_open_service_port)
    for username, udata in data['users'][0].items():
        users[username] = [{'name': entry.get('name', ''), 'port': str(entry.get('port', '')), 'proto': entry.get('proto', 'tcp'),
                            'fwtype': entry.get('fwtype', 'ACCEPT'), 'ipproto': 'ipv6' if entry.get('family', 4) == 6 else 'ipv4',
                            'source_dip': entry.get('source_dip') or '', 'source_ip': entry.get('dest_ip') or '',
                            'comment': (entry.get('comment') or '').removeprefix(' --- ')}
                           for entry in udata.get('fw_ports') or []]
    return {'result': 'done', 'users': users}

class Firewallparams(BaseModel):
    name: str
    port: str
    proto: str
    fwtype: str
    ipproto: IPPROTO = Query("ipv4", title="Protocol IP for changes")
    source_dip: str = ""
    source_ip: str = ""
    comment: str = ""
    username: Optional[str] = Query(None, pattern=USERNAME_PATTERN, title="Admin only: the user to change the rules of")

Shorewallparams = Firewallparams  # deprecated alias, kept for compatibility

def _public_ip_owner(omr_config_data, address):
    """The user a public IP of the VPS is dedicated to (/add_user ips), None
    if none. Not the GRE tunnels: the main router has one on every public
    IP, those of the other users included."""
    owners = _public_ip_owners(omr_config_data, address)
    return owners[0] if owners else None

def _public_ip_owners(omr_config_data, address, contained=False):
    """Every user with a public IP of the VPS dedicated to it that *address*
    (an IP or a network) overlaps, or with *contained* lies within. A
    network can cover the IPs of several users: 0.0.0.0/0 is everyone's."""
    net = _ip_network(address)
    owners = []
    if net is None:
        return owners
    for username, udata in ((omr_config_data.get('users') or [{}])[0]).items():
        for ip in udata.get('public_ips') or []:
            other = _ip_network(ip) if isinstance(ip, str) else None
            if other is None or net.version != other.version:
                continue
            if net.subnet_of(other) if contained else net.overlaps(other):
                owners.append(username)
                break
    return owners

def _process_name(pid):
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError):
        return None

def _net_connections(kind):
    """psutil.net_connections(kind), listed once per hold of the config
    lock: one /vxlan request listed every socket of the VPS three times
    with it held."""
    memo = getattr(_omr_config_lock_state, 'sockets', None)
    if memo is None:
        return psutil.net_connections(kind=kind)
    if kind not in memo:
        memo[kind] = psutil.net_connections(kind=kind)
    return memo[kind]

def _listening_ports(proto, skip_processes=(), skip_kernel=False):
    """[(port, port)] of what listens now with *proto* on more than the
    loopback, but the sockets of the processes named in *skip_processes*,
    and with *skip_kernel* the kernel's own (VXLAN, WireGuard: no pid)."""
    spans = []
    if proto not in ('tcp', 'udp'):
        return spans
    try:
        for conn in _net_connections(proto):
            if not conn.laddr or (proto == 'tcp' and conn.status != psutil.CONN_LISTEN) or \
               (proto == 'udp' and conn.raddr):
                continue
            try:
                if ipaddress.ip_address(conn.laddr.ip.split('%')[0]).is_loopback:
                    continue
            except ValueError:
                pass  # not an address we know: count it
            if skip_processes and conn.pid and _process_name(conn.pid) in skip_processes:
                continue
            if skip_kernel and not conn.pid:
                continue
            spans.append((conn.laddr.port, conn.laddr.port))
    except (psutil.Error, OSError):
        pass  # can't list the sockets
    return spans

def _server_ports(proto):
    """[(first, last)] of the ports the VPS itself uses with *proto*, on more
    than the loopback: what listens now, and what the proxies and MQVPN are
    configured to listen on even while stopped."""
    return _listening_ports(proto) + _configured_server_ports(proto)

def _configured_server_ports(proto):
    """[(first, last)] of the ports the proxies and MQVPN are configured to
    listen on with *proto*, on more than the loopback, running or not."""
    spans = []
    for config in PROXY_REDIRECT_CONFIGS.values():
        try:
            with open(config) as f:
                inbounds = json.load(f).get('inbounds', [])
        except (OSError, ValueError, AttributeError):
            continue
        for inbound in inbounds:
            listen = str(inbound.get('listen') or '0.0.0.0')
            if listen.startswith('127.') or listen == '::1' or proto not in _proxy_inbound_networks(inbound):
                continue
            spans.extend(_proxy_inbound_ports(inbound))
    if proto == 'udp' and os.path.isfile(MQVPN_SERVER_FILE):
        mqvpn_port = _mqvpn_listen_port()
        if mqvpn_port is not None:
            spans.append((mqvpn_port,) * 2)
    return spans

def _dnat_entries(omr_config_data, proto, first, last, families=None, exclude=None):
    """(username, entry) of the DNAT redirects of *proto* whose ports meet
    first-last, of every user but *exclude*, and of *families* when given."""
    for username, udata in ((omr_config_data.get('users') or [{}])[0]).items():
        if username == exclude or not isinstance(udata, dict):
            continue
        for entry in udata.get('fw_ports') or []:
            if entry.get('fwtype') != 'DNAT' or entry.get('proto') != proto or \
               (families is not None and entry.get('family') not in families):
                continue
            span = _proxy_port_range(entry.get('port', ''))
            if span and span[0] <= last and first <= span[1]:
                yield username, entry

def _fw_dnat_error(omr_config_data, username, port, proto, families, source_dip):
    """Why a router other than the main one can't redirect port/proto (on
    source_dip, or every public IP of the VPS without), None if it can.
    The first DNAT rule matching a connection wins, before the VPS sees it:
    a redirect of a port another user redirects took that user's traffic,
    one of a port the server uses (MQVPN's udp/443, VLESS Reality's tcp/443,
    a proxy redirect...) took it from every user."""
    first, last = _proxy_port_range(port)
    def dedicated(address):
        # Within a dedicated IP, not just overlapping one: a network
        # around it (0.0.0.0/0) is on the shared IPs as well.
        return bool(address) and bool(_public_ip_owners(omr_config_data, address, contained=True))
    if not dedicated(source_dip) and _bulk_redirect_takes(omr_config_data, first, families):
        return 'Port already redirected by another user'
    for _other, entry in _dnat_entries(omr_config_data, proto, first, last, families, exclude=username):
        other_dip = entry.get('source_dip', '')
        if source_dip and other_dip:
            a, b = _ip_network(source_dip), _ip_network(other_dip)
            if a is None or b is None or a.version != b.version or not a.overlaps(b):
                continue
        elif dedicated(source_dip) or dedicated(other_dip):
            # A redirect without address leaves out the dedicated IPs.
            continue
        return 'Port already redirected by another user'
    # The user's own dedicated IP is only its own routers' business.
    if not dedicated(source_dip):
        if any(a <= last and first <= b for a, b in _server_ports(proto)):
            return 'Port used by the server'
    return None

def _bulk_redirect_takes(omr_config_data, first, families=(4, 6)):
    """True if the main router's bulk redirect (/firewall redirect_ports),
    loaded before every user's DNAT, takes ports from *first* on the shared
    IPs in one of *families*: another user's DNAT or proxy redirect there
    answered "done" and never got a connection."""
    return first <= 64999 and any(omr_config_data.get('bulk_redirect_v%d' % family) for family in families)

def _port_redirected_by(omr_config_data, port, proto, last=None):
    """Users whose DNAT takes *port* (to *last*)/*proto* on the shared IPs of the VPS
    (their dedicated IPs are theirs): user_dnat rewrites it before the VPS
    sees it, so a service of the server moved or turned on there was
    unreachable for every user, with nothing to tell. The reverse of the
    'Port used by the server' check of _fw_dnat_error, every family: the
    server's services listen on both."""
    return sorted({username for username, entry in _dnat_entries(omr_config_data, proto, port, port if last is None else last)
                   if not (entry.get('source_dip') and
                           _public_ip_owners(omr_config_data, entry['source_dip'], contained=True))})

def _firewall_open(params, current_user, route):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': route}
    user, error = _target_user(current_user, params.username, route)
    if error:
        return error
    # The checks against the other users' entries and the write together.
    with _omr_config_lock():
        return _firewall_open_locked(params, user, route)

def _firewall_open_locked(params, current_user, route):
    omr_config_data = read_omr_config()
    if current_user.username not in omr_config_data.get('users', [{}])[0]:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': route}
    name = params.name
    port = params.port
    proto = params.proto
    fwtype = params.fwtype
    source_dip = params.source_dip
    source_ip = params.source_ip
    comment = params.comment
    if comment != '':
        comment = ' --- ' + comment
    vpn = "default"
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': route}
    # Kept in the config and listed back by /firewalllist one per line.
    if len(name) > FW_NAME_MAX_LEN or len(params.comment) > FW_NAME_MAX_LEN or \
       any(not c.isprintable() for c in name + params.comment):
        return {'result': 'error', 'reason': 'Invalid name or comment', 'route': route}
    if fwtype in ('ACCEPT', 'DNAT'):
        # Unsupported fwtypes are ignored further down, as they always were.
        error = _fw_entry_error(port, proto, fwtype, source_dip, source_ip)
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
    if source_dip and set(_public_ip_owners(omr_config_data, source_dip)) - {current_user.username}:
        # The public IP another user has to itself (/add_user ips):
        # redirecting its ports would take that user's traffic.
        return {'result': 'error', 'reason': 'Address used by another user', 'route': route}
    families = _fw_families(params.ipproto)
    if params.ipproto == IPPROTO.any:
        # 'any' means "whatever applies", not "write a broken rule": an
        # address restriction pins the rule to the family of that literal.
        # Rendering e.g. `meta nfproto ipv6 ip6 daddr 1.2.3.4` would make
        # the whole user_accept/user_dnat flush fail (one nft transaction),
        # taking every other port with it.
        wanted = [_addr_family(addr) for addr in (source_dip, source_ip)]
        families = tuple(f for f in families if all(w in (None, f) for w in wanted))
    if fwtype == 'DNAT' and families and not _is_server_admin(current_user):
        error = _fw_dnat_error(omr_config_data, current_user.username, str(port), proto, families, source_dip)
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
    previous_ports = copy.deepcopy(omr_config_data['users'][0][current_user.username].get('fw_ports', []))
    if 4 in families:
        source_net = _ip_network(source_dip) if source_dip else None
        for tunnel in (omr_config_data['users'][0][current_user.username].get('gre_tunnels') or {}).values():
            tunnel_ip = _ip_network(tunnel.get('public_ip') or '')
            if source_net is not None and tunnel_ip is not None and tunnel_ip == source_net and tunnel.get('remote_ip'):
                vpn = tunnel['remote_ip']
        error = shorewall_add_port(current_user, str(port), proto, name, fwtype, source_dip, source_ip, vpn, comment)
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
    if 6 in families:
        # GRE tunnels are IPv4-only, so the lookup above never applies to
        # the v6 rule: pass 'default' explicitly (not `vpn`, which the v4
        # branch may just have set) so `comment` lands in
        # shorewall6_add_port's actual gencomment slot instead of silently
        # taking vpn's position.
        error = shorewall6_add_port(current_user, str(port), proto, name, fwtype, source_dip, source_ip, 'default', comment)
        if error:
            # The IPv4 rule of the same request is taken back: kept live
            # with an error answered (the IPv6 one past the entries limit,
            # refused by nft), the router retried it at every sync, half
            # applied for good.
            if 4 in families and (read_omr_config()['users'][0].get(current_user.username) or {}).get('fw_ports', []) != previous_ports:
                modif_config_user(current_user.username, {'fw_ports': previous_ports})
                _nft_sync_ports()
            return {'result': 'error', 'reason': error, 'route': route}
    return {'result': 'done', 'reason': 'changes applied'}

@app.post('/firewallopen', summary="Redirect a port from Server to Router")
def firewall_open(*, params: Firewallparams, current_user: User = Depends(get_current_user)):
    return _firewall_open(params, current_user, 'firewallopen')

@app.post('/shorewallopen', summary="Redirect a port from Server to Router (deprecated alias for /firewallopen, kept for compatibility)")
def shorewall_open(*, params: Shorewallparams, current_user: User = Depends(get_current_user)):
    return _firewall_open(params, current_user, 'shorewallopen')

def _firewall_close(params, current_user, route):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': route}
    name = params.name
    port = params.port
    proto = params.proto
    source_dip = params.source_dip
    source_ip = params.source_ip
    comment = params.comment
    if comment != '':
        comment = ' --- ' + comment
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': route}
    user, error = _target_user(current_user, params.username, route)
    if error:
        return error
    #v2ray_del_port(user.username, str(port), proto, name)
    families = _fw_families(params.ipproto)
    if 4 in families:
        shorewall_del_port(user.username, str(port), proto, name, 'DNAT', source_dip, source_ip, comment)
        shorewall_del_port(user.username, str(port), proto, name, 'ACCEPT', source_dip, source_ip, comment)
    if 6 in families:
        shorewall6_del_port(user.username, str(port), proto, name, 'DNAT', source_dip, source_ip, comment)
        shorewall6_del_port(user.username, str(port), proto, name, 'ACCEPT', source_dip, source_ip, comment)
    return {'result': 'done', 'reason': 'changes applied', 'route': route}

@app.post('/firewallclose', summary="Remove a redirected port")
def firewall_close(*, params: Firewallparams, current_user: User = Depends(get_current_user)):
    return _firewall_close(params, current_user, 'firewallclose')

@app.post('/shorewallclose', summary="Remove a redirected port (deprecated alias for /firewallclose, kept for compatibility)")
def shorewall_close(*, params: Shorewallparams, current_user: User = Depends(get_current_user)):
    return _firewall_close(params, current_user, 'shorewallclose')

class SipALGparams(BaseModel):
    enable: bool = Query(True, title="Enable or disable SIP ALG")

@app.post('/sipalg', summary="Enable/Disable SIP ALG")
def sipalg(*, params: SipALGparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'sipalg'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('sipalg')
    # The flag and the helpers as one step, as _nft_resync_all reads them
    with _omr_config_lock(exclusive=True):
        set_global_param('sipalg', params.enable)
        applied = _nft_sync_sipalg(params.enable)
    if not applied:
        return {'result': 'error', 'reason': _SIPALG_NOT_APPLIED, 'route': 'sipalg'}
    return {'result': 'done', 'reason': 'changes applied', 'route': 'sipalg'}

_SIPALG_NOT_APPLIED = 'SIP conntrack helpers not applied (nf_conntrack_sip kernel module unavailable?)'

class V2rayconfig(BaseModel):
    userid: str

@app.post('/v2ray', summary="Set v2ray settings")
def v2ray(*, params: V2rayconfig, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'v2ray'}
    if not os.path.isfile('/etc/v2ray/v2ray-server.json'):
        return {'result': 'warning', 'reason': 'V2Ray not installed', 'route': 'v2ray'}

    username = current_user.username
    with open('/etc/v2ray/v2ray-server.json') as f:
        v2ray_config = json.load(f)
    v2ray_key = next((c.get('id', '') for c in v2ray_config['inbounds'][0].get('settings', {}).get('clients', []) if c.get('email') == username), '')
    v2ray_port = str(v2ray_config['inbounds'][0].get('port', ''))
    v2ray_conf = { 'key': v2ray_key, 'port': v2ray_port}
    LOG.debug("modif_config_user for v2ray conf")
    modif_config_user(username, {'v2ray': v2ray_conf})
    return {'result': 'done', 'reason': 'no changes', 'route': 'v2ray'}

class XRAYTRANSPORT(str, Enum):
    tcp = "tcp"
    grpc = "grpc"
    xhttp = "xhttp"

# The Shadowsocks 2022 methods of omrin-shadowsocks-tunnel, as sent: as set
XRAY_SS_METHODS = {
    '2022-blake3-aes-256-gcm': '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305': '2022-blake3-chacha20-poly1305',
    '2022-blake3-aes-128-gcm': '2022-blake3-aes-256-gcm',
}

class Xrayconfig(BaseModel):
    userid: str
    vless_reality: bool = Query(False, title="Enable or disable VLESS Reality")
    ss_method: str = "2022-blake3-aes-256-gcm"
    transport: XRAYTRANSPORT = Query("tcp", title="Choose transport")

def xray_reverse_client_id(xray_config, tag='OMRLan'):
    """Return the uuid of the VLESS Reverse Proxy client (tag *tag*) in omrin-tunnel, or ''."""
    for ib in xray_config.get('inbounds', []):
        if ib.get('tag') == 'omrin-tunnel':
            for c in ib.get('settings', {}).get('clients', []):
                if c.get('reverse', {}).get('tag') == tag:
                    return c.get('id', '')
    return ''

def xray_ensure_reverse_client(xray_config, tag='OMRLan'):
    """VLESS Reverse Proxy (replaces legacy reverse on xray 26+): make sure
    omrin-tunnel carries the dedicated reverse client the router bridge uses for
    VPS->LAN port forwarding. Returns its uuid ('' if the inbound is missing)."""
    existing = xray_reverse_client_id(xray_config, tag)
    if existing:
        return existing
    for ib in xray_config.get('inbounds', []):
        if ib.get('tag') == 'omrin-tunnel':
            new_id = str(uuid.uuid4())
            ib.setdefault('settings', {}).setdefault('clients', []).append(
                {'id': new_id, 'level': 0, 'email': _xray_reverse_email(tag), 'reverse': {'tag': tag}})
            return new_id
    return ''

# --- per-user reverse tunnels ---------------------------------------------
#
# The forwards of a router reach it back through its reverse tunnel. The
# primary router (userid 0) keeps the installer's one, tag OMRLan: the xray
# client of email omr-reverse, the v2ray portal OMRLan. Every other user gets
# one of its own, tag OMRLan-<username>: with a single tunnel, any router
# connecting its bridge to it got a share of the forwarded connections of
# every user. V2Ray tells the bridges apart by the email of the client they
# log in with (the username), XRay by the reverse client's uuid, which /config
# gives each user its own.

_V2RAY_BRIDGE_DOMAIN = 'full:omr.lan'
_V2RAY_TUNNEL_INBOUNDS = ['omrin-tunnel', 'omrin-vmess-tunnel', 'omrin-socks-tunnel', 'omrin-trojan-tunnel']

def _is_primary_userid(userid):
    try:
        return userid is not None and int(userid) == 0
    except (TypeError, ValueError):
        return False

def _router_userid(user):
    """The userid a User acts as: the admin user has none, and a router
    logged in with it is the main router (/config gives it userid 0's)."""
    if user.userid is None and user.permissions == 'admin':
        return 0
    return user.userid

def _proxy_reverse_tag(username, userid):
    return 'OMRLan' if _is_primary_userid(userid) else 'OMRLan-' + username

def _xray_reverse_email(tag):
    # No username has an '@', so no user's own client has this email.
    return 'omr-reverse' if tag == 'OMRLan' else 'omr-reverse@' + tag[len('OMRLan-'):]

def _proxy_client_emails(config):
    """Emails of the clients of the tunnel inbounds, and the socks account
    names: the users of the proxy."""
    emails = set()
    for ib in config.get('inbounds', []):
        if ib.get('tag') in _V2RAY_TUNNEL_INBOUNDS:
            settings = ib.get('settings') or {}
            for c in settings.get('clients', []):
                if c.get('email') and 'reverse' not in c:
                    emails.add(c['email'])
            for account in settings.get('accounts', []):
                if account.get('user'):
                    emails.add(account['user'])
    return emails

def _v2ray_bridge_rule(rule):
    return _V2RAY_BRIDGE_DOMAIN in (rule.get('domain') or [])

def _v2ray_ensure_reverse_portal(v2ray_config, tag, username):
    """Make sure the portal *tag* exists and that the bridge of *username*
    reaches it. True if the config changed."""
    if tag == 'OMRLan':
        return False
    changed = False
    portals = v2ray_config.setdefault('reverse', {}).setdefault('portals', [])
    if not any(p.get('tag') == tag for p in portals):
        portals.append({'tag': tag, 'domain': 'omr.lan'})
        changed = True
    rules = v2ray_config.setdefault('routing', {}).setdefault('rules', [])
    if not any(r.get('outboundTag') == tag and _v2ray_bridge_rule(r) for r in rules):
        shared = next((r for r in rules if r.get('outboundTag') == 'OMRLan' and _v2ray_bridge_rule(r)), None)
        inbound_tags = list((shared or {}).get('inboundTag') or _V2RAY_TUNNEL_INBOUNDS)
        # First match wins: before the rule of the shared portal.
        rules.insert(0, {'type': 'field', 'inboundTag': inbound_tags, 'domain': [_V2RAY_BRIDGE_DOMAIN],
                         'user': [username], 'outboundTag': tag})
        changed = True
    return changed

def _proxy_ensure_reverse(service, config, username, userid):
    """The reverse tag the redirects of this user go to, after making sure
    the tunnel exists in *config*. Returns (tag, changed)."""
    tag = _proxy_reverse_tag(username, userid)
    if service == 'xray':
        before = xray_reverse_client_id(config, tag)
        return tag, bool(xray_ensure_reverse_client(config, tag)) and not before
    return tag, _v2ray_ensure_reverse_portal(config, tag, username)

def _proxy_isolate_reverse(service, config, users):
    """Give every user of *config* but the primary its own reverse tunnel,
    move their redirects to it and keep the shared one to the primary router.
    *users* is the users entry of omr-admin-config.json. True if *config*
    changed."""
    emails = _proxy_client_emails(config)
    others = {name: udata.get('userid') for name, udata in users.items()
              if name in emails and not _is_primary_userid(udata.get('userid'))}
    if not others:
        return False
    changed = False
    for name, userid in others.items():
        changed |= _proxy_ensure_reverse(service, config, name, userid)[1]
    for rule in config.get('routing', {}).get('rules', []):
        owner = _proxy_redirect_owner((rule.get('inboundTag') or [''])[0])
        if owner in others and rule.get('outboundTag') == 'OMRLan':
            rule['outboundTag'] = _proxy_reverse_tag(owner, others[owner])
            changed = True
    if service == 'v2ray':
        # The primary's bridge logs in with the primary's client, whatever
        # its email: everyone's but the other users'. Their GRE tunnels'
        # accounts too (alicegre-user3-ip0): only their own names were left
        # out, and another router could be the main router's bridge.
        mine, foreign = set(), set()
        for name, udata in users.items():
            if isinstance(udata, dict):
                names = _user_proxy_names(name, udata)
                (mine if _is_primary_userid(udata.get('userid')) else foreign).update(names)
        # a tunnel's account left behind by its removed user
        foreign |= {e for e in emails if _GRE_PROXY_USER_RE.fullmatch(e) and e not in mine}
        primary = sorted(emails - foreign) or ['omr-reverse']
        for rule in config.get('routing', {}).get('rules', []):
            if rule.get('outboundTag') == 'OMRLan' and _v2ray_bridge_rule(rule) and rule.get('user') != primary:
                rule['user'] = primary
                changed = True
    else:
        # Until now /config gave every user the uuid of the shared client:
        # replace it once, the primary router gets the new one from /config.
        # The caller records it done once the config is written.
        if not read_omr_config().get('xray_reverse_per_user'):
            for ib in config.get('inbounds', []):
                if ib.get('tag') == 'omrin-tunnel':
                    for c in ib.get('settings', {}).get('clients', []):
                        if c.get('reverse', {}).get('tag') == 'OMRLan':
                            c['id'] = str(uuid.uuid4())
                            changed = True
    return changed

def _proxy_drop_user(service, config, username):
    """Remove the reverse tunnel and the redirects of a removed user from
    *config*. True if it changed."""
    tag = 'OMRLan-' + username
    inbounds = [ib for ib in config.get('inbounds', []) if _proxy_redirect_owner(ib.get('tag', '')) != username]
    rules = [r for r in config.get('routing', {}).get('rules', [])
             if r.get('outboundTag') != tag and _proxy_redirect_owner((r.get('inboundTag') or [''])[0]) != username]
    changed = len(inbounds) != len(config.get('inbounds', [])) or len(rules) != len(config.get('routing', {}).get('rules', []))
    config['inbounds'] = inbounds
    if 'routing' in config:
        config['routing']['rules'] = rules
    for ib in inbounds:
        if ib.get('tag') == 'omrin-tunnel':
            clients = ib.get('settings', {}).get('clients', [])
            kept = [c for c in clients if c.get('reverse', {}).get('tag') != tag]
            if len(kept) != len(clients):
                ib['settings']['clients'] = kept
                changed = True
    portals = config.get('reverse', {}).get('portals')
    if portals:
        kept = [p for p in portals if p.get('tag') != tag]
        if len(kept) != len(portals):
            config['reverse']['portals'] = kept
            changed = True
    return changed

def proxy_isolate_reverse_tunnels():
    """At startup, and once a user is added: see _proxy_isolate_reverse."""
    for service, config_path in PROXY_REDIRECT_CONFIGS.items():
        if not os.path.isfile(config_path):
            continue
        try:
            with _omr_config_lock(exclusive=True):
                users = read_omr_config().get('users', [{}])[0]
                with open(config_path) as f:
                    config = json.load(f)
                isolated = _proxy_isolate_reverse(service, config, users)
                # The users added before /add_user gave them a Reality client
                reality = next((ib for ib in config.get('inbounds', []) if ib.get('tag') == 'omrin-vless-reality'), None) \
                    if service == 'xray' else None
                reality_filled = reality is not None and _xray_reality_clients_from_tunnel(config, reality)
                if not isolated and not reality_filled:
                    continue
                _atomic_write_json(config_path, config)
                if isolated and service == 'xray' and not read_omr_config().get('xray_reverse_per_user'):
                    # Only now: recorded before the write, a failed write
                    # left the shared uuid every user had for good.
                    set_global_param('xray_reverse_per_user', True)
            _schedule_proxy_restart(service)
        except Exception:
            LOG.exception("can't set up the per-user %s reverse tunnels", service)

def xray_user_reverse_key(username, userid):
    """The uuid of the reverse client of this user, created if missing; ''
    for a user with no xray client (the admin user, say)."""
    config_path = PROXY_REDIRECT_CONFIGS['xray']
    with _omr_config_lock(exclusive=True):
        with open(config_path) as f:
            config = json.load(f)
        if username not in _proxy_client_emails(config):
            return ''
        tag, changed = _proxy_ensure_reverse('xray', config, username, userid)
        if changed:
            _atomic_write_json(config_path, config)
    if changed:
        _schedule_proxy_restart('xray')
    return xray_reverse_client_id(config, tag)

def xray_fix_reality_keys():
    """Regenerate the x25519 pair in xray-vless-reality.json when privateKey is
    empty or a leftover placeholder (older installers parsed the new
    "xray x25519" output wrong): xray refuses to start on an empty privateKey.
    Returns the reality inbound from the file, or None."""
    if not os.path.isfile('/etc/xray/xray-vless-reality.json'):
        return None
    with open('/etc/xray/xray-vless-reality.json') as f:
        vr_config = json.load(f)
    inbound = next((ib for ib in vr_config.get('inbounds', []) if ib.get('tag') == 'omrin-vless-reality'), None)
    if inbound is None:
        return None
    rs = inbound.get('streamSettings', {}).get('realitySettings', {})
    priv = rs.get('privateKey', '')
    if priv and priv != 'XRAY_X25519_PRIVATE_KEY':
        return inbound
    # output format depends on xray version:
    #   old: "Private key: xxx" / "Public key: yyy"
    #   26+: "PrivateKey: xxx" / "Password (PublicKey): yyy"
    result = subprocess.run(['/usr/bin/xray', 'x25519'], capture_output=True, text=True, check=False)
    new_priv = new_pub = ''
    for line in (result.stdout or '').splitlines():
        if 'Private' in line:
            new_priv = line.split()[-1]
        elif 'Public' in line:
            new_pub = line.split()[-1]
    if not new_priv or not new_pub:
        LOG.error("Unable to generate x25519 keys for VLESS Reality")
        return inbound
    rs['privateKey'] = new_priv
    rs['publicKey'] = new_pub
    _atomic_write_json('/etc/xray/xray-vless-reality.json', vr_config)
    return inbound

def _xray_user_conf(username, xray_config):
    """What a router needs of xray-server.json (*xray_config*) for *username*:
    its keys, and the server's settings (port, transport, shadowsocks
    method, VLESS Reality and its key). Not the reverse key."""
    inbounds = xray_config.get('inbounds') or [{}]
    first = inbounds[0]
    xray_key = next((c.get('id', '') for c in first.get('settings', {}).get('clients', []) if c.get('email') == username), '')
    xray_ss_skey = xray_ss_ukey = xray_ss_method = ''
    for _ib in inbounds:
        if _ib.get('tag') == 'omrin-shadowsocks-tunnel':
            xray_ss_skey = _ib.get('settings', {}).get('password', '')
            xray_ss_method = _ib.get('settings', {}).get('method', '')
            xray_ss_ukey = next((c.get('password', '') for c in _ib.get('settings', {}).get('clients', []) if c.get('email') == username), '')
    xray_vless_reality_public_key = ''
    if os.path.isfile('/etc/xray/xray-vless-reality.json'):
        try:
            with open('/etc/xray/xray-vless-reality.json') as f:
                _vr = json.load(f)
            xray_vless_reality_public_key = next((ib.get('streamSettings', {}).get('realitySettings', {}).get('publicKey', '') for ib in _vr['inbounds'] if ib.get('tag') == 'omrin-vless-reality'), '')
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
    return {'key': xray_key, 'port': str(first.get('port', '')), 'sskey': xray_ss_skey + ':' + xray_ss_ukey,
            'vless_reality': any(ib.get('tag') == 'omrin-vless-reality' for ib in inbounds),
            'vless_reality_key': xray_vless_reality_public_key, 'ss_method': xray_ss_method,
            'transport': first.get('streamSettings', {}).get('network', 'tcp')}

@app.post('/xray', summary="Set xray settings")
@_serialise_config_write   # xray-server.json is rewritten by the redirects too
def xray(*, params: Xrayconfig, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'xray'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('xray')
    if not os.path.isfile('/etc/xray/xray-server.json'):
        return {'result': 'warning', 'reason': 'Xay not installed', 'route': 'xray'}
    # The PSK and every uPSK are 32 bytes: aes-128 needs 16, as /shadowsocks-go
    # forces aes-256 for it. Any other method made xray refuse its config, and
    # every user's XRay proxies and redirects went down at its restart.
    ss_method = XRAY_SS_METHODS.get(params.ss_method) if params.ss_method else None
    if params.ss_method and ss_method is None:
        return {'result': 'error', 'reason': 'Invalid ss_method', 'route': 'xray'}

    # Read file once — compute initial MD5, parse JSON, avoid re-reads later
    with open('/etc/xray/xray-server.json', 'rb') as f:
        _initial_bytes = f.read()
    initial_md5 = hashlib.md5(_initial_bytes).hexdigest()
    xray_config = json.loads(_initial_bytes)

    chk_vless_reality = any(ib.get('tag') == 'omrin-vless-reality' for ib in xray_config['inbounds'])
    if params.vless_reality and not chk_vless_reality:
        # Reality listens on tcp/443: a redirect of that port already there
        # (xray's or v2ray's) made xray, or v2ray, fail to start.
        # Or what listens there (nginx, SoftEther's 443 put back): xray could
        # not bind it, every user's proxy down until Reality was turned off
        taken = _proxy_port_elsewhere('xray', 'tcp', 443, 443) or next(
            (ib.get('tag', '') for ib in xray_config['inbounds']
             if 'tcp' in _proxy_inbound_networks(ib) and any(a <= 443 <= b for a, b in _proxy_inbound_ports(ib))), None) \
            or any(a <= 443 <= b for a, b in _listening_ports('tcp', ('xray',)))
        if taken:
            return {'result': 'error', 'reason': 'Port 443 already in use on the server', 'route': 'xray'}
        redirected = _port_redirected_by(read_omr_config(), 443, 'tcp')
        if redirected:
            return {'result': 'error', 'reason': 'Port 443 redirected by: ' + ', '.join(redirected), 'route': 'xray'}
    xray_reverse_key = xray_ensure_reverse_client(xray_config, _proxy_reverse_tag(current_user.username, _router_userid(current_user)))
    vr_inbound = xray_fix_reality_keys() if params.vless_reality else None
    # Its port opened only with it: no Reality config, nothing listens there
    reality_added = params.vless_reality and not chk_vless_reality and vr_inbound is not None
    if reality_added:
        # The installer's copy has the main router's client only: every
        # user's back, as in omrin-tunnel (a suspended user's is not)
        _xray_reality_clients_from_tunnel(xray_config, vr_inbound)
        xray_config['inbounds'].append(vr_inbound)
    elif not params.vless_reality and chk_vless_reality:
        xray_config['inbounds'] = [ib for ib in xray_config['inbounds'] if ib.get('tag') != 'omrin-vless-reality']
    if vr_inbound is not None and chk_vless_reality:
        # keep an already-merged reality inbound in sync with the (possibly healed) key pair
        vr_rs = vr_inbound.get('streamSettings', {}).get('realitySettings', {})
        for ib in xray_config['inbounds']:
            if ib.get('tag') == 'omrin-vless-reality':
                ib.setdefault('streamSettings', {}).setdefault('realitySettings', {}).update(
                    {'privateKey': vr_rs.get('privateKey', ''), 'publicKey': vr_rs.get('publicKey', '')})
    for inbounds in xray_config['inbounds']:
        if inbounds.get('tag') == 'omrin-shadowsocks-tunnel':
            # An empty method makes the config invalid and xray fails to start
            if ss_method:
                inbounds['settings']['method'] = ss_method
        if 'streamSettings' in inbounds:
            inbounds['streamSettings']['network'] = params.transport

    _atomic_write_json('/etc/xray/xray-server.json', xray_config)
    # Compute final MD5 from in-memory dump — no extra disk read
    final_md5 = hashlib.md5(json.dumps(xray_config, indent=4).encode()).hexdigest()

    username = current_user.username
    xray_conf = dict(_xray_user_conf(username, xray_config), reverse_key=xray_reverse_key)
    LOG.debug("modif_config_user for xray conf")
    modif_config_user(username, {'xray': xray_conf})
    error = None
    if params.vless_reality and vr_inbound is not None:
        error = _fw_open_service_port(current_user, 443, 'xray vless-reality', (('tcp', 4),))
    elif not params.vless_reality and chk_vless_reality:
        # Whoever opened it: the admin account and the main router
        # both may switch it
        _fw_service_port_del('443', 'tcp', 'xray vless-reality')
    if initial_md5 != final_md5:
        _restart_service("xray")
    if error:
        return {'result': 'error', 'reason': error, 'route': 'xray'}
    if initial_md5 != final_md5:
        return {'result': 'done', 'reason': 'changes applied', 'route': 'xray'}
    return {'result': 'done', 'reason': 'no changes', 'route': 'xray'}


class V2rayparams(BaseModel):
    name: str
    port: str
    proto: str
    destip: str = ""
    destport: str = ""

@app.post('/v2rayredirect', summary="Redirect a port from Server to Router with V2Ray")
def v2ray_redirect(*, params: V2rayparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'v2rayredirect'}
    if not os.path.isfile('/etc/v2ray/v2ray-server.json'):
        return {'result': 'warning', 'reason': 'V2Ray not installed', 'route': 'v2rayredirect'}
    name = params.name
    port = params.port
    proto = params.proto
    destip = params.destip
    destport = params.destport
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'v2rayredirect'}
    error = _proxy_redirect_error(port, proto, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'v2rayredirect'}
    error = v2ray_add_port(current_user, port, proto, name, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'v2rayredirect'}
    return {'result': 'done', 'reason': 'changes applied'}

class Xrayparams(BaseModel):
    name: str
    port: str
    proto: str
    destip: str = ""
    destport: str = ""

@app.post('/xrayredirect', summary="Redirect a port from Server to Router with XRay")
def xray_redirect(*, params: Xrayparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'xrayredirect'}
    if not os.path.isfile('/etc/xray/xray-server.json'):
        return {'result': 'warning', 'reason': 'Xay not installed', 'route': 'xrayredirect'}
    name = params.name
    port = params.port
    proto = params.proto
    destip = params.destip
    destport = params.destport
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'xrayredirect'}
    error = _proxy_redirect_error(port, proto, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'xrayredirect'}
    error = xray_add_port(current_user, port, proto, name, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'xrayredirect'}
    return {'result': 'done', 'reason': 'changes applied'}

@app.post('/v2rayunredirect', summary="Remove a redirected port from Server to Router with V2Ray")
def v2ray_unredirect(*, params: V2rayparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'v2rayunredirect'}
    if not os.path.isfile('/etc/v2ray/v2ray-server.json'):
        return {'result': 'warning', 'reason': 'V2Ray not installed', 'route': 'v2rayunredirect'}
    name = params.name
    port = params.port
    proto = params.proto
    destip = params.destip
    destport = params.destport
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'v2rayunredirect'}
    error = _proxy_unredirect_error(port, proto, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'v2rayunredirect'}
    v2ray_del_port(current_user, port, proto, name, destip, destport)
    return {'result': 'done', 'reason': 'changes applied'}

@app.post('/xrayunredirect', summary="Remove a redirected port from Server to Router with XRay")
def xray_unredirect(*, params: Xrayparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'xrayunredirect'}
    if not os.path.isfile('/etc/xray/xray-server.json'):
        return {'result': 'warning', 'reason': 'Xay not installed', 'route': 'xrayunredirect'}
    name = params.name
    port = params.port
    proto = params.proto
    destip = params.destip
    destport = params.destport
    if name is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'xrayunredirect'}
    error = _proxy_unredirect_error(port, proto, destip, destport)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'xrayunredirect'}
    xray_del_port(current_user, port, proto, name, destip, destport)
    return {'result': 'done', 'reason': 'changes applied'}

# A kernel registered name (MPTCP scheduler/path manager, TCP congestion
# control): the kernel caps them at 16 characters, the router's v0 names and
# BPF object stems at a few more.
_KERNEL_NAME_RE = re.compile(r'[A-Za-z0-9_-]{1,32}')

def _mptcp_params_error(params):
    """None if the /mptcp values can be persisted, else the reason they can't.
    They are written as key=value lines into /etc/sysctl.d/90-shadowsocks.conf,
    applied as root at every boot, so a newline in one of them would persist
    any other kernel setting."""
    if params.checksum not in ('0', '1'):
        return 'Invalid checksum'
    for field in ('path_manager', 'scheduler', 'congestion_control'):
        if not _KERNEL_NAME_RE.fullmatch(getattr(params, field)):
            return f'Invalid {field}'
    # the kernel divides by 256 - loss_thresh
    if params.bbr_loss_thresh is not None and not 1 <= params.bbr_loss_thresh <= 255:
        return 'Invalid bbr_loss_thresh'
    return None

# The sysctls /mptcp sets on an out-of-tree (v0) kernel, and on a mainline
# (v1) one but for checksum_enabled, written on both.
_MPTCP_SYSCTL_V0 = {'net.mptcp.mptcp_checksum', 'net.mptcp.mptcp_path_manager', 'net.mptcp.mptcp_scheduler',
                    'net.mptcp.mptcp_syn_retries', 'net.mptcp.mptcp_version'}
_MPTCP_SYSCTL_V1 = {'net.mptcp.scheduler', 'net.mptcp.path_manager', 'net.mptcp.syn_retries', 'net.mptcp.pm_type',
                    'net.mptcp.close_timeout', 'net.mptcp.stale_loss_cnt',
                    'net.mptcp.syn_retrans_before_tcp_fallback'}

# Set MPTCP config
class MPTCPparams(BaseModel):
    checksum: str
    path_manager: str
    scheduler: str
    syn_retries: int
    congestion_control: str
    version: int = 0
    # None when the router left it unset: 0 (in-kernel path manager) is a
    # value, and taken for "unset" it could never undo a 1 (userspace).
    # The same for the other v1 knobs: since /mptcp keeps the lines it does
    # not write, a 0 dropped as "unset" could never replace a value written
    # before (close_timeout=120 applied again at every boot).
    pm_type: Optional[int] = None
    close_timeout: Optional[int] = None
    stale_loss_cnt: Optional[int] = None
    syn_retrans_before_tcp_fallback: Optional[int] = None
    bbr_loss_thresh: Optional[int] = None

    # The router (openmptcprouter-vps's _set_mptcp_vps) builds this JSON body
    # from `uci -q get network.globals.mptcp_*`, quoting every value as a
    # shell string; for the v1-only knobs (close_timeout, pm_type,
    # stale_loss_cnt, syn_retrans_before_tcp_fallback) that uci option is
    # often still unset (never touched by the user, or a router that
    # predates them), so the router posts e.g. "close_timeout": "" rather
    # than omitting the key. Pydantic rejects "" for an int field outright,
    # which surfaces to the router as a bare FastAPI 422 instead of this
    # route's own {'result': 'error', ...} contract -- see issue #4350.
    # Blank is coerced to 0 for syn_retries/version (the route's "not
    # <field>" checks), to None (left unset) for the v1-only knobs.
    @field_validator('syn_retries', 'version', mode='before')
    @classmethod
    def _blank_str_to_zero(cls, v):
        if isinstance(v, str) and v.strip() == '':
            return 0
        return v

    @field_validator('pm_type', 'close_timeout', 'stale_loss_cnt',
                     'syn_retrans_before_tcp_fallback', 'bbr_loss_thresh', mode='before')
    @classmethod
    def _blank_str_to_none(cls, v):
        if isinstance(v, str) and v.strip() == '':
            return None
        return v

@app.post('/mptcp', summary="Modify MPTCP configuration of the server")
def mptcp(*, params: MPTCPparams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mptcp'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('mptcp')
    checksum = params.checksum
    # The router still names path managers with the out-of-tree v0 vocabulary
    # ('fullmesh' & co.); mainline only knows 'kernel'/'userspace'.
    path_manager = normalize_mptcp_path_manager(params.path_manager)
    # The router may send a BPF scheduler's .o filename stem (e.g.
    # 'mptcp_bpf_red') instead of the name the kernel actually registers it
    # under (e.g. 'bpf_red') -- normalize so sysctl doesn't fail with ENOENT.
    scheduler = normalize_mptcp_scheduler(params.scheduler)
    syn_retries = params.syn_retries
    congestion_control = params.congestion_control
    version = params.version
    close_timeout = params.close_timeout
    pm_type = params.pm_type
    stale_loss_cnt = params.stale_loss_cnt
    syn_retrans_before_tcp_fallback = params.syn_retrans_before_tcp_fallback
    if not checksum or not path_manager or not scheduler or not syn_retries or not congestion_control:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'mptcp'}
    error = _mptcp_params_error(params)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'mptcp'}
    # Read by BBR at every ACK: unlike the sysctls below, it needs no restart
    bbr_refused = (params.bbr_loss_thresh is not None and path.exists(_BBR_LOSS_THRESH)
                   and not _bbr_loss_thresh_set(params.bbr_loss_thresh))
    settings = []
    if path.exists('/proc/sys/net/mptcp/mptcp_enabled'):
        settings += [('net.mptcp.mptcp_checksum', checksum), ('net.mptcp.mptcp_path_manager', path_manager),
                     ('net.mptcp.mptcp_scheduler', scheduler), ('net.mptcp.mptcp_syn_retries', syn_retries),
                     ('net.mptcp.mptcp_version', version)]
    else:
        settings.append(('net.mptcp.checksum_enabled', checksum))
        if scheduler and path.exists('/proc/sys/net/mptcp/scheduler'):
            settings.append(('net.mptcp.scheduler', scheduler))
        if path_manager and path.exists('/proc/sys/net/mptcp/path_manager'):
            settings.append(('net.mptcp.path_manager', path_manager))
        if syn_retries and path.exists('/proc/sys/net/mptcp/syn_retries'):
            settings.append(('net.mptcp.syn_retries', syn_retries))
        if pm_type is not None and path.exists('/proc/sys/net/mptcp/pm_type'):
            settings.append(('net.mptcp.pm_type', pm_type))
        for key, value in (('close_timeout', close_timeout), ('stale_loss_cnt', stale_loss_cnt),
                           ('syn_retrans_before_tcp_fallback', syn_retrans_before_tcp_fallback)):
            # Guarded as above and in /config: a kernel without one (6.1)
            # had every sync answer "Refused by the kernel"
            if value is not None and path.exists('/proc/sys/net/mptcp/' + key):
                settings.append(('net.mptcp.' + key, value))
    settings.append(('net.ipv4.tcp_congestion_control', congestion_control))
    # Saved only once the kernel took it: a value it refused (a scheduler
    # not loaded, a congestion control not built) was written to sysctl.d
    # all the same, reported done, and failed again at every boot.
    refused = [key for key, value in settings if not _sysctl_set(key, value)]
    persisted = [(key, value) for key, value in settings if key not in refused]
    if path.exists('/proc/sys/net/mptcp/mptcp_enabled') and 'net.mptcp.mptcp_checksum' not in refused:
        # as before: both names, for a kernel of either kind after an update
        persisted.append(('net.mptcp.checksum_enabled', checksum))
    initial_md5 = hashlib.md5(file_as_bytes('/etc/sysctl.d/90-shadowsocks.conf')).hexdigest()
    # Only the lines written below, and the other kernel kind's names of
    # them: every net.mptcp line went, the installer's own (blackhole_timeout
    # back to 3600 at the next boot) and a value the router left unset.
    replaced = {key for key, _ in persisted}
    replaced |= (_MPTCP_SYSCTL_V1 if path.exists('/proc/sys/net/mptcp/mptcp_enabled') else _MPTCP_SYSCTL_V0)
    n = io.StringIO()
    with open('/etc/sysctl.d/90-shadowsocks.conf', 'r') as f:
        for line in f:
            key = line.split('=', 1)[0].strip()
            # a refused value keeps the line it had
            if key not in replaced or key in refused:
                n.write(line)
    for key, value in persisted:
        n.write(key + '=' + str(value) + "\n")
    _atomic_write_text('/etc/sysctl.d/90-shadowsocks.conf', n.getvalue())
    final_md5 = hashlib.md5(file_as_bytes('/etc/sysctl.d/90-shadowsocks.conf')).hexdigest()
    # An MPTCP socket keeps the scheduler its listener had when it was created,
    # so a sysctl change alone never reaches the connections the router already
    # has: every service that terminates MPTCP here has to be restarted or it
    # keeps scheduling the download direction the old way. shadowsocks-go was
    # missing from this list, so a router on proxy shadowsocks-rust/-go could
    # select a scheduler (e.g. bpf_red for redundancy), see it applied on the
    # upload side, and silently keep the previous one on everything the server
    # sends back.
    if initial_md5 != final_md5:
        if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
            _restart_service("shadowsocks-libev-manager@manager")
        if os.path.isfile('/etc/shadowsocks-go/server.json'):
            _restart_service("shadowsocks-go.service")
        if os.path.isfile('/etc/v2ray/v2ray-server.json'):
            _restart_service("v2ray")
        if os.path.isfile('/etc/xray/xray-server.json'):
            _restart_service("xray")
        # Every user's glorytun-tcp, not only the main router's tun0, but
        # those of a suspended user: restart starts a stopped unit
        cut = {str(udata.get('userid')) for udata in (read_omr_config().get('users') or [{}])[0].values()
               if _user_access_cut(udata)}
        for conf in sorted(glob.glob('/etc/glorytun-tcp/tun*')):
            name = os.path.basename(conf)
            if re.fullmatch(r'tun[0-9]+', name) and name[3:] not in cut:
                _restart_service("glorytun-tcp@" + name)
        if os.path.isfile('/etc/openvpn/tun0.conf'):
            _restart_service("openvpn@tun0")
        # iperf3 serves the router's speed tests over MPTCP (-m) without the
        # proxy: a download test kept measuring the previous scheduler.
        # try-restart: an iperf3 the admin stopped is not started.
        if os.path.isfile('/etc/iperf3/users.csv'):
            _systemctl_after_lock('try-restart', 'iperf3')
    #set_lastchange()
    if bbr_refused:
        refused.append('tcp_bbr.loss_thresh')
    if refused:
        return {'result': 'error', 'reason': 'Refused by the kernel: ' + ', '.join(refused), 'route': 'mptcp'}
    return {'result': 'done', 'reason': 'changes applied'}

# Set bpf_dscp DSCP-to-WAN pins (server/VPS side: dscp_remote_ids map).
#
# The router pins a DSCP class to a WAN by local endpoint IP
# (dscp_iface); on the VPS every subflow shares the same local IP, so
# the equivalent pin instead keys on the MPTCP remote endpoint ids the
# router assigned to that WAN (dscp_remote_ids), one per address of the
# WAN: its metric for IPv4, +128/+192 for its IPv6 ones -- see
# mptcp-bpf-dscp/debian/README.Debian. This route is what closes the
# "no automated sync... copy the number over manually" gap that doc
# used to describe: the router's openmptcprouter-vps init script calls
# this whenever network.<iface>.mptcp_dscp changes (see
# mptcp-dscp-manager's 041-multipath-dscp tracker hook).
DSCP_CLASSES = (
    'cs0', 'cs1', 'cs2', 'cs3', 'cs4', 'cs5', 'cs6', 'cs7', 'le',
    'af11', 'af12', 'af13', 'af21', 'af22', 'af23',
    'af31', 'af32', 'af33', 'af41', 'af42', 'af43', 'ef',
)

class DscpPin(BaseModel):
    dscp: str
    # A router older than the id lists sends remote_id only (its IPv4 id)
    remote_id: Optional[int] = None
    remote_ids: List[int] = []

class MPTCPDscpParams(BaseModel):
    pins: List[DscpPin] = []

@app.post('/mptcp_dscp', summary="Sync router DSCP-to-WAN pins into the server's bpf_dscp remote_id map")
def mptcp_dscp(*, params: MPTCPDscpParams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mptcp_dscp'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('mptcp_dscp')
    script = '/usr/sbin/mptcp-scheduler-dscp.sh'
    if not path.exists(script):
        return {'result': 'warning', 'reason': 'mptcp-dscp-manager not installed', 'route': 'mptcp_dscp'}
    desired = {}
    for pin in params.pins:
        ids = pin.remote_ids or ([pin.remote_id] if pin.remote_id is not None else [])
        if pin.dscp not in DSCP_CLASSES or not ids or not all(0 <= i <= 255 for i in ids):
            return {'result': 'error', 'reason': f'Invalid pin {pin.dscp!r}/{ids!r}', 'route': 'mptcp_dscp'}
        desired[pin.dscp] = [str(i) for i in dict.fromkeys(ids)]
    # Converge every known class to the desired state in one pass, rather
    # than tracking previous state server-side: cheap (bpftool map
    # update/delete are near-instant) and self-healing if a previous push
    # was ever interrupted partway through.
    failed = []
    for dscp in DSCP_CLASSES:
        if dscp in desired:
            ids = desired[dscp]
            result = subprocess.run([script, 'set', dscp, 'id'] + ids, check=False)
            # An mptcp-dscp-manager older than the id sets takes one id:
            # keep the first, the WAN's IPv4 one
            if len(ids) > 1 and result.returncode != 0:
                result = subprocess.run([script, 'set', dscp, 'id', ids[0]], check=False)
            if result.returncode != 0:
                failed.append(dscp)
        else:
            # Not checked: a class that has no pin fails to be deleted
            subprocess.run([script, 'del', dscp], check=False)
    if failed:
        # The map not loaded: the router took its pins for applied
        return {'result': 'error', 'reason': 'DSCP pin update failed for: ' + ', '.join(failed),
                'route': 'mptcp_dscp'}
    return {'result': 'done', 'reason': 'changes applied'}

# Set bpf_weight/bpf_weight_rr per-WAN weights (server/VPS side:
# weight_remote_id map, shared by both schedulers).
#
# The router weights a WAN by local endpoint IP (endpoint_weights); on
# the VPS every subflow shares the same local IP, so the equivalent
# weight instead keys on the MPTCP remote endpoint id the router
# assigned to that WAN (weight_remote_id) -- same split as bpf_dscp's
# dscp_iface/dscp_remote_id above. Unlike DSCP classes (a small fixed
# set), remote ids have no fixed enumeration, so a small state file
# tracks what was pushed last time to know what to clean up.
MPTCP_WEIGHT_STATE_FILE = '/etc/openmptcprouter-vps-admin/.mptcp_weight_remote_ids'

class WeightPin(BaseModel):
    remote_id: int
    weight: int

class MPTCPWeightParams(BaseModel):
    weights: List[WeightPin] = []

@app.post('/mptcp_weight', summary="Sync router per-WAN weights into the server's weight_remote_id map")
def mptcp_weight(*, params: MPTCPWeightParams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mptcp_weight'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('mptcp_weight')
    script = '/usr/sbin/mptcp-scheduler-weight.sh'
    if not path.exists(script):
        return {'result': 'warning', 'reason': 'mptcp-weight-manager not installed', 'route': 'mptcp_weight'}
    desired = {}
    for pin in params.weights:
        # A weight is a __u32 in weight_remote_id, and 0 is the neutral 100
        # there as on the router, where LuCI's uinteger field allows it
        if not (0 <= pin.remote_id <= 255) or not (0 <= pin.weight <= 0xffffffff):
            return {'result': 'error', 'reason': f'Invalid weight pin {pin.remote_id!r}/{pin.weight!r}', 'route': 'mptcp_weight'}
        desired[pin.remote_id] = pin.weight
    # The map and the state file together, under the lock: two pushes on
    # two workers each read the ids of before and wrote back their own, and
    # a write cut short left a file the next push read as no ids at all.
    with _omr_config_lock(exclusive=True):
        failed = []
        for remote_id, weight in desired.items():
            result = subprocess.run([script, 'set', 'id', str(remote_id), str(weight)], check=False)
            if result.returncode != 0:
                failed.append(remote_id)
        previous_ids = set()
        if path.exists(MPTCP_WEIGHT_STATE_FILE):
            with open(MPTCP_WEIGHT_STATE_FILE) as f:
                previous_ids = {int(x) for x in f.read().split() if x.isdigit()}
        pending = set(desired)
        for stale_id in previous_ids - set(desired):
            result = subprocess.run([script, 'del', 'id', str(stale_id)], check=False)
            if result.returncode != 0:
                pending.add(stale_id)
                failed.append(stale_id)
        _atomic_write_text(MPTCP_WEIGHT_STATE_FILE, ' '.join(str(i) for i in sorted(pending)), new_mode=0o600)
    if failed:
        return {'result': 'error', 'reason': 'Weight update failed for remote IDs: ' + ', '.join(map(str, sorted(failed))),
                'route': 'mptcp_weight'}
    return {'result': 'done', 'reason': 'changes applied'}

# Mark the VPS's own outbound traffic to a synced set of destinations with a
# DSCP class, mirroring the router's own omr-dscp/omr-dscp-nft
# classification (see openmptcprouter-vps's _set_dscp_classify_vps). Lets
# e.g. ssserver's connection to a proxied session's real destination carry
# the same DSCP as the router->VPS leg for that same session (see
# shadowsocks-rust's 001/002-*.patch), without the DSCP bits themselves
# needing to survive the router->VPS hop on the wire -- both ends just
# independently classify the same destination the same way.
#
# One native nft set per class+family holds the current destination CIDRs
# (replacing the old per-class/family ipset), marked via a native `ip[6]
# dscp set <class>` rule in the dscp_mark chain (replacing Shorewall's
# DSCP(CLASS) mangle-row contortion documented in the git history of this
# file) -- see _nft_refresh_dscp_sets/_render_dscp_mark in the nftables
# engine block above shorewall_add_port. Both the set contents and the
# marking rule are applied as single atomic `nft -f -` transactions, so
# there's never a window where a set is empty/partial the way the old
# ipset-create-tmp+swap dance had to work around.
#
# Deliberately narrower than DSCP_CLASSES above (which also has 'le' and the
# af* classes, for mptcp_dscp's bpf-pin use case): those were only ever
# needed to match Shorewall's own %dscpmap; native nft's `ip dscp set`
# accepts any of DSCP_CLASSES, but kept to this subset for continuity with
# what the router's omr-dscp/omr-dscp-nft classifiers actually produce.
DSCP_CLASSIFY_CLASSES = ('cs0', 'cs1', 'cs2', 'cs3', 'cs4', 'cs5', 'cs6', 'cs7', 'ef')

class DscpClassifyEntry(BaseModel):
    dscp: str
    cidr: str

class DscpClassifyParams(BaseModel):
    entries: List[DscpClassifyEntry] = []

@app.post('/dscp_classify', summary="Sync router destination->DSCP classification into VPS nft sets")
def dscp_classify(*, params: DscpClassifyParams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'dscp_classify'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('dscp_classify')
    if not os.path.exists(NFT_BIN):
        return {'result': 'warning', 'reason': 'nft not installed', 'route': 'dscp_classify'}
    by_class = {dscp: {4: [], 6: []} for dscp in DSCP_CLASSIFY_CLASSES}
    for entry in params.entries:
        if entry.dscp not in DSCP_CLASSIFY_CLASSES:
            return {'result': 'error', 'reason': f'Invalid dscp {entry.dscp!r}', 'route': 'dscp_classify'}
        net = _ip_network(entry.cidr)
        if net is None:
            return {'result': 'error', 'reason': f'Invalid cidr {entry.cidr!r}', 'route': 'dscp_classify'}
        by_class[entry.dscp][net.version].append(str(net))
    # Under the lock, as _nft_resync_dscp_classify(): a worker starting up
    # could load the list of before over this one.
    with _omr_config_lock(exclusive=True):
        # Without the base ruleset (nftables not loaded yet, an update)
        # nothing could be applied: saved all the same, the resync of
        # nftables' start applies it.
        if not _nft_apply_dscp_classify(by_class) and _nft_base_table_exists():
            # Not saved: replayed at every start, it failed every time. The
            # router pushes it again, the previous list is replayed meanwhile.
            return {'result': 'error', 'reason': 'Classification refused by nft', 'route': 'dscp_classify'}
        # Persist so _nft_resync_dscp_classify() can replay this after an
        # nftables restart empties the sets (e.g. a VPS update) instead of
        # waiting on the router's own periodic, content-diffed re-push.
        set_global_param('dscp_classify', [{'dscp': e.dscp, 'cidr': e.cidr} for e in params.entries])
    return {'result': 'done', 'reason': 'changes applied', 'route': 'dscp_classify'}

class VPN(str, Enum):
    openvpn = "openvpn"
    openvpnbonding = "openvpn_bonding"
    glorytuntcp = "glorytun_tcp"
    glorytunudp = "glorytun_udp"
    dsvpn = "dsvpn"
    mlvpn = "mlvpn"
    mqvpn = "mqvpn"
    softether = "softether"
    none = "none"

class Vpn(BaseModel):
    vpn: VPN

def _installed_vpn_types():
    """Return the VPN enum values whose backing service is actually installed on this VPS.

    Mirrors the same "is it installed" file checks each /<vpn> POST endpoint
    already guards on, so this stays in sync with what setting that VPN would
    actually do.
    """
    installed = []
    if os.path.isfile('/etc/glorytun-tcp/tun0'):
        installed.append(VPN.glorytuntcp.value)
    if os.path.isfile('/etc/glorytun-udp/tun0'):
        installed.append(VPN.glorytunudp.value)
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        installed.append(VPN.openvpn.value)
    if os.path.isfile('/etc/openvpn/bonding1.conf'):
        installed.append(VPN.openvpnbonding.value)
    if os.path.isfile('/etc/dsvpn/dsvpn0'):
        installed.append(VPN.dsvpn.value)
    if os.path.isfile('/etc/mlvpn/mlvpn0.conf'):
        installed.append(VPN.mlvpn.value)
    if os.path.isfile(MQVPN_SERVER_FILE):
        installed.append(VPN.mqvpn.value)
    if os.path.isfile('/var/lib/softether/vpn_server.config'):
        installed.append(VPN.softether.value)
    installed.append(VPN.none.value)
    return installed

# Set global VPN config
@app.post('/vpn', summary="Set current VPN used by the current user")
def vpn(*, vpnconfig: Vpn, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'vpn'}
    vpn = vpnconfig.vpn
    if not vpn:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'vpn'}
    # The VPN omr-service watches and restarts: the main router's one.
    if _is_server_admin(current_user):
        _atomic_write_text('/etc/openmptcprouter-vps-admin/current-vpn', vpn + '\n')
    LOG.debug("modif_config_user for vpn setting")
    modif_config_user(current_user.username, {'vpn': vpn})
    current_user.vpn = vpn
    #set_lastchange()
    return {'result': 'done', 'reason': 'changes applied'}

@app.get('/vpn_list', summary="List VPN types installed and available on this server")
def vpn_list(current_user: User = Depends(get_current_user)):
    return {'result': 'done', 'vpn': _installed_vpn_types()}

class _VxlanIds(BaseModel):
    """vni/port range checks shared by the self-service and admin models."""
    vni: Optional[int] = None
    port: Optional[int] = None

    @field_validator('vni')
    @classmethod
    def _vni_range(cls, v):
        if v is not None and not 0 <= v <= 0xFFFFFF:
            raise ValueError('vni must be between 0 and 16777215')
        return v

    @field_validator('port')
    @classmethod
    def _port_range(cls, v):
        if v is not None and not 1 <= v <= 65535:
            raise ValueError('port must be between 1 and 65535')
        return v

class Vxlan(_VxlanIds):
    enable: bool = True
    mode: Optional[str] = None
    localip: Optional[str] = None
    remoteip: Optional[str] = None
    localip6: Optional[str] = None
    remoteip6: Optional[str] = None
    # 1280: the tunnel's IPv6 address needs it; above 9000 no link carries it
    mtu: Optional[int] = Query(None, ge=1280, le=9000)

def _vxlan_as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return value

def _vxlan_assignments(exclude_username=None, data=None):
    """Return {username: {'vni', 'port'}} for every user carrying a userid,
    admin or not, as the omr-vxlan@ units would create the devices.

    Used to flag collisions before assigning a VNI or port. Two users on the
    same VNI *and* the same UDP port is a hard error: the kernel refuses a
    second VXLAN device with the same VNI on the same dstport whatever the
    local/remote addresses ("A VXLAN device with the specified VNI already
    exists"), so the second omr-vxlan@ unit fails at `ip link add` and that
    user gets no tunnel at all. Two users on the same VNI but different ports
    is legal, and how they land on the same server-side bridge (shared L2
    segment) in L2 mode.
    """
    if data is None:
        data = read_omr_config()
    assignments = {}
    if not data or 'users' not in data:
        return assignments
    for username, ucfg in data['users'][0].items():
        if username == exclude_username:
            continue
        try:
            userid = int(ucfg.get('userid'))
        except (TypeError, ValueError):
            continue
        cfg = get_vxlan_config(username, userid, data)
        assignments[username] = {'vni': _vxlan_as_int(cfg['vni']), 'port': _vxlan_as_int(cfg['port']),
                                 'enabled': cfg['enabled'], 'userid': userid}
    return assignments

def _vxlan_conflicts(username, vni, port, data=None):
    """Other users sharing *vni*, split into (same UDP port, other port) lists."""
    same_port, other_port = [], []
    vni, port = _vxlan_as_int(vni), _vxlan_as_int(port)
    for other, cfg in _vxlan_assignments(username, data).items():
        if cfg['vni'] != vni:
            continue
        (same_port if cfg['port'] == port else other_port).append(other)
    return sorted(same_port), sorted(other_port)

def _vxlan_vni_taken_error(username, userid, cfg, data=None):
    """API conflict if the VNI of *cfg* is another enabled user's and the
    admin did not merge them, None otherwise. A user without a VNI has
    userid+1: given by the admin to another one, the next user of that
    userid landed on that one's L2 bridge, with a port of its own choosing.
    A merge is the admin's when this user was merged (/vxlan_user force),
    or when none of them is on its default VNI (the admin gave it to each)."""
    vni = _vxlan_as_int(cfg['vni'])
    sharing = {other: a for other, a in _vxlan_assignments(username, data).items()
               if a['enabled'] and a['vni'] == vni}
    if not sharing or cfg.get('vni_shared'):
        return None
    if vni != userid + 1 and all(a['vni'] != a['userid'] + 1 for a in sharing.values()):
        return None
    return {
        'result': 'conflict',
        'reason': 'VNI ' + str(vni) + ' already used by: ' + ', '.join(sorted(sharing))
                  + ' (the administrator assigns another VNI, or merges them on purpose with /vxlan_user force=true)',
        'route': 'vxlan'
    }

def _vxlan_hard_conflict(route, vni, port, users):
    return {
        'result': 'conflict',
        'reason': 'VNI ' + str(vni) + ' on UDP port ' + str(port) + ' already used by: ' + ', '.join(users)
                  + ' (Linux refuses a second VXLAN device with the same VNI on the same port,'
                  + ' so users sharing a VNI must each have their own port)',
        'route': route
    }

def _merge_vxlan_config(username, userid, data=None, **overrides):
    """Merge overrides onto the user's current vxlan config (modif_config_user
    replaces the whole 'vxlan' key rather than deep-merging it, so callers
    must pass the full desired dict or previously set fields, VNI included,
    get silently wiped on the next partial update)."""
    merged = get_vxlan_config(username, userid, data)
    merged.update({k: v for k, v in overrides.items() if v is not None})
    return merged

def _vxlan_port_error(username, userid, port, route, data=None):
    """API error when *port*, a new VXLAN port of the user, is one of the
    VPS's own UDP ports, None otherwise. The kernel binds it on every
    address and vxlan_input drops it from outside the VPN: on e.g.
    shadowsocks' 65101 it took that UDP from every router. Admin or not.
    The kernel listens on the VXLAN ports of the other users: one of them
    is shared, unless a process (or a proxy, MQVPN) has it too."""
    if port is None:
        return None
    if data is None:
        data = read_omr_config()
    if port == _vxlan_as_int(get_vxlan_config(username, userid, data)['port']):
        return None
    vxlan_ports = {a['port'] for a in _vxlan_assignments(username, data).values()}
    spans = _vxlan_service_ports(data) + [span for span in _listening_ports('udp') if span[0] not in vxlan_ports]
    if any(a <= port <= b for a, b in spans):
        return {'result': 'error', 'reason': 'Port used by the server', 'route': route}
    return None

# Set VXLAN tunnel over the VPN, either routed (L3) or bridged into the LAN (L2)
def _vxlan_tunnel_ip_error(username, userid, vxlanconfig, data=None):
    """API error for the first tunnel address of a /vxlan request that isn't
    a /30 (/126) of the VXLAN pools, or whose slice another user has (as
    configured, or by default), or is the default of another userid: one
    not given yet got it at /add_user, and the same address on two
    devices."""
    fields = (('localip', vxlanconfig.localip, 4), ('remoteip', vxlanconfig.remoteip, 4),
              ('localip6', vxlanconfig.localip6, 6), ('remoteip6', vxlanconfig.remoteip6, 6))
    for name, value, family in fields:
        if value and _vxlan_tunnel_net(value, family) is None:
            return {'result': 'error', 'reason': f'Invalid {name}', 'route': 'vxlan'}
    if data is None:
        data = read_omr_config()
    for other, ucfg in (data.get('users') or [{}])[0].items():
        if other == username:
            continue
        try:
            other_cfg = get_vxlan_config(other, int(ucfg.get('userid')), data)
        except (TypeError, ValueError, OSError, KeyError):
            continue
        for name, value, family in fields:
            if not value or not name.startswith('local'):
                continue
            mine = _vxlan_tunnel_net(value, family)
            theirs = [_vxlan_tunnel_net(other_cfg.get(key) or '', family) for key in (name, name.replace('local', 'remote'))]
            if any(net is not None and mine.overlaps(net) for net in theirs):
                return {'result': 'error', 'reason': f'{name} already used by another user', 'route': 'vxlan'}
    # An address the user already has is left as it is: one stored before
    # this check refused every /vxlan of that router, disabling it included
    stored = _user_vxlan_stored(username, data)
    fields = [(name, value, family) for name, value, family in fields
              if not (value and stored.get(name) and
                      _vxlan_tunnel_net(value, family) == _vxlan_tunnel_net(str(stored[name]), family))]
    for other_userid in range(USERID_MAX + 1):
        if other_userid == userid:
            continue
        defaults = {4: _vxlan_default_v4(other_userid)[0], 6: _vxlan_default_v6(other_userid)[0]}
        for name, value, family in fields:
            if value and name.startswith('local') and defaults[family] and \
               _vxlan_tunnel_net(value, family).overlaps(_vxlan_tunnel_net(defaults[family], family)):
                return {'result': 'error', 'reason': f'{name} is the default of another userid', 'route': 'vxlan'}
    return None

def _save_vxlan_config(username, userid, vxlan_config, data=None):
    """Store *vxlan_config* as the user's, resync vxlan_input when its
    enabled port changes, and write its omr-vxlan file: each route that
    stored it had to remember the resync."""
    port_before = _vxlan_enabled_port(_user_vxlan_stored(username, data))
    modif_config_user(username, {'vxlan': vxlan_config})
    if _vxlan_enabled_port(vxlan_config) != port_before:
        _nft_sync_vxlan_input()
    write_vxlan_conf(username, userid)

@app.post('/vxlan', summary="Set VXLAN tunnel over the VPN for the current user")
@_serialise_config_write   # the conflict checks and the save, as one step
def vxlan(*, vxlanconfig: Vxlan, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'vxlan'}
    userid = current_user.userid
    if userid is None:
        if current_user.permissions != "admin":
            # Its files would be userid 0's, the main router's.
            return _no_userid_error('vxlan')
        userid = 0   # a router logged in as admin is the main one
    userid = int(userid)
    if vxlanconfig.vni is not None and current_user.permissions != "admin":
        return {'result': 'permission', 'reason': 'VNI is admin-assigned, ask your administrator', 'route': 'vxlan'}
    # Parsed once for every check: it was once per check, and per user in
    # the loops over them, under the config lock
    data = read_omr_config()
    error = _vxlan_port_error(current_user.username, userid, vxlanconfig.port, 'vxlan', data) or \
        _vxlan_tunnel_ip_error(current_user.username, userid, vxlanconfig, data)
    if error:
        return error
    mode = vxlanconfig.mode if vxlanconfig.mode in ('l2', 'l3') else None
    vxlan_user_config = _merge_vxlan_config(
        current_user.username, userid, data,
        enabled=vxlanconfig.enable, mode=mode, vni=vxlanconfig.vni,
        port=vxlanconfig.port, localip=vxlanconfig.localip or None,
        remoteip=vxlanconfig.remoteip or None, localip6=vxlanconfig.localip6 or None,
        remoteip6=vxlanconfig.remoteip6 or None, mtu=vxlanconfig.mtu
    )
    if vxlan_user_config['enabled']:
        same_port, _other_port = _vxlan_conflicts(current_user.username, vxlan_user_config['vni'],
                                                  vxlan_user_config['port'], data)
        if same_port:
            return _vxlan_hard_conflict('vxlan', vxlan_user_config['vni'], vxlan_user_config['port'], same_port)
        error = _vxlan_vni_taken_error(current_user.username, userid, vxlan_user_config, data)
        if error:
            return error
    LOG.debug("modif_config_user for vxlan setting")
    _save_vxlan_config(current_user.username, userid, vxlan_user_config, data)
    return {'result': 'done', 'reason': 'changes applied', 'vxlan': vxlan_user_config}

@app.get('/vxlan_vnis', summary="Admin: list every user's VXLAN VNI and port assignment")
def vxlan_vnis(current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'vxlan_vnis'}
    data = read_omr_config()
    if not data or 'users' not in data:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'vxlan_vnis'}
    users = {}
    for username, ucfg in data['users'][0].items():
        try:
            userid = int(ucfg.get('userid'))
        except (TypeError, ValueError):
            continue
        cfg = get_vxlan_config(username, userid, data)
        users[username] = {'userid': userid, 'enabled': cfg['enabled'], 'mode': cfg['mode'], 'vni': cfg['vni'], 'port': cfg['port']}
    return {'result': 'done', 'users': users}

class VxlanUser(_VxlanIds):
    username: str = Query(..., pattern=USERNAME_PATTERN, title="Username")
    mode: Optional[str] = None
    enable: Optional[bool] = None
    force: bool = False

@app.post('/vxlan_user', summary="Admin: assign a user's VXLAN VNI, UDP port, mode or enabled state")
@_serialise_config_write   # the conflict checks and the save, as one step
def vxlan_user_set_config(*, params: VxlanUser, current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'vxlan_user'}
    data = read_omr_config()
    if not data or 'users' not in data or params.username not in data['users'][0]:
        return {'result': 'error', 'reason': 'User not found', 'route': 'vxlan_user'}
    try:
        userid = int(data['users'][0][params.username].get('userid'))
    except (TypeError, ValueError):
        return {'result': 'error', 'reason': 'User has no userid', 'route': 'vxlan_user'}
    if params.mode is not None and params.mode not in ('l2', 'l3'):
        return {'result': 'error', 'reason': 'mode must be l2 or l3', 'route': 'vxlan_user'}
    error = _vxlan_port_error(params.username, userid, params.port, 'vxlan_user', data)
    if error:
        return error
    vxlan_user_config = _merge_vxlan_config(params.username, userid, data, vni=params.vni, port=params.port, mode=params.mode)
    if params.enable is not None:
        vxlan_user_config['enabled'] = params.enable
    same_port, other_port = _vxlan_conflicts(params.username, vxlan_user_config['vni'], vxlan_user_config['port'], data)
    # A VNI+port pair another user already holds is never accepted, force or
    # not (see _vxlan_assignments); the only exception is a request that
    # merely disables an already colliding user, since that removes a device
    # rather than creating one.
    assigning = params.vni is not None or params.port is not None
    if same_port and (assigning or vxlan_user_config['enabled']):
        return _vxlan_hard_conflict('vxlan_user', vxlan_user_config['vni'], vxlan_user_config['port'], same_port)
    if other_port and params.vni is not None and not params.force:
        return {
            'result': 'conflict',
            'reason': 'VNI ' + str(vxlan_user_config['vni']) + ' already used by: ' + ', '.join(other_port)
                      + ' (pass force=true to merge them into the same L2 segment on purpose;'
                      + ' they already use a different port so both devices can coexist)',
            'route': 'vxlan_user'
        }
    if params.vni is not None:
        # Merged on purpose: /vxlan lets them share it, each of them
        vxlan_user_config['vni_shared'] = bool(other_port)
        for other in other_port:
            try:
                other_userid = int(data['users'][0][other].get('userid'))
            except (KeyError, TypeError, ValueError):
                continue
            modif_config_user(other, {'vxlan': _merge_vxlan_config(other, other_userid, data, vni_shared=True)})
    _save_vxlan_config(params.username, userid, vxlan_user_config, data)
    return {'result': 'done', 'reason': 'changes applied', 'vxlan': vxlan_user_config, 'route': 'vxlan_user'}

class PROXY(str, Enum):
    """Proxy names shared by POST /proxy, /config and /proxy_list.

    The single source of truth for the proxy vocabulary: /config's
    proxy.available and /proxy_list are built from these values (see
    _installed_proxy_types()), because the router posts back the name it read
    from /config and any name only one side knows is a 422 on the proxy switch.
    v2ray-vless / xray-vless and v2ray / xray both name plain VLESS; the VPS
    side keys on the substring ('xray' in proxy), so the variants are served by
    the same process.
    """
    v2ray = "v2ray"
    v2rayvmess = "v2ray-vmess"
    v2raysocks = "v2ray-socks"
    v2raytrojan = "v2ray-trojan"
    xray = "xray"
    xrayvlessreality = "xray-vless-reality"
    xrayvmess = "xray-vmess"
    xraysocks = "xray-socks"
    xraytrojan = "xray-trojan"
    xrayshadowsocks = "xray-shadowsocks"
    shadowsockslibev = "shadowsocks"
    shadowsocksgo = "shadowsocks-go"
    shadowsocksrust = "shadowsocks-rust"
    none = "none"
    # Plain VLESS also spelled out, same inbound as v2ray / xray above
    v2rayvless = "v2ray-vless"
    xrayvless = "xray-vless"

class Proxy(BaseModel):
    proxy: PROXY

def _installed_proxy_types():
    """Return the PROXY enum values whose backing service is actually installed on this VPS.

    Mirrors the same "is it installed" file checks each /<proxy> POST endpoint
    already guards on, so this stays in sync with what setting that proxy would
    actually do. Feeds both /proxy_list and /config's proxy.available, which is
    what the router builds its proxy list from, so every name returned here has
    to be a PROXY value POST /proxy accepts.
    """
    installed = []
    if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        installed.append(PROXY.shadowsockslibev.value)
    if os.path.isfile('/etc/shadowsocks-go/server.json'):
        installed.append(PROXY.shadowsocksgo.value)
        installed.append(PROXY.shadowsocksrust.value)
    if os.path.isfile('/etc/v2ray/v2ray-server.json'):
        installed += [PROXY.v2ray.value, PROXY.v2rayvless.value, PROXY.v2rayvmess.value,
                      PROXY.v2raysocks.value, PROXY.v2raytrojan.value]
    if os.path.isfile('/etc/xray/xray-server.json'):
        installed += [PROXY.xray.value, PROXY.xrayvless.value, PROXY.xrayvlessreality.value,
                      PROXY.xrayvmess.value, PROXY.xraysocks.value, PROXY.xraytrojan.value,
                      PROXY.xrayshadowsocks.value]
    installed.append(PROXY.none.value)
    return installed

# Set global Proxy config
@app.post('/proxy', summary="Set Proxy used by the current user")
def proxy(*, proxyconfig: Proxy, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'proxy'}
    proxy = proxyconfig.proxy
    if not proxy:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'proxy'}
    if _is_server_admin(current_user):
        _atomic_write_text('/etc/openmptcprouter-vps-admin/current-proxy', proxy + '\n')
    LOG.debug("modif_config_user for proxy")
    modif_config_user(current_user.username, {'proxy': proxy})
    #current_user.proxy = proxy
    #set_lastchange()
    return {'result': 'done', 'reason': 'changes applied'}

@app.get('/proxy_list', summary="List Proxy types installed and available on this server")
def proxy_list(current_user: User = Depends(get_current_user)):
    return {'result': 'done', 'proxy': _installed_proxy_types()}


_TUNNEL_PORT_FILES = ('/etc/glorytun-tcp/tun*', '/etc/glorytun-udp/tun*', '/etc/dsvpn/dsvpn*')
_TUNNEL_PORT_RE = re.compile(r'(BIND_)?PORT=(\d+)\s*$')

def _tunnel_file_ports(path):
    """The ports a glorytun or dsvpn config listens on: its BIND_PORT= when
    it has one (glorytun-udp, whose PORT= is the client's, 5000), else its
    PORT=."""
    ports, bind_ports = set(), set()
    try:
        with open(path) as f:
            for line in f:
                m = _TUNNEL_PORT_RE.match(line.strip())
                if m:
                    (bind_ports if m.group(1) else ports).add(int(m.group(2)))
    except OSError:
        pass  # no such tunnel
    return bind_ports or ports

# glorytun's 650NN and DSVPN's 654NN of userid NN (add_glorytun_tcp,
# add_glorytun_udp, add_dsvpn)
TUNNEL_DEFAULT_PORT_BASES = (65000, 65400)

def _tunnel_port_error(user, port, protos, own_files):
    """Why *user* can't move its glorytun/dsvpn daemon(s) (configs
    *own_files*) to *port*, None if it can. These daemons listen on every
    address and restart forever: on a port of the server (this API, SSH...)
    or of another user's tunnel, whichever started first took it from the
    other, at each boot. The administrator and the main router pick any,
    but a UDP port a user's VXLAN has (see _vxlan_port_users)."""
    own = set().union(*(_tunnel_file_ports(conf) for conf in own_files)) if own_files else set()
    if port in own:
        return None
    if 'udp' in protos:
        vxlan_users = _vxlan_port_users(port)
        if vxlan_users:
            return 'Port used by the VXLAN of: ' + ', '.join(vxlan_users)
    if _is_server_admin(user):
        return None
    for pattern in _TUNNEL_PORT_FILES:
        for conf in glob.glob(pattern):
            if conf not in own_files and not conf.endswith(".key") and port in _tunnel_file_ports(conf):
                return 'Port already used by another user'
    # The default ports of the userids not made yet: /add_user writes them
    # with no check, and the new user's daemon fought this one for the port
    userid = _router_userid(user)
    for base in TUNNEL_DEFAULT_PORT_BASES:
        if base <= port <= base + GLORYTUN_USERID_MAX and port - base != userid:
            return 'Port reserved for another user'
    api_port = read_omr_config().get('port', 65500)
    if port == api_port or any(a <= port <= b for proto in protos for a, b in _server_ports(proto)):
        return 'Port used by the server'
    return None

def _tunnel_key_valid(key):
    """/glorytun's and /dsvpn's key, written as the key file the daemon
    reads: an empty one broke the tunnel, a newline or a space made it
    another key than the router's."""
    return bool(key) and len(key) <= 256 and key.isprintable() and not any(c.isspace() for c in key)

class GlorytunConfig(BaseModel):
    key: str
    port: int = Query(..., gt=0, le=65535, title="Glorytun TCP and UDP port")
    chacha: bool = Query(True, title="Enable of disable chacha20, if disable AES is used")

# Set Glorytun config
@app.post('/glorytun', summary="Modify Glorytun configuration")
@_serialise_config_write   # the port check and the write, as one step
def glorytun(*, glorytunconfig: GlorytunConfig, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'glorytun'}
    if not os.path.isfile('/etc/glorytun-tcp/tun0') and not os.path.isfile('/etc/glorytun-udp/tun0'):
        return {'result': 'warning', 'reason': 'Glorytun is not installed', 'route': 'glorytun'}

    userid = current_user.userid
    if userid is None:
        if current_user.permissions != "admin":
            # Its files would be userid 0's, the main router's.
            return _no_userid_error('glorytun')
        userid = 0   # a router logged in as admin is the main one
    userid = int(userid)
    key = glorytunconfig.key
    port = glorytunconfig.port
    chacha = glorytunconfig.chacha
    if not _tunnel_key_valid(key):
        return {'result': 'error', 'reason': 'Invalid key', 'route': 'glorytun'}
    own_files = [conf for conf in ('/etc/glorytun-tcp/tun' + str(userid), '/etc/glorytun-udp/tun' + str(userid))
                 if os.path.isfile(conf)]
    if not own_files:
        # Nothing to configure, and its port was opened all the same.
        return {'result': 'error', 'reason': 'No Glorytun tunnel for this user', 'route': 'glorytun'}
    error = _tunnel_port_error(current_user, port, ('tcp', 'udp'), own_files)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'glorytun'}
    old_ports = set().union(*(_tunnel_file_ports(conf) for conf in own_files)) if own_files else set()
    def _snapshot(*paths):
        # What a glorytun daemon reads: a change of either its config or its
        # key needs a restart. Only the configs were compared, so a new key
        # alone was not used until the next restart.
        snapshot = []
        for p in paths:
            try:
                snapshot.append(file_as_bytes(p))
            except OSError:
                snapshot.append(None)
        return snapshot

    # Built in memory and written atomically: a mkstemp() copy in /tmp (a
    # tmpfs) could not be renamed into /etc, so move() copied it over the
    # config in place, truncating it first. Each of tcp and udp is updated
    # only if this user has it: either can be installed without the other.
    tcp_conf = '/etc/glorytun-tcp/tun' + str(userid)
    if os.path.isfile(tcp_conf):
        before = _snapshot(tcp_conf, tcp_conf + '.key')
        _atomic_write_text(tcp_conf + '.key', key, new_mode=0o600)
        lines = []
        with open(tcp_conf, 'r') as f:
            for line in f:
                if 'PORT=' in line:
                    lines.append('PORT=' + str(port) + '\n')
                elif 'OPTIONS=' in line:
                    if chacha:
                        lines.append('OPTIONS="chacha20 retry count -1 const 5000000 timeout 90000 keepalive count 5 idle 10 interval 2 buffer-size 65536 multiqueue"\n')
                    else:
                        lines.append('OPTIONS="retry count -1 const 5000000 timeout 90000 keepalive count 5 idle 10 interval 2 buffer-size 65536 multiqueue"\n')
                else:
                    lines.append(line)
        _atomic_write_text(tcp_conf, ''.join(lines))
        if _snapshot(tcp_conf, tcp_conf + '.key') != before:
            _restart_service(f"glorytun-tcp@tun{userid}")
    udp_conf = '/etc/glorytun-udp/tun' + str(userid)
    if os.path.isfile(udp_conf):
        before = _snapshot(udp_conf, udp_conf + '.key')
        _atomic_write_text(udp_conf + '.key', key, new_mode=0o600)
        lines = []
        with open(udp_conf, 'r') as f:
            for line in f:
                if 'BIND_PORT=' in line:
                    lines.append('BIND_PORT=' + str(port) + '\n')
                elif 'OPTIONS=' in line:
                    if chacha:
                        lines.append('OPTIONS="chacha persist"\n')
                    else:
                        lines.append('OPTIONS="persist"\n')
                else:
                    lines.append(line)
        _atomic_write_text(udp_conf, ''.join(lines))
        if _snapshot(udp_conf, udp_conf + '.key') != before:
            _restart_service(f"glorytun-udp@tun{userid}")
    error = _fw_open_service_port(current_user, port, 'glorytun', (('tcp', 4), ('udp', 4)))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'glorytun'}
    for old_port in old_ports - {port}:
        # the old port stayed open
        shorewall_del_port(current_user.username, str(old_port), 'tcp', 'glorytun')
        shorewall_del_port(current_user.username, str(old_port), 'udp', 'glorytun')
    #set_lastchange()
    return {'result': 'done'}

# Set A Dead Simple VPN config
class DSVPN(BaseModel):
    key: str
    port: int = Query(..., gt=0, le=65535)

@app.post('/dsvpn', summary="Modify DSVPN configuration")
@_serialise_config_write   # the port check and the write, as one step
def dsvpn(*, params: DSVPN, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'dsvpn'}
    # The installer creates dsvpn0 (dsvpn0.key since it moved dsvpn.key);
    # /etc/dsvpn/dsvpn, checked here before, does not exist, so this always
    # answered "not installed".
    if not os.path.isfile('/etc/dsvpn/dsvpn0'):
        return {'result': 'warning', 'reason': 'DSVPN is not installed', 'route': 'dsvpn'}
    userid = current_user.userid
    if userid is None:
        if current_user.permissions != "admin":
            # Its files would be userid 0's, the main router's.
            return _no_userid_error('dsvpn')
        userid = 0   # a router logged in as admin is the main one
    userid = int(userid)
    if not os.path.isfile('/etc/dsvpn/dsvpn' + str(userid)):
        return {'result': 'warning', 'reason': 'DSVPN is not set up for this user', 'route': 'dsvpn'}
    key = params.key
    port = params.port
    if not key or port is None:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'dsvpn'}
    if not _tunnel_key_valid(key):
        return {'result': 'error', 'reason': 'Invalid key', 'route': 'dsvpn'}
    dsvpn_conf = '/etc/dsvpn/dsvpn' + str(userid)
    error = _tunnel_port_error(current_user, port, ('tcp',), [dsvpn_conf])
    if error:
        return {'result': 'error', 'reason': error, 'route': 'dsvpn'}
    old_ports = _tunnel_file_ports(dsvpn_conf)

    dsvpn_key_file = dsvpn_conf + '.key'
    # Both files, before either is written: the config was rewritten before
    # the snapshot, and only the key was compared, so a new port alone was
    # saved but never used.
    before = [hashlib.md5(file_as_bytes(conf)).hexdigest() for conf in (dsvpn_conf, dsvpn_key_file)]
    lines = []
    with open(dsvpn_conf, 'r') as f:
        for line in f:
            if 'PORT=' in line:
                lines.append('PORT=' + str(port) + '\n')
            else:
                lines.append(line)
    _atomic_write_text(dsvpn_conf, ''.join(lines))
    _atomic_write_text(dsvpn_key_file, key, new_mode=0o600)
    after = [hashlib.md5(file_as_bytes(conf)).hexdigest() for conf in (dsvpn_conf, dsvpn_key_file)]
    if before != after:
        _restart_service(f"dsvpn-server@dsvpn{userid}")
    error = _fw_open_service_port(current_user, port, 'dsvpn', (('tcp', 4),))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'dsvpn'}
    for old_port in old_ports - {port}:
        shorewall_del_port(current_user.username, str(old_port), 'tcp', 'dsvpn')
    #set_lastchange()
    return {'result': 'done'}

# Set MLVPN config
class MLVPN(BaseModel):
    timeout: int
    reorder_buffer_size: int
    loss_tolerence: int
    cleartext_data: int
    password: str

_MLVPN_PASSWORD_RE = re.compile(r"[A-Za-z0-9!#$&'()*+,./:;<=>?@\[\]^_`{|}~-]{1,128}")

@app.post('/mlvpn', summary="Modify MLVPN configuration")
def mlvpn(*, params: MLVPN, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mlvpn'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('mlvpn')
    # A quoted value of an ini file: a newline would add lines to
    # mlvpn0.conf, and configparser refuses a '%'.
    if not _MLVPN_PASSWORD_RE.fullmatch(params.password):
        return {'result': 'error', 'reason': 'Invalid password', 'route': 'mlvpn'}
    if not os.path.isfile('/etc/mlvpn/mlvpn0.conf'):
        return {'result': 'warning', 'reason': 'MLVPN is not installed', 'route': 'mlvpn'}
    initial_md5 = hashlib.md5(file_as_bytes('/etc/mlvpn/mlvpn0.conf')).hexdigest()
    mlvpn_config = configparser.ConfigParser()
    with open(r'/etc/mlvpn/mlvpn0.conf') as conf_file:
        mlvpn_config.read_file(conf_file)
    mlvpn_config.set('general', 'password', '"' + params.password + '"')
    mlvpn_config.set('general', 'timeout',str(params.timeout))
    mlvpn_config.set('general', 'reorder_buffer_size',str(params.reorder_buffer_size))
    mlvpn_config.set('general', 'loss_tolerence',str(params.loss_tolerence))
    mlvpn_config.set('general', 'cleartext_data',str(params.cleartext_data))
    mlvpn_file = io.StringIO()
    mlvpn_config.write(mlvpn_file)
    # It holds the password: 0600 if it is ever created.
    _atomic_write_text('/etc/mlvpn/mlvpn0.conf', mlvpn_file.getvalue(), new_mode=0o600)
    final_md5 = hashlib.md5(file_as_bytes('/etc/mlvpn/mlvpn0.conf')).hexdigest()
    if initial_md5 != final_md5:
        _restart_service("mlvpn@mlvpn0")
        #set_lastchange()
    return {'result': 'done', 'reason': 'changes applied', 'route': 'mlvpn'}


# MQVPN helpers

MQVPN_CONTROL_DEFAULT = ('127.0.0.1', 9090)

def _mqvpn_control_addr():
    """Return the (host, port) of MQVPN's JSON control API.

    Taken from ``control_listen`` in /etc/mqvpn/server.json, the address the
    daemon binds its control socket to, in the same forms the daemon accepts
    ("HOST:PORT" split on the last colon, or "[V6]:PORT" for IPv6). A wildcard
    bind (0.0.0.0 / ::) is reached through the matching loopback address.
    Falls back to 127.0.0.1:9090 (what omr-admin always used before
    control_listen was honoured) when the file or the key is missing, or when
    the value is malformed.
    """
    try:
        listen = _mqvpn_server_cfg().get('control_listen')
    except Exception as e:
        LOG.debug("MQVPN control_listen read error (" + str(e) + ")")
        return MQVPN_CONTROL_DEFAULT
    if not isinstance(listen, str) or not listen.strip():
        return MQVPN_CONTROL_DEFAULT
    listen = listen.strip()
    if listen.startswith('['):
        close = listen.find(']')
        if close < 2 or listen[close + 1:close + 2] != ':':
            host, port_str = '', ''
        else:
            host, port_str = listen[1:close], listen[close + 2:]
    else:
        host, _sep, port_str = listen.rpartition(':')
    port = int(port_str) if port_str.isascii() and port_str.isdigit() else 0
    if not host or not 0 < port <= 65535:
        LOG.warning("MQVPN control_listen '%s' is invalid, using %s:%d",
                    listen, MQVPN_CONTROL_DEFAULT[0], MQVPN_CONTROL_DEFAULT[1])
        return MQVPN_CONTROL_DEFAULT
    if host in ('0.0.0.0', '*'):
        host = '127.0.0.1'
    elif host == '::':
        host = '::1'
    return host, port

def mqvpn_api(cmd: dict) -> dict:
    try:
        with socket.create_connection(_mqvpn_control_addr(), timeout=5) as s:
            s.sendall((json.dumps(cmd) + '\n').encode())
            data = b''
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b'\n' in chunk:
                    break
        return json.loads(data.decode().strip())
    except Exception as e:
        # Details stay in the log: this error is relayed to API clients
        LOG.debug("MQVPN control API error (%s)", e)
        return {'ok': False, 'error': 'MQVPN control API unreachable or invalid reply'}

# Short: /status's traffic counters are the router's rate, a poll within
# it gets the same bytes again
MQVPN_STATUS_TTL = 2
_mqvpn_status_cache = {'at': 0.0, 'status': None}
_mqvpn_status_lock = threading.Lock()

def _mqvpn_status():
    """The daemon's get_status, shared for MQVPN_STATUS_TTL seconds: every
    router's /status and /config asked for every client and path, N full
    dumps a polling cycle. None if it can't be had. A failure is shared
    too: with the daemon stalled, each router's request waited its 5 s
    timeout in turn behind the lock, and logged it."""
    with _mqvpn_status_lock:
        now = time.monotonic()
        if _mqvpn_status_cache['status'] is not None and now - _mqvpn_status_cache['at'] < MQVPN_STATUS_TTL:
            return _mqvpn_status_cache['status'] or None
        status = mqvpn_api({'cmd': 'get_status'})
        if not status.get('ok'):
            # Logged: every user's traffic read 0, and nothing said why.
            # 'response too large' (past 128 KB) was one; mqvpn 0.19.2 sizes
            # its buffer for 253 users with every path, it no longer comes.
            LOG.warning("MQVPN get_status failed: %s", log_safe(status.get('error', status)))
            status = {}
        _mqvpn_status_cache.update(at=time.monotonic(), status=status)
        return status or None

def _mqvpn_user_bytes(username):
    """(rx, tx) of *username*'s MQVPN sessions, from the daemon. MQVPN is
    one server on one device (mqvpn0): mqvpn<userid> did not exist, every
    user read 0 and the main router everyone's traffic."""
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return 0, 0
    status = _mqvpn_status() or {}
    rx = tx = 0
    for client in status.get('clients') or []:
        if isinstance(client, dict) and client.get('user') == username:
            try:
                rx += int(client.get('bytes_rx') or 0)
                tx += int(client.get('bytes_tx') or 0)
            except (TypeError, ValueError):
                continue
    return rx, tx

# Set MQVPN config
class MQVPNcc(str, Enum):
    bbr2 = "bbr2"
    bbr = "bbr"
    cubic = "cubic"
    new_reno = "new_reno"
    copa = "copa"
    unlimited = "unlimited"

class MQVPNReinjectionMode(str, Enum):
    default = "default"
    deadline = "deadline"
    # Gone from mqvpn 0.18.0, which runs it as default: still taken from a
    # router of before, written as default
    dgram = "dgram"

class MQVPNFecScheme(str, Enum):
    galois_calculation = "galois_calculation"
    packet_mask = "packet_mask"
    reed_solomon = "reed_solomon"
    xor = "xor"

# mqvpn's own names (src/mqvpn_sched_names.h): with any other, the daemon
# refused its config and stopped, for every user.
class MQVPNScheduler(str, Enum):
    minrtt = "minrtt"
    wlb = "wlb"
    backup = "backup"
    backup_fec = "backup_fec"
    rap = "rap"
    wlb_udp_pin = "wlb_udp_pin"
    wrtt = "wrtt"
    wrr = "wrr"
    redundant = "redundant"
    dscp = "dscp"

# What mqvpn reads them as (src/config.c, src/reorder.h): an unsigned 32-bit
# wait, a cap that is a power of two, at most 16 rules.
MQVPN_REORDER_MAX_RULES = 16

class MQVPNReorder(BaseModel):
    # A JSON boolean in server.json (see _mqvpn_reorder_enabled)
    enabled: bool = False
    max_wait_ms: int = Query(30, ge=0, le=0xffffffff)
    cap_packets: int = Query(1024, ge=1, le=1 << 31)

    @field_validator('enabled', mode='before')
    @classmethod
    def _enabled(cls, value):
        # The router sends "on" or "off"
        enabled = _mqvpn_reorder_enabled(value)
        if enabled is None:
            raise ValueError('enabled must be on, off, auto, true or false')
        return enabled

    @field_validator('cap_packets')
    @classmethod
    def _power_of_two(cls, value):
        if value & (value - 1):
            raise ValueError('cap_packets must be a power of two')
        return value

class MQVPNReorderProto(str, Enum):
    udp = "udp"
    tcp = "tcp"

class MQVPNReorderProfile(str, Enum):
    cellular_bond = "cellular_bond"
    fiber_lte = "fiber_lte"
    quic_bulk = "quic_bulk"
    low_latency = "low_latency"
    default_udp = "default_udp"

class MQVPNReorderRule(BaseModel):
    proto: MQVPNReorderProto
    port: int = Query(..., ge=0, le=65535)
    profile: MQVPNReorderProfile

class MQVPN(BaseModel):
    # Ignored: the router sends the key /config gave it, its own user's,
    # which was written as the server-wide auth_key (see below).
    key: Optional[str] = None
    scheduler: MQVPNScheduler = MQVPNScheduler.wlb
    port: int = Query(443, gt=0, le=65535)
    fec_enable: bool = False
    fec_scheme: MQVPNFecScheme = MQVPNFecScheme.xor
    reinjection_control: bool = False
    reinjection_mode: MQVPNReinjectionMode = MQVPNReinjectionMode.default
    cc: MQVPNcc = MQVPNcc.bbr2
    reorder: Optional[MQVPNReorder] = None
    reorder_rules: Optional[List[MQVPNReorderRule]] = Query(None, max_length=MQVPN_REORDER_MAX_RULES)
    # mqvpn 0.18.0. None leaves server.json's value: a router of before
    # sends none of them. PathMTU and PMTUD have to match the router's.
    path_mtu: Optional[int] = Query(None, ge=0, le=9000)
    pmtud: Optional[bool] = None
    tun_offload: Optional[bool] = None
    tun_gro: Optional[bool] = None

    @field_validator('path_mtu')
    @classmethod
    def _mtu(cls, value):
        # mqvpn's cfgk_int_mtu: 0 (1400-byte packets) or 1280-9000, it
        # refused its config on any other, for every user
        if value is not None and 0 < value < 1280:
            raise ValueError('path_mtu must be 0 or 1280-9000')
        return value

@app.post('/mqvpn', summary="Modify MQVPN configuration")
def mqvpn_set_config(*, params: MQVPN, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mqvpn'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('mqvpn')
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn'}
    with _omr_config_lock():
        result, restart = _mqvpn_set_config_locked(params, current_user)
    # Out of the config lock: every request of every router (its token
    # check included) waited for mqvpn to stop, up to systemd's timeout
    if restart:
        _restart_service("mqvpn")
    return result

def _mqvpn_set_config_locked(params, current_user):
    """(answer, whether mqvpn has to restart)."""
    mqvpn_cfg = _mqvpn_server_cfg()
    # The content, not the file's bytes: add_mqvpn, remove_mqvpn and the
    # resume write it with indent=2, this with 4, and the next /mqvpn
    # restarted mqvpn, every session of every user cut, for no change
    initial = copy.deepcopy(mqvpn_cfg)
    mqvpn_listen = mqvpn_cfg.get('listen', '0.0.0.0:443')
    host_part = mqvpn_listen.rsplit(':', 1)[0]
    old_port = mqvpn_listen.rsplit(':', 1)[-1]
    if str(params.port) != old_port:
        # Moved onto a port a router redirects, or another service has,
        # MQVPN was unreachable (or could not bind it) for every user
        omr_config_data = read_omr_config()
        redirected = _port_redirected_by(omr_config_data, params.port, 'udp')
        if redirected:
            return {'result': 'error', 'reason': 'Port redirected by: ' + ', '.join(redirected), 'route': 'mqvpn'}, False
        vxlan_users = _vxlan_port_users(params.port, omr_config_data)
        if vxlan_users:
            return {'result': 'error', 'reason': 'Port used by the VXLAN of: ' + ', '.join(vxlan_users), 'route': 'mqvpn'}, False
        if any(a <= params.port <= b for a, b in _listening_ports('udp', ('mqvpn',))):
            return {'result': 'error', 'reason': 'Port used by the server', 'route': 'mqvpn'}, False
    # Not the server-wide auth_key: mqvpn checks it before the users' keys,
    # so the router's sessions were the "(global)" user's (its per-user
    # DSCP and weight pushes found no session) and its key kept working
    # once the user was removed. A key a release wrote there is dropped.
    _mqvpn_drop_user_auth_key(mqvpn_cfg)
    mqvpn_cfg['scheduler'] = params.scheduler
    mqvpn_cfg['listen'] = host_part + ':' + str(params.port)
    mqvpn_cfg['fec_enable'] = params.fec_enable
    mqvpn_cfg['fec_scheme'] = params.fec_scheme
    mqvpn_cfg['reinjection_control'] = params.reinjection_control
    if params.reinjection_mode == MQVPNReinjectionMode.dgram:
        mqvpn_cfg['reinjection_mode'] = MQVPNReinjectionMode.default
    else:
        mqvpn_cfg['reinjection_mode'] = params.reinjection_mode
    mqvpn_cfg['cc'] = params.cc
    if params.path_mtu is not None:
        mqvpn_cfg['path_mtu'] = params.path_mtu
    if params.pmtud is not None:
        mqvpn_cfg['pmtud'] = params.pmtud
    # mqvpn reads these in its "advanced" object only
    advanced = {k: v for k in ('tun_offload', 'tun_gro') if (v := getattr(params, k)) is not None}
    if advanced:
        if not isinstance(mqvpn_cfg.get('advanced'), dict):
            mqvpn_cfg['advanced'] = {}
        mqvpn_cfg['advanced'].update(advanced)
    if params.reorder is not None:
        mqvpn_cfg['reorder'] = params.reorder.model_dump(mode='json')
    else:
        _mqvpn_reorder_enabled_bool(mqvpn_cfg)
    if params.reorder_rules is not None:
        mqvpn_cfg['reorder_rules'] = [r.model_dump(mode='json') for r in params.reorder_rules]
    changed = mqvpn_cfg != initial
    if changed:
        _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_cfg, indent=2)
    error = _fw_open_service_port(current_user, params.port, 'mqvpn', (('udp', 4), ('udp', 6)))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'mqvpn'}, changed
    if str(params.port) != old_port:
        _fw_service_port_del(old_port, 'udp', 'mqvpn')
    return {'result': 'done', 'reason': 'changes applied', 'route': 'mqvpn'}, changed

# Set MQVPN per-user config (fixed IP)
class MQVPNUser(BaseModel):
    username: str
    fixed_ip: Optional[str] = None

@app.post('/mqvpn_user', summary="Set or clear a fixed IP for an MQVPN user")
def mqvpn_user_set_config(*, params: MQVPNUser, current_user: User = Depends(get_current_user)):
    if current_user.permissions not in ("admin",):
        return {'result': 'permission', 'reason': 'Admin only', 'route': 'mqvpn_user'}
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn_user'}
    with _omr_config_lock():
        result, restart = _mqvpn_user_set_config_locked(params)
    if restart:
        _restart_service("mqvpn")   # out of the lock, as /mqvpn
    return result

def _mqvpn_user_set_config_locked(params):
    """(answer, whether mqvpn has to restart)."""
    mqvpn_cfg = _mqvpn_server_cfg()
    initial = copy.deepcopy(mqvpn_cfg)   # the content, as /mqvpn
    users = mqvpn_cfg.get('users', [])
    user_entry = next((u for u in users if u.get('name') == params.username), None)
    if user_entry is None:
        return {'result': 'error', 'reason': 'User not found', 'route': 'mqvpn_user'}, False
    if params.fixed_ip:
        # An address of MQVPN's subnet, not its own (the first) nor another
        # user's: anything else made mqvpn refuse its config, or gave two
        # clients one address.
        try:
            fixed = ipaddress.ip_address(params.fixed_ip)
            subnet = ipaddress.ip_network(mqvpn_cfg.get('subnet', '10.255.220.0/24'), strict=False)
        except ValueError:
            return {'result': 'error', 'reason': 'Invalid fixed_ip', 'route': 'mqvpn_user'}, False
        hosts = subnet.hosts()
        server = next(hosts, None)
        if fixed.version != subnet.version or fixed not in subnet or fixed in (subnet.network_address, subnet.broadcast_address, server):
            return {'result': 'error', 'reason': 'Invalid fixed_ip', 'route': 'mqvpn_user'}, False
        if any(u is not user_entry and u.get('fixed_ip') == str(fixed) for u in users if isinstance(u, dict)) or \
           _mqvpn_suspended_fixed_ips().get(str(fixed), params.username) != params.username:
            return {'result': 'error', 'reason': 'fixed_ip already used by another user', 'route': 'mqvpn_user'}, False
        user_entry['fixed_ip'] = str(fixed)
    else:
        user_entry.pop('fixed_ip', None)
    changed = mqvpn_cfg != initial
    if changed:
        _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_cfg, indent=2)
    return {'result': 'done', 'reason': 'changes applied', 'route': 'mqvpn_user'}, changed

# Routed MQVPN LAN: the router no longer masquerades its LAN into the
# tunnel, mqvpn sends a LAN address to the session that last sent from it
# (the master of an HA pair), omr-service routes the LAN to mqvpn0 and the
# VPS masquerades it. Routers of one LAN (put in one lan_group by the
# administrator) share it: the same network for each, anything else
# overlapping is refused.
def _lan_shared(users, username, other):
    """True if the administrator put *username* and *other* in one lan_group
    (an HA pair), the only users that may have the same LAN: two sites left
    on the default LAN, or a router copying another's, got its traffic."""
    group = (users.get(username) or {}).get('lan_group')
    return bool(group) and group == (users.get(other) or {}).get('lan_group')

def _mqvpn_routed_nets(users, username):
    """The LANs of *username* routed through MQVPN, [] if it isn't routed."""
    ucfg = users.get(username) or {}
    if not ucfg.get('mqvpn_routed'):
        return []
    nets = []
    for net in (_lan_network(lan) for lan in ucfg.get('lanips') or []):
        if net and net not in nets:
            nets.append(net)
    return nets

def _mqvpn_routed_conflict(users, username, nets):
    """True if one of *nets* overlaps another routed user's LAN, unless it is
    that same network and the two users share it (_lan_shared)."""
    return any(mine.overlaps(net) and not (mine == net and _lan_shared(users, username, other))
               for other in users if other != username
               for net in _mqvpn_routed_nets(users, other) for mine in nets)

def _mqvpn_sync_routes(username, nets):
    """server.json's routes of *username* (mqvpn's next start) and the
    running daemon's."""
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return
    with _omr_config_lock():
        mqvpn_cfg = _mqvpn_server_cfg()
        initial = copy.deepcopy(mqvpn_cfg)
        routes = [r for r in mqvpn_cfg.get('user_routes', []) if isinstance(r, dict) and r.get('user') != username]
        routes += [{'user': username, 'prefix': str(net)} for net in nets]
        if routes:
            mqvpn_cfg['user_routes'] = routes
        else:
            mqvpn_cfg.pop('user_routes', None)
        if mqvpn_cfg != initial:
            _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_cfg, indent=2)
    api_result = mqvpn_api({'cmd': 'set_user_routes', 'name': username, 'routes': [str(net) for net in nets]})
    if not api_result.get('ok'):
        # not an MQVPN user of the running daemon (yet): server.json has it
        LOG.info("MQVPN control API set_user_routes failed for %s: %s",
                 log_safe(username), log_safe(api_result.get('error', api_result)))

class MQVPNRouted(BaseModel):
    enabled: bool

@app.post('/mqvpn_routed', summary="Route the current user's LAN through MQVPN, without NAT on the router")
@_serialise_config_write
def mqvpn_routed(*, params: MQVPNRouted, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mqvpn_routed'}
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn_routed'}
    users = read_omr_config().get('users', [{}])[0]
    nets = []
    if params.enabled:
        nets = _mqvpn_routed_nets({current_user.username: dict(users.get(current_user.username) or {}, mqvpn_routed=True)},
                                  current_user.username)
        if not nets:
            # Told routed, the router stopped its NAT with no route back
            return {'result': 'error', 'reason': 'No routable LAN, set it with /lan first', 'route': 'mqvpn_routed'}
        if _mqvpn_routed_conflict(users, current_user.username, nets):
            return {'result': 'conflict', 'reason': 'LAN overlaps another routed MQVPN LAN', 'route': 'mqvpn_routed'}
    # server.json first: one it can't parse left the flag saved, and a 500
    _mqvpn_sync_routes(current_user.username, nets)
    modif_config_user(current_user.username, {'mqvpn_routed': params.enabled})
    return {'result': 'done', 'reason': 'changes applied', 'route': 'mqvpn_routed'}

def mqvpn_routed_resync(username=None):
    """server.json's user_routes and the running daemon's, from the users
    routed through MQVPN (*username* only, when given). At startup: a VPS
    update reinstalls server.json without them. At a resume: a suspension
    removed them. Told routed, the router no longer NATs its LAN: it was
    cut off until it posted /lan again."""
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return
    users = read_omr_config().get('users', [{}])[0]
    for name in ([username] if username else list(users)):
        udata = users.get(name) or {}
        if udata.get('mqvpn_routed') and (username or not _user_access_cut(udata)):
            _mqvpn_sync_routes(name, _mqvpn_routed_nets(users, name))

# List MQVPN users. Three views that can legitimately differ:
#   configured - present in /etc/mqvpn/server.json (what omr-admin writes)
#   known      - accepted by the running daemon (control socket `list_users`);
#                add_mqvpn() persists a user even when the live add_user call
#                fails, and the daemon only learns it on the next restart
#   connected  - has a live session right now (control socket `get_status`)
@app.get('/mqvpn_users', summary="List MQVPN users: configured, known by the running daemon, connected")
def mqvpn_users(current_user: User = Depends(get_current_user)):
    if current_user.permissions not in ("admin",):
        return {'result': 'permission', 'reason': 'Admin only', 'route': 'mqvpn_users'}
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn_users'}
    mqvpn_cfg = _mqvpn_server_cfg()
    configured = {}
    for u in mqvpn_cfg.get('users', []):
        if isinstance(u, dict) and u.get('name'):
            configured[u['name']] = u.get('fixed_ip')
    host, port = _mqvpn_control_addr()
    control = {'ok': True, 'address': ('[%s]:%d' if ':' in host else '%s:%d') % (host, port)}
    listed = mqvpn_api({'cmd': 'list_users'})
    if listed.get('ok'):
        known = {n for n in listed.get('users', []) if isinstance(n, str)}
    else:
        known = None
        control.update(ok=False, error=listed.get('error', 'unknown error'))
    connected = None
    global_key_clients = None
    if known is not None:
        status = mqvpn_api({'cmd': 'get_status'})
        if status.get('ok'):
            connected = set()
            global_key_clients = 0
            for c in status.get('clients', []):
                if not isinstance(c, dict) or not isinstance(c.get('user'), str) or not c['user']:
                    continue
                # A session authenticated with the server-wide auth_key is
                # reported as user "(global)": a pseudo-name, not a registered
                # user, so count it rather than list it as one
                if c['user'].startswith('(') and c['user'].endswith(')'):
                    global_key_clients += 1
                else:
                    connected.add(c['user'])
        else:
            control.update(ok=False, error=status.get('error', 'unknown error'))
    names = set(configured) | (known or set()) | (connected or set())
    users = [{
        'name': name,
        'configured': name in configured,
        'fixed_ip': configured.get(name),
        'known': (name in known) if known is not None else None,
        'connected': (name in connected) if connected is not None else None,
    } for name in sorted(names)]
    return {'result': 'done', 'route': 'mqvpn_users', 'users': users, 'control': control,
            'global_key_clients': global_key_clients}

# Set per-path DSCP class assignment / per-path weight for MQVPN, mirroring
# /mptcp_dscp and /mptcp_weight above. Each pin is pushed two ways:
#
#   1. Live, via MQVPN's control socket (mqvpn_api(), the same one
#      add_mqvpn()/remove_mqvpn() already use) -- takes effect immediately
#      for a user that's already connected, no restart, no disruption to
#      other sessions. A no-op ("user not found") if that user has no
#      active session right now -- surfaced as a warning, not queued.
#   2. Persisted into /etc/mqvpn/server.json's "path_policy" array (added
#      alongside this endpoint -- see mqvpn's src/config.c/mqvpn_server.c),
#      keyed by (user, iface) same as the live call. mqvpn reads this once
#      at startup and re-applies it the first time that user's connection
#      announces a PATH_LABEL for the matching iface -- so it survives an
#      `mqvpn` restart and a client reconnect, unlike a control-socket-only
#      push. Deliberately does NOT trigger a restart itself (unlike
#      /mqvpn's and /mqvpn_user's config writes): the live push above
#      already covers "now", and forcing every other connected user's
#      session to drop for a single-user weight/dscp tweak would be a poor
#      trade -- the persisted copy just sits ready for whenever a restart
#      next happens for some other reason (upgrade, crash, an unrelated
#      config change).
#
# server.json's path_policy list is also the single source of truth for
# "what's currently pinned for this user", used to converge each sync (an
# iface dropped from the request gets its field cleared both live and in
# the persisted entry) -- no separate state file needed.
#
# dscp_mask is a bitmap of DSCP codepoints (bit N set = codepoint N is
# carried on that path), so -- unlike bpf_dscp's one-class-per-remote_id --
# a single path can be pinned to more than one class at once; a class with
# no path carrying it just falls back to plain MinRTT (see mqvpn's
# include/libmqvpn.h mqvpn_path_desc_t.dscp_mask doc comment).
DSCP_CODEPOINTS = {
    'cs0': 0, 'cs1': 8, 'cs2': 16, 'cs3': 24, 'cs4': 32, 'cs5': 40, 'cs6': 48, 'cs7': 56,
    'le': 1,
    'af11': 10, 'af12': 12, 'af13': 14,
    'af21': 18, 'af22': 20, 'af23': 22,
    'af31': 26, 'af32': 28, 'af33': 30,
    'af41': 34, 'af42': 36, 'af43': 38,
    'ef': 46,
}
MQVPN_PATH_LABEL_IFACE_MAX = 15  # mqvpn's src/mqvpn_path_label.h iface cap
# A router has a few WANs. Each pin is a control API round trip, made with
# server.json locked, and an entry kept in its path_policy for good.
MQVPN_MAX_PINS = 32
_MQVPN_IFACE_RE = re.compile(r'[A-Za-z0-9_.@-]{1,%d}' % MQVPN_PATH_LABEL_IFACE_MAX)

def _mqvpn_path_policy_ifaces_with(policy, username, field):
    """ifaces in server.json's path_policy list that currently have `field` set for username."""
    return {e['iface'] for e in policy
            if e.get('user') == username and e.get('iface') and field in e}

# mqvpn keeps 128 path_policy entries (MQVPN_CONFIG_MAX_PATH_POLICY) and
# drops the rest: a user pinning 32 interfaces for its DSCP and 32 others
# for its weights took half of them, a few users all.
MQVPN_PATH_POLICY_MAX = 128
MQVPN_MAX_USER_PATHS = 16

def _mqvpn_path_policy_error(policy, username, before):
    """Why *policy* (path_policy as it would be saved) can't be, None if it
    can. Over a limit only if it grew past *before* (path_policy as read):
    a table an older release let grow over it could never shrink, every
    user's DSCP and weight sync refused."""
    def mine(entries):
        return sum(1 for e in entries if isinstance(e, dict) and e.get('user') == username)
    if mine(policy) > MQVPN_MAX_USER_PATHS and mine(policy) > mine(before):
        return 'Too many interfaces'
    if len(policy) > MQVPN_PATH_POLICY_MAX and len(policy) > len(before):
        return 'MQVPN path policy table full'
    return None

def _mqvpn_path_policy_set(policy, username, iface, field, value):
    """Set path_policy[username,iface][field] = value, creating the entry if needed."""
    for e in policy:
        if e.get('user') == username and e.get('iface') == iface:
            e[field] = value
            return
    policy.append({'user': username, 'iface': iface, field: value})

def _mqvpn_path_policy_clear(policy, username, iface, field):
    """Remove path_policy[username,iface][field]; drop the entry if it has no fields left
    (mqvpn's parser drops an entry with neither weight nor dscp_mask anyway)."""
    for i, e in enumerate(policy):
        if e.get('user') == username and e.get('iface') == iface:
            e.pop(field, None)
            if 'weight' not in e and 'dscp_mask' not in e:
                policy.pop(i)
            return

# The live pushes of a /mqvpn_dscp or /mqvpn_weight call, all together: each
# control API call may wait its 5 s timeouts on a wedged mqvpn.
MQVPN_PUSH_DEADLINE = 15.0

def _mqvpn_push(pushes):
    """Send the control API commands of *pushes* ([(iface, command)]) to the
    running mqvpn, once server.json is written and the config lock released:
    held across them, it stopped every config change and login for as long
    as a wedged mqvpn took to time out on each. The warnings, one per iface
    not set; what wasn't pushed applies at mqvpn's next start."""
    warnings = []
    deadline = time.monotonic() + MQVPN_PUSH_DEADLINE
    for iface, command in pushes:
        if time.monotonic() > deadline:
            warnings.append(f'{iface}: MQVPN control API too slow, applied at its next start')
            continue
        resp = mqvpn_api(command)
        if not isinstance(resp, dict) or not resp.get('ok'):
            error = resp.get('error', 'unknown error') if isinstance(resp, dict) else 'unknown error'
            warnings.append(f'{iface}: {error}')
    return warnings

def _mqvpn_path_policy_sync(username, desired, field, cmd, route):
    """/mqvpn_dscp's and /mqvpn_weight's: set *field* of *username*'s
    path_policy to *desired* ({iface: value}), the ifaces no longer in it
    reset to 0 (for a weight, the scheduler's default, 1: mqvpn's
    src/path_entry_internal.h path_entry_t.weight), in server.json under
    the config lock, then live with *cmd* once it is released."""
    with _omr_config_lock():
        mqvpn_cfg = _mqvpn_server_cfg()
        policy = mqvpn_cfg.setdefault('path_policy', [])
        initial_policy = json.dumps(policy, sort_keys=True)
        pushes = []
        for iface in _mqvpn_path_policy_ifaces_with(policy, username, field) - set(desired):
            pushes.append((iface, {'cmd': cmd, 'user': username, 'iface': iface, field: 0}))
            _mqvpn_path_policy_clear(policy, username, iface, field)
        for iface, value in desired.items():
            pushes.append((iface, {'cmd': cmd, 'user': username, 'iface': iface, field: value}))
            _mqvpn_path_policy_set(policy, username, iface, field, value)
        error = _mqvpn_path_policy_error(policy, username, json.loads(initial_policy))
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
        if json.dumps(policy, sort_keys=True) != initial_policy:
            _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_cfg, indent=2)
    warnings = _mqvpn_push(pushes)
    if warnings:
        return {'result': 'warning', 'reason': '; '.join(warnings), 'route': route}
    return {'result': 'done', 'reason': 'changes applied', 'route': route}

class MQVPNDscpPin(BaseModel):
    iface: str
    dscp: List[str] = []

class MQVPNDscpParams(BaseModel):
    pins: List[MQVPNDscpPin] = []

@app.post('/mqvpn_dscp', summary="Sync router per-WAN DSCP class assignments into MQVPN's per-path dscp_mask (live + persisted)")
def mqvpn_dscp(*, params: MQVPNDscpParams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mqvpn_dscp'}
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn_dscp'}
    if len(params.pins) > MQVPN_MAX_PINS:
        return {'result': 'error', 'reason': 'Too many interfaces', 'route': 'mqvpn_dscp'}
    desired = {}
    for pin in params.pins:
        if not _MQVPN_IFACE_RE.fullmatch(pin.iface):
            return {'result': 'error', 'reason': f'Invalid iface {pin.iface!r}', 'route': 'mqvpn_dscp'}
        mask = 0
        for dscp in pin.dscp:
            if dscp not in DSCP_CLASSES:
                return {'result': 'error', 'reason': f'Invalid dscp class {dscp!r}', 'route': 'mqvpn_dscp'}
            mask |= 1 << DSCP_CODEPOINTS[dscp]
        desired[pin.iface] = mask
    return _mqvpn_path_policy_sync(current_user.username, desired, 'dscp_mask', 'set_path_dscp_mask', 'mqvpn_dscp')

class MQVPNWeightPin(BaseModel):
    iface: str
    weight: int

class MQVPNWeightParams(BaseModel):
    weights: List[MQVPNWeightPin] = []

@app.post('/mqvpn_weight', summary="Sync router per-WAN weights into MQVPN's per-path weight (live + persisted)")
def mqvpn_weight(*, params: MQVPNWeightParams, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'mqvpn_weight'}
    if not os.path.isfile(MQVPN_SERVER_FILE):
        return {'result': 'warning', 'reason': 'MQVPN is not installed', 'route': 'mqvpn_weight'}
    if len(params.weights) > MQVPN_MAX_PINS:
        return {'result': 'error', 'reason': 'Too many interfaces', 'route': 'mqvpn_weight'}
    desired = {}
    for pin in params.weights:
        if not _MQVPN_IFACE_RE.fullmatch(pin.iface):
            return {'result': 'error', 'reason': f'Invalid iface {pin.iface!r}', 'route': 'mqvpn_weight'}
        if not (0 <= pin.weight <= 65535):
            return {'result': 'error', 'reason': f'Invalid weight {pin.weight!r}', 'route': 'mqvpn_weight'}
        desired[pin.iface] = pin.weight
    return _mqvpn_path_policy_sync(current_user.username, desired, 'weight', 'set_path_weight', 'mqvpn_weight')


# Set OpenVPN config
_OPENVPN_CIPHER_RE = re.compile(r'[A-Za-z0-9-]{1,64}')

class OpenVPN(BaseModel):
    port: int = Query(..., gt=0, le=65535)
    cipher: str = "AES-256-CBC"

@app.post('/openvpn', summary="Modify OpenVPN TCP configuration")
@_serialise_config_write   # tun0.conf, see /lan
def openvpn(*, params: OpenVPN, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        #set_lastchange(10)
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'openvpn'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('openvpn')
    # A cipher name (AES-256-GCM, CHACHA20-POLY1305...): tun0.conf is one
    # directive per line, so anything more would add directives of its own,
    # script hooks run as root included.
    if not _OPENVPN_CIPHER_RE.fullmatch(params.cipher):
        return {'result': 'error', 'reason': 'Invalid cipher', 'route': 'openvpn'}
    if not os.path.isfile('/etc/openvpn/tun0.conf'):
        return {'result': 'warning', 'reason': 'OpenVPN is not installed', 'route': 'openvpn'}
    initial_md5 = hashlib.md5(file_as_bytes('/etc/openvpn/tun0.conf')).hexdigest()
    with open('/etc/openvpn/tun0.conf', 'r') as f:
        lines = f.readlines()
    # The directive itself: a substring test also rewrote e.g. a comment,
    # or a push "route ..." line naming a port.
    old_port = next((words[1] if len(words) > 1 else None
                     for words in map(str.split, lines) if words and words[0] == 'port'), None)
    if old_port != str(params.port):
        # Moved onto a port a router redirects, or another service has, as
        # /mqvpn and /shadowsocks-go refuse: OpenVPN unreachable, answered done
        omr_config_data = read_omr_config()
        redirected = _port_redirected_by(omr_config_data, params.port, 'tcp')
        if redirected:
            return {'result': 'error', 'reason': 'Port redirected by: ' + ', '.join(redirected), 'route': 'openvpn'}
        if params.port in _ss_configured_ports((omr_config_data.get('users') or [{}])[0]) or any(
                a <= params.port <= b
                for a, b in _listening_ports('tcp', ('openvpn',)) + _configured_server_ports('tcp')):
            return {'result': 'error', 'reason': 'Port used by the server', 'route': 'openvpn'}
    n = io.StringIO()
    for line in lines:
        words = line.split()
        if words and words[0] == 'cipher':
            n.write('cipher ' + params.cipher + '\n')
        elif words and words[0] == 'port':
            n.write('port ' + str(params.port) + '\n')
        else:
            n.write(line)
    _atomic_write_text('/etc/openvpn/tun0.conf', n.getvalue())
    final_md5 = hashlib.md5(file_as_bytes('/etc/openvpn/tun0.conf')).hexdigest()

    if initial_md5 != final_md5:
        _restart_service("openvpn@tun0")
    # Both families: tun0.conf is tcp6-server, and the old port is closed in both
    error = _fw_open_service_port(current_user, params.port, 'openvpn', (('tcp', 4), ('tcp', 6)))
    if error:
        return {'result': 'error', 'reason': error, 'route': 'openvpn'}
    if old_port is not None and old_port != str(params.port):
        _fw_service_port_del(old_port, 'tcp', 'openvpn')
    return {'result': 'done'}

# Set SoftEther VPN config
class SoftEtherVPN(BaseModel):
#    port: int = Query(..., gt=0, le=65535)
    cipher: str = "AES-256-GCM"
    password: str = ""

@app.post('/softethervpn', summary="Modify SoftEther VPN configuration")
def softethervpn(*, params: SoftEtherVPN, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'softethervpn'}
    if not os.path.isfile('/var/lib/softether/vpn_server.config'):
        return {'result': 'warning', 'reason': 'SoftEther VPN is not installed', 'route': 'softethervpn'}
    # The cipher is the server's, for every user; the password is the caller's.
    if _is_server_admin(current_user) and \
            not _softether_rpc("SetServerCipher", {"String_str": params.cipher}, timeout=10):
        return {'result': 'error', 'reason': 'SoftEther VPN refused the cipher', 'route': 'softethervpn'}
    if params.password != "":
        # SetUser replaces the whole user: without it the AuthType read as
        # 0, anonymous, as add_softether_user's 1 is password.
        if not _softether_rpc("SetUser", {"HubName_str": "OMRVPN", "Name_str": current_user.username,
                                          "AuthType_u32": 1, "Auth_Password_str": params.password}, timeout=10):
            return {'result': 'error', 'reason': 'SoftEther VPN refused the password', 'route': 'softethervpn'}
        # In the form it had: the installer reads the main router's as a
        # string (jq -r .softethervpn), and set it to the object's text.
        previous = (read_omr_config().get('users') or [{}])[0].get(current_user.username, {}).get('softethervpn')
        modif_config_user(current_user.username,
                          {'softethervpn': params.password if isinstance(previous, str) else {'password': params.password}})
    #shorewall_add_port(current_user, str(params.port), 'tcp', 'softethervpn')
    return {'result': 'done'}

# Set WireGuard config
class WireGuardPeer(BaseModel):
    ip: str
    key: str
    # The tunnel's preshared key, mixed into its session keys: X25519 alone
    # gives a recorded session to a future quantum computer. It comes over
    # this API's TLS, whose key exchange is ML-KEM hybrid.
    psk: str = ''

class WireGuard(BaseModel):
    peers: List[WireGuardPeer] = []

def _wg_key_valid(key):
    """True if *key* is a WireGuard key wg takes: 32 bytes in canonical base64.
    b64decode() ignores the 2 unused low bits of the last character, wg does
    not, and refused the whole wg0.conf (for every user) over one router's
    key with them set."""
    try:
        return isinstance(key, str) and len(key) == 44 and \
            base64.b64encode(base64.b64decode(key, validate=True)).decode() == key
    except (binascii.Error, ValueError):
        return False

def _wireguard_peer_error(key, ip):
    """None if a peer can be written into wg0.conf, else the reason it can't.
    The file is one `Key = value` per line and wg-quick runs the hook
    directives of an [Interface] section as root, so a newline in either
    value would add one."""
    if not _wg_key_valid(key):
        return 'Invalid key'
    if _wireguard_peer_nets(ip) is None:
        return 'Invalid ip'
    return None

def _wireguard_peer_nets(ip):
    """Networks of a peer's AllowedIPs, None if one isn't an address or prefix.
    The router sends one address, wg takes a comma-separated list."""
    if not isinstance(ip, str):
        return None
    # Spaces only: wg0.conf is line based, and a newline kept in the value
    # (strip() let one through) wrote a line of its own, which broke the
    # whole file for every user.
    nets = [_ip_network(part.strip(' ')) for part in ip.split(',')]
    return None if None in nets else nets

# The routers' end of the WireGuard VPN: the server is 10.255.247.1 (the
# installer's wg0.conf, /config). wg-quick routes every AllowedIPs of wg0
# over it, so a peer claiming 0.0.0.0/0, a public address or another tunnel's
# pool took the VPS's traffic, or brought wg0 down for everyone.
WIREGUARD_NET = ipaddress.ip_network('10.255.247.0/24')
WIREGUARD_SERVER_IP = ipaddress.ip_address('10.255.247.1')
# A router has one WireGuard interface to this server, a few at most
WIREGUARD_MAX_USER_PEERS = 8

# MPTCP over VPN's two tunnels: WireGuard's wg0, and AmneziaWG's (WireGuard
# with junk packets and other headers, for networks where DPI blocks it) on
# a server interface of its own. wg-awg0 is in the "wg*" VPN interfaces of
# the firewall. Each user keeps the peers of each in its own key.
_WG_VARIANTS = {
    'wireguard': {'conf': '/etc/wireguard/wg0.conf', 'dev': 'wg0', 'tool': 'wg',
                  'net': WIREGUARD_NET, 'server_ip': WIREGUARD_SERVER_IP,
                  'peers': 'wireguard_peers', 'name': 'Wireguard'},
    'amneziawg': {'conf': '/etc/amnezia/amneziawg/wg-awg0.conf', 'dev': 'wg-awg0', 'tool': 'awg',
                  'net': ipaddress.ip_network('10.255.245.0/24'), 'server_ip': ipaddress.ip_address('10.255.245.1'),
                  'peers': 'amneziawg_peers', 'name': 'AmneziaWG'},
}
# What awg reads of [Interface] besides WireGuard's: the obfuscation
# settings, which a router must use as they are (H1-H4, S1-S4) or may (Jc,
# Jmin, Jmax, I1-I5)
_AWG_PARAMS = ('jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4', 'h1', 'h2', 'h3', 'h4', 'i1', 'i2', 'i3', 'i4', 'i5')

def _amneziawg_config():
    """/config's amneziawg: the server's key, address, port and obfuscation
    settings, empty when AmneziaWG isn't installed."""
    variant = _WG_VARIANTS['amneziawg']
    # psk: /amneziawg takes a preshared key per peer (see WireGuardPeer)
    config = {'key': '', 'host_ip': str(variant['server_ip']), 'port': '', 'psk': True}
    try:
        with open('/etc/amnezia/amneziawg/vpn-server-public.key') as key_file:
            config['key'] = key_file.read().strip()
        with open(variant['conf']) as conf_file:
            conf_lines = conf_file.read().splitlines()
    except OSError:
        return config
    for line in conf_lines:
        header = _WG_SECTION_RE.fullmatch(line)
        if header and header.group(1).lower() != 'interface':
            break
        key, sep, value = line.partition('=')
        key = key.strip().lower()
        if sep and key in _AWG_PARAMS:
            config[key] = value.strip()
        elif sep and key == 'listenport':
            config['port'] = value.strip()
    return config

def _wireguard_peer_in_vpn(ip, variant='wireguard'):
    """True if every AllowedIPs of a peer is one router address of the
    WireGuard (or AmneziaWG) VPN, False too when one isn't an address or prefix."""
    vpn_net, server_ip = _WG_VARIANTS[variant]['net'], _WG_VARIANTS[variant]['server_ip']
    nets = _wireguard_peer_nets(ip)
    if not nets:
        return False
    for net in nets:
        if net.version != 4 or net.num_addresses != 1 or not net.subnet_of(vpn_net):
            return False
        if net.network_address in (vpn_net.network_address, vpn_net.broadcast_address, server_ip):
            return False
    return True

def _addr_in_nets(value, nets):
    """True if *value* is an address in one of *nets*."""
    try:
        addr = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return False
    return any(addr in net for net in nets)

def _wireguard_peers_conflict(peers, others):
    """Reason the caller's *peers* can't be applied next to *others* (the peers
    every other user owns), None if they can. wg0.conf is shared, and
    WireGuard gives an address to the last peer claiming it, so a peer on
    another user's key or address would take that user's traffic."""
    other_keys = {peer['key'] for peer in others}
    other_nets = [net for peer in others for net in (_wireguard_peer_nets(peer['ip']) or [])]
    for peer in peers:
        if peer['key'] in other_keys:
            return 'Key already used by another user'
        for net in _wireguard_peer_nets(peer['ip']):
            if any(net.version == other.version and net.overlaps(other) for other in other_nets):
                return 'Address already used by another user'
    return None

def _write_wireguard_conf(config_data, variants=None):
    """Rewrite wg0.conf, and AmneziaWG's, from the peers every user owns
    (see _WG_VARIANTS); a variant not installed is left out. False when one
    of *variants* (all by default) wasn't applied."""
    applied = True
    for variant in variants or _WG_VARIANTS:
        if os.path.isfile(_WG_VARIANTS[variant]['conf']):
            applied = _write_wg_variant_conf(config_data, variant) and applied
        elif variants:
            applied = False
    return applied

def _write_wg_variant_conf(config_data, variant):
    """Rewrite wg0.conf from the WireGuard peers every user owns (each user's
    'wireguard_peers'), keeping its [Interface], and apply it when it changed.
    Peers nobody owns -- a release before per-user peers kept only the last
    caller's -- are dropped: each router re-posts its own at every sync."""
    conf, dev, tool = _WG_VARIANTS[variant]['conf'], _WG_VARIANTS[variant]['dev'], _WG_VARIANTS[variant]['tool']
    vpn_net, server_ip = _WG_VARIANTS[variant]['net'], _WG_VARIANTS[variant]['server_ip']
    interface_keys = _WG_TOOL_INTERFACE_KEYS + (_AWG_PARAMS if variant == 'amneziawg' else ())
    with open(conf) as conf_file:
        conf_lines = conf_file.read().splitlines()
    # [Interface] is kept line for line: wg-quick brings wg0 up from this
    # file, and only kept ListenPort and PrivateKey, its Address and
    # SaveConfig were gone and wg0 came back without its address.
    interface, wg_interface = [], []
    wg_port = None
    section = None
    for line in conf_lines:
        header = _WG_SECTION_RE.fullmatch(line)
        if header:
            section = header.group(1).lower()
        if section not in (None, 'interface'):
            continue
        interface.append(line)
        key, sep, value = line.partition('=')
        key = key.strip().lower()
        if sep and key in interface_keys:
            wg_interface.append(line.strip())
            if key == 'listenport':
                wg_port = value.strip()
    while interface and not interface[-1].strip():
        interface.pop()
    if not any(line.partition('=')[0].strip().lower() == 'address' for line in interface):
        # Lost to a release that only kept those two: the installer's.
        interface.append('Address = {}/{}'.format(server_ip, vpn_net.prefixlen))

    n = io.StringIO()
    peers = io.StringIO()
    for username, user_config in config_data.get('users', [{}])[0].items():
        if _user_disabled(user_config):
            continue   # its peers come back when it is enabled
        for peer in user_config.get(_WG_VARIANTS[variant]['peers'], []):
            if _wireguard_peer_error(peer.get('key'), peer.get('ip')) or not _wireguard_peer_in_vpn(peer.get('ip'), variant):
                LOG.warning("Ignoring invalid %s peer of user %s", _WG_VARIANTS[variant]['name'], log_safe(username))
                continue
            peers.write('\n')
            peers.write('[Peer]\n')
            peers.write('PublicKey  = ' + peer['key'] + '\n')
            if _wg_key_valid(peer.get('psk')):
                peers.write('PresharedKey = ' + peer['psk'] + '\n')
            # The validated parts, not the raw value (see _wireguard_peer_nets).
            peers.write('AllowedIPs = ' + ', '.join(part.strip(' ') for part in peer['ip'].split(',')) + '\n')
    n.write('\n'.join(interface) + '\n' + peers.getvalue())
    # wg0.conf holds the server's private key: 0600 if it is ever created.
    _atomic_write_text(conf, n.getvalue(), new_mode=0o600)
    # The file records desired state, not whether wg accepted it. Reconcile
    # even an unchanged file so a failed removal is retried at the next sync.
    applied = _wg_syncconf('\n'.join(['[Interface]'] + wg_interface) + '\n' + peers.getvalue(), tool, dev)
    if wg_port:
        _wireguard_port_to_main_router(str(wg_port), variant)
    return applied is not False

def _wireguard_port_to_main_router(port, name='wireguard'):
    """Open wg0's port as the main router's, and only there. It was opened
    as whoever's /wireguard first changed wg0.conf: removed, that user took
    the port of every user's WireGuard along (teardown calls this with no
    user, so nothing opened it again)."""
    users = (read_omr_config().get('users') or [{}])[0]
    main = next((name for name, udata in users.items()
                 if isinstance(udata, dict) and _is_primary_userid(udata.get('userid'))), None)
    if main is None:
        return
    fwname = name
    for username, udata in users.items():
        for entry in (udata.get('fw_ports') or []) if isinstance(udata, dict) else []:
            if entry.get('name') == fwname and entry.get('proto') == 'udp' and entry.get('fwtype') == 'ACCEPT' \
               and (username != main or str(entry.get('port')) != port):
                _fw_port_del(username, str(entry.get('port')), 'udp', fwname, 'ACCEPT', entry.get('family', 4))
    shorewall_add_port(types.SimpleNamespace(username=main), port, 'udp', fwname)

# What `wg` reads of [Interface]; Address, SaveConfig, DNS, MTU, PostUp...
# are wg-quick's, and `wg setconf/syncconf` refuses a file with them.
_WG_SECTION_RE = re.compile(r'\s*\[\s*([A-Za-z]+)\s*\]\s*')
_WG_TOOL_INTERFACE_KEYS = ('privatekey', 'listenport', 'fwmark')

def _wg_syncconf(text, tool='wg', dev='wg0'):
    """Apply *text*, a config `wg` reads, to the running wg0: syncconf keeps
    the sessions of the peers it doesn't change, where setconf reset them."""
    path = None
    try:
        # 0600: it holds the server's private key
        with tempfile.NamedTemporaryFile('w', prefix='omr-' + dev + '-', suffix='.conf', delete=False) as f:
            path = f.name
            f.write(text)
        result = subprocess.run([tool, "syncconf", dev, path], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            LOG.warning("%s syncconf %s failed: %s", tool, dev, log_safe((result.stderr or result.stdout or '').strip()))
            return False
        return True
    except OSError as exception:
        LOG.warning("%s syncconf %s not run (%s)", tool, dev, exception)
        return False
    finally:
        if path:
            try:
                os.remove(path)
            except OSError:
                pass

@app.post('/wireguard', summary="Modify Wireguard configuration")
def wireguard(*, params: WireGuard, current_user: User = Depends(get_current_user)):
    return _set_wg_peers(params, current_user, 'wireguard')

@app.post('/amneziawg', summary="Modify AmneziaWG configuration")
def amneziawg(*, params: WireGuard, current_user: User = Depends(get_current_user)):
    return _set_wg_peers(params, current_user, 'amneziawg')

def _set_wg_peers(params, current_user, variant):
    route, peers_key, name = variant, _WG_VARIANTS[variant]['peers'], _WG_VARIANTS[variant]['name']
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': route}
    # The router sends the address of each of its WireGuard interfaces, the
    # ones to other servers too: only those of this server's VPN are peers.
    # Left out before the key check: one interface to another server, its
    # address not this VPN's or its key not one wg takes, refused the router
    # the peers of this one. An ip that isn't an address is refused: left
    # out, the router's peers were all removed with a 'done'.
    peers = []
    for peer in params.peers:
        if _wireguard_peer_nets(peer.ip) is None:
            return {'result': 'error', 'reason': 'Invalid ip', 'route': route}
        if not _wireguard_peer_in_vpn(peer.ip, variant):
            continue
        error = _wireguard_peer_error(peer.key, peer.ip)
        if not error and peer.psk and not _wg_key_valid(peer.psk):
            error = 'Invalid preshared key'
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
        # Only when set: the peers of a router without one compare equal to
        # what an older release stored, and aren't rewritten
        peers.append({'ip': peer.ip, 'key': peer.key, **({'psk': peer.psk} if peer.psk else {})})
    if len(peers) > WIREGUARD_MAX_USER_PEERS:
        # one router took the addresses of the whole /24, every other router
        # was then refused its own
        return {'result': 'error', 'reason': 'Too many peers', 'route': route}
    if not os.path.isfile(_WG_VARIANTS[variant]['conf']):
        return {'result': 'error', 'reason': name + ' config not found', 'route': route}
    # The conflict check, the store and wg0.conf in one go: two routers
    # syncing together could otherwise both pass the check, or render the
    # file without the other's new peers.
    with _omr_config_lock():
        config_data = read_omr_config()
        if not config_data or current_user.username not in config_data['users'][0]:
            return {'result': 'error', 'reason': 'Config file not readable', 'route': route}
        # wg0.conf is shared by every user: the caller replaces its own peers only.
        users = config_data['users'][0]
        others = [peer for username, user_config in users.items() if username != current_user.username
                  for peer in user_config.get(peers_key, [])]
        error = _wireguard_peers_conflict(peers, others)
        if error:
            return {'result': 'error', 'reason': error, 'route': route}
        # Another router's address in these peers' nets, posted by /vpnips
        # before the peer was: wg routes it to this router now, which got
        # that router's DNATs, its own /vpnips refused.
        userid = int(current_user.userid if current_user.userid is not None else 0)
        own = _userid_names(users, userid) | {current_user.username}
        nets = [net for peer in peers for net in _wireguard_peer_nets(peer['ip'])]
        stale = {other: ucfg['vpnremoteip'] for other, ucfg in users.items()
                 if other not in own and _addr_in_nets(ucfg.get('vpnremoteip'), nets)}
        if stale:
            _drop_stale_remoteip(users, list(stale))
            _nft_sync_ports()
            for addr in stale.values():
                _flush_conntrack_reply_src(addr)
        if users[current_user.username].get(peers_key) != peers:
            modif_config_user(current_user.username, {peers_key: peers})
            users[current_user.username][peers_key] = peers
        if not _write_wireguard_conf(config_data, [variant]):
            return {'result': 'error', 'reason': name + ' live configuration not applied', 'route': route}
    return {'result': 'done', 'reason': 'changes applied', 'route': route}

class ByPass(BaseModel):
    ipv4s: List[str] = []
    ipv6s: List[str] = []
    intf: str

@app.post('/bypass', summary="Set IPs to Bypass")
def bypass(*, bypassconfig: ByPass, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'bypass'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('bypass')
    bypassipv4s = bypassconfig.ipv4s
    bypassipv6s = bypassconfig.ipv6s
    if not bypassconfig.intf:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'bypass'}
    if os.path.isfile('/etc/openmptcprouter-vps-admin/omr-bypass.json'):
        with open('/etc/openmptcprouter-vps-admin/omr-bypass.json') as f:
            content = f.read()
        try:
            data = _json_loads(content)
        except ValueError as e:
            return {'error': 'Config file not readable', 'route': 'bypass'}
    else:
        data = {}
    data[bypassconfig.intf] = {}
    data[bypassconfig.intf]["ipv4"] = bypassipv4s
    data[bypassconfig.intf]["ipv6"] = bypassipv6s
    _atomic_write_json('/etc/openmptcprouter-vps-admin/omr-bypass.json', data)
    return {'result': 'done', 'reason': 'changes applied', 'route': 'bypass'}

# omr-geoban (openmptcprouter-vps): filter the new connections from the
# internet by the country or network (ASN) of their source. The script does
# the work and owns the checks (a list refused when it would block a peer
# connected now, a router WAN or an SSH session); omr-admin only edits the
# keys it has no command to replace, and puts them back when the script refuses.
GEOBAN_BIN = '/usr/local/bin/omr-geoban'
GEOBAN_CONF = '/etc/openmptcprouter-vps-admin/omr-geoban.conf'
GEOBAN_APPLIED = '/var/lib/omr-geoban/applied'
GEOBAN_LOCK = '/run/omr-geoban.lock'
GEOBAN_API_LOCK = '/run/omr-geoban-api.lock'
# omr-geoban's OPEN_PORTS without a line for it: SSH open to every country
GEOBAN_DEFAULT_OPEN_PORTS = 'tcp/65222'
GEOBAN_GROUPS = ('eu', 'europe', 'africa', 'asia', 'north-america', 'south-america', 'oceania', 'antarctica')
# The first download of a list (up to curl's --max-time 600) then the apply
GEOBAN_TIMEOUT = 900
GEOBAN_MAX_WORDS = 300
GEOBAN_MAX_EXEMPT = 256
GEOBAN_MAX_CHECK = 64
_GEOBAN_WORD_RE = re.compile(r'[-!]?[A-Za-z][A-Za-z0-9-]{1,30}')
_GEOBAN_PORT_RE = re.compile(r'(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?')
_GEOBAN_CHECK_RE = re.compile(r'(\S+) (\S+) AS(\S*)(?: \((.*)\))? ((?:allowed|blocked|not filtered).*)')
# \s*: a network with no organisation name ends at "IPv4" once stripped
_GEOBAN_ASN_RE = re.compile(r'AS(\d+)\s+(\S+)\s+(\d+) IPv4\s*(.*)')
# One change at a time from the API: a refused one puts back the file it read
_geoban_api_thread_lock = threading.Lock()

@contextlib.contextmanager
def _geoban_api_lock():
    """One API change at a time, across threads and uvicorn workers: held
    from reading the file to putting it back. Not GEOBAN_LOCK, which the
    script takes itself while it runs."""
    with _geoban_api_thread_lock, open(GEOBAN_API_LOCK, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield

@contextlib.contextmanager
def _geoban_file_lock():
    """The lock omr-geoban takes (flock on GEOBAN_LOCK) around its own
    configuration writes and applies. Held only while omr-admin reads or
    writes the file, never while it runs the script, which would wait on it."""
    with open(GEOBAN_LOCK, 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield

def _geoban_conf_text():
    try:
        with open(GEOBAN_CONF) as f:
            return f.read()
    except FileNotFoundError:
        return None

def _geoban_conf_get(text, key, default=''):
    """The value of KEY="value" as omr-geoban's get_conf reads it: the last
    line, one pair of quotes off."""
    value = None
    for line in (text or '').splitlines():
        stripped = line.lstrip()
        if stripped.startswith(key + '='):
            value = stripped[len(key) + 1:]
    if value is None:
        return default
    if value.startswith('"'):
        value = value[1:]
    if value.endswith('"'):
        value = value[:-1]
    return value or default

def _geoban_conf_has(text, key):
    return any(line.lstrip().startswith(key + '=') for line in (text or '').splitlines())

def _geoban_conf_set(text, values):
    """*text* with the line of each key of *values* replaced (the first one,
    the others dropped) or appended, comments kept, as omr-geoban's set_conf."""
    lines = (text or '').splitlines()
    for key, value in values.items():
        new_line = key + '="' + value + '"'
        out = []
        done = False
        for line in lines:
            if line.lstrip().startswith(key + '='):
                if not done:
                    out.append(new_line)
                    done = True
                continue
            out.append(line)
        if not done:
            out.append(new_line)
        lines = out
    return '\n'.join(lines) + '\n'

def _geoban_write_conf(text):
    """0600 even over a file made by hand: it may hold a MaxMind license key.
    Before the write, which keeps the mode of the file it replaces: after it,
    the key was readable until the chmod."""
    with contextlib.suppress(FileNotFoundError):
        os.chmod(GEOBAN_CONF, 0o600)
    _atomic_write_text(GEOBAN_CONF, text, new_mode=0o600)

def _geoban_restore_conf(text):
    with _geoban_file_lock():
        if text is None:
            with contextlib.suppress(FileNotFoundError):
                os.remove(GEOBAN_CONF)
        else:
            _geoban_write_conf(text)

def _geoban_update_conf(values):
    """Write *values* into omr-geoban.conf; returns the text it had (None:
    no file), for _geoban_restore_conf."""
    with _geoban_file_lock():
        old = _geoban_conf_text()
        if values:
            _geoban_write_conf(_geoban_conf_set(old, values))
        return old

def _geoban_run(*args):
    """(returncode, stdout, the 'omr-geoban: ' log lines of stderr)."""
    try:
        result = subprocess.run([GEOBAN_BIN, *args], capture_output=True, text=True,
                                timeout=GEOBAN_TIMEOUT, check=False)
    except subprocess.TimeoutExpired:
        return 1, '', ['timed out']
    except OSError as e:
        return 1, '', [str(e)]
    stderr = result.stderr if isinstance(result.stderr, str) else ''
    log = [line[len('omr-geoban: '):] if line.startswith('omr-geoban: ') else line
           for line in stderr.splitlines() if line.strip()]
    return result.returncode, result.stdout if isinstance(result.stdout, str) else '', log

def _geoban_refusal(route, log):
    """The answer to a command omr-geoban refused: 'conflict' with the peers
    connected now that it would have blocked, 'error' otherwise."""
    if any('would be blocked' in line for line in log):
        return {'result': 'conflict',
                'reason': 'These peers, connected now, would be blocked: add them to exempt, or pass force=true',
                'blocked': [line.strip() for line in log if line.startswith('  ')],
                'route': route}
    return {'result': 'error', 'reason': log[-1] if log else 'omr-geoban failed', 'route': route}

def _geoban_words(values):
    """The COUNTRIES words of *values* (each may hold several, split on
    spaces and commas), or None if one is not a code, group or AS number.
    omr-geoban checks they exist; this keeps out what is no word at all."""
    words = [w for v in values for w in re.split(r'[\s,]+', v) if w]
    if len(words) > GEOBAN_MAX_WORDS or not all(_GEOBAN_WORD_RE.fullmatch(w) for w in words):
        return None
    return words

def _geoban_address(value):
    """The address *value* is, or None: a plain literal only, as
    _ip_network (no scope ID, whose text would reach the file or the
    script's command line)."""
    value = value.strip()
    if '/' in value or _ip_network(value) is None:
        return None
    return ip_address(value)

def _geoban_exempt_entry(entry):
    """*entry* (an address, a prefix or a range "a-b") written the way nft
    takes it, or None."""
    if '-' in entry:
        first, last = (_geoban_address(a) for a in entry.split('-', 1))
        if first is None or last is None or first.version != last.version or first > last:
            return None
        return str(first) + '-' + str(last)
    if '/' in entry:
        net = _ip_network(entry.strip())
        return str(net) if net else None
    address = _geoban_address(entry)
    return str(address) if address else None

def _geoban_open_port(entry):
    match = _GEOBAN_PORT_RE.fullmatch(entry.strip().lower())
    if not match:
        return None
    low = int(match.group(2))
    high = int(match.group(3)) if match.group(3) else low
    if not 1 <= low <= high <= 65535:
        return None
    return match.group(1) + '/' + (str(low) if low == high else str(low) + '-' + str(high))

def _geoban_dropped():
    """The packets dropped by the omr_geoban table, None if it is not loaded."""
    try:
        result = subprocess.run([NFT_BIN, 'list', 'chain', 'inet', 'omr_geoban', 'prerouting'],
                                capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or not isinstance(result.stdout, str):
        return None
    return sum(int(n) for n in re.findall(r'counter packets (\d+)', result.stdout))

def _geoban_status():
    text = _geoban_conf_text()
    applied = {}
    try:
        with open(GEOBAN_APPLIED) as f:
            for line in f:
                key, sep, value = line.rstrip('\n').partition('=')
                if sep:
                    applied[key] = value
    except FileNotFoundError:
        pass
    dropped = _geoban_dropped()
    return {
        'mode': _geoban_conf_get(text, 'MODE', 'off'),
        'countries': _geoban_conf_get(text, 'COUNTRIES').split(),
        'exempt': _geoban_conf_get(text, 'EXEMPT').replace(',', ' ').split(),
        'open_ports': _geoban_conf_get(text, 'OPEN_PORTS', '' if _geoban_conf_has(text, 'OPEN_PORTS')
                                       else GEOBAN_DEFAULT_OPEN_PORTS).replace(',', ' ').split(),
        'source': _geoban_conf_get(text, 'SOURCE', 'dbip'),
        'maxmind_account_id': _geoban_conf_get(text, 'MAXMIND_ACCOUNT_ID'),
        # never the key itself
        'maxmind_license_key_set': bool(_geoban_conf_get(text, 'MAXMIND_LICENSE_KEY')),
        'active': dropped is not None,
        'dropped': dropped or 0,
        'applied': applied if dropped is not None else {},
        'groups': list(GEOBAN_GROUPS),
    }

@app.get('/geoban', summary="Get the filter of new connections by source country or network (omr-geoban)")
def geoban_get(current_user: User = Depends(get_current_user)):
    if not _is_server_admin(current_user):
        return _server_wide_refusal('geoban')
    if not os.path.isfile(GEOBAN_BIN):
        return {'result': 'warning', 'reason': 'omr-geoban not installed', 'route': 'geoban'}
    return {'result': 'done', 'geoban': _geoban_status(), 'route': 'geoban'}

class GEOBANMODE(str, Enum):
    off = "off"
    allow = "allow"
    deny = "deny"

class Geoban(BaseModel):
    mode: Optional[GEOBANMODE] = Query(None, title="off, allow (only the countries/networks) or deny (all but them)")
    countries: Optional[List[str]] = Query(None, title="ISO 3166 codes, groups and AS numbers (fr, europe, -ru, as3215, -as16276)")
    exempt: Optional[List[str]] = Query(None, title="Addresses, prefixes or ranges never filtered (replaces the list)")
    open_ports: Optional[List[str]] = Query(None, title="Ports open to every country, tcp/<port> or udp/<first>-<last>, tcp/65222 (SSH) by default; [] filters it too (replaces the list)")
    force: bool = Query(False, title="Apply even when a peer connected now would be blocked")

@app.post('/geoban', summary="Set the filter of new connections by source country or network (omr-geoban)")
def geoban_set(*, params: Geoban, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'geoban'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('geoban')
    if not os.path.isfile(GEOBAN_BIN):
        return {'result': 'warning', 'reason': 'omr-geoban not installed', 'route': 'geoban'}
    values = {}
    words = None
    if params.countries is not None:
        words = _geoban_words(params.countries)
        if words is None:
            return {'result': 'error', 'reason': 'Invalid countries', 'route': 'geoban'}
    if params.exempt is not None:
        exempt = [_geoban_exempt_entry(e) for e in params.exempt]
        if len(exempt) > GEOBAN_MAX_EXEMPT or None in exempt:
            return {'result': 'error', 'reason': 'Invalid exempt address', 'route': 'geoban'}
        values['EXEMPT'] = ' '.join(dict.fromkeys(exempt))
    if params.open_ports is not None:
        ports = [_geoban_open_port(p) for p in params.open_ports]
        if len(ports) > GEOBAN_MAX_EXEMPT or None in ports:
            return {'result': 'error', 'reason': 'Invalid open port (tcp/<port> or udp/<first>-<last>)', 'route': 'geoban'}
        values['OPEN_PORTS'] = ' '.join(dict.fromkeys(ports))
    with _geoban_api_lock():
        text = _geoban_conf_text()
        mode = params.mode.value if params.mode is not None else _geoban_conf_get(text, 'MODE', 'off')
        if words is None:
            words = _geoban_conf_get(text, 'COUNTRIES').split()
        if mode == 'off':
            # omr-geoban only saves COUNTRIES when it applies them
            if params.countries is not None:
                values['COUNTRIES'] = ' '.join(words)
            old = _geoban_update_conf(values)
            if params.mode is not None:
                code, _out, log = _geoban_run('off')
                if code != 0:
                    if values:
                        _geoban_restore_conf(old)
                    return _geoban_refusal('geoban', log)
        elif params.mode is not None or values or params.countries is not None:
            if not words:
                return {'result': 'error', 'reason': 'No country or network to ' + mode, 'route': 'geoban'}
            # EXEMPT and OPEN_PORTS first: the check of the connected peers
            # reads them, and a new exempt is what lets a refused list through
            old = _geoban_update_conf(values)
            code, _out, log = _geoban_run(mode, *words, *(['--force'] if params.force else []))
            if code != 0:
                if values:
                    _geoban_restore_conf(old)
                return _geoban_refusal('geoban', log)
        LOG.info("omr-geoban set by %s: %s %s", log_safe(current_user.username), mode, log_safe(' '.join(words)))
        return {'result': 'done', 'reason': 'changes applied', 'geoban': _geoban_status(), 'route': 'geoban'}

class GEOBANSOURCE(str, Enum):
    dbip = "dbip"
    maxmind = "maxmind"

class GeobanSource(BaseModel):
    source: GEOBANSOURCE
    maxmind_account_id: Optional[str] = Query(None, pattern=r'^[0-9]{1,20}$', title="MaxMind account ID")
    maxmind_license_key: Optional[str] = Query(None, pattern=r'^[A-Za-z0-9_]{1,128}$', title="MaxMind license key")
    force: bool = Query(False, title="Switch even when a peer connected now would be blocked")

@app.post('/geoban_source', summary="Set where omr-geoban takes countries and networks from: DB-IP or MaxMind GeoLite2")
def geoban_source(*, params: GeobanSource, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'geoban_source'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('geoban_source')
    if not os.path.isfile(GEOBAN_BIN):
        return {'result': 'warning', 'reason': 'omr-geoban not installed', 'route': 'geoban_source'}
    if (params.maxmind_account_id is None) != (params.maxmind_license_key is None):
        return {'result': 'error', 'reason': 'MaxMind needs both the account ID and the license key', 'route': 'geoban_source'}
    # Through the file, which omr-geoban reads them from: on its command line
    # they would show in every user's ps
    values = {}
    if params.maxmind_account_id is not None:
        values = {'MAXMIND_ACCOUNT_ID': params.maxmind_account_id,
                  'MAXMIND_LICENSE_KEY': params.maxmind_license_key}
    with _geoban_api_lock():
        old = _geoban_update_conf(values)
        code, _out, log = _geoban_run('source', params.source.value, *(['--force'] if params.force else []))
        if code != 0:
            if values:
                _geoban_restore_conf(old)
            return _geoban_refusal('geoban_source', log)
        return {'result': 'done', 'reason': 'changes applied', 'geoban': _geoban_status(), 'route': 'geoban_source'}

class GeobanCheck(BaseModel):
    addresses: List[str]

@app.post('/geoban_check', summary="Get the country and network of addresses, and whether omr-geoban lets them in")
def geoban_check(*, params: GeobanCheck, current_user: User = Depends(get_current_user)):
    if not _is_server_admin(current_user):
        return _server_wide_refusal('geoban_check')
    if not os.path.isfile(GEOBAN_BIN):
        return {'result': 'warning', 'reason': 'omr-geoban not installed', 'route': 'geoban_check'}
    addresses = []
    for address in params.addresses:
        address = _geoban_address(address)
        if address is None:
            return {'result': 'error', 'reason': 'Invalid address', 'route': 'geoban_check'}
        addresses.append(str(address))
    if not addresses or len(addresses) > GEOBAN_MAX_CHECK:
        return {'result': 'error', 'reason': 'Between 1 and ' + str(GEOBAN_MAX_CHECK) + ' addresses', 'route': 'geoban_check'}
    code, out, log = _geoban_run('check', *addresses)
    if code != 0:
        return _geoban_refusal('geoban_check', log)
    results = []
    for line in out.splitlines():
        match = _GEOBAN_CHECK_RE.fullmatch(line.strip())
        if match:
            results.append({'address': match.group(1), 'country': match.group(2),
                            'asn': match.group(3), 'organisation': match.group(4) or '',
                            'verdict': match.group(5)})
    return {'result': 'done', 'addresses': results, 'route': 'geoban_check'}

@app.get('/geoban_asn', summary="Find networks (AS numbers) by name or number for omr-geoban, the largest first")
def geoban_asn(name: str = Query(..., pattern=r'^[A-Za-z0-9 ._&-]{2,64}$', title="Name or AS number"),
               current_user: User = Depends(get_current_user)):
    if not _is_server_admin(current_user):
        return _server_wide_refusal('geoban_asn')
    if not os.path.isfile(GEOBAN_BIN):
        return {'result': 'warning', 'reason': 'omr-geoban not installed', 'route': 'geoban_asn'}
    # One argument, matched whole ("bouygues telecom"); never an option
    name = name.strip().lstrip('-').strip()
    if not name:
        return {'result': 'error', 'reason': 'Invalid name', 'route': 'geoban_asn'}
    code, out, log = _geoban_run('asn', name)
    if code != 0:
        if any('no network matches' in line for line in log):
            return {'result': 'done', 'networks': [], 'route': 'geoban_asn'}
        return _geoban_refusal('geoban_asn', log)
    networks = []
    for line in out.splitlines():
        match = _GEOBAN_ASN_RE.fullmatch(line.strip())
        if match:
            networks.append({'asn': int(match.group(1)), 'country': match.group(2),
                             'ipv4_addresses': int(match.group(3)), 'organisation': match.group(4)})
    return {'result': 'done', 'networks': networks, 'route': 'geoban_asn'}



class Wanips(BaseModel):
    ips: str

# Set WANIP
WAN_MAX_IPS = 32
WAN_MIN_PREFIX = {4: 24, 6: 48}

def _write_ss_acl(fallback=()):
    """shadowsocks-libev's ACL from the WAN IPs of every user, *fallback*
    when none has any (left as it is without one)."""
    users = (read_omr_config().get('users') or [{}])[0]
    all_ips = dict.fromkeys(ip for udata in users.values() for ip in (udata.get('wanips') or [])
                            if isinstance(ip, str) and _ip_network(ip) is not None)
    if all_ips or fallback:
        _atomic_write_text('/etc/shadowsocks-libev/local.acl', '[white_list]\n' + '\n'.join(all_ips or fallback) + '\n')

@app.post('/wan', summary="Set WAN IPs")
def wan(*, wanips: Wanips, current_user: User = Depends(get_current_user)):
    # Read-only users too (the default of /add_user), as /vpnips: these are
    # the router's own addresses, and only its own entry is changed.
    ips = wanips.ips
    if not ips:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'wan'}
    # The router sends its public IPv4/IPv6 addresses one per line, and they
    # go verbatim into shadowsocks' ACL, shared by every user: anything else
    # would add rules of its own to it.
    ips = [ip.strip() for ip in ips.splitlines() if ip.strip()]
    if not ips or any(_ip_network(ip) is None for ip in ips):
        return {'result': 'error', 'reason': 'Invalid IP', 'route': 'wan'}
    # A router's own addresses: 0.0.0.0/0 would have listed every client
    # of every user, and the list is in the ACL of every user.
    if len(ips) > WAN_MAX_IPS or any(_ip_network(ip).prefixlen < WAN_MIN_PREFIX[_ip_network(ip).version] for ip in ips):
        return {'result': 'error', 'reason': 'Invalid IP', 'route': 'wan'}
    if not os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        return {'result': 'warning', 'reason': 'Shadowsocks-libev is not installed', 'route': 'wan'}

    # The ACL is every user's: it lists the WAN IPs of all of them, each
    # router sending its own (before, the last router's replaced them all).
    # Saved and the ACL rebuilt under the lock: two routers at once each
    # wrote the ACL from the config without the other's addresses.
    with _omr_config_lock(exclusive=True):
        modif_config_user(current_user.username, {'wanips': ips})
        _write_ss_acl(ips)
    return {'result': 'done', 'reason': 'changes applied', 'route': 'wan'}

class Lanips(BaseModel):
    lanips: List[str] = []

# A router's LAN as it sends it: ipaddr/netmask, ipaddr/prefix/ when its
# ipaddr has the prefix and the netmask is unset, or ipaddr/prefix. With
# client2client each one becomes an iroute in the router's ccd file and a
# route pushed to every OpenVPN client: 0.0.0.0/0, or the VPS's own tunnel
# networks (all in 10.255.0.0/16), would send them all to this router.
_LAN_IP_RE = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}(?:/(?:\d{1,2}|\d{1,3}(?:\.\d{1,3}){3}))?/?')
_LAN_NETS = tuple(ipaddress.ip_network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'))
_VPS_TUNNEL_NET = ipaddress.ip_network('10.255.0.0/16')

def _lan_parse(value, lenient=False):
    """The IPv4 network of *value* as the router sends a LAN, None if it
    isn't one. *lenient*: whatever ip_network takes, as a release that did
    not check them stored."""
    if not isinstance(value, str) or not (lenient or _LAN_IP_RE.fullmatch(value)):
        return None
    try:
        return ipaddress.ip_network(value[:-1] if value.endswith('/') else value, strict=False)
    except ValueError:
        return None

def _lan_network(value):
    """The IPv4 network of a router LAN that can be routed to it with
    client2client, None if *value* isn't one."""
    net = _lan_parse(value)
    if net is None or not any(net.subnet_of(lan) for lan in _LAN_NETS) or net.overlaps(_VPS_TUNNEL_NET):
        return None
    return net

# A router's LANs: at most this many, none wider than this in its range.
# 192.168.0.0/16, 172.16.0.0/12 and 10.0.0.0/9 claimed by one router with
# client2client refused every other router's LAN as a conflict, and pushed
# those whole ranges to every OpenVPN client.
LAN_MAX_NETS = 16
_LAN_MIN_PREFIX = {ipaddress.ip_network('10.0.0.0/8'): 16, ipaddress.ip_network('172.16.0.0/12'): 16,
                   ipaddress.ip_network('192.168.0.0/16'): 20, ipaddress.ip_network('100.64.0.0/10'): 16}

def _lan_too_wide(net):
    """True if *net* (of _LAN_NETS) is wider than a router's LAN may be."""
    return any(net.subnet_of(lan) and net.prefixlen < prefix for lan, prefix in _LAN_MIN_PREFIX.items())

def _lan_route(net):
    return str(net.network_address), str(net.netmask)

# Set user lan config
# tun0.conf is every user's: /lan, /openvpn, /client2client and
# /remove_user each read it and wrote back their copy, one losing the
# other's change. Serialised, with the LAN conflict check and the save.
@app.post('/lan', summary="Set current user LAN IPs")
@_serialise_config_write
def lan(*, lanconfig: Lanips, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'lan'}
    lanips = lanconfig.lanips
    if not lanips:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'lan'}
    if None in [_lan_parse(lan) for lan in lanips]:
        return {'result': 'error', 'reason': 'Invalid lanips', 'route': 'lan'}
    # The administrator and the main router set the VPS's own plan
    if not _is_server_admin(current_user):
        if len(lanips) > LAN_MAX_NETS:
            return {'result': 'error', 'reason': 'Too many lanips', 'route': 'lan'}
        if any(net is not None and _lan_too_wide(net) for net in (_lan_network(lan) for lan in lanips)):
            return {'result': 'error', 'reason': 'LAN too wide', 'route': 'lan'}
    previous_config = read_omr_config()
    previous_lanips = previous_config.get('users', [{}])[0].get(
        current_user.username, {}).get('lanips', [])
    user_lan_networks = [_lan_network(lan) for lan in lanips]
    if previous_config.get('client2client'):
        # Only then is a LAN routed to the router (and the others to it).
        if None in user_lan_networks:
            return {'result': 'error', 'reason': 'Invalid lanips', 'route': 'lan'}
        # OpenVPN sends a network to the client whose ccd has its iroute,
        # whichever: a LAN another router already has would take its traffic.
        for other, user_config in previous_config.get('users', [{}])[0].items():
            if other == current_user.username:
                continue
            other_nets = [_lan_network(lan) for lan in user_config.get('lanips', [])]
            # The same network as /mqvpn_routed: an HA pair's only
            shared = _lan_shared(previous_config['users'][0], current_user.username, other)
            if any(net and mine.overlaps(net) and not (shared and mine == net)
                   for mine in user_lan_networks for net in other_nets):
                return {'result': 'conflict', 'reason': 'LAN already used by another user', 'route': 'lan'}

    users = previous_config.get('users', [{}])[0]
    routed_user = dict(users.get(current_user.username) or {}, lanips=lanips)
    routed_nets = _mqvpn_routed_nets(dict(users, **{current_user.username: routed_user}), current_user.username)
    if _mqvpn_routed_conflict(users, current_user.username, routed_nets):
        return {'result': 'conflict', 'reason': 'LAN overlaps another routed MQVPN LAN', 'route': 'lan'}

    LOG.debug("modif_config_user for lanip")
    modif_config_user(current_user.username, {'lanips': lanips})
    if routed_user.get('mqvpn_routed'):
        _mqvpn_sync_routes(current_user.username, routed_nets)
    omr_config_data = read_omr_config()
    client2client = False
    if 'client2client' in omr_config_data:
        client2client = omr_config_data["client2client"]
    if client2client == True and os.path.isfile('/etc/openvpn/tun0.conf'):
        _atomic_write_text(safe_path_join('/etc/openvpn/ccd', current_user.username),
                           ''.join('iroute ' + ' '.join(_lan_route(net)) + "\n" for net in user_lan_networks if net))

        # Rebuild the set of LAN push routes known to omr-admin. This removes
        # routes dropped by this user while retaining routes used by others.
        # A LAN stored by a release that did not check them is left out.
        desired_lan_networks = set()
        for username, user_config in omr_config_data.get('users', [{}])[0].items():
            configured_lanips = lanips if username == current_user.username else user_config.get('lanips', [])
            for configured_lan in configured_lanips:
                configured_ip = _lan_network(configured_lan)
                if configured_ip is not None:
                    desired_lan_networks.add(_lan_route(configured_ip))
        managed_lan_networks = set(desired_lan_networks)
        for previous_lan in previous_lanips:
            # The router's "ip/prefix/" too (_lan_parse): IPNetwork refused
            # it, and the push route of that LAN stayed in tun0.conf for good
            previous_ip = _lan_parse(str(previous_lan), lenient=True)
            if previous_ip is not None:
                managed_lan_networks.add(_lan_route(previous_ip))

        initial_md5 = hashlib.md5(file_as_bytes('/etc/openvpn/tun0.conf')).hexdigest()
        n = io.StringIO()
        with open('/etc/openvpn/tun0.conf', 'r') as f:
            for line in f:
                if not any(('push "route ' + network + ' ' + netmask + '"') in line
                           for network, netmask in managed_lan_networks):
                    n.write(line)
            for network, netmask in sorted(desired_lan_networks):
                n.write('push "route ' + network + ' ' + netmask + '"' + "\n")
        _atomic_write_text('/etc/openvpn/tun0.conf', n.getvalue())
        final_md5 = hashlib.md5(file_as_bytes('/etc/openvpn/tun0.conf')).hexdigest()
        if initial_md5 != final_md5:
            _restart_service("openvpn@tun0")
            #set_lastchange()
    return {'result': 'done', 'reason': 'changes applied', 'route': 'lan'}

# The private IPv4 addresses /vpnips takes for either end of the tunnel.
_VPNIPS_IP4_PATTERN = r'^(10(\.(25[0-5]|2[0-4][0-9]|1[0-9]{1,2}|[0-9]{1,2})){3}|((172\.(1[6-9]|2[0-9]|3[01]))|192\.168)(\.(25[0-5]|2[0-4][0-9]|1[0-9]{1,2}|[0-9]{1,2})){2})$'
_VPNIPS_IP4_RE = re.compile(_VPNIPS_IP4_PATTERN)

class VPNips(BaseModel):
    remoteip: str = Query(..., pattern=_VPNIPS_IP4_PATTERN)
    localip: str = Query(..., pattern=_VPNIPS_IP4_PATTERN)
    remoteip6: Optional[str] = None
    localip6: Optional[str] = None
    ula: Optional[str] = None

# Every IPv6 address of the VPS's own tunnels (6in4 fd00::a0<id>:x, VXLAN
# fd00::b0<id>:x, ...) is in fd00::/64.
_VPS_TUNNEL_NET6 = ipaddress.ip_network('fd00::/64')
_ULA_NET = ipaddress.ip_network('fc00::/7')
# A router's end of its static tunnels is in the /30 of its userid in each of
# these (add_glorytun_tcp, add_glorytun_udp, add_dsvpn).
_USER_TUNNEL_POOLS4 = tuple(ipaddress.ip_network(net) for net in
                            ('10.255.255.0/24', '10.255.254.0/24', '10.255.251.0/24'))
# mlvpn0 is the main router's alone (/config gives its password to no other).
_MLVPN_NET4 = ipaddress.ip_network('10.255.253.0/24')
OMR_6IN4_DIR = '/etc/openmptcprouter-vps-admin/omr-6in4'

def _valid_ula(value, main=False):
    """The network of a ULA prefix a router may route over its 6in4 tunnel,
    None if it can't be one: a /48 to /64 of fc00::/7 out of the VPS's own
    fd00::/64. omr-6in4-run routes it via the router as root (`ip route
    replace ${ULA} via ...`, so ::/0 took the VPS's IPv6 default route).
    The *main* router's may also be a public prefix the provider routes to
    the VPS, what the wizard's "IPv6 Prefix" was made for: refused, its LAN
    lost its public IPv6 (#4418). Not another user's, which would draw to
    its tunnel what the others send there, nor one with an address of the
    VPS in it."""
    net = _ip_network(value or '')
    if net is None or net.version != 6 or not 48 <= net.prefixlen <= 64:
        return None
    if net.subnet_of(_ULA_NET):
        return None if net.overlaps(_VPS_TUNNEL_NET6) else net
    if main and net.is_global and not any(addr in net for addr in _vps_ipv6_addresses()):
        return net
    return None

def _userid_names(users, userid):
    """The users acting as *userid*: those that have it, and for 0, the main
    router's, the administrators without one too (a router logged in as
    admin is the main one)."""
    names = set()
    for name, ucfg in users.items():
        uid = ucfg.get('userid')
        if uid is None:
            if userid == 0 and ucfg.get('permissions') == 'admin':
                names.add(name)
            continue
        try:
            if int(uid) == userid:
                names.add(name)
        except (TypeError, ValueError):
            continue
    return names

def _used_userids(users):
    used = set()
    for ucfg in users.values():
        try:
            used.add(int(ucfg.get('userid')))
        except (TypeError, ValueError):
            continue
    return used

def _mqvpn_suspended_fixed_ips():
    """{fixed address: user name} of the suspended users' MQVPN entries,
    out of server.json until they are enabled: given to another user
    meanwhile, both had it once one was put back."""
    fixed = {}
    for username, udata in ((read_omr_config().get('users') or [{}])[0]).items():
        entry = ((udata.get('access_suspended') or {}).get('mqvpn') or {}).get('user') if isinstance(udata, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get('fixed_ip'), str):
            fixed[entry['fixed_ip']] = username
    return fixed

def _mqvpn_fixed_ips():
    """{fixed address: user name} of MQVPN's server.json, and of the
    suspended users."""
    try:
        entries = _mqvpn_server_cfg().get('users', [])
    except (OSError, ValueError, AttributeError):
        entries = []
    entries = list(entries) + [{'name': name, 'fixed_ip': addr} for addr, name in _mqvpn_suspended_fixed_ips().items()]
    fixed = {}
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get('fixed_ip'), str):
            net = _ip_network(entry['fixed_ip'])
            if net is not None and net.version == 4:
                fixed[str(net.network_address)] = entry.get('name')
    return fixed

_GRE_NET4 = ipaddress.ip_network(str(GRE_V4_POOL))

def _tunnel_pool_remoteip_error(users, userid, own, addr):
    """Why *addr*, in the GRE or VXLAN pools, isn't a remoteip of the users
    *own* (of *userid*), None if it may be: within one of their GRE tunnels'
    /30 or their VXLAN /30 (configured, or by default)."""
    if addr in _GRE_NET4:
        for name in own:
            for tunnel in ((users.get(name) or {}).get('gre_tunnels') or {}).values():
                network = _gre_network(tunnel) if isinstance(tunnel, dict) else None
                if network is not None and addr in ipaddress.ip_network(str(network)):
                    return None
        return 'Invalid remoteip'
    if any(addr in pool for pool in _VXLAN_TUNNEL_POOLS[4]):
        defaults = _vxlan_default_v4(userid)
        for name in own:
            cfg = (users.get(name) or {}).get('vxlan') or {}
            nets = [_vxlan_tunnel_net(str(cfg.get(key, default) or ''), 4)
                    for key, default in zip(('localip', 'remoteip'), defaults)]
            if any(net is not None and addr in net for net in nets):
                return None
        return 'Invalid remoteip'
    return None

def _remoteip_owner_error(users, userid, remoteip, leases=None):
    """Why *remoteip* isn't the router address of *userid* to claim, None if
    it may be. Every DNAT of the user goes to it, so another router's address
    sent that user's ports to that router, its own services and LAN, and made
    that router's own /vpnips fail. *leases*: the live OpenVPN ones
    ({address: common name}), None to leave them out."""
    addr = ipaddress.ip_address(remoteip)
    own = _userid_names(users, userid)
    taken = 'remoteip already used by another user'
    for pool in _USER_TUNNEL_POOLS4:
        if addr in pool:
            slot = (int(addr) - int(pool.network_address)) // 4
            if slot == userid:
                break
            if slot in _used_userids(users):
                return taken
            # The other routers have the static /30 of their userid only;
            # the main one may get its address by DHCP over glorytun.
            if userid != 0:
                return 'Invalid remoteip'
    if addr in _MLVPN_NET4 and userid != 0:
        return 'Invalid remoteip'
    # The GRE and VXLAN /30s: unchecked, a router took another's tunnel end
    # and with it that router's port forwards. Its own tunnels' only, as
    # the slices still free are given to the next tunnels.
    error = _tunnel_pool_remoteip_error(users, userid, own, addr)
    if error:
        return error
    for name, ucfg in users.items():
        if name in own:
            continue
        for peer in (ucfg.get('wireguard_peers') or []) + (ucfg.get('amneziawg_peers') or []):
            if any(net.version == 4 and addr in net for net in (_wireguard_peer_nets(peer.get('ip')) or [])):
                return taken
    holder = _mqvpn_fixed_ips().get(str(addr))
    if holder is not None and holder not in own:
        return taken
    holder = (leases or {}).get(str(addr))
    if holder is not None and holder not in own:
        return taken
    return None

def _vpnips_ula_error(omr_config_data, current_user, ula):
    """API error if the ULA of a /vpnips request isn't this router's to
    claim, else None. omr-6in4-run routes it via the router as root."""
    if not ula or ula == 'auto':
        return None
    userid = 0 if current_user.userid is None else int(current_user.userid)
    net = _valid_ula(ula, userid == 0)
    if net is None:
        return {'result': 'error', 'reason': 'Invalid ula', 'route': 'vpnips'}
    users = omr_config_data['users'][0]
    own = _userid_names(users, userid) | {current_user.username}
    for other, ucfg in users.items():
        # Only a valid one: a ::/0 stored by an older release blocked every
        # other user's ULA.
        other_ula = _valid_ula(ucfg.get('ula'), True)
        if other not in own and other_ula is not None and net.overlaps(other_ula):
            return {'result': 'error', 'reason': 'ula already used by another user', 'route': 'vpnips'}
    return None

# (user, reason) -> when a refused /vpnips was last logged: a router posts
# the same addresses again every minute until they are taken
_vpnips_refusals_logged = {}

def _log_vpnips_refusal(username, error, detail):
    """Log why a /vpnips was refused, once an hour per user and reason. It
    used to be answered to the router only, which doesn't log it: with no
    router address stored, every port forward of the user was left out of
    user_dnat with nothing in any log (#4418)."""
    key = (username, error.get('reason'))
    now = time.monotonic()
    last = _vpnips_refusals_logged.get(key)
    if last is not None and now - last < 3600:
        return
    _vpnips_refusals_logged[key] = now
    LOG.warning("/vpnips of user %s: %s (%s)", log_safe(username), error.get('reason'), log_safe(detail))

def _mqvpn_holder(mqvpn, remoteip):
    """The configured user whose MQVPN session has *remoteip* now, None if
    none does or the daemon doesn't tell (before mqvpn 0.21.0, or a session
    of the global key, user "(global)")."""
    holder = (mqvpn[2] or {}).get(remoteip) if mqvpn is not None else None
    return holder if holder != '(global)' else None

def _remoteip_stale(ucfg, holder, own, remoteip, mqvpn):
    """True if *holder*'s stored router address *remoteip* is no longer its:
    its access is cut (disabled, its router can't log in to post another),
    or it is in MQVPN's subnet and one of *own*'s MQVPN sessions has it
    (*mqvpn*: _mqvpn_sessions()). Kept, mqvpn handed that dynamic address to
    another router: its /vpnips refused for good, and the holder's DNATs
    went to it. Without the session's address (mqvpn < 0.21.0), when
    *holder* has no session while one of *own* has: two live routers that
    swapped addresses at an mqvpn restart refused each other's for good."""
    if _user_access_cut(ucfg):
        return True
    if mqvpn is None:
        return False
    subnet, live, _held = mqvpn
    if ipaddress.ip_address(remoteip) not in subnet:
        return False
    session = _mqvpn_holder(mqvpn, remoteip)
    if session is not None:
        return session in own
    return holder not in live and bool(own & live)

def _vpnips_error(omr_config_data, current_user, remoteip, localip, localip6, remoteip6, leases=None, mqvpn=None):
    """API error if the addresses of a /vpnips request aren't this router's
    to claim, else None. remoteip is the address every DNAT of this user goes
    to. An address another user stored is the caller's all the same when
    OpenVPN has leased it to the caller (*leases*), or when the other one's
    is stale (_remoteip_stale).
    The ULA is checked on its own (_vpnips_ula_error)."""
    userid = current_user.userid
    if userid is None:
        userid = 0   # an admin: a router logged in as admin is the main one
    userid = int(userid)
    for name, value, host in (('localip6', localip6, 1), ('remoteip6', remoteip6, 2)):
        # Only ever the router's own pair, which is also what it defaults to.
        own = _user_tunnel_ip6(userid, host)
        if value and (own is None or ipaddress.ip_interface(value) != ipaddress.ip_interface(own + '/126')):
            return {'result': 'error', 'reason': f'Invalid {name}', 'route': 'vpnips'}
    if remoteip == localip:
        return {'result': 'error', 'reason': 'Invalid remoteip', 'route': 'vpnips'}
    users = omr_config_data['users'][0]
    error = _remoteip_owner_error(users, userid, remoteip, leases)
    if error:
        return {'result': 'error', 'reason': error, 'route': 'vpnips'}
    own = _userid_names(users, userid) | {current_user.username}
    leased = (leases or {}).get(remoteip) in own
    session = _mqvpn_holder(mqvpn, remoteip)
    if session is not None and session in users and session not in own:
        # Another router's session has it: stored for this one, that
        # router's DNATs came here until it posted its /vpnips
        return {'result': 'error', 'reason': 'remoteip already used by another user', 'route': 'vpnips'}
    vps_addresses = _vps_ipv4_addresses()
    if remoteip in vps_addresses:
        return {'result': 'error', 'reason': 'Invalid remoteip', 'route': 'vpnips'}
    for other, ucfg in users.items():
        if other in own:
            continue
        # The VPS end of a tunnel can be shared (every OpenVPN client has
        # 10.255.252.1 as its localip), a router's address can't. Another
        # user's localip is not checked: one that is the VPS's was refused
        # above, and any user, read-only too, could store another router's
        # address as its localip and so refuse it to that router.
        if remoteip == ucfg.get('vpnremoteip') and not leased and \
           not _remoteip_stale(ucfg, other, own, remoteip, mqvpn):
            return {'result': 'error', 'reason': 'remoteip already used by another user', 'route': 'vpnips'}
        if localip == ucfg.get('vpnremoteip'):
            return {'result': 'error', 'reason': 'localip already used by another user', 'route': 'vpnips'}
    return None

def _6in4_conf_text(userid, localip, remoteip, ula):
    """omr-6in4/user<id>, which omr-6in4-run reads as root: the tunnel's
    IPv4 ends, the userid's own IPv6 pair and the ULA routed via the router,
    if any. None when the userid has no IPv6 pair."""
    localip6 = _user_tunnel_ip6(userid, 1)
    remoteip6 = _user_tunnel_ip6(userid, 2)
    if localip6 is None or remoteip6 is None:
        return None
    lines = ['LOCALIP=' + localip, 'REMOTEIP=' + remoteip,
             'LOCALIP6=' + localip6 + '/126', 'REMOTEIP6=' + remoteip6 + '/126']
    if ula == 'auto':
        lines.append('ULA=auto')
    elif _valid_ula(ula, userid == 0) is not None:
        # As the router sent it (/config reports it back, and the router
        # compares it with its own), unless it has host bits, which `ip
        # route` refuses.
        try:
            ipaddress.ip_network(ula)
        except ValueError:
            ula = str(_valid_ula(ula, userid == 0))
        lines.append('ULA=' + ula)
    return ''.join(line + '\n' for line in lines)

def _apply_6in4_conf(userid, text):
    """Write omr-6in4/user<id> and restart its unit when *text* changes it;
    with None, stop the unit and remove the file."""
    conf = os.path.join(OMR_6IN4_DIR, 'user' + str(int(userid)))
    if text is None:
        _remove_tunnel_unit(f"omr6in4@user{int(userid)}", conf)
        return
    if not os.path.isdir(OMR_6IN4_DIR):
        # 6in4 not installed (docker-compose): the write raised, /vpnips
        # answered 500 with the address saved and the DNATs left on the old
        # one, never resynced as it no longer changed
        return
    if os.path.isfile(conf):
        with open(conf) as f:
            if f.read() == text:
                return
    _atomic_write_text(conf, text)
    # Enabled as well: the installer only enables userid 0's, and the
    # others' tunnels didn't come back at boot.
    subprocess.run(["systemctl", "-q", "enable", f"omr6in4@user{int(userid)}"], check=False)
    _restart_service(f"omr6in4@user{int(userid)}")

def _remove_tunnel_unit(unit, conf):
    if os.path.isfile(conf):
        # Now: its ExecStop reads *conf*, removed below
        _stop_service(unit, disable=True, defer=False)
        os.remove(conf)

def _drop_stale_remoteip(users, names):
    """Forget the router address *names* stored, now another router's: their
    DNATs, 6in4 and VXLAN tunnels went to it. Their routers post their
    current one at the next sync."""
    for name in names:
        try:
            userid = int(users[name].get('userid') or 0)
        except (TypeError, ValueError):
            userid = 0
        LOG.warning("Dropping the stale tunnel address of user %s, now another router's", log_safe(name))
        _apply_6in4_conf(userid, None)
        _remove_tunnel_unit(f"omr-vxlan@user{userid}", f'/etc/openmptcprouter-vps-admin/omr-vxlan/user{userid}')

    def mutate(content):
        for name in names:
            content['users'][0].get(name, {}).pop('vpnremoteip', None)
    _mutate_omr_config(mutate)

# Set user vpn IPs
@app.post('/vpnips', summary="Set current user VPN IPs")
def vpnips(*, vpnconfig: VPNips, current_user: User = Depends(get_current_user)):
    # OpenVPN hands its addresses out by DHCP: who has one right now. Asked
    # before the config lock: its management socket (one client at a time,
    # 2 s timeouts) held every request of every worker meanwhile.
    leases = _openvpn_leases() if vpnconfig.remoteip and vpnconfig.localip and \
        os.path.isfile('/etc/openvpn/tun0.conf') else {}
    # MQVPN's too, for the same reason
    mqvpn = _mqvpn_sessions() if vpnconfig.remoteip and vpnconfig.localip else None
    with _omr_config_lock(exclusive=True):
        return _vpnips_locked(vpnconfig, current_user, leases, mqvpn)

def _mqvpn_sessions():
    """(MQVPN's subnet, the names of the users with a live session, {address:
    user} of their sessions or None when the daemon doesn't give them, as
    before mqvpn 0.21.0's vpn_ip), None without MQVPN or when the daemon
    can't tell."""
    try:
        subnet = ipaddress.ip_network(_mqvpn_server_cfg().get('subnet', '10.255.220.0/24'), strict=False)
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    status = _mqvpn_status()
    if status is None:
        return None
    clients = [c for c in status.get('clients') or [] if isinstance(c, dict) and isinstance(c.get('user'), str)]
    held = None
    if any('vpn_ip' in c for c in clients):
        held = {c['vpn_ip']: c['user'] for c in clients if isinstance(c.get('vpn_ip'), str) and c['vpn_ip']}
    return subnet, {c['user'] for c in clients}, held

def _vpnips_locked(vpnconfig, current_user, leases, mqvpn=None):
    # Read-only users too (the default of /add_user): the router's tunnel
    # addresses are what its 6in4 tunnel and DNATs use, and
    # _vpnips_error() keeps them to the router's own.
    #if current_user.permissions == "ro":
    #    return {'result': 'permission', 'reason': 'Read only user', 'route': 'vpnips'}
    # Serialised: the checks against the other users' addresses and the
    # writes that follow them are one step, or two routers could both claim
    # the same address.
    if current_user.userid is None and current_user.permissions != "admin":
        # Its 6in4 tunnel and DNAT address would be userid 0's.
        return _no_userid_error('vpnips')
    remoteip = vpnconfig.remoteip
    localip = vpnconfig.localip
    remoteip6 = vpnconfig.remoteip6
    localip6 = vpnconfig.localip6
    ula = vpnconfig.ula
    if not remoteip or not localip:
        return {'result': 'done', 'reason': 'No changes', 'route': 'vpnips'}
    # Written into omr-6in4/user<id>, which omr-6in4-run reads as root. The
    # router sends its ULA prefix (network.globals.ula_prefix), possibly
    # 'auto'; localip6/remoteip6 default to the fd00::a0<id>:1|2/126 pair.
    error = _ip_field_error((('localip6', localip6, 6), ('remoteip6', remoteip6, 6)), 'vpnips')
    if error:
        _log_vpnips_refusal(current_user.username, error, f'localip6 {localip6}, remoteip6 {remoteip6}')
        return error
    omr_config_data = read_omr_config()
    error = _vpnips_error(omr_config_data, current_user, remoteip, localip, localip6, remoteip6, leases, mqvpn)
    if error:
        _log_vpnips_refusal(current_user.username, error, f'remoteip {remoteip}, localip {localip}')
        return error
    # The ULA comes with the tunnel addresses but is only routed over the
    # 6in4 tunnel: refused, it is left out as if the router had sent none.
    # Refusing the whole request left the user with no router address, so
    # none of its port forwards was rendered (a public prefix in the wizard's
    # "IPv6 Prefix", #4418).
    ula_error = _vpnips_ula_error(omr_config_data, current_user, ula)
    if ula_error:
        _log_vpnips_refusal(current_user.username, ula_error,
                            f'{ula}, the tunnel addresses {remoteip} and {localip} are taken without it')
        ula = None
    users = omr_config_data['users'][0]
    # The same addresses again go on: what follows only writes what differs.
    # Refused, an omr-6in4 file that had lost its ULA (a post without it)
    # or was never written (6in4 turned on later) stayed so.
    userid = int(current_user.userid if current_user.userid is not None else 0)
    own = _userid_names(users, userid) | {current_user.username}
    stale = [other for other, ucfg in users.items() if other not in own and ucfg.get('vpnremoteip') == remoteip]
    if stale:
        # _vpnips_error() let it through: OpenVPN leased it to this router,
        # or the holder's is stale (_remoteip_stale).
        _drop_stale_remoteip(users, stale)
    old_remoteip = omr_config_data['users'][0][current_user.username].get('vpnremoteip')
    remoteip_changed = bool(stale) or 'vpnremoteip' not in omr_config_data['users'][0][current_user.username] or omr_config_data['users'][0][current_user.username]['vpnremoteip'] != remoteip
    if remoteip_changed:
        LOG.debug("modif_config_user for vpnips")
        modif_config_user(current_user.username, {'vpnremoteip': remoteip})
    if 'vpnlocalip' not in omr_config_data['users'][0][current_user.username] or omr_config_data['users'][0][current_user.username]['vpnlocalip'] != localip:
        LOG.debug("modif_config_user for vpn local ip")
        modif_config_user(current_user.username, {'vpnlocalip': localip})
    if ula and ('ula' not in omr_config_data['users'][0][current_user.username] or omr_config_data['users'][0][current_user.username]['ula'] != ula):
        LOG.debug("modif_config_user for ula")
        modif_config_user(current_user.username, {'ula': ula})

    if not '6in4' in omr_config_data or omr_config_data['6in4']:
        _apply_6in4_conf(userid, _6in4_conf_text(userid, localip, remoteip, ula))
        #set_lastchange()

    if 'vxlan' in omr_config_data['users'][0][current_user.username] and omr_config_data['users'][0][current_user.username]['vxlan']:
        write_vxlan_conf(current_user.username, userid)

    # OMR_ADDR/OMR_ADDR_USER<id> no longer need their own params.vpn file:
    # _render_fw_ports/_render_bulk_redirect/_render_gre_snat (nft engine
    # block above shorewall_add_port) read the v4 target straight out of
    # this same vpnremoteip field we just saved, and compute the v6 target
    # (fd00::a0<hex(userid)>:2) the same way this endpoint always has.
    # Only worth resyncing the DNAT-carrying chains if the address actually
    # changed -- gre_snat doesn't depend on it, only user_dnat does.
    if remoteip_changed:
        _nft_sync_ports()
        # Unless another router has that address now: those are its own
        if old_remoteip and old_remoteip != remoteip and \
           not any(ucfg.get('vpnremoteip') == old_remoteip for other, ucfg in users.items() if other not in own):
            _flush_conntrack_reply_src(old_remoteip)
        # Taken over from a router that had it (leased to this one now):
        # the flows its DNATs set up went on reaching this router
        if stale:
            _flush_conntrack_reply_src(remoteip)

    # The addresses are applied: the router still learns its ULA wasn't
    return ula_error or {'result': 'done', 'reason': 'changes applied', 'route': 'vpnips'}

def _flush_conntrack_reply_src(addr):
    """Delete the conntrack entries answered from *addr*, the router's old
    tunnel address. A DNAT only applies to a connection's first packet: a
    port forward whose client kept sending (a WireGuard keepalive every few
    seconds) stayed on the old address, which no router had any more, until
    the entry was deleted by hand (#4408)."""
    _conntrack_delete(['-f', 'ipv4', '--reply-src', addr], addr)

def _conntrack_delete(args, what):
    conntrack = shutil.which('conntrack')
    if conntrack is None:
        LOG.warning("conntrack not installed, connections forwarded to %s are kept", log_safe(what))
        return
    result = subprocess.run([conntrack, '-D', *args], capture_output=True, text=True, check=False)
    # 1 is "0 flow entries have been deleted"
    if result.returncode not in (0, 1):
        LOG.warning("conntrack -D %s failed: %s", log_safe(' '.join(args)), log_safe(result.stderr.strip()))

# Past this many ports, a closed redirect's connections are left to expire
CONNTRACK_FLUSH_MAX_PORTS = 256

def _flush_conntrack_dnat(target, family, proto, port):
    """Delete the connections a DNAT of *port* (a port or a range) set up to
    *target*: the rule removed, an established flow (a keepalive-refreshed
    UDP one) kept going to the router, and another user redirecting that
    port later never got it."""
    if not target:
        return
    span = _proxy_port_range(port)
    if span is None or proto not in ('tcp', 'udp'):
        return
    first, last = span
    if last - first + 1 > CONNTRACK_FLUSH_MAX_PORTS:
        LOG.debug("%d ports closed to %s: their connections left to expire", last - first + 1, log_safe(target))
        return
    for p in range(first, last + 1):
        _conntrack_delete(['-f', 'ipv4' if family == 4 else 'ipv6', '-p', proto,
                           '--reply-src', target, '--reply-port-src', str(p)], target)

def _read_6in4_conf(userid):
    """The KEY=value lines of omr-6in4/user<id>, {} without one."""
    values = {}
    try:
        with open(os.path.join(OMR_6IN4_DIR, 'user' + str(int(userid)))) as f:
            for line in f:
                key, sep, value = line.rstrip('\n').partition('=')
                if sep:
                    values[key] = value
    except OSError:
        pass
    return values

def _check_6in4_confs():
    """Rewrite each omr-6in4/user<id> from what /vpnips accepts now. Older
    releases wrote what a router sent unchecked, and omr-6in4-run applies,
    as root at every boot, anything that looks like an address: ULA=::/0
    took the VPS's IPv6 default route until that router posted again.

    The stored addresses a router can't claim any more are dropped from the
    config too, so that the router, missing them in /config, posts its own
    again: a router address another router's (two users with the same one
    lose it both, as there is no telling whose it is), and a ULA that isn't
    one or overlaps another user's (both too). A file is rewritten from what
    its userid stored, and removed with its unit when that is nothing, as
    for a userid nobody has."""
    if not os.path.isdir(OMR_6IN4_DIR):
        return
    with _omr_config_lock():
        def clean(content):
            users = content['users'][0]
            group_of = {name: 0 for name in _userid_names(users, 0)}
            for name, ucfg in users.items():
                try:
                    group_of[name] = int(ucfg.get('userid'))
                except (TypeError, ValueError):
                    continue
            groups = {}
            for name, userid in group_of.items():
                groups.setdefault(userid, set()).add(name)
            drop = {}
            for name, ucfg in users.items():
                if name not in group_of:
                    continue
                for key in ('vpnlocalip', 'vpnremoteip'):
                    value = ucfg.get(key)
                    if value is not None and not (isinstance(value, str) and _VPNIPS_IP4_RE.fullmatch(value)):
                        drop.setdefault(name, set()).add(key)
                remoteip = ucfg.get('vpnremoteip')
                if 'vpnremoteip' not in drop.get(name, ()) and remoteip and \
                   _remoteip_owner_error(users, group_of[name], remoteip):
                    drop.setdefault(name, set()).add('vpnremoteip')
                ula = ucfg.get('ula')
                if ula and ula != 'auto':
                    net = _valid_ula(ula, group_of[name] == 0)
                    if net is None or any(
                            group_of.get(other, -1) != group_of[name] and
                            _valid_ula(o.get('ula'), group_of.get(other) == 0) is not None and
                            _valid_ula(o.get('ula'), group_of.get(other) == 0).overlaps(net)
                            for other, o in users.items()):
                        drop.setdefault(name, set()).add('ula')
            # Then, among the router addresses left, one that two userids
            # have, or the VPS end of another tunnel.
            claimed = {name: users[name]['vpnremoteip'] for name in group_of
                       if users[name].get('vpnremoteip') and 'vpnremoteip' not in drop.get(name, ())}
            # Another user's localip only if it is the VPS's (see _vpnips_error)
            vps_addresses = _vps_ipv4_addresses()
            for name, remoteip in claimed.items():
                if any(group_of.get(other, -1) != group_of[name] and
                       (remoteip == claimed.get(other) or
                        (remoteip == o.get('vpnlocalip') and remoteip in vps_addresses))
                       for other, o in users.items()):
                    drop.setdefault(name, set()).add('vpnremoteip')
            for name, keys in drop.items():
                LOG.warning("Dropping the %s of user %s, not its own to claim", ', '.join(sorted(keys)), log_safe(name))
                for key in keys:
                    users[name].pop(key, None)
            return copy.deepcopy(users), groups

        users, groups = _mutate_omr_config(clean)
        for entry in os.listdir(OMR_6IN4_DIR):
            match = re.fullmatch(r'user(\d+)', entry)
            if not match:
                continue
            userid = int(match.group(1))
            current = _read_6in4_conf(userid)
            text = None
            # The user of this userid whose addresses the file has: the
            # main router's may be stored under the admin's name.
            for name in sorted(groups.get(userid, ())):
                ucfg = users[name]
                if ucfg.get('vpnremoteip') and ucfg.get('vpnlocalip') and \
                   (ucfg['vpnremoteip'], ucfg['vpnlocalip']) == (current.get('REMOTEIP'), current.get('LOCALIP')):
                    # The ULA the file has, if it is still the stored one:
                    # /vpnips writes the one the router sends, none when
                    # it sends none, but stores only a new one.
                    ula = current.get('ULA')
                    if not (ula == 'auto' == ucfg.get('ula') or
                            (_valid_ula(ula, userid == 0) is not None and
                             _valid_ula(ula, userid == 0) == _valid_ula(ucfg.get('ula'), userid == 0))):
                        ula = None
                    text = _6in4_conf_text(userid, ucfg['vpnlocalip'], ucfg['vpnremoteip'],
                                           ucfg.get('ula') if ula else None)
                    break
            if text is None:
                LOG.warning("Removing omr-6in4/user%d: no user has its addresses", userid)
            _apply_6in4_conf(userid, text)

# Update VPS
@app.get('/update', summary="Update VPS script")
def update(current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'update'}
    if not _is_server_admin(current_user):
        return _server_wide_refusal('update')
    LOG.debug("Update VPS...")
    with open("/etc/openmptcprouter-vps-admin/update", mode='a'): pass
    # omr is stopped for the update and was started again only by an update
    # that went through: one that failed left it stopped. In a unit of its
    # own, as the installer restarts omr-admin.
    result = subprocess.run(["systemd-run", "--no-block", "--collect", "--quiet", "--unit=omr-update-run",
                             "/bin/sh", "-c", "systemctl stop omr; systemctl start --wait omr-update; systemctl start omr"],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        LOG.warning("update not started: %s", (result.stderr or '').strip()[:300] if isinstance(result.stderr, str) else '')
        return {'result': 'error', 'reason': 'Update not started (already running?)', 'route': 'update'}
    LOG.debug("Update VPS... done")
    return {'result': 'done', 'route': 'update'}

# Backup
class Backupfile(BaseModel):
    data: str = Query(..., title="OpenMPTCProuter backup file in tar.gz encoded in base64")
    sha256sum: Optional[str] = Query(None, title="SHA-256 of the decoded backup file, hex")
    username: Optional[str] = Query(None, pattern=USERNAME_PATTERN, title="Admin only: the user the backup is of")

def _backup_name_re(username):
    """The names of the backup files of *username*: <username>-backup.tar.gz
    and the dated <username>-<time>-backup.tar.gz copies."""
    return re.compile(re.escape(username) + r'(?:-\d+)?-backup\.tar\.gz')

def _is_own_backup(name, username):
    """True if backup file *name* is one of *username*'s. A glob on
    '<username>-*' also matched the files of user '<username>-bar', and
    bob-1-backup.tar.gz is both a dated copy of bob's and the backup of user
    bob-1: a name is the longest username it can be the backup of."""
    users = (read_omr_config().get('users') or [{}])[0]
    owners = [user for user in set(users) | {username} if _backup_name_re(user).fullmatch(name)]
    return bool(owners) and max(owners, key=len) == username

@app.post('/backuppost', summary="Send current user router backup file")
def backuppost(*, backupfile: Backupfile, current_user: User = Depends(get_current_user)):
    if current_user.permissions == "ro":
        return {'result': 'permission', 'reason': 'Read only user', 'route': 'backuppost'}
    user, error = _target_user(current_user, backupfile.username, 'backuppost')
    if error:
        return error
    backup_file = backupfile.data
    if not backup_file:
        return {'result': 'error', 'reason': 'Invalid parameters', 'route': 'backuppost'}
    try:
        decoded = base64.b64decode(backup_file, validate=True)
    except (binascii.Error, ValueError):
        return {'result': 'error', 'reason': 'Invalid base64 backup data', 'route': 'backuppost'}
    if not decoded:
        return {'result': 'error', 'reason': 'Empty backup data', 'route': 'backuppost'}
    if len(decoded) > BACKUP_MAX_SIZE:
        return {'result': 'error', 'reason': 'Backup too large', 'route': 'backuppost'}
    # The router sends the checksum of what it meant to send: a truncated or
    # damaged upload must not replace the last good backup.
    if backupfile.sha256sum and hashlib.sha256(decoded).hexdigest() != backupfile.sha256sum.strip().lower():
        return {'result': 'error', 'reason': 'Backup checksum mismatch', 'route': 'backuppost'}
    backup_dir = BACKUP_DIR
    try:
        backup_path = safe_path_join(backup_dir, user.username + '-backup.tar.gz')
        backup_path_dated = safe_path_join(backup_dir, user.username + '-' + str(int(time.time())) + '-backup.tar.gz')
        backup_glob = safe_path_join(backup_dir, glob.escape(user.username) + '-*-backup.tar.gz')
    except ValueError:
        return {'result': 'error', 'reason': 'Invalid username', 'route': 'backuppost'}
    # One private (0600) temporary file, linked under a dated name no other
    # backup has, then put in place of the latest: two backups in the same
    # second had one name, the second over the first, and the latest was
    # rewritten in place, a failed write losing the one before.
    tmp = '{}.tmp.{}.{}'.format(backup_path, os.getpid(), threading.get_ident())
    try:
        with open(tmp, 'wb', opener=_owner_only_opener) as f:
            f.write(decoded)
            f.flush()
            os.fsync(f.fileno())
        # Under the lock /remove_user deletes the backups with: one posted
        # meanwhile was kept, and given to the next user of that name
        with _omr_config_lock():
            if user.username not in (read_omr_config().get('users') or [{}])[0]:
                return {'result': 'error', 'reason': 'User doesnt exist', 'route': 'backuppost'}
            stamp = int(time.time())
            while True:
                try:
                    os.link(tmp, backup_path_dated)
                    break
                except FileExistsError:
                    stamp += 1
                    backup_path_dated = safe_path_join(backup_dir, user.username + '-' + str(stamp) + '-backup.tar.gz')
            os.replace(tmp, backup_path)
            tmp = None
            dated = re.compile(re.escape(user.username) + r'-\d+-backup\.tar\.gz')
            delete_oldest_files(backup_glob, match=lambda name: dated.fullmatch(name) and _is_own_backup(name, user.username))
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    return {'result': 'done', 'route': 'backuppost'}

@app.get('/backupget', summary="Get current user router backup file, or the one of username for the administrator")
def send_backup(filename: Optional[str] = Query(None),
                username: Optional[str] = Query(None, pattern=USERNAME_PATTERN, title="Admin only: the user to read the backups of"),
                current_user: User = Depends(get_current_user)):
    user, error = _target_user(current_user, username, 'backupget')
    if error:
        return error
    backup_dir = BACKUP_DIR
    backup_name = user.username + '-backup.tar.gz'
    if filename is not None:
        # Accept only direct filenames for the current user to avoid traversal.
        candidate = os.path.basename(filename)
        if candidate != filename:
            return {'result': 'error', 'reason': 'Invalid filename', 'route': 'backupget'}
        if not _is_own_backup(candidate, user.username):
            return {'result': 'error', 'reason': 'Invalid filename', 'route': 'backupget'}
        backup_name = candidate
    try:
        backup_path = safe_path_join(backup_dir, backup_name)
    except ValueError:
        return {'result': 'error', 'reason': 'Invalid filename', 'route': 'backupget'}
    if not os.path.isfile(backup_path):
        return {'result': 'error', 'reason': 'Backup not found', 'route': 'backupget'}
    with open(backup_path, "rb") as backup_file:
        raw = backup_file.read()
    file_base64utf = base64.b64encode(raw).decode('utf-8')
    # The router restores the backup only when the decoded data matches it
    return {'data': file_base64utf, 'sha256sum': hashlib.sha256(raw).hexdigest()}

@app.get('/backuplist', summary="List available current user backup, or those of username for the administrator")
def list_backup(username: Optional[str] = Query(None, pattern=USERNAME_PATTERN, title="Admin only: the user to read the backups of"),
                current_user: User = Depends(get_current_user)):
    user, error = _target_user(current_user, username, 'backuplist')
    if error:
        return error
    backup_dir = BACKUP_DIR
    try:
        backup_glob = safe_path_join(backup_dir, glob.escape(user.username) + '-*backup.tar.gz')
        backup_path = safe_path_join(backup_dir, user.username + '-backup.tar.gz')
    except ValueError:
        return {'backup': False}
    files = [fname for fname in glob.glob(backup_glob) if _is_own_backup(os.path.basename(fname), user.username)]
    fileData = {}
    for fname in files:
        with contextlib.suppress(FileNotFoundError):   # rotated meanwhile
            fileData[os.path.relpath(fname, backup_dir)] = os.stat(fname).st_mtime
    sorted_files = sorted(fileData.items(), key = itemgetter(1))
    modiftime = "0"
    if os.path.isfile(backup_path):
        modiftime = os.path.getmtime(backup_path)
    if len(sorted_files) > 0:
        return {'backup': True, 'modif': modiftime,'sorted': sorted_files, 'username': user.username}
    else:
        return {'backup': False, 'username': user.username}


class permissions(str, Enum):
    ro = "ro"
    rw = "rw"
    admin = "admin"

def _ss_ports_in_use(users):
    """The shadowsocks-libev ports of every user (theirs, their public IPs'
    and GRE tunnels'), and what else listens on the VPS."""
    ports = _ss_configured_ports(users)
    for proto in ('tcp', 'udp'):
        ports |= {port for first, last in _listening_ports(proto) for port in range(first, last + 1)}
    return ports

def _ss_configured_ports(users):
    """The shadowsocks-libev ports of every user (theirs, their public IPs'
    and GRE tunnels', a suspended user's) and of manager.json, running or
    not."""
    ports = set()
    for udata in users.values():
        if not isinstance(udata, dict):
            continue
        ports.add(udata.get('shadowsocks_port'))
        ports |= {tunnel.get('shadowsocks_port') for tunnel in (udata.get('gre_tunnels') or {}).values()
                  if isinstance(tunnel, dict)}
        # A suspended user's, out of manager.json until it is put back
        ports |= set((udata.get('access_suspended') or {}).get('shadowsocks') or {})
    try:
        with open('/etc/shadowsocks-libev/manager.json') as f:
            data = _json_loads(f.read())
        ports |= set(data.get('port_key') or {}) | set(data.get('port_conf') or {})
    except (OSError, ValueError, AttributeError):
        pass  # the users' ports only
    return {int(port) for port in ports if str(port).isdigit()}

class NewUser(BaseModel):
    username: str = Query(..., pattern=USERNAME_PATTERN, title="Username")
    permission: permissions = Query("ro", title="permission of the user")
    vpn: VPN = Query("mqvpn", title="default VPN for the user")
    proxy: PROXY = Query("shadowsocks-rust", title="default Proxy for the user")
    shadowsocks_port: Optional[int] = Query(None, gt=0, le=65535, title="Shadowsocks-libev port")
    userid: Optional[int] = Query(None, title="User ID")
    ips: Optional[List[str]] = Query(None, title="Public exit IP (only one supported for now)")
    user_key: Optional[str] = Query(None, title="User key")
    shadowsocks_key: Optional[str] = Query(None, title="Shadowsocks key")
    shadowsocks2022_key: Optional[str] = Query(None, title="Shadowsocks 2022 key")
    softethervpn_pass: Optional[str] = Query(None, title="SoftEther VPN password")

@app.post('/add_user', summary="Add a new user")
@_serialise_config_write
def add_user(*, params: NewUser, current_user: User = Depends(get_current_user), request: Request):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'add_user'}
    content = read_omr_config()
    if not content:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'add_user'}
    users = content['users'][0]
    # An existing user (admin, openmptcprouter included) was overwritten:
    # new password and userid, its keys and ports left behind. /modify_user
    # changes a user.
    # Xray's VLESS and Trojan clients, of email <username>, compare it
    # lowercased and refuse a duplicate: bob and Bob, or a user named as the
    # main router's reverse client, and xray-server refused its whole config
    # at the next restart, for every router.
    if params.username.lower() in {name.lower() for name in users} | {'omr-reverse'}:
        return {'result': 'error', 'reason': 'User already exists', 'route': 'add_user'}
    # DEFAULT is the ccd OpenVPN uses for every client without its own,
    # ipp_*.txt its address pools in the same directory. 'server' is the CN
    # of OpenVPN's own certificate: a user of that name had it revoked and
    # replaced by a client one, OpenVPN down for every router. 'ca': its
    # pki/private/ca.key is the CA's own key, deleted before easyrsa ran. A
    # leading '-' made the name an option of the xray and easyrsa commands.
    if len(params.username) > USERNAME_MAX_LEN or params.username in ('DEFAULT', 'ipp_tcp.txt', 'ipp_udp.txt', 'server', 'ca') \
            or params.username.startswith('-'):
        return {'result': 'error', 'reason': 'Invalid username', 'route': 'add_user'}
    used_userids = set()
    for ucfg in users.values():
        try:
            used_userids.add(int(ucfg['userid']))
        except (KeyError, TypeError, ValueError):
            pass
    userid = params.userid
    if userid is None or userid == 0:
        userid = max(used_userids | {2}) + 1
        if userid > USERID_MAX:
            # past the last one: a userid freed by /remove_user
            free = [i for i in range(3, USERID_MAX + 1) if i not in used_userids]
            if not free:
                return {'result': 'error', 'reason': 'No userid left', 'route': 'add_user'}
            userid = free[0]
    elif not 2 <= userid <= USERID_MAX:
        # Userid 1's ports, 65001 and 65401, are those of userid 0's tun0
        # and dsvpn0: the main router lost its tunnels.
        return {'result': 'error', 'reason': 'Invalid userid, 2 to {}'.format(USERID_MAX), 'route': 'add_user'}
    elif userid in used_userids:
        # Its glorytun and dsvpn keys were regenerated: the other user's
        # tunnels broke.
        return {'result': 'error', 'reason': 'Userid already used', 'route': 'add_user'}
    publicips = []
    for ip in params.ips or []:
        # An address, not a network: 0.0.0.0/0 made the user the owner of
        # every IP of the VPS (_public_ip_owners), with every other user's
        # redirects and ports.
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return {'result': 'error', 'reason': 'Invalid IP', 'route': 'add_user'}
        if ip in publicips:
            continue
        if _public_ip_owners(content, ip):
            return {'result': 'error', 'reason': 'IP already given to another user', 'route': 'add_user'}
        publicips.append(ip)
    if params.shadowsocks_port is not None and params.shadowsocks_port in _ss_ports_in_use(users):
        # add_ss_user wrote the key of the new user over the other's
        return {'result': 'error', 'reason': 'Shadowsocks port already used', 'route': 'add_user'}
    if params.user_key is not None:
        error = _user_password_error(params.user_key)
        if error:
            return {'result': 'error', 'reason': error, 'route': 'add_user'}
    user_key = params.user_key if params.user_key is not None else secrets.token_hex(32).upper()
    user_json = {params.username: {"username": params.username, "permissions": params.permission, "user_password": user_key, "disabled": "false", "userid": str(userid), "public_ips": publicips}}
#    shadowsocks_port = params.shadowsocks_port
#    if params.shadowsocks_port is None:
#    shadowsocks_port = '651{:02d}'.format(userid)
    shadowsocks_port = params.shadowsocks_port
    shadowsocks_key = params.shadowsocks_key
    if shadowsocks_key is None:
        shadowsocks_key = base64.urlsafe_b64encode(secrets.token_hex(16).encode()).decode('utf-8')
    shadowsocks2022_key = params.shadowsocks2022_key
    if shadowsocks2022_key is None:
        shadowsocks2022_key = base64.urlsafe_b64encode(secrets.token_hex(16).encode()).decode('utf-8')
    softethervpn_pass = params.softethervpn_pass
    upsk = ''
    uuid = ''

    # Create the OpenVPN certificate before provisioning any other service so
    # a certificate failure cannot leave orphaned proxy or tunnel accounts.
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        LOG.debug("Create user " + log_safe(params.username) + " in OpenVPN")
        # A certificate left valid for this CN would make easyrsa refuse to reissue
        if _pki_retire_user_certs(params.username):
            _openvpn_gen_crl()
        _openvpn_drop_cert_files(params.username)
        env = os.environ.copy()
        env['EASYRSA_CERT_EXPIRE'] = '3650'
        result = subprocess.run(["./easyrsa", "--batch", "build-client-full", params.username, "nopass"], cwd="/etc/openvpn/ca", env=env, capture_output=True, check=False)
        if result.returncode != 0 or not os.path.isfile(safe_path_join('/etc/openvpn/ca/pki/issued', params.username + '.crt')):
            LOG.error("easyrsa failed for %s: %s", log_safe(params.username), result.stderr.decode())
            return {'result': 'error', 'reason': 'OpenVPN certificate creation failed', 'route': 'add_user'}

    try:
        if not publicips:
            if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
                shadowsocks_port = add_ss_user(str(shadowsocks_port), shadowsocks_key, userid)
            if os.path.isfile('/etc/shadowsocks-go/server.json'):
                upsk = add_ss_go_user(params.username, shadowsocks2022_key)
            else:
                upsk = ''
            if os.path.isfile('/etc/v2ray/v2ray-server.json'):
                if params.proxy is not None and params.proxy == 'v2ray-vmess':
                    uuid = v2ray_add_user(params.username,'',0)
                else:
                    uuid = v2ray_add_user(params.username)
            else:
                uuid = ''
            if os.path.isfile('/etc/xray/xray-server.json'):
                xray_add_user(params.username,uuid,upsk)
        else:
            ss_ports = []
            for publicip in publicips:
                if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
                    # The port asked for the first IP, the next free ones after:
                    # the port stored was the one after it, which /remove_user
                    # then took from the next user.
                    ss_ports.append(int(add_ss_user(str(shadowsocks_port) if not ss_ports else '', shadowsocks_key, userid, publicip)))
                if os.path.isfile('/etc/xray/xray-server.json'):
                    xray_add_user(params.username,uuid,upsk)
            if ss_ports:
                shadowsocks_port = ss_ports[0]
        if shadowsocks_port is not None:
            user_json[params.username].update({"shadowsocks_port": shadowsocks_port})
        if params.vpn is not None:
            user_json[params.username].update({"vpn": params.vpn})
        if params.proxy is not None:
            user_json[params.username].update({"proxy": params.proxy})
        def persist_user(latest):
            latest['users'][0].update(user_json)

        _mutate_omr_config(persist_user)
        proxy_isolate_reverse_tunnels()
        # Once the user is saved: it was looked up in the config without it
        if publicips and read_omr_config().get('gre_tunnels', True):
            add_gre_tunnels(params.username)
        if os.path.isfile('/etc/glorytun-tcp/tun0'):
            LOG.debug("Create user " + log_safe(params.username) + " in Glorytun-TCP")
            add_glorytun_tcp(userid)
        if os.path.isfile('/etc/glorytun-udp/tun0'):
            LOG.debug("Create user " + log_safe(params.username) + " in Glorytun-UDP")
            add_glorytun_udp(userid)
        if os.path.isfile('/etc/dsvpn/dsvpn0'):
            LOG.debug("Create user " + log_safe(params.username) + " in DSVPN")
            add_dsvpn(userid)
        if os.path.isfile(MQVPN_SERVER_FILE):
            LOG.debug("Create user " + log_safe(params.username) + " in MQVPN")
            add_mqvpn(params.username)
        if os.path.isfile('/var/lib/softether/vpn_server.config'):
            LOG.debug("Create user " + log_safe(params.username) + " in SoftEther VPN")
            if softethervpn_pass is None:
                softethervpn_pass = base64.urlsafe_b64encode(secrets.token_hex(16).encode()).decode('utf-8')
            add_softether_user(params.username, softethervpn_pass)
            modif_config_user(params.username, {'softethervpn': {'password': softethervpn_pass}})
    except Exception:
        # Half a user: its ports, accounts and tunnels kept by no one, the
        # name and userid refused or inherited next time. Undone, all of it.
        LOG.exception("Adding user %s failed, removing what was made", log_safe(params.username))
        try:
            users_now = (read_omr_config().get('users') or [{}])[0]
            udata = {**user_json[params.username], **users_now.get(params.username, {})}
            if shadowsocks_port is not None and str(shadowsocks_port).isdigit():
                # made, not recorded yet when the next step failed
                udata.setdefault('shadowsocks_port', shadowsocks_port)
            _teardown_user(params.username, udata, {**users_now, params.username: udata})
        except Exception:
            LOG.exception("Removing what was made for user %s failed", log_safe(params.username))
        return {'result': 'error', 'reason': 'User creation failed', 'route': 'add_user'}

    LOG.info("User admin (IP: " + request.client.host + ") added user " + log_safe(params.username))

    return {'result': 'done', 'reason': 'User added', 'route': 'add_user'}


class ExistingUser(BaseModel):
    username: str = Query(..., pattern=USERNAME_PATTERN, title="Username")
    note: list = []

@app.post('/add_user_note', summary="Add a note to an user")
def add_user_note(*, params: ExistingUser, current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'add_user'}
    try:
        modif_config_user(params.username, {"note": params.note})
    except (KeyError, IndexError, ValueError, OSError):
        return {'result': 'error', 'reason': 'User doesnt exist', 'route': 'add_user_note'}
    return {'result': 'done', 'reason': 'Note added', 'route': 'add_user_note'}


class RemoveUser(BaseModel):
    username: str = Query(..., pattern=USERNAME_PATTERN)

def _remove_user_ss_ports(udata, userid):
    """Remove every shadowsocks-libev port of a user: its own, those of its
    public IPs and GRE tunnels (each with its key), and any other port
    manager.json records for its userid."""
    ports = {str(udata.get('shadowsocks_port'))} if udata.get('shadowsocks_port') is not None else set()
    ports |= {str(tunnel['shadowsocks_port']) for tunnel in (udata.get('gre_tunnels') or {}).values()
              if isinstance(tunnel, dict) and tunnel.get('shadowsocks_port') is not None}
    try:
        with open('/etc/shadowsocks-libev/manager.json') as f:
            data = _json_loads(f.read())
        ports |= {port for port, conf in (data.get('port_conf') or {}).items()
                  if isinstance(conf, dict) and str(conf.get('userid')) == str(userid)}
    except (OSError, ValueError, AttributeError):
        pass  # the recorded ports only
    for port in sorted(ports):
        if port.isdigit():
            remove_ss_user(port)

def _remove_user_openvpn_lan(username, udata, users):
    """Drop the client2client push routes of a removed user's LANs (those no
    other user has) from tun0.conf, and its ccd."""
    ccd = safe_path_join('/etc/openvpn/ccd', username)
    if os.path.isfile(ccd):
        os.remove(ccd)
    if not os.path.isfile('/etc/openvpn/tun0.conf'):
        return
    kept = {_lan_route(net) for other, ucfg in users.items() if other != username
            for net in (_lan_network(lan) for lan in ucfg.get('lanips') or []) if net}
    gone = {_lan_route(net) for net in (_lan_network(lan) for lan in udata.get('lanips') or []) if net} - kept
    if not gone:
        return
    with open('/etc/openvpn/tun0.conf') as f:
        lines = f.readlines()
    routes = {'push "route ' + network + ' ' + netmask + '"' for network, netmask in gone}
    new_lines = [line for line in lines if line.strip() not in routes]
    if new_lines != lines:
        _atomic_write_text('/etc/openvpn/tun0.conf', ''.join(new_lines))
        _restart_service("openvpn@tun0")

def _remove_user_resources(username, udata, users):
    """What /remove_user left behind, kept by a removed user or inherited by
    the next one given its name or userid: proxy ports and accounts, GRE
    tunnels, firewall rules, OpenVPN routes and ccd, 6in4 and VXLAN units,
    backups. *users*: every user, this one still included."""
    userid = int(udata['userid'])
    if os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        _remove_user_ss_ports(udata, userid)
    md5s = {service: hashlib.md5(file_as_bytes(conf['file'])).hexdigest()
            for service, conf in GRE_PROXIES.items() if os.path.isfile(conf['file'])}
    for gre_intf in (udata.get('gre_tunnels') or {}):
        _gre_drop_proxy_users(udata, username, gre_intf)
        intf_file = safe_path_join('/etc/openmptcprouter-vps-admin/intf', gre_intf)
        if os.path.isfile(intf_file):
            os.remove(intf_file)
        # omr-service removes no tunnel without its file: the link kept
        # its /30, given to the next user's tunnel, whose route it took
        subprocess.run(["ip", "link", "del", gre_intf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    # the files no tunnel of it named any more
    _gre_drop_stale_intf(userid, ())
    if udata.get('gre_tunnels'):
        # Its routing to the public IPs, and an outbound no one else uses
        for service, md5 in md5s.items():
            _proxy_gre_sync_all(service, {k: v for k, v in users.items() if k != username}, md5)
    _remove_user_openvpn_lan(username, udata, users)
    _apply_6in4_conf(userid, None)
    _remove_tunnel_unit(f"omr-vxlan@user{userid}", f'/etc/openmptcprouter-vps-admin/omr-vxlan/user{userid}')
    backup_dir = BACKUP_DIR
    if os.path.isdir(backup_dir):
        for name in os.listdir(backup_dir):
            if _is_own_backup(name, username):
                os.remove(safe_path_join(backup_dir, name))

def _teardown_user(username, udata, users):
    """Remove a user and everything it has on the VPS: /remove_user, and
    /add_user undoing what it made before one of its steps failed.
    *users*: every user, this one included when it is saved.
    Returns the services that still have the user: their failures were
    dropped, /remove_user answered done while the removed router kept its
    uPSK, certificate or key, and no second /remove_user could find it."""
    userid = int(udata['userid'])
    failed = []
    _remove_user_resources(username, udata, users)
    if os.path.isfile('/etc/shadowsocks-go/server.json') and remove_ss_go_user(username) is False:
        failed.append('shadowsocks-go')
    if os.path.isfile('/etc/v2ray/v2ray-server.json'):
        v2ray_del_user(username)
    if os.path.isfile('/etc/xray/xray-server.json'):
        xray_del_user(username)
    def persist_removal(latest):
        latest.get('users', [{}])[0].pop(username, None)

    _mutate_omr_config(persist_removal)
    if udata.get('wanips') and os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        # its WAN IPs stayed allowed in the ACL every user shares
        _write_ss_acl()
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        if _openvpn_revoke(username) is False:
            failed.append('OpenVPN CRL')
        _openvpn_kill(username)
    if os.path.isfile('/etc/glorytun-tcp/tun0'):
        remove_glorytun_tcp(userid)
    if os.path.isfile('/etc/glorytun-udp/tun0'):
        remove_glorytun_udp(userid)
    if os.path.isfile('/etc/dsvpn/dsvpn0'):
        remove_dsvpn(userid)
    if os.path.isfile(MQVPN_SERVER_FILE) and remove_mqvpn(username) is False:
        failed.append('MQVPN')
    if os.path.isfile('/var/lib/softether/vpn_server.config') and \
            remove_softether_user(username) is False and _softether_password(udata):
        failed.append('SoftEther VPN')
    if udata.get('wireguard_peers') or udata.get('amneziawg_peers'):
        # its peers would otherwise stay in wg0.conf until another user's
        # next /wireguard call, still holding their addresses
        _write_wireguard_conf(read_omr_config())
    # Its DNATs, open ports and GRE SNAT stayed live until another change.
    _nft_sync_ports()
    _nft_sync_gre_snat()
    if _vxlan_enabled_port(udata.get('vxlan')) is not None:
        _nft_sync_vxlan_input()
    # and the connections they had set up went on reaching its router (or
    # whichever router got its address next)
    others = {u.get('vpnremoteip') for name, u in users.items() if name != username and isinstance(u, dict)}
    if udata.get('vpnremoteip') and udata['vpnremoteip'] not in others:
        _flush_conntrack_reply_src(udata['vpnremoteip'])
    remote6 = _user_tunnel_ip6(userid, 2)
    if remote6 and any(e.get('fwtype') == 'DNAT' and e.get('family') == 6 for e in udata.get('fw_ports') or []):
        _conntrack_delete(['-f', 'ipv6', '--reply-src', remote6], remote6)
    for tunnel in (udata.get('gre_tunnels') or {}).values():
        if isinstance(tunnel, dict) and tunnel.get('remote_ip'):
            _flush_conntrack_reply_src(tunnel['remote_ip'])
    return failed

@app.post('/remove_user', summary="Remove an user")
def remove_user(*, params: RemoveUser, current_user: User = Depends(get_current_user), request: Request):
    result = _remove_user(params, current_user)
    if result['result'] not in ('done', 'partial'):
        return result
    # Recreated, the name got this one's metrics history (WAN IPs, BSSIDs).
    # Out of the config lock: its flocks and fsync, or a decision holding
    # the EMA's flock, held every config request meanwhile.
    if _omr_metrics_router is not None and hasattr(_omr_metrics_router, 'purge_user'):
        _omr_metrics_router.purge_user(params.username)
    if _omr_bgp_router is not None:
        _omr_bgp_router.purge_user(params.username)
    LOG.info("User admin (IP: " + request.client.host + ") removed user " + log_safe(params.username))
    return result

@_serialise_config_write
def _remove_user(params, current_user):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'remove_user'}
    content = read_omr_config()
    if not content:
        return {'result': 'error', 'reason': 'Config file not readable', 'route': 'remove_user'}
    if not params.username in content['users'][0]:
        return {'result': 'error', 'reason': 'User doesnt exist', 'route': 'remove_user'}
    LOG.debug("Remove user " + log_safe(params.username))
    try:
        userid = int(content['users'][0][params.username]['userid'])
    except (KeyError, TypeError, ValueError):
        # the admin user: no tunnels, no ports, and the API's own login
        return {'result': 'not allowed', 'reason': 'User without userid', 'route': 'remove_user'}
    if userid == 0:
        return {'result': 'not allowed', 'reason': 'Userid 0 is protected', 'route': 'remove_user'}
    failed = _teardown_user(params.username, content['users'][0][params.username], content['users'][0])
    if failed:
        # Gone from the config all the same: shadowsocks-go's is retried at
        # each start (sync_ss_go_users), the others are for the admin to see
        LOG.error("User %s removed, still in %s", log_safe(params.username), ', '.join(failed))
        return {'result': 'partial', 'reason': 'user removed, still in ' + ', '.join(failed), 'route': 'remove_user'}
    return {'result': 'done', 'reason': 'user removed', 'route': 'remove_user'}

def _openvpn_revoke(username):
    """Revoke *username*'s OpenVPN client certificate, and drop its files:
    /config issues a new one the next time it is asked for one. True if the
    CRL was regenerated."""
    with _omr_config_lock(exclusive=True):
        subprocess.run(["./easyrsa", "--batch", "revoke", username], cwd="/etc/openvpn/ca", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        # Whatever easyrsa could not revoke (no issued file left) is revoked
        # in the index
        _pki_retire_user_certs(username)
        crl = _openvpn_gen_crl()
        _openvpn_drop_cert_files(username)
    return crl

def _openvpn_drop_cert_files(username):
    """Delete *username*'s certificate, key and request: /config issues a
    new certificate when they are missing."""
    for directory, suffix in (('reqs', '.req'), ('issued', '.crt'), ('private', '.key')):
        stale = safe_path_join(os.path.join(PKI_DIR, directory), username + suffix)
        if os.path.isfile(stale):
            os.remove(stale)

def _openvpn_kill(username):
    """Disconnect *username*'s OpenVPN session, through the management port."""
    try:
        ovpn_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ovpn_socket.settimeout(2)
        ovpn_socket.connect(("127.0.0.1", 65302))
        fd = ovpn_socket.makefile('rb')
        line = fd.readline()
        if not line.startswith('>INFO:OpenVPN'.encode()):
            ovpn_socket.close()
            LOG.debug("OpenVPN error")
        else:
            ovpn_socket.send(('kill ' + username + '\r\n').encode())
        ovpn_socket.close()
    except socket.timeout as err:
        LOG.debug("OpenVPN stats timeout (" + str(err) + ")")
    except socket.error as err:
        LOG.debug("OpenVPN stats error (" + str(err) + ")")

# --- A disabled user: its VPN and proxy access cut, not only its API login.
# What is taken away is kept under 'access_suspended' in its config entry
# (0600, as the keys it holds are everywhere else) and put back as it was
# when the user is enabled again.

def _user_disabled(udata):
    value = udata.get('disabled') if isinstance(udata, dict) else None
    return value is True or str(value).lower() in ('true', '1', 'yes')

def _user_access_cut(udata):
    """True while *udata*'s VPN and proxy access is to stay cut: disabled,
    or suspended and not yet put back. Nothing may give it back meanwhile."""
    return isinstance(udata, dict) and (_user_disabled(udata) or 'access_suspended' in udata)

def _user_proxy_names(username, udata):
    """The xray/v2ray user names of *username*: its own, its GRE tunnels'."""
    return {username} | {str(udata.get('username', username)) + gre for gre in (udata.get('gre_tunnels') or {})}

def _user_tunnel_units(userid):
    # mlvpn0, the only MLVPN instance, is the main router's (userid 0): with
    # a password, no certificate, nothing else kept it from the tunnel
    units = []
    for conf, unit in (('/etc/glorytun-tcp/tun{}', 'glorytun-tcp@tun{}'), ('/etc/glorytun-udp/tun{}', 'glorytun-udp@tun{}'),
                       ('/etc/dsvpn/dsvpn{}', 'dsvpn-server@dsvpn{}'), ('/etc/mlvpn/mlvpn{}.conf', 'mlvpn@mlvpn{}')):
        if userid is not None and os.path.isfile(conf.format(userid)):
            units.append(unit.format(userid))
    return units

def _proxy_suspend(service, names, reverse_emails=()):
    """Take the clients and accounts of *names* out of *service*'s inbounds
    ({tag: {field: [entries]}} of those taken), and its reverse tunnel's
    clients, of *reverse_emails*."""
    config = PROXY_REDIRECT_CONFIGS[service]
    if not os.path.isfile(config):
        return {}
    removed = {}
    with _omr_config_lock(exclusive=True):
        with open(config) as f:
            data = json.load(f)
        for inbound in data.get('inbounds', []):
            settings = inbound.get('settings')
            if not isinstance(settings, dict):
                continue
            for field, key in (('clients', 'email'), ('accounts', 'user')):
                entries = settings.get(field)
                if not isinstance(entries, list):
                    continue
                mine = [e for e in entries if isinstance(e, dict) and
                        (e.get(key) in reverse_emails if e.get('reverse') else e.get(key) in names)]
                if mine:
                    settings[field] = [e for e in entries if not any(e is m for m in mine)]
                    removed.setdefault(inbound.get('tag', ''), {}).setdefault(field, []).extend(mine)
        if removed:
            _atomic_write_json(config, data)
    if removed:
        _schedule_proxy_restart(service)
    return removed

def _proxy_resume(service, removed):
    config = PROXY_REDIRECT_CONFIGS[service]
    if not removed or not os.path.isfile(config):
        return
    with _omr_config_lock(exclusive=True):
        with open(config) as f:
            data = json.load(f)
        for inbound in data.get('inbounds', []):
            for field, entries in (removed.get(inbound.get('tag', '')) or {}).items():
                settings = inbound.setdefault('settings', {})
                present = settings.setdefault(field, [])
                present.extend(e for e in entries if e not in present)
        _atomic_write_json(config, data)
    _schedule_proxy_restart(service)

def _ss_suspend(udata, userid, taken=None):
    """Take the shadowsocks-libev ports of a user out of manager.json and
    ss-manager: {port: its entry}, filled in *taken* as they go."""
    taken = {} if taken is None else taken
    if not os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        return taken
    ports = {str(udata.get('shadowsocks_port'))} if udata.get('shadowsocks_port') is not None else set()
    ports |= {str(t['shadowsocks_port']) for t in (udata.get('gre_tunnels') or {}).values()
              if isinstance(t, dict) and t.get('shadowsocks_port') is not None}
    with _omr_config_lock(exclusive=True):
        try:
            with open('/etc/shadowsocks-libev/manager.json') as f:
                data = _json_loads(f.read())
        except (OSError, ValueError):
            return taken
        table = data.get('port_conf') if 'port_conf' in data else data.get('port_key')
        if not isinstance(table, dict):
            return taken
        if userid is not None and 'port_conf' in data:
            ports |= {p for p, conf in table.items() if isinstance(conf, dict) and str(conf.get('userid')) == str(userid)}
        for port in sorted(p for p in ports if p.isdigit() and p in table):
            taken[port] = table[port]
            _remove_ss_user_locked(port)
    return taken

def _ss_resume(taken, userid=None):
    if not taken or not os.path.isfile('/etc/shadowsocks-libev/manager.json'):
        return
    with _omr_config_lock(exclusive=True):
        with open('/etc/shadowsocks-libev/manager.json') as f:
            data = _json_loads(f.read())
        conf = 'port_conf' in data or 'port_key' not in data
        table = data.setdefault('port_conf' if conf else 'port_key', {})
        readd = {}
        for port, entry in taken.items():
            # The file turned to port_conf meanwhile (a port bound to an
            # IP, /add_user ips or a GRE tunnel): a port_key entry put back
            # as is was a bare key there, /config gave the router an empty
            # key and its /shadowsocks a 500
            if conf and not isinstance(entry, dict):
                entry = {'key': entry} if userid is None else {'key': entry, 'userid': userid}
            elif not conf and isinstance(entry, dict):
                entry = entry.get('key', '')
            # Given to another user meanwhile (by an older release, or by
            # hand): its key stays, this user's is not pushed over it
            if port in table and table[port] != entry:
                LOG.warning("Shadowsocks port %s is now another user's, not put back", log_safe(port))
                continue
            table[port] = entry
            readd[port] = entry
        _atomic_write_json('/etc/shadowsocks-libev/manager.json', data)
        for port, entry in readd.items():
            _ss_manager_readd(port, entry)

def _softether_password(udata):
    """The SoftEther password of a user: {'password': ...} as the API
    writes it, a bare string as the installer writes the main router's."""
    value = udata.get('softethervpn') if isinstance(udata, dict) else None
    if isinstance(value, dict):
        value = value.get('password')
    return value if isinstance(value, str) and value else None

def _ccd_disable(username, disabled):
    """The 'disable' directive of *username*'s OpenVPN ccd: OpenVPN refuses
    the client while it is there."""
    ccd = safe_path_join('/etc/openvpn/ccd', username)
    try:
        with open(ccd) as f:
            lines = [line for line in f.read().splitlines() if line.strip() != 'disable']
    except OSError:
        lines = []
    if disabled:
        lines.append('disable')
    if lines:
        _atomic_write_text(ccd, ''.join(line + '\n' for line in lines))
    elif os.path.isfile(ccd):
        os.remove(ccd)

def _suspend_user_access(username, udata):
    """Cut every access of *username* but the API's; what it takes away.
    Step by step, each recorded as it is taken: one failing lost what the
    steps before had taken (the shadowsocks key lived only in manager.json,
    the proxy uuids only in their configs), and the user could not be put
    back. Each step's record is saved to the config as soon as it is taken,
    marked partial ('_partial') until the caller saves the whole: kept
    until the end only, a failed write or a stop meanwhile lost the keys
    for good. A partial record is completed: the steps it has are not run
    again (the openvpn one would drop the certificate it kept). Failed
    steps stay in '_pending', with their recovery data, until a retry
    succeeds; their presence must not be mistaken for completion."""
    try:
        userid = int(udata.get('userid'))
    except (TypeError, ValueError):
        userid = None
    suspended = copy.deepcopy(udata.get('access_suspended') or {})
    suspended.pop('_partial', None)
    pending = set(suspended.pop('_pending', []))

    def save():
        record = dict(suspended, _partial=True)
        if pending:
            record['_pending'] = sorted(pending)
        modif_config_user(username, {'access_suspended': record})

    def step(name, action, key=None):
        key = key or name
        if key in suspended and key not in pending:
            return   # taken by a pass that stopped before the end
        pending.add(key)
        try:
            action()
        except Exception:
            LOG.exception("Suspending %s of user %s failed", name, log_safe(username))
        else:
            pending.discard(key)
        if key not in suspended and key not in pending:
            return
        try:
            save()
        except Exception:
            pending.add(key)
            LOG.exception("Saving the suspension of user %s failed", log_safe(username))

    # Its XRay reverse tunnel too: its router's bridge logs in with its
    # own client there, and its redirected ports went on reaching its LAN
    reverse = {_xray_reverse_email(_proxy_reverse_tag(username, userid))}

    def proxy(service):
        removed = _proxy_suspend(service, _user_proxy_names(username, udata),
                                 reverse if service == 'xray' else ())
        if removed:
            suspended[service] = removed
    for service in PROXY_REDIRECT_CONFIGS:
        step(service, functools.partial(proxy, service))

    def shadowsocks():
        taken = suspended.setdefault('shadowsocks', {})
        _ss_suspend(udata, userid, taken)
        if not taken:
            suspended.pop('shadowsocks')
    step('shadowsocks', shadowsocks)

    def shadowsocks_go():
        try:
            with open('/etc/shadowsocks-go/upsks.json') as f:
                upsk = json.load(f).get(username)
        except (OSError, ValueError, AttributeError):
            upsk = None
        if upsk:
            suspended.setdefault('shadowsocks_go', upsk)
            if not remove_ss_go_user(username):
                raise RuntimeError('Shadowsocks go removal failed')
    if os.path.isfile('/etc/shadowsocks-go/upsks.json'):
        step('shadowsocks-go', shadowsocks_go, 'shadowsocks_go')

    def mqvpn():
        with _omr_config_lock(exclusive=True):
            mqvpn_cfg = _mqvpn_server_cfg()
            entry = next((u for u in mqvpn_cfg.get('users', []) if isinstance(u, dict) and u.get('name') == username), None)
            if entry:
                suspended.setdefault('mqvpn', {'user': entry, 'path_policy': [e for e in mqvpn_cfg.get('path_policy', [])
                                                                     if isinstance(e, dict) and e.get('user') == username]})
        if entry or 'mqvpn' in suspended:
            if remove_mqvpn(username) is False:
                raise RuntimeError('MQVPN removal failed')
    if os.path.isfile(MQVPN_SERVER_FILE):
        step('mqvpn', mqvpn)

    def openvpn():
        _ccd_disable(username, True)
        # The UDP instance (tun1) has no ccd and no management port: only
        # the CRL, that both check, kept the user out of it.
        previous = suspended.get('openvpn')
        suspended.setdefault('openvpn', True)
        # Revoked in the index, its files kept: put back, the router's own
        # certificate is valid again. They were deleted, and the router kept
        # a revoked certificate until it fetched /config again.
        with _omr_config_lock(exclusive=True):
            serials = _pki_retire_user_certs(username)
            # again on a retry (previous): the CRL of the pass before failed
            crl = _openvpn_gen_crl() if serials or isinstance(previous, dict) else True
        if serials:
            old_serials = previous.get('serials', []) if isinstance(previous, dict) else []
            suspended['openvpn'] = {'serials': list(dict.fromkeys(old_serials + serials))}
        elif not isinstance(previous, dict):
            # No valid line in the index (revoked already, index rebuilt):
            # revoked by easyrsa and its files dropped, as before; kept,
            # they were handed out by /config, revoked, after it was put back
            crl = _openvpn_revoke(username)
        _openvpn_kill(username)
        if not crl:
            # kept pending: retried until the CRL keeps it out of tun1
            raise RuntimeError('OpenVPN CRL not regenerated')
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        step('openvpn', openvpn)

    def units():
        failed_units = []
        for unit in _user_tunnel_units(userid):
            if unit not in suspended.setdefault('units', []):
                suspended['units'].append(unit)
            # Observe the stop result before marking this step complete.
            if _stop_service(unit, disable=True, defer=False) is False:
                failed_units.append(unit)
        if failed_units:
            raise RuntimeError('Tunnel stop failed: ' + ', '.join(failed_units))
    step('tunnels', units, 'units')

    def softether():
        suspended['softether'] = True
        if not remove_softether_user(username):
            raise RuntimeError('SoftEther removal failed')
    if _softether_password(udata) and os.path.isfile('/var/lib/softether/vpn_server.config'):
        step('softether', softether)
    if pending:
        suspended['_partial'] = True
        suspended['_pending'] = sorted(pending)
    return suspended

def _resume_user_access(username, udata, suspended):
    """Put back what _suspend_user_access() took from *username*."""
    for service in PROXY_REDIRECT_CONFIGS:
        _proxy_resume(service, suspended.get(service))
    try:
        userid = int(udata.get('userid'))
    except (TypeError, ValueError):
        userid = None
    _ss_resume(suspended.get('shadowsocks'), userid)
    if suspended.get('shadowsocks_go'):
        try:
            add_ss_go_user(username, suspended['shadowsocks_go'])
        except RuntimeError as e:
            LOG.warning("%s: %s", log_safe(username), e)
    mqvpn = suspended.get('mqvpn')
    if mqvpn and os.path.isfile(MQVPN_SERVER_FILE):
        with _omr_config_lock(exclusive=True):
            mqvpn_cfg = _mqvpn_server_cfg()
            users = mqvpn_cfg.setdefault('users', [])
            if not any(isinstance(u, dict) and u.get('name') == username for u in users):
                entry = dict(mqvpn['user'])
                # Its address given to another user meanwhile (by hand):
                # one address for two clients, or a config mqvpn refuses
                if entry.get('fixed_ip') and any(isinstance(u, dict) and u.get('fixed_ip') == entry['fixed_ip'] for u in users):
                    LOG.warning("MQVPN fixed_ip %s of %s is now another user's, not put back",
                                log_safe(entry['fixed_ip']), log_safe(username))
                    entry.pop('fixed_ip')
                users.append(entry)
                saved = mqvpn.get('path_policy') or []
                if saved:
                    policy = mqvpn_cfg.setdefault('path_policy', [])
                    room = min(MQVPN_MAX_USER_PATHS, max(0, MQVPN_PATH_POLICY_MAX - len(policy)))
                    if len(saved) > room:
                        LOG.warning("MQVPN path policy full, %d of %s's entries not put back",
                                    len(saved) - room, log_safe(username))
                    policy.extend(saved[:room])
                _atomic_write_json(MQVPN_SERVER_FILE, mqvpn_cfg, indent=2)
        # Its key live; a fixed address only at mqvpn's next start (the
        # control API has no command for it)
        result = mqvpn_api({'cmd': 'add_user', 'name': username, 'key': mqvpn['user'].get('key', '')})
        if not result.get('ok'):
            LOG.warning("MQVPN control API add_user failed for %s: %s", log_safe(username), log_safe(result.get('error', result)))
        # Its routed LAN, which remove_mqvpn took with the user
        mqvpn_routed_resync(username)
    if os.path.isfile('/etc/openvpn/tun0.conf'):
        openvpn = suspended.get('openvpn')
        if isinstance(openvpn, dict):
            with _omr_config_lock(exclusive=True):
                if not _pki_restore_user_certs(username, openvpn.get('serials') or []) and \
                   not _pki_user_has_valid_cert(username):
                    # Its revoked files left, /config handed them out
                    # forever: a new one at its router's next /config.
                    # Not those of a certificate issued meanwhile (by hand)
                    LOG.warning("OpenVPN certificate of %s not put back, a new one is issued at the next /config",
                                log_safe(username))
                    _openvpn_drop_cert_files(username)
        _ccd_disable(username, False)
    for unit in suspended.get('units') or []:
        subprocess.run(["systemctl", "-q", "enable", unit], check=False)
        _restart_service(unit)
    if suspended.get('softether') and _softether_password(udata):
        try:
            add_softether_user(username, _softether_password(udata))
        except RuntimeError as e:
            LOG.warning("%s: %s", log_safe(username), e)

def _suspension_incomplete(udata):
    """True if *udata* was never suspended, or its suspension stopped
    before it was all taken (_suspend_user_access)."""
    return 'access_suspended' not in udata or bool((udata.get('access_suspended') or {}).get('_partial'))

def _suspend_disabled_users():
    """Suspend the users disabled before 'disabled' cut their access (it
    only refused the API's login): their routers kept their VPN and proxies,
    and re-disabling them changed nothing."""
    with _omr_config_lock(exclusive=True):
        users = (read_omr_config().get('users') or [{}])[0]
        wireguard = False
        for username, udata in list(users.items()):
            if username == 'admin' or not isinstance(udata, dict):
                continue
            # A prior wg sync can have failed after its desired file was
            # saved, even when every other suspension step completed.
            wireguard = wireguard or (_user_disabled(udata) and bool(udata.get('wireguard_peers') or udata.get('amneziawg_peers')))
            if _user_disabled(udata) and _suspension_incomplete(udata):
                # One user failing left every disabled user after it with
                # its access
                try:
                    suspended = _suspend_user_access(username, udata)
                    modif_config_user(username, {'access_suspended': suspended})
                except Exception:
                    LOG.exception("Suspending disabled user %s failed", log_safe(username))
                    continue
                LOG.info("Access of disabled user %s suspended: %s", log_safe(username),
                         ', '.join(sorted(suspended)) or 'API only')
        # Its peers stayed in wg0 until another user's /wireguard call
        if wireguard:
            _write_wireguard_conf(read_omr_config())

class ModifyUser(BaseModel):
    username: str = Query(..., pattern=USERNAME_PATTERN, title="Username")
    user_password: Optional[str] = Query(None, title="New password for the user")
    disabled: Optional[bool] = Query(None, title="Disable or enable the user")
    vpn: Optional[VPN] = Query(None, title="VPN for the user")
    proxy: Optional[PROXY] = Query(None, title="Proxy for the user")
    lan_group: Optional[str] = Query(None, pattern=r'^[A-Za-z0-9_.-]{0,63}$',
                                     title="Users of one group (an HA pair) may have the same LAN; empty to leave it")

@app.post('/modify_user', summary="Modify an existing user")
@_serialise_config_write   # its access cut or put back with the flag
def modify_user(*, params: ModifyUser, current_user: User = Depends(get_current_user), request: Request):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'modify_user'}
    content = read_omr_config()
    if params.username not in (content.get('users') or [{}])[0]:
        return {'result': 'error', 'reason': 'User doesnt exist', 'route': 'modify_user'}
    changes = {}
    if params.user_password is not None:
        error = _user_password_error(params.user_password)
        if error:
            return {'result': 'error', 'reason': error, 'route': 'modify_user'}
        changes['user_password'] = params.user_password
    if params.disabled is not None:
        # Its own account: every later call refused, the one re-enabling it too
        if params.disabled and params.username == current_user.username:
            return {'result': 'error', 'reason': 'Can not disable your own account', 'route': 'modify_user'}
        changes['disabled'] = "true" if params.disabled else "false"
    if params.vpn is not None:
        changes['vpn'] = params.vpn
    if params.proxy is not None:
        changes['proxy'] = params.proxy
    if params.lan_group is not None:
        changes['lan_group'] = params.lan_group
        # Left with another's same routed LAN, no longer shared
        users = dict(content['users'][0])
        users[params.username] = dict(users[params.username], lan_group=params.lan_group)
        if _mqvpn_routed_conflict(users, params.username, _mqvpn_routed_nets(users, params.username)):
            return {'result': 'conflict', 'reason': 'LAN overlaps another routed MQVPN LAN', 'route': 'modify_user'}
    if not changes:
        return {'result': 'error', 'reason': 'No changes provided', 'route': 'modify_user'}
    udata = content['users'][0][params.username]
    # 'disabled' only refused the API's login: the router's VPN and proxies
    # kept working. Its access is cut, and kept to be put back.
    resume = params.disabled is False and _user_access_cut(udata)
    # Already disabled but never suspended (before this release, or the
    # startup pass failed), or a suspension that stopped halfway: now
    if params.disabled is True and _suspension_incomplete(udata):
        changes['access_suspended'] = _suspend_user_access(params.username, udata)
        LOG.info("Access of user %s suspended: %s", log_safe(params.username),
                 ', '.join(sorted(changes['access_suspended'])) or 'API only')
    elif resume:
        _resume_user_access(params.username, udata, udata.get('access_suspended') or {})
    def persist(latest):
        entry = latest['users'][0][params.username]
        entry.update(changes)
        if resume:
            entry.pop('access_suspended', None)
    _mutate_omr_config(persist)
    # Its GRE tunnels were left alone while suspended: those of a public IP
    # it got or lost meanwhile, once it is no longer marked suspended
    if resume and (udata.get('public_ips') or udata.get('gre_tunnels') or params.username == GRE_DEFAULT_USER) \
            and read_omr_config().get('gre_tunnels', True):
        add_gre_tunnels(params.username)
    if params.disabled is not None and (udata.get('wireguard_peers') or udata.get('amneziawg_peers')):
        _write_wireguard_conf(read_omr_config())
    LOG.info("User admin (IP: " + request.client.host + ") modified user " + log_safe(params.username))
    if (changes.get('access_suspended') or {}).get('_partial'):
        return {'result': 'error', 'reason': 'User disabled but access suspension is incomplete; retry disabling the user',
                'route': 'modify_user'}
    return {'result': 'done', 'reason': 'user modified', 'route': 'modify_user'}

class ClienttoClient(BaseModel):
    enable: bool = False

@app.post('/client2client', summary="Enable client 2 client communications")
def client2client(*, params: ClienttoClient, current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'client2client'}
    # As one step: two toggles together left tun0.conf with
    # client-to-client and the flag and the nft chain without
    with _omr_config_lock(exclusive=True):
        set_global_param('client2client', params.enable)
        _sync_openvpn_client2client(params.enable)
        _nft_sync_client2client()
    return {'result': 'done'}

class SerialEnforce(BaseModel):
    enable: bool = False

@app.post('/serialenforce', summary="Enable client serial number control")
def serialenforce(*, params: SerialEnforce, current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'serialenforce'}
    set_global_param('serial_enforce', params.enable)
    return {'result': 'done'}

# Server-wide options of omr-admin-config.json, with the value each has
# while it is not set. The ones a dedicated route sets with more than the
# flag (/shorewall's bulk redirect, /dscp_classify's list) stay there.
GLOBAL_OPTIONS = {
    'mqvpn_auto_fixed_ip': False,  # fixed IPs picked for MQVPN users
    'gre_tunnels': True,           # GRE tunnels for users with public IPs
    '6in4': True,                  # the routers' 6in4 tunnels (/vpnips)
    'internet': True,              # the VPS can reach the internet (public IP lookups)
    'serial_enforce': False,       # /serialenforce
    'sipalg': False,               # /sipalg
    'client2client': False,        # /client2client
    'debug': False,                # debug logs
    'glorytun_tcp_type': 'static', # the main router's Glorytun addresses: static or dhcp
    'glorytun_udp_type': 'static',
}

class GlobalOptions(BaseModel):
    """Only the options sent are changed."""
    model_config = ConfigDict(extra='forbid', populate_by_name=True)
    mqvpn_auto_fixed_ip: Optional[bool] = None
    gre_tunnels: Optional[bool] = None
    sixin4: Optional[bool] = Field(None, alias='6in4')
    internet: Optional[bool] = None
    serial_enforce: Optional[bool] = None
    sipalg: Optional[bool] = None
    client2client: Optional[bool] = None
    debug: Optional[bool] = None
    glorytun_tcp_type: Optional[Literal['static', 'dhcp']] = None
    glorytun_udp_type: Optional[Literal['static', 'dhcp']] = None

@app.get('/global_options', summary="Server-wide options")
def global_options(current_user: User = Depends(get_current_user)):
    if current_user.permissions != "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'global_options'}
    config = read_omr_config()
    return {'result': 'done', 'route': 'global_options',
            'options': {key: config.get(key, default) for key, default in GLOBAL_OPTIONS.items()}}

@app.post('/global_options', summary="Set server-wide options")
def set_global_options(*, params: GlobalOptions, current_user: User = Depends(get_current_user)):
    if current_user.permissions != "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'global_options'}
    changes = params.model_dump(by_alias=True, exclude_none=True)
    sip_applied = True
    # The flags and what follows them as one step, as /sipalg and /client2client
    with _omr_config_lock(exclusive=True):
        try:
            _mutate_omr_config(lambda data: data.update(changes))
        except (OSError, ValueError):
            return {'result': 'error', 'reason': 'Config file not readable', 'route': 'global_options'}
        if 'sipalg' in changes:
            sip_applied = _nft_sync_sipalg(changes['sipalg'])
        if 'client2client' in changes:
            _sync_openvpn_client2client(changes['client2client'])
            _nft_sync_client2client()
    if 'debug' in changes:
        # this worker's: the others' at omr-admin's next start. Off: uvicorn's level
        LOG.setLevel(logging.DEBUG if changes['debug'] else logging.NOTSET)
    if changes.get('mqvpn_auto_fixed_ip'):
        mqvpn_auto_fixed_ips()   # the users without one, as at startup
    if not sip_applied:
        return {'result': 'error', 'reason': _SIPALG_NOT_APPLIED, 'route': 'global_options'}
    return {'result': 'done', 'reason': 'changes applied', 'route': 'global_options', 'changed': sorted(changes)}

@app.get('/list_users', summary="List all users")
def list_users(current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'list_users'}
    return (read_omr_config().get('users') or [{}])[0]

@app.get('/get-number-of-users', summary="Get the total number of users")
def get_number_of_users(current_user: User = Depends(get_current_user)):
    if not current_user.permissions == "admin":
        return {'result': 'permission', 'reason': 'Need admin user', 'route': 'get-number-of-users'}
    content = read_omr_config()
    users = max(len((content.get('users') or [{}])[0]) - 1, 0)
    return {'users': users}

# Speedtests running in this worker, per user: each holds a connection and
# the uplink for up to 100 MB, and any user could start as many as it liked.
# A router may test its WANs together.
SPEEDTEST_MAX_USER = 8
SPEEDTEST_MAX = 16
# An upload with nothing received for this long gives its slot back, and one
# is measured over this much at most
SPEEDTEST_IDLE_TIMEOUT = 30
SPEEDTEST_MAX_DURATION = 300
_speedtests_running = {}

def _speedtest_start(username):
    """Count a speedtest of *username* in, False when too many run."""
    if _speedtests_running.get(username, 0) >= SPEEDTEST_MAX_USER or \
       sum(_speedtests_running.values()) >= SPEEDTEST_MAX:
        return False
    _speedtests_running[username] = _speedtests_running.get(username, 0) + 1
    return True

def _speedtest_end(username):
    count = _speedtests_running.get(username, 0) - 1
    if count > 0:
        _speedtests_running[username] = count
    else:
        _speedtests_running.pop(username, None)

class _SpeedtestResponse(StreamingResponse):
    """A StreamingResponse that gives its speedtest slot back whatever
    happens: the generator's finally only runs once it was started, and a
    client gone before the body was streamed left the slot taken for the
    life of the worker (every speedtest of it refused once 16 leaked)."""
    def __init__(self, content, release, **kwargs):
        super().__init__(content, **kwargs)
        self._release = release

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release()

def _speedtest_busy():
    return JSONResponse(status_code=429, content={'result': 'error', 'reason': 'Too many speedtests running', 'route': 'speedtest'})

@app.get('/speedtest', summary="Test download speed from the server")
async def speedtest(request: Request, size: Optional[int] = Query(10), current_user: User = Depends(get_current_user)):
    size_bytes = min(max(size, 1), 100) * 1024 * 1024
    chunk = b'\x00' * 65536
    if not _speedtest_start(current_user.username):
        return _speedtest_busy()

    try:
        # ss and /proc, not on the event loop every other request of the worker
        # (/token included) waits on
        mptcp = await _to_thread(_mptcp_status_for_ip, request.client.host)
    except BaseException:
        _speedtest_end(current_user.username)
        raise

    released = False
    def release():
        nonlocal released
        if not released:
            released = True
            _speedtest_end(current_user.username)

    async def generate():
        try:
            remaining = size_bytes
            while remaining > 0:
                send = min(65536, remaining)
                yield chunk[:send]
                remaining -= send
        finally:
            release()

    return _SpeedtestResponse(
        generate(),
        release,
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(size_bytes),
            "Cache-Control": "no-store",
            "Content-Disposition": "attachment; filename=speedtest.bin",
            "X-MPTCP": mptcp,
        }
    )

@app.post('/speedtest', summary="Test upload speed from the server")
async def speedtestul(request: Request, current_user: User = Depends(get_current_user)):
    if not _speedtest_start(current_user.username):
        return _speedtest_busy()
    try:
        mptcp = await _to_thread(_mptcp_status_for_ip, request.client.host)
        start = time.time()
        size = 0
        # Nothing timed the body out: an upload whose WAN dropped mid-test
        # (no FIN, no RST) or that trickled kept its slot for the life of
        # the worker, and once 16 had, every router's speedtest was refused.
        stream = request.stream().__aiter__()
        deadline = time.monotonic() + SPEEDTEST_MAX_DURATION
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break   # measured over what came by then
            try:
                chunk = await asyncio.wait_for(stream.__anext__(), min(SPEEDTEST_IDLE_TIMEOUT, left))
            except StopAsyncIteration:
                break
            except asyncio.TimeoutError:
                if time.monotonic() < deadline:
                    return JSONResponse(status_code=408, content={'result': 'error', 'reason': 'Upload stalled',
                                                                  'route': 'speedtest'})
                break
            size += len(chunk)
    finally:
        _speedtest_end(current_user.username)
    elapsed = time.time() - start
    speed_mbps = round((size * 8) / (elapsed * 1_000_000), 2) if elapsed > 0 and size > 0 else 0
    return {'bytes': size, 'duration': round(elapsed, 3), 'speed_mbps': speed_mbps, 'mptcp': mptcp}

def ipv6_enabled():
    ipv6_enabled = False
    addrs = netifaces.ifaddresses('lo')
    ipv6_addr_list = addrs.get(netifaces.AF_INET6,[])
    for ip_info in ipv6_addr_list:
        addr = ip_info['addr']
        if IPAddress(addr).version == 6:
            return True
    return ipv6_enabled

# MPTCP support -----------------------------------------------------------

# Protocol number for MPTCP sockets (Linux ≥ 5.6).
IPPROTO_MPTCP = 262


def _mptcp_status_for_ip(client_ip: str) -> str:
    """Return 'active', 'inactive', or 'unknown' for *client_ip*."""
    try:
        addr = ip_address(client_ip)
        if isinstance(addr, IPv6Address):
            mapped = addr.ipv4_mapped
            if mapped is None:
                return 'unknown'
            addr = mapped
        if not isinstance(addr, IPv4Address):
            return 'unknown'
        # The cached `ss -M` of /mptcpsupport: one run every 2 s at most,
        # whatever the number of speedtests.
        return 'active' if _mptcp_peer_present(str(addr)) else 'inactive'
    except Exception:
        return 'unknown'


class MPTCPServer(uvicorn.Server):
    """uvicorn Server that tries to bind with an MPTCP socket.

    Falls back to a normal TCP socket transparently if the kernel does
    not support MPTCP (i.e. ``IPPROTO_MPTCP`` is unavailable or the
    ``bind()`` call fails).
    """

    def _make_mptcp_socket(self, host: str, port: int) -> Optional[_socket.socket]:
        af = _socket.AF_INET6 if ':' in host else _socket.AF_INET
        try:
            sock = _socket.socket(af, _socket.SOCK_STREAM, IPPROTO_MPTCP)
            sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            sock.bind((host, port))
            sock.listen(128)
            LOG.info("MPTCP server socket bound on %s:%d", host, port)
            return sock
        except OSError as exc:
            LOG.info("MPTCP socket unavailable (%s) – falling back to TCP", exc)
            return None

    async def serve(self, sockets=None):
        if sockets is None:
            # main() always passes the configured host; mirror uvicorn's own
            # loopback default rather than silently exposing the API
            host = self.config.host or '127.0.0.1'
            port = self.config.port
            sock = self._make_mptcp_socket(host, port)
            if sock is not None:
                sockets = [sock]
        await super().serve(sockets=sockets)


def _startup_sync():
    """Rebuild the dynamic nft chains (user_accept/user_dnat/gre_snat/
    client2client/dscp_mark/ct_helpers) from persisted state -- as
    add_gre_tunnels() below (nft itself has no persistence of rule content
    across a ruleset reload/reboot, only omr-admin-config.json does).
    The first step of _lifespan, once per uvicorn worker. It ran at import:
    uvicorn's workers are spawned, and the main process, then each worker
    twice (as __mp_main__ and as omradmin) ran it, 5 times with 2 workers,
    under the exclusive lock and calling ss-go, SoftEther and MQVPN. A
    failure here must not stop omr-admin from starting: the API is how the
    state that broke it gets fixed."""
    # Before it: dropping a router address another router has changes the DNATs.
    try:
        _check_6in4_confs()
    except Exception:
        LOG.exception("6in4 tunnel check at startup failed")
    # The xray and v2ray users were pushed through these files, world readable,
    # with every key of the inbound in them; nothing writes them anymore
    # (_xray_api, _v2ray_api_adi)
    for stale in ('/etc/xray/newconfig.json', '/etc/v2ray/newconfig.json'):
        try:
            os.remove(stale)
        except OSError:
            pass
    # Before the GRE tunnels: they leave a suspended user's alone
    try:
        _suspend_disabled_users()
    except Exception:
        LOG.exception("Suspending the disabled users at startup failed")
    # On unless set to false (the installer's GRETUNNELS=no), as
    # omr-service reads it: once only "true" counted, and the default config,
    # without the key, no longer got its tunnels updated.
    # Under the lock, as every worker runs this: one after the other, the next
    # finds the tunnels, their uuids and the rules the one before made, instead
    # of giving each user a uuid per worker.
    if omr_config_data.get('gre_tunnels', True):
        try:
            LOG.debug("Add GRE tunnels")
            with _omr_config_lock(exclusive=True):
                add_gre_tunnels()
        except Exception:
            LOG.exception("GRE tunnels setup at startup failed")
    try:
        _nft_resync_all()
    except Exception:
        LOG.exception("firewall resync at startup failed")

def log_startup_environment():
    """One journal line per service start identifying what we run on.

    The kernel decides whether the features this API drives exist at all:
    MPTCP itself, the BPF schedulers (a kernel without MPTCP BPF struct_ops
    support skips every shipped one -- see load_mptcp_bpf_schedulers()) and
    the nftables objects the firewall engine expects, so having its version
    in the journal makes a report self-contained. Called from main(), i.e.
    in the parent process only, so it stays a single line however many
    uvicorn workers follow.
    """
    uname = platform.uname()
    LOG.info("OMR-Admin starting on kernel %s %s (OpenMPTCProuter VPS %s)",
             uname.release, uname.machine, get_omr_version() or 'unknown')

API_TLS_CIPHERS = 'ECDHE+AESGCM:ECDHE+CHACHA20'

def main(omrport: int, omrhost: str, workers: int):
    LOG.debug("Main OMR-Admin launch")
    log_startup_environment()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    ssl_opts = dict(
        ssl_certfile='/etc/openmptcprouter-vps-admin/cert.pem',
        ssl_keyfile='/etc/openmptcprouter-vps-admin/key.pem',
        # TLS 1.2 and 1.3: 5 was PROTOCOL_TLSv1_2, TLS 1.2 alone. With
        # uvicorn's default ciphers ("TLSv1") that was CBC with SHA1 only,
        # ECDHE-RSA-AES256-SHA. TLS 1.3 has its own suites, these are 1.2's:
        # AEAD only, which also keeps TLS 1.0/1.1 out where Python (< 3.10)
        # doesn't. The router's curl (OpenSSL, mbedTLS, wolfSSL) has them.
        # TLS 1.2 stays: before v0.60 the router's curl was built on mbedTLS
        # 2, without TLS 1.3, and would no longer reach the API at all.
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        ssl_ciphers=API_TLS_CIPHERS,
        # No proxy sits in front of the API: uvicorn's default trusts the
        # X-Forwarded-For of a connection from 127.0.0.1, which a router can
        # open through the VPS's own proxies, and the client address it sets
        # is what log_auth_failure() hands fail2ban to ban.
        proxy_headers=False,
    )
    if workers <= 1:
        # Single-worker: use MPTCPServer so the listening socket is MPTCP-aware.
        config = uvicorn.Config(
            app,
            host=omrhost, port=omrport, log_level='info',
            loop="asyncio", **ssl_opts
        )
        server = MPTCPServer(config=config)
        loop.run_until_complete(server.serve())
    else:
        # Multi-worker: uvicorn spawns subprocesses; each worker creates its
        # own socket.  Pass factory=None and let each worker try MPTCP via
        # the regular uvicorn.run path (socket override is not supported for
        # multi-process mode, so we fall back to standard TCP here).
        uvicorn.run(
            "omradmin:app",
            host=omrhost, port=omrport, log_level='info',
            workers=workers, loop="asyncio", **ssl_opts
        )

if __name__ == '__main__':
    import sys
    # When compiled with Cython, multiprocessing re-executes the binary with
    # "-c <code>" to spawn worker/resource-tracker processes. Intercept that
    # here before argparse sees it.
    if len(sys.argv) >= 2 and sys.argv[1] == '-c':
        code = sys.argv[2]
        # Shift away '-c <code>' so remaining args (e.g. '--multiprocessing-fork')
        # are at the positions multiprocessing internals expect.
        sys.argv = [sys.argv[0]] + sys.argv[3:]
        exec(code)
        sys.exit(0)
    # omr_config_data: read at import by load_startup_config, which takes a
    # trailing comma and recovers a broken file from its backups. A plain
    # json.load here crash-looped the service on what it had just accepted.
    omrport = 65500
    if 'port' in omr_config_data:
        omrport = omr_config_data["port"]
    if ipv6_enabled():
        omrhost = '::'
    else:
        omrhost = '0.0.0.0'
    if 'host' in omr_config_data:
        omrhost = omr_config_data["host"]
    workers = 2
    if 'workers' in omr_config_data:
        workers = omr_config_data["workers"]
    parser = argparse.ArgumentParser(description="OpenMPTCProuter Server API")
    parser.add_argument("--port", type=int, help="Listening port", default=omrport)
    parser.add_argument("--host", type=str, help="Listening host", default=omrhost)
    parser.add_argument("--workers", type=int, help="Workers", default=workers)
    args = parser.parse_args()
    main(args.port, args.host, args.workers)
    #uvicorn.run("__main__:app", host=omrhost, port=omrport, log_level='error', ssl_certfile='/etc/openmptcprouter-vps-admin/cert.pem', ssl_keyfile='/etc/openmptcprouter-vps-admin/key.pem', ssl_version=5, workers=6)
