# Copyright (C) 2026 Ycarus (Yannick Chabanois) <ycarus@zugaina.org> for OpenMPTCProuter
# SPDX-License-Identifier: AGPL-3.0
#
# Optional module: router metrics endpoints + PyTorch decision engine.
# The router posts one interface payload per call (via omr-tracker post-tracking hooks).
# Loaded by omradmin.py when present; safe to remove to disable the feature entirely.
#
# Storage backends
# ----------------
# JSON (default): /etc/openmptcprouter-vps-admin/omr-metrics.json
# InfluxDB 3.x:   enabled by adding an "influxdb" block to omr-admin-config.json:
#
#   "influxdb": {
#     "url":    "http://localhost:8181",
#     "token":  "<your-token>",
#     "org":    "omr",          (ignored by v3, kept for config compatibility)
#     "bucket": "omr_metrics"   (optional, default: "omr_metrics")
#   }
#
# Requires:  pip install influxdb3-python
# Falls back silently to JSON if the package is absent or the server is unreachable.
#
# Metrics endpoints
# -----------------
# GET  /metrics                  — latest snapshot for the current user's WAN interfaces
# POST /metrics                  — store one interface payload (called by omr-tracker)
#                                  interface names match ^[A-Za-z0-9_.@:-]{1,32}$, at most
#                                  32 interfaces per user; a timestamp more than 300 s
#                                  off the server clock is replaced by the receive time
# GET  /metrics/all              — all users' snapshots (admin only)
# GET  /metrics/prometheus       — all users' metrics in Prometheus text format (admin only)
# GET  /metrics/history          — time-series history (InfluxDB only)
#                                  ?interface=wwan0 &since=1h &limit=500
# GET  /metrics/report           — availability report per interface (InfluxDB only)
#                                  ?interface=wwan0 &since=7d (default 7d, max 30d)
#                                  availability_pct, outages (count, total_s,
#                                  longest_s, mean_s, mtbf_s, recent list) and
#                                  avg/p50/p95/max of latency, loss and jitter
#                                  over the samples where the link was up
#
# Decision engine
# ---------------
# GET  /metrics/decision         — model-assigned nexthop weight per WAN interface
#   ?explain=true                  include per-interface feature breakdown
#   ?predict=true &horizon=300     replace current metrics with forward extrapolations
#                                  before scoring (horizon in seconds, default 300)
#   ?preemptive=true (default)     fetch history to penalise interfaces whose congestion
#                                  is rising even when current reading is still low;
#                                  no-op with JSON backend (history unavailable)
#   ?dscp=true                     also score every interface against a table of
#                                  standard DSCP traffic classes (voice, video,
#                                  bulk, …) — adds "dscp_classes" (per-class weights
#                                  + best_interface + ranking) and "dscp_by_interface"
#                                  (interface → DSCP classes it is best suited for)
#                                  to the response. Each class blends its own
#                                  hand-tuned feature weights with the trained
#                                  model's/heuristic's global score, and forecasts
#                                  metrics at a class-specific horizon (short for
#                                  real-time classes like voice, long for bulk)
#                                  when history is available. See _DSCP_CLASSES.
# POST /metrics/decision/train   — submit quality feedback to fine-tune the model
# POST /metrics/decision/reset   — reset model to heuristic initialisation (admin only)
#
# Requires: pip install torch
# Falls back to a hand-crafted heuristic scorer when PyTorch is not installed.
# The heuristic also benefits from preemptive congestion prediction when InfluxDB
# history is available.
#
# Online auto-learning (closed-loop, no human feedback)
# -----------------------------------------------------
# A background task periodically labels each user's WAN interfaces from the
# *observed* quality over the last window (contextual-bandit style: the reward
# is built from load-independent signals — loss, BBR min_rtt, jitter,
# availability — so that traffic steered by the model does not fake its own
# reward) and runs one fine-tuning step on the scorer.  A watchdog resets the
# model to its heuristic initialisation after repeated divergent losses.
#
# Enabled by default (requires PyTorch AND the InfluxDB backend — silently
# idle otherwise).  Runtime control:
#
# GET  /metrics/decision/auto    — auto-learning status (admin only)
# POST /metrics/decision/auto    — enable/disable: {"enabled": true|false}
#                                  (admin only; persisted to the config file)
#
# Tuning via the "auto_learning" block of omr-admin-config.json:
#
#   "auto_learning": {
#     "enabled": true,
#     "interval": 300,           seconds between training rounds
#     "learning_rate": 0.0001,   per-round Adam learning rate
#     "window": 900,             history window used to compute rewards (s)
#     "min_points": 5,           samples required per interface to participate
#     "sharpen": 4.0,            reward^sharpen contrast on the target weights
#     "exploration": 0.0,        probability a /metrics/decision reply is perturbed
#     "exploration_scale": 0.15  log-normal sigma of the perturbation
#   }
#
# Config changes are picked up within ~60 s without restarting the service.
# Round counters are reported by GET /metrics/engine (auto_* keys).
#
# Predictive quality handling
# ----------------------------
# GET  /metrics/quality/forecast
#   ?horizon=300  prediction horizon in seconds (30–3600, default 300 = 5 min)
#   ?since=1h     history window used for regression (default 1 h)
#   ?limit=100    maximum history points fetched per interface
#
# Returns one entry per WAN interface with three sub-objects (congestion, loss, jitter)
# each with a uniform set of keys:
#   current / current_level     — latest measured value and severity level
#   predicted / predicted_level — extrapolated value at +horizon seconds
#   trend                       — "rising" | "stable" | "falling"
#   slope_per_min               — change per minute in native units
#   eta_severe_s / eta_high_s / eta_moderate_s — seconds to reach that severity (null if never)
#   confidence                  — "high" | "medium" | "low" | "none"
#
# Loss levels:   none (<0.1%) | low (0.1–1%) | moderate (1–5%) | high (5–15%) | severe (15%+)
# Jitter levels: none (<5 ms) | low (5–10 ms) | moderate (10–30 ms) | high (30–60 ms) | severe (60 ms+)
#
# Engine diagnostics
# ------------------
# GET  /metrics/engine           — inference/training stats + storage info (admin only)

import asyncio
import calendar
import contextlib
import fcntl
import json
import math
import os
import logging
import random
import re
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from typing import Annotated, Optional, Dict

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse

LOG = logging.getLogger('uvicorn.error')

try:
    import torch
    import torch.nn as nn
    # The tensors here are tiny (a few hundred values): spreading each op over
    # every core costs more than it computes, and the workers fight for them
    torch.set_num_threads(1)
    _TORCH_AVAILABLE = True
except ImportError:
    _TORCH_AVAILABLE = False
except Exception as _torch_exc:  # pylint: disable=broad-except
    # A broken install raises OSError (a missing .so), RuntimeError...: the
    # import of this module, and with it omr-admin's, failed on it.
    LOG.warning("omr_metrics: PyTorch unusable (%s), decision engine disabled", _torch_exc)
    _TORCH_AVAILABLE = False

METRICS_DIR = '/etc/openmptcprouter-vps-admin/omr-metrics'
# The JSON backend's former single file, every router in it: removed at start
METRICS_FILE = '/etc/openmptcprouter-vps-admin/omr-metrics.json'
OMR_CONFIG_FILE = '/etc/openmptcprouter-vps-admin/omr-admin-config.json'
OMR_CONFIG_LOCK_FILE = os.path.join(os.path.dirname(OMR_CONFIG_FILE), '.omr-admin-config.lock')
DECISION_MODEL_FILE = '/etc/openmptcprouter-vps-admin/omr-decision-model.pt'
_config_thread_lock = threading.RLock()


def _parse_admin_config(f) -> dict:
    """omr-admin-config.json as omr-admin reads it, a trailing comma
    included: json.load refused it, and the metrics lost their settings.
    Only on a parse error: always, it also rewrote strings holding ",}"."""
    content = f.read()
    try:
        return json.loads(content)
    except ValueError:
        return json.loads(re.sub(r",\s*}", "}", content))


@contextlib.contextmanager
def _config_write_lock():
    """Use the same cross-process lock as omradmin's config mutations."""
    with _config_thread_lock:
        lock_file = None
        lock_acquired = False
        try:
            lock_file = open(OMR_CONFIG_LOCK_FILE, 'a+')
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                lock_acquired = True
            except (OSError, ValueError, AttributeError):
                pass  # locking unsupported here, carry on unlocked
            yield
        finally:
            if lock_file is not None:
                try:
                    if lock_acquired:
                        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                finally:
                    lock_file.close()

# ---------------------------------------------------------------------------
# Engine runtime stats (thread-safe counters, reset only on process restart)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# EMA weight smoothing (prevents rapid oscillation between similar WANs)
# ---------------------------------------------------------------------------

# Blend fraction for the new observation: 0.3 = 30 % new, 70 % previous.
# At 30-second polling intervals this gives ~60-90 s for a sustained quality
# change to fully propagate, while a hard offline event still fires immediately
# (the offline mask sets score to −∞, bypassing EMA for that interface).
EMA_ALPHA: float = 0.3

_weight_ema: dict = {}   # {username: {interface: float}}
_ema_lock = threading.Lock()
# Shared by the uvicorn workers: with a state of its own in each, a router's
# polls, answered by one worker then the other, got the weights of two
# different averages, alternating. Under /run: nothing to keep past a reboot.
EMA_STATE_FILE = '/run/omr-admin-weight-ema.json'


# The auto-learning counters of the leader (the only worker training), for
# /metrics/engine answered by another worker: it showed no round at all.
AUTO_STATE_FILE = '/run/omr-admin-auto-learning.json'
_AUTO_STATE_KEYS = ("auto_rounds", "auto_train_count", "auto_skipped",
                    "last_auto_round_at", "last_auto_loss", "auto_resets")


def _read_ema_state() -> Optional[dict]:
    """The EMAs every worker shares, {} without the file, None if unreadable."""
    try:
        with open(EMA_STATE_FILE) as f:
            text = f.read()
        state = json.loads(text) if text.strip() else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        LOG.debug("omr_metrics: EMA state %s not read (%s)", EMA_STATE_FILE, exc)
        return None
    return state if isinstance(state, dict) else {}


def _write_ema_state(state: dict) -> None:
    tmp = EMA_STATE_FILE + '.tmp'
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as f:
            json.dump(state, f)
        os.replace(tmp, EMA_STATE_FILE)
    except OSError as exc:
        LOG.debug("omr_metrics: EMA state %s not written (%s)", EMA_STATE_FILE, exc)


def _apply_ema(username: str, probs: dict, save: bool = True) -> dict:
    """Blend float probabilities *probs* {iface: [0,1]} with the per-user EMA history.

    Operates on raw probabilities before integer conversion so that rounding
    noise does not accumulate across iterations.  Returns a dict of floats.
    First call initialises the EMA at the current probabilities (no cold-start
    jump).  Interfaces that disappear are evicted automatically.
    With *save* false the blend is returned but not kept.
    """
    if not probs:
        return probs
    with _ema_lock, _file_lock(EMA_STATE_FILE + '.lock'):
        state = _read_ema_state()
        if state is not None:
            _weight_ema[username] = state.get(username) or {}
        prev = _weight_ema.get(username, {})
        if not isinstance(prev, dict):
            prev = {}
        new_ema: dict = {}
        for iface, p_new in probs.items():
            p_new = float(p_new)
            # A zero probability is the hard-offline mask produced by both
            # scorers. Carrying its previous EMA forward would keep routing a
            # substantial share of traffic to an interface after it goes down.
            if p_new <= 0.0:
                new_ema[iface] = 0.0
                continue
            p_prev = prev.get(iface, p_new)   # no prior → start at current
            new_ema[iface] = EMA_ALPHA * p_new + (1.0 - EMA_ALPHA) * p_prev

        # Interface additions/removals and hard-offline zeroing can change the
        # sum even though both input distributions were normalised.
        total = sum(new_ema.values())
        if total > 0.0:
            new_ema = {iface: value / total for iface, value in new_ema.items()}
        if not save:
            return new_ema
        _weight_ema[username] = new_ema
        if state is not None:
            state[username] = new_ema
            _write_ema_state(state)
    return new_ema


_stats_lock = threading.Lock()
_engine_stats: dict = {
    # torch inference (full model)
    "inference_count": 0,
    "inference_total_ms": 0.0,
    "last_inference_ms": None,
    # heuristic fallback (no torch)
    "heuristic_count": 0,
    "heuristic_total_ms": 0.0,
    "last_heuristic_ms": None,
    # training
    "training_count": 0,
    "training_total_ms": 0.0,
    "last_training_ms": None,
    "last_training_loss": None,
    "cumulative_loss": 0.0,
    # model lifecycle
    "model_resets": 0,
    "model_loaded_at": None,   # Unix timestamp of last load/init
    # online auto-learning
    "auto_rounds": 0,           # completed background training rounds
    "auto_train_count": 0,      # individual auto training steps (per user)
    "auto_skipped": 0,          # users skipped (not enough interfaces/history)
    "last_auto_round_at": None,
    "last_auto_loss": None,
    "auto_resets": 0,           # watchdog-triggered model resets
    "exploration_count": 0,     # decisions perturbed for exploration
}


def _stats_update(**kw):
    with _stats_lock:
        for k, v in kw.items():
            _engine_stats[k] = v


def _stats_inc(count_key: str, ms_key: str, elapsed_ms: float):
    with _stats_lock:
        _engine_stats[count_key] += 1
        _engine_stats[ms_key] += elapsed_ms


# ---------------------------------------------------------------------------
# Pydantic models — mirror the JSON produced by 040-metrics on the router
# ---------------------------------------------------------------------------

# Interface and device names become dict keys, InfluxDB tags and Prometheus
# labels: keep them to what OpenWrt uses (wan1, 4g_modem, eth0.2, wwan0,
# pppoe-wan, ...) so a router cannot store arbitrary or huge identifiers.
_NAME_PATTERN = r'^[A-Za-z0-9_.@:-]{1,32}$'
_Name = Annotated[str, Field(pattern=_NAME_PATTERN)]
# Same alphabet for the device/status tags, which routers may send empty.
_Tag = Annotated[str, Field(pattern=r'^[A-Za-z0-9_.@:-]{0,32}$')]
_Text = Annotated[str, Field(max_length=256)]
# Every integer is stored in InfluxDB and converted to float: refuse values
# no int64 counter can hold (10**400 would overflow float() later on).
_Int64 = Annotated[int, Field(ge=-(2 ** 63), le=2 ** 63 - 1)]
# Floats in the ranges they have: 1e308 overflowed the scoring (a 500), and
# a negative latency or loss made the worst WAN the best.
_Ms = Annotated[float, Field(ge=0, le=3_600_000)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Db = Annotated[float, Field(ge=-1000, le=1000)]      # dBm, dB


class _Payload(BaseModel):
    # NaN/Infinity are not JSON numbers and would poison scores and averages.
    model_config = ConfigDict(allow_inf_nan=False)


class SignalMetrics(_Payload):
    quality: Optional[_Percent] = None
    operator: Optional[_Text] = None
    state: Optional[_Text] = None
    type: Optional[_Text] = None      # 'wifi' | 'modemmanager' | 'qmi'
    rssi: Optional[_Db] = None
    rsrp: Optional[_Db] = None
    rsrq: Optional[_Db] = None
    sinr: Optional[_Db] = None


class WifiMetrics(_Payload):
    ssid: Optional[_Text] = None
    bssid: Optional[_Text] = None
    mode: Optional[_Text] = None
    channel: Optional[_Int64] = None
    signal: Optional[_Int64] = None    # dBm
    noise: Optional[_Int64] = None     # dBm
    bitrate: Optional[_Text] = None
    quality: Optional[_Int64] = None
    quality_max: Optional[_Int64] = None


class TCMetrics(_Payload):
    qdisc: Optional[_Text] = None
    sent_bytes: Optional[_Int64] = None
    sent_pkts: Optional[_Int64] = None
    dropped: Optional[_Int64] = None
    overlimits: Optional[_Int64] = None
    requeues: Optional[_Int64] = None
    backlog_bytes: Optional[_Int64] = None
    backlog_pkts: Optional[_Int64] = None
    ecn_mark: Optional[_Int64] = None
    drop_overlimit: Optional[_Int64] = None
    flows: Optional[_Int64] = None
    throttled: Optional[_Int64] = None
    flows_plimit: Optional[_Int64] = None
    new_flow_count: Optional[_Int64] = None


class BBRMetrics(_Payload):
    bw: Optional[_Int64] = None             # bytes/s
    pacing_rate: Optional[_Int64] = None    # bytes/s
    delivery_rate: Optional[_Int64] = None  # bytes/s
    cwnd: Optional[_Int64] = None           # packets
    min_rtt: Optional[_Ms] = None           # ms
    retrans: Optional[_Int64] = None


class CongestionMetrics(_Payload):
    score: Optional[_Int64] = None          # 0-100
    level: Optional[_Text] = None           # none | low | moderate | high | severe


class BandwidthMetrics(_Payload):
    rx_bytes: Optional[_Int64] = None
    tx_bytes: Optional[_Int64] = None
    rx_bps: Optional[_Int64] = None         # bytes/s
    tx_bps: Optional[_Int64] = None         # bytes/s


class InterfaceMetrics(_Payload):
    """Mirrors the JSON written by 040-metrics for one WAN interface."""
    interface: _Name
    device: Optional[_Tag] = None
    status: Optional[_Tag] = None
    status_msg: Optional[Annotated[str, Field(max_length=1024)]] = None
    device_ip: Optional[_Text] = None
    device_ip6: Optional[_Text] = None
    gateway: Optional[_Text] = None
    gateway6: Optional[_Text] = None
    weight: Optional[_Int64] = 100        # nexthop weight (1-255, default 100)
    cost: Optional[_Int64] = None         # interface routing cost (lower = preferred)
    asn: Optional[_Text] = None           # ASN of the WAN (e.g. "AS1234")
    latency: Optional[_Ms] = None        # ms
    rtt_min: Optional[_Ms] = None        # ms
    rtt_max: Optional[_Ms] = None        # ms
    loss: Optional[_Percent] = None      # percent
    jitter: Optional[_Ms] = None         # ms
    signal: Optional[SignalMetrics] = None
    wifi: Optional[WifiMetrics] = None
    tc: Optional[TCMetrics] = None
    bbr: Optional[BBRMetrics] = None
    congestion: Optional[CongestionMetrics] = None
    bandwidth: Optional[BandwidthMetrics] = None
    timestamp: Optional[_Int64] = None    # Unix epoch


class DecisionFeedback(_Payload):
    """Feedback used to fine-tune the interface scorer."""
    best_interface: Optional[str] = None   # shorthand: 1.0 for this iface, 0.0 rest
    weights: Optional[Dict[str, Annotated[float, Field(le=1e6)]]] = None  # free-form {iface: weight}, >= 0 checked below
    learning_rate: Annotated[float, Field(gt=0, le=1)] = 0.01


class AutoLearningToggle(BaseModel):
    """Enable or disable the background online auto-learning loop."""
    enabled: bool


# ---------------------------------------------------------------------------
# Storage backends
# ---------------------------------------------------------------------------

@contextlib.contextmanager
def _file_lock(path: str):
    """Exclusive flock on *path* (created 0600), shared by every worker process."""
    fd = None
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError as exc:
        LOG.debug("omr_metrics: cannot lock %s (%s), carrying on unlocked", path, exc)
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)  # closing the descriptor releases the flock


# Removed users: {username: epoch seconds}, rows older than it are not theirs.
# InfluxDB 3 Core cannot delete rows (no SQL DELETE, no delete API, only a
# whole table or database), so the history of a removed user stays until the
# retention drops it, and recreating the name handed the new tenant the old
# one's WAN IPs, BSSIDs and operators. Every InfluxDB read filters on this
# cutoff instead. Kept under /etc, unlike the EMAs: the history outlives a reboot.
PURGED_USERS_FILE = '/etc/openmptcprouter-vps-admin/omr-metrics-purged.json'
_purged_cache: dict = {"key": None, "data": {}}
_purged_cache_lock = threading.Lock()
_purged_write_lock = threading.Lock()


def _purged_users() -> dict:
    """The cutoffs every worker shares, re-read when the file changed."""
    try:
        st = os.stat(PURGED_USERS_FILE)
    except OSError:
        return {}
    key = (st.st_ino, st.st_mtime_ns, st.st_size)
    with _purged_cache_lock:
        if _purged_cache["key"] == key:
            return _purged_cache["data"]
    try:
        with open(PURGED_USERS_FILE) as f:
            raw = json.load(f)
    except (OSError, ValueError) as exc:
        # Written atomically, so not expected: the cutoffs known so far
        # beat none, which would show the removed users' rows again.
        LOG.warning("omr_metrics: %s not read (%s)", PURGED_USERS_FILE, exc)
        with _purged_cache_lock:
            return _purged_cache["data"]
    data = {u: float(c) for u, c in raw.items()
            if isinstance(u, str) and isinstance(c, (int, float))} if isinstance(raw, dict) else {}
    with _purged_cache_lock:
        _purged_cache["key"] = key
        _purged_cache["data"] = data
    return data


def _purged_cutoff(username: Optional[str]) -> Optional[float]:
    return _purged_users().get(username) if username else None


def _record_purge(username: str) -> None:
    with _purged_write_lock, _file_lock(PURGED_USERS_FILE + '.lock'):
        now = time.time()
        # No read looks further back than SINCE_MAX_SECONDS: past it, a
        # cutoff filters nothing and is dropped, the file stays small.
        keep_after = now - SINCE_MAX_SECONDS - 86400
        data = {u: c for u, c in _purged_users().items() if c >= keep_after}
        # Plus the clock skew a router's timestamp is trusted with: the
        # removed router's last polls may be stamped up to that far ahead.
        # A tenant recreated within it misses its first minutes, not worse.
        data[username] = max(data.get(username, 0.0), now + _MAX_CLOCK_SKEW_S)
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(prefix=os.path.basename(PURGED_USERS_FILE) + '.',
                                       suffix='.tmp',
                                       dir=os.path.dirname(PURGED_USERS_FILE) or '.')
            with os.fdopen(fd, 'w') as f:
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, PURGED_USERS_FILE)
            tmp = None
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)


class JSONBackend:
    """Stores the latest interface metrics of each user in its own JSON file,
    METRICS_DIR/<user>.json. With one file for every router, each POST read,
    rewrote and fsynced all of them, one at a time across the workers, and
    each decision poll parsed them all."""

    # The thread lock covers the threads of one worker, the flock on the
    # user's <file>.lock the other uvicorn workers doing the same
    # read-modify-write.
    _lock = threading.Lock()

    @staticmethod
    def _path(username: str) -> str:
        return os.path.join(METRICS_DIR, urllib.parse.quote(username, safe='') + '.json')

    @staticmethod
    def _load(path: str) -> dict:
        """Return the stored data, {} only when the file does not exist yet.

        Raises ValueError when the content is corrupt and OSError when it
        cannot be read, so a writer can tell them apart from "no data".
        """
        if not os.path.isfile(path):
            return {}
        with open(path) as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("top-level JSON value is not an object")
        return data

    def read_all(self) -> dict:
        try:
            names = os.listdir(METRICS_DIR)
        except OSError:
            return {}
        data = {}
        for name in names:
            if name.endswith('.json'):
                user = urllib.parse.unquote(name[:-len('.json')])
                ifaces = self.read_user(user)
                if ifaces:
                    data[user] = ifaces
        return data

    def interfaces(self, username: str) -> list:
        """Interfaces of *username* seen in the last day, as InfluxDB's."""
        return list(self.read_user(username))

    def read_user(self, username: str) -> dict:
        try:
            data = self._load(self._path(username))
        except Exception as exc:
            LOG.debug("omr_metrics JSON: read error: %s", exc)
            return {}
        # A router that stopped posting rewrites its file no more
        self._evict_stale(data)
        return data

    def read_history(self, username: str, interface: Optional[str],
                     since_seconds: int, limit: int):
        return [] if interface is not None else {}  # JSON backend: latest snapshot only

    def read_report(self, username: str, interface: Optional[str],
                    since_seconds: int) -> dict:
        return {}  # JSON backend: no history to report on

    def user_stats(self, username: str) -> dict:
        """Return entry count and first/last seen timestamps for a user.

        JSON backend stores only the latest snapshot per interface, so
        entry_count equals the number of known interfaces.
        """
        user_data = self.read_user(username)
        if not user_data:
            return {"entry_count": 0, "first_seen": None, "last_seen": None, "interfaces": []}
        timestamps = [
            p["timestamp"] for p in user_data.values()
            if isinstance(p, dict) and p.get("timestamp") is not None
        ]
        return {
            "entry_count": len(user_data),
            "first_seen": min(timestamps) if timestamps else None,
            "last_seen":  max(timestamps) if timestamps else None,
            "interfaces": sorted(user_data.keys()),
        }

    # The latest snapshot only, of the last day as InfluxDB's (its
    # _LATEST_WINDOW): an interface a router no longer has was kept for good,
    # and 32 interfaces seen once filled a user's allowance
    # (MAX_INTERFACES_PER_USER) for good.
    _MAX_AGE_S = 86400

    def _evict_stale(self, ifaces: dict, keep=None) -> None:
        cutoff = time.time() - self._MAX_AGE_S
        for iface in list(ifaces):
            if iface == keep:
                continue
            ts = ifaces[iface].get("timestamp") if isinstance(ifaces[iface], dict) else None
            if not isinstance(ts, (int, float)) or ts < cutoff:
                del ifaces[iface]

    def write_interface(self, username: str, payload: dict):
        path = self._path(username)
        try:
            os.makedirs(METRICS_DIR, mode=0o700, exist_ok=True)
        except OSError as exc:
            LOG.error("omr_metrics JSON: cannot create %s (%s), write refused", METRICS_DIR, exc)
            return False
        with self._lock, _file_lock(path + '.lock'):
            try:
                data = self._load(path)
            except ValueError as exc:
                # Rewriting would lose what it held: set the corrupt file
                # aside for recovery and start a new one.
                aside = '{}.corrupt.{}'.format(path, int(time.time()))
                try:
                    os.replace(path, aside)
                except OSError as move_exc:
                    LOG.error("omr_metrics JSON: %s is corrupt (%s) and cannot be moved "
                              "aside (%s), write refused", path, exc, move_exc)
                    return False
                LOG.error("omr_metrics JSON: %s was corrupt (%s), kept as %s",
                          path, exc, aside)
                data = {}
            except OSError as exc:
                LOG.error("omr_metrics JSON: cannot read %s (%s), write refused",
                          path, exc)
                return False
            data[payload["interface"]] = payload
            self._evict_stale(data, keep=payload["interface"])
            return self._save(path, data)

    @staticmethod
    def _save(path: str, data: dict) -> bool:
        """Replace *path* with *data*, under the caller's locks."""
        tmp = None
        try:
            # Unique 0600 temp file: the data holds the router's WAN
            # addresses, and a fixed name would be shared by the workers.
            fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + '.',
                                       suffix='.tmp', dir=os.path.dirname(path))
            with os.fdopen(fd, 'w') as f:
                json.dump(data, f, indent=4)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            tmp = None
            return True
        except Exception as exc:
            LOG.error("omr_metrics JSON: write error: %s", exc)
            return False
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def purge_user(self, username: str) -> None:
        """Drop *username*'s snapshot (see purge_user)."""
        path = self._path(username)
        with self._lock, _file_lock(path + '.lock'):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                LOG.error("omr_metrics JSON: cannot remove %s (%s), %s not purged",
                          path, exc, username)


_influx_warned = {"ts": 0.0}


def _influx_warn(msg: str, *args) -> None:
    """A failed InfluxDB query or write: a warning, once a minute at most
    (it fails at every poll while InfluxDB is down), debug otherwise. At
    debug only, a down InfluxDB went unnoticed; at error, it flooded."""
    now = time.time()
    if now - _influx_warned["ts"] >= 60:
        _influx_warned["ts"] = now
        LOG.warning(msg, *args)
    else:
        LOG.debug(msg, *args)


class InfluxBackend:
    """Stores metrics in InfluxDB 3.x.

    Each interface write creates one InfluxDB point with:
      - tags:   username, interface, device, status
      - fields: individual numeric metrics (latency, loss, …) for time-series
                queries, plus a 'json_payload' string field for full retrieval.

    Reads fetch the latest json_payload per interface via a SQL query.
    """

    _MEASUREMENT = "interface_metrics"

    def __init__(self, url: str, token: str, org: str, bucket: str,
                 retention_days: int = 60):
        from influxdb_client_3 import InfluxDBClient3  # noqa: PLC0415
        # org is not used in InfluxDB 3; bucket becomes the database name
        # Timeouts of our own: the client's defaults kept a worker thread
        # (and the request behind it) waiting on a wedged InfluxDB for 5 min.
        try:
            self._client = InfluxDBClient3(host=url, token=token, database=bucket,
                                           query_timeout=self._QUERY_TIMEOUT_MS,
                                           write_timeout=self._WRITE_TIMEOUT_MS)
        except TypeError:   # a client older than these options
            self._client = InfluxDBClient3(host=url, token=token, database=bucket)
        self._bucket = bucket
        self._url = url
        self._token = token
        self._retention_days = max(1, int(retention_days))
        threading.Thread(target=self._apply_retention, daemon=True,
                         name="omr-influx-retention").start()

    _QUERY_TIMEOUT_MS = 30_000
    _WRITE_TIMEOUT_MS = 10_000

    # Retries absorb InfluxDB3 still starting up right after boot (no
    # systemd ordering guarantees it's ready before omr-admin), where the
    # first call can otherwise hang until the urlopen timeout and never
    # get a second chance.
    _RETENTION_MAX_ATTEMPTS = 5
    _RETENTION_BACKOFF_BASE = 5  # seconds; doubles each retry, capped below
    _RETENTION_BACKOFF_CAP = 60  # seconds

    def _apply_retention(self):
        """Push the configured retention period to the InfluxDB 3 management API.

        Only POST (create) is attempted. InfluxDB 3 Core (unlike Enterprise)
        has no endpoint to change retention_period on an existing database —
        it can only be set at creation time and a PATCH/PUT there 404s. So a
        409 Conflict here just means the database already exists (the normal
        case on every restart after the first successful boot, since the
        installer already created it with --retention-period): that's not an
        error, retention is already what the installer set, and there is
        nothing more this call can do about it. Retries with backoff are
        reserved for actual transient failures (InfluxDB3 still starting up,
        connection errors, ...).
        """
        body = json.dumps({
            "db": self._bucket,
            "retention_period": f"{self._retention_days}d",
        }).encode()
        base_url = self._url.rstrip("/") + "/api/v3/configure/database"
        headers = {
            "Authorization": f"Token {self._token}",
            "Content-Type": "application/json",
        }

        def _do_request():
            req = urllib.request.Request(base_url, data=body, method="POST")
            for k, v in headers.items():
                req.add_header(k, v)
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status

        last_exc: Optional[Exception] = None
        for attempt in range(1, self._RETENTION_MAX_ATTEMPTS + 1):
            try:
                status = _do_request()
                LOG.info("omr_metrics: InfluxDB retention set to %d days (HTTP %s)",
                         self._retention_days, status)
                return
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    LOG.info("omr_metrics: InfluxDB database %s already exists; "
                             "retention stays at whatever the installer set "
                             "(Core cannot change it afterwards)", self._bucket)
                    return
                last_exc = exc
            except Exception as exc:
                last_exc = exc
            if attempt < self._RETENTION_MAX_ATTEMPTS:
                delay = min(self._RETENTION_BACKOFF_BASE * (2 ** (attempt - 1)),
                            self._RETENTION_BACKOFF_CAP)
                LOG.debug("omr_metrics: InfluxDB retention attempt %d/%d failed (%s), "
                          "retrying in %ds", attempt, self._RETENTION_MAX_ATTEMPTS,
                          last_exc, delay)
                time.sleep(delay)

        LOG.warning("omr_metrics: could not apply InfluxDB retention policy after %d attempts: %s",
                    self._RETENTION_MAX_ATTEMPTS, last_exc)

    # Window used for latest-snapshot queries (_query). Much smaller than the
    # retention period so InfluxDB3 Core stays within its Parquet file scan limit.
    _LATEST_WINDOW = "1 day"

    @staticmethod
    def _purged_clause(username: str) -> str:
        """SQL condition hiding the rows of a removed *username* (PURGED_USERS_FILE)."""
        cutoff = _purged_cutoff(username)
        if cutoff is None:
            return ""
        return " AND time > '{}'".format(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(int(cutoff))))

    def _query(self, username: Optional[str] = None) -> dict:
        """Return {username: {interface: payload}} for the latest data point."""
        # The latest row of each interface only, picked by InfluxDB: every
        # row of the window was sent back and parsed, a day of polls of
        # every router at each call.
        where = f"time >= now() - interval '{self._LATEST_WINDOW}'"
        params: dict = {}
        if username:
            where += " AND username = $username"
            params = {"username": username}
        sql = (
            "SELECT username, interface, json_payload, time FROM ("
            "SELECT username, interface, json_payload, time, "
            "ROW_NUMBER() OVER (PARTITION BY username, interface ORDER BY time DESC) AS rn "
            f"FROM {self._MEASUREMENT} WHERE {where}"
            ") AS ranked WHERE rn = 1"
        )
        try:
            table = self._client.query(sql, query_parameters=params or None)
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB: query error: %s", exc)
            return {}

        result: dict = {}
        seen: set = set()
        purged = _purged_users()
        try:
            d = table.to_pydict()
            names = d.get("username", [])
            for uname, iface, payload_str, ts in zip(
                names,
                d.get("interface", []),
                d.get("json_payload", []),
                d.get("time") or [None] * len(names),
            ):
                key = (uname, iface)
                if key in seen:
                    continue  # one row per interface (rn = 1): the first one
                seen.add(key)
                try:
                    payload = json.loads(payload_str)
                    # The latest row of a removed user's interface: older
                    # than the cutoff, none of it is the current tenant's.
                    cutoff = purged.get(uname)
                    if cutoff is not None:
                        # The payload's timestamp is the row's time (see
                        # write_interface); arrow's naive datetime would be
                        # read as local time.
                        row_ts = payload.get("timestamp")
                        if not isinstance(row_ts, (int, float)) and ts is not None:
                            row_ts = (calendar.timegm(ts.utctimetuple())
                                      if hasattr(ts, "utctimetuple") else ts)
                        if not isinstance(row_ts, (int, float)) or row_ts <= int(cutoff):
                            continue
                    result.setdefault(uname, {})[iface] = payload
                except Exception:
                    pass  # skip a corrupt row
        except Exception as exc:
            LOG.error("omr_metrics InfluxDB: result parse error: %s", exc)
        return result

    def read_all(self) -> dict:
        return self._query()

    def read_user(self, username: str) -> dict:
        return self._query(username).get(username, {})

    def interfaces(self, username: str) -> list:
        """Interfaces seen for *username* in the latest-snapshot window."""
        sql = (
            f"SELECT DISTINCT interface FROM {self._MEASUREMENT} "
            f"WHERE username = $username "
            f"AND time >= now() - interval '{self._LATEST_WINDOW}'"
            f"{self._purged_clause(username)}"
        )
        try:
            table = self._client.query(sql, query_parameters={"username": username})
            return list(table.to_pydict().get("interface", []))
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB interfaces: %s", exc)
            return []

    def read_history(self, username: str, interface: Optional[str],
                     since_seconds: int, limit: int):
        """Return history for one interface (list) or all interfaces (dict).

        When *interface* is None every interface for the user is returned as
        ``{interface_name: [payload, ...]}`` ordered oldest-first per interface.
        When *interface* is given a plain list is returned (backward-compatible).
        """
        if interface is not None:
            return self._read_history_iface(username, interface, since_seconds, limit)
        return self._read_history_all(username, since_seconds, limit)

    def _parse_history_rows(self, table) -> list:
        result = []
        try:
            d = table.to_pydict()
            for ts, payload_str in zip(d.get("time", []), d.get("json_payload", [])):
                try:
                    entry = json.loads(payload_str)
                    if "timestamp" not in entry and ts is not None:
                        # .timestamp() took arrow's naive UTC time for local
                        # time: shifted by the VPS's offset
                        entry["timestamp"] = _epoch_s(ts)
                    result.append(entry)
                except Exception:
                    pass  # skip a corrupt row
        except Exception as exc:
            LOG.debug("omr_metrics InfluxDB history: result parse error: %s", exc)
        return result

    def _read_history_iface(self, username: str, interface: str,
                            since_seconds: int, limit: int) -> list:
        sql = (
            "SELECT time, json_payload FROM ("
            f"SELECT time, json_payload, ROW_NUMBER() OVER (ORDER BY time DESC) AS rn "
            f"FROM {self._MEASUREMENT} "
            f"WHERE username = $username AND interface = $interface "
            f"AND time >= now() - interval '{since_seconds} seconds'"
            f"{self._purged_clause(username)}"
            f") AS ranked WHERE rn <= {int(limit)} "
            "ORDER BY time ASC"
        )
        try:
            table = self._client.query(
                sql, query_parameters={"username": username, "interface": interface}
            )
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB history: query error: %s", exc)
            return []
        return self._parse_history_rows(table)

    def _read_history_all(self, username: str, since_seconds: int, limit: int) -> dict:
        # *limit* caps the whole answer: applied per interface only, one
        # request loaded interfaces x 10000 payloads of ~6 KB, enough to OOM
        # a small VPS. Ranking by rn first takes the newest rows of every
        # interface in turn, so a quiet one still gets its share.
        limit = int(limit)
        sql = (
            "SELECT time, interface, json_payload FROM ("
            "SELECT time, interface, json_payload FROM ("
            f"SELECT time, interface, json_payload, "
            f"ROW_NUMBER() OVER (PARTITION BY interface ORDER BY time DESC) AS rn "
            f"FROM {self._MEASUREMENT} "
            f"WHERE username = $username "
            f"AND time >= now() - interval '{since_seconds} seconds'"
            f"{self._purged_clause(username)}"
            f") AS ranked WHERE rn <= {limit} "
            f"ORDER BY rn ASC, time DESC LIMIT {limit}"
            ") AS capped "
            "ORDER BY interface ASC, time ASC"
        )
        try:
            table = self._client.query(sql, query_parameters={"username": username})
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB history: query error: %s", exc)
            return {}

        result: dict = {}
        kept = 0
        try:
            d = table.to_pydict()
            for ts, iface, payload_str in zip(
                d.get("time", []),
                d.get("interface", []),
                d.get("json_payload", []),
            ):
                if kept >= limit:
                    break   # the SQL LIMIT already did it, a server ignoring it does not
                try:
                    entry = json.loads(payload_str)
                    if "timestamp" not in entry and ts is not None:
                        # .timestamp() took arrow's naive UTC time for local
                        # time: shifted by the VPS's offset
                        entry["timestamp"] = _epoch_s(ts)
                    result.setdefault(iface, []).append(entry)
                    kept += 1
                except Exception:
                    pass  # skip a corrupt row
        except Exception as exc:
            LOG.debug("omr_metrics InfluxDB history: result parse error: %s", exc)
        return result

    # A sample counts as up exactly as _is_interface_down() reads a payload:
    # a status other than "online" or no latency is down. An absent or empty
    # status is written as an empty tag, which InfluxDB stores as NULL.
    _UP_SQL = (
        "CASE WHEN latency IS NOT NULL "
        "AND (status IS NULL OR status = '' OR status = 'online') "
        "THEN 1 ELSE 0 END"
    )

    def read_report(self, username: str, interface: Optional[str],
                    since_seconds: int) -> dict:
        """Aggregates and up/down state changes per interface over a window.

        InfluxDB does the work: 30 days of polls are millions of rows, read
        here they would OOM a small VPS. Returns {interface: {"samples",
        "up_samples", "first_seen", "last_seen", "<metric>_<stat>"...,
        "transitions": [(ts, up), ...] oldest first, "transitions_truncated"}}.
        Latency, loss and jitter only count the samples where the link was up.
        """
        where = (
            "WHERE username = $username"
            + (" AND interface = $interface" if interface is not None else "")
            + f" AND time >= now() - interval '{int(since_seconds)} seconds'"
            + self._purged_clause(username)
        )
        params = {"username": username}
        if interface is not None:
            params["interface"] = interface
        up_rows = (
            f"SELECT time, interface, latency, loss, jitter, {self._UP_SQL} AS up "
            f"FROM {self._MEASUREMENT} {where}"
        )
        stats = ["COUNT(*) AS samples", "SUM(up) AS up_samples",
                 "MIN(time) AS first_seen", "MAX(time) AS last_seen"]
        for metric in _REPORT_METRICS:
            value = f"CASE WHEN up = 1 THEN {metric} END"
            stats += [
                f"AVG({value}) AS {metric}_avg",
                f"approx_percentile_cont({value}, 0.5) AS {metric}_p50",
                f"approx_percentile_cont({value}, 0.95) AS {metric}_p95",
                f"MAX({value}) AS {metric}_max",
            ]
        summary_sql = (
            f"SELECT interface, {', '.join(stats)} FROM ({up_rows}) AS s "
            "GROUP BY interface"
        )
        # The first sample of each interface (prev IS NULL) gives its state
        # at the start of the window; one more than the cap tells it was hit.
        transitions_sql = (
            "SELECT time, interface, up FROM ("
            "SELECT time, interface, up, "
            "ROW_NUMBER() OVER (PARTITION BY interface ORDER BY time DESC) AS rn FROM ("
            "SELECT time, interface, up, "
            "LAG(up) OVER (PARTITION BY interface ORDER BY time) AS prev "
            f"FROM ({up_rows}) AS s"
            ") AS t WHERE prev IS NULL OR up <> prev"
            f") AS ranked WHERE rn <= {REPORT_MAX_TRANSITIONS + 1} "
            "ORDER BY interface ASC, time ASC"
        )
        try:
            summary = self._client.query(summary_sql, query_parameters=params).to_pydict()
            changes = self._client.query(transitions_sql, query_parameters=params).to_pydict()
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB report: query error: %s", exc)
            return None   # not an empty report: no interface, no outage

        result: dict = {}
        try:
            columns = [c for c in summary if c != "interface"]
            for row, iface in enumerate(summary.get("interface", [])):
                entry = {c: summary[c][row] for c in columns}
                entry["first_seen"] = _epoch_s(entry.get("first_seen"))
                entry["last_seen"] = _epoch_s(entry.get("last_seen"))
                entry["transitions"] = []
                entry["transitions_truncated"] = False
                result[iface] = entry
            for ts, iface, up in zip(changes.get("time", []),
                                     changes.get("interface", []),
                                     changes.get("up", [])):
                ts = _epoch_s(ts)
                if iface in result and ts is not None and up is not None:
                    result[iface]["transitions"].append((ts, bool(up)))
            for entry in result.values():
                if len(entry["transitions"]) > REPORT_MAX_TRANSITIONS:
                    del entry["transitions"][0]
                    entry["transitions_truncated"] = True
        except Exception as exc:
            LOG.debug("omr_metrics InfluxDB report: result parse error: %s", exc)
            return {}
        return result

    def user_stats(self, username: str) -> dict:
        """Return total entry count, first/last seen and interface list for a user."""
        sql = (
            f"SELECT COUNT(*) as entry_count, MIN(time) as first_seen, "
            f"MAX(time) as last_seen FROM {self._MEASUREMENT} "
            f"WHERE username = $username "
            f"AND time >= now() - interval '{self._LATEST_WINDOW}'"
            f"{self._purged_clause(username)}"
        )
        iface_sql = (
            f"SELECT DISTINCT interface FROM {self._MEASUREMENT} "
            f"WHERE username = $username "
            f"AND time >= now() - interval '{self._LATEST_WINDOW}'"
            f"{self._purged_clause(username)}"
        )
        params = {"username": username}
        try:
            table = self._client.query(sql, query_parameters=params)
            d = table.to_pydict()
            counts = d.get("entry_count", [None])
            entry_count = int(counts[0]) if counts and counts[0] is not None else 0

            # Arrow's naive datetimes are UTC: .timestamp() took them for
            # local time, first/last_seen shifted on a VPS not in UTC
            firsts = d.get("first_seen", [None])
            lasts  = d.get("last_seen",  [None])
            first_seen = _epoch_s(firsts[0]) if firsts else None
            last_seen  = _epoch_s(lasts[0])  if lasts  else None
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB user_stats: %s", exc)
            entry_count, first_seen, last_seen = 0, None, None

        try:
            itable = self._client.query(iface_sql, query_parameters=params)
            id_ = itable.to_pydict()
            interfaces = sorted(id_.get("interface", []))
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB user_stats interfaces: %s", exc)
            interfaces = []

        return {
            "entry_count": entry_count,
            "first_seen":  first_seen,
            "last_seen":   last_seen,
            "interfaces":  interfaces,
        }

    def write_interface(self, username: str, payload: dict):
        from influxdb_client_3 import Point  # noqa: PLC0415
        iface = payload["interface"]
        ts = payload.get("timestamp") or int(time.time())

        p = (Point(self._MEASUREMENT)
             .tag("username", username)
             .tag("interface", iface)
             .tag("device", payload.get("device") or "")
             .tag("status", payload.get("status") or "")
             .field("json_payload", json.dumps(payload)))

        # Top-level string fields
        for f in ("status_msg", "device_ip", "device_ip6", "gateway", "gateway6", "asn"):
            v = payload.get(f)
            if v:
                p = p.field(f, str(v))

        # Top-level numeric fields
        for f in ("latency", "rtt_min", "rtt_max", "loss", "jitter", "weight", "cost"):
            v = payload.get(f)
            if v is not None:
                p = p.field(f, float(v))

        # Bandwidth and BBR (all numeric)
        for section, fields in (
            ("bandwidth", ("rx_bytes", "tx_bytes", "rx_bps", "tx_bps")),
            ("bbr",       ("bw", "pacing_rate", "delivery_rate", "cwnd", "min_rtt", "retrans")),
        ):
            sec = payload.get(section) or {}
            for f in fields:
                v = sec.get(f)
                if v is not None:
                    p = p.field(f"{section}_{f}", float(v))

        # Congestion
        cong = payload.get("congestion") or {}
        if cong.get("score") is not None:
            p = p.field("congestion_score", float(cong["score"]))
        if cong.get("level"):
            p = p.field("congestion_level", str(cong["level"]))

        # Signal
        sig = payload.get("signal") or {}
        for f in ("quality", "rssi", "rsrp", "rsrq", "sinr"):
            v = sig.get(f)
            if v is not None:
                p = p.field(f"signal_{f}", float(v))
        for f in ("operator", "state", "type"):
            v = sig.get(f)
            if v:
                p = p.field(f"signal_{f}", str(v))

        # Wifi
        wifi = payload.get("wifi") or {}
        for f in ("signal", "noise", "channel", "quality", "quality_max"):
            v = wifi.get(f)
            if v is not None:
                p = p.field(f"wifi_{f}", float(v))
        for f in ("ssid", "bssid", "mode", "bitrate"):
            v = wifi.get(f)
            if v:
                p = p.field(f"wifi_{f}", str(v))

        # TC
        tc = payload.get("tc") or {}
        for f in ("sent_bytes", "sent_pkts", "dropped", "overlimits", "requeues",
                  "ecn_mark", "drop_overlimit", "backlog_bytes", "backlog_pkts",
                  "flows", "throttled", "flows_plimit", "new_flow_count"):
            v = tc.get(f)
            if v is not None:
                p = p.field(f"tc_{f}", float(v))
        if tc.get("qdisc"):
            p = p.field("tc_qdisc", str(tc["qdisc"]))

        p = p.time(ts, write_precision="s")
        try:
            self._client.write(record=p)
            return True
        except Exception as exc:
            _influx_warn("omr_metrics InfluxDB: write error: %s", exc)
            return False


# ---------------------------------------------------------------------------
# Backend singleton
# ---------------------------------------------------------------------------

_backend: Optional[object] = None
_backend_lock = threading.Lock()


def _init_backend():
    """Read omr-admin-config.json and return the appropriate backend."""
    global EMA_ALPHA
    try:
        with open(OMR_CONFIG_FILE) as f:
            config = _parse_admin_config(f)
        ema_alpha = config.get("ema_alpha")
        if ema_alpha is not None:
            try:
                EMA_ALPHA = max(0.01, min(1.0, float(ema_alpha)))
                LOG.info("omr_metrics: EMA_ALPHA=%.2f (from config)", EMA_ALPHA)
            except (TypeError, ValueError):
                pass  # invalid value, keep the default
        influx_cfg = config.get("influxdb") or {}
        if influx_cfg.get("url") and influx_cfg.get("token"):
            try:
                retention_days = int(influx_cfg.get("retention_days", 60))
                backend = InfluxBackend(
                    url=influx_cfg["url"],
                    token=influx_cfg["token"],
                    org=influx_cfg.get("org", "omr"),
                    bucket=influx_cfg.get("bucket", "omr_metrics"),
                    retention_days=retention_days,
                )
                LOG.info("omr_metrics: InfluxDB backend at %s bucket=%s retention=%dd",
                         influx_cfg["url"], influx_cfg.get("bucket", "omr_metrics"),
                         retention_days)
                return backend
            except ImportError:
                LOG.warning("omr_metrics: influxdb3-python not installed – falling back to JSON")
            except Exception as exc:
                LOG.warning("omr_metrics: InfluxDB init failed (%s) – falling back to JSON", exc)
    except Exception as exc:
        LOG.debug("omr_metrics: config read: %s", exc)

    # Its snapshots come back at each router's next POST, and it held every
    # router's WAN addresses
    for stale in (METRICS_FILE, METRICS_FILE + '.lock'):
        with contextlib.suppress(OSError):
            os.remove(stale)
    LOG.info("omr_metrics: JSON backend in %s", METRICS_DIR)
    return JSONBackend()


def _get_backend():
    global _backend
    if _backend is None:
        with _backend_lock:
            if _backend is None:
                _backend = _init_backend()
    return _backend


def _read_all() -> dict:
    return _get_backend().read_all()


def _read_user(username: str) -> dict:
    return _get_backend().read_user(username)


def _write_interface(username: str, payload: dict):
    return _get_backend().write_interface(username, payload)


# Router timestamps further than this from the server clock are replaced
# with the receive time (see set_metrics).
_MAX_CLOCK_SKEW_S: int = 300

# A router has a handful of WANs: cap the distinct interfaces stored per user
# so one account cannot grow the store (and every per-interface loop) at will.
MAX_INTERFACES_PER_USER: int = 32
# One sample per interface this often at most, per worker. Nothing limited
# POST /metrics: a router posting in a loop rewrote and fsynced the shared
# JSON file under its flock at each one, starving every other router's
# writes and decisions, or grew InfluxDB without bound. The routers post
# every 5 s at the fastest (omr-metrics-send, 30 s by default).
METRICS_POST_MIN_INTERVAL_S = 2.0
_metrics_last_post: dict = {}
_metrics_last_post_lock = threading.Lock()
# The names refused past the interface cap, per user, the last few: their
# repeats are throttled without a key each in _metrics_last_post.
_METRICS_REFUSED_PER_USER = 8
_metrics_refused: dict = {}   # {username: {interface: monotonic ts}}


def _metrics_post_allowed(username: str, interface: str) -> bool:
    now = time.monotonic()
    key = (username, interface)
    with _metrics_last_post_lock:
        last = _metrics_last_post.get(key)
        if last is None:
            last = _metrics_refused.get(username, {}).get(interface)
        if last is not None and now - last < METRICS_POST_MIN_INTERVAL_S:
            return False
        _metrics_last_post[key] = now
        if len(_metrics_last_post) > 65536:
            # the users and interfaces gone: what was not posted lately
            for k in [k for k, t in _metrics_last_post.items() if now - t > 3600]:
                del _metrics_last_post[k]
    return True


def _metrics_post_forget(username: str, interface: str) -> None:
    """Move the key _metrics_post_allowed just recorded for a POST refused
    past the interface cap to the user's last few refused names: kept, a
    router posting a new name each time grew the table without bound,
    every POST then scanning it; dropped, the repeats of a refused name were
    no longer throttled, each one a backend query once the cache expired.
    One key for them all held back a new interface the cap had room for."""
    with _metrics_last_post_lock:
        last = _metrics_last_post.pop((username, interface), None)
        if last is None:
            return
        refused = _metrics_refused.setdefault(username, {})
        refused.pop(interface, None)
        refused[interface] = last
        while len(refused) > _METRICS_REFUSED_PER_USER:
            del refused[next(iter(refused))]
        if len(_metrics_refused) > 256:
            # the users gone (removed in another worker): nothing refused lately
            for user in [user for user, names in _metrics_refused.items()
                         if all(last - t > 3600 for t in names.values())]:
                del _metrics_refused[user]


# Known interfaces per user, refreshed from the backend after this many
# seconds so each POST does not cost an extra InfluxDB query.
_IFACE_CACHE_TTL: float = 60.0
_iface_cache: dict = {}   # {username: (monotonic ts, set of interfaces)}
_iface_cache_lock = threading.Lock()


def _accept_interface(username: str, interface: str) -> bool:
    """True when *interface* is already known for *username* or still fits the cap.

    Several workers each keep their own cache, so the cap can be overshot by
    a few interfaces at most; it stays bounded, which is what matters.
    """
    now = time.monotonic()
    with _iface_cache_lock:
        entry = _iface_cache.get(username)
    if entry is None or now - entry[0] > _IFACE_CACHE_TTL:
        entry = (now, set(_get_backend().interfaces(username)))
    known = entry[1]
    if interface not in known:
        if len(known) >= MAX_INTERFACES_PER_USER:
            return False
        known.add(interface)
    with _iface_cache_lock:
        _iface_cache[username] = entry
    return True


def _purge_ema(username: str) -> None:
    with _ema_lock, _file_lock(EMA_STATE_FILE + '.lock'):
        _weight_ema.pop(username, None)
        state = _read_ema_state()
        if state and state.pop(username, None) is not None:
            _write_ema_state(state)


def purge_user(username: str) -> None:
    """Forget the metrics of a removed *username*: recreated, the name got
    the previous tenant's history (WAN IPs, BSSIDs, operators) and EMAs.

    InfluxDB rows cannot be deleted, a cutoff hides them (PURGED_USERS_FILE);
    it is recorded whatever the backend, InfluxDB may only be down for now.
    Never raises: omr-admin's user removal must not fail on the metrics.
    Blocking (flocks, fsync): call it from a thread, not the event loop.
    """
    if not username:
        return
    steps = (
        ("history cutoff", _record_purge),
        ("JSON snapshot", lambda u: JSONBackend().purge_user(u)),
        ("weight EMA", _purge_ema),
    )
    for name, step in steps:
        try:
            step(username)
        except Exception as exc:
            LOG.error("omr_metrics: %s of %s not purged: %s", name, username, exc)
    # This worker's count of its interfaces, the others' expire in a minute
    with _iface_cache_lock:
        _iface_cache.pop(username, None)
    # and its throttling: a user recreated meanwhile got a 429 for the
    # names of the previous one (the other workers' expire, see
    # _metrics_post_forget)
    with _metrics_last_post_lock:
        _metrics_refused.pop(username, None)
        for key in [key for key in _metrics_last_post if key[0] == username]:
            del _metrics_last_post[key]


# Accepted shorthands for the ?since= query parameter → seconds.
_SINCE_PRESETS: dict = {
    "15m": 900,    "30m": 1800,
    "1h":  3600,   "6h":  21600,  "12h": 43200,
    "1d":  86400,  "24h": 86400,  "2d":  172800, "7d":  604800,
    "30d": 2592000,
}


# The longest window a history request reads: any user, read-only too, asked
# for years, and InfluxDB scanned every file it kept for it.
SINCE_MAX_SECONDS = _SINCE_PRESETS["30d"]


def _parse_since(since: str) -> int:
    """Return seconds for a shorthand like '1h', '7d', or a raw integer string."""
    s = since.strip().lower()
    if s in _SINCE_PRESETS:
        return _SINCE_PRESETS[s]
    try:
        return min(SINCE_MAX_SECONDS, max(60, int(s)))
    except ValueError:
        return 3600  # default: 1 h


def _read_history(username: str, interface: Optional[str], since_seconds: int, limit: int):
    return _get_backend().read_history(username, interface, since_seconds, limit)


def _read_histories(username: str, interfaces, since_seconds: int, limit: int) -> dict:
    """{interface: history} of *interfaces* that have one, *limit* newest
    points each, oldest first, in one query: one per interface made each
    /metrics/decision poll 1 + N queries."""
    interfaces = list(interfaces)
    if not interfaces:
        return {}
    rows = _read_history(username, None, since_seconds, limit * len(interfaces))
    if not isinstance(rows, dict):
        return {}
    return {iface: rows[iface][-limit:] for iface in interfaces if rows.get(iface)}


def _user_stats(username: str) -> dict:
    return _get_backend().user_stats(username)


# ---------------------------------------------------------------------------
# Availability (SLA) report
# ---------------------------------------------------------------------------

# Payload fields summarised by the report (avg / p50 / p95 / max).
_REPORT_METRICS = ("latency", "loss", "jitter")

# State changes read per interface: a link flapping at every poll for 30 days
# would send back all of its rows. Beyond it the oldest outages are left out.
REPORT_MAX_TRANSITIONS = 2000

# Most recent outages listed per interface (all of them are counted).
REPORT_MAX_OUTAGES = 50


def _epoch_s(ts) -> Optional[int]:
    """Unix seconds of an InfluxDB time value; arrow's naive datetime is UTC."""
    if ts is None:
        return None
    if hasattr(ts, "utctimetuple"):
        return calendar.timegm(ts.utctimetuple())
    try:
        return int(ts)
    except (TypeError, ValueError, OverflowError):
        return None


def _round(value, ndigits: int = 3):
    f = _as_float(value)
    return round(f, ndigits) if f is not None and math.isfinite(f) else None


def _report_interface(raw: dict) -> dict:
    """One interface's report from InfluxBackend.read_report()'s raw entry.

    An outage runs from its first down sample to the next up one; one still
    going at the end of the window ends at the last sample received.
    """
    samples = int(raw.get("samples") or 0)
    up_samples = int(raw.get("up_samples") or 0)
    first_seen = raw.get("first_seen")
    last_seen = raw.get("last_seen")

    outages: list = []
    start = None
    for ts, up in raw.get("transitions") or []:
        if not up and start is None:
            start = ts
        elif up and start is not None:
            outages.append({"start": start, "end": ts, "duration_s": ts - start})
            start = None
    if start is not None:
        end = last_seen if last_seen is not None and last_seen >= start else start
        outages.append({"start": start, "end": None, "duration_s": end - start,
                        "ongoing": True})

    downtime = sum(o["duration_s"] for o in outages)
    span = (last_seen - first_seen) if first_seen is not None and last_seen is not None else 0
    count = len(outages)
    report = {
        "samples": samples,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "availability_pct": _round(100.0 * up_samples / samples) if samples else None,
        "outages": {
            "count": count,
            "total_s": downtime,
            "longest_s": max((o["duration_s"] for o in outages), default=0),
            "mean_s": _round(downtime / count) if count else None,
            # Mean time between failures: the observed up time per outage
            "mtbf_s": _round(max(0, span - downtime) / count) if count else None,
            "truncated": bool(raw.get("transitions_truncated")),
            "recent": outages[::-1][:REPORT_MAX_OUTAGES],
        },
    }
    for metric in _REPORT_METRICS:
        report[metric] = {
            stat: _round(raw.get(f"{metric}_{stat}"))
            for stat in ("avg", "p50", "p95", "max")
        }
    return report


def _build_report(username: str, interface: Optional[str], since_seconds: int) -> dict:
    raw = _get_backend().read_report(username, interface, since_seconds)
    if raw is None:
        # A failed query (InfluxDB down, or past its Parquet file limit on a
        # long window) answered 200 with no interface: a router seemingly
        # never up, and no outage
        raise HTTPException(status_code=503, detail="Metrics query failed")
    return {
        "since_s": since_seconds,
        "generated_at": int(time.time()),
        "interfaces": {iface: _report_interface(entry) for iface, entry in sorted(raw.items())},
    }


# ---------------------------------------------------------------------------
# Decision engine — predictive extrapolation (pure Python, no torch required)
# ---------------------------------------------------------------------------

# Half-life for exponential weighting: a point this many seconds old gets
# half the weight of the most recent point.  300 s = 5 min is a good default
# for WAN metrics that are sampled every ~30 s.
PREDICT_HALFLIFE_S: float = 300.0

# (path, lo_clamp, hi_clamp, halflife_s) — path is a 1- or 2-tuple into the payload.
# Clamping keeps extrapolated values inside physically meaningful bounds.
# halflife_s: exponential decay half-life for this metric — shorter for fast-changing
# metrics (congestion), longer for slow-changing ones (bandwidth, signal).
_PREDICTABLE: list = [
    (("latency",),             0.0,   None,  180.0),   # ms ≥ 0
    (("loss",),                0.0,  100.0,  180.0),   # % in [0, 100]
    (("jitter",),              0.0,   None,  180.0),   # ms ≥ 0
    (("rtt_min",),             0.0,   None,  180.0),   # ms ≥ 0
    (("rtt_max",),             0.0,   None,  180.0),   # ms ≥ 0
    (("congestion", "score"),  0.0,  100.0,  120.0),   # reacts quickly
    (("bandwidth",  "rx_bps"), 0.0,   None,  600.0),   # slow trend
    (("bandwidth",  "tx_bps"), 0.0,   None,  600.0),
    (("bbr",        "bw"),     0.0,   None,  600.0),
    (("signal",     "quality"),0.0,  100.0,  600.0),   # very slow
]

# ---------------------------------------------------------------------------
# Congestion levels and predictive forecast
# ---------------------------------------------------------------------------

_CONGESTION_LEVELS = [
    (90.0, "severe"),
    (75.0, "high"),
    (50.0, "moderate"),
    (25.0, "low"),
    (0.0,  "none"),
]


def _wls_params(ts_seq: tuple, vs_seq: tuple,
                halflife_s: float = PREDICT_HALFLIFE_S) -> tuple:
    """Exponentially weighted OLS on pre-validated sequences (len >= 2).

    Returns (slope, t_mean, v_mean).  Internal helper; callers must filter
    None values and ensure at least 2 points before calling.
    """
    t_max = max(ts_seq)
    decay = math.log(2) / halflife_s if halflife_s > 0 else 0.0
    ws = [math.exp(-decay * (t_max - ti)) for ti in ts_seq]
    w_sum = sum(ws)
    t_mean = sum(w * t for w, t in zip(ws, ts_seq)) / w_sum
    v_mean = sum(w * v for w, v in zip(ws, vs_seq)) / w_sum
    num = sum(ws[i] * (ts_seq[i] - t_mean) * (vs_seq[i] - v_mean) for i in range(len(ts_seq)))
    den = sum(ws[i] * (ts_seq[i] - t_mean) ** 2 for i in range(len(ts_seq)))
    slope = num / den if den != 0.0 else 0.0
    return slope, t_mean, v_mean


def _linear_predict_at(timestamps: list, values: list, target_ts: float,
                       halflife_s: float = PREDICT_HALFLIFE_S) -> Optional[float]:
    """Exponentially weighted linear regression on (Unix-seconds, value) pairs.

    Points decay with half-life *halflife_s*: a point that is halflife_s seconds
    older than the most recent one carries half the weight.  This makes the
    extrapolation much more responsive to recent behaviour than plain OLS.

    Returns None when fewer than 2 valid points are available.
    """
    pairs = [
        (float(t), float(v))
        for t, v in zip(timestamps, values)
        if t is not None and v is not None
    ]
    if len(pairs) < 2:
        return pairs[-1][1] if pairs else None
    ts_seq, vs_seq = zip(*pairs)
    slope, t_mean, v_mean = _wls_params(ts_seq, vs_seq, halflife_s)
    return slope * (target_ts - t_mean) + v_mean


# Minimum history length to engage the neural-network forecast path.
_FORECAST_TORCH_MIN_POINTS: int = 5


def _torch_predict_at(timestamps: list, values: list, target_ts: float,
                      halflife_s: float = PREDICT_HALFLIFE_S) -> Optional[float]:
    """Forecast at *target_ts*: the weighted linear trend of _linear_predict_at
    plus a small MLP correction for what the line misses (see _torch_fit).
    Returns None when fewer than _FORECAST_TORCH_MIN_POINTS valid samples are
    available so the caller can fall back to the linear estimator.
    """
    pairs = [
        (float(t), float(v))
        for t, v in zip(timestamps, values)
        if t is not None and v is not None
    ]
    if len(pairs) < _FORECAST_TORCH_MIN_POINTS:
        return None

    hl = halflife_s if halflife_s > 0 else 1.0
    # Trained once per history in a request, evaluated at each target: the
    # training doesn't depend on it, and the 6 horizons of ?dscp=true each
    # trained their own (from another random start, so they disagreed)
    models = getattr(_forecast_ctx, "models", None)
    key = (tuple(pairs), hl)
    predict = models.get(key) if models is not None else None
    if predict is None:
        predict = _torch_fit(pairs, hl)
        if models is not None:
            models[key] = predict
    return predict(target_ts)


def _torch_eval(model, t_norm: float) -> float:
    with torch.no_grad():
        return model(torch.tensor([[t_norm]], dtype=torch.float32)).item()


def _torch_fit(pairs: list, hl: float):
    """Forecast function (target_ts -> value) of *pairs* (timestamp, value).

    The weighted linear trend of _linear_predict_at, damped past the last
    sample (its slope halved at each half-life, so it adds slope * hl / ln 2
    at most), plus a 1→16→8→1 MLP fitted on what the line leaves (the
    curvature), standardized. The MLP was fitted on the past only and its tanh
    goes flat past the last sample, wherever the series heads: its correction
    is halved at each half-life of horizon too.
    Backtest (synthetic latency-like series): the former MLP, fitted on the
    values themselves, missed by 2 to 10 times WLS's error past 5 min; this
    one beats WLS at every horizon, by ~40% an hour ahead (spikes, steps and
    load cycles revert), but undershoots a steady drift that lasts an hour.
    """
    ts_seq, vs_seq = zip(*pairs)
    slope, t_mean, v_mean = _wls_params(ts_seq, vs_seq, hl)
    t_ref = max(ts_seq)
    v_ref = slope * (t_ref - t_mean) + v_mean
    decay = math.log(2) / hl

    def trend(ts: float) -> float:
        if ts <= t_ref:
            return slope * (ts - t_mean) + v_mean
        return v_ref + slope / decay * (1.0 - 0.5 ** ((ts - t_ref) / hl))

    resid = [v - trend(t) for t, v in zip(ts_seq, vs_seq)]
    r_std = math.sqrt(sum(r * r for r in resid) / len(resid))
    if r_std <= 1e-9 * max(1.0, abs(v_mean)):
        return trend   # on the line: nothing left to learn

    t_norm = torch.tensor(
        [(t - t_ref) / hl for t in ts_seq], dtype=torch.float32
    ).unsqueeze(1)
    r_norm = torch.tensor([r / r_std for r in resid], dtype=torch.float32)
    weights = torch.tensor(
        [math.exp(-decay * (t_ref - t)) for t in ts_seq], dtype=torch.float32
    )

    model = nn.Sequential(
        nn.Linear(1, 16), nn.Tanh(),
        nn.Linear(16, 8), nn.Tanh(),
        nn.Linear(8, 1),
    )
    # A fixed start, as nn.Linear's default but from our own generator (the
    # global one is shared with the decision model's dropout): the same
    # history always gives the same forecast and ETA
    gen = torch.Generator().manual_seed(0)
    with torch.no_grad():
        for layer in model:
            if isinstance(layer, nn.Linear):
                bound = 1.0 / math.sqrt(layer.in_features)
                layer.weight.uniform_(-bound, bound, generator=gen)
                layer.bias.uniform_(-bound, bound, generator=gen)
    # Full batch and a few hundred values: LBFGS converges in 20 iterations,
    # ~4x less CPU than the 100 Adam steps for about the same error
    optimizer = torch.optim.LBFGS(model.parameters(), max_iter=20,
                                  line_search_fn="strong_wolfe")

    def closure():
        optimizer.zero_grad()
        pred = model(t_norm).squeeze(1)
        l2 = sum(p.pow(2).sum() for p in model.parameters()) * 1e-4
        loss = (weights * (pred - r_norm).pow(2)).mean() + l2
        loss.backward()
        return loss
    optimizer.step(closure)

    def predict(target_ts: float) -> float:
        dt = (target_ts - t_ref) / hl
        return trend(target_ts) + _torch_eval(model, dt) * r_std * 0.5 ** max(dt, 0.0)
    return predict


# Each torch forecast trains a small MLP per metric and interface (once per
# request for all its horizons, ~10 per interface), so a client could keep
# every worker's CPU busy. Bound it: only the first interfaces of a request
# get torch forecasts, and only a few requests per process at a time; past
# these bounds the cheap linear estimator is used instead.
_FORECAST_MAX_TORCH_INTERFACES: int = 8
_forecast_slots = threading.BoundedSemaphore(2)
_forecast_ctx = threading.local()


# /metrics/history and /metrics/report read up to days of rows (30 s each
# query at most): a few at once took every thread asyncio.to_thread has
# (min(32, cpu + 4)), every router's POST /metrics waiting behind them.
# Not /metrics/quality/forecast: its rows are capped by HISTORY_MAX_ROWS and
# its torch work by _forecast_slots, and two 30-day reports answered it 429.
_history_slots = threading.BoundedSemaphore(2)
# Rows of ~6 KB one history request reads at most, all interfaces together
HISTORY_MAX_ROWS = 10000


def _history_slot(func, *args):
    """func(*args) in one of _history_slots, taken without waiting; raises
    HTTPException 429 when none is free."""
    if not _history_slots.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Too many history requests at once, try again later")
    try:
        return func(*args)
    finally:
        _history_slots.release()


def _torch_forecast_on() -> bool:
    """True if _predict_at may use torch in this thread."""
    return _TORCH_AVAILABLE and getattr(_forecast_ctx, "torch", True)


@contextlib.contextmanager
def _torch_forecasts(enabled: bool = True):
    """Allow or forbid torch forecasts in this thread for the block."""
    prev = getattr(_forecast_ctx, "torch", True)
    _forecast_ctx.torch = prev and enabled
    try:
        yield
    finally:
        _forecast_ctx.torch = prev


@contextlib.contextmanager
def _forecast_request():
    """Take a forecast slot for one request without waiting: a request that
    finds none falls back to linear forecasts rather than queueing torch work."""
    acquired = _forecast_slots.acquire(blocking=False)
    prev_models = getattr(_forecast_ctx, "models", None)
    _forecast_ctx.models = {} if prev_models is None else prev_models
    try:
        with _torch_forecasts(acquired):
            yield
    finally:
        _forecast_ctx.models = prev_models
        if acquired:
            _forecast_slots.release()


def _predict_at(timestamps: list, values: list, target_ts: float,
                halflife_s: float = PREDICT_HALFLIFE_S) -> Optional[float]:
    """Forecast dispatcher: uses torch when available and history is sufficient,
    otherwise falls back to exponentially weighted linear regression."""
    if _torch_forecast_on():
        result = _torch_predict_at(timestamps, values, target_ts, halflife_s)
        if result is not None:
            return result
    return _linear_predict_at(timestamps, values, target_ts, halflife_s)


def _weighted_slope(timestamps: list, values: list,
                    halflife_s: float = PREDICT_HALFLIFE_S) -> Optional[float]:
    """Exponentially weighted OLS slope (value/second) over (timestamp, value) pairs.

    Uses the same decay logic as _linear_predict_at so recent points dominate.
    Returns None when fewer than 2 valid pairs exist.
    """
    pairs = [
        (float(t), float(v))
        for t, v in zip(timestamps, values)
        if t is not None and v is not None
    ]
    if len(pairs) < 2:
        return None
    ts_seq, vs_seq = zip(*pairs)
    slope, _, _ = _wls_params(ts_seq, vs_seq, halflife_s)
    return slope


_LOSS_THRESHOLDS = [
    (15.0, "severe"),
    (5.0,  "high"),
    (1.0,  "moderate"),
    (0.1,  "low"),
    (0.0,  "none"),
]

_JITTER_THRESHOLDS = [
    (60.0, "severe"),
    (30.0, "high"),
    (10.0, "moderate"),
    (5.0,  "low"),
    (0.0,  "none"),
]

_RTT_THRESHOLDS = [
    (500.0, "severe"),
    (200.0, "high"),
    (100.0, "moderate"),
    (50.0,  "low"),
    (0.0,   "none"),
]


def _metric_level(value: float, thresholds: list) -> str:
    for threshold, level in thresholds:
        if value >= threshold:
            return level
    return thresholds[-1][1]


def _forecast_metric(history: list, path: tuple, thresholds: list,
                     hi_clamp: Optional[float] = None,
                     stable_slope_per_min: float = 0.1,
                     horizon_s: int = 300,
                     halflife_s: Optional[float] = None) -> dict:
    """Exponentially weighted linear forecast for any scalar metric.

    path: tuple of keys to extract from each payload, e.g. ("loss",) or ("congestion", "score").
    thresholds: [(threshold, level_name), ...] sorted descending.
    hi_clamp: optional upper bound for the predicted value.
    stable_slope_per_min: abs(slope) below this is considered "stable".
    halflife_s: EWL decay half-life; defaults to PREDICT_HALFLIFE_S when None.

    Returns current/predicted/trend/slope_per_min/eta_severe_s/eta_high_s/eta_moderate_s/confidence.
    """
    hl = halflife_s if halflife_s is not None else PREDICT_HALFLIFE_S

    timestamps: list = []
    values: list = []
    for p in history:
        ts = p.get("timestamp")
        v: object = p
        for key in path:
            v = (v or {}).get(key) if isinstance(v, dict) else None
        if ts is not None and v is not None:
            timestamps.append(float(ts))
            values.append(float(v))

    now = timestamps[-1] if timestamps else time.time()
    current = round(values[-1], 2) if values else None
    current_level = _metric_level(current, thresholds) if current is not None else "unknown"

    # ETA for severe / high / moderate levels only
    eta_levels = [(t, n) for t, n in thresholds if n in ("severe", "high", "moderate")]
    # As "predicted": the torch forecast's trend is damped past the last
    # sample (_torch_fit). The straight line's ETA said severe in 26 min
    # while the same answer predicted moderate an hour ahead.
    damped = _torch_forecast_on() and len(timestamps) >= _FORECAST_TORCH_MIN_POINTS

    def _eta(threshold: float) -> Optional[int]:
        if current is None:
            return None
        # Before the slope: a link already past it but steady or falling
        # got null, as a healthy one does
        if current >= threshold:
            return 0
        if len(timestamps) < 2:
            return None
        slope, t_mean, v_mean = _wls_params(tuple(timestamps), tuple(values), hl)
        if not slope or slope <= 0:
            return None
        # From the line at the last sample, where "predicted" starts too: from
        # the sample itself, a spike above the line gave high in 157 s while
        # the forecast 300 s ahead was moderate
        start = slope * (timestamps[-1] - t_mean) + v_mean
        if damped:
            # It adds slope * hl / ln 2 at most: a threshold past that is
            # never reached
            frac = (threshold - start) * math.log(2) / (slope * hl)
            if frac >= 1.0:
                return None
            secs = -hl * math.log2(1.0 - frac) if frac > 0 else 0.0
        else:
            secs = max(0.0, (threshold - start) / slope)
        return round(secs) if secs <= 86400 else None

    base: dict = {
        "current":         current,
        "current_level":   current_level,
        "predicted":       current,
        "predicted_level": current_level,
        "trend":           "stable",
        "slope_per_min":   0.0,
        "confidence":      "none",
    }
    for _, n in eta_levels:
        base[f"eta_{n}_s"] = None

    if len(timestamps) < 2:
        return base

    predicted_raw = _predict_at(timestamps, values, now + horizon_s, halflife_s=hl)
    if predicted_raw is not None:
        pred = max(0.0, predicted_raw)
        if hi_clamp is not None:
            pred = min(hi_clamp, pred)
        base["predicted"] = round(pred, 2)
    base["predicted_level"] = _metric_level(base["predicted"], thresholds) \
        if base["predicted"] is not None else "unknown"

    slope = _weighted_slope(timestamps, values, halflife_s=hl)
    slope_per_min = round((slope or 0.0) * 60.0, 4)
    base["slope_per_min"] = slope_per_min

    if abs(slope_per_min) < stable_slope_per_min:
        base["trend"] = "stable"
    elif slope_per_min > 0:
        base["trend"] = "rising"
    else:
        base["trend"] = "falling"

    n_pts = len(timestamps)
    age_s = now - min(timestamps)
    if n_pts >= 5 and age_s >= 120:
        base["confidence"] = "high"
    elif n_pts >= 3:
        base["confidence"] = "medium"
    else:
        base["confidence"] = "low"

    for t, n in eta_levels:
        base[f"eta_{n}_s"] = _eta(t)

    return base


def _extract_trend_features(history: list) -> list:
    """Return 4 trend features in [0, 1]: 0.5 = stable, >0.5 = improving, <0.5 = degrading.

    Falls back to 0.5 (neutral) when history has fewer than 2 timestamped points.
    Slope is computed with exponential weighting so recent samples dominate.
    """
    def _slope(path: tuple) -> Optional[float]:
        ts_list: list = []
        val_list: list = []
        for p in history:
            ts = p.get("timestamp")
            v: object = p
            for key in path:
                v = (v or {}).get(key) if isinstance(v, dict) else None
            if ts is not None and v is not None:
                ts_list.append(float(ts))
                val_list.append(float(v))
        return _weighted_slope(ts_list, val_list)

    def _trend(path: tuple, scale: float, inv: bool) -> float:
        """slope/s → [0,1]; inv=True means lower values are better."""
        s = _slope(path)
        if s is None:
            return 0.5
        t = max(-1.0, min(1.0, s / scale))
        return 0.5 + (-t if inv else t) * 0.5

    return [
        _trend(("latency",),             scale=0.10, inv=True),   # ms/s, lower=better
        _trend(("loss",),                scale=0.01, inv=True),   # %/s,  lower=better
        _trend(("bandwidth", "rx_bps"),  scale=1e4,  inv=False),  # B/s², higher=better
        _trend(("jitter",),              scale=0.05, inv=True),   # ms/s, lower=better
    ]


def _predict_payload(history: list, horizon_seconds: int = 300) -> dict:
    """Return a copy of the latest payload with the _PREDICTABLE fields replaced by
    exponentially weighted linear extrapolations *horizon_seconds* into the future.

    Each history entry must carry a 'timestamp' (Unix seconds) field; entries
    without one are skipped for regression.  Predicted values are blended with
    the current snapshot according to confidence (fewer history points → lean
    toward current value) so that a 2-point history does not produce wild
    extrapolations.  Clamped to physically valid ranges.
    """
    if not history:
        return {}
    payload = dict(history[-1])
    latest_ts = payload.get("timestamp") or time.time()
    target_ts = float(latest_ts) + horizon_seconds

    for path, lo, hi, halflife in _PREDICTABLE:
        # Not where the latest sample has none: a null latency (the check
        # failed) is what marks an interface down, and the extrapolation
        # from the older samples gave it routing weight again.
        current: object = payload
        for key in path:
            current = (current or {}).get(key) if isinstance(current, dict) else None
        if current is None:
            continue
        timestamps: list = []
        values: list = []
        for p in history:
            ts = p.get("timestamp")
            v: object = p
            for key in path:
                v = (v or {}).get(key) if isinstance(v, dict) else None
            if ts is not None and v is not None:
                timestamps.append(float(ts))
                values.append(float(v))

        predicted = _predict_at(timestamps, values, target_ts, halflife_s=halflife)
        if predicted is None:
            continue

        # Confidence blend: fewer points → lean toward current snapshot value.
        n_pts = len(timestamps)
        alpha = 1.0 if n_pts >= 5 else 0.7 if n_pts >= 3 else 0.4
        predicted = alpha * predicted + (1.0 - alpha) * values[-1]

        if lo is not None:
            predicted = max(lo, predicted)
        if hi is not None:
            predicted = min(hi, predicted)

        if len(path) == 1:
            payload[path[0]] = predicted
        else:
            nested = dict(payload.get(path[0]) or {})
            nested[path[1]] = predicted
            payload[path[0]] = nested

    return payload


# ---------------------------------------------------------------------------
# Decision engine — feature extraction (pure Python, no torch required)
# ---------------------------------------------------------------------------

# Each feature is in [0, 1] with higher = better.
FEATURE_NAMES = [
    # --- static features (current snapshot) ---
    "inv_latency",     # 1 - clip(latency ms,          0,   500) / 500
    "inv_loss",        # 1 - clip(loss %,              0,   100) / 100
    "inv_jitter",      # 1 - clip(jitter ms,           0,   500) / 500
    "inv_congestion",  # 1 - clip(congestion.score,    0,   100) / 100
    "rx_bps",          # log1p(rx_bps) / log1p(100 MB/s)  — log scale
    "tx_bps",          # log1p(tx_bps) / log1p(100 MB/s)
    "signal",          # clip(signal.quality,          0,   100) / 100
    "bbr_bw",          # log1p(bbr.bw)  / log1p(100 MB/s)
    "inv_ecn",         # 1 - clip(tc.ecn_mark,         0,  1000) / 1000
    "inv_dropped",     # 1 - clip(tc.dropped,          0,  1000) / 1000
    "inv_rtt_spread",  # 1 - clip(rtt_max-rtt_min ms,  0,   500) / 500  (buffer bloat)
    "signal_rsrp",     # clip(rsrp + 140,              0,    80) / 80   (cellular)
    "signal_sinr",     # clip(sinr  + 20,              0,    50) / 50   (cellular)
    "inv_bbr_min_rtt", # 1 - clip(bbr.min_rtt ms,      0,  2000) / 2000 (clean RTT)
    "inv_predicted_congestion",  # predicted congestion score at +5 min horizon
    "staleness",       # 1.0=fresh (<5 min old), 0.0=stale (≥5 min)
    "inv_latency_std", # 1 - clip(latency std over history, 0, 500 ms) / 500
    # --- trend features (neutral 0.5 when history unavailable) ---
    "trend_latency",   # 0.5=stable, >0.5=improving, <0.5=degrading
    "trend_loss",
    "trend_rx_bps",
    "trend_jitter",
]
N_FEATURES = len(FEATURE_NAMES)

# Per-feature importance priors used to seed all first-layer neurons.
_FEATURE_IMPORTANCES = [
    4.0, 2.5, 1.5, 1.2, 1.0, 1.0, 0.5, 0.8, 0.5, 0.5,  # original 10  (inv_latency raised to 4.0)
    1.5, 0.6, 0.7, 1.0,                                   # new static 4
    1.5,                                                    # inv_predicted_congestion
    1.8, 1.0,                                              # staleness, inv_latency_std
    2.0, 1.5, 0.8, 0.8,                                   # trend 4  (trend_latency raised to 2.0)
]


def _predicted_congestion_feat(cong: dict, history: list) -> float:
    """Return inv_predicted_congestion in [0, 1]: extrapolated score at +5 min.

    Falls back to the current congestion score when history is too sparse.
    Uses the worst (highest) of current and predicted so the penalty is conservative.
    """
    current_score = cong.get("score") if cong else None
    ts_list: list = []
    sc_list: list = []
    for p in history:
        ts = p.get("timestamp")
        s = (p.get("congestion") or {}).get("score")
        if ts is not None and s is not None:
            ts_list.append(float(ts))
            sc_list.append(float(s))

    if len(ts_list) >= 2:
        pred_raw = _linear_predict_at(ts_list, sc_list, ts_list[-1] + PREDICT_HALFLIFE_S,
                                      halflife_s=120.0)
        if pred_raw is not None:
            pred_score = max(0.0, min(100.0, pred_raw))
            # Conservative: use worst of current vs predicted
            if current_score is not None:
                worst = max(float(current_score), pred_score)
            else:
                worst = pred_score
            return max(0.0, 1.0 - worst / 100.0)

    # No history — fall back to current congestion score
    if current_score is not None:
        return max(0.0, 1.0 - min(float(current_score), 100.0) / 100.0)
    return 0.5   # neutral when no congestion data at all


_LOG_BW_MAX = math.log1p(100e6)   # log1p(100 MB/s) — denominator for log-bw features


def _log_bw(bps) -> float:
    """Log-normalize bytes/s: log1p(bps) / log1p(100 MB/s) → [0, 1].

    Provides good discrimination across the full range from 1 Mbps to 100 Mbps,
    unlike linear normalization which compresses slow links near 0.
    """
    if bps is None:
        return 0.0
    return math.log1p(max(0.0, float(bps))) / _LOG_BW_MAX


def _staleness_feat(payload: dict, max_age_s: float = 300.0) -> float:
    """Return 1.0 when the snapshot is fresh, decaying to 0.0 at max_age_s."""
    age_s = _snapshot_age_s(payload)
    if age_s is None:
        return 0.5   # unknown (or unusable) age — neutral
    return max(0.0, 1.0 - age_s / max_age_s)


def _latency_std_feat(history: list) -> float:
    """Return inv_latency_std: 1 - clip(population std of latency, 0, 500 ms) / 500.

    A stable-latency link (low std) scores near 1.0; a jittery link (high std)
    scores near 0.0.  Falls back to 0.5 (neutral) when history is too sparse.
    """
    vals = [float(p["latency"]) for p in history if p.get("latency") is not None]
    if len(vals) < 2:
        return 0.5
    mean = sum(vals) / len(vals)
    std = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals))
    return max(0.0, 1.0 - min(std, 500.0) / 500.0)


def _extract_features(payload: dict, history: Optional[list] = None) -> list:
    """Return an N_FEATURES list of floats in [0, 1] where higher = better.

    Missing values fall back to a neutral 0.5 (or 0.0 / 1.0 where noted).
    Bandwidth features use log normalization (better discrimination for slow links).
    Trend/std features (last 6) are computed from *history* when provided; else 0.5.
    """
    def _n(v, lo, hi, inv=False, default=0.5):
        if v is None:
            return default
        v = max(lo, min(hi, float(v)))
        t = (v - lo) / (hi - lo) if hi != lo else 0.0
        return 1.0 - t if inv else t

    bw   = payload.get("bandwidth")  or {}
    sig  = payload.get("signal")     or {}
    bbr  = payload.get("bbr")        or {}
    tc   = payload.get("tc")         or {}
    cong = payload.get("congestion") or {}

    rtt_min = payload.get("rtt_min")
    rtt_max = payload.get("rtt_max")
    rtt_spread = (
        max(0.0, float(rtt_max) - float(rtt_min))
        if rtt_min is not None and rtt_max is not None
        else None
    )

    static = [
        _n(payload.get("latency"),  0,    500, inv=True),
        _n(payload.get("loss"),     0,    100, inv=True),
        _n(payload.get("jitter"),   0,    500, inv=True),
        _n(cong.get("score"),       0,    100, inv=True),
        _log_bw(bw.get("rx_bps")),           # log-scale, 0.0 when missing
        _log_bw(bw.get("tx_bps")),
        _n(sig.get("quality"),      0,    100, default=0.5),
        _log_bw(bbr.get("bw")),
        _n(tc.get("ecn_mark"),      0,   1000, inv=True, default=1.0),
        _n(tc.get("dropped"),       0,   1000, inv=True, default=1.0),
        # buffer bloat: rtt_max - rtt_min, lower spread = better
        _n(rtt_spread,              0,    500, inv=True),
        # cellular signal: RSRP -140 dBm (worst) … -60 dBm (best)
        _n(sig.get("rsrp"),      -140,   -60),
        # cellular signal: SINR -20 dB (worst) … 30 dB (best)
        _n(sig.get("sinr"),       -20,    30),
        # clean baseline RTT from BBR
        _n(bbr.get("min_rtt"),      0,   2000, inv=True),
        # predicted congestion at +5 min: use extrapolated score when history available
        _predicted_congestion_feat(cong, history or []),
        # metric freshness: stale data should not drive routing decisions
        _staleness_feat(payload),
        # latency stability: low std = predictable link quality
        _latency_std_feat(history or []),
    ]
    return static + _extract_trend_features(history or [])


def _is_interface_down(payload: dict) -> bool:
    """Return True when an interface should not be trusted for routing.
    An empty status is no status, as everywhere else here: it is written
    as the same empty tag as an absent one, and /metrics/report counted
    as up the samples this took for down."""
    status = payload.get("status")
    return bool(status and status != "online") or payload.get("latency") is None


def _valid_history(history: Optional[list]) -> list:
    return [p for p in (history or []) if isinstance(p, dict)]


def _history_span_s(history: list) -> float:
    ts = []
    for p in history:
        value = _as_float(p.get("timestamp"))
        if value is not None:
            ts.append(value)
    return max(ts) - min(ts) if len(ts) >= 2 else 0.0


def _snapshot_age_s(payload: dict) -> Optional[float]:
    ts = payload.get("timestamp")
    if ts is None:
        return None
    try:
        return max(0.0, time.time() - float(ts))
    except (TypeError, ValueError, OverflowError):
        return None


# A snapshot older than this is no longer the interface's state.
_STALE_S = 900


def _is_unroutable(payload: dict) -> bool:
    """Down (_is_interface_down), or its latest snapshot older than
    _STALE_S: the latest-snapshot query reaches back a day, and a WAN whose
    tracker stopped posting kept its routing weight that long, while
    _decision_confidence already said "none" for it. A snapshot without a
    timestamp is taken as current."""
    age_s = _snapshot_age_s(payload)
    return _is_interface_down(payload) or (age_s is not None and age_s > _STALE_S)


def _decision_confidence(payload: dict, history: Optional[list] = None) -> str:
    """Confidence in a routing decision for one interface.

    This reflects data quality, not link quality: fresh data with enough history
    scores high even when the link itself is poor. Down/unreachable interfaces
    are "none" because their route weight is effectively a failover placeholder.
    """
    if _is_interface_down(payload):
        return "none"
    age_s = _snapshot_age_s(payload)
    if age_s is None or age_s > _STALE_S:
        return "none"

    hist = _valid_history(history)
    missing = sum(
        1 for key in ("latency", "loss", "jitter", "rtt_min")
        if payload.get(key) is None
    )
    if age_s > 300 or missing >= 3:
        return "low"
    if len(hist) >= 5 and _history_span_s(hist) >= 120 and missing == 0:
        return "high"
    if len(hist) >= 3 and missing <= 1:
        return "medium"
    return "low"


def _nested_value(payload: dict, path: tuple):
    cur = payload
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _as_float(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _history_slope_per_min(history: list, path: tuple,
                           halflife_s: float = 180.0) -> Optional[float]:
    timestamps: list = []
    values: list = []
    for p in history:
        ts = _as_float(p.get("timestamp"))
        value = _as_float(_nested_value(p, path))
        if ts is not None and value is not None:
            timestamps.append(ts)
            values.append(value)
    if len(timestamps) < 2:
        return None
    slope = _weighted_slope(timestamps, values, halflife_s=halflife_s)
    return slope * 60.0 if slope is not None else None


def _interface_anomalies(payload: dict, history: Optional[list] = None) -> list:
    """Return compact machine-readable anomaly flags for an interface."""
    flags: list = []
    status = payload.get("status")
    if status and status != "online":
        flags.append("offline")
    if payload.get("latency") is None:
        flags.append("unreachable")

    age_s = _snapshot_age_s(payload)
    if age_s is None or age_s > 300:
        flags.append("stale_metrics")

    loss = payload.get("loss")
    jitter = payload.get("jitter")
    cong = (payload.get("congestion") or {}).get("score")
    loss_f = _as_float(loss)
    jitter_f = _as_float(jitter)
    cong_f = _as_float(cong)
    if loss_f is not None and loss_f >= 5.0:
        flags.append("high_loss")
    if jitter_f is not None and jitter_f >= 30.0:
        flags.append("high_jitter")
    if cong_f is not None and cong_f >= 75.0:
        flags.append("high_congestion")

    hist = _valid_history(history)
    if hist:
        # Every sample, as /metrics/report counts them: no status and no
        # latency is down, and dropping those hid the flaps of a router
        # that sends no status.
        states = [not _is_interface_down(p) for p in hist]
        changes = sum(1 for prev, cur in zip(states, states[1:]) if prev != cur)
        if changes >= 2:
            flags.append("flapping")

        # The rows before this snapshot: the history ends with the snapshot
        # itself, and its last gateway was always the current one.
        current_ts = _as_float(payload.get("timestamp"))
        gateways = [
            (p.get("gateway"), p.get("gateway6"))
            for p in hist
            if (p.get("gateway") or p.get("gateway6"))
            and (current_ts is None or (_as_float(p.get("timestamp")) or 0.0) < current_ts)
        ]
        current_gw = (payload.get("gateway"), payload.get("gateway6"))
        if gateways and current_gw != gateways[-1] and (current_gw[0] or current_gw[1]):
            flags.append("gateway_changed")

        slope_loss = _history_slope_per_min(hist, ("loss",))
        slope_jitter = _history_slope_per_min(hist, ("jitter",))
        slope_cong = _history_slope_per_min(hist, ("congestion", "score"), halflife_s=120.0)
        if slope_loss is not None and slope_loss >= 0.25:
            flags.append("rising_loss")
        if slope_jitter is not None and slope_jitter >= 2.0:
            flags.append("rising_jitter")
        if slope_cong is not None and slope_cong >= 2.0:
            flags.append("rising_congestion")

    return sorted(set(flags))


def _interface_insights(user_data: dict, history_data: Optional[dict] = None) -> dict:
    hist = history_data or {}
    return {
        iface: {
            "confidence": _decision_confidence(payload, hist.get(iface)),
            "anomalies": _interface_anomalies(payload, hist.get(iface)),
        }
        for iface, payload in user_data.items()
    }


def _with_interface_insights(user_data: dict, history_data: Optional[dict] = None) -> dict:
    insights = _interface_insights(user_data, history_data)
    return {
        iface: {**payload, **insights.get(iface, {})}
        for iface, payload in user_data.items()
    }


# ---------------------------------------------------------------------------
# Decision engine — DSCP traffic-class routing (pure Python, no torch required)
# ---------------------------------------------------------------------------

# (key, dscp_values, label, {feature_name: importance}, horizon_s) — feature_name
# must be one of FEATURE_NAMES.  Each class re-weights the same [0,1] feature
# vectors used by the learned model with hand-tuned priorities for that traffic
# type, so results are available immediately and don't depend on training data.
# Omitted features get weight 0 for that class.  horizon_s is how far ahead
# _dscp_class_weights forecasts metrics before scoring: short for latency-
# sensitive/real-time classes (react to a spike seconds away), long for bulk
# traffic (smooth over a longer trend rather than chase noise).
_DSCP_CLASSES: list = [
    ("ef",   (46,),         "Voice (EF)",
     {"inv_latency": 3.0, "inv_jitter": 3.0, "inv_loss": 2.0,
      "inv_bbr_min_rtt": 1.5, "inv_rtt_spread": 1.0, "inv_congestion": 1.0,
      "inv_predicted_congestion": 1.0}, 20),
    ("cs5",  (40,),         "Video conferencing (CS5)",
     {"inv_latency": 2.5, "inv_jitter": 2.5, "inv_loss": 1.5,
      "inv_bbr_min_rtt": 1.0, "rx_bps": 1.0, "tx_bps": 1.0}, 30),
    ("af41", (34, 36, 38),  "Streaming video (AF4x)",
     {"rx_bps": 2.0, "bbr_bw": 1.5, "inv_loss": 2.0, "inv_latency": 1.0, "tx_bps": 0.5}, 120),
    ("af31", (26, 28, 30),  "Broadcast video (AF3x)",
     {"rx_bps": 1.5, "bbr_bw": 1.0, "inv_loss": 1.5, "inv_latency": 1.5, "inv_jitter": 1.0}, 120),
    ("cs3",  (24,),         "Signaling (CS3)",
     {"inv_latency": 2.0, "inv_loss": 1.5, "inv_congestion": 1.0}, 30),
    ("af21", (18, 20, 22),  "Low-latency data (AF2x)",
     {"inv_latency": 1.5, "inv_loss": 1.0, "rx_bps": 0.5, "inv_congestion": 0.5}, 180),
    ("af11", (10, 12, 14),  "High-throughput data (AF1x)",
     {"rx_bps": 2.0, "tx_bps": 2.0, "bbr_bw": 1.5, "inv_loss": 1.0}, 300),
    ("cs1",  (8,),          "Bulk / scavenger (CS1)",
     {"rx_bps": 3.0, "tx_bps": 2.0, "bbr_bw": 2.0}, 600),
    ("cs0",  (0,),          "Best effort (default)",
     {"inv_latency": 1.5, "inv_loss": 1.0, "inv_jitter": 0.7,
      "inv_congestion": 1.0, "rx_bps": 0.5, "tx_bps": 0.5}, 300),
    ("cs6",  (48, 56),      "Network control (CS6/CS7)",
     {"inv_latency": 2.0, "inv_loss": 2.0, "inv_congestion": 1.5}, 20),
]

_FEATURE_INDEX: dict = {name: i for i, name in enumerate(FEATURE_NAMES)}

# Weight given to the trained model's/heuristic's global probability when
# blending it into each class's formula score (0 = pure formula, 1 = pure model).
_DSCP_MODEL_BLEND: float = 0.3


def _dscp_class_weights(user_data: dict, history_data: dict, model_probs: dict) -> dict:
    """Score every online WAN interface against each DSCP class profile in _DSCP_CLASSES.

    For each class: forecast that interface's metrics *horizon_s* seconds ahead
    (falls back to the current snapshot when history has fewer than 2 points),
    extract features from the forecast, and combine them with the class's
    importance weights.  The formula score is then blended with *model_probs*
    (the trained model's or heuristic's already cost-adjusted, offline-masked
    probability distribution from the main /metrics/decision computation) at
    _DSCP_MODEL_BLEND, so DSCP scoring benefits from whatever the model has
    learned while staying anchored to the class's own priorities.  Offline
    interfaces (or missing latency) score 0, matching the masking rule used
    elsewhere.  Costed and (re)normalised the same way as the heuristic scorer
    so weights stay comparable and usable directly as nexthop weights.

    Returns {class_key: {dscp, label, horizon_s, weights, scores, best_interface, ranking}}.
    """
    interfaces = list(user_data.keys())
    result: dict = {}
    # Several classes share a horizon. Forecast each interface/horizon only
    # once; the torch path trains one small MLP per predictable metric.
    horizons = {class_info[4] for class_info in _DSCP_CLASSES}
    forecast_cache: dict = {}
    with _forecast_request():
        for iface in interfaces:
            p = user_data[iface]
            hist = history_data.get(iface) or []
            if not _is_interface_down(p) and len(hist) >= 2:
                with _torch_forecasts(len(forecast_cache) < _FORECAST_MAX_TORCH_INTERFACES):
                    forecast_cache[iface] = {
                        horizon_s: _predict_payload(hist, horizon_seconds=horizon_s)
                        for horizon_s in horizons
                    }
    for key, dscp_values, label, profile, horizon_s in _DSCP_CLASSES:
        raw: list = []
        for iface in interfaces:
            p = user_data[iface]
            if _is_unroutable(p):
                raw.append(0.0)
                continue
            hist = history_data.get(iface) or []
            fpayload = forecast_cache.get(iface, {}).get(horizon_s, p)
            feat = _extract_features(fpayload, history=hist)
            raw.append(max(0.0, sum(w * feat[_FEATURE_INDEX[name]] for name, w in profile.items())))

        raw = _apply_cost(raw, interfaces, user_data)

        blended = [
            (1.0 - _DSCP_MODEL_BLEND) * raw[i] + _DSCP_MODEL_BLEND * model_probs.get(iface, raw[i])
            for i, iface in enumerate(interfaces)
        ]
        total = sum(blended)
        blended = [v / total for v in blended] if total > 0 else raw

        ranking = [iface for iface, _ in sorted(zip(interfaces, blended), key=lambda x: x[1], reverse=True)]

        result[key] = {
            "dscp": list(dscp_values),
            "label": label,
            "horizon_s": horizon_s,
            "weights": {iface: max(1, round(blended[i] * 255)) for i, iface in enumerate(interfaces)},
            "scores": {iface: round(blended[i] * 100, 2) for i, iface in enumerate(interfaces)},
            "best_interface": ranking[0] if ranking else None,
            "ranking": ranking,
        }
    return result


def _dscp_by_interface(dscp_classes: dict) -> dict:
    """Invert _dscp_class_weights output: {interface: [class_key, ...]} for every
    class that interface is the best-suited (rank 1) route for."""
    by_iface: dict = {}
    for key, info in dscp_classes.items():
        best = info.get("best_interface")
        if best:
            by_iface.setdefault(best, []).append(key)
    return by_iface


# ---------------------------------------------------------------------------
# Decision engine — PyTorch model (optional, graceful 501 when absent)
# ---------------------------------------------------------------------------

if _TORCH_AVAILABLE:
    class InterfaceScorer(nn.Module):
        """2-hidden-layer MLP scoring WAN interfaces from their feature vectors.

        Input:  (n_interfaces, N_FEATURES) — all features in [0, 1], higher = better
        Output: (n_interfaces,) unnormalized scores
        Apply softmax externally across the interface dimension to get weights.
        Dropout(0.1) regularizes against overfitting on sparse user feedback.
        """
        def __init__(self):
            super().__init__()
            self.net = nn.Sequential(
                nn.Linear(N_FEATURES, 32), nn.ReLU(), nn.Dropout(0.1),
                nn.Linear(32, 16),         nn.ReLU(), nn.Dropout(0.1),
                nn.Linear(16, 1),
            )

        def forward(self, x: "torch.Tensor") -> "torch.Tensor":
            return self.net(x).squeeze(-1)

_decision_model = None
# mtime_ns of the model file this worker last loaded or saved: each uvicorn
# worker holds its own copy of the model, so a newer file (training or
# /metrics/decision/reset done by another worker) is reloaded on next use.
_decision_model_mtime: Optional[int] = None
_model_lock = threading.RLock()
_optimizer = None   # persistent Adam; reset when model is reset


def _make_model():
    """Create a fresh InterfaceScorer with heuristic-informed initial weights.

    All 32 neurons of the first layer are seeded with noisy variants of the
    feature-importance vector so that multiple neurons start near the prior
    rather than only the first one.
    """
    model = InterfaceScorer()
    imp = torch.tensor(_FEATURE_IMPORTANCES, dtype=torch.float32)
    imp = imp / imp.norm()
    with torch.no_grad():
        n_hidden = model.net[0].weight.shape[0]
        for i in range(n_hidden):
            noise = torch.randn_like(imp) * 0.15
            row = imp + noise
            model.net[0].weight.data[i] = row / row.norm().clamp(min=1e-6)
        model.net[0].bias.data.zero_()
        # net[1]=ReLU net[2]=Dropout net[3]=Linear(32,16) net[4]=ReLU net[5]=Dropout net[6]=Linear(16,1)
        # Non-negative: with zero-mean weights here, whether better features
        # raised or lowered the score was a coin flip for each new model
        nn.init.xavier_uniform_(model.net[3].weight)
        model.net[3].weight.data.abs_()
        model.net[3].bias.data.zero_()
        nn.init.xavier_uniform_(model.net[6].weight)
        model.net[6].weight.data.abs_()
        model.net[6].bias.data.zero_()
    model.eval()
    return model


def _model_file_mtime() -> Optional[int]:
    try:
        return os.stat(DECISION_MODEL_FILE).st_mtime_ns
    except OSError:
        return None


def _load_model_file():
    """Return the model saved in DECISION_MODEL_FILE, or None when unusable."""
    try:
        state = torch.load(DECISION_MODEL_FILE, map_location="cpu", weights_only=True)
        saved_in = state.get("net.0.weight", torch.empty(0, 0)).shape[1]
        if saved_in != N_FEATURES:
            LOG.warning(
                "omr_decision: saved model has %d input features but N_FEATURES=%d"
                " – reinitializing (feature set changed)",
                saved_in, N_FEATURES,
            )
            raise ValueError("feature dimension mismatch")
        m = InterfaceScorer()
        m.load_state_dict(state)
        m.eval()
        LOG.info("omr_decision: loaded model from %s", DECISION_MODEL_FILE)
        return m
    except Exception as exc:
        LOG.warning("omr_decision: cannot load model (%s) – reinitializing", exc)
        return None


def _get_model():
    global _decision_model, _decision_model_mtime, _optimizer
    with _model_lock:
        if _decision_model is not None:
            mtime = _model_file_mtime()
            if mtime is None or mtime == _decision_model_mtime:
                return _decision_model
            # Saved by another worker since we loaded it. On a bad file keep
            # the current model rather than retrying at every request.
            _decision_model_mtime = mtime
            m = _load_model_file()
            if m is not None:
                _decision_model = m
                _optimizer = None   # Adam state belongs to the old parameters
                _stats_update(model_loaded_at=time.time())
            return _decision_model
        if os.path.isfile(DECISION_MODEL_FILE):
            mtime = _model_file_mtime()
            m = _load_model_file()
            if m is not None:
                _decision_model = m
                _decision_model_mtime = mtime
                _stats_update(model_loaded_at=time.time())
                return _decision_model
        # No usable file: a new model, saved, under a lock every worker
        # takes. Each worker made its own (randomly seeded) one and kept it
        # to itself, and a router's polls got the weights of each in turn.
        with _file_lock(DECISION_MODEL_FILE + '.lock'):
            m = None
            if os.path.isfile(DECISION_MODEL_FILE):
                mtime = _model_file_mtime()
                m = _load_model_file()   # saved by another worker meanwhile
            if m is not None:
                _decision_model = m
                _decision_model_mtime = mtime
            else:
                _decision_model = _make_model()
                _decision_model_mtime = _model_file_mtime()
                _save_model(_decision_model)
        _stats_update(model_loaded_at=time.time())
        return _decision_model


def ensure_decision_model() -> bool:
    """Make DECISION_MODEL_FILE hold a model this module loads, keeping one
    that already does. For the installer: the model it built itself had
    another feature count and layers, refused at every start. True once
    the file is usable."""
    if not _TORCH_AVAILABLE:
        return False
    _get_model()
    return os.path.isfile(DECISION_MODEL_FILE) and _load_model_file() is not None


def _save_model(model):
    """True once *model* is in DECISION_MODEL_FILE, which every worker
    loads. A failure logged in debug only: /metrics/decision/train answered
    ok, and the workers went on with a model each."""
    global _decision_model_mtime
    tmp = None
    try:
        # Unique temp name: several workers may save at the same time.
        # mkstemp creates it 0600, like the metrics it was trained on.
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(DECISION_MODEL_FILE) + '.',
                                   suffix='.tmp',
                                   dir=os.path.dirname(DECISION_MODEL_FILE) or '.')
        with os.fdopen(fd, 'wb') as f:
            torch.save(model.state_dict(), f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, DECISION_MODEL_FILE)
        tmp = None
        with _model_lock:
            if model is _decision_model:
                # Our own save must not look like another worker's update.
                _decision_model_mtime = _model_file_mtime()
        return True
    except Exception as exc:
        LOG.warning("omr_decision: model not saved, the other workers keep theirs: %s", exc)
        return False
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def _cost_factor(payload: dict) -> float:
    """Return 1/cost so that lower cost → higher score. Neutral (1.0) when absent."""
    # Stored rows may predate input validation: never let a huge or
    # non-numeric cost raise out of an endpoint.
    c = _as_float(payload.get("cost"))
    if c is None or not math.isfinite(c) or c <= 0:
        return 1.0
    factor = 1.0 / c
    return factor if math.isfinite(factor) else 1.0


def _apply_cost(raw: list, interfaces: list, user_data: dict) -> list:
    """Scale raw scores by each interface's cost factor and renormalise."""
    scaled = [raw[i] * _cost_factor(user_data[interfaces[i]]) for i in range(len(interfaces))]
    total = sum(scaled)
    if total == 0.0:
        # Equal shares between the online ones: an idle link scores 0 on a
        # bandwidth-only DSCP class (cs1), and the offline interfaces got
        # their share of it too. Every interface when none is online.
        online = [not _is_unroutable(user_data[iface]) for iface in interfaces]
        if not any(online):
            online = [True] * len(interfaces)
        eq = 1.0 / sum(online) if interfaces else 1.0
        return [eq if up else 0.0 for up in online]
    return [v / total for v in scaled]


def _compute_weights_heuristic(user_data: dict,
                               history_data: Optional[dict] = None) -> dict:
    """Compute interface weights without PyTorch using all available signals.

    Scoring (when online): weighted blend of congestion, latency, loss, jitter,
    signal quality, and ECN marks.  When congestion is available it dominates
    (60 %); otherwise latency + loss carry more weight.  Offline interfaces
    score 0.  Congestion is replaced with the worst of current vs predicted
    (+5 min) when history is available.

    Returns {"probs": {...floats...}, "scores": {...}} for consistency with
    _compute_weights so the route applies EMA and int conversion uniformly.
    """
    _t0 = time.perf_counter()
    interfaces = list(user_data.keys())
    raw: list = []
    for iface in interfaces:
        p = user_data[iface]
        if _is_unroutable(p):
            raw.append(0.0)
            continue

        lat   = float(p["latency"])
        loss  = p.get("loss")
        jitter = p.get("jitter")
        sig_q = (p.get("signal") or {}).get("quality")
        ecn   = (p.get("tc") or {}).get("ecn_mark")
        cong  = (p.get("congestion") or {}).get("score")

        lat_q    = max(0.0, 1.0 - min(lat, 500.0) / 500.0)
        loss_q   = max(0.0, 1.0 - min(float(loss),   100.0) / 100.0) if loss   is not None else 0.5
        jitter_q = max(0.0, 1.0 - min(float(jitter), 500.0) / 500.0) if jitter is not None else 0.5
        signal_q = min(float(sig_q), 100.0) / 100.0                   if sig_q  is not None else 0.5
        ecn_q    = max(0.0, 1.0 - min(float(ecn), 1000.0) / 1000.0)  if ecn    is not None else 1.0

        if cong is not None:
            effective_cong = float(cong)
            hist = (history_data or {}).get(iface, [])
            if len(hist) >= 2:
                pred = _forecast_metric(hist, ("congestion", "score"), _CONGESTION_LEVELS,
                                        hi_clamp=100.0, horizon_s=300,
                                        halflife_s=120.0)["predicted"]
                if pred is not None:
                    effective_cong = max(effective_cong, pred)
            cong_q = max(0.0, 100.0 - effective_cong) / 100.0
            quality = (0.35 * lat_q + 0.30 * cong_q + 0.15 * loss_q
                       + 0.10 * jitter_q + 0.05 * signal_q + 0.05 * ecn_q)
        else:
            quality = (0.50 * lat_q + 0.22 * loss_q + 0.15 * jitter_q
                       + 0.07 * signal_q + 0.06 * ecn_q)

        raw.append(quality)

    raw = _apply_cost(raw, interfaces, user_data)

    elapsed_ms = (time.perf_counter() - _t0) * 1000.0
    _stats_inc("heuristic_count", "heuristic_total_ms", elapsed_ms)
    _stats_update(last_heuristic_ms=round(elapsed_ms, 3))

    return {
        "probs":  {iface: raw[i]               for i, iface in enumerate(interfaces)},
        "scores": {iface: round(raw[i] * 100, 2) for i, iface in enumerate(interfaces)},
    }


def _compute_weights(user_data: dict, explain: bool = False,
                     history_data: Optional[dict] = None) -> dict:
    """Run the scorer against current interface metrics and return weights.

    Interfaces with status != 'online' are masked (score = -inf → weight ≈ 0).
    When all interfaces are offline softmax produces nan; we fall back to equal
    weights so the result is always finite and JSON-serializable.
    Returns {'weights': {...}, 'scores': {...}, optionally 'features': {...}}.

    *history_data* is {interface: [payload, ...]} used to compute trend features.
    When absent or for JSON backend, trend features default to neutral (0.5).
    """
    _t0 = time.perf_counter()
    interfaces = list(user_data.keys())
    hist = history_data or {}
    features = {
        iface: _extract_features(payload, history=hist.get(iface))
        for iface, payload in user_data.items()
    }

    with _model_lock:
        model = _get_model()
        feat_tensor = torch.tensor(
            [features[iface] for iface in interfaces], dtype=torch.float32
        )
        with torch.no_grad():
            scores = model(feat_tensor)
            for idx, iface in enumerate(interfaces):
                if _is_unroutable(user_data[iface]):
                    scores[idx] = float("-inf")
            weights = torch.softmax(scores, dim=0)
        raw_weights = [float(weights[i]) for i in range(len(interfaces))]

    # All-offline edge case: softmax(-inf, …) → 0/0 → nan; use equal fallback.
    if any(math.isnan(w) for w in raw_weights):
        eq = 1.0 / len(interfaces) if interfaces else 1.0
        raw_weights = [eq] * len(interfaces)

    raw_weights = _apply_cost(raw_weights, interfaces, user_data)

    scores_pct = [round(w * 100, 2) for w in raw_weights]

    elapsed_ms = (time.perf_counter() - _t0) * 1000.0
    _stats_inc("inference_count", "inference_total_ms", elapsed_ms)
    _stats_update(last_inference_ms=round(elapsed_ms, 3))

    # Return raw probabilities so the route can EMA them before int conversion.
    result: dict = {
        "probs":  {iface: raw_weights[i]  for i, iface in enumerate(interfaces)},
        "scores": {iface: scores_pct[i]   for i, iface in enumerate(interfaces)},
    }
    if explain:
        result["features"] = {
            iface: dict(zip(FEATURE_NAMES, [round(v, 4) for v in features[iface]]))
            for iface in interfaces
        }
    return result


def _train_step(user_data: dict, target_weights: dict, lr: float,
                history_data: Optional[dict] = None) -> float:
    """One Adam step minimising KL-divergence between predicted and target distributions.

    KL-divergence is the correct loss for softmax outputs against a probability
    target.  The optimizer is persistent across calls so Adam's moment estimates
    accumulate over multiple feedback rounds.  Returns the scalar loss value.
    At least two interfaces are required; returns 0.0 otherwise.
    """
    global _optimizer
    interfaces = list(user_data.keys())
    if len(interfaces) < 2:
        return 0.0

    _t0 = time.perf_counter()
    hist = history_data or {}
    features = {
        iface: _extract_features(payload, history=hist.get(iface))
        for iface, payload in user_data.items()
    }
    feat_tensor_data = [features[iface] for iface in interfaces]
    target_data = [float(target_weights.get(iface, 0.0)) for iface in interfaces]
    if any((not math.isfinite(v)) or v < 0.0 for v in target_data):
        raise ValueError("Target weights must be finite and non-negative")

    with _model_lock:
        model = _get_model()
        if _optimizer is None:
            _optimizer = torch.optim.Adam(model.parameters(), lr=1e-3)
        # Apply user-supplied lr as a clipped one-shot override.
        for pg in _optimizer.param_groups:
            pg["lr"] = max(1e-5, min(0.05, float(lr)))
        feat_tensor = torch.tensor(feat_tensor_data, dtype=torch.float32)
        target = torch.tensor(target_data, dtype=torch.float32)
        total = target.sum()
        if total <= 0:
            raise ValueError("Target weights must assign positive mass to at least one interface")
        target = target / total
        model.train()
        _optimizer.zero_grad()
        log_pred = torch.log_softmax(model(feat_tensor), dim=0)
        # The input is one distribution over the interfaces, not a batch:
        # "batchmean" would divide the KL by the number of interfaces.
        loss = torch.nn.functional.kl_div(log_pred, target, reduction="sum")
        loss.backward()
        _optimizer.step()
        model.eval()
        loss_val = float(loss)

    elapsed_ms = (time.perf_counter() - _t0) * 1000.0
    with _stats_lock:
        _engine_stats["training_count"] += 1
        _engine_stats["training_total_ms"] += elapsed_ms
        _engine_stats["last_training_ms"] = round(elapsed_ms, 3)
        _engine_stats["last_training_loss"] = round(loss_val, 6)
        _engine_stats["cumulative_loss"] += loss_val
    return loss_val


# ---------------------------------------------------------------------------
# Online auto-learning — closed-loop training from observed link quality
# ---------------------------------------------------------------------------

_AUTO_DEFAULTS: dict = {
    "enabled": True,
    "interval": 300,            # seconds between training rounds
    "learning_rate": 1e-4,      # deliberately small: many rounds, slow drift
    "window": 900,              # reward window (s) — 15 min of ~30 s samples
    "min_points": 5,            # samples required per interface
    "sharpen": 4.0,             # reward^sharpen — contrast on flat rewards
    "exploration": 0.0,         # probability of perturbing one decision
    "exploration_scale": 0.15,  # log-normal sigma of the perturbation
    "min_available_mb": 512,    # skip the round if less RAM than this is free (small VPS guard)
}

# Watchdog: after this many consecutive non-finite or divergent losses the
# model is reset to its heuristic initialisation. The loss is the KL divergence
# (nats) of one routing distribution: 5.0 means the model gives the interface
# the reward prefers around e^-5 of the traffic.
_AUTO_MAX_LOSS: float = 5.0
_AUTO_BAD_STREAK_LIMIT: int = 3
_auto_bad_streak: int = 0

_AUTO_CFG_TTL: float = 60.0
_auto_cfg_cache: dict = {"ts": 0.0, "cfg": None}
# A toggle the config file could not take (see _auto_set_enabled), with the
# file's mtime then: applied over each reload of it until the process
# restarts, one is persisted, or the file is written again (a toggle another
# worker persisted, an edit: this worker forced its stale one forever).
_auto_enabled_override: Optional[tuple] = None

# Per-interface history points fetched per round (window / 30 s poll ≈ 30).
_AUTO_HISTORY_LIMIT: int = 240


def _config_mtime() -> Optional[int]:
    try:
        return os.stat(OMR_CONFIG_FILE).st_mtime_ns
    except OSError:
        return None


def _auto_cfg(force: bool = False) -> dict:
    """Return the sanitised auto_learning config block (cached for 60 s, or
    until the config file changes: a toggle received by another worker, the
    leader one maybe, was seen a minute later)."""
    global _auto_enabled_override
    now = time.time()
    cached = _auto_cfg_cache["cfg"]
    mtime = _config_mtime()
    if not force and cached is not None and now - _auto_cfg_cache["ts"] < _AUTO_CFG_TTL \
            and mtime == _auto_cfg_cache.get("mtime"):
        return cached

    raw: dict = {}
    try:
        with open(OMR_CONFIG_FILE) as f:
            raw = _parse_admin_config(f).get("auto_learning")
    except Exception as exc:
        LOG.debug("omr_auto: config read: %s", exc)
    # "auto_learning": true raised at raw.get (every /metrics/decision a
    # 500, the learning loop dead), and false was taken for "unset"
    if isinstance(raw, bool):
        raw = {"enabled": raw}
    elif not isinstance(raw, dict):
        raw = {}

    def _num(key, lo, hi, cast=float):
        try:
            return max(lo, min(hi, cast(raw.get(key, _AUTO_DEFAULTS[key]))))
        except (TypeError, ValueError, OverflowError):   # int(1e999)
            return _AUTO_DEFAULTS[key]

    def _bool(key):
        v = raw.get(key, _AUTO_DEFAULTS[key])
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in ("1", "true", "yes", "on")
        return bool(v)

    cfg = {
        "enabled":           _bool("enabled"),
        "interval":          _num("interval",          60,   86400, int),
        "learning_rate":     _num("learning_rate",     1e-6, 0.05),
        "window":            _num("window",            120,  86400, int),
        "min_points":        _num("min_points",        2,    1000,  int),
        "sharpen":           _num("sharpen",           1.0,  16.0),
        "exploration":       _num("exploration",       0.0,  0.5),
        "exploration_scale": _num("exploration_scale", 0.01, 1.0),
        "min_available_mb":  _num("min_available_mb",  0,    1_000_000, int),
    }
    if _auto_enabled_override is not None:
        wanted, override_mtime = _auto_enabled_override
        if mtime != override_mtime:
            _auto_enabled_override = None
        else:
            cfg["enabled"] = wanted
    _auto_cfg_cache["ts"] = now
    _auto_cfg_cache["cfg"] = cfg
    _auto_cfg_cache["mtime"] = mtime
    return cfg


def _available_memory_mb() -> Optional[float]:
    """Currently available system memory in MiB, or None if it can't be read.

    Uses /proc/meminfo's MemAvailable (kernel-estimated, accounts for
    reclaimable cache) rather than MemFree, which underestimates what's
    actually usable. Linux-only; returns None elsewhere so the caller treats
    the check as "unknown" and does not block on it.
    """
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) / 1024.0
    except Exception as exc:
        LOG.debug("omr_auto: could not read /proc/meminfo: %s", exc)
    return None


def _auto_reward(history: list, min_points: int = 5) -> Optional[float]:
    """Observed quality of one interface over a history window → [0, 1].

    Built from load-independent signals only (loss, BBR min_rtt fallback
    rtt_min, jitter) so that steering traffic toward an interface does not
    mechanically degrade its own reward (feedback-loop confounding).  The
    result is scaled by availability: the fraction of samples where the
    interface was online and reachable.  Missing metrics fall back to the
    usual neutral 0.5.  Returns None with fewer than *min_points* samples
    (interface excluded from this training round).
    """
    samples = [p for p in history if isinstance(p, dict)]
    if len(samples) < min_points:
        return None

    online = [
        p for p in samples
        if not (p.get("status") and p.get("status") != "online")
        and p.get("latency") is not None
    ]
    availability = len(online) / len(samples)
    if not online:
        return 0.0

    def _mean(values: list) -> Optional[float]:
        vals = [float(v) for v in values if v is not None]
        return sum(vals) / len(vals) if vals else None

    loss_m   = _mean([p.get("loss") for p in online])
    jitter_m = _mean([p.get("jitter") for p in online])
    rtt_m    = _mean([
        (p.get("bbr") or {}).get("min_rtt")
        if (p.get("bbr") or {}).get("min_rtt") is not None
        else (p.get("rtt_min") if p.get("rtt_min") is not None else p.get("latency"))
        for p in online
    ])

    # Tighter clamps than the feature extractor: 15 %+ loss / 60 ms+ jitter are
    # already "severe", so the reward must separate links well below that.
    loss_q   = max(0.0, 1.0 - min(loss_m,  20.0)  / 20.0)  if loss_m   is not None else 0.5
    rtt_q    = max(0.0, 1.0 - min(rtt_m,   500.0) / 500.0) if rtt_m    is not None else 0.5
    jitter_q = max(0.0, 1.0 - min(jitter_m, 100.0) / 100.0) if jitter_m is not None else 0.5

    return availability * (0.40 * loss_q + 0.35 * rtt_q + 0.25 * jitter_q)


def _auto_targets(rewards: dict, sharpen: float = 4.0) -> Optional[dict]:
    """Turn per-interface rewards into a training target distribution.

    Applies a power sharpening (reward^sharpen) so that two decent links with
    close rewards still produce a non-flat target; _train_step normalises.
    Returns None when no interface earned a positive reward.
    """
    targets = {iface: max(0.0, float(r)) ** sharpen for iface, r in rewards.items()}
    if sum(targets.values()) <= 0.0:
        return None
    return targets


def _auto_watchdog(loss: float):
    """Reset the model after repeated divergent/non-finite training losses."""
    global _auto_bad_streak, _decision_model, _optimizer
    if math.isfinite(loss) and loss <= _AUTO_MAX_LOSS:
        _auto_bad_streak = 0
        return
    _auto_bad_streak += 1
    if _auto_bad_streak < _AUTO_BAD_STREAK_LIMIT:
        return
    LOG.warning("omr_auto: watchdog reset after %d divergent losses (last=%.4f)",
                _auto_bad_streak, loss)
    with _model_lock:
        _decision_model = _make_model()
        _optimizer = None
        _save_model(_decision_model)
    with _stats_lock:
        _engine_stats["auto_resets"] += 1
        _engine_stats["model_resets"] += 1
        _engine_stats["model_loaded_at"] = time.time()
    _auto_bad_streak = 0


# Users whose metrics may train the shared model when omr-admin-config.json
# lists none (standalone wrapper); the standalone adds its own user here.
TRUSTED_TRAINING_USERS: set = {"admin", "openmptcprouter"}


def _trusted_training_users() -> set:
    """Usernames whose self-reported metrics may train the shared model.

    The model scores every user's interfaces, so samples come only from
    accounts the VPS owner controls: the admins (permissions "admin") and
    the main router (userid 0, "openmptcprouter" by default). Metrics are
    stored under the posting user's name and only an admin may post for
    another name, so other tenants cannot write under these names.
    """
    try:
        with open(OMR_CONFIG_FILE) as f:
            users = (_parse_admin_config(f).get("users") or [{}])[0]
    except Exception as exc:
        LOG.debug("omr_auto: config read: %s", exc)
        users = {}
    trusted = {
        name for name, info in users.items()
        if isinstance(info, dict)
        and (info.get("permissions") == "admin" or str(info.get("userid")) == "0")
    } if isinstance(users, dict) else set()
    return trusted or set(TRUSTED_TRAINING_USERS)


def _auto_learn_round(cfg: Optional[dict] = None) -> dict:
    """One background training round over the trusted users with stored metrics.

    For each trusted user (see _trusted_training_users): fetch per-interface
    history over the reward window, compute observed rewards, and run one
    fine-tuning step against the sharpened reward distribution.  Returns a
    summary dict (also folded into stats).
    Silently does nothing without PyTorch or with the JSON backend.
    """
    cfg = cfg or _auto_cfg()
    summary = {"trained": 0, "skipped": 0}
    if not _TORCH_AVAILABLE or isinstance(_get_backend(), JSONBackend):
        return summary

    # Other tenants' data never trains the shared model, nor is it read: every
    # router's latest rows, each round, to train on one or two users
    for username in sorted(_trusted_training_users()):
        user_data = _read_user(username)
        if not user_data:
            continue   # no metrics posted
        if not isinstance(user_data, dict) or len(user_data) < 2:
            summary["skipped"] += 1
            continue

        rewards: dict = {}
        history_data: dict = {}
        histories = _read_histories(username, user_data, cfg["window"], _AUTO_HISTORY_LIMIT)
        for iface in user_data:
            hist = histories.get(iface, [])
            reward = _auto_reward(hist, min_points=cfg["min_points"])
            if reward is not None:
                rewards[iface] = reward
                history_data[iface] = hist

        targets = _auto_targets(rewards, sharpen=cfg["sharpen"]) if len(rewards) >= 2 else None
        if targets is None:
            summary["skipped"] += 1
            continue

        sub_data = {iface: user_data[iface] for iface in rewards}
        try:
            loss = _train_step(sub_data, targets, cfg["learning_rate"],
                               history_data=history_data)
        except Exception as exc:
            LOG.warning("omr_auto: training step failed for %s: %s", username, exc)
            summary["skipped"] += 1
            continue
        _auto_watchdog(loss)
        summary["trained"] += 1
        with _stats_lock:
            _engine_stats["auto_train_count"] += 1
            _engine_stats["last_auto_loss"] = round(loss, 6)

    if summary["trained"]:
        with _model_lock:
            _save_model(_get_model())
    with _stats_lock:
        _engine_stats["auto_rounds"] += 1
        _engine_stats["auto_skipped"] += summary["skipped"]
        _engine_stats["last_auto_round_at"] = time.time()
        auto_state = {k: _engine_stats[k] for k in _AUTO_STATE_KEYS}
    tmp = AUTO_STATE_FILE + '.tmp'
    try:
        with open(tmp, 'w') as f:
            json.dump(auto_state, f)
        os.replace(tmp, AUTO_STATE_FILE)
    except OSError as exc:
        LOG.debug("omr_auto: %s not written (%s)", AUTO_STATE_FILE, exc)
    LOG.debug("omr_auto: round done — trained=%d skipped=%d",
              summary["trained"], summary["skipped"])
    return summary


_auto_task = None   # asyncio.Task of the background loop, None when not running
# Descriptor holding the auto-learning leader flock, None when not the leader.
_auto_leader_fd: Optional[int] = None


def _auto_leader() -> bool:
    """True when this process runs the auto-learning rounds.

    Every uvicorn worker starts the loop, but only the one holding a
    non-blocking flock trains: the others would race on the same model file.
    The lock is kept until stop_auto_learning() or process exit, and the
    other workers retry at every round, so a dead leader gets replaced.
    """
    global _auto_leader_fd
    if _auto_leader_fd is not None:
        return True
    path = os.path.join(os.path.dirname(DECISION_MODEL_FILE), '.omr-auto-learning.lock')
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        LOG.debug("omr_auto: cannot open %s (%s), running unlocked", path, exc)
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return False
    except OSError as exc:
        os.close(fd)
        LOG.debug("omr_auto: cannot lock %s (%s), running unlocked", path, exc)
        return True
    _auto_leader_fd = fd
    return True


def _auto_release_leader():
    global _auto_leader_fd
    if _auto_leader_fd is not None:
        with contextlib.suppress(OSError):
            os.close(_auto_leader_fd)
        _auto_leader_fd = None


async def _auto_learn_loop():
    """Background loop: sleep interval, then run one round when enabled.

    The config is re-read every iteration so 'enabled' and tuning parameters
    take effect within one interval, without restarting the service. Also
    skips the round — rather than starting a training pass PyTorch would
    need real memory for — when available RAM is below min_available_mb;
    this is re-checked every interval, so a round resumes automatically once
    memory frees up, without needing a restart.
    """
    LOG.info("omr_auto: background auto-learning loop started")
    while True:
        # Out of the try below, an error here ended the loop for good
        try:
            interval = _auto_cfg()["interval"]
        except Exception as exc:
            LOG.warning("omr_auto: config unusable (%s), default interval", exc)
            interval = _AUTO_DEFAULTS["interval"]
        await asyncio.sleep(interval)
        # Read after the sleep: read before it, a round ran once more after
        # auto-learning was disabled.
        try:
            cfg = _auto_cfg()
        except Exception as exc:
            LOG.warning("omr_auto: config unusable (%s), round skipped", exc)
            continue
        if not cfg["enabled"]:
            continue
        if not _auto_leader():
            LOG.debug("omr_auto: another worker runs auto-learning, skipping round")
            continue
        available_mb = _available_memory_mb()
        if available_mb is not None and available_mb < cfg["min_available_mb"]:
            LOG.info("omr_auto: skipping round — %.0f MB available < %.0f MB required",
                      available_mb, cfg["min_available_mb"])
            continue
        try:
            await asyncio.to_thread(_auto_learn_round, cfg)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            LOG.warning("omr_auto: round failed: %s", exc)


def start_auto_learning():
    """Start the background auto-learning task (call from an async context).

    Returns the asyncio.Task, or None when PyTorch is unavailable.  The loop
    itself is a no-op while auto_learning.enabled is false or the backend has
    no history (JSON), so starting it unconditionally is cheap.
    """
    global _auto_task
    if not _TORCH_AVAILABLE:
        LOG.debug("omr_auto: PyTorch not installed — auto-learning unavailable")
        return None
    if _auto_task is not None and not _auto_task.done():
        return _auto_task
    cfg = _auto_cfg(force=True)
    LOG.info("omr_auto: auto-learning %s (interval=%ds lr=%g window=%ds min_available_mb=%d)",
             "ENABLED" if cfg["enabled"] else "disabled (config)",
             cfg["interval"], cfg["learning_rate"], cfg["window"], cfg["min_available_mb"])
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        LOG.warning("omr_auto: no running event loop — auto-learning not started")
        return None
    _auto_task = loop.create_task(_auto_learn_loop())
    return _auto_task


def stop_auto_learning():
    """Cancel the background auto-learning task if it is running."""
    global _auto_task
    if _auto_task is not None:
        _auto_task.cancel()
        _auto_task = None
    _auto_release_leader()


def _auto_set_enabled(enabled: bool) -> bool:
    """Toggle auto-learning at runtime and persist it to the admin config.

    The in-memory config cache is updated immediately so the change takes
    effect on the next loop iteration even when the config file cannot be
    written (read-only filesystem, missing file); in that degraded case the
    toggle lasts until the next process restart (in this worker only), or
    until the file is written again, and a warning is logged.
    Returns True when the config file was successfully updated.
    """
    global _auto_enabled_override
    persisted = False
    try:
        with _config_write_lock():
            with open(OMR_CONFIG_FILE) as f:
                cfg_file = _parse_admin_config(f)
            block = cfg_file.get("auto_learning")
            # "auto_learning": true (see _auto_cfg) raised at the assignment
            if not isinstance(block, dict):
                block = {}
            block["enabled"] = bool(enabled)
            cfg_file["auto_learning"] = block
            tmp = '{}.tmp.{}.{}'.format(OMR_CONFIG_FILE, os.getpid(), threading.get_ident())
            try:
                # Created 0600: never group/world readable, not even before the chmod.
                with open(tmp, 'w', opener=lambda file, flags: os.open(file, flags, 0o600)) as f:
                    json.dump(cfg_file, f, indent=4)
                    f.write('\n')
                    try:
                        f.flush()
                        os.fsync(f.fileno())
                    except (OSError, ValueError, AttributeError):
                        pass  # fsync is best effort
                # Owner-only: the config holds user passwords and VPN keys, and
                # os.replace would otherwise give it this tmp file's 0644.
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, OMR_CONFIG_FILE)
                persisted = True
            finally:
                if os.path.exists(tmp):
                    os.remove(tmp)
    except Exception as exc:
        LOG.warning("omr_auto: could not persist auto_learning.enabled=%s: %s",
                    bool(enabled), exc)

    # runtime effect even if persistence failed: the 60 s reload of the
    # file put the old value back
    _auto_enabled_override = None
    if not persisted:
        _auto_enabled_override = (bool(enabled), _config_mtime())
    cfg = _auto_cfg(force=True)
    cfg["enabled"] = bool(enabled)
    _auto_cfg_cache["cfg"] = cfg
    _auto_cfg_cache["ts"] = time.time()
    _auto_cfg_cache["mtime"] = _config_mtime()
    LOG.info("omr_auto: auto-learning %s via API (persisted=%s)",
             "enabled" if enabled else "disabled", persisted)
    return persisted


def _auto_status() -> dict:
    """Current auto-learning status block for the API/diagnostics."""
    return {
        **_auto_cfg(),
        "task_running": _auto_task is not None and not _auto_task.done(),
        "leader": _auto_leader_fd is not None,
        "torch_available": _TORCH_AVAILABLE,
        "history_backend": not isinstance(_get_backend(), JSONBackend),
    }


def _maybe_explore(probs: dict) -> dict:
    """Occasionally perturb the decision so the model observes counterfactuals.

    With probability auto_learning.exploration, each interface probability is
    multiplied by a log-normal factor (sigma = exploration_scale) and the
    distribution renormalised.  Applied after EMA smoothing and never fed back
    into the EMA state, so a perturbed decision does not bias later ones.
    No-op when auto-learning or exploration is disabled.
    """
    cfg = _auto_cfg()
    eps = cfg["exploration"]
    if not cfg["enabled"] or eps <= 0.0 or len(probs) < 2 or random.random() >= eps:
        return probs
    noisy = {
        iface: max(0.0, float(p)) * math.exp(random.gauss(0.0, cfg["exploration_scale"]))
        for iface, p in probs.items()
    }
    total = sum(noisy.values())
    if total <= 0.0:
        return probs
    with _stats_lock:
        _engine_stats["exploration_count"] += 1
    return {iface: v / total for iface, v in noisy.items()}


# ---------------------------------------------------------------------------
# Engine diagnostics helpers
# ---------------------------------------------------------------------------

def _model_meta() -> dict:
    """Return static metadata about the decision model (no inference)."""
    meta: dict = {"torch_available": _TORCH_AVAILABLE}
    if not _TORCH_AVAILABLE:
        return meta

    file_bytes: Optional[int] = None
    if os.path.isfile(DECISION_MODEL_FILE):
        try:
            file_bytes = os.path.getsize(DECISION_MODEL_FILE)
        except OSError:
            pass  # size stays unknown
    meta["model_file_bytes"] = file_bytes

    param_count: Optional[int] = None
    try:
        m = _get_model()
        param_count = sum(p.numel() for p in m.parameters())
    except Exception:
        pass  # model not loadable, count stays unknown
    meta["model_parameters"] = param_count
    meta["model_loaded_at"] = _engine_stats.get("model_loaded_at")
    return meta


_INFLUX_METRIC_PREFIXES = (
    # InfluxDB 3.x (IOx / Rust) process metrics exposed via /metrics
    "process_resident_memory_bytes",
    "process_virtual_memory_bytes",
    "process_cpu_seconds_total",
    "iox_catalog_",
    "iox_ingester_",
    "iox_querier_",
    "iox_write_",
    "iox_read_",
    "iox_wal_",
    # InfluxDB 2.x (Go) equivalents
    "influxdb_",
    "go_memstats_",
    "go_gc_",
    "storage_",
    "queryd_",
    "http_api_",
)


def _parse_prometheus_metrics(text: str) -> dict:
    """Parse a Prometheus /metrics text payload into {metric_name: value}.

    Only lines that start with a known prefix and are not comments are kept.
    Label sets are collapsed by keeping only the first occurrence of each base name.
    """
    result: dict = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not any(line.startswith(p) for p in _INFLUX_METRIC_PREFIXES):
            continue
        # metric_name{labels} value [timestamp]  OR  metric_name value [timestamp]
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        name_labels, value_str = parts[0], parts[1]
        base = name_labels.split("{")[0]
        if base in result:
            continue
        try:
            result[base] = float(value_str)
        except ValueError:
            pass  # not a numeric sample
    return result


def _fetch_influx_metrics(influx_url: str, token: str, timeout: int = 5) -> dict:
    """Fetch Prometheus metrics from InfluxDB's /metrics endpoint.

    Returns a filtered dict of metric_name → float, or an error key on failure.
    """
    url = influx_url.rstrip("/") + "/metrics"
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", f"Token {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return {"error": f"HTTP {resp.status}"}
            return _parse_prometheus_metrics(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.URLError as exc:
        # Details stay in the log: this dict is returned by /metrics/engine
        LOG.debug("InfluxDB metrics fetch failed: %s", exc)
        return {"error": "InfluxDB metrics endpoint unreachable"}
    except Exception as exc:
        LOG.debug("InfluxDB metrics fetch failed: %s", exc)
        return {"error": "InfluxDB metrics fetch failed"}


_INFLUX_CONFIG_PATHS = [
    # InfluxDB 3.x
    "/etc/influxdb3/config.toml",
    "/etc/influxdb3.toml",
    # InfluxDB 2.x
    "/etc/influxdb/config.toml",
    "/etc/influxdb/influxdb.conf",
]

_INFLUX_DATA_DIRS = [
    # InfluxDB 3.x defaults
    "/var/lib/influxdb3",
    # InfluxDB 2.x default
    "/var/lib/influxdb",
]


def _find_influx_data_dir() -> Optional[str]:
    """Return the InfluxDB data directory by reading config or trying defaults."""
    # Try to extract from config files (TOML key  data-dir  or  path)
    for cfg_path in _INFLUX_CONFIG_PATHS:
        if not os.path.isfile(cfg_path):
            continue
        try:
            with open(cfg_path) as f:
                for line in f:
                    line = line.strip()
                    # Match:  data-dir = "/some/path"  or  path = "/some/path"
                    for key in ("data-dir", "data_dir", "path"):
                        if line.startswith(key):
                            parts = line.split("=", 1)
                            if len(parts) == 2:
                                val = parts[1].strip().strip('"').strip("'")
                                if val and os.path.isdir(val):
                                    return val
        except OSError:
            pass  # unreadable config, try the next one

    for d in _INFLUX_DATA_DIRS:
        if os.path.isdir(d):
            return d
    return None


def _dir_size_bytes(path: str) -> int:
    """Return total bytes of all regular files under *path* (follows no symlinks)."""
    total = 0
    try:
        for dirpath, _, filenames in os.walk(path):
            for fname in filenames:
                try:
                    total += os.path.getsize(os.path.join(dirpath, fname))
                except OSError:
                    pass  # file vanished while walking
    except OSError:
        pass  # unreadable directory, report what was summed
    return total


def _backend_meta() -> dict:
    """Return storage backend stats."""
    backend = _get_backend()
    if isinstance(backend, JSONBackend):
        size: Optional[int] = None
        try:
            size = sum(entry.stat().st_size for entry in os.scandir(METRICS_DIR)
                       if entry.name.endswith('.json')) if os.path.isdir(METRICS_DIR) else 0
        except OSError:
            pass  # size stays unknown
        return {"backend": "json", "file_bytes": size, "file_path": METRICS_DIR}

    # InfluxDB backend — read config to get URL + token, then fetch /metrics
    influx_cfg: dict = {}
    try:
        with open(OMR_CONFIG_FILE) as f:
            influx_cfg = _parse_admin_config(f).get("influxdb") or {}
    except Exception:
        pass  # no influxdb settings, use the defaults
    url   = influx_cfg.get("url", "")
    token = influx_cfg.get("token", "")
    bucket = influx_cfg.get("bucket", "omr_metrics")
    result: dict = {"backend": "influxdb", "url": url, "bucket": bucket}

    data_dir = _find_influx_data_dir()
    result["data_dir"] = data_dir
    result["data_dir_bytes"] = _dir_size_bytes(data_dir) if data_dir else None

    if url:
        result["influxdb_metrics"] = _fetch_influx_metrics(url, token)
    return result


def _engine_diagnostics() -> dict:
    """Assemble the full engine diagnostics snapshot."""
    with _stats_lock:
        stats = dict(_engine_stats)
    if _auto_leader_fd is None:
        # Not the worker that trains: the leader's counters
        try:
            with open(AUTO_STATE_FILE) as f:
                leader_stats = json.load(f)
            stats.update({k: leader_stats[k] for k in _AUTO_STATE_KEYS if k in leader_stats})
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    # Derived averages (avoid ZeroDivision)
    ic = stats["inference_count"]
    hc = stats["heuristic_count"]
    tc = stats["training_count"]
    stats["avg_inference_ms"]  = round(stats["inference_total_ms"]  / ic, 3) if ic else None
    stats["avg_heuristic_ms"]  = round(stats["heuristic_total_ms"]  / hc, 3) if hc else None
    stats["avg_training_ms"]   = round(stats["training_total_ms"]   / tc, 3) if tc else None
    stats["avg_training_loss"] = round(stats["cumulative_loss"]      / tc, 6) if tc else None

    return {
        "model":   _model_meta(),
        "runtime": stats,
        "storage": _backend_meta(),
        "auto_learning": _auto_status(),
    }


def _validate_feedback_weights(user_data: dict, weights: Dict[str, float]) -> dict:
    """Validate free-form training weights against known interfaces.

    Accepts partial mappings but requires at least one known interface to carry
    a strictly positive finite weight.
    """
    target_weights: dict = {}
    total = 0.0
    for iface in user_data:
        value = float(weights.get(iface, 0.0))
        if not math.isfinite(value):
            raise ValueError(f"Invalid weight for interface: {iface}")
        if value < 0.0:
            raise ValueError(f"Negative weight not allowed for interface: {iface}")
        target_weights[iface] = value
        total += value
    if total <= 0.0:
        raise ValueError("Provide at least one positive weight for a known interface")
    return target_weights


# ---------------------------------------------------------------------------
# Prometheus text-format serialiser
# ---------------------------------------------------------------------------

def _prom_label(value) -> str:
    """Escape a label value as the Prometheus text format requires."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _to_prometheus_text(all_data: dict) -> str:
    """Serialise {username: {interface: payload}} to Prometheus text format 0.0.4.

    Only gauge metrics are emitted (all WAN metrics are instantaneous snapshots).
    Missing fields are silently omitted so sparse payloads produce no NaN lines.
    """
    now = time.time()

    # (metric_name, help_string, list_of_(labels_str, value))
    _metrics: list = [
        ("omr_interface_online",
         "1 if the WAN interface is online 0 otherwise", []),
        ("omr_latency_ms",
         "WAN interface latency in milliseconds", []),
        ("omr_loss_percent",
         "WAN interface packet loss in percent", []),
        ("omr_jitter_ms",
         "WAN interface jitter in milliseconds", []),
        ("omr_rtt_min_ms",
         "WAN interface minimum RTT in milliseconds", []),
        ("omr_rtt_max_ms",
         "WAN interface maximum RTT in milliseconds", []),
        ("omr_rx_bps",
         "WAN interface receive throughput in bytes per second", []),
        ("omr_tx_bps",
         "WAN interface transmit throughput in bytes per second", []),
        ("omr_congestion_score",
         "WAN interface congestion score 0 to 100", []),
        ("omr_signal_quality",
         "WAN interface signal quality in percent", []),
        ("omr_bbr_bw_bps",
         "WAN interface BBR bandwidth estimate in bytes per second", []),
        ("omr_data_age_seconds",
         "Seconds since the latest WAN interface sample was recorded", []),
        ("omr_interface_anomaly",
         "WAN interface anomaly flag, labelled by anomaly name", []),
    ]
    (_, _, online_s), (_, _, lat_s), (_, _, loss_s), (_, _, jitter_s), \
    (_, _, rtt_min_s), (_, _, rtt_max_s), (_, _, rx_s), (_, _, tx_s), \
    (_, _, cong_s), (_, _, sig_s), (_, _, bbr_s), (_, _, age_s), \
    (_, _, anomaly_s) = _metrics

    for username, ifaces in all_data.items():
        for iface, p in ifaces.items():
            lbl = f'username="{_prom_label(username)}",interface="{_prom_label(iface)}"'
            # the decision engine's rule: online with no latency is down
            # (weight 0), and the gauge said 1, no alert ever fired
            online_s.append((lbl, 0 if _is_interface_down(p) else 1))
            ts = _as_float(p.get("timestamp"))
            if ts is not None and math.isfinite(ts):
                age_s.append((lbl, round(now - ts, 1)))
            for key, store in (
                ("latency",  lat_s),
                ("loss",     loss_s),
                ("jitter",   jitter_s),
                ("rtt_min",  rtt_min_s),
                ("rtt_max",  rtt_max_s),
            ):
                v = p.get(key)
                if v is not None:
                    store.append((lbl, v))
            bw = p.get("bandwidth") or {}
            if bw.get("rx_bps") is not None:
                rx_s.append((lbl, bw["rx_bps"]))
            if bw.get("tx_bps") is not None:
                tx_s.append((lbl, bw["tx_bps"]))
            cong = p.get("congestion") or {}
            if cong.get("score") is not None:
                cong_s.append((lbl, cong["score"]))
            sig = p.get("signal") or {}
            if sig.get("quality") is not None:
                sig_s.append((lbl, sig["quality"]))
            bbr = p.get("bbr") or {}
            if bbr.get("bw") is not None:
                bbr_s.append((lbl, bbr["bw"]))
            for anomaly in _interface_anomalies(p):
                anomaly_s.append((f'{lbl},anomaly="{_prom_label(anomaly)}"', 1))

    lines: list = []
    for name, help_text, samples in _metrics:
        if not samples:
            continue
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        for lbl, val in samples:
            lines.append(f"{name}{{{lbl}}} {val}")
    return "\n".join(lines) + "\n" if lines else "# no data\n"


# ---------------------------------------------------------------------------
# Router factory — avoids circular imports with omradmin.py
# ---------------------------------------------------------------------------

class _MetricsRoute(APIRoute):
    """Answer 422 without echoing the rejected input.

    FastAPI's default handler puts each invalid value in the response, and a
    rejected NaN/Infinity cannot be JSON encoded: the client got a 500.
    """

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def route_handler(request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                detail = [
                    {key: err[key] for key in ("type", "loc", "msg") if key in err}
                    for err in exc.errors()
                ]
                return JSONResponse(status_code=422, content={"detail": detail})

        return route_handler


def create_router(get_current_user, get_current_active_user, User) -> APIRouter:
    """Return an APIRouter with /metrics and /metrics/decision endpoints.

    Every endpoint depends on get_current_active_user so a disabled account
    is refused on reads as well as writes; get_current_user is kept in the
    signature for callers.
    """
    router = APIRouter(route_class=_MetricsRoute)

    # ---- metrics storage endpoints ----------------------------------------

    @router.get('/metrics', summary="Get stored router metrics for the current user")
    async def get_metrics(
        username: Optional[str] = Query(None),
        interface: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        target = username if current_user.permissions == "admin" and username else current_user.username
        user_data = await asyncio.to_thread(_read_user, target)
        user_data = _with_interface_insights(user_data)
        if interface:
            return user_data.get(interface, {})
        return user_data

    @router.post('/metrics', summary="Store router metrics for one WAN interface")
    async def set_metrics(
        metrics: InterfaceMetrics,
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        target = username if current_user.permissions == "admin" and username else current_user.username
        payload = metrics.model_dump()
        now = int(time.time())
        # Latest-snapshot and staleness logic trust this timestamp: a router
        # with a clock far off would pin its sample as "latest" for good.
        # Keep accepting it, stamped with the receive time instead.
        if payload.get('timestamp') is None or abs(payload['timestamp'] - now) > _MAX_CLOCK_SKEW_S:
            payload['timestamp'] = now
        if not _metrics_post_allowed(target, payload['interface']):
            raise HTTPException(status_code=429, detail="Metrics posted too often for this interface")
        accepted = await asyncio.to_thread(_accept_interface, target, payload['interface'])
        if not accepted:
            _metrics_post_forget(target, payload['interface'])
            raise HTTPException(
                status_code=422,
                detail=f"Too many interfaces for this user (max {MAX_INTERFACES_PER_USER})",
            )
        written = await asyncio.to_thread(_write_interface, target, payload)
        if written is False:
            raise HTTPException(status_code=503, detail="Metrics storage unavailable")
        return {'result': 'ok'}

    @router.get('/metrics/all', summary="Get stored metrics for all users (admin only)")
    async def get_all_metrics(current_user: User = Depends(get_current_active_user)):
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        return await asyncio.to_thread(_read_all)

    @router.get('/metrics/user', summary="Get current user profile and metrics DB stats")
    async def get_user_info(
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        """Return metrics DB statistics for the user: entry count, first/last seen
        timestamps and known WAN interfaces.
        With the JSON backend entry_count equals the number of interfaces
        (only the latest snapshot per interface is stored).
        """
        target = username if current_user.permissions == "admin" and username else current_user.username
        stats = await asyncio.to_thread(_user_stats, target)
        return {"username": target, **stats}

    _501_history = JSONResponse(
        status_code=501,
        content={"error": "History not available with JSON backend", "hint": "Configure InfluxDB in omr-admin-config.json"},
    )

    @router.get('/metrics/history', summary="Get historical metrics for WAN interfaces (InfluxDB only)")
    async def get_metrics_history(
        interface: Optional[str] = Query(None, description="WAN interface name; omit to get all interfaces"),
        since: str = Query("1h", description="How far back to look: 15m 30m 1h 6h 12h 24h 2d 7d 30d or seconds"),
        limit: int = Query(1000, ge=1, le=HISTORY_MAX_ROWS, description="Maximum number of data points"),
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        if isinstance(_get_backend(), JSONBackend):
            return _501_history
        target = username if current_user.permissions == "admin" and username else current_user.username
        since_seconds = _parse_since(since)
        return await asyncio.to_thread(_history_slot, _read_history, target, interface, since_seconds, limit)

    @router.get('/metrics/report',
                summary="Availability report: uptime, outages and latency/loss/jitter per WAN interface (InfluxDB only)")
    async def get_metrics_report(
        interface: Optional[str] = Query(None, description="WAN interface name; omit to get all interfaces"),
        since: str = Query("7d", description="Report window: 1h 6h 12h 24h 2d 7d 30d or seconds"),
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        if isinstance(_get_backend(), JSONBackend):
            return _501_history
        target = username if current_user.permissions == "admin" and username else current_user.username
        since_seconds = _parse_since(since)
        return await asyncio.to_thread(_history_slot, _build_report, target, interface, since_seconds)

    # ---- decision endpoints -----------------------------------------------

    _501 = JSONResponse(
        status_code=501,
        content={"error": "PyTorch not installed", "hint": "pip install torch"},
    )

    @router.get('/metrics/decision', summary="Get model-assigned weight for each WAN interface")
    async def get_decision(
        username: Optional[str] = Query(None),
        explain: bool = Query(False, description="Include per-interface feature breakdown"),
        predict: bool = Query(False, description="Extrapolate metrics forward in time before scoring"),
        horizon: int = Query(300, ge=1, le=86400, description="Prediction horizon in seconds (default 300 = 5 min)"),
        preemptive: bool = Query(True, description="Fetch history to penalise rising congestion before it peaks"),
        dscp: bool = Query(False, description="Include per-DSCP-traffic-class interface weighting (dscp_classes, dscp_by_interface)"),
        current_user: User = Depends(get_current_active_user),
    ):
        target = username if current_user.permissions == "admin" and username else current_user.username
        user_data = await asyncio.to_thread(_read_user, target)
        if not user_data:
            return {}

        history_data: dict = {}
        has_history_backend = not isinstance(_get_backend(), JSONBackend)

        if predict:
            def _fetch_predicted():
                predicted = {}
                hist_by_iface = {}
                # 50 points only: a day back at most, horizon=86400 had
                # InfluxDB rank 10 days of rows at each poll
                histories = _read_histories(target, user_data, min(max(horizon * 10, 3600), 86400), 50)
                with _forecast_request():
                    for iface in user_data:
                        hist = histories.get(iface, [])
                        if len(hist) >= 2:
                            with _torch_forecasts(len(hist_by_iface) < _FORECAST_MAX_TORCH_INTERFACES):
                                predicted[iface] = _predict_payload(hist, horizon_seconds=horizon)
                            hist_by_iface[iface] = hist   # reuse for trend and congestion features
                        else:
                            predicted[iface] = user_data[iface]
                return predicted, hist_by_iface
            user_data, history_data = await asyncio.to_thread(_fetch_predicted)
        elif preemptive and has_history_backend:
            history_data = await asyncio.to_thread(_read_histories, target, user_data, 3600, 60)

        if not _TORCH_AVAILABLE:
            result = await asyncio.to_thread(
                _compute_weights_heuristic, user_data, history_data=history_data
            )
        else:
            result = await asyncio.to_thread(
                _compute_weights, user_data, explain=explain, history_data=history_data
            )

        # EMA on raw probabilities (floats) then convert to [1, 255] integers.
        # Exploration (when auto-learning is on) perturbs after EMA so the
        # deviation is actually expressed, without polluting the EMA state.
        # In a thread: the EMA state's flock and file I/O held up the loop.
        # Kept only from the router's own plain polls: an admin's
        # ?username=X every few seconds wiped the smoothing out, and the
        # predict=true weights were mixed into the plain ones.
        ema_probs = await asyncio.to_thread(_apply_ema, target, result.get("probs", {}),
                                            target == current_user.username and not predict)
        smoothed_probs = _maybe_explore(ema_probs)
        int_weights = {iface: max(1, round(p * 255)) for iface, p in smoothed_probs.items()}
        output = {k: v for k, v in result.items() if k != "probs"}

        if dscp:
            dscp_classes = await asyncio.to_thread(
                _dscp_class_weights, user_data, history_data or {}, result.get("probs", {})
            )
            output["dscp_classes"] = dscp_classes
            output["dscp_by_interface"] = _dscp_by_interface(dscp_classes)

        insights = _interface_insights(user_data, history_data)
        return {
            **output,
            "weights": int_weights,
            "confidence": {iface: data["confidence"] for iface, data in insights.items()},
            "anomalies": {iface: data["anomalies"] for iface, data in insights.items()},
        }

    @router.get('/metrics/quality/forecast',
                summary="Combined quality forecast: congestion, loss, jitter and RTT per WAN interface")
    async def get_quality_forecast(
        horizon: int = Query(300, ge=30, le=3600,
                             description="Prediction horizon in seconds (default 300 = 5 min)"),
        since: str = Query("1h", description="History window: 15m 30m 1h 6h 12h 24h or seconds"),
        limit: int = Query(100, ge=10, le=1000,
                           description="Maximum history points per interface"),
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        """Return a combined quality forecast for every WAN interface.

        Each interface entry contains four sub-objects — congestion, loss, jitter, rtt —
        each with: current / current_level / predicted / predicted_level /
        trend / slope_per_min / eta_severe_s / eta_high_s / eta_moderate_s / confidence.
        RTT levels: none (<50 ms), low (<100 ms), moderate (<200 ms), high (<500 ms), severe (≥500 ms).

        Works with the JSON backend but returns confidence="none" for all metrics
        (only a single snapshot is available).
        """
        target = username if current_user.permissions == "admin" and username else current_user.username
        user_data = await asyncio.to_thread(_read_user, target)
        if not user_data:
            return {}

        since_seconds = _parse_since(since)

        def _build_forecasts():
            result: dict = {}
            # limit is per interface: 32 of them x 1000, 3 times what
            # /metrics/history may read
            histories = _read_histories(target, user_data, since_seconds,
                                        max(1, min(limit, HISTORY_MAX_ROWS // len(user_data))))
            with _forecast_request():
                for index, iface in enumerate(user_data):
                    hist = histories.get(iface)
                    if not hist:
                        snap = user_data[iface]
                        hist = [snap] if snap.get("timestamp") is not None else []
                    with _torch_forecasts(index < _FORECAST_MAX_TORCH_INTERFACES):
                        result[iface] = _iface_forecast(hist)
            return result

        def _iface_forecast(hist):
            return {
                "congestion": _forecast_metric(
                    hist, ("congestion", "score"), _CONGESTION_LEVELS,
                    hi_clamp=100.0, stable_slope_per_min=0.5, horizon_s=horizon,
                    halflife_s=120.0,
                ),
                "loss": _forecast_metric(
                    hist, ("loss",), _LOSS_THRESHOLDS,
                    hi_clamp=100.0, stable_slope_per_min=0.1, horizon_s=horizon,
                    halflife_s=180.0,
                ),
                "jitter": _forecast_metric(
                    hist, ("jitter",), _JITTER_THRESHOLDS,
                    hi_clamp=None, stable_slope_per_min=0.5, horizon_s=horizon,
                    halflife_s=180.0,
                ),
                "rtt": _forecast_metric(
                    hist, ("rtt_min",), _RTT_THRESHOLDS,
                    hi_clamp=None, stable_slope_per_min=2.0, horizon_s=horizon,
                    halflife_s=180.0,
                ),
            }

        return await asyncio.to_thread(_build_forecasts)

    @router.post('/metrics/decision/train',
                 summary="Submit interface quality feedback to fine-tune the scorer")
    async def train_decision(
        feedback: DecisionFeedback,
        username: Optional[str] = Query(None),
        current_user: User = Depends(get_current_active_user),
    ):
        if not _TORCH_AVAILABLE:
            return _501
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        target = username if username else current_user.username
        user_data = await asyncio.to_thread(_read_user, target)
        if not user_data:
            raise HTTPException(status_code=404, detail="No metrics stored for this user")

        if feedback.best_interface:
            if feedback.best_interface not in user_data:
                raise HTTPException(
                    status_code=422,
                    detail=f"Unknown interface: {feedback.best_interface}",
                )
            target_weights = {
                iface: (1.0 if iface == feedback.best_interface else 0.0)
                for iface in user_data
            }
        elif feedback.weights:
            try:
                target_weights = _validate_feedback_weights(user_data, feedback.weights)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        else:
            raise HTTPException(status_code=422, detail="Provide 'best_interface' or 'weights'")

        history_data: dict = {}
        if not isinstance(_get_backend(), JSONBackend):
            history_data = await asyncio.to_thread(_read_histories, target, user_data, 3600, 60)

        def _train_and_save():
            loss_value = _train_step(
                user_data,
                target_weights,
                feedback.learning_rate,
                history_data=history_data,
            )
            # Under the lock, as the auto-learning round and the resets: a
            # reset or a round meanwhile had its model written over, or
            # saved this one half trained.
            with _model_lock:
                saved = _save_model(_get_model())
            return loss_value, saved

        loss, saved = await asyncio.to_thread(_train_and_save)
        if not saved:
            raise HTTPException(status_code=503, detail="Model trained but not saved: the other workers keep theirs")
        return {"result": "ok", "loss": round(loss, 6)}

    @router.post('/metrics/decision/reset',
                 summary="Reset the scorer to heuristic initialization (admin only)")
    async def reset_decision(current_user: User = Depends(get_current_active_user)):
        if not _TORCH_AVAILABLE:
            return _501
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        def _reset():
            global _decision_model, _optimizer
            with _model_lock:
                _decision_model = _make_model()
                _optimizer = None   # force a fresh Adam for the new model
                return _save_model(_decision_model)

        # _model_lock waits on a training round, and the save fsyncs: in a
        # thread, the loop answered nothing meanwhile.
        saved = await asyncio.to_thread(_reset)
        with _stats_lock:
            _engine_stats["model_resets"] += 1
            _engine_stats["model_loaded_at"] = time.time()
        if not saved:
            raise HTTPException(status_code=503, detail="Model reset but not saved: the other workers keep theirs")
        return {"result": "ok"}

    @router.get('/metrics/decision/auto',
                summary="Online auto-learning status (admin only)")
    async def get_auto_learning(current_user: User = Depends(get_current_active_user)):
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        return {"auto_learning": _auto_status()}

    @router.post('/metrics/decision/auto',
                 summary="Enable or disable online auto-learning (admin only)")
    async def set_auto_learning(
        toggle: AutoLearningToggle,
        current_user: User = Depends(get_current_active_user),
    ):
        """Toggle the closed-loop auto-learning at runtime.

        The choice is persisted to omr-admin-config.json (survives restarts)
        and applied immediately.  Enabling also (re)starts the background task
        when possible; disabling leaves the task idling so a later enable is
        instant — the loop trains nothing while disabled.
        """
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        # The config flock is omr-admin's too, held through its long
        # operations: waited for in a thread, not on the event loop.
        persisted = await asyncio.to_thread(_auto_set_enabled, toggle.enabled)
        if toggle.enabled:
            start_auto_learning()
        return {
            "result": "ok",
            "persisted": persisted,
            "auto_learning": _auto_status(),
        }

    # ---- Prometheus scrape endpoint -----------------------------------------

    @router.get('/metrics/prometheus',
                summary="All WAN metrics in Prometheus text format (admin only)")
    async def get_prometheus_metrics(current_user: User = Depends(get_current_active_user)):
        from starlette.responses import PlainTextResponse
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        all_data = await asyncio.to_thread(_read_all)
        return PlainTextResponse(
            content=_to_prometheus_text(all_data),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    # ---- engine diagnostics endpoint ----------------------------------------

    @router.get('/metrics/engine',
                summary="Decision engine and storage backend diagnostics (admin only)")
    async def get_engine_diagnostics(current_user: User = Depends(get_current_active_user)):
        if current_user.permissions != "admin":
            raise HTTPException(status_code=403, detail="Admin only")
        # disk usage, the model file, a backend query: not on the event loop
        return await asyncio.to_thread(_engine_diagnostics)

    return router
