"""
Unit tests for the omr_metrics optional module.

The router posts one interface payload per call (via the 040-metrics
post-tracking hook on the OpenMPTCProuter device).  Tests cover:

  - Authentication requirement
  - Per-user isolation (regular user vs. admin ?username= override)
  - Per-interface storage and retrieval
  - Timestamp auto-fill when the router omits it
  - Full-signal payloads (modem, wifi, BBR, congestion, TC)
  - Admin-only /metrics/all endpoint
  - Backend selection (JSON default, InfluxDB when configured)
"""

import builtins
import contextlib
import json
import math
import os
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

# Capture the real open/replace before any autouse fixture can shadow them.
_REAL_OPEN = builtins.open
_REAL_REPLACE = os.replace
_REAL_REMOVE = os.remove

import omr_metrics
from conftest import ADMIN_USER, RW_USER, omr_admin, app

# ---------------------------------------------------------------------------
# Sample payloads — mirror 040-metrics JSON output
# ---------------------------------------------------------------------------

_WAN = {
    "interface": "wan",
    "device": "eth0",
    "status": "online",
    "status_msg": "",
    "device_ip": "1.2.3.4",
    "device_ip6": "",
    "gateway": "1.2.3.1",
    "gateway6": "",
    "cost": 10,
    "latency": 25.0,
    "rtt_min": 20.0,
    "rtt_max": 35.0,
    "loss": 0.0,
    "jitter": 1.5,
    "signal": {
        "quality": None, "operator": None, "state": None, "type": None,
        "rssi": None, "rsrp": None, "rsrq": None, "sinr": None,
    },
    "wifi": {
        "ssid": None, "bssid": None, "mode": None, "channel": None,
        "signal": None, "noise": None, "bitrate": None,
        "quality": None, "quality_max": None,
    },
    "tc": {
        "qdisc": "fq_codel", "sent_bytes": 12345, "sent_pkts": 100,
        "dropped": 0, "overlimits": 0, "requeues": 0,
        "backlog_bytes": 0, "backlog_pkts": 0, "ecn_mark": 0,
        "drop_overlimit": 0, "flows": None, "throttled": None,
        "flows_plimit": None, "new_flow_count": None,
    },
    "bbr": {
        "bw": None, "pacing_rate": None, "delivery_rate": None,
        "cwnd": None, "min_rtt": None, "retrans": None,
    },
    "congestion": {"score": 5, "level": "none"},
    "bandwidth": {"rx_bytes": 1_000_000, "tx_bytes": 500_000, "rx_bps": 1024, "tx_bps": 2048},
    # current: an older snapshot is no longer routable (_is_unroutable)
    "timestamp": int(time.time()),
}

_WAN2 = {**_WAN, "interface": "wan2", "device": "eth1", "device_ip": "5.6.7.8"}

_MODEM_WAN = {
    **_WAN,
    "interface": "modem0",
    "device": "wwan0",
    "signal": {
        "quality": 75.0, "operator": "OperatorName", "state": "registered",
        "type": "modemmanager", "rssi": -65.0, "rsrp": -95.0, "rsrq": -10.0, "sinr": 12.0,
    },
}

_WIFI_WAN = {
    **_WAN,
    "interface": "wlan0",
    "device": "wlan0",
    "signal": {"quality": 85, "operator": None, "state": None, "type": "wifi",
               "rssi": -55.0, "rsrp": None, "rsrq": None, "sinr": None},
    "wifi": {
        "ssid": "MyNetwork", "bssid": "AA:BB:CC:DD:EE:FF", "mode": "Client",
        "channel": 6, "signal": -55, "noise": -90, "bitrate": "72.2 MBit/s",
        "quality": 55, "quality_max": 70,
    },
}

_BBR_WAN = {
    **_WAN,
    "bbr": {
        "bw": 5_000_000, "pacing_rate": 4_800_000, "delivery_rate": 4_500_000,
        "cwnd": 32, "min_rtt": 20.5, "retrans": 3,
    },
    "congestion": {"score": 42, "level": "moderate"},
}



def _hist_all(hist, ifaces=("wan", "wan2")):
    """_read_history answering *hist* for each interface: every interface
    is read in one query (interface None)."""
    return lambda username, iface, since, limit: dict.fromkeys(ifaces, hist) if iface is None else hist

def _no_ts(payload: dict) -> dict:
    return {k: v for k, v in payload.items() if k != "timestamp"}


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def reset_backend(tmp_path, monkeypatch):
    """Reset backend, decision-model, EMA and auto-learning state between tests."""
    # the EMAs the workers share: not the machine's /run
    monkeypatch.setattr(omr_metrics, "EMA_STATE_FILE", str(tmp_path / "weight-ema.json"))
    monkeypatch.setattr(omr_metrics, "AUTO_STATE_FILE", str(tmp_path / "auto-learning.json"))
    # nor its removed users' cutoffs
    monkeypatch.setattr(omr_metrics, "PURGED_USERS_FILE", str(tmp_path / "purged.json"))
    # nor its JSON snapshots: run as root on a VPS, a test wrote the real ones
    monkeypatch.setattr(omr_metrics, "METRICS_FILE", str(tmp_path / "omr-metrics.json"))
    monkeypatch.setattr(omr_metrics, "METRICS_DIR", str(tmp_path / "omr-metrics"))
    monkeypatch.setattr(omr_metrics, "_purged_cache", {"key": None, "data": {}})
    # nor its decision model: a fresh one is saved now
    monkeypatch.setattr(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "omr-decision-model.pt"))
    orig_backend = omr_metrics._backend
    orig_model  = omr_metrics._decision_model
    orig_ema    = dict(omr_metrics._weight_ema)
    omr_metrics._backend        = None
    omr_metrics._decision_model = None
    omr_metrics._decision_model_mtime = None
    omr_metrics._weight_ema     = {}
    omr_metrics._auto_cfg_cache = {"ts": 0.0, "cfg": None}
    omr_metrics._auto_bad_streak = 0
    omr_metrics._iface_cache.clear()
    yield
    omr_metrics._backend        = orig_backend
    omr_metrics._decision_model = orig_model
    omr_metrics._decision_model_mtime = None
    omr_metrics._weight_ema     = orig_ema
    omr_metrics._auto_cfg_cache = {"ts": 0.0, "cfg": None}
    omr_metrics._auto_bad_streak = 0
    omr_metrics._iface_cache.clear()


@pytest.fixture
def admin_client(admin_client):
    app.dependency_overrides[omr_admin.get_current_active_user] = lambda: ADMIN_USER
    yield admin_client
    app.dependency_overrides.pop(omr_admin.get_current_active_user, None)


@pytest.fixture
def user_client(user_client):
    app.dependency_overrides[omr_admin.get_current_active_user] = lambda: RW_USER
    yield user_client
    app.dependency_overrides.pop(omr_admin.get_current_active_user, None)


# ===========================================================================
# EMA smoothing
# ===========================================================================

class TestApplyEma:
    def test_offline_probability_bypasses_previous_ema(self):
        assert omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5}) == {
            "wan": 0.5, "wan2": 0.5,
        }

        result = omr_metrics._apply_ema("alice", {"wan": 1.0, "wan2": 0.0})

        assert result == {"wan": 1.0, "wan2": 0.0}

    def test_shared_by_the_workers(self):
        # One worker answered the last poll, another this one: each kept
        # its own average, and the router got the two in turn.
        omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5})
        omr_metrics._weight_ema = {}   # the other worker's memory
        result = omr_metrics._apply_ema("alice", {"wan": 0.8, "wan2": 0.2})
        assert result == pytest.approx({"wan": 0.59, "wan2": 0.41})

    def test_unreadable_state_falls_back_to_the_workers_own(self):
        with open(omr_metrics.EMA_STATE_FILE, "w") as f:   # noqa: SIM115 (real file under tmp_path)
            f.write("{")
        omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5})
        result = omr_metrics._apply_ema("alice", {"wan": 0.8, "wan2": 0.2})
        assert result == pytest.approx({"wan": 0.59, "wan2": 0.41})

    def test_blend_not_kept_when_not_saved(self):
        omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5})
        assert omr_metrics._apply_ema("alice", {"wan": 0.8, "wan2": 0.2}, save=False) == \
            pytest.approx({"wan": 0.59, "wan2": 0.41})
        # the next one blends with the kept 0.5/0.5, not with 0.59/0.41
        assert omr_metrics._apply_ema("alice", {"wan": 0.8, "wan2": 0.2}) == \
            pytest.approx({"wan": 0.59, "wan2": 0.41})

    @pytest.mark.parametrize("client,query,saved", [("user_client", "", True),
                                                    ("user_client", "?predict=true", False),
                                                    ("admin_client", "?username=openmptcprouter", False)])
    def test_kept_only_from_the_routers_own_plain_polls(self, request, client, query, saved):
        # an admin polling ?username=X wiped the smoothing out, and the
        # predict=true weights were mixed into the plain ones
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", return_value=[]),
            patch.object(omr_metrics, "_apply_ema", return_value={"wan": 1.0}) as ema,
        ):
            request.getfixturevalue(client).get("/metrics/decision" + query)
        assert ema.call_args.args[2] is saved

    def test_interface_removal_renormalises_remaining_probabilities(self):
        omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5})

        result = omr_metrics._apply_ema("alice", {"wan": 1.0})

        assert result == {"wan": 1.0}


# ===========================================================================
# GET /metrics
# ===========================================================================

class TestGetMetrics:
    def test_returns_empty_when_no_metrics_stored(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={}):
            r = user_client.get("/metrics")
        assert r.status_code == 200
        assert r.json() == {}

    def test_returns_stored_interfaces_for_current_user(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}):
            r = user_client.get("/metrics")
        assert r.status_code == 200
        assert r.json()["wan"]["latency"] == 25.0

    def test_filters_by_interface_query_param(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}):
            r = user_client.get("/metrics?interface=wan2")
        assert r.status_code == 200
        assert r.json()["interface"] == "wan2"

    def test_unknown_interface_returns_empty(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}):
            r = user_client.get("/metrics?interface=missing")
        assert r.status_code == 200
        assert r.json() == {}

    def test_read_user_called_with_correct_username(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={}) as mock_ru:
            user_client.get("/metrics")
        mock_ru.assert_called_once_with("openmptcprouter")

    def test_admin_can_query_another_user(self, admin_client):
        with patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}) as mock_ru:
            r = admin_client.get("/metrics?username=openmptcprouter")
        assert r.status_code == 200
        mock_ru.assert_called_once_with("openmptcprouter")

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.get("/metrics")
        assert r.status_code == 403


# ===========================================================================
# POST /metrics
# ===========================================================================

class TestPostMetrics:
    def _post(self, client, payload, **query):
        url = "/metrics"
        if query:
            url += "?" + "&".join(f"{k}={v}" for k, v in query.items())
        return client.post(url, json=payload)

    def test_stores_interface_and_returns_ok(self, user_client):
        with patch.object(omr_metrics, "_write_interface") as mock_wi:
            r = self._post(user_client, _WAN)
        assert r.status_code == 200
        assert r.json() == {"result": "ok"}
        mock_wi.assert_called_once()
        username, payload = mock_wi.call_args.args
        assert username == "openmptcprouter"
        assert payload["interface"] == "wan"

    def test_fills_timestamp_when_absent(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        before = int(time.time())
        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _no_ts(_WAN))
        after = int(time.time())

        ts = captured["payload"]["timestamp"]
        assert before <= ts <= after

    def test_keeps_existing_timestamp_when_provided(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        router_ts = int(time.time()) - 120   # within the accepted clock skew
        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, {**_WAN, "timestamp": router_ts})

        assert captured["payload"]["timestamp"] == router_ts

    def test_future_timestamp_stamped_now(self, user_client):
        """Within the skew but ahead: it stayed the latest sample, aged 0,
        over the ones sent once NTP put the router's clock back."""
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, {**_WAN, "timestamp": int(time.time()) + 250})
        assert captured["payload"]["timestamp"] <= int(time.time())

    def test_multiple_interfaces_stored_separately(self, user_client):
        calls = []

        def fake_write(username, payload):
            calls.append((username, payload["interface"]))

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _WAN)
            self._post(user_client, _WAN2)

        assert ("openmptcprouter", "wan") in calls
        assert ("openmptcprouter", "wan2") in calls

    def test_stores_modem_signal_fields(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _MODEM_WAN)

        sig = captured["payload"]["signal"]
        assert sig["type"] == "modemmanager"
        assert sig["rsrp"] == -95.0
        assert sig["operator"] == "OperatorName"

    def test_stores_wifi_fields(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _WIFI_WAN)

        wifi = captured["payload"]["wifi"]
        assert wifi["ssid"] == "MyNetwork"
        assert wifi["channel"] == 6
        assert wifi["noise"] == -90

    def test_stores_bbr_and_congestion_fields(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _BBR_WAN)

        assert captured["payload"]["bbr"]["bw"] == 5_000_000
        assert captured["payload"]["bbr"]["min_rtt"] == 20.5
        assert captured["payload"]["congestion"]["score"] == 42
        assert captured["payload"]["congestion"]["level"] == "moderate"

    def test_stores_tc_fields(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _WAN)

        tc = captured["payload"]["tc"]
        assert tc["qdisc"] == "fq_codel"
        assert tc["sent_bytes"] == 12345
        assert tc["ecn_mark"] == 0

    def test_stores_bandwidth_fields(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            self._post(user_client, _WAN)

        bw = captured["payload"]["bandwidth"]
        assert bw["rx_bytes"] == 1_000_000
        assert bw["rx_bps"] == 1024

    def test_admin_can_post_for_another_user(self, admin_client):
        with patch.object(omr_metrics, "_write_interface") as mock_wi:
            r = self._post(admin_client, _WAN, username="openmptcprouter")
        assert r.status_code == 200
        username, _ = mock_wi.call_args.args
        assert username == "openmptcprouter"

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.post("/metrics", json=_WAN)
        assert r.status_code == 403

    def test_posted_too_often_refused(self, user_client):
        # a router posting in a loop rewrote and fsynced the shared file at
        # each one, starving every other router
        with (
            patch.object(omr_metrics, "METRICS_POST_MIN_INTERVAL_S", 2.0),
            patch.object(omr_metrics, "_write_interface") as write,
        ):
            assert user_client.post("/metrics", json=_WAN).status_code == 200
            assert user_client.post("/metrics", json=_WAN).status_code == 429
            # another interface is not
            assert user_client.post("/metrics", json={**_WAN, "interface": "wan2"}).status_code == 200
        assert write.call_count == 2

    def test_storage_failure_returns_503(self, user_client):
        with patch.object(omr_metrics, "_write_interface", return_value=False):
            r = self._post(user_client, _WAN)
        assert r.status_code == 503
        assert r.json()["detail"] == "Metrics storage unavailable"

    def test_missing_interface_field_returns_422(self, user_client):
        bad = {k: v for k, v in _WAN.items() if k != "interface"}
        with patch.object(omr_metrics, "_write_interface"):
            r = self._post(user_client, bad)
        assert r.status_code == 422


# ===========================================================================
# GET /metrics/all
# ===========================================================================

class TestGetAllMetrics:
    def test_admin_gets_all_users(self, admin_client):
        store = {"openmptcprouter": {"wan": _WAN}, "user2": {"wan": _WAN2}}
        with patch.object(omr_metrics, "_read_all", return_value=store):
            r = admin_client.get("/metrics/all")
        assert r.status_code == 200
        data = r.json()
        assert "openmptcprouter" in data
        assert "user2" in data

    def test_non_admin_gets_403(self, user_client):
        with patch.object(omr_metrics, "_read_all", return_value={}):
            r = user_client.get("/metrics/all")
        assert r.status_code == 403

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.get("/metrics/all")
        assert r.status_code == 403

    def test_returns_empty_dict_when_no_data(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value={}):
            r = admin_client.get("/metrics/all")
        assert r.status_code == 200
        assert r.json() == {}


# ===========================================================================
# GET /metrics/prometheus
# ===========================================================================

class TestGetPrometheusMetrics:
    _STORE = {"openmptcprouter": {"wan": _WAN, "wwan0": _MODEM_WAN}}

    def test_admin_gets_200(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert r.status_code == 200

    def test_non_admin_gets_403(self, user_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = user_client.get("/metrics/prometheus")
        assert r.status_code == 403

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.get("/metrics/prometheus")
        assert r.status_code == 403

    def test_content_type_is_prometheus(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert "text/plain" in r.headers["content-type"]
        assert "0.0.4" in r.headers["content-type"]

    def test_empty_store_returns_no_data_comment(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value={}):
            r = admin_client.get("/metrics/prometheus")
        assert r.status_code == 200
        assert "# no data" in r.text

    def test_response_contains_interface_online_metric(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert "omr_interface_online" in r.text

    def test_response_contains_latency_metric(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert "omr_latency_ms" in r.text

    def test_labels_include_username_and_interface(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert 'username="openmptcprouter"' in r.text
        assert 'interface="wan"' in r.text

    def test_each_metric_has_help_and_type_lines(self, admin_client):
        with patch.object(omr_metrics, "_read_all", return_value=self._STORE):
            r = admin_client.get("/metrics/prometheus")
        assert "# HELP omr_latency_ms" in r.text
        assert "# TYPE omr_latency_ms gauge" in r.text


# ===========================================================================
# _to_prometheus_text — unit tests
# ===========================================================================

class TestToPrometheusText:
    def _make_store(self, **iface_overrides):
        return {"user1": {"wan": {**_WAN, **iface_overrides}}}

    def test_empty_store_returns_no_data_comment(self):
        assert omr_metrics._to_prometheus_text({}) == "# no data\n"

    def test_online_interface_emits_1(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        line = next(l for l in text.splitlines()
                    if "omr_interface_online" in l and not l.startswith("#"))
        assert line.endswith(" 1")

    def test_offline_interface_emits_0(self):
        text = omr_metrics._to_prometheus_text(
            self._make_store(status="offline"))
        line = next(l for l in text.splitlines()
                    if "omr_interface_online" in l and not l.startswith("#"))
        assert line.endswith(" 0")

    def test_error_status_emits_0(self):
        text = omr_metrics._to_prometheus_text(
            self._make_store(status="ERROR"))
        line = next(l for l in text.splitlines()
                    if "omr_interface_online" in l and not l.startswith("#"))
        assert line.endswith(" 0")

    def test_online_without_latency_emits_0(self):
        # weight 0 for the decision engine: the gauge said 1, no alert fired
        text = omr_metrics._to_prometheus_text(self._make_store(status="online", latency=None))
        line = next(l for l in text.splitlines()
                    if "omr_interface_online" in l and not l.startswith("#"))
        assert line.endswith(" 0")

    def test_latency_value_present(self):
        text = omr_metrics._to_prometheus_text(self._make_store(latency=42.5))
        assert "omr_latency_ms" in text
        assert "42.5" in text

    def test_null_latency_omitted(self):
        text = omr_metrics._to_prometheus_text(self._make_store(latency=None))
        assert "omr_latency_ms" not in text

    def test_loss_value_present(self):
        text = omr_metrics._to_prometheus_text(self._make_store(loss=1.5))
        assert "omr_loss_percent" in text
        assert "1.5" in text

    def test_congestion_score_present(self):
        store = {"u": {"wan": {**_WAN, "congestion": {"score": 55, "level": "moderate"}}}}
        text = omr_metrics._to_prometheus_text(store)
        assert "omr_congestion_score" in text
        assert "55" in text

    def test_signal_quality_present_for_modem(self):
        store = {"u": {"wwan0": _MODEM_WAN}}
        text = omr_metrics._to_prometheus_text(store)
        assert "omr_signal_quality" in text

    def test_signal_quality_absent_for_wired(self):
        store = {"u": {"wan": {**_WAN, "signal": {**_WAN["signal"], "quality": None}}}}
        text = omr_metrics._to_prometheus_text(store)
        assert "omr_signal_quality" not in text

    def test_bbr_bw_present_for_bbr_interface(self):
        store = {"u": {"wan": _BBR_WAN}}
        text = omr_metrics._to_prometheus_text(store)
        assert "omr_bbr_bw_bps" in text

    def test_bandwidth_rx_tx_present(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        assert "omr_rx_bps" in text
        assert "omr_tx_bps" in text

    def test_data_age_present_when_timestamp_set(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        assert "omr_data_age_seconds" in text

    def test_data_age_absent_when_no_timestamp(self):
        store = {"u": {"wan": {k: v for k, v in _WAN.items() if k != "timestamp"}}}
        text = omr_metrics._to_prometheus_text(store)
        assert "omr_data_age_seconds" not in text

    def test_multiple_users_and_interfaces(self):
        store = {
            "alice": {"wan": _WAN, "wwan0": _MODEM_WAN},
            "bob":   {"wan": _WAN2},
        }
        text = omr_metrics._to_prometheus_text(store)
        assert 'username="alice"' in text
        assert 'username="bob"' in text
        assert 'interface="wwan0"' in text

    def test_each_metric_block_has_help_and_type(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        for name in ("omr_interface_online", "omr_latency_ms", "omr_loss_percent"):
            assert f"# HELP {name}" in text
            assert f"# TYPE {name} gauge" in text

    def test_output_ends_with_newline(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        assert text.endswith("\n")

    def test_rtt_min_and_max_present(self):
        text = omr_metrics._to_prometheus_text(self._make_store())
        assert "omr_rtt_min_ms" in text
        assert "omr_rtt_max_ms" in text

    def test_anomaly_metric_present_for_stale_sample(self):
        store = {"u": {"wan": {**_WAN, "timestamp": 1}}}
        with patch.object(omr_metrics.time, "time", return_value=1_000):
            text = omr_metrics._to_prometheus_text(store)
        assert "omr_interface_anomaly" in text
        assert 'anomaly="stale_metrics"' in text


# ===========================================================================
# JSONBackend unit tests
# ===========================================================================

class TestJSONBackend:
    def test_read_all_returns_empty_when_file_missing(self):
        backend = omr_metrics.JSONBackend()
        with patch("os.path.isfile", return_value=False):
            assert backend.read_all() == {}

    def test_read_all_returns_empty_on_corrupt_json(self):
        import io
        backend = omr_metrics.JSONBackend()
        with (
            patch("os.path.isfile", return_value=True),
            patch("builtins.open", return_value=io.StringIO("{invalid")),
        ):
            assert backend.read_all() == {}

    def test_read_user_returns_empty_for_unknown_user(self):
        backend = omr_metrics.JSONBackend()
        with patch("os.path.isfile", return_value=False):
            assert backend.read_user("nobody") == {}

    def test_write_interface_persists_data(self, tmp_path):
        metrics_dir = tmp_path / "omr-metrics"
        backend = omr_metrics.JSONBackend()
        # Override the autouse builtins.open mock with the real one so actual
        # file I/O reaches the filesystem.
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch("os.path.isfile", wraps=os.path.isfile),
            patch.object(omr_metrics, "METRICS_DIR", str(metrics_dir)),
        ):
            backend.write_interface("alice", {**_WAN, "timestamp": int(time.time())})
            result = backend.read_user("alice")
        assert "wan" in result
        assert result["wan"]["latency"] == 25.0

    def test_write_interface_is_atomic(self, tmp_path):
        """Data is written to a tmp file then replaced — no partial writes."""
        metrics_dir = tmp_path / "omr-metrics"
        backend = omr_metrics.JSONBackend()
        replaced = []

        def spy_replace(src, dst):
            replaced.append((src, dst))
            _REAL_REPLACE(src, dst)

        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", side_effect=spy_replace),
            patch("os.path.isfile", wraps=os.path.isfile),
            patch.object(omr_metrics, "METRICS_DIR", str(metrics_dir)),
        ):
            backend.write_interface("alice", _WAN)

        assert len(replaced) == 1
        src, dst = replaced[0]
        assert src.endswith(".tmp")
        assert dst == str(metrics_dir / "alice.json")

    def test_write_interface_merges_multiple_interfaces(self, tmp_path):
        backend = omr_metrics.JSONBackend()
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch("os.path.isfile", wraps=os.path.isfile),
            patch.object(omr_metrics, "METRICS_DIR", str(tmp_path / "omr-metrics")),
        ):
            now = int(time.time())
            backend.write_interface("alice", {**_WAN, "timestamp": now})
            backend.write_interface("alice", {**_WAN2, "timestamp": now})
            result = backend.read_user("alice")
        assert "wan" in result
        assert "wan2" in result

    def test_entries_over_a_day_old_evicted(self, tmp_path):
        metrics_dir = tmp_path / "omr-metrics"
        metrics_dir.mkdir()
        now = int(time.time())
        (metrics_dir / "alice.json").write_text(json.dumps(
            {"old": {**_WAN, "interface": "old", "timestamp": now - 2 * 86400},
             "wan": {**_WAN, "timestamp": now - 60}}))
        # a router that stopped posting
        (metrics_dir / "gone.json").write_text(json.dumps(
            {"wan": {**_WAN, "timestamp": now - 3 * 86400}}))
        backend = omr_metrics.JSONBackend()
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch("os.path.isfile", wraps=os.path.isfile),
            patch.object(omr_metrics, "METRICS_DIR", str(metrics_dir)),
        ):
            assert sorted(backend.interfaces("alice")) == ["wan"]   # the allowance counts the live ones
            backend.write_interface("alice", {**_WAN2, "timestamp": now})
            data = backend.read_all()
        assert sorted(data) == ["alice"]
        assert sorted(data["alice"]) == ["wan", "wan2"]
        assert sorted(json.loads((metrics_dir / "alice.json").read_text())) == ["wan", "wan2"]

    def test_a_write_rewrites_that_user_only(self, tmp_path):
        # One file for every router: each POST rewrote and fsynced them all
        metrics_dir = tmp_path / "omr-metrics"
        backend = omr_metrics.JSONBackend()
        now = int(time.time())
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch.object(omr_metrics, "METRICS_DIR", str(metrics_dir)),
        ):
            backend.write_interface("bob", {**_WAN, "timestamp": now})
            bob = os.stat(metrics_dir / "bob.json")
            backend.write_interface("alice", {**_WAN, "timestamp": now})
            backend.write_interface("alice/../bob", {**_WAN2, "timestamp": now})
            assert os.stat(metrics_dir / "bob.json").st_ino == bob.st_ino
            assert sorted(backend.read_all()) == ["alice", "alice/../bob", "bob"]

    def test_write_interface_locks_per_user_only(self, tmp_path):
        """A user's write waits for its own file's lock, not another's."""
        backend = omr_metrics.JSONBackend()
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch("os.path.isfile", wraps=os.path.isfile),
            patch.object(omr_metrics, "METRICS_DIR", str(tmp_path / "omr-metrics")),
        ):
            os.makedirs(omr_metrics.METRICS_DIR)
            done = {}

            def write(user):
                backend.write_interface(user, _WAN)
                done[user] = True

            with omr_metrics._file_lock(backend._path("alice") + ".lock"):
                threads = {u: threading.Thread(target=write, args=(u,)) for u in ("alice", "bob")}
                for t in threads.values():
                    t.start()
                threads["bob"].join(5)
                assert done == {"bob": True}
            threads["alice"].join(5)
        assert done == {"alice": True, "bob": True}

    def test_write_interface_reports_failure(self):
        backend = omr_metrics.JSONBackend()
        # The temp file is made with mkstemp (os.open): it passed only where
        # the metrics directory did not exist, and wrote it where it did.
        with (
            patch("os.path.isfile", return_value=False),
            patch("builtins.open", side_effect=OSError("disk full")),
            patch("tempfile.mkstemp", side_effect=OSError("disk full")),
        ):
            assert backend.write_interface("alice", _WAN) is False


# ===========================================================================
# GET /metrics/history
# ===========================================================================

class TestGetMetricsHistoryEndpoint:
    def test_requires_influxdb_backend(self, user_client):
        r = user_client.get("/metrics/history")
        assert r.status_code == 501

    def test_single_interface_returns_list(self, user_client):
        hist = [_WAN, {**_WAN, "timestamp": _WAN["timestamp"] + 30}]
        with (
            patch.object(omr_metrics, "_get_backend",
                         return_value=MagicMock(spec=omr_metrics.InfluxBackend,
                                               read_history=MagicMock(return_value=hist))),
        ):
            r = user_client.get("/metrics/history?interface=wan")
        assert r.status_code == 200
        assert isinstance(r.json(), list)
        assert len(r.json()) == 2

    def test_no_interface_returns_dict_by_interface(self, user_client):
        all_hist = {"wan": [_WAN], "wan2": [_WAN2]}
        with (
            patch.object(omr_metrics, "_get_backend",
                         return_value=MagicMock(spec=omr_metrics.InfluxBackend,
                                               read_history=MagicMock(return_value=all_hist))),
        ):
            r = user_client.get("/metrics/history")
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data, dict)
        assert set(data.keys()) == {"wan", "wan2"}

    def test_admin_can_query_other_user(self, admin_client):
        captured = {}

        def fake_history(username, interface, since_seconds, limit):
            captured["username"] = username
            return []

        with (
            patch.object(omr_metrics, "_get_backend",
                         return_value=MagicMock(spec=omr_metrics.InfluxBackend,
                                               read_history=MagicMock(side_effect=fake_history))),
        ):
            admin_client.get("/metrics/history?username=openmptcprouter&interface=wan")

        assert captured["username"] == "openmptcprouter"

    def test_since_parameter_parsed(self, user_client):
        captured = {}

        def fake_history(username, interface, since_seconds, limit):
            captured["since"] = since_seconds
            return []

        with (
            patch.object(omr_metrics, "_get_backend",
                         return_value=MagicMock(spec=omr_metrics.InfluxBackend,
                                               read_history=MagicMock(side_effect=fake_history))),
        ):
            user_client.get("/metrics/history?interface=wan&since=6h")

        assert captured["since"] == 21600

    def test_json_backend_returns_empty_dict_for_all(self):
        backend = omr_metrics.JSONBackend()
        assert backend.read_history("alice", None, 3600, 100) == {}

    def test_json_backend_returns_empty_list_for_iface(self):
        backend = omr_metrics.JSONBackend()
        assert backend.read_history("alice", "wan", 3600, 100) == []


# ===========================================================================
# Backend selection
# ===========================================================================

class TestBackendSelection:
    def _config_with(self, influx_cfg=None):
        cfg = {"port": 65500, "users": [{}]}
        if influx_cfg is not None:
            cfg["influxdb"] = influx_cfg
        return json.dumps(cfg)

    def test_no_influxdb_config_uses_json(self):
        import io
        with patch("builtins.open", return_value=io.StringIO(self._config_with())):
            backend = omr_metrics._init_backend()
        assert isinstance(backend, omr_metrics.JSONBackend)

    def test_json_backend_removes_the_former_single_file(self, tmp_path):
        # Every router's WAN addresses, read by nothing any more
        import io
        legacy = tmp_path / "omr-metrics.json"
        legacy.write_text("{}")
        with (
            patch("builtins.open", return_value=io.StringIO(self._config_with())),
            patch("os.remove", new=_REAL_REMOVE),
            patch.object(omr_metrics, "METRICS_FILE", str(legacy)),
        ):
            omr_metrics._init_backend()
        assert not legacy.exists()

    def test_influxdb_config_without_token_uses_json(self):
        import io
        cfg = {"url": "http://localhost:8086"}
        with patch("builtins.open", return_value=io.StringIO(self._config_with(cfg))):
            backend = omr_metrics._init_backend()
        assert isinstance(backend, omr_metrics.JSONBackend)

    def test_influxdb_config_without_url_uses_json(self):
        import io
        cfg = {"token": "mytoken"}
        with patch("builtins.open", return_value=io.StringIO(self._config_with(cfg))):
            backend = omr_metrics._init_backend()
        assert isinstance(backend, omr_metrics.JSONBackend)

    def test_influxdb_client_not_installed_falls_back_to_json(self):
        import io
        import sys
        cfg = {"url": "http://localhost:8086", "token": "tok"}
        config_str = self._config_with(cfg)

        # Remove influxdb_client from sys.modules so the ImportError path is hit
        saved = sys.modules.pop("influxdb_client", None)
        try:
            with (
                patch("builtins.open", return_value=io.StringIO(config_str)),
                patch.dict("sys.modules", {"influxdb_client": None}),
            ):
                backend = omr_metrics._init_backend()
        finally:
            if saved is not None:
                sys.modules["influxdb_client"] = saved

        assert isinstance(backend, omr_metrics.JSONBackend)

    def test_influxdb_init_exception_falls_back_to_json(self):
        import io
        cfg = {"url": "http://localhost:8086", "token": "tok"}
        with (
            patch("builtins.open", return_value=io.StringIO(self._config_with(cfg))),
            patch.object(omr_metrics, "InfluxBackend",
                         side_effect=Exception("connection refused")),
        ):
            backend = omr_metrics._init_backend()
        assert isinstance(backend, omr_metrics.JSONBackend)

    def test_influxdb_config_creates_influx_backend(self):
        import io
        cfg = {"url": "http://localhost:8086", "token": "tok", "org": "myorg", "bucket": "mybucket"}
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        with (
            patch("builtins.open", return_value=io.StringIO(self._config_with(cfg))),
            patch.object(omr_metrics, "InfluxBackend", return_value=mock_influx) as mock_cls,
        ):
            backend = omr_metrics._init_backend()
        mock_cls.assert_called_once_with(
            url="http://localhost:8086", token="tok", org="myorg", bucket="mybucket",
            retention_days=60,
        )
        assert backend is mock_influx

    def test_influxdb_config_uses_defaults_for_org_and_bucket(self):
        import io
        cfg = {"url": "http://localhost:8086", "token": "tok"}
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        with (
            patch("builtins.open", return_value=io.StringIO(self._config_with(cfg))),
            patch.object(omr_metrics, "InfluxBackend", return_value=mock_influx) as mock_cls,
        ):
            omr_metrics._init_backend()
        mock_cls.assert_called_once_with(
            url="http://localhost:8086", token="tok", org="omr", bucket="omr_metrics",
            retention_days=60,
        )

    def test_get_backend_caches_singleton(self):
        mock_backend = MagicMock()
        with patch.object(omr_metrics, "_init_backend", return_value=mock_backend) as mock_init:
            b1 = omr_metrics._get_backend()
            b2 = omr_metrics._get_backend()
        assert b1 is b2
        mock_init.assert_called_once()


class TestApplyRetention:
    """InfluxBackend._apply_retention() talks to the InfluxDB 3 Core management
    API directly, so exercise it against a bare instance (bypassing __init__,
    which requires the influxdb_client_3 package) rather than a real client.
    """

    def _make_backend(self):
        backend = object.__new__(omr_metrics.InfluxBackend)
        backend._bucket = "omr_metrics"
        backend._url = "http://127.0.0.1:65501"
        backend._token = "tok"
        backend._retention_days = 60
        return backend

    def test_success_on_create_logs_info_and_does_not_retry(self):
        backend = self._make_backend()
        resp = MagicMock()
        resp.status = 200
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        with (
            patch("urllib.request.urlopen", return_value=resp) as mock_urlopen,
            patch("omr_metrics.time.sleep") as mock_sleep,
        ):
            backend._apply_retention()
        mock_urlopen.assert_called_once()
        mock_sleep.assert_not_called()

    def test_409_conflict_is_treated_as_already_configured_no_retry(self):
        # InfluxDB 3 Core has no endpoint to change retention_period on an
        # existing database (only Enterprise supports that, via PATCH) -- a
        # 409 here just means the installer already created the database,
        # which is the normal case on every restart. Must not retry or warn.
        import urllib.error
        backend = self._make_backend()
        exc = urllib.error.HTTPError("url", 409, "Conflict", {}, None)
        with (
            patch("urllib.request.urlopen", side_effect=exc) as mock_urlopen,
            patch("omr_metrics.time.sleep") as mock_sleep,
            patch.object(omr_metrics.LOG, "warning") as mock_warning,
        ):
            backend._apply_retention()
        mock_urlopen.assert_called_once()
        mock_sleep.assert_not_called()
        mock_warning.assert_not_called()

    def test_transient_failure_retries_with_backoff_then_warns(self):
        import urllib.error
        backend = self._make_backend()
        exc = urllib.error.URLError("connection refused")
        with (
            patch("urllib.request.urlopen", side_effect=exc) as mock_urlopen,
            patch("omr_metrics.time.sleep") as mock_sleep,
            patch.object(omr_metrics.LOG, "warning") as mock_warning,
        ):
            backend._apply_retention()
        assert mock_urlopen.call_count == backend._RETENTION_MAX_ATTEMPTS
        assert mock_sleep.call_count == backend._RETENTION_MAX_ATTEMPTS - 1
        mock_warning.assert_called_once()

    def test_success_after_transient_failure_stops_retrying(self):
        import urllib.error
        backend = self._make_backend()
        resp = MagicMock()
        resp.status = 200
        resp.__enter__ = MagicMock(return_value=resp)
        resp.__exit__ = MagicMock(return_value=False)
        with (
            patch("urllib.request.urlopen",
                  side_effect=[urllib.error.URLError("not ready"), resp]) as mock_urlopen,
            patch("omr_metrics.time.sleep") as mock_sleep,
        ):
            backend._apply_retention()
        assert mock_urlopen.call_count == 2
        mock_sleep.assert_called_once()


# ===========================================================================
# Feature extraction (pure Python — no torch required)
# ===========================================================================

class TestExtractFeatures:
    def test_returns_correct_number_of_features(self):
        feats = omr_metrics._extract_features(_WAN)
        assert len(feats) == omr_metrics.N_FEATURES

    def test_all_values_in_unit_interval(self):
        for payload in (_WAN, _WAN2, _MODEM_WAN, _WIFI_WAN, _BBR_WAN):
            feats = omr_metrics._extract_features(payload)
            for i, v in enumerate(feats):
                assert 0.0 <= v <= 1.0, f"feature {omr_metrics.FEATURE_NAMES[i]} = {v} out of [0,1]"

    def test_all_none_payload_returns_defaults(self):
        feats = omr_metrics._extract_features({"interface": "wan"})
        # inv_latency, inv_loss, inv_jitter, inv_congestion, signal → 0.5
        # rx_bps, tx_bps, bbr_bw → 0.0
        # inv_ecn, inv_dropped → 1.0
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_latency")]    == 0.5
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_loss")]       == 0.5
        assert feats[omr_metrics.FEATURE_NAMES.index("rx_bps")]         == 0.0
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_ecn")]        == 1.0
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_dropped")]    == 1.0

    def test_zero_latency_gives_max_inv_latency(self):
        feats = omr_metrics._extract_features({**_WAN, "latency": 0.0})
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_latency")] == 1.0

    def test_max_latency_gives_min_inv_latency(self):
        feats = omr_metrics._extract_features({**_WAN, "latency": 2000.0})
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_latency")] == 0.0

    def test_latency_clamped_above_max(self):
        feats = omr_metrics._extract_features({**_WAN, "latency": 99999.0})
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_latency")] == 0.0

    def test_zero_loss_gives_max_inv_loss(self):
        feats = omr_metrics._extract_features({**_WAN, "loss": 0.0})
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_loss")] == 1.0

    def test_full_loss_gives_min_inv_loss(self):
        feats = omr_metrics._extract_features({**_WAN, "loss": 100.0})
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_loss")] == 0.0

    def test_high_bandwidth_gives_high_score(self):
        high_bw = {**_WAN, "bandwidth": {"rx_bps": 100_000_000, "tx_bps": 100_000_000,
                                          "rx_bytes": 0, "tx_bytes": 0}}
        feats = omr_metrics._extract_features(high_bw)
        assert feats[omr_metrics.FEATURE_NAMES.index("rx_bps")] == 1.0
        assert feats[omr_metrics.FEATURE_NAMES.index("tx_bps")] == 1.0

    def test_congestion_score_100_gives_zero(self):
        payload = {**_WAN, "congestion": {"score": 100, "level": "severe"}}
        feats = omr_metrics._extract_features(payload)
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_congestion")] == 0.0

    def test_congestion_score_0_gives_one(self):
        payload = {**_WAN, "congestion": {"score": 0, "level": "none"}}
        feats = omr_metrics._extract_features(payload)
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_congestion")] == 1.0

    def test_signal_quality_normalized(self):
        payload = {**_WAN, "signal": {**_WAN["signal"], "quality": 80.0}}
        feats = omr_metrics._extract_features(payload)
        assert abs(feats[omr_metrics.FEATURE_NAMES.index("signal")] - 0.8) < 1e-6

    def test_bbr_bw_normalized(self):
        import math
        payload = {**_WAN, "bbr": {**_WAN["bbr"], "bw": 50_000_000}}
        feats = omr_metrics._extract_features(payload)
        expected = math.log1p(50_000_000) / math.log1p(100e6)
        assert abs(feats[omr_metrics.FEATURE_NAMES.index("bbr_bw")] - expected) < 1e-6

    def test_ecn_mark_inverted(self):
        payload = {**_WAN, "tc": {**_WAN["tc"], "ecn_mark": 1000}}
        feats = omr_metrics._extract_features(payload)
        assert feats[omr_metrics.FEATURE_NAMES.index("inv_ecn")] == 0.0

    def test_feature_names_length_matches_constant(self):
        assert len(omr_metrics.FEATURE_NAMES) == omr_metrics.N_FEATURES


# ===========================================================================
# Predictive extrapolation (pure Python — no torch required)
# ===========================================================================

_T0 = 1_700_000_000  # base Unix timestamp used across prediction tests


def _history_at(base: dict, overrides: list[dict], step: int = 30) -> list:
    """Build a history list: base payload repeated with per-entry field overrides."""
    result = []
    for i, over in enumerate(overrides):
        p = {**base, "timestamp": _T0 + i * step}
        for k, v in over.items():
            if "." in k:
                top, sub = k.split(".", 1)
                p[top] = {**(p.get(top) or {}), sub: v}
            else:
                p[k] = v
        result.append(p)
    return result


class TestLinearPredictAt:
    def test_perfect_linear_trend(self):
        # WLS on a perfectly linear series must recover the exact slope regardless of weights.
        ts = [100.0, 200.0, 300.0]
        vs = [10.0, 20.0, 30.0]
        pred = omr_metrics._linear_predict_at(ts, vs, 400.0)
        assert abs(pred - 40.0) < 1e-6

    def test_flat_series_returns_mean(self):
        ts = [100.0, 200.0, 300.0]
        vs = [5.0, 5.0, 5.0]
        pred = omr_metrics._linear_predict_at(ts, vs, 999.0)
        assert abs(pred - 5.0) < 1e-9

    def test_single_point_returns_that_value(self):
        pred = omr_metrics._linear_predict_at([100.0], [7.0], 999.0)
        assert abs(pred - 7.0) < 1e-9

    def test_empty_returns_none(self):
        assert omr_metrics._linear_predict_at([], [], 999.0) is None

    def test_none_values_skipped(self):
        # Valid pairs: (200, 10), (400, 20) — result is close to 25 (WLS may differ slightly from OLS).
        ts = [100.0, 200.0, 300.0, 400.0]
        vs = [None, 10.0, None, 20.0]
        pred = omr_metrics._linear_predict_at(ts, vs, 500.0)
        assert abs(pred - 25.0) < 0.5

    def test_recent_point_dominates_with_short_halflife(self):
        # With a very short half-life, the last point (30) should pull the
        # prediction toward a high value more than a long half-life would.
        ts = [0.0, 100.0, 200.0]
        vs = [10.0, 10.0, 30.0]
        pred_short = omr_metrics._linear_predict_at(ts, vs, 300.0, halflife_s=10.0)
        pred_long  = omr_metrics._linear_predict_at(ts, vs, 300.0, halflife_s=10000.0)
        assert pred_short > pred_long

    def test_halflife_zero_uses_unweighted(self):
        # halflife_s=0 should not raise; all weights become exp(0)=1 (uniform).
        ts = [100.0, 200.0, 300.0]
        vs = [10.0, 20.0, 30.0]
        pred = omr_metrics._linear_predict_at(ts, vs, 400.0, halflife_s=0.0)
        assert abs(pred - 40.0) < 1e-6


class TestPredictPayload:
    def test_empty_history_returns_empty(self):
        assert omr_metrics._predict_payload([]) == {}

    def test_single_entry_returns_copy_of_latest(self):
        p = omr_metrics._predict_payload([_WAN])
        assert p["interface"] == "wan"

    def test_rising_latency_is_projected_higher(self):
        hist = _history_at(_WAN, [{"latency": 20.0}, {"latency": 30.0}, {"latency": 40.0}])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=30)
        assert predicted["latency"] > 40.0

    def test_falling_latency_is_projected_lower(self):
        hist = _history_at(_WAN, [{"latency": 50.0}, {"latency": 40.0}, {"latency": 30.0}])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=30)
        assert predicted["latency"] < 30.0

    def test_stable_latency_stays_flat(self):
        hist = _history_at(_WAN, [{"latency": 25.0}] * 5)
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=300)
        assert abs(predicted["latency"] - 25.0) < 1e-6

    def test_nested_congestion_score_projected(self):
        hist = _history_at(_WAN, [
            {"congestion.score": 10}, {"congestion.score": 20}, {"congestion.score": 30},
        ])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=30)
        assert predicted["congestion"]["score"] > 30.0

    def test_interface_down_now_stays_down(self):
        # a null latency marks it down: extrapolated from the older samples,
        # the interface got routing weight again
        hist = _history_at(_WAN, [{"latency": 30.0 + i} for i in range(8)] + [{"latency": None}])
        assert omr_metrics._is_interface_down(hist[-1])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=300)
        assert predicted["latency"] is None
        assert omr_metrics._is_interface_down(predicted)

    def test_non_predictable_fields_preserved(self):
        hist = _history_at(_WAN, [{"latency": 25.0}] * 3)
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=60)
        assert predicted["interface"] == "wan"
        assert predicted["status"] == "online"

    def test_horizon_zero_evaluates_at_latest_timestamp(self):
        hist = _history_at(_WAN, [{"latency": 20.0}, {"latency": 30.0}, {"latency": 40.0}])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=0)
        assert predicted["latency"] == pytest.approx(40.0, abs=2.0)

    def test_loss_clamped_to_zero(self):
        # Falling loss trend must not produce a negative value.
        hist = _history_at(_WAN, [{"loss": 5.0}, {"loss": 3.0}, {"loss": 1.0}])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=300)
        assert predicted["loss"] >= 0.0

    def test_loss_clamped_to_100(self):
        # Rapidly rising loss must not exceed 100 %.
        hist = _history_at(_WAN, [{"loss": 80.0}, {"loss": 90.0}, {"loss": 99.0}])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=3600)
        assert predicted["loss"] <= 100.0

    def test_congestion_score_clamped_to_100(self):
        hist = _history_at(_WAN, [
            {"congestion.score": 80}, {"congestion.score": 90}, {"congestion.score": 99},
        ])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=3600)
        assert predicted["congestion"]["score"] <= 100.0

    def test_signal_quality_clamped_to_bounds(self):
        hist = _history_at(_WAN, [
            {"signal.quality": 90}, {"signal.quality": 95}, {"signal.quality": 99},
        ])
        predicted = omr_metrics._predict_payload(hist, horizon_seconds=3600)
        assert predicted["signal"]["quality"] <= 100.0


class TestPredictDecisionEndpoint:
    def test_predict_false_skips_history_fetch(self, user_client):
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history") as mock_hist,
        ):
            user_client.get("/metrics/decision")
        mock_hist.assert_not_called()

    def test_predict_true_fetches_history_per_interface(self, user_client):
        hist = _history_at(_WAN, [{"latency": 25.0}] * 3)
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)) as mock_hist,
        ):
            r = user_client.get("/metrics/decision?predict=true")
        assert r.status_code == 200
        # every interface in one query: one per interface was 1 + N per poll
        assert mock_hist.call_count == 1
        assert mock_hist.call_args.args[1] is None

    def test_predict_falls_back_to_current_when_no_history(self, user_client):
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", return_value=[]),  # no history
        ):
            r = user_client.get("/metrics/decision?predict=true")
        assert r.status_code == 200

    def test_predict_uses_custom_horizon(self, user_client):
        hist = _history_at(_WAN, [{"latency": 25.0}] * 3)
        captured = {}

        def fake_read_history(username, iface, since_seconds, limit):
            captured["since_seconds"] = since_seconds
            return {"wan": hist}

        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=fake_read_history),
        ):
            user_client.get("/metrics/decision?predict=true&horizon=600")
        assert captured["since_seconds"] >= 600
        # 50 points only: horizon=86400 read 10 days of rows at each poll
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=fake_read_history),
        ):
            user_client.get("/metrics/decision?predict=true&horizon=86400")
        assert captured["since_seconds"] == 86400


# ===========================================================================
# DSCP traffic-class routing (pure Python — no torch required)
# ===========================================================================

class TestDscpClassTable:
    """Sanity checks on the _DSCP_CLASSES profile table itself."""

    def test_keys_are_unique(self):
        keys = [c[0] for c in omr_metrics._DSCP_CLASSES]
        assert len(keys) == len(set(keys))

    def test_dscp_values_are_unique_across_classes(self):
        seen = set()
        for _, dscp_values, *_ in omr_metrics._DSCP_CLASSES:
            for v in dscp_values:
                assert v not in seen, f"DSCP value {v} used by more than one class"
                seen.add(v)

    def test_every_dscp_value_in_valid_range(self):
        for _, dscp_values, *_ in omr_metrics._DSCP_CLASSES:
            for v in dscp_values:
                assert 0 <= v <= 63

    def test_profile_feature_names_are_known(self):
        for key, _, _, profile, _ in omr_metrics._DSCP_CLASSES:
            for name in profile:
                assert name in omr_metrics.FEATURE_NAMES, f"{key}: unknown feature {name}"

    def test_profile_weights_are_positive(self):
        for key, _, _, profile, _ in omr_metrics._DSCP_CLASSES:
            for name, w in profile.items():
                assert w > 0, f"{key}.{name} weight must be positive"

    def test_horizons_are_positive(self):
        for key, _, _, _, horizon_s in omr_metrics._DSCP_CLASSES:
            assert horizon_s > 0, key

    def test_feature_index_covers_all_feature_names(self):
        assert set(omr_metrics._FEATURE_INDEX) == set(omr_metrics.FEATURE_NAMES)


class TestDscpClassWeights:
    """Tests for _dscp_class_weights: per-class formula + model blend + forecast."""

    # Low-latency/low-bandwidth vs. high-latency/high-bandwidth interface pair.
    _LOW_LAT  = {**_WAN,  "latency": 15.0, "loss": 0.0, "jitter": 2.0,
                 "bandwidth": {"rx_bps": 1_000_000, "tx_bps": 500_000}}
    _HIGH_BW  = {**_WAN2, "latency": 80.0, "loss": 1.0, "jitter": 20.0,
                 "bandwidth": {"rx_bps": 50_000_000, "tx_bps": 25_000_000}}

    def _user_data(self):
        return {"wan": self._LOW_LAT, "wan2": self._HIGH_BW}

    def test_returns_entry_per_class(self):
        result = omr_metrics._dscp_class_weights(self._user_data(), {}, {"wan": 0.5, "wan2": 0.5})
        assert set(result) == {c[0] for c in omr_metrics._DSCP_CLASSES}

    def test_entry_shape(self):
        result = omr_metrics._dscp_class_weights(self._user_data(), {}, {"wan": 0.5, "wan2": 0.5})
        entry = result["ef"]
        assert set(entry) == {"dscp", "label", "horizon_s", "weights", "scores",
                               "best_interface", "ranking"}
        assert entry["dscp"] == [46]
        assert set(entry["weights"]) == {"wan", "wan2"}
        assert set(entry["ranking"]) == {"wan", "wan2"}
        assert entry["best_interface"] == entry["ranking"][0]

    def test_weights_are_ints_in_valid_nexthop_range(self):
        result = omr_metrics._dscp_class_weights(self._user_data(), {}, {"wan": 0.5, "wan2": 0.5})
        for entry in result.values():
            for w in entry["weights"].values():
                assert isinstance(w, int)
                assert 1 <= w <= 255

    def test_latency_sensitive_class_prefers_low_latency_interface(self):
        # Neutral model input so the class formula alone drives the outcome.
        result = omr_metrics._dscp_class_weights(self._user_data(), {}, {"wan": 0.5, "wan2": 0.5})
        for key in ("ef", "cs3", "cs6"):
            assert result[key]["best_interface"] == "wan", key

    def test_throughput_class_prefers_high_bandwidth_interface(self):
        result = omr_metrics._dscp_class_weights(self._user_data(), {}, {"wan": 0.5, "wan2": 0.5})
        for key in ("cs1", "af11"):
            assert result[key]["best_interface"] == "wan2", key

    def test_offline_interface_scores_minimum_weight(self):
        user_data = {
            "wan":  self._LOW_LAT,
            "wan2": {**self._HIGH_BW, "status": "offline"},
        }
        result = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 1.0, "wan2": 0.0})
        for entry in result.values():
            assert entry["weights"]["wan2"] == 1
            assert entry["best_interface"] == "wan"

    def test_idle_online_link_keeps_the_offline_one_out(self):
        # cs1 scores bandwidth only: an idle online link scores 0, and the
        # equal shares that followed gave the dead WAN about a third
        user_data = {
            "wan":  {"interface": "wan", "status": "online", "latency": 20.0, "rx_bps": 0, "tx_bps": 0},
            "wan2": {"interface": "wan2", "status": "offline", "latency": None},
        }
        result = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 1.0, "wan2": 0.0})
        assert result["cs1"]["weights"]["wan2"] == 1
        assert result["cs1"]["weights"]["wan"] == 255
        # nothing online at all: equal shares, as before
        assert omr_metrics._apply_cost([0.0, 0.0], ["wan", "wan2"],
                                       {"wan": {"status": "offline"}, "wan2": {"latency": None}}) == [0.5, 0.5]

    def test_missing_latency_treated_as_offline(self):
        user_data = {
            "wan":  self._LOW_LAT,
            "wan2": {**self._HIGH_BW, "latency": None},
        }
        result = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 1.0, "wan2": 0.0})
        assert result["cs1"]["best_interface"] == "wan"

    def test_model_blend_shifts_score_toward_model_probability(self):
        # Same two interfaces, only model_probs differ — bulk class (cs1) would
        # normally favor "wan2" on the formula alone; a strong model preference
        # for "wan" should pull its blended score up.
        user_data = self._user_data()
        neutral = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 0.5, "wan2": 0.5})
        biased  = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 0.95, "wan2": 0.05})
        assert biased["cs1"]["scores"]["wan"] > neutral["cs1"]["scores"]["wan"]

    def test_zero_blend_ignores_model_probs_entirely(self):
        user_data = self._user_data()
        with patch.object(omr_metrics, "_DSCP_MODEL_BLEND", 0.0):
            ignored = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 1.0, "wan2": 0.0})
            baseline = omr_metrics._dscp_class_weights(user_data, {}, {"wan": 0.0, "wan2": 1.0})
        assert ignored["cs1"]["weights"] == baseline["cs1"]["weights"]

    def test_uses_class_specific_forecast_horizon(self):
        hist = _history_at(self._LOW_LAT, [{"latency": 15.0}, {"latency": 20.0}, {"latency": 25.0}])
        history_data = {"wan": hist, "wan2": []}
        captured_horizons = []
        real_predict = omr_metrics._predict_payload

        def spy(history, horizon_seconds=300):
            captured_horizons.append(horizon_seconds)
            return real_predict(history, horizon_seconds=horizon_seconds)

        with patch.object(omr_metrics, "_predict_payload", side_effect=spy):
            omr_metrics._dscp_class_weights(self._user_data(), history_data, {"wan": 0.5, "wan2": 0.5})

        expected_horizons = sorted({c[4] for c in omr_metrics._DSCP_CLASSES})
        assert sorted(set(captured_horizons)) == expected_horizons
        assert len(captured_horizons) == len(expected_horizons)

    def test_short_history_falls_back_to_current_snapshot(self):
        # Fewer than 2 points: _predict_payload must not be called for that interface.
        history_data = {"wan": [self._LOW_LAT], "wan2": []}
        with patch.object(omr_metrics, "_predict_payload") as mock_predict:
            omr_metrics._dscp_class_weights(self._user_data(), history_data, {"wan": 0.5, "wan2": 0.5})
        mock_predict.assert_not_called()

    def test_rising_latency_history_degrades_latency_sensitive_class(self):
        flat   = _history_at(self._LOW_LAT, [{"latency": 15.0}] * 5)
        rising = _history_at(self._LOW_LAT, [{"latency": 15.0}, {"latency": 40.0}, {"latency": 90.0}])
        user_data = self._user_data()
        model_probs = {"wan": 0.5, "wan2": 0.5}

        flat_result   = omr_metrics._dscp_class_weights(
            user_data, {"wan": flat, "wan2": []}, model_probs)
        rising_result = omr_metrics._dscp_class_weights(
            user_data, {"wan": rising, "wan2": []}, model_probs)

        assert rising_result["ef"]["scores"]["wan"] < flat_result["ef"]["scores"]["wan"]


class TestDscpByInterface:
    def test_empty_input_returns_empty(self):
        assert omr_metrics._dscp_by_interface({}) == {}

    def test_groups_classes_by_best_interface(self):
        dscp_classes = {
            "ef":  {"best_interface": "wan"},
            "cs1": {"best_interface": "wan2"},
            "cs0": {"best_interface": "wan"},
        }
        result = omr_metrics._dscp_by_interface(dscp_classes)
        assert result == {"wan": ["ef", "cs0"], "wan2": ["cs1"]}

    def test_class_without_best_interface_is_skipped(self):
        dscp_classes = {"ef": {"best_interface": None}}
        assert omr_metrics._dscp_by_interface(dscp_classes) == {}


# ===========================================================================
# GET /metrics/decision?dscp=true
# ===========================================================================

class TestGetDecisionDscpEndpoint:
    _FAKE_RESULT = {
        "probs":  {"wan": 0.7, "wan2": 0.3},
        "scores": {"wan": 70.0, "wan2": 30.0},
    }

    def test_omitted_by_default(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
        ):
            r = user_client.get("/metrics/decision")
        data = r.json()
        assert "dscp_classes" not in data
        assert "dscp_by_interface" not in data

    def test_included_when_requested(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
        ):
            r = user_client.get("/metrics/decision?dscp=true")
        assert r.status_code == 200
        data = r.json()
        assert set(data["dscp_classes"]) == {c[0] for c in omr_metrics._DSCP_CLASSES}
        assert isinstance(data["dscp_by_interface"], dict)

    def test_uses_probs_from_main_computation_for_blend(self, user_client):
        captured = {}
        real_dscp = omr_metrics._dscp_class_weights

        def spy(user_data, history_data, model_probs):
            captured["model_probs"] = model_probs
            return real_dscp(user_data, history_data, model_probs)

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
            patch.object(omr_metrics, "_dscp_class_weights", side_effect=spy),
        ):
            user_client.get("/metrics/decision?dscp=true")
        assert captured["model_probs"] == self._FAKE_RESULT["probs"]

    def test_works_with_heuristic_fallback_when_torch_unavailable(self, user_client):
        fake_result = {"probs": {"wan": 1.0}, "scores": {"wan": 100.0}}
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights_heuristic", return_value=fake_result),
        ):
            r = user_client.get("/metrics/decision?dscp=true")
        assert r.status_code == 200
        assert "dscp_classes" in r.json()

    def test_no_metrics_returns_empty_without_error(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={}),
        ):
            r = user_client.get("/metrics/decision?dscp=true")
        assert r.status_code == 200
        assert r.json() == {}


# ===========================================================================
# Cost factor (pure Python — no torch required)
# ===========================================================================

class TestCostFactor:
    def test_no_cost_returns_neutral(self):
        assert omr_metrics._cost_factor({}) == 1.0
        assert omr_metrics._cost_factor({"cost": None}) == 1.0

    def test_cost_1_returns_1(self):
        assert omr_metrics._cost_factor({"cost": 1}) == pytest.approx(1.0)

    def test_lower_cost_gives_higher_factor(self):
        assert omr_metrics._cost_factor({"cost": 10}) > omr_metrics._cost_factor({"cost": 100})

    def test_apply_cost_biases_toward_lower_cost_interface(self):
        wan  = {**_WAN,  "cost": 10}
        wan2 = {**_WAN2, "cost": 100}
        user_data = {"wan": wan, "wan2": wan2}
        # Both interfaces are identical except for cost — wan should win.
        result = omr_metrics._compute_weights_heuristic(user_data)
        assert result["probs"]["wan"] > result["probs"]["wan2"]

    def test_equal_costs_do_not_change_relative_order(self):
        wan  = {**_WAN,  "cost": 10}
        wan2 = {**_WAN2, "cost": 10}
        result_with    = omr_metrics._compute_weights_heuristic({"wan": wan,  "wan2": wan2})
        result_without = omr_metrics._compute_weights_heuristic({"wan": _WAN, "wan2": _WAN2})
        assert result_with["probs"]["wan"] == result_without["probs"]["wan"]

    def test_cost_zero_treated_as_no_cost(self):
        # cost=0 must not cause division by zero — falls back to neutral factor.
        result = omr_metrics._compute_weights_heuristic(
            {"wan": {**_WAN, "cost": 0}, "wan2": _WAN2}
        )
        assert "wan" in result["probs"]

    @pytest.mark.parametrize("field", [("tc", "ecn_mark", -2 ** 31), ("congestion", "score", -50),
                                       ("signal", "quality", -1000)])
    def test_negative_counter_gives_no_extra_quality(self, field):
        """A wrapped counter or a qdisc reset gave its WAN ~all the weight."""
        section, key, value = field
        clean = {**_WAN, section: {**(_WAN.get(section) or {}), key: 0}}
        bad = {**_WAN, section: {**(_WAN.get(section) or {}), key: value}}
        probs = omr_metrics._compute_weights_heuristic({"wan": bad})["probs"]["wan"]
        assert 0.0 <= probs <= omr_metrics._compute_weights_heuristic({"wan": clean})["probs"]["wan"] + 1e-9


# ===========================================================================
# GET /metrics/decision
# ===========================================================================

class TestGetDecision:
    """Tests for the decision endpoint.

    Since torch may not be installed, the 501 path is tested directly.
    The success path is tested by patching _TORCH_AVAILABLE + _compute_weights.
    """

    _FAKE_RESULT = {
        "probs":  {"wan": 0.7, "wan2": 0.3},
        "scores": {"wan": 1.5, "wan2": 0.2},
    }

    def test_uses_heuristic_when_torch_not_available(self, user_client):
        fake_result = {"weights": {"wan": 100}, "scores": {"wan": 100.0}}
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights_heuristic",
                         return_value=fake_result) as mock_h,
        ):
            r = user_client.get("/metrics/decision")
        assert r.status_code == 200
        mock_h.assert_called_once()

    def test_heuristic_not_called_when_torch_available(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
            patch.object(omr_metrics, "_compute_weights_heuristic") as mock_h,
        ):
            user_client.get("/metrics/decision")
        mock_h.assert_not_called()

    def test_returns_empty_when_no_metrics(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={}),
        ):
            r = user_client.get("/metrics/decision")
        assert r.status_code == 200
        assert r.json() == {}

    def test_returns_weights_and_scores(self, user_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
        ):
            r = user_client.get("/metrics/decision")
        assert r.status_code == 200
        data = r.json()
        assert "weights" in data
        assert "scores" in data
        assert set(data["weights"].keys()) == {"wan", "wan2"}

    def test_returns_confidence_and_anomalies(self, user_client):
        fresh = {**_WAN, "timestamp": 2_000}
        hist = _history_at(fresh, [{"loss": 0.0}] * 5)
        with (
            patch.object(omr_metrics.time, "time", return_value=2_200),
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_get_backend", return_value=MagicMock()),
            patch.object(omr_metrics, "_read_user", return_value={"wan": fresh}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
            patch.object(omr_metrics, "_compute_weights", return_value={"probs": {"wan": 1.0}, "scores": {"wan": 100.0}}),
        ):
            r = user_client.get("/metrics/decision")
        data = r.json()
        assert data["confidence"]["wan"] == "high"
        assert data["anomalies"]["wan"] == []

    def test_decision_flags_rising_loss(self, user_client):
        fresh = {**_WAN, "timestamp": 2_000, "loss": 4.0}
        hist = _history_at(fresh, [{"loss": 0.1}, {"loss": 1.0}, {"loss": 2.5}, {"loss": 4.0}])
        with (
            patch.object(omr_metrics.time, "time", return_value=2_060),
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_get_backend", return_value=MagicMock()),
            patch.object(omr_metrics, "_read_user", return_value={"wan": fresh}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
            patch.object(omr_metrics, "_compute_weights", return_value={"probs": {"wan": 1.0}, "scores": {"wan": 100.0}}),
        ):
            r = user_client.get("/metrics/decision")
        assert "rising_loss" in r.json()["anomalies"]["wan"]

    def test_gateway_changed_flagged(self):
        # the history ends with the snapshot itself: its last gateway was
        # always the current one, and the flag never came up
        now = {**_WAN, "gateway": "192.168.1.1", "timestamp": _T0 + 60}
        hist = [{**_WAN, "gateway": "10.0.0.1", "timestamp": _T0 + 30}, now]
        assert "gateway_changed" in omr_metrics._interface_anomalies(now, hist)
        assert "gateway_changed" not in omr_metrics._interface_anomalies(now, [{**hist[0], "gateway": "192.168.1.1"}, now])

    def test_flapping_flagged_without_status(self):
        # no status and no latency is down, as /metrics/report counts it:
        # those samples were dropped, and the flaps never showed
        hist = [{"latency": lat, "timestamp": _T0 + 30 * i} for i, lat in enumerate([20, None, 20, None, 20])]
        assert "flapping" in omr_metrics._interface_anomalies(hist[-1], hist)
        steady = [{"latency": 20, "timestamp": _T0 + 30 * i} for i in range(5)]
        assert "flapping" not in omr_metrics._interface_anomalies(steady[-1], steady)

    def test_explain_flag_forwarded(self, user_client):
        captured = {}

        def fake_compute(user_data, explain=False, **kwargs):
            captured["explain"] = explain
            return self._FAKE_RESULT

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights", side_effect=fake_compute),
        ):
            user_client.get("/metrics/decision?explain=true")

        assert captured["explain"] is True

    def test_explain_false_by_default(self, user_client):
        captured = {}

        def fake_compute(user_data, explain=False, **kwargs):
            captured["explain"] = explain
            return self._FAKE_RESULT

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights", side_effect=fake_compute),
        ):
            user_client.get("/metrics/decision")

        assert captured["explain"] is False

    def test_admin_can_query_other_user(self, admin_client):
        captured = {}

        def fake_read(username):
            captured["username"] = username
            return {"wan": _WAN}

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", side_effect=fake_read),
            patch.object(omr_metrics, "_compute_weights", return_value=self._FAKE_RESULT),
        ):
            admin_client.get("/metrics/decision?username=openmptcprouter")

        assert captured["username"] == "openmptcprouter"

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.get("/metrics/decision")
        assert r.status_code == 403


# ===========================================================================
# POST /metrics/decision/train
# ===========================================================================

class TestTrainDecision:
    def _post(self, client, body, **query):
        url = "/metrics/decision/train"
        if query:
            url += "?" + "&".join(f"{k}={v}" for k, v in query.items())
        return client.post(url, json=body)

    def test_returns_501_when_torch_not_available(self, admin_client):
        r = self._post(admin_client, {"best_interface": "wan"})
        assert r.status_code == 501

    def test_non_admin_returns_403(self, user_client):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", True):
            r = self._post(user_client, {"best_interface": "wan"})
        assert r.status_code == 403

    def test_returns_404_when_no_metrics(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={}),
        ):
            r = self._post(admin_client, {"best_interface": "wan"})
        assert r.status_code == 404

    def test_train_with_best_interface(self, admin_client):
        captured = {}

        def fake_train(user_data, target_weights, lr, history_data=None):
            captured["target"] = target_weights
            captured["lr"] = lr
            captured["history_data"] = history_data
            return 0.05

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", side_effect=fake_train),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model"),
        ):
            r = self._post(admin_client, {"best_interface": "wan"})

        assert r.status_code == 200
        assert r.json()["result"] == "ok"
        assert captured["target"]["wan"] == 1.0
        assert captured["target"]["wan2"] == 0.0
        assert captured["history_data"] == {}

    def test_train_with_free_form_weights(self, admin_client):
        captured = {}

        def fake_train(user_data, target_weights, lr, history_data=None):
            captured["target"] = target_weights
            captured["history_data"] = history_data
            return 0.03

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", side_effect=fake_train),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model"),
        ):
            r = self._post(admin_client, {"weights": {"wan": 0.8, "wan2": 0.2}})

        assert r.status_code == 200
        assert captured["target"]["wan"] == 0.8
        assert captured["target"]["wan2"] == 0.2
        assert captured["history_data"] == {}

    def test_train_fetches_history_for_feature_alignment(self, admin_client):
        captured = {}
        hist = _history_at(_WAN, [{"latency": 25.0}] * 3)

        def fake_train(user_data, target_weights, lr, history_data=None):
            captured["history_data"] = history_data
            return 0.01

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)) as mock_hist,
            patch.object(omr_metrics, "_get_backend",
                         return_value=MagicMock(spec=omr_metrics.InfluxBackend)),
            patch.object(omr_metrics, "_train_step", side_effect=fake_train),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model"),
        ):
            r = self._post(admin_client, {"best_interface": "wan"})

        assert r.status_code == 200
        assert mock_hist.call_count == 1
        assert captured["history_data"] == {"wan": hist, "wan2": hist}

    def test_negative_free_form_weight_returns_422(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
        ):
            r = self._post(admin_client, {"weights": {"wan": -0.1, "wan2": 1.1}})

        assert r.status_code == 422
        assert "Negative weight" in r.json()["detail"]

    def test_zero_sum_free_form_weights_returns_422(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
        ):
            r = self._post(admin_client, {"weights": {"wan": 0.0, "wan2": 0.0}})

        assert r.status_code == 422
        assert "positive weight" in r.json()["detail"]

    def test_unknown_only_free_form_weights_returns_422(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
        ):
            r = self._post(admin_client, {"weights": {"doesnotexist": 1.0}})

        assert r.status_code == 422
        assert "known interface" in r.json()["detail"]

    def test_custom_learning_rate_forwarded(self, admin_client):
        captured = {}

        def fake_train(user_data, target_weights, lr, history_data=None):
            captured["lr"] = lr
            return 0.0

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", side_effect=fake_train),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model"),
        ):
            self._post(admin_client, {"best_interface": "wan", "learning_rate": 0.005})

        assert captured["lr"] == 0.005

    def test_unknown_best_interface_returns_422(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
        ):
            r = self._post(admin_client, {"best_interface": "doesnotexist"})
        assert r.status_code == 422

    def test_no_feedback_field_returns_422(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
        ):
            r = self._post(admin_client, {})
        assert r.status_code == 422

    def test_loss_included_in_response(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", return_value=0.123456),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model"),
        ):
            r = self._post(admin_client, {"best_interface": "wan"})
        assert r.json()["loss"] == 0.123456

    def test_model_saved_after_training(self, admin_client):
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", return_value=0.0),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model") as mock_save,
        ):
            self._post(admin_client, {"best_interface": "wan"})
        mock_save.assert_called_once()

    def test_model_saved_under_its_lock(self, admin_client):
        held = []
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_train_step", return_value=0.0),
            patch.object(omr_metrics, "_get_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model", side_effect=lambda m: held.append(omr_metrics._model_lock._is_owned())),
        ):
            self._post(admin_client, {"best_interface": "wan"})
        assert held == [True]

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.post("/metrics/decision/train", json={"best_interface": "wan"})
        assert r.status_code == 403


# ===========================================================================
# POST /metrics/decision/reset
# ===========================================================================

class TestResetDecision:
    def test_returns_501_when_torch_not_available(self, admin_client):
        r = admin_client.post("/metrics/decision/reset")
        assert r.status_code == 501

    def test_admin_can_reset(self, admin_client):
        fake_model = MagicMock()
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_make_model", return_value=fake_model),
            patch.object(omr_metrics, "_save_model") as mock_save,
        ):
            r = admin_client.post("/metrics/decision/reset")
        assert r.status_code == 200
        assert r.json()["result"] == "ok"
        mock_save.assert_called_once_with(fake_model)
        assert omr_metrics._decision_model is fake_model

    def test_non_admin_returns_403(self, user_client):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", True):
            r = user_client.post("/metrics/decision/reset")
        assert r.status_code == 403

    def test_unauthenticated_returns_403(self, unauth_client):
        r = unauth_client.post("/metrics/decision/reset")
        assert r.status_code == 403


# ===========================================================================
# Fake-torch infrastructure
# ===========================================================================
# These classes simulate the torch APIs used by _compute_weights, _train_step,
# _get_model, and _save_model without requiring PyTorch to be installed.

class _FakeTensor:
    """Minimal tensor-like backed by a plain Python list."""

    def __init__(self, data):
        self._data = [float(x) for x in data]

    def __len__(self):            return len(self._data)
    def __float__(self):          return self._data[0]
    def __bool__(self):           return bool(self._data[0])
    def __getitem__(self, i):     return _FakeTensor([self._data[i]])
    def __setitem__(self, i, v):  self._data[i] = float(v)
    def __iter__(self):           return (_FakeTensor([v]) for v in self._data)
    def __gt__(self, other):      return self._data[0] > float(other)
    def __ge__(self, other):      return self._data[0] >= float(other)
    def __lt__(self, other):      return self._data[0] < float(other)
    def __le__(self, other):      return self._data[0] <= float(other)
    def __eq__(self, other):      return self._data[0] == float(other)
    def __truediv__(self, other): return _FakeTensor([v / float(other) for v in self._data])

    def sum(self):   return _FakeTensor([sum(self._data)])
    def norm(self):  return _FakeTensor([math.sqrt(sum(v * v for v in self._data))])
    def backward(self): pass
    def item(self):  return self._data[0]


class _Fake2DTensor:
    """Represents a (n_interfaces, n_features) tensor — only __len__ is needed."""
    def __init__(self, rows):
        self._rows = rows

    def __len__(self): return len(self._rows)


class _FakeSGD:
    def __init__(self, params, lr=0.01):
        self.param_groups = [{"lr": lr}]
    def zero_grad(self): pass
    def step(self): pass


class _FakeAdam:
    def __init__(self, params, lr=1e-3):
        self.param_groups = [{"lr": lr}]
    def zero_grad(self): pass
    def step(self): pass


class _FakeOptim:
    SGD  = _FakeSGD
    Adam = _FakeAdam


def _fake_mse_loss(pred, target):
    n = len(pred)
    pd = [float(pred[i]) for i in range(n)]
    td = [float(target[i]) for i in range(n)]
    mse = sum((p - t) ** 2 for p, t in zip(pd, td)) / max(n, 1)
    return _FakeTensor([mse])


def _fake_kl_div(log_input, target, reduction="batchmean"):
    n = len(log_input)
    li = [float(log_input[i]) for i in range(n)]
    td = [float(target[i]) for i in range(n)]
    kl = sum(t * (math.log(max(t, 1e-10)) - p) for t, p in zip(td, li))
    return _FakeTensor([kl / max(n, 1)])


class _FakeFunctional:
    mse_loss = staticmethod(_fake_mse_loss)
    kl_div   = staticmethod(_fake_kl_div)


class _FakeInit:
    @staticmethod
    def xavier_uniform_(tensor): pass


class _FakeNN:
    functional = _FakeFunctional()
    init       = _FakeInit()


class _FakeTorch:
    float32 = "float32"
    optim   = _FakeOptim
    nn      = _FakeNN()

    def tensor(self, data, dtype=None):
        if data and isinstance(data[0], list):
            return _Fake2DTensor(data)
        return _FakeTensor([float(x) for x in data])

    def no_grad(self):
        @contextlib.contextmanager
        def _noop():
            yield
        return _noop()

    def log_softmax(self, tensor, dim=0):
        data = [float(tensor[i]) for i in range(len(tensor))]
        max_v = max(data) if data else 0.0
        exps = [math.exp(v - max_v) for v in data]
        total = sum(exps) or 1.0
        return _FakeTensor([math.log(max(e / total, 1e-10)) for e in exps])

    def softmax(self, tensor, dim=0):
        data = [float(tensor[i]) for i in range(len(tensor))]
        max_v = max(data) if data else 0.0
        exps = [math.exp(v - max_v) if v != float("-inf") else 0.0 for v in data]
        total = sum(exps) or 1.0
        return _FakeTensor([e / total for e in exps])

    def empty(self, *dims):
        class _ShapedTensor:
            shape = dims
        return _ShapedTensor()

    def save(self, obj, path): pass

    def load(self, path, map_location=None, weights_only=True):
        class _W:
            shape = (16, omr_metrics.N_FEATURES)
        return {"net.0.weight": _W()}


_fake_torch = _FakeTorch()


class _FakeModel:
    """Simulates InterfaceScorer using plain Python."""

    def __init__(self, scores=None):
        self._fixed_scores = scores
        self.training = False

    def __call__(self, feat_tensor):
        n = len(feat_tensor)
        if self._fixed_scores is not None:
            return _FakeTensor(self._fixed_scores[:n])
        return _FakeTensor([1.0 / (i + 1) for i in range(n)])

    def train(self):  self.training = True
    def eval(self):   self.training = False
    def parameters(self): return []
    def state_dict(self): return {"fake": "weights"}
    def load_state_dict(self, d): pass


@pytest.fixture
def torch_env():
    """Inject fake torch into the omr_metrics namespace so PyTorch-dependent
    functions (_compute_weights, _train_step, _get_model, _save_model) can be
    exercised without a real installation."""
    with (
        patch.dict(omr_metrics.__dict__, {"torch": _fake_torch}),
        patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
        patch.object(omr_metrics, "_optimizer", None),
    ):
        yield _fake_torch


# ===========================================================================
# _compute_weights — unit tests
# ===========================================================================

class TestComputeWeights:
    def test_returns_weights_and_scores_keys(self, torch_env):
        model = _FakeModel(scores=[2.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": _WAN2})
        assert "probs" in result
        assert "scores" in result

    def test_weights_are_positive_integers(self, torch_env):
        model = _FakeModel(scores=[3.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": _WAN2})
        for p in result["probs"].values():
            assert isinstance(p, float)
            assert 0.0 <= p <= 1.0

    def test_scores_sum_to_100(self, torch_env):
        model = _FakeModel(scores=[3.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": _WAN2})
        total = sum(result["scores"].values())
        assert abs(total - 100.0) < 0.1

    def test_interface_keys_match_input(self, torch_env):
        model = _FakeModel(scores=[1.0, 0.5, 0.2])
        data = {"eth0": _WAN, "lte0": _MODEM_WAN, "wlan0": _WIFI_WAN}
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights(data)
        assert set(result["probs"].keys()) == {"eth0", "lte0", "wlan0"}
        assert set(result["scores"].keys()) == {"eth0", "lte0", "wlan0"}

    def test_higher_raw_score_yields_higher_weight(self, torch_env):
        # wan gets score 5.0, wan2 gets 1.0 → wan's prob must be larger
        model = _FakeModel(scores=[5.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": _WAN2})
        assert result["probs"]["wan"] > result["probs"]["wan2"]

    def test_offline_interface_gets_minimum_weight(self, torch_env):
        offline = {**_WAN2, "status": "offline"}
        model = _FakeModel(scores=[1.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": offline})
        # Offline interface is masked to -inf → softmax ≈ 0 → prob ≈ 0.0
        assert result["probs"]["wan2"] < 0.01
        assert result["probs"]["wan"]  > result["probs"]["wan2"]

    def test_online_status_not_masked(self, torch_env):
        model = _FakeModel(scores=[1.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN, "wan2": _WAN2})
        assert result["probs"]["wan"]  > 0.0
        assert result["probs"]["wan2"] > 0.0

    def test_none_status_not_masked(self, torch_env):
        no_status = {**_WAN, "status": None}
        model = _FakeModel(scores=[1.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": no_status, "wan2": _WAN2})
        assert result["probs"]["wan"] > 0.0

    def test_explain_includes_all_feature_names(self, torch_env):
        model = _FakeModel(scores=[1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN}, explain=True)
        assert "features" in result
        assert set(result["features"]["wan"].keys()) == set(omr_metrics.FEATURE_NAMES)

    def test_explain_false_omits_features(self, torch_env):
        model = _FakeModel(scores=[1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN}, explain=False)
        assert "features" not in result

    def test_feature_values_are_rounded_to_4dp(self, torch_env):
        model = _FakeModel(scores=[1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN}, explain=True)
        for v in result["features"]["wan"].values():
            assert v == round(v, 4)

    def test_single_interface_gets_maximum_weight(self, torch_env):
        # Single online interface: softmax([x]) = [1.0] → prob = 1.0
        model = _FakeModel(scores=[2.5])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            result = omr_metrics._compute_weights({"wan": _WAN})
        assert abs(result["probs"]["wan"] - 1.0) < 0.01

    def test_all_offline_weights_are_zero(self, torch_env):
        """When every interface is offline the softmax of -inf values is NaN;
        the implementation should not crash and probs are effectively 0."""
        data = {
            "wan":  {**_WAN,  "status": "offline"},
            "wan2": {**_WAN2, "status": "offline"},
        }
        model = _FakeModel(scores=[1.0, 1.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            # Should not raise
            result = omr_metrics._compute_weights(data)
        assert "probs" in result


# ===========================================================================
# _train_step — unit tests
# ===========================================================================

class TestTrainStep:
    def test_single_interface_returns_zero_immediately(self, torch_env):
        with patch.object(omr_metrics, "_get_model", return_value=_FakeModel()):
            loss = omr_metrics._train_step({"wan": _WAN}, {"wan": 1.0}, lr=0.01)
        assert loss == 0.0

    def test_returns_non_negative_float(self, torch_env):
        model = _FakeModel(scores=[1.0, 0.5])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            loss = omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 1.0, "wan2": 0.0}, lr=0.01
            )
        assert isinstance(loss, float)
        assert loss >= 0.0

    def test_perfect_prediction_gives_low_loss(self, torch_env):
        # Model returns [3.0, 0.0] → softmax ≈ [1.0, 0.0]; target = {wan: 1.0, wan2: 0.0}
        model = _FakeModel(scores=[10.0, -10.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            loss = omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 1.0, "wan2": 0.0}, lr=0.01
            )
        assert loss < 0.01

    def test_wrong_prediction_gives_higher_loss(self, torch_env):
        # Model predicts wan≈1; target gives all weight to wan2 → high loss
        model = _FakeModel(scores=[10.0, -10.0])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            loss = omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 0.0, "wan2": 1.0}, lr=0.01
            )
        assert loss > 0.1

    def test_target_weights_are_normalized(self, torch_env):
        """Targets summing to 10 must behave the same as if they summed to 1."""
        model_a = _FakeModel(scores=[1.0, 0.5])
        model_b = _FakeModel(scores=[1.0, 0.5])
        with patch.object(omr_metrics, "_get_model", return_value=model_a):
            loss_norm = omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 1.0, "wan2": 0.0}, lr=0.0
            )
        with patch.object(omr_metrics, "_get_model", return_value=model_b):
            loss_unnorm = omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 10.0, "wan2": 0.0}, lr=0.0
            )
        assert abs(loss_norm - loss_unnorm) < 1e-9

    def test_zero_target_sum_raises_value_error(self, torch_env):
        model = _FakeModel(scores=[1.0, 0.5])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            with pytest.raises(ValueError, match="positive mass"):
                omr_metrics._train_step(
                    {"wan": _WAN, "wan2": _WAN2}, {"wan": 0.0, "wan2": 0.0}, lr=0.01
                )

    def test_history_forwarded_to_feature_extraction(self, torch_env):
        model = _FakeModel(scores=[1.0, 0.5])
        history_data = {
            "wan": _history_at(_WAN, [{"latency": 20.0}] * 3),
            "wan2": _history_at(_WAN2, [{"latency": 30.0}] * 3),
        }
        captured = {}

        def fake_extract(payload, history=None):
            captured[payload["interface"]] = history
            return [0.5] * omr_metrics.N_FEATURES

        with (
            patch.object(omr_metrics, "_get_model", return_value=model),
            patch.object(omr_metrics, "_extract_features", side_effect=fake_extract),
        ):
            omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2},
                {"wan": 1.0, "wan2": 0.0},
                lr=0.01,
                history_data=history_data,
            )

        assert captured["wan"] == history_data["wan"]
        assert captured["wan2"] == history_data["wan2"]

    def test_model_toggled_train_then_eval(self, torch_env):
        model = _FakeModel(scores=[1.0, 0.5])
        with patch.object(omr_metrics, "_get_model", return_value=model):
            omr_metrics._train_step(
                {"wan": _WAN, "wan2": _WAN2}, {"wan": 1.0, "wan2": 0.0}, lr=0.01
            )
        assert model.training is False   # must be back in eval mode

    def test_three_interfaces(self, torch_env):
        model = _FakeModel(scores=[3.0, 2.0, 1.0])
        data = {"wan": _WAN, "wan2": _WAN2, "lte": _MODEM_WAN}
        with patch.object(omr_metrics, "_get_model", return_value=model):
            loss = omr_metrics._train_step(
                data, {"wan": 1.0, "wan2": 0.0, "lte": 0.0}, lr=0.01
            )
        assert isinstance(loss, float)
        assert loss >= 0.0


# ===========================================================================
# _get_model — unit tests
# ===========================================================================

class TestGetModel:
    def test_returns_cached_model(self, torch_env):
        sentinel = _FakeModel()
        omr_metrics._decision_model = sentinel
        with patch.object(omr_metrics, "_make_model") as mock_make:
            result = omr_metrics._get_model()
        assert result is sentinel
        mock_make.assert_not_called()

    def test_calls_make_model_when_no_file(self, torch_env):
        fresh = _FakeModel()
        with (
            patch("os.path.isfile", return_value=False),
            patch.object(omr_metrics, "_make_model", return_value=fresh) as mock_make,
        ):
            result = omr_metrics._get_model()
        mock_make.assert_called_once()
        assert result is fresh

    def test_caches_result_of_make_model(self, torch_env):
        fresh = _FakeModel()
        with (
            patch("os.path.isfile", return_value=False),
            patch.object(omr_metrics, "_make_model", return_value=fresh),
        ):
            omr_metrics._get_model()
        assert omr_metrics._decision_model is fresh

    def test_loads_from_file_when_present(self, torch_env):
        """When a model file exists the state dict is loaded rather than
        calling _make_model."""
        class _LoadableScorer:
            def __init__(self): pass
            def load_state_dict(self, d): self._sd = d
            def eval(self): pass

        with (
            patch("os.path.isfile", return_value=True),
            patch.dict(omr_metrics.__dict__, {"InterfaceScorer": _LoadableScorer}),
            patch.object(omr_metrics, "_make_model") as mock_make,
        ):
            result = omr_metrics._get_model()

        mock_make.assert_not_called()
        assert isinstance(result, _LoadableScorer)

    def test_falls_back_to_make_model_on_load_error(self, torch_env):
        class _BrokenScorer:
            def __init__(self): pass
            def load_state_dict(self, d): raise RuntimeError("corrupt file")
            def eval(self): pass

        fallback = _FakeModel()
        with (
            patch("os.path.isfile", return_value=True),
            patch.dict(omr_metrics.__dict__, {"InterfaceScorer": _BrokenScorer}),
            patch.object(omr_metrics, "_make_model", return_value=fallback) as mock_make,
        ):
            result = omr_metrics._get_model()

        mock_make.assert_called_once()
        assert result is fallback


# ===========================================================================
# _save_model — unit tests
# ===========================================================================

class TestSaveModel:
    def test_writes_to_unique_tmp_then_replaces(self, torch_env, tmp_path):
        replaced = []
        model = _FakeModel()
        model_file = str(tmp_path / "model.pt")

        def spy_replace(src, dst):
            replaced.append((src, dst))
            _REAL_REPLACE(src, dst)

        with (
            patch.object(omr_metrics, "DECISION_MODEL_FILE", model_file),
            patch("os.replace", side_effect=spy_replace),
        ):
            omr_metrics._save_model(model)

        assert len(replaced) == 1
        src, dst = replaced[0]
        # Unique per call (not a fixed .pt.tmp shared by the workers), same dir
        assert src != model_file + ".tmp"
        assert os.path.dirname(src) == str(tmp_path)
        assert src.endswith(".tmp")
        assert dst == model_file
        assert os.stat(model_file).st_mode & 0o777 == 0o600
        assert os.listdir(tmp_path) == ["model.pt"]

    def test_passes_state_dict_to_torch_save(self, torch_env, tmp_path):
        saved = []
        model = _FakeModel()

        patched_torch = _FakeTorch()
        patched_torch.save = lambda obj, f: saved.append((obj, f.name))

        with (
            patch.dict(omr_metrics.__dict__, {"torch": patched_torch}),
            patch.object(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "model.pt")),
        ):
            omr_metrics._save_model(model)

        assert len(saved) == 1
        obj, _ = saved[0]
        assert obj == model.state_dict()

    def test_save_error_removes_tmp_file(self, torch_env, tmp_path):
        broken_torch = _FakeTorch()
        broken_torch.save = lambda obj, f: (_ for _ in ()).throw(OSError("disk full"))
        with (
            patch.dict(omr_metrics.__dict__, {"torch": broken_torch}),
            patch.object(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "model.pt")),
        ):
            omr_metrics._save_model(_FakeModel())  # must not raise
        assert os.listdir(tmp_path) == []

    def test_save_error_does_not_raise(self, torch_env):
        model = _FakeModel()
        broken_torch = _FakeTorch()
        broken_torch.save = lambda obj, path: (_ for _ in ()).throw(OSError("disk full"))

        with (
            patch.dict(omr_metrics.__dict__, {"torch": broken_torch}),
            patch.object(omr_metrics, "DECISION_MODEL_FILE", "/fake/model.pt"),
        ):
            assert omr_metrics._save_model(model) is False  # must not raise


# ===========================================================================
# InterfaceMetrics — new fields (weight, asn)
# ===========================================================================

class TestInterfaceMetricsDefaults:
    def test_weight_defaults_to_100(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        payload = {k: v for k, v in _WAN.items() if k != "weight"}
        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            user_client.post("/metrics", json=payload)

        assert captured["payload"]["weight"] == 100

    def test_weight_can_be_set_explicitly(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            user_client.post("/metrics", json={**_WAN, "weight": 50})

        assert captured["payload"]["weight"] == 50

    def test_asn_defaults_to_none(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        payload = {k: v for k, v in _WAN.items() if k != "asn"}
        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            user_client.post("/metrics", json=payload)

        assert captured["payload"]["asn"] is None

    def test_asn_can_be_set_explicitly(self, user_client):
        captured = {}

        def fake_write(username, payload):
            captured["payload"] = payload

        with patch.object(omr_metrics, "_write_interface", side_effect=fake_write):
            user_client.post("/metrics", json={**_WAN, "asn": "AS1234"})

        assert captured["payload"]["asn"] == "AS1234"

    def test_weight_and_asn_returned_in_get(self, user_client):
        stored = {**_WAN, "weight": 75, "asn": "AS5678"}
        with patch.object(omr_metrics, "_read_user", return_value={"wan": stored}):
            r = user_client.get("/metrics?interface=wan")
        assert r.status_code == 200
        data = r.json()
        assert data["weight"] == 75
        assert data["asn"] == "AS5678"


# ===========================================================================
# _compute_weights_heuristic — unit tests
# ===========================================================================

_H_CONG0  = {**_WAN,  "congestion": {"score": 0,   "level": "none"}}
_H_CONG50 = {**_WAN2, "congestion": {"score": 50,  "level": "moderate"}}
_H_CONG100 = {**_WAN2, "congestion": {"score": 100, "level": "severe"}}
_H_OFFLINE = {**_WAN2, "status": "offline"}
_H_NO_LAT  = {**_WAN,  "latency": None}
_H_NO_CONG = {**_WAN,  "congestion": None}


class TestComputeWeightsHeuristic:
    def test_returns_weights_and_scores_keys(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0})
        assert "probs" in result
        assert "scores" in result

    def test_interface_keys_match_input(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG50})
        assert set(result["probs"].keys()) == {"wan", "wan2"}
        assert set(result["scores"].keys()) == {"wan", "wan2"}

    def test_equal_congestion_gives_equal_weights(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG0})
        assert result["probs"]["wan"] == result["probs"]["wan2"]

    def test_equal_interfaces_get_equal_probs(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG0})
        assert abs(result["probs"]["wan"] - result["probs"]["wan2"]) < 1e-9

    def test_single_interface_gets_high_prob(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0})
        assert result["probs"]["wan"] > 0.5

    def test_lower_congestion_gives_higher_weight(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG50})
        assert result["probs"]["wan"] > result["probs"]["wan2"]

    def test_offline_interface_gets_zero_prob(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_OFFLINE})
        assert result["probs"]["wan2"] == 0.0

    def test_stale_snapshot_treated_as_offline(self):
        # the latest query reaches back a day: a WAN whose tracker stopped
        # posting kept its weight that long
        stale = {**_H_CONG0, "timestamp": int(time.time()) - omr_metrics._STALE_S - 60}
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": stale})
        assert result["probs"]["wan2"] == 0.0 and result["probs"]["wan"] > 0.0
        assert omr_metrics._decision_confidence(stale) == "none"

    def test_no_latency_treated_as_offline(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_NO_LAT})
        assert result["probs"]["wan2"] == 0.0

    def test_all_offline_gives_equal_fallback(self):
        offline1 = {**_WAN,  "status": "offline"}
        offline2 = {**_WAN2, "status": "offline"}
        result = omr_metrics._compute_weights_heuristic({"wan": offline1, "wan2": offline2})
        assert result["probs"]["wan"] == result["probs"]["wan2"]

    def test_congestion_100_gives_lower_prob(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG100})
        # cong=100 → cong_q=0; other signals (latency, loss, jitter) still contribute
        # so prob > 0 but significantly lower than cong=0
        assert result["probs"]["wan"] > result["probs"]["wan2"]
        assert result["probs"]["wan2"] < 0.45

    def test_no_congestion_falls_back_to_latency_loss(self):
        # No congestion field; latency and loss should still produce a valid prob.
        result = omr_metrics._compute_weights_heuristic({"wan": _H_NO_CONG, "wan2": _H_CONG0})
        assert result["probs"]["wan"] >= 0.0
        assert result["probs"]["wan2"] >= 0.0

    def test_scores_are_quality_percentages(self):
        result = omr_metrics._compute_weights_heuristic({"wan": _H_CONG0, "wan2": _H_CONG50})
        for s in result["scores"].values():
            assert 0.0 <= s <= 100.0

    def test_all_probs_are_valid_floats(self):
        result = omr_metrics._compute_weights_heuristic(
            {"wan": _H_CONG0, "wan2": _H_CONG50, "lte": _H_OFFLINE}
        )
        for p in result["probs"].values():
            assert isinstance(p, float)
            assert 0.0 <= p <= 1.0

    def test_three_interfaces_all_online(self):
        third = {**_WAN, "interface": "lte0", "congestion": {"score": 20, "level": "low"}}
        result = omr_metrics._compute_weights_heuristic(
            {"wan": _H_CONG0, "wan2": _H_CONG50, "lte0": third}
        )
        assert len(result["probs"]) == 3
        assert result["probs"]["wan"] > result["probs"]["wan2"] > 0


# ===========================================================================
# _parse_since — unit tests
# ===========================================================================

class TestParseSince:
    @pytest.mark.parametrize("shorthand,expected", [
        ("15m",  900),
        ("30m",  1800),
        ("1h",   3600),
        ("6h",   21600),
        ("12h",  43200),
        ("24h",  86400),
        ("2d",   172800),
        ("7d",   604800),
        ("30d",  2592000),
    ])
    def test_known_shorthands(self, shorthand, expected):
        assert omr_metrics._parse_since(shorthand) == expected

    def test_raw_integer_string(self):
        assert omr_metrics._parse_since("7200") == 7200

    def test_raw_integer_below_60_clamped_to_60(self):
        assert omr_metrics._parse_since("30") == 60

    def test_window_capped(self):
        # any user asked for years of history
        assert omr_metrics._parse_since("999999999") == omr_metrics.SINCE_MAX_SECONDS == 2592000

    def test_invalid_string_returns_default_3600(self):
        assert omr_metrics._parse_since("badvalue") == 3600

    def test_whitespace_trimmed(self):
        assert omr_metrics._parse_since("  1h  ") == 3600

    def test_case_insensitive(self):
        assert omr_metrics._parse_since("1H") == 3600
        assert omr_metrics._parse_since("7D") == 604800


# ===========================================================================
# JSONBackend.read_history — stub always returns []
# ===========================================================================

class TestJSONBackendHistory:
    def test_returns_empty_list(self):
        backend = omr_metrics.JSONBackend()
        assert backend.read_history("alice", "wan", 3600, 100) == []

    def test_returns_empty_list_regardless_of_params(self):
        backend = omr_metrics.JSONBackend()
        assert backend.read_history("bob", "wan2", 86400, 5000) == []


# ===========================================================================
# GET /metrics/history — endpoint tests
# ===========================================================================

class TestGetMetricsHistory:
    def _get(self, client, **params):
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        return client.get(f"/metrics/history?{qs}" if qs else "/metrics/history")

    def test_returns_501_with_json_backend(self, user_client):
        with patch.object(omr_metrics, "_get_backend",
                          return_value=omr_metrics.JSONBackend()):
            r = self._get(user_client, interface="wan")
        assert r.status_code == 501
        assert "JSON" in r.json()["error"]

    def test_no_interface_returns_all_interfaces(self, user_client):
        all_hist = {"wan": [_WAN], "wan2": [_WAN2]}
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = all_hist
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            r = self._get(user_client)  # no interface param
        assert r.status_code == 200
        assert isinstance(r.json(), dict)
        assert set(r.json().keys()) == {"wan", "wan2"}

    def test_returns_list_from_read_history(self, user_client):
        fake_history = [_WAN, {**_WAN, "timestamp": 1_700_001_000}]
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = fake_history
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            r = self._get(user_client, interface="wan")
        assert r.status_code == 200
        assert len(r.json()) == 2

    def test_since_defaults_to_1h(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            self._get(user_client, interface="wan")
        _, _, since_seconds, _ = mock_influx.read_history.call_args.args
        assert since_seconds == 3600

    def test_since_param_parsed(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            self._get(user_client, interface="wan", since="24h")
        _, _, since_seconds, _ = mock_influx.read_history.call_args.args
        assert since_seconds == 86400

    def test_limit_param_forwarded(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            self._get(user_client, interface="wan", limit=50)
        _, _, _, limit = mock_influx.read_history.call_args.args
        assert limit == 50

    def test_interface_param_forwarded(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            self._get(user_client, interface="wan2")
        _, interface, _, _ = mock_influx.read_history.call_args.args
        assert interface == "wan2"

    def test_user_queried_is_current_user(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            self._get(user_client, interface="wan")
        username, _, _, _ = mock_influx.read_history.call_args.args
        assert username == "openmptcprouter"

    def test_admin_can_query_other_user(self, admin_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_history.return_value = []
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            admin_client.get("/metrics/history?interface=wan&username=openmptcprouter")
        username, _, _, _ = mock_influx.read_history.call_args.args
        assert username == "openmptcprouter"

    def test_unauthenticated_returns_403(self, unauth_client):
        r = self._get(unauth_client, interface="wan")
        assert r.status_code == 403


# ===========================================================================
# InfluxBackend.read_history — unit tests
# ===========================================================================

class TestInfluxBackendHistory:
    def _make_backend(self):
        """Create an InfluxBackend with a mocked InfluxDBClient3."""
        mock_client = MagicMock()
        with patch.dict("sys.modules", {
            "influxdb_client_3": MagicMock(InfluxDBClient3=MagicMock(return_value=mock_client))
        }):
            backend = omr_metrics.InfluxBackend("http://localhost", "tok", "omr", "bucket")
        backend._client = mock_client
        return backend, mock_client

    def _fake_table(self, rows):
        """rows: list of (ts, json_str) tuples. The times as arrow gives
        them without pandas: naive datetimes, in UTC."""
        import datetime as _dt

        def _naive_utc(v):
            return _dt.datetime.fromtimestamp(v, _dt.timezone.utc).replace(tzinfo=None)

        table = MagicMock()
        table.to_pydict.return_value = {
            "time":         [_naive_utc(ts) for ts, _ in rows],
            "json_payload": [js       for _, js in rows],
        }
        return table

    def _fake_all_table(self, rows):
        """rows: list of (ts, interface, json_str) tuples."""
        class _Ts:
            def __init__(self, v): self._v = v
            def timestamp(self): return self._v

        table = MagicMock()
        table.to_pydict.return_value = {
            "time":         [_Ts(ts) for ts, _, _ in rows],
            "interface":    [iface    for _, iface, _ in rows],
            "json_payload": [js       for _, _, js in rows],
        }
        return table

    def test_returns_empty_list_on_query_error(self):
        backend, mock_client = self._make_backend()
        mock_client.query.side_effect = Exception("connection refused")
        assert backend.read_history("alice", "wan", 3600, 100) == []

    def test_returns_parsed_payloads(self):
        backend, mock_client = self._make_backend()
        row = json.dumps({**_WAN, "timestamp": 1_700_000_000})
        mock_client.query.return_value = self._fake_table([(1_700_000_000, row)])
        result = backend.read_history("alice", "wan", 3600, 100)
        assert len(result) == 1
        assert result[0]["interface"] == "wan"
        assert result[0]["latency"] == 25.0

    def test_multiple_rows_returned_in_order(self):
        backend, mock_client = self._make_backend()
        rows = [
            (1_700_000_000, json.dumps({**_WAN, "timestamp": 1_700_000_000})),
            (1_700_001_000, json.dumps({**_WAN, "timestamp": 1_700_001_000})),
            (1_700_002_000, json.dumps({**_WAN, "timestamp": 1_700_002_000})),
        ]
        mock_client.query.return_value = self._fake_table(rows)
        result = backend.read_history("alice", "wan", 3600, 100)
        assert len(result) == 3
        assert result[0]["timestamp"] == 1_700_000_000
        assert result[2]["timestamp"] == 1_700_002_000

    def test_adds_timestamp_from_influx_when_missing_in_payload(self):
        backend, mock_client = self._make_backend()
        payload_no_ts = {k: v for k, v in _WAN.items() if k != "timestamp"}
        row = (1_700_005_000, json.dumps(payload_no_ts))
        mock_client.query.return_value = self._fake_table([row])
        result = backend.read_history("alice", "wan", 3600, 100)
        assert result[0]["timestamp"] == 1_700_005_000

    def test_naive_utc_time_not_shifted_by_the_local_zone(self, monkeypatch):
        # .timestamp() took arrow's naive UTC time for local time
        import time as _time
        monkeypatch.setenv("TZ", "Europe/Paris")
        _time.tzset()
        try:
            backend, mock_client = self._make_backend()
            payload_no_ts = {k: v for k, v in _WAN.items() if k != "timestamp"}
            mock_client.query.return_value = self._fake_table([(1_700_005_000, json.dumps(payload_no_ts))])
            assert backend.read_history("alice", "wan", 3600, 100)[0]["timestamp"] == 1_700_005_000
        finally:
            monkeypatch.delenv("TZ")
            _time.tzset()

    def test_query_uses_correct_username_and_interface(self):
        backend, mock_client = self._make_backend()
        mock_client.query.return_value = self._fake_table([])
        backend.read_history("bob", "lte0", 7200, 200)
        call_kwargs = mock_client.query.call_args
        params = call_kwargs.kwargs.get("query_parameters") or call_kwargs[1].get("query_parameters", {})
        assert params.get("username") == "bob"
        assert params.get("interface") == "lte0"

    def test_single_interface_query_selects_newest_limit_then_orders_ascending(self):
        backend, mock_client = self._make_backend()
        mock_client.query.return_value = self._fake_table([])

        backend.read_history("alice", "wan", 3600, 7)

        sql = mock_client.query.call_args.args[0]
        assert "ROW_NUMBER() OVER (ORDER BY time DESC)" in sql
        assert ") AS ranked WHERE rn <= 7" in sql
        assert sql.endswith("ORDER BY time ASC")

    def test_skips_rows_with_invalid_json(self):
        backend, mock_client = self._make_backend()
        rows = [
            (1_700_000_000, "{invalid json"),
            (1_700_001_000, json.dumps({**_WAN, "timestamp": 1_700_001_000})),
        ]
        mock_client.query.return_value = self._fake_table(rows)
        result = backend.read_history("alice", "wan", 3600, 100)
        assert len(result) == 1
        assert result[0]["timestamp"] == 1_700_001_000

    def test_returns_empty_list_when_to_pydict_raises(self):
        backend, mock_client = self._make_backend()
        table = MagicMock()
        table.to_pydict.side_effect = Exception("parse error")
        mock_client.query.return_value = table
        assert backend.read_history("alice", "wan", 3600, 100) == []

    def test_all_interfaces_limit_caps_the_whole_answer(self):
        # Per interface only, limit=10000 loaded interfaces x 10000 payloads
        # in one request: the OOM of a small VPS.
        backend, mock_client = self._make_backend()
        rows = [
            (1_700_000_000, "wan", json.dumps({**_WAN, "timestamp": 1_700_000_000})),
            (1_700_000_060, "wan", json.dumps({**_WAN, "timestamp": 1_700_000_060})),
            (1_700_000_030, "wan2", json.dumps({**_WAN2, "timestamp": 1_700_000_030})),
            (1_700_000_090, "wan2", json.dumps({**_WAN2, "timestamp": 1_700_000_090})),
            (1_700_000_120, "wan3", json.dumps({**_WAN, "interface": "wan3"})),
        ]
        mock_client.query.return_value = self._fake_all_table(rows)

        result = backend.read_history("alice", None, 3600, 3)

        assert sum(len(entries) for entries in result.values()) == 3
        assert [entry["timestamp"] for entry in result["wan"]] == [1_700_000_000, 1_700_000_060]
        assert [entry["timestamp"] for entry in result["wan2"]] == [1_700_000_030]

    def test_latest_query_returns_one_row_per_interface(self):
        backend, mock_client = self._make_backend()
        mock_client.query.return_value = self._fake_all_table([])
        backend.read_all()
        backend.read_user("alice")
        for call in mock_client.query.call_args_list:
            sql = call.args[0]
            assert "ROW_NUMBER() OVER (PARTITION BY username, interface ORDER BY time DESC)" in sql
            assert sql.rstrip().endswith("WHERE rn = 1")
        assert "username = $username" in mock_client.query.call_args_list[1].args[0]

    def test_all_interfaces_query_limits_inside_sql(self):
        backend, mock_client = self._make_backend()
        mock_client.query.return_value = self._fake_all_table([])
        backend.read_history("alice", None, 3600, 7)
        sql = mock_client.query.call_args.args[0]
        assert "ROW_NUMBER() OVER (PARTITION BY interface" in sql
        assert "ORDER BY time DESC" in sql
        assert ") AS ranked WHERE rn <= 7" in sql
        # the newest rows of every interface in turn, 7 in all
        assert "ORDER BY rn ASC, time DESC LIMIT 7" in sql
        assert sql.endswith("ORDER BY interface ASC, time ASC")


# ===========================================================================
# Availability report — /metrics/report
# ===========================================================================

class _Ts:
    """Arrow's naive datetime: utctimetuple() reads it as UTC."""
    def __init__(self, v):
        self._v = v

    def utctimetuple(self):
        return time.gmtime(self._v)


def _report_raw(**kw):
    raw = {"samples": 100, "up_samples": 100, "first_seen": 1_000, "last_seen": 4_000,
           "transitions": [(1_000, True)], "transitions_truncated": False}
    raw.update(kw)
    return raw


class TestReportInterface:
    def test_no_outage(self):
        r = omr_metrics._report_interface(_report_raw(latency_avg=20.123456, latency_p95=30))
        assert r["availability_pct"] == 100.0
        assert r["outages"] == {"count": 0, "total_s": 0, "longest_s": 0, "mean_s": None,
                                "mtbf_s": None, "truncated": False, "recent": []}
        assert r["latency"] == {"avg": 20.123, "p50": None, "p95": 30.0, "max": None}

    def test_outages_from_transitions_newest_first(self):
        r = omr_metrics._report_interface(_report_raw(
            up_samples=90,
            transitions=[(1_000, True), (1_500, False), (1_800, True),
                         (2_000, False), (2_100, True)],
        ))
        o = r["outages"]
        assert r["availability_pct"] == 90.0
        assert o["count"] == 2
        assert o["total_s"] == 400 and o["longest_s"] == 300 and o["mean_s"] == 200.0
        # 3000 s observed, 400 s down, 2 outages
        assert o["mtbf_s"] == 1300.0
        assert o["recent"] == [
            {"start": 2_000, "end": 2_100, "duration_s": 100},
            {"start": 1_500, "end": 1_800, "duration_s": 300},
        ]

    def test_outage_still_going_ends_at_last_sample(self):
        r = omr_metrics._report_interface(_report_raw(transitions=[(1_000, True), (3_400, False)]))
        assert r["outages"]["recent"] == [
            {"start": 3_400, "end": None, "duration_s": 600, "ongoing": True}]

    def test_down_from_the_start_of_the_window(self):
        r = omr_metrics._report_interface(_report_raw(transitions=[(1_000, False), (1_200, True)]))
        assert r["outages"]["recent"] == [{"start": 1_000, "end": 1_200, "duration_s": 200}]

    def test_truncated_up_first_is_skipped(self):
        # The oldest state changes were cut: the first one kept ends an
        # outage whose start is unknown.
        r = omr_metrics._report_interface(_report_raw(
            transitions=[(1_100, True), (1_500, False), (1_600, True)],
            transitions_truncated=True,
        ))
        assert r["outages"]["count"] == 1 and r["outages"]["truncated"] is True

    def test_recent_capped(self, monkeypatch):
        monkeypatch.setattr(omr_metrics, "REPORT_MAX_OUTAGES", 2)
        transitions = [(1_000, True)]
        for t in range(1_100, 2_000, 100):
            transitions += [(t, False), (t + 10, True)]
        r = omr_metrics._report_interface(_report_raw(transitions=transitions))
        assert r["outages"]["count"] == 9
        assert [o["start"] for o in r["outages"]["recent"]] == [1_900, 1_800]

    def test_no_sample(self):
        r = omr_metrics._report_interface({"samples": 0, "up_samples": None,
                                           "first_seen": None, "last_seen": None})
        assert r["availability_pct"] is None
        assert r["outages"]["count"] == 0

    def test_non_finite_aggregate_is_null(self):
        r = omr_metrics._report_interface(_report_raw(loss_avg=float("nan")))
        assert r["loss"]["avg"] is None


class TestInfluxBackendReport:
    def _make_backend(self):
        mock_client = MagicMock()
        with patch.dict("sys.modules", {
            "influxdb_client_3": MagicMock(InfluxDBClient3=MagicMock(return_value=mock_client))
        }):
            backend = omr_metrics.InfluxBackend("http://localhost", "tok", "omr", "bucket")
        backend._client = mock_client
        return backend, mock_client

    def _tables(self, summary, transitions):
        s, t = MagicMock(), MagicMock()
        s.to_pydict.return_value = summary
        t.to_pydict.return_value = transitions
        return [s, t]

    def test_parses_summary_and_transitions(self):
        backend, client = self._make_backend()
        client.query.side_effect = self._tables(
            {"interface": ["wan"], "samples": [10], "up_samples": [9],
             "first_seen": [_Ts(1_000)], "last_seen": [_Ts(1_270)], "latency_avg": [21.5]},
            {"time": [_Ts(1_000), _Ts(1_100), _Ts(1_130)], "interface": ["wan"] * 3,
             "up": [1, 0, 1]},
        )
        r = backend.read_report("alice", None, 3600)
        assert r["wan"]["samples"] == 10 and r["wan"]["latency_avg"] == 21.5
        assert r["wan"]["first_seen"] == 1_000 and r["wan"]["last_seen"] == 1_270
        assert r["wan"]["transitions"] == [(1_000, True), (1_100, False), (1_130, True)]
        assert r["wan"]["transitions_truncated"] is False

    def test_transitions_over_the_cap_drop_the_oldest(self, monkeypatch):
        monkeypatch.setattr(omr_metrics, "REPORT_MAX_TRANSITIONS", 2)
        backend, client = self._make_backend()
        client.query.side_effect = self._tables(
            {"interface": ["wan"], "samples": [10], "up_samples": [9],
             "first_seen": [_Ts(1_000)], "last_seen": [_Ts(1_270)]},
            {"time": [_Ts(1_000), _Ts(1_100), _Ts(1_130)], "interface": ["wan"] * 3,
             "up": [1, 0, 1]},
        )
        r = backend.read_report("alice", None, 3600)
        assert r["wan"]["transitions"] == [(1_100, False), (1_130, True)]
        assert r["wan"]["transitions_truncated"] is True
        sql = client.query.call_args_list[1].args[0]
        assert "AS ranked WHERE rn <= 3 " in sql

    def test_query_error_is_no_report(self):
        # not an empty one: no interface, no outage
        backend, client = self._make_backend()
        client.query.side_effect = Exception("query would exceed file limit of 432 parquet files")
        assert backend.read_report("alice", None, 3600) is None

    def test_queries_are_parameterised_and_windowed(self):
        backend, client = self._make_backend()
        client.query.side_effect = self._tables({"interface": []}, {"time": []})
        backend.read_report("bob", "lte0", 86400)
        for call in client.query.call_args_list:
            sql = call.args[0]
            assert "username = $username AND interface = $interface" in sql
            assert "interval '86400 seconds'" in sql
            assert call.kwargs["query_parameters"] == {"username": "bob", "interface": "lte0"}
        summary_sql, transitions_sql = (c.args[0] for c in client.query.call_args_list)
        assert "approx_percentile_cont(CASE WHEN up = 1 THEN latency END, 0.95)" in summary_sql
        assert "GROUP BY interface" in summary_sql
        assert "LAG(up) OVER (PARTITION BY interface ORDER BY time)" in transitions_sql
        assert "WHERE prev IS NULL OR up <> prev" in transitions_sql

    def test_all_interfaces_has_no_interface_filter(self):
        backend, client = self._make_backend()
        client.query.side_effect = self._tables({"interface": []}, {"time": []})
        backend.read_report("bob", None, 3600)
        assert "$interface" not in client.query.call_args_list[0].args[0]
        assert client.query.call_args_list[0].kwargs["query_parameters"] == {"username": "bob"}

    def test_purged_user_rows_hidden(self):
        backend, client = self._make_backend()
        client.query.side_effect = self._tables({"interface": []}, {"time": []})
        with patch.object(omr_metrics, "_purged_cutoff", return_value=1_700_000_000):
            backend.read_report("bob", None, 3600)
        for call in client.query.call_args_list:
            assert "AND time > '2023-11-14T22:13:20Z'" in call.args[0]


class TestGetMetricsReport:
    def _influx(self, raw=None):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_report.return_value = raw or {}
        return mock_influx

    def test_returns_501_with_json_backend(self, user_client):
        with patch.object(omr_metrics, "_get_backend",
                          return_value=omr_metrics.JSONBackend()):
            r = user_client.get("/metrics/report")
        assert r.status_code == 501

    def test_query_failure_is_503(self, user_client):
        mock_influx = MagicMock(spec=omr_metrics.InfluxBackend)
        mock_influx.read_report.return_value = None
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            r = user_client.get("/metrics/report")
        assert r.status_code == 503

    def test_report_per_interface(self, user_client):
        mock_influx = self._influx({"wan2": _report_raw(), "wan": _report_raw(up_samples=50)})
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            r = user_client.get("/metrics/report")
        assert r.status_code == 200
        body = r.json()
        assert body["since_s"] == 7 * 86400
        assert list(body["interfaces"]) == ["wan", "wan2"]
        assert body["interfaces"]["wan"]["availability_pct"] == 50.0
        assert mock_influx.read_report.call_args.args == ("openmptcprouter", None, 7 * 86400)

    def test_since_and_interface_forwarded_since_capped(self, user_client):
        mock_influx = self._influx()
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            user_client.get("/metrics/report?interface=wan2&since=99999999")
        assert mock_influx.read_report.call_args.args == (
            "openmptcprouter", "wan2", omr_metrics.SINCE_MAX_SECONDS)

    def test_user_cannot_read_another_user(self, user_client):
        mock_influx = self._influx()
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            user_client.get("/metrics/report?username=someone")
        assert mock_influx.read_report.call_args.args[0] == "openmptcprouter"

    def test_admin_can_read_another_user(self, admin_client):
        mock_influx = self._influx()
        with patch.object(omr_metrics, "_get_backend", return_value=mock_influx):
            admin_client.get("/metrics/report?username=someone")
        assert mock_influx.read_report.call_args.args[0] == "someone"

    def test_unauthenticated_returns_403(self, unauth_client):
        assert unauth_client.get("/metrics/report").status_code == 403


# ===========================================================================
# purge_user — a removed user's metrics
# ===========================================================================

class TestPurgeUser:
    """Recreated, a removed user's name got the previous tenant's history
    (WAN IPs, BSSIDs, operators) and weight EMAs."""

    def _influx(self):
        mock_client = MagicMock()
        with patch.dict("sys.modules", {
            "influxdb_client_3": MagicMock(InfluxDBClient3=MagicMock(return_value=mock_client))
        }):
            backend = omr_metrics.InfluxBackend("http://localhost", "tok", "omr", "bucket")
        backend._client = mock_client
        return backend, mock_client

    def test_drops_json_snapshot_of_that_user_only(self, tmp_path):
        metrics_dir = tmp_path / "omr-metrics"
        metrics_dir.mkdir()
        now = int(time.time())
        for user in ("alice", "bob"):
            (metrics_dir / f"{user}.json").write_text(json.dumps({"wan": {**_WAN, "timestamp": now}}))
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
            patch("os.remove", new=_REAL_REMOVE),
            patch.object(omr_metrics, "METRICS_DIR", str(metrics_dir)),
        ):
            omr_metrics.purge_user("alice")
        assert sorted(p.name for p in metrics_dir.glob("*.json")) == ["bob.json"]

    def test_drops_ema_of_that_user_only(self):
        omr_metrics._apply_ema("alice", {"wan": 0.5, "wan2": 0.5})
        omr_metrics._apply_ema("bob", {"wan": 1.0})
        with patch("os.replace", new=_REAL_REPLACE):
            omr_metrics.purge_user("alice")
        with _REAL_OPEN(omr_metrics.EMA_STATE_FILE) as f:
            assert sorted(json.load(f)) == ["bob"]
        assert "alice" not in omr_metrics._weight_ema
        # the new tenant starts from its own probabilities, not the old EMA
        assert omr_metrics._apply_ema("alice", {"wan": 1.0, "wan2": 0.0}) == {"wan": 1.0, "wan2": 0.0}

    def test_records_a_cutoff_past_the_clock_skew(self):
        before = time.time()
        with patch("os.replace", new=_REAL_REPLACE):
            omr_metrics.purge_user("alice")
        cutoff = omr_metrics._purged_cutoff("alice")
        assert cutoff >= before + omr_metrics._MAX_CLOCK_SKEW_S
        assert omr_metrics._purged_cutoff("bob") is None

    def test_old_cutoffs_dropped(self):
        old = time.time() - omr_metrics.SINCE_MAX_SECONDS - 2 * 86400
        with _REAL_OPEN(omr_metrics.PURGED_USERS_FILE, "w") as f:
            json.dump({"gone": old, "recent": time.time()}, f)
        with patch("os.replace", new=_REAL_REPLACE):
            omr_metrics.purge_user("alice")
        assert sorted(omr_metrics._purged_users()) == ["alice", "recent"]

    def test_influx_reads_of_a_purged_user_filter_on_the_cutoff(self):
        backend, mock_client = self._influx()
        with patch("os.replace", new=_REAL_REPLACE):
            omr_metrics.purge_user("alice")
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(omr_metrics._purged_cutoff("alice"))))
        mock_client.query.return_value = MagicMock(to_pydict=MagicMock(return_value={}))
        backend.read_history("alice", None, 3600, 10)
        backend.read_history("alice", "wan", 3600, 10)
        backend.interfaces("alice")
        backend.user_stats("alice")
        sqls = [call.args[0] for call in mock_client.query.call_args_list]
        assert len(sqls) == 5
        assert all(f"AND time > '{iso}'" in sql for sql in sqls)
        mock_client.query.reset_mock()
        backend.read_history("bob", None, 3600, 10)
        assert "AND time > '" not in mock_client.query.call_args.args[0]

    def test_latest_snapshot_hides_rows_before_the_cutoff(self):
        backend, mock_client = self._influx()
        cutoff = 1_700_000_100
        with _REAL_OPEN(omr_metrics.PURGED_USERS_FILE, "w") as f:
            json.dump({"alice": cutoff}, f)
        mock_client.query.return_value = MagicMock(to_pydict=MagicMock(return_value={
            "username": ["alice", "alice", "bob"],
            "interface": ["old", "wan", "wan"],
            "json_payload": [json.dumps({**_WAN, "interface": "old", "timestamp": cutoff - 50}),
                             json.dumps({**_WAN, "timestamp": cutoff + 50}),
                             json.dumps({**_WAN, "timestamp": cutoff - 50})],
            "time": [None, None, None],
        }))
        data = backend.read_all()
        assert sorted(data["alice"]) == ["wan"]   # the new tenant's only
        assert sorted(data["bob"]) == ["wan"]     # not purged, untouched

    def test_never_raises(self):
        omr_metrics._iface_cache["alice"] = (time.monotonic(), {"wan"})
        with (
            patch.object(omr_metrics, "_record_purge", side_effect=OSError("read-only")),
            patch.object(omr_metrics.JSONBackend, "purge_user", side_effect=ValueError("corrupt")),
            patch.object(omr_metrics, "_purge_ema", side_effect=RuntimeError("boom")),
        ):
            omr_metrics.purge_user("alice")
        assert "alice" not in omr_metrics._iface_cache   # the rest still done


# ===========================================================================
# Blocking calls kept off the event loop
# ===========================================================================

class TestBlockingCallsOffLoop:
    """flocks, file I/O and fsync in an async handler held up every request."""

    def _spy(self, threads, result=None):
        def _record(*args, **kwargs):
            threads.append(threading.get_ident())
            return result
        return _record

    def test_decision_ema_in_a_thread(self, user_client):
        threads = []
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_compute_weights_heuristic",
                         return_value={"scores": {}, "probs": {"wan": 1.0}}),
            patch.object(omr_metrics, "_apply_ema", side_effect=self._spy(threads, {"wan": 1.0})),
        ):
            r = user_client.get("/metrics/decision?preemptive=false")
        assert r.status_code == 200
        assert threads and threads[0] != threading.get_ident()

    def test_auto_toggle_in_a_thread(self, admin_client):
        threads = []
        with patch.object(omr_metrics, "_auto_set_enabled", side_effect=self._spy(threads, True)):
            r = admin_client.post("/metrics/decision/auto", json={"enabled": False})
        assert r.status_code == 200
        assert threads and threads[0] != threading.get_ident()

    def test_reset_in_a_thread(self, admin_client):
        threads = []
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_make_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model", side_effect=self._spy(threads, True)),
        ):
            r = admin_client.post("/metrics/decision/reset")
        assert r.status_code == 200
        assert threads and threads[0] != threading.get_ident()

    def test_reset_not_saved_is_an_error(self, admin_client):
        # answered ok, and every other worker kept its own model
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_make_model", return_value=MagicMock()),
            patch.object(omr_metrics, "_save_model", return_value=False),
        ):
            r = admin_client.post("/metrics/decision/reset")
        assert r.status_code == 503


# ===========================================================================
# _metric_level — unit tests
# ===========================================================================

class TestMetricLevel:
    @pytest.mark.parametrize("value,expected", [
        (0.0,   "none"),
        (0.05,  "none"),
        (0.1,   "low"),
        (0.5,   "low"),
        (1.0,   "moderate"),
        (4.9,   "moderate"),
        (5.0,   "high"),
        (14.9,  "high"),
        (15.0,  "severe"),
        (100.0, "severe"),
    ])
    def test_loss_levels(self, value, expected):
        assert omr_metrics._metric_level(value, omr_metrics._LOSS_THRESHOLDS) == expected

    @pytest.mark.parametrize("value,expected", [
        (0.0,   "none"),
        (4.9,   "none"),
        (5.0,   "low"),
        (9.9,   "low"),
        (10.0,  "moderate"),
        (29.9,  "moderate"),
        (30.0,  "high"),
        (59.9,  "high"),
        (60.0,  "severe"),
        (200.0, "severe"),
    ])
    def test_jitter_levels(self, value, expected):
        assert omr_metrics._metric_level(value, omr_metrics._JITTER_THRESHOLDS) == expected

    @pytest.mark.parametrize("value,expected", [
        (0.0,  "none"),
        (24.9, "none"),
        (25.0, "low"),
        (49.9, "low"),
        (50.0, "moderate"),
        (74.9, "moderate"),
        (75.0, "high"),
        (89.9, "high"),
        (90.0, "severe"),
    ])
    def test_congestion_levels(self, value, expected):
        assert omr_metrics._metric_level(value, omr_metrics._CONGESTION_LEVELS) == expected


# ===========================================================================
# _forecast_metric — unit tests
# ===========================================================================

_FM_T0 = 1_700_000_000


def _loss_history(values: list, step: int = 30) -> list:
    """Build a history list with loss values only."""
    return [
        {**_WAN, "loss": v, "timestamp": _FM_T0 + i * step}
        for i, v in enumerate(values)
    ]


def _jitter_history(values: list, step: int = 30) -> list:
    return [
        {**_WAN, "jitter": v, "timestamp": _FM_T0 + i * step}
        for i, v in enumerate(values)
    ]


class TestForecastMetric:
    # --- empty / sparse history ---

    def test_empty_history_returns_none_current(self):
        result = omr_metrics._forecast_metric(
            [], ("loss",), omr_metrics._LOSS_THRESHOLDS,
        )
        assert result["current"] is None
        assert result["predicted"] is None
        assert result["confidence"] == "none"
        assert result["trend"] == "stable"
        assert result["slope_per_min"] == 0.0

    def test_single_point_returns_current_equals_predicted(self):
        hist = _loss_history([2.5])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["current"] == pytest.approx(2.5)
        assert result["predicted"] == pytest.approx(2.5)
        assert result["confidence"] == "none"

    def test_two_points_confidence_low(self):
        hist = _loss_history([1.0, 2.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["confidence"] == "low"

    def test_three_points_confidence_medium(self):
        hist = _loss_history([1.0, 2.0, 3.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["confidence"] == "medium"

    def test_five_points_old_enough_confidence_high(self):
        # 5 points spanning 4 * 30 = 120 seconds → "high"
        hist = _loss_history([1.0, 1.5, 2.0, 2.5, 3.0], step=30)
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["confidence"] == "high"

    # --- current / current_level ---

    def test_current_reflects_last_value(self):
        hist = _loss_history([0.5, 1.0, 3.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["current"] == pytest.approx(3.0)

    def test_current_level_matches_thresholds(self):
        hist = _loss_history([6.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["current_level"] == "high"

    # --- trend ---

    def test_rising_trend_detected(self):
        hist = _loss_history([0.1, 0.5, 1.0, 2.0, 4.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS,
            hi_clamp=100.0, stable_slope_per_min=0.1,
        )
        assert result["trend"] == "rising"

    def test_falling_trend_detected(self):
        hist = _loss_history([8.0, 5.0, 3.0, 1.5, 0.5])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS,
            hi_clamp=100.0, stable_slope_per_min=0.1,
        )
        assert result["trend"] == "falling"

    def test_flat_series_is_stable(self):
        hist = _loss_history([2.0, 2.0, 2.0, 2.0, 2.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS,
            hi_clamp=100.0, stable_slope_per_min=0.1,
        )
        assert result["trend"] == "stable"

    # --- predicted / predicted_level ---

    def test_rising_loss_predicted_higher(self):
        hist = _loss_history([0.5, 1.0, 2.0, 4.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=300,
        )
        assert result["predicted"] > result["current"]

    def test_falling_loss_predicted_lower(self):
        hist = _loss_history([10.0, 7.0, 4.0, 2.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=300,
        )
        assert result["predicted"] < result["current"]

    def test_predicted_clamped_to_zero(self):
        # Rapidly falling loss must not go negative
        hist = _loss_history([5.0, 3.0, 1.0, 0.5])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=3600,
        )
        assert result["predicted"] >= 0.0

    def test_predicted_clamped_to_hi_clamp(self):
        # Rapidly rising loss must not exceed 100 %
        hist = _loss_history([80.0, 90.0, 99.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=3600,
        )
        assert result["predicted"] <= 100.0

    def test_no_hi_clamp_allows_unbounded_prediction(self):
        # Jitter with no hi_clamp should be able to predict beyond any fixed cap
        hist = _jitter_history([10.0, 30.0, 50.0, 80.0])
        result = omr_metrics._forecast_metric(
            hist, ("jitter",), omr_metrics._JITTER_THRESHOLDS, hi_clamp=None, horizon_s=300,
        )
        # Just check no crash and result is non-negative
        assert result["predicted"] >= 0.0

    def test_predicted_level_reflects_predicted_value(self):
        # Force a large rise so predicted lands in "severe" (≥15 %)
        hist = _loss_history([5.0, 8.0, 12.0, 16.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=300,
        )
        assert result["predicted_level"] == omr_metrics._metric_level(
            result["predicted"], omr_metrics._LOSS_THRESHOLDS
        )

    # --- ETA fields ---

    def test_eta_fields_present(self):
        hist = _loss_history([0.5, 1.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert "eta_severe_s" in result
        assert "eta_high_s" in result
        assert "eta_moderate_s" in result

    def test_eta_none_when_falling(self):
        # Falling trend: slope ≤ 0 → ETA never reached
        hist = _loss_history([10.0, 5.0, 2.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["eta_severe_s"] is None
        assert result["eta_high_s"] is None

    def test_eta_zero_when_already_above_threshold(self):
        # current loss = 20 % which is already ≥ severe threshold (15 %)
        hist = _loss_history([15.0, 18.0, 20.0])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        assert result["eta_severe_s"] == 0

    def test_eta_zero_when_above_threshold_and_steady_or_falling(self):
        # null was what a healthy link got: the router saw no severe link
        for values in ([25.0, 25.0, 25.0], [25.0, 20.0, 18.0]):
            result = omr_metrics._forecast_metric(
                _loss_history(values), ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
            )
            assert result["current_level"] == "severe"
            assert result["eta_severe_s"] == 0
        hist = [{**_WAN, "timestamp": _FM_T0 + i * 30, "congestion": {"score": s, "level": "severe"}}
                for i, s in enumerate([98.0, 95.0, 92.0])]
        assert omr_metrics._forecast_metric(
            hist, ("congestion", "score"), omr_metrics._CONGESTION_LEVELS,
            hi_clamp=100.0, halflife_s=120.0,
        )["eta_severe_s"] == 0

    def test_eta_and_predicted_start_from_the_same_point(self):
        # A spike above the line: the ETA started from the spike (high in
        # 118 s), the forecast from the line (high only past 200 s)
        hist = _loss_history([0.2 * i for i in range(1, 9)] + [3.6])
        kwargs = dict(hi_clamp=100.0, halflife_s=180.0)
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            eta = omr_metrics._forecast_metric(
                hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, **kwargs)["eta_high_s"]
            at_eta = omr_metrics._forecast_metric(
                hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, horizon_s=eta, **kwargs)
        assert at_eta["predicted"] == pytest.approx(5.0, abs=0.02)   # the high threshold

    def test_eta_follows_the_damped_torch_trend(self):
        # Loss rising 0.5 %/min to 2 %: the torch forecast's damped trend
        # tops out near 4.2 %, the straight line's ETA said severe in 26 min
        hist = _loss_history([i * 0.25 for i in range(9)])
        kwargs = dict(hi_clamp=100.0, horizon_s=3600, halflife_s=180.0)
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            linear = omr_metrics._forecast_metric(hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, **kwargs)
        assert linear["eta_severe_s"] is not None and linear["eta_high_s"] is not None
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=4.16),
        ):
            damped = omr_metrics._forecast_metric(hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, **kwargs)
        assert damped["predicted_level"] == "moderate"
        assert damped["eta_severe_s"] is None and damped["eta_high_s"] is None
        assert damped["eta_moderate_s"] == 0
        # Reached later than the straight line says, never sooner
        hist = _loss_history([i * 0.1 for i in range(9)])
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            line_eta = omr_metrics._forecast_metric(hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, **kwargs)["eta_moderate_s"]
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=1.0),
        ):
            damped_eta = omr_metrics._forecast_metric(hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, **kwargs)["eta_moderate_s"]
        assert line_eta is not None and damped_eta is not None and damped_eta > line_eta

    def test_eta_moderate_finite_for_rising_loss(self):
        # Rising from 0.5 % to 1 % in 90 s → must reach moderate (1 %) soon
        hist = _loss_history([0.1, 0.3, 0.5, 0.8])
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        # moderate threshold is 1.0 %; slope is positive → finite ETA expected
        assert result["eta_moderate_s"] is not None
        assert result["eta_moderate_s"] >= 0

    # --- nested path ---

    def test_nested_path_congestion(self):
        hist = _history_at(_WAN, [
            {"congestion.score": 20},
            {"congestion.score": 40},
            {"congestion.score": 60},
        ])
        result = omr_metrics._forecast_metric(
            hist, ("congestion", "score"), omr_metrics._CONGESTION_LEVELS,
            hi_clamp=100.0, stable_slope_per_min=0.5,
        )
        assert result["current"] == pytest.approx(60.0)
        assert result["trend"] == "rising"

    def test_entries_without_timestamp_skipped(self):
        # Only the two timestamped entries should feed the regression
        hist = [
            {**_WAN, "loss": 1.0, "timestamp": _FM_T0},
            _no_ts({**_WAN, "loss": 2.0}),              # no timestamp → skipped
            {**_WAN, "loss": 3.0, "timestamp": _FM_T0 + 60},
        ]
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0, horizon_s=60,
        )
        # With slope ≈ (3-1)/60 per second, prediction at +60 s ≈ 5
        assert result["predicted"] > result["current"]

    def test_entries_without_metric_skipped(self):
        # Entries with missing loss field should not crash
        hist = [
            {**_WAN, "timestamp": _FM_T0},              # loss present (= 0.0 from _WAN)
            {**_WAN, "loss": None, "timestamp": _FM_T0 + 30},  # no loss value
            {**_WAN, "loss": 2.0, "timestamp": _FM_T0 + 60},
        ]
        result = omr_metrics._forecast_metric(
            hist, ("loss",), omr_metrics._LOSS_THRESHOLDS, hi_clamp=100.0,
        )
        # Should not raise, and current should be last loss value with a timestamp
        assert result is not None


# ===========================================================================
# GET /metrics/quality/forecast — endpoint tests
# ===========================================================================

class TestGetQualityForecast:
    def _get(self, client, **params):
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        url = f"/metrics/quality/forecast?{qs}" if qs else "/metrics/quality/forecast"
        return client.get(url)

    def _make_hist(self, n: int = 5, step: int = 30) -> list:
        return [
            {**_WAN, "timestamp": _FM_T0 + i * step,
             "loss": 1.0 + i * 0.2,
             "jitter": 5.0 + i * 0.5,
             "congestion": {"score": 10 + i * 3, "level": "none"}}
            for i in range(n)
        ]

    # --- structure ---

    def test_returns_empty_when_no_metrics(self, user_client):
        with patch.object(omr_metrics, "_read_user", return_value={}):
            r = self._get(user_client)
        assert r.status_code == 200
        assert r.json() == {}

    def test_rows_bounded_and_not_behind_reports(self, user_client):
        # 32 interfaces x limit=1000 read 3 times what /metrics/history may,
        # a few at once could OOM a small VPS. Capped, it no longer takes a
        # history slot: two 30-day reports answered every forecast 429
        ifaces = {f"wan{i}": _WAN for i in range(32)}
        with (
            patch.object(omr_metrics, "_read_user", return_value=ifaces),
            patch.object(omr_metrics, "_read_history", return_value={}) as mock_hist,
        ):
            assert self._get(user_client, limit=1000).status_code == 200
            assert mock_hist.call_args.args[3] <= omr_metrics.HISTORY_MAX_ROWS
            held = [omr_metrics._history_slots.acquire(blocking=False) for _ in range(2)]
            try:
                assert self._get(user_client).status_code == 200
            finally:
                for _ in held:
                    omr_metrics._history_slots.release()

    def test_returns_entry_per_interface(self, user_client):
        hist = self._make_hist()
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN, "wan2": _WAN2}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        assert r.status_code == 200
        data = r.json()
        assert set(data.keys()) == {"wan", "wan2"}

    def test_each_entry_has_congestion_loss_jitter(self, user_client):
        hist = self._make_hist()
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        entry = r.json()["wan"]
        assert "congestion" in entry
        assert "loss" in entry
        assert "jitter" in entry

    def test_sub_objects_have_required_keys(self, user_client):
        hist = self._make_hist()
        required = {
            "current", "current_level", "predicted", "predicted_level",
            "trend", "slope_per_min", "confidence",
            "eta_severe_s", "eta_high_s", "eta_moderate_s",
        }
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        entry = r.json()["wan"]
        for metric in ("congestion", "loss", "jitter"):
            missing = required - set(entry[metric].keys())
            assert not missing, f"{metric} missing keys: {missing}"

    # --- JSON backend fallback (confidence="none") ---

    def test_json_backend_uses_snapshot_as_history(self, user_client):
        # JSON backend returns [] for read_history; endpoint should fall back to snapshot
        snap = {**_WAN, "timestamp": _FM_T0, "loss": 3.0, "jitter": 8.0}
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": snap}),
            patch.object(omr_metrics, "_read_history", return_value=[]),
        ):
            r = self._get(user_client)
        assert r.status_code == 200
        entry = r.json()["wan"]
        assert entry["loss"]["confidence"] == "none"

    def test_json_backend_no_timestamp_returns_none_current(self, user_client):
        # Snapshot has no timestamp → history stays empty → current=None
        snap = {k: v for k, v in _WAN.items() if k != "timestamp"}
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": snap}),
            patch.object(omr_metrics, "_read_history", return_value=[]),
        ):
            r = self._get(user_client)
        assert r.status_code == 200
        assert r.json()["wan"]["loss"]["current"] is None

    # --- InfluxDB backend (confidence > "none") ---

    def test_influxdb_backend_passes_history_to_forecast(self, user_client):
        hist = self._make_hist(n=5)
        captured = {}

        def fake_read_history(username, iface, since_seconds, limit):
            captured["iface"] = iface
            return {"wan": hist}

        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=fake_read_history),
        ):
            r = self._get(user_client)
        assert captured["iface"] is None   # every interface in one query
        assert r.json()["wan"]["loss"]["confidence"] == "high"

    # --- query params ---

    def test_horizon_forwarded_affects_prediction(self, user_client):
        # Rising loss: larger horizon → larger predicted value
        hist = self._make_hist(n=5)
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r_short = self._get(user_client, horizon=60)
            r_long  = self._get(user_client, horizon=1800)
        pred_short = r_short.json()["wan"]["loss"]["predicted"]
        pred_long  = r_long.json()["wan"]["loss"]["predicted"]
        assert pred_long >= pred_short

    def test_since_param_forwarded_to_read_history(self, user_client):
        captured = {}

        def fake_read_history(username, iface, since_seconds, limit):
            captured["since"] = since_seconds
            return {"wan": self._make_hist()}

        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=fake_read_history),
        ):
            self._get(user_client, since="6h")
        assert captured["since"] == 21600

    def test_limit_param_forwarded_to_read_history(self, user_client):
        captured = {}

        def fake_read_history(username, iface, since_seconds, limit):
            captured["limit"] = limit
            return {"wan": self._make_hist()}

        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=fake_read_history),
        ):
            self._get(user_client, limit=42)
        assert captured["limit"] == 42

    # --- auth ---

    def test_admin_can_query_other_user(self, admin_client):
        captured = {}

        def fake_read_user(username):
            captured["username"] = username
            return {"wan": _WAN}

        with (
            patch.object(omr_metrics, "_read_user", side_effect=fake_read_user),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(self._make_hist())),
        ):
            self._get(admin_client, username="openmptcprouter")
        assert captured["username"] == "openmptcprouter"

    def test_unauthenticated_returns_403(self, unauth_client):
        r = self._get(unauth_client)
        assert r.status_code == 403

    # --- current / predicted correctness ---

    def test_current_loss_matches_last_history_entry(self, user_client):
        hist = self._make_hist(n=4)
        last_loss = hist[-1]["loss"]
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        assert r.json()["wan"]["loss"]["current"] == pytest.approx(last_loss)

    def test_rising_loss_has_rising_trend(self, user_client):
        # loss increases monotonically → trend must be "rising"
        hist = [
            {**_WAN, "timestamp": _FM_T0 + i * 30, "loss": float(i + 1) * 2.0}
            for i in range(5)
        ]
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        assert r.json()["wan"]["loss"]["trend"] == "rising"

    def test_congestion_current_level_name_is_string(self, user_client):
        hist = self._make_hist()
        with (
            patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
            patch.object(omr_metrics, "_read_history", side_effect=_hist_all(hist)),
        ):
            r = self._get(user_client)
        level = r.json()["wan"]["congestion"]["current_level"]
        assert isinstance(level, str)
        assert level in ("none", "low", "moderate", "high", "severe")


# ===========================================================================
# _torch_predict_at — unit tests
# ===========================================================================

_TORCH_SKIP = pytest.mark.skipif(
    not omr_metrics._TORCH_AVAILABLE,
    reason="PyTorch not installed",
)

_TP_T0 = 1_700_000_000


def _tp_history(values, step=30):
    """Return (timestamps, values) lists spaced *step* seconds apart."""
    ts = [float(_TP_T0 + i * step) for i in range(len(values))]
    return ts, list(values)


class TestMakeModel:
    @_TORCH_SKIP
    def test_a_new_model_prefers_the_better_wan(self):
        # zero-mean deeper layers made the ranking a coin flip per model
        import torch
        good = dict(_WAN, latency=20.0, loss=0.0, jitter=1.0)
        bad = dict(_WAN, latency=400.0, loss=20.0, jitter=80.0)
        x = torch.tensor([omr_metrics._extract_features(good), omr_metrics._extract_features(bad)])
        for seed in range(50):
            torch.manual_seed(seed)
            with torch.no_grad():
                scores = omr_metrics._make_model()(x)
            assert scores[0] > scores[1], seed


class TestTorchPredictAt:
    def test_returns_none_for_fewer_than_min_points(self):
        ts, vs = _tp_history([10.0, 20.0, 30.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 120))
        assert result is None

    def test_returns_none_when_all_values_filtered_to_too_few(self):
        ts, _ = _tp_history([None] * 6)
        vs = [None] * 6
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 180))
        assert result is None

    @_TORCH_SKIP
    def test_returns_float_for_sufficient_history(self):
        ts, vs = _tp_history([10.0, 12.0, 14.0, 16.0, 18.0, 20.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 180))
        assert isinstance(result, float)
        assert math.isfinite(result)

    @_TORCH_SKIP
    def test_rising_trend_predicts_above_last_value(self):
        ts, vs = _tp_history([5.0, 10.0, 15.0, 20.0, 25.0, 30.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 180))
        assert result > vs[-1]

    @_TORCH_SKIP
    def test_falling_trend_predicts_below_last_value(self):
        ts, vs = _tp_history([30.0, 25.0, 20.0, 15.0, 10.0, 5.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 180))
        assert result < vs[-1]

    @_TORCH_SKIP
    def test_flat_series_stays_near_constant(self):
        ts, vs = _tp_history([7.0] * 8)
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 300))
        assert abs(result - 7.0) < 2.0

    @_TORCH_SKIP
    def test_result_is_finite_for_noisy_data(self):
        ts, vs = _tp_history([1.0, 50.0, 3.0, 48.0, 2.0, 49.0, 1.0, 50.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 300))
        assert math.isfinite(result)

    @_TORCH_SKIP
    def test_none_values_skipped(self):
        ts = [float(_TP_T0 + i * 30) for i in range(8)]
        vs = [None, 5.0, None, 10.0, 15.0, 20.0, None, 25.0]
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 240))
        assert result is not None
        assert math.isfinite(result)

    @_TORCH_SKIP
    def test_halflife_zero_does_not_raise(self):
        ts, vs = _tp_history([10.0, 20.0, 30.0, 40.0, 50.0, 60.0])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 180), halflife_s=0.0)
        assert math.isfinite(result)

    @_TORCH_SKIP
    def test_exactly_min_points_is_accepted(self):
        n = omr_metrics._FORECAST_TORCH_MIN_POINTS
        ts, vs = _tp_history([float(i * 5) for i in range(n)])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + n * 30))
        assert result is not None

    @_TORCH_SKIP
    def test_same_history_same_forecast(self):
        # a random start per training: the same history gave another
        # forecast (and ETA) at each request
        ts, vs = _tp_history([10.0, 14.0, 13.0, 19.0, 18.0, 25.0, 24.0, 31.0])
        results = {omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + 400)) for _ in range(3)}
        assert len(results) == 1

    @_TORCH_SKIP
    def test_far_horizon_follows_the_damped_trend(self):
        # the MLP fitted on the values went anywhere past the last sample
        # (a flat series an hour ahead missed by ~10x WLS's error): far
        # ahead, only the trend is left, its slope halved each half-life
        ts, vs = _tp_history([10.0 + 2.0 * i + (3.0 if i % 2 else -3.0) for i in range(20)])
        hl = 180.0
        slope, t_mean, v_mean = omr_metrics._wls_params(ts, vs, hl)
        v_last = slope * (ts[-1] - t_mean) + v_mean
        expected = v_last + slope * hl / math.log(2)
        result = omr_metrics._torch_predict_at(ts, vs, ts[-1] + 3600.0, halflife_s=hl)
        assert abs(result - expected) < 0.01 * expected

    @_TORCH_SKIP
    def test_one_below_min_points_returns_none(self):
        n = omr_metrics._FORECAST_TORCH_MIN_POINTS - 1
        ts, vs = _tp_history([float(i * 5) for i in range(n)])
        result = omr_metrics._torch_predict_at(ts, vs, float(_TP_T0 + n * 30))
        assert result is None


# ===========================================================================
# _predict_at — dispatch unit tests
# ===========================================================================

class TestPredictAt:
    def test_torch_unavailable_delegates_to_linear(self):
        ts, vs = _tp_history([10.0, 20.0, 30.0])
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            result = omr_metrics._predict_at(ts, vs, float(_TP_T0 + 90))
        expected = omr_metrics._linear_predict_at(ts, vs, float(_TP_T0 + 90))
        assert result == pytest.approx(expected)

    def test_torch_path_invoked_when_available_and_enough_points(self):
        ts, vs = _tp_history([float(i * 5) for i in range(6)])
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=99.0) as mock_tp,
        ):
            result = omr_metrics._predict_at(ts, vs, float(_TP_T0 + 180))
        assert result == 99.0
        mock_tp.assert_called_once()

    def test_falls_back_to_linear_when_torch_returns_none(self):
        ts, vs = _tp_history([10.0, 20.0, 30.0])
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=None),
        ):
            result = omr_metrics._predict_at(ts, vs, float(_TP_T0 + 90))
        expected = omr_metrics._linear_predict_at(ts, vs, float(_TP_T0 + 90))
        assert result == pytest.approx(expected)

    def test_empty_returns_none(self):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            assert omr_metrics._predict_at([], [], float(_TP_T0 + 90)) is None

    def test_single_point_returns_that_value(self):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            result = omr_metrics._predict_at([float(_TP_T0)], [7.0], float(_TP_T0 + 300))
        assert result == pytest.approx(7.0)

    def test_halflife_forwarded_to_torch_predict(self):
        ts, vs = _tp_history([float(i) for i in range(6)])
        captured = {}

        def _capture(timestamps, values, target_ts, halflife_s):
            captured["halflife_s"] = halflife_s
            return 42.0

        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", side_effect=_capture),
        ):
            omr_metrics._predict_at(ts, vs, float(_TP_T0 + 180), halflife_s=77.0)
        assert captured["halflife_s"] == 77.0

    def test_short_series_skips_torch_even_when_available(self):
        # < _FORECAST_TORCH_MIN_POINTS valid points → torch returns None → linear used
        ts, vs = _tp_history([1.0, 2.0])
        linear_result = omr_metrics._linear_predict_at(ts, vs, float(_TP_T0 + 60))
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", True):
            result = omr_metrics._predict_at(ts, vs, float(_TP_T0 + 60))
        assert result == pytest.approx(linear_result)

    def test_halflife_forwarded_to_linear_when_torch_unavailable(self):
        ts, vs = _tp_history([10.0, 20.0, 30.0])
        expected = omr_metrics._linear_predict_at(ts, vs, float(_TP_T0 + 90), halflife_s=60.0)
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            result = omr_metrics._predict_at(ts, vs, float(_TP_T0 + 90), halflife_s=60.0)
        assert result == pytest.approx(expected)


# ===========================================================================
# Forecast dispatch — verify forecast functions use _predict_at
# ===========================================================================

class TestForecastDispatch:
    """Verify that the three forecast functions delegate to _predict_at
    (not _linear_predict_at directly) so the torch path is reachable."""

    def _rising_loss_hist(self, n=6):
        return [
            {**_WAN, "timestamp": float(_TP_T0 + i * 30), "loss": float(i + 1)}
            for i in range(n)
        ]

    def _rising_cong_hist(self, n=6):
        return [
            {**_WAN, "timestamp": float(_TP_T0 + i * 30),
             "congestion": {"score": float(i * 10), "level": "none"}}
            for i in range(n)
        ]

    def test_forecast_metric_calls_predict_at(self):
        hist = self._rising_loss_hist()
        with patch.object(omr_metrics, "_predict_at", wraps=omr_metrics._predict_at) as mock_pa:
            omr_metrics._forecast_metric(hist, ("loss",), [(15.0, "severe")], hi_clamp=100.0)
        mock_pa.assert_called()

    def test_heuristic_congestion_calls_predict_at(self):
        hist = self._rising_cong_hist()
        with patch.object(omr_metrics, "_predict_at", wraps=omr_metrics._predict_at) as mock_pa:
            # without its timestamp: taken as current, not stale
            omr_metrics._compute_weights_heuristic({"wan": {**_WAN, "congestion": {"score": 50.0}}},
                                                   {"wan": hist})
        mock_pa.assert_called()

    def test_predict_payload_calls_predict_at(self):
        hist = _history_at(_WAN, [{"latency": float(i * 5)} for i in range(6)])
        with patch.object(omr_metrics, "_predict_at", wraps=omr_metrics._predict_at) as mock_pa:
            omr_metrics._predict_payload(hist, horizon_seconds=60)
        mock_pa.assert_called()

    def test_read_histories_one_query_capped_per_interface(self):
        rows = {"wan": list(range(10)), "wan2": [1], "gone": [2]}
        with patch.object(omr_metrics, "_read_history", return_value=rows) as read:
            assert omr_metrics._read_histories("u", ["wan", "wan2", "new"], 3600, 3) == \
                {"wan": [7, 8, 9], "wan2": [1]}
        read.assert_called_once_with("u", None, 3600, 9)
        assert omr_metrics._read_histories("u", [], 3600, 3) == {}

    def test_torch_trained_once_per_history_in_a_request(self):
        # the 6 horizons of ?dscp=true each trained the same MLP again,
        # from another random start: 5 of 6 trainings wasted, and forecasts
        # that disagreed between horizons
        hist = _history_at(_WAN, [{"latency": float(i * 5)} for i in range(6)])
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_fit", side_effect=lambda pairs, hl: (lambda ts: ts)) as fit,
        ):
            with omr_metrics._forecast_request():
                for horizon in (20, 30, 120, 180, 300, 600):
                    omr_metrics._predict_payload(hist, horizon_seconds=horizon)
            per_request = fit.call_count
            fit.reset_mock()
            # outside a request, nothing is kept
            omr_metrics._predict_payload(hist, horizon_seconds=20)
            omr_metrics._predict_payload(hist, horizon_seconds=30)
        assert per_request >= 1
        assert fit.call_count == 2 * per_request
        assert getattr(omr_metrics._forecast_ctx, "models", None) is None

    def test_forecast_metric_torch_result_used_as_predicted(self):
        hist = self._rising_loss_hist()
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=12.5),
        ):
            result = omr_metrics._forecast_metric(
                hist, ("loss",), [(15.0, "severe"), (5.0, "high"), (1.0, "moderate")],
                hi_clamp=100.0,
            )
        assert result["predicted"] == pytest.approx(12.5)

    def test_heuristic_congestion_takes_the_torch_forecast(self):
        # Last score 50: the forecast 65 is the worse, the one scored
        hist = self._rising_cong_hist()
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=65.0),
        ):
            forecast = omr_metrics._compute_weights_heuristic(
                {"wan": {**_WAN, "congestion": {"score": 50.0}}}, {"wan": hist})
        flat = omr_metrics._compute_weights_heuristic({"wan": {**_WAN, "congestion": {"score": 65.0}}}, {})
        assert forecast["probs"]["wan"] == pytest.approx(flat["probs"]["wan"])

    def test_no_linear_predict_at_called_when_torch_available_and_enough_points(self):
        hist = self._rising_loss_hist()
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at", return_value=8.0),
            patch.object(omr_metrics, "_linear_predict_at",
                         wraps=omr_metrics._linear_predict_at) as mock_lin,
        ):
            omr_metrics._forecast_metric(
                hist, ("loss",), [(15.0, "severe")], hi_clamp=100.0,
            )
        mock_lin.assert_not_called()


# ===========================================================================
# Online auto-learning
# ===========================================================================

def _auto_hist(base, n=10, status="online", **overrides):
    """Return n timestamped samples derived from *base*, 30 s apart."""
    out = []
    for i in range(n):
        p = {**base, "status": status, "timestamp": 1_700_000_000 + i * 30}
        p.update(overrides)
        out.append(p)
    return out


def _auto_config_open(auto_block):
    """Patch builtins.open so _auto_cfg reads a config with *auto_block*."""
    payload = json.dumps({"auto_learning": auto_block})
    m = MagicMock()
    m.return_value.__enter__.return_value.read.return_value = payload
    return patch("builtins.open", m)


class TestAutoCfg:
    def test_defaults_when_block_missing(self):
        cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is True   # auto-learning is on by default
        assert cfg["interval"] == 300
        assert cfg["learning_rate"] == pytest.approx(1e-4)
        assert cfg["window"] == 900
        assert cfg["min_points"] == 5
        assert cfg["sharpen"] == pytest.approx(4.0)
        assert cfg["exploration"] == pytest.approx(0.0)

    def test_values_read_from_config(self):
        with _auto_config_open({"enabled": True, "interval": 600,
                                "learning_rate": 0.001, "exploration": 0.2}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is True
        assert cfg["interval"] == 600
        assert cfg["learning_rate"] == pytest.approx(0.001)
        assert cfg["exploration"] == pytest.approx(0.2)

    def test_values_are_clamped(self):
        with _auto_config_open({"interval": 5, "learning_rate": 10.0,
                                "exploration": 0.99, "sharpen": 100}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["interval"] == 60
        assert cfg["learning_rate"] == pytest.approx(0.05)
        assert cfg["exploration"] == pytest.approx(0.5)
        assert cfg["sharpen"] == pytest.approx(16.0)

    def test_invalid_value_falls_back_to_default(self):
        with _auto_config_open({"interval": "soon"}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["interval"] == 300

    @pytest.mark.parametrize("block,enabled", [(True, True), (False, False), ("yes", True), ([1], True)])
    def test_block_not_a_dict(self, block, enabled):
        # true raised at raw.get: every /metrics/decision a 500, the
        # learning loop dead; false was taken for "unset"
        with _auto_config_open(block):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is enabled
        assert cfg["interval"] == 300

    def test_infinite_interval_falls_back_to_default(self):
        with _auto_config_open({"interval": float("inf")}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["interval"] == 300

    def test_enabled_string_false_is_false(self):
        with _auto_config_open({"enabled": "false"}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is False

    def test_enabled_string_true_is_true(self):
        with _auto_config_open({"enabled": "true"}):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is True

    def test_cache_avoids_reread_within_ttl(self):
        with _auto_config_open({"interval": 600}):
            first = omr_metrics._auto_cfg(force=True)
        with _auto_config_open({"interval": 1200}):
            second = omr_metrics._auto_cfg()
        assert first["interval"] == 600
        assert second["interval"] == 600  # cached value, file not re-read


class TestAutoReward:
    def test_none_with_too_few_samples(self):
        hist = _auto_hist(_WAN, n=3)
        assert omr_metrics._auto_reward(hist, min_points=5) is None

    def test_clean_link_scores_high(self):
        hist = _auto_hist(_WAN, n=10, loss=0.0, jitter=1.0)
        reward = omr_metrics._auto_reward(hist)
        assert reward is not None and reward > 0.8

    def test_lossy_link_scores_below_clean_link(self):
        clean = omr_metrics._auto_reward(_auto_hist(_WAN, n=10, loss=0.0))
        lossy = omr_metrics._auto_reward(_auto_hist(_WAN, n=10, loss=15.0))
        assert lossy < clean

    def test_all_offline_returns_zero(self):
        hist = _auto_hist(_WAN, n=10, status="offline")
        assert omr_metrics._auto_reward(hist) == 0.0

    def test_null_latency_counts_as_unreachable(self):
        hist = _auto_hist(_WAN, n=10, latency=None)
        assert omr_metrics._auto_reward(hist) == 0.0

    def test_partial_availability_scales_reward(self):
        full = _auto_hist(_WAN, n=10)
        half = _auto_hist(_WAN, n=5) + _auto_hist(_WAN, n=5, status="offline")
        r_full = omr_metrics._auto_reward(full)
        r_half = omr_metrics._auto_reward(half)
        assert r_half == pytest.approx(r_full * 0.5)

    def test_prefers_bbr_min_rtt_over_loaded_latency(self):
        # Same (bad) latency; the link exposing a clean BBR min_rtt must win.
        no_bbr = _auto_hist(_WAN, n=10, latency=450.0, rtt_min=None,
                            bbr={**_WAN["bbr"], "min_rtt": None})
        with_bbr = _auto_hist(_WAN, n=10, latency=450.0, rtt_min=None,
                              bbr={**_WAN["bbr"], "min_rtt": 20.0})
        assert omr_metrics._auto_reward(with_bbr) > omr_metrics._auto_reward(no_bbr)

    def test_reward_bounded_zero_one(self):
        hist = _auto_hist(_WAN, n=10, loss=100.0, jitter=500.0, latency=2000.0)
        reward = omr_metrics._auto_reward(hist)
        assert 0.0 <= reward <= 1.0


class TestAutoTargets:
    def test_sharpening_amplifies_contrast(self):
        targets = omr_metrics._auto_targets({"a": 0.9, "b": 0.8}, sharpen=4.0)
        assert targets["a"] / targets["b"] == pytest.approx((0.9 / 0.8) ** 4)

    def test_all_zero_returns_none(self):
        assert omr_metrics._auto_targets({"a": 0.0, "b": 0.0}) is None

    def test_negative_reward_clamped_to_zero(self):
        targets = omr_metrics._auto_targets({"a": -1.0, "b": 0.5})
        assert targets["a"] == 0.0
        assert targets["b"] > 0.0


class TestAutoWatchdog:
    def _resets(self):
        return omr_metrics._engine_stats["auto_resets"]

    def test_good_loss_keeps_model(self):
        with patch.object(omr_metrics, "_make_model") as mk:
            omr_metrics._auto_watchdog(0.05)
        mk.assert_not_called()

    def test_three_divergent_losses_reset_model(self):
        before = self._resets()
        with (
            patch.object(omr_metrics, "_make_model", return_value=_FakeModel()) as mk,
            patch.object(omr_metrics, "_save_model"),
        ):
            for _ in range(3):
                omr_metrics._auto_watchdog(float("inf"))
        mk.assert_called_once()
        assert self._resets() == before + 1
        assert omr_metrics._auto_bad_streak == 0

    def test_good_loss_resets_streak(self):
        with (
            patch.object(omr_metrics, "_make_model", return_value=_FakeModel()) as mk,
            patch.object(omr_metrics, "_save_model"),
        ):
            omr_metrics._auto_watchdog(100.0)
            omr_metrics._auto_watchdog(100.0)
            omr_metrics._auto_watchdog(0.01)     # streak broken
            omr_metrics._auto_watchdog(100.0)
            omr_metrics._auto_watchdog(100.0)
        mk.assert_not_called()


class TestAutoLearnRound:
    _CFG = {**omr_metrics._AUTO_DEFAULTS, "enabled": True}

    def test_noop_without_torch(self):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            summary = omr_metrics._auto_learn_round(self._CFG)
        assert summary == {"trained": 0, "skipped": 0}

    def test_noop_with_json_backend(self, torch_env):
        omr_metrics._backend = omr_metrics.JSONBackend()
        with patch.object(omr_metrics, "_read_all") as ra:
            summary = omr_metrics._auto_learn_round(self._CFG)
        ra.assert_not_called()
        assert summary["trained"] == 0

    def _influx_env(self):
        """Patch a non-JSON backend so the round proceeds."""
        omr_metrics._backend = MagicMock()   # not a JSONBackend instance
        return contextlib.nullcontext()

    def test_trains_user_with_clean_and_lossy_links(self, torch_env):
        self._influx_env()
        hists = {
            "wan":  _auto_hist(_WAN,  n=10, loss=0.0),
            "wan2": _auto_hist(_WAN2, n=10, loss=15.0),
        }
        with (
            patch.object(omr_metrics, "_read_user",
                         side_effect=lambda u, _d={"openmptcprouter": {"wan": _WAN, "wan2": _WAN2}}: _d.get(u, {})),
            patch.object(omr_metrics, "_read_history",
                         side_effect=lambda u, i, s, l: hists),
            patch.object(omr_metrics, "_train_step", return_value=0.05) as ts,
            patch.object(omr_metrics, "_get_model", return_value=_FakeModel()),
            patch.object(omr_metrics, "_save_model") as sm,
        ):
            summary = omr_metrics._auto_learn_round(self._CFG)

        assert summary == {"trained": 1, "skipped": 0}
        ts.assert_called_once()
        _, targets, lr = ts.call_args[0]
        assert targets["wan"] > targets["wan2"]   # clean link gets more mass
        assert lr == pytest.approx(self._CFG["learning_rate"])
        sm.assert_called_once()

    def test_skips_user_with_single_interface(self, torch_env):
        self._influx_env()
        with (
            patch.object(omr_metrics, "_read_user",
                         side_effect=lambda u, _d={"openmptcprouter": {"wan": _WAN}}: _d.get(u, {})),
            patch.object(omr_metrics, "_train_step") as ts,
        ):
            summary = omr_metrics._auto_learn_round(self._CFG)
        ts.assert_not_called()
        assert summary == {"trained": 0, "skipped": 1}

    def test_interface_without_history_is_excluded(self, torch_env):
        self._influx_env()
        hists = {
            "wan":  _auto_hist(_WAN, n=10),
            "wan2": [],   # no history yet → cannot be labelled
        }
        with (
            patch.object(omr_metrics, "_read_user",
                         side_effect=lambda u, _d={"openmptcprouter": {"wan": _WAN, "wan2": _WAN2}}: _d.get(u, {})),
            patch.object(omr_metrics, "_read_history",
                         side_effect=lambda u, i, s, l: hists),
            patch.object(omr_metrics, "_train_step") as ts,
        ):
            summary = omr_metrics._auto_learn_round(self._CFG)
        ts.assert_not_called()   # only one labelled interface left → skip
        assert summary == {"trained": 0, "skipped": 1}

    def test_train_step_error_does_not_break_round(self, torch_env):
        self._influx_env()
        hists = {
            "wan":  _auto_hist(_WAN,  n=10),
            "wan2": _auto_hist(_WAN2, n=10),
        }
        with (
            patch.object(omr_metrics, "_read_user",
                         side_effect=lambda u, _d={"openmptcprouter": {"wan": _WAN, "wan2": _WAN2}}: _d.get(u, {})),
            patch.object(omr_metrics, "_read_history",
                         side_effect=lambda u, i, s, l: hists),
            patch.object(omr_metrics, "_train_step", side_effect=RuntimeError("boom")),
        ):
            summary = omr_metrics._auto_learn_round(self._CFG)
        assert summary == {"trained": 0, "skipped": 1}

    def test_round_updates_stats(self, torch_env):
        self._influx_env()
        before = omr_metrics._engine_stats["auto_rounds"]
        with patch.object(omr_metrics, "_trusted_training_users", return_value=set()), \
             patch("builtins.open", new=_REAL_OPEN):
            omr_metrics._auto_learn_round(self._CFG)
        assert omr_metrics._engine_stats["auto_rounds"] == before + 1
        assert omr_metrics._engine_stats["last_auto_round_at"] is not None
        # for the workers that do not train
        with _REAL_OPEN(omr_metrics.AUTO_STATE_FILE) as f:
            assert json.load(f)["auto_rounds"] == before + 1

    def test_engine_shows_the_leader_counters(self):
        # Answered by a worker that does not train: no round at all, half
        # of the /metrics/engine calls
        with _REAL_OPEN(omr_metrics.AUTO_STATE_FILE, "w") as f:
            json.dump({"auto_rounds": 7, "last_auto_loss": 0.1}, f)
        with patch.object(omr_metrics, "_auto_leader_fd", None):
            runtime = omr_metrics._engine_diagnostics()["runtime"]
        assert runtime["auto_rounds"] == 7 and runtime["last_auto_loss"] == 0.1

    def test_history_requests_bounded(self):
        # A few 30-day reports at once took every to_thread thread, every
        # router's POST /metrics waiting
        held = [omr_metrics._history_slots.acquire(blocking=False) for _ in range(2)]
        try:
            assert all(held)
            with pytest.raises(omr_metrics.HTTPException) as exc:
                omr_metrics._history_slot(lambda: "rows")
            assert exc.value.status_code == 429
        finally:
            for _ in held:
                omr_metrics._history_slots.release()
        assert omr_metrics._history_slot(lambda: "rows") == "rows"


class TestMaybeExplore:
    _ON_CFG = {**omr_metrics._AUTO_DEFAULTS, "enabled": True,
               "exploration": 1.0, "exploration_scale": 0.15}

    def test_no_exploration_by_default(self):
        # enabled defaults to True but exploration defaults to 0.0 → no-op
        probs = {"wan": 0.7, "wan2": 0.3}
        assert omr_metrics._maybe_explore(probs) is probs

    def test_enabled_returns_normalized_distribution(self):
        with patch.object(omr_metrics, "_auto_cfg", return_value=self._ON_CFG):
            result = omr_metrics._maybe_explore({"wan": 0.7, "wan2": 0.3})
        assert set(result) == {"wan", "wan2"}
        assert sum(result.values()) == pytest.approx(1.0)
        assert all(v >= 0.0 for v in result.values())

    def test_enabled_increments_exploration_counter(self):
        before = omr_metrics._engine_stats["exploration_count"]
        with patch.object(omr_metrics, "_auto_cfg", return_value=self._ON_CFG):
            omr_metrics._maybe_explore({"wan": 0.7, "wan2": 0.3})
        assert omr_metrics._engine_stats["exploration_count"] == before + 1

    def test_single_interface_never_perturbed(self):
        probs = {"wan": 1.0}
        with patch.object(omr_metrics, "_auto_cfg", return_value=self._ON_CFG):
            assert omr_metrics._maybe_explore(probs) is probs


class TestEngineDiagnosticsAutoSection:
    def test_engine_endpoint_reports_auto_learning_block(self, admin_client):
        resp = admin_client.get("/metrics/engine")
        assert resp.status_code == 200
        body = resp.json()
        assert "auto_learning" in body
        assert body["auto_learning"]["enabled"] is True   # on by default
        assert body["auto_learning"]["task_running"] is False
        assert body["auto_learning"]["torch_available"] is False
        assert "history_backend" in body["auto_learning"]
        assert "auto_rounds" in body["runtime"]


class TestAutoLearningEndpoint:
    _URL = "/metrics/decision/auto"

    def test_get_status_admin(self, admin_client):
        resp = admin_client.get(self._URL)
        assert resp.status_code == 200
        block = resp.json()["auto_learning"]
        assert block["enabled"] is True
        assert block["task_running"] is False
        assert block["torch_available"] is False

    def test_get_status_non_admin_403(self, user_client):
        assert user_client.get(self._URL).status_code == 403

    def test_post_non_admin_403(self, user_client):
        resp = user_client.post(self._URL, json={"enabled": False})
        assert resp.status_code == 403

    def test_unauthenticated_403(self, unauth_client):
        assert unauth_client.get(self._URL).status_code == 403
        assert unauth_client.post(self._URL, json={"enabled": False}).status_code == 403

    def test_disable_applies_at_runtime(self, admin_client):
        resp = admin_client.post(self._URL, json={"enabled": False})
        assert resp.status_code == 200
        body = resp.json()
        assert body["result"] == "ok"
        assert body["auto_learning"]["enabled"] is False
        # A later status read reflects the runtime toggle
        status = admin_client.get(self._URL).json()
        assert status["auto_learning"]["enabled"] is False

    def test_reenable_after_disable(self, admin_client):
        admin_client.post(self._URL, json={"enabled": False})
        resp = admin_client.post(self._URL, json={"enabled": True})
        assert resp.json()["auto_learning"]["enabled"] is True

    def test_persisted_true_when_config_writable(self, admin_client):
        with patch("os.replace") as repl:
            resp = admin_client.post(self._URL, json={"enabled": False})
        assert resp.json()["persisted"] is True
        repl.assert_called_once()

    @pytest.mark.real_env
    def test_persist_leaves_config_0600_and_keeps_users(self, tmp_path, monkeypatch):
        # Persisting the toggle must not widen the secret-bearing config: a
        # fresh tmp file is 0644, and os.replace would carry that over.
        import stat
        cfg = tmp_path / "omr-admin-config.json"
        cfg.write_text(json.dumps({"users": [{"openmptcprouter": {"userid": 0, "user_password": "s"}}]}))
        cfg.chmod(0o600)
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(cfg))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        assert omr_metrics._auto_set_enabled(False) is True
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
        data = json.loads(cfg.read_text())
        assert data["auto_learning"]["enabled"] is False
        assert "openmptcprouter" in data["users"][0]   # users preserved

    @pytest.mark.real_env
    def test_persist_creates_temp_copy_0600(self, tmp_path, monkeypatch):
        # The temp copy must be created 0600, not created 0644 (umask) and only
        # tightened by the chmod just before the rename.
        import stat
        cfg = tmp_path / "omr-admin-config.json"
        cfg.write_text(json.dumps({"users": [{"openmptcprouter": {"userid": 0}}]}))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(cfg))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        real_chmod = os.chmod
        modes_before_chmod = []
        def spy_chmod(p, mode, *a, **kw):
            modes_before_chmod.append(stat.S_IMODE(os.stat(p).st_mode))
            return real_chmod(p, mode, *a, **kw)
        monkeypatch.setattr(os, "chmod", spy_chmod)
        old_umask = os.umask(0o022)
        try:
            assert omr_metrics._auto_set_enabled(True) is True
        finally:
            os.umask(old_umask)
        assert modes_before_chmod == [0o600]
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    @pytest.mark.real_env
    def test_persisted_over_a_bool_block(self, tmp_path, monkeypatch):
        # "auto_learning": true raised at the assignment: never persisted
        cfg = tmp_path / "omr-admin-config.json"
        cfg.write_text(json.dumps({"users": [{}], "auto_learning": True}))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(cfg))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        assert omr_metrics._auto_set_enabled(False) is True
        assert json.loads(cfg.read_text())["auto_learning"] == {"enabled": False}

    @pytest.mark.real_env
    def test_unpersisted_toggle_survives_the_config_reload(self, tmp_path, monkeypatch):
        # the 60 s reload of the file put the old value back
        missing = tmp_path / "omr-admin-config.json"
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(missing))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        assert omr_metrics._auto_set_enabled(False) is False
        assert omr_metrics._auto_cfg(force=True)["enabled"] is False

    def test_purge_forgets_the_throttling_of_the_user(self):
        # recreated, its first POST of a refused name of the previous one got a 429
        omr_metrics._metrics_refused["gone"] = {"x": 1.0}
        omr_metrics._metrics_last_post[("gone", "wan")] = 1.0
        omr_metrics._metrics_last_post[("kept", "wan")] = 1.0
        with patch.object(omr_metrics, "_record_purge"), patch.object(omr_metrics, "JSONBackend"), \
             patch.object(omr_metrics, "_purge_ema"):
            omr_metrics.purge_user("gone")
        assert "gone" not in omr_metrics._metrics_refused
        assert list(omr_metrics._metrics_last_post) == [("kept", "wan")]

    @pytest.mark.real_env
    def test_unpersisted_toggle_yields_to_a_later_write_of_the_file(self, tmp_path, monkeypatch):
        # another worker persisting a toggle, or an edit: forced over it
        # forever in this worker, the learning loop's maybe
        cfg = tmp_path / "omr-admin-config.json"
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(cfg))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        assert omr_metrics._auto_set_enabled(False) is False
        cfg.write_text(json.dumps({"users": [{}], "auto_learning": {"enabled": True}}))
        assert omr_metrics._auto_cfg(force=True)["enabled"] is True
        assert omr_metrics._auto_enabled_override is None

    @pytest.mark.real_env
    def test_missing_config_is_not_replaced_with_a_userless_one(self, tmp_path, monkeypatch):
        # A missing config must not be recreated without users (that would
        # lock every router out); persistence just fails and the toggle
        # stays a runtime-only change.
        missing = tmp_path / "omr-admin-config.json"
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_FILE", str(missing))
        monkeypatch.setattr(omr_metrics, "OMR_CONFIG_LOCK_FILE", str(tmp_path / ".lock"))
        assert omr_metrics._auto_set_enabled(True) is False
        assert not missing.exists()

    def test_persist_failure_still_toggles(self, admin_client):
        # Default test env discards writes and os.replace fails on the missing
        # tmp file → persistence fails but the runtime toggle must still apply.
        resp = admin_client.post(self._URL, json={"enabled": False})
        assert resp.status_code == 200
        assert resp.json()["persisted"] is False
        assert resp.json()["auto_learning"]["enabled"] is False

    def test_enable_starts_background_task(self, admin_client):
        with patch.object(omr_metrics, "start_auto_learning") as sal:
            admin_client.post(self._URL, json={"enabled": True})
        sal.assert_called_once()

    def test_disable_does_not_start_task(self, admin_client):
        with patch.object(omr_metrics, "start_auto_learning") as sal:
            admin_client.post(self._URL, json={"enabled": False})
        sal.assert_not_called()

    def test_missing_enabled_field_422(self, admin_client):
        assert admin_client.post(self._URL, json={}).status_code == 422

    def test_written_config_preserves_other_keys(self, admin_client):
        # Capture what _auto_set_enabled writes and check it merges instead of
        # clobbering the rest of the admin config.
        written = {}

        def fake_replace(src, dst):
            written["called"] = True

        captured = []
        real_dump = json.dump

        def capture_dump(obj, f, **kw):
            captured.append(obj)
            return real_dump(obj, f, **kw)

        with (
            patch("os.replace", side_effect=fake_replace),
            patch("json.dump", side_effect=capture_dump),
        ):
            admin_client.post(self._URL, json={"enabled": False})

        cfg = captured[-1]
        assert cfg["auto_learning"]["enabled"] is False
        assert "users" in cfg          # pre-existing config keys kept
        assert "port" in cfg


# ===========================================================================
# Hardening: storage, input bounds, exposition, CPU bounds, training trust
# ===========================================================================

def _json_backend_files(tmp_path):
    return (
        patch("builtins.open", new=_REAL_OPEN),
        patch("os.replace", new=_REAL_REPLACE),
        patch.object(omr_metrics, "METRICS_DIR", str(tmp_path / "omr-metrics")),
    )


def _write_many(metrics_dir, username, count):
    """Child process body for the cross-process JSON write test."""
    with patch.object(omr_metrics, "METRICS_DIR", metrics_dir):
        backend = omr_metrics.JSONBackend()
        for i in range(count):
            # fresh: an entry over a day old is evicted
            backend.write_interface(username, {**_WAN, "interface": f"wan{i}", "timestamp": int(time.time())})


class TestJSONBackendHardening:
    def test_files_are_created_0600_without_leftovers(self, tmp_path):
        a, b, c = _json_backend_files(tmp_path)
        with a, b, c:
            assert omr_metrics.JSONBackend().write_interface("alice", _WAN) is True
        metrics_dir = tmp_path / "omr-metrics"
        assert os.stat(metrics_dir).st_mode & 0o777 == 0o700
        assert os.stat(metrics_dir / "alice.json").st_mode & 0o777 == 0o600
        assert os.stat(metrics_dir / "alice.json.lock").st_mode & 0o777 == 0o600
        assert sorted(os.listdir(metrics_dir)) == ["alice.json", "alice.json.lock"]

    def test_writes_from_two_processes_are_not_lost(self, tmp_path):
        import multiprocessing
        metrics_dir = str(tmp_path / "omr-metrics")
        ctx = multiprocessing.get_context("fork")
        with (
            patch("builtins.open", new=_REAL_OPEN),
            patch("os.replace", new=_REAL_REPLACE),
        ):
            procs = [ctx.Process(target=_write_many, args=(metrics_dir, user, 25))
                     for user in ("alice", "bob")]
            for proc in procs:
                proc.start()
            for proc in procs:
                proc.join(60)
            assert all(proc.exitcode == 0 for proc in procs)
            with patch.object(omr_metrics, "METRICS_DIR", metrics_dir):
                data = omr_metrics.JSONBackend().read_all()
        assert len(data["alice"]) == 25
        assert len(data["bob"]) == 25

    def test_corrupt_file_is_kept_aside_not_overwritten(self, tmp_path):
        metrics_dir = tmp_path / "omr-metrics"
        metrics_dir.mkdir()
        metrics_file = metrics_dir / "alice.json"
        metrics_file.write_text('{"wan": {"interface": "wan"')   # half-written
        a, b, c = _json_backend_files(tmp_path)
        with a, b, c:
            assert omr_metrics.JSONBackend().write_interface("alice", {**_WAN2, "timestamp": int(time.time())}) is True
        aside = [name for name in os.listdir(metrics_dir) if ".corrupt." in name]
        assert len(aside) == 1
        assert (metrics_dir / aside[0]).read_text() == '{"wan": {"interface": "wan"'
        assert list(json.loads(metrics_file.read_text())) == ["wan2"]

    def test_unreadable_file_refuses_the_write(self, tmp_path):
        (tmp_path / "omr-metrics").mkdir()
        metrics_file = tmp_path / "omr-metrics" / "alice.json"
        metrics_file.write_text('{"wan": {}}')
        backend = omr_metrics.JSONBackend()
        a, b, c = _json_backend_files(tmp_path)
        with a, b, c, patch.object(backend, "_load", side_effect=PermissionError("denied")):
            assert backend.write_interface("alice", _WAN) is False
        assert metrics_file.read_text() == '{"wan": {}}'

    def test_non_object_json_reads_as_empty(self, tmp_path):
        (tmp_path / "omr-metrics").mkdir()
        (tmp_path / "omr-metrics" / "alice.json").write_text("[1, 2]")
        a, b, c = _json_backend_files(tmp_path)
        with a, b, c:
            assert omr_metrics.JSONBackend().read_all() == {}


class TestInterfaceMetricsValidation:
    def _post(self, client, payload):
        with patch.object(omr_metrics, "_write_interface", return_value=True) as wi:
            r = client.post("/metrics", json=payload)
        return r, wi

    @pytest.mark.parametrize("name", ["wan", "wan1", "lan", "eth0.2", "wwan0",
                                      "4g_modem", "pppoe-wan", "wan@eth0", "a" * 32])
    def test_openwrt_interface_names_accepted(self, user_client, name):
        r, _ = self._post(user_client, {**_WAN, "interface": name})
        assert r.status_code == 200

    @pytest.mark.parametrize("name", ["", "a" * 33, "wan 1", 'wan"x', "wan\n", "wan{}", "wän"])
    def test_bad_interface_names_rejected(self, user_client, name):
        r, wi = self._post(user_client, {**_WAN, "interface": name})
        assert r.status_code == 422
        wi.assert_not_called()

    def test_bad_device_tag_rejected(self, user_client):
        r, _ = self._post(user_client, {**_WAN, "device": 'eth0",x="1'})
        assert r.status_code == 422

    def test_empty_status_still_accepted(self, user_client):
        r, _ = self._post(user_client, {**_WAN, "status": ""})
        assert r.status_code == 200

    def test_empty_status_is_no_status(self):
        # stored as the same empty tag, counted up by /metrics/report
        assert not omr_metrics._is_interface_down({"status": "", "latency": 20})
        assert not omr_metrics._is_interface_down({"latency": 20})
        assert omr_metrics._is_interface_down({"status": "offline", "latency": 20})
        assert omr_metrics._is_interface_down({"status": ""})

    def test_oversized_text_rejected(self, user_client):
        r, _ = self._post(user_client, {**_WAN, "asn": "A" * 10_000})
        assert r.status_code == 422

    @pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
    def test_non_finite_floats_rejected(self, user_client, value):
        r, wi = self._post(user_client, {**_WAN, "latency": value})
        assert r.status_code == 422
        wi.assert_not_called()

    def test_nested_non_finite_float_rejected(self, user_client):
        r, _ = self._post(user_client, {**_WAN, "bbr": {"min_rtt": float("nan")}})
        assert r.status_code == 422

    @pytest.mark.parametrize("field", ["cost", "weight", "timestamp"])
    def test_huge_integers_rejected(self, user_client, field):
        r, wi = self._post(user_client, {**_WAN, field: 10 ** 400})
        assert r.status_code == 422
        wi.assert_not_called()

    def test_huge_nested_counter_rejected(self, user_client):
        r, _ = self._post(user_client, {**_WAN, "bandwidth": {"rx_bytes": 2 ** 64}})
        assert r.status_code == 422

    @pytest.mark.parametrize("offset", [-100_000, 100_000, -301, 301])
    def test_skewed_router_clock_gets_receive_time(self, user_client, offset):
        before = int(time.time())
        r, wi = self._post(user_client, {**_WAN, "timestamp": before + offset})
        assert r.status_code == 200
        stored = wi.call_args.args[1]["timestamp"]
        assert before <= stored <= int(time.time())

    def test_new_interface_beyond_cap_refused_existing_still_updated(self, user_client):
        known = [f"wan{i}" for i in range(omr_metrics.MAX_INTERFACES_PER_USER)]
        backend = MagicMock()
        backend.interfaces.return_value = known
        omr_metrics._backend = backend
        r_new, wi_new = self._post(user_client, {**_WAN, "interface": "extra"})
        r_old, wi_old = self._post(user_client, {**_WAN, "interface": "wan3"})
        assert r_new.status_code == 422
        wi_new.assert_not_called()
        assert r_old.status_code == 200
        wi_old.assert_called_once()

    def test_cap_counts_interfaces_accepted_since_cache_refresh(self, user_client):
        backend = MagicMock()
        backend.interfaces.return_value = []
        omr_metrics._backend = backend
        with patch.object(omr_metrics, "MAX_INTERFACES_PER_USER", 2):
            codes = [self._post(user_client, {**_WAN, "interface": name})[0].status_code
                     for name in ("wan", "wan2", "wan", "wan3")]
        assert codes == [200, 200, 200, 422]
        backend.interfaces.assert_called_once_with("openmptcprouter")

    def test_refused_interface_not_kept_in_the_rate_table(self, user_client):
        # a new name each time grew the table without bound, every POST then
        # scanning it on the event loop
        backend = MagicMock()
        backend.interfaces.return_value = [f"wan{i}" for i in range(omr_metrics.MAX_INTERFACES_PER_USER)]
        omr_metrics._backend = backend
        # and their repeats are throttled, on the user's last few refused
        # names: dropped, each one queried the backend again
        with patch.object(omr_metrics, "METRICS_POST_MIN_INTERVAL_S", 2.0):
            codes = [self._post(user_client, {**_WAN, "interface": name})[0].status_code
                     for name in ("extra1", "extra1", "extra2", "extra3")]
            assert codes == [422, 429, 422, 422]
            assert not any(key[1].startswith("extra") for key in omr_metrics._metrics_last_post)
            for i in range(20):
                self._post(user_client, {**_WAN, "interface": f"more{i}"})
            assert len(omr_metrics._metrics_refused["openmptcprouter"]) == omr_metrics._METRICS_REFUSED_PER_USER
            # nor do they hold back an interface the cap has room for
            backend.interfaces.return_value = backend.interfaces.return_value[:-1]
            omr_metrics._iface_cache.clear()
            assert self._post(user_client, {**_WAN, "interface": "wan99"})[0].status_code == 200


class TestStoredValueOverflow:
    def test_cost_factor_survives_bad_stored_cost(self):
        assert omr_metrics._cost_factor({"cost": 10 ** 400}) == 1.0
        assert omr_metrics._cost_factor({"cost": "cheap"}) == 1.0
        assert omr_metrics._cost_factor({"cost": 5e-324}) == 1.0
        assert omr_metrics._cost_factor({"cost": 4}) == 0.25

    def test_prometheus_survives_huge_timestamp(self):
        text = omr_metrics._to_prometheus_text({"u": {"wan": {**_WAN, "timestamp": 10 ** 400}}})
        assert "omr_latency_ms" in text
        assert "omr_data_age_seconds" not in text

    def test_decision_endpoint_survives_bad_stored_row(self, user_client):
        row = {**_WAN, "cost": 10 ** 400, "timestamp": 10 ** 400}
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", False),
            patch.object(omr_metrics, "_read_user", return_value={"wan": row, "wan2": _WAN2}),
        ):
            r = user_client.get("/metrics/decision")
        assert r.status_code == 200
        assert set(r.json()["weights"]) == {"wan", "wan2"}


class TestPrometheusEscaping:
    def test_label_values_are_escaped(self):
        text = omr_metrics._to_prometheus_text({'a"b\\c\nd': {"wan": _WAN}})
        assert 'username="a\\"b\\\\c\\nd"' in text
        # one sample per line: the newline did not split the line
        for line in text.splitlines():
            assert line.startswith(("#", "omr_"))

    def test_anomaly_label_escaped(self):
        with patch.object(omr_metrics, "_interface_anomalies", return_value=['x"y']):
            text = omr_metrics._to_prometheus_text({"u": {"wan": _WAN}})
        assert 'anomaly="x\\"y"' in text


class TestForecastBounds:
    def _hist(self, n=3):
        now = int(time.time())
        return [{**_WAN, "timestamp": now - 30 * (n - i), "latency": 20.0 + i} for i in range(n)]

    def _torch_calls(self, n_ifaces):
        user_data = {f"wan{i}": {**_WAN, "interface": f"wan{i}"} for i in range(n_ifaces)}
        history = {iface: self._hist() for iface in user_data}
        calls = []
        with (
            patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
            patch.object(omr_metrics, "_torch_predict_at",
                         side_effect=lambda *a, **k: calls.append(1)),
        ):
            omr_metrics._dscp_class_weights(user_data, history, {})
        return len(calls)

    def _per_iface(self):
        horizons = {c[4] for c in omr_metrics._DSCP_CLASSES}
        # the metrics the latest sample has: one it lacks isn't predicted
        latest = self._hist()[-1]

        def has(path):
            v = latest
            for key in path:
                v = v.get(key) if isinstance(v, dict) else None
            return v is not None
        return len(horizons) * sum(1 for path, *_ in omr_metrics._PREDICTABLE if has(path))

    def test_small_request_unchanged(self):
        assert self._torch_calls(2) == 2 * self._per_iface()

    def test_torch_forecasts_capped_per_request(self):
        cap = omr_metrics._FORECAST_MAX_TORCH_INTERFACES
        assert self._torch_calls(cap + 4) == cap * self._per_iface()

    def test_no_free_slot_falls_back_to_linear(self):
        slots = omr_metrics._forecast_slots
        taken = 0
        while slots.acquire(blocking=False):
            taken += 1
        try:
            assert self._torch_calls(2) == 0
        finally:
            for _ in range(taken):
                slots.release()
        assert self._torch_calls(1) == self._per_iface()   # slots released

    def test_quality_forecast_endpoint_ok_while_busy(self, user_client):
        slots = omr_metrics._forecast_slots
        taken = 0
        while slots.acquire(blocking=False):
            taken += 1
        try:
            with (
                patch.object(omr_metrics, "_read_user", return_value={"wan": _WAN}),
                patch.object(omr_metrics, "_read_history", side_effect=_hist_all(self._hist(6))),
                patch.object(omr_metrics, "_TORCH_AVAILABLE", True),
                patch.object(omr_metrics, "_torch_predict_at") as tp,
            ):
                r = user_client.get("/metrics/quality/forecast")
        finally:
            for _ in range(taken):
                slots.release()
        assert r.status_code == 200
        assert "wan" in r.json()
        tp.assert_not_called()


class TestTrustedTraining:
    _CFG = {**omr_metrics._AUTO_DEFAULTS, "enabled": True}

    def test_trusted_users_from_config(self):
        # MOCK_CONFIG: admin (permissions admin), openmptcprouter (userid 0), readonly
        assert omr_metrics._trusted_training_users() == {"admin", "openmptcprouter"}

    def test_trusted_users_criteria(self):
        import io
        cfg = {"users": [{
            "boss": {"permissions": "admin"},
            "main": {"userid": "0"},
            "tenant": {"userid": 3, "permissions": "rw"},
        }]}
        with patch("builtins.open", return_value=io.StringIO(json.dumps(cfg))):
            assert omr_metrics._trusted_training_users() == {"boss", "main"}

    def test_fallback_when_config_has_no_users(self):
        with patch("builtins.open", side_effect=OSError("missing")):
            assert omr_metrics._trusted_training_users() == {"admin", "openmptcprouter"}

    def test_tenant_metrics_never_train_the_model(self, torch_env):
        omr_metrics._backend = MagicMock()   # history-capable backend
        hists = {"wan": _auto_hist(_WAN, n=10, loss=0.0),
                 "wan2": _auto_hist(_WAN2, n=10, loss=15.0)}
        read_users = []

        def fake_history(user, iface, since, limit):
            read_users.append(user)
            return hists

        with (
            patch.object(omr_metrics, "_read_user", side_effect=lambda u: {
                "tenant": {"wan": _WAN, "wan2": _WAN2},
                "openmptcprouter": {"wan": _WAN, "wan2": _WAN2},
            }.get(u, {})) as read_user,
            patch.object(omr_metrics, "_read_history", side_effect=fake_history),
            patch.object(omr_metrics, "_train_step", return_value=0.05) as ts,
            patch.object(omr_metrics, "_get_model", return_value=_FakeModel()),
            patch.object(omr_metrics, "_save_model"),
        ):
            summary = omr_metrics._auto_learn_round(self._CFG)
        assert summary["trained"] == 1
        ts.assert_called_once()
        assert set(read_users) == {"openmptcprouter"}
        # a tenant's metrics are not even read
        assert "tenant" not in [c.args[0] for c in read_user.call_args_list]


class TestDisabledUserRefused:
    @pytest.fixture
    def disabled_client(self):
        from conftest import _ASGITestClient
        disabled = omr_admin.User(username="openmptcprouter", userid=0,
                                  permissions="admin", disabled=True)
        app.dependency_overrides[omr_admin.get_current_user] = lambda: disabled
        yield _ASGITestClient(app, raise_server_exceptions=False)
        app.dependency_overrides.pop(omr_admin.get_current_user, None)

    @pytest.mark.parametrize("path", [
        "/metrics", "/metrics/all", "/metrics/user", "/metrics/history", "/metrics/report",
        "/metrics/decision", "/metrics/quality/forecast", "/metrics/decision/auto",
        "/metrics/prometheus", "/metrics/engine",
    ])
    def test_get_endpoints_refuse_disabled_user(self, disabled_client, path):
        with patch.object(omr_metrics, "_read_user") as ru, \
             patch.object(omr_metrics, "_read_all") as ra:
            r = disabled_client.get(path)
        assert r.status_code == 400
        ru.assert_not_called()
        ra.assert_not_called()

    def test_reset_refuses_disabled_user(self, disabled_client):
        assert disabled_client.post("/metrics/decision/reset").status_code == 400


class TestModelSharedAcrossWorkers:
    def test_reloads_when_another_worker_saved(self, torch_env):
        old, new = _FakeModel(), _FakeModel()
        omr_metrics._decision_model = old
        omr_metrics._decision_model_mtime = 1
        omr_metrics._optimizer = object()
        with (
            patch.object(omr_metrics, "_model_file_mtime", return_value=2),
            patch.object(omr_metrics, "_load_model_file", return_value=new) as lm,
        ):
            assert omr_metrics._get_model() is new
            assert omr_metrics._get_model() is new
        lm.assert_called_once()
        assert omr_metrics._optimizer is None

    def test_unchanged_file_is_not_reloaded(self, torch_env):
        cached = _FakeModel()
        omr_metrics._decision_model = cached
        omr_metrics._decision_model_mtime = 5
        with (
            patch.object(omr_metrics, "_model_file_mtime", return_value=5),
            patch.object(omr_metrics, "_load_model_file") as lm,
        ):
            assert omr_metrics._get_model() is cached
        lm.assert_not_called()

    def test_bad_new_file_keeps_current_model(self, torch_env):
        cached = _FakeModel()
        omr_metrics._decision_model = cached
        omr_metrics._decision_model_mtime = 1
        with (
            patch.object(omr_metrics, "_model_file_mtime", return_value=2),
            patch.object(omr_metrics, "_load_model_file", return_value=None) as lm,
        ):
            assert omr_metrics._get_model() is cached
            assert omr_metrics._get_model() is cached
        lm.assert_called_once()   # not retried at every request

    def test_own_save_is_not_reloaded(self, torch_env, tmp_path):
        model = _FakeModel()
        with patch.object(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "model.pt")):
            omr_metrics._decision_model = model
            omr_metrics._save_model(model)
            assert omr_metrics._decision_model_mtime == omr_metrics._model_file_mtime()
            with patch.object(omr_metrics, "_load_model_file") as lm:
                assert omr_metrics._get_model() is model
            lm.assert_not_called()


class TestFreshModelSharedAcrossWorkers:
    def test_new_model_saved_for_the_other_workers(self, torch_env):
        fresh = _FakeModel()
        with (
            patch.object(omr_metrics, "_make_model", return_value=fresh),
            patch.object(omr_metrics, "_save_model") as save,
        ):
            assert omr_metrics._get_model() is fresh
        save.assert_called_once_with(fresh)

    def test_model_another_worker_saved_meanwhile_is_loaded(self, torch_env):
        # this worker found no usable file, the other saved one before it
        # got the lock: that one, not a model of its own
        theirs = _FakeModel()
        loads = iter([None, theirs])
        with (
            patch("os.path.isfile", return_value=True),
            patch.object(omr_metrics, "_load_model_file", side_effect=lambda: next(loads)),
            patch.object(omr_metrics, "_make_model") as make,
            patch.object(omr_metrics, "_save_model") as save,
        ):
            assert omr_metrics._get_model() is theirs
        make.assert_not_called()
        save.assert_not_called()

    def test_ensure_decision_model_replaces_an_unusable_file(self, torch_env):
        fresh = _FakeModel()
        loads = iter([None, None, fresh])   # the installer's 19-feature file, twice, then ours
        with (
            patch("os.path.isfile", return_value=True),
            patch.object(omr_metrics, "_load_model_file", side_effect=lambda: next(loads)),
            patch.object(omr_metrics, "_make_model", return_value=fresh),
            patch.object(omr_metrics, "_save_model") as save,
        ):
            assert omr_metrics.ensure_decision_model() is True
        save.assert_called_once_with(fresh)

    def test_ensure_decision_model_without_torch(self):
        with patch.object(omr_metrics, "_TORCH_AVAILABLE", False):
            assert omr_metrics.ensure_decision_model() is False


class TestAutoLearningLeader:
    def test_only_one_worker_leads(self, tmp_path):
        with patch.object(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "m.pt")):
            try:
                assert omr_metrics._auto_leader() is True
                assert omr_metrics._auto_leader() is True   # kept
                leader_fd = omr_metrics._auto_leader_fd
                lock_file = tmp_path / ".omr-auto-learning.lock"
                assert os.stat(lock_file).st_mode & 0o777 == 0o600
                # What another worker sees: its own descriptor, same file
                omr_metrics._auto_leader_fd = None
                assert omr_metrics._auto_leader() is False
                os.close(leader_fd)   # the leader dies
                assert omr_metrics._auto_leader() is True
            finally:
                omr_metrics._auto_release_leader()
        assert omr_metrics._auto_leader_fd is None

    def test_stop_releases_leadership(self, tmp_path):
        with patch.object(omr_metrics, "DECISION_MODEL_FILE", str(tmp_path / "m.pt")):
            assert omr_metrics._auto_leader() is True
            omr_metrics.stop_auto_learning()
            assert omr_metrics._auto_leader_fd is None


class TestTrainLoss:
    def test_kl_is_summed_over_interfaces(self, torch_env):
        seen = []

        def spy(log_input, target, reduction="batchmean"):
            seen.append(reduction)
            return _fake_kl_div(log_input, target)

        omr_metrics._decision_model = _FakeModel()
        with patch.object(_FakeFunctional, "kl_div", staticmethod(spy)):
            omr_metrics._train_step({"wan": _WAN, "wan2": _WAN2},
                                    {"wan": 1.0, "wan2": 0.0}, 0.01)
        assert seen == ["sum"]


class TestStandalonePassword:
    def _import(self, monkeypatch, **env):
        import importlib
        import sys
        for key in ("OMR_PASS", "OMR_NOAUTH", "OMR_USER"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        monkeypatch.delitem(sys.modules, "omr_metrics_standalone", raising=False)
        try:
            return importlib.import_module("omr_metrics_standalone")
        finally:
            sys.modules.pop("omr_metrics_standalone", None)

    @pytest.mark.parametrize("env", [{}, {"OMR_PASS": ""}, {"OMR_PASS": "changeme"}])
    def test_refuses_to_start_without_real_password(self, monkeypatch, env):
        with pytest.raises(SystemExit):
            self._import(monkeypatch, **env)

    def test_starts_with_a_password(self, monkeypatch):
        module = self._import(monkeypatch, OMR_PASS="a-real-secret", OMR_USER="admin")
        assert module.app is not None

    def test_noauth_dev_mode_still_starts(self, monkeypatch):
        assert self._import(monkeypatch, OMR_NOAUTH="1").app is not None

    def test_non_ascii_login_refused_not_500(self, monkeypatch):
        """compare_digest raised TypeError on non-ASCII str."""
        import asyncio
        from fastapi import HTTPException
        from fastapi.security import HTTPBasicCredentials
        module = self._import(monkeypatch, OMR_PASS="a-real-secret", OMR_USER="admin")
        with pytest.raises(HTTPException) as exc:
            asyncio.run(module.get_current_user(HTTPBasicCredentials(username="é", password="é")))
        assert exc.value.status_code == 401


class TestMetricRanges:
    @pytest.mark.parametrize("field,value", [("latency", 1e308), ("latency", -5.0), ("loss", 101.0),
                                             ("loss", -1.0), ("jitter", -0.1), ("rtt_min", 1e9)])
    def test_out_of_range_refused(self, user_client, field, value):
        r = user_client.post("/metrics", json={"interface": "wan1", "status": "online", field: value})
        assert r.status_code == 422

    def test_signal_in_dbm_accepted(self, user_client):
        with patch.object(omr_metrics, "_write_interface", return_value=True), \
             patch.object(omr_metrics, "_accept_interface", return_value=True):
            r = user_client.post("/metrics", json={"interface": "wan1", "status": "online", "latency": 30.5, "loss": 0,
                                                   "signal": {"quality": 80, "rsrp": -95, "sinr": 12.5}})
        assert r.status_code == 200, r.text


class TestAdminConfigTrailingComma:
    def test_auto_learning_settings_read(self, tmp_path):
        conf = tmp_path / "omr-admin-config.json"
        conf.write_text('{"auto_learning": {"enabled": true, "interval": 600,}, "users": [{}],}')
        with patch.object(omr_metrics, "OMR_CONFIG_FILE", str(conf)), patch("builtins.open", new=_REAL_OPEN):
            cfg = omr_metrics._auto_cfg(force=True)
        assert cfg["enabled"] is True and cfg["interval"] == 600
