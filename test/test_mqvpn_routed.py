"""
/mqvpn_routed and /lan: a routed MQVPN LAN, shared by the routers of one
LAN (an HA pair), written to server.json and set live.
"""

import builtins
import json
from unittest.mock import patch

import pytest

from conftest import omr_admin

_REAL_OPEN = builtins.open


def _user(name, permissions="rw"):
    return omr_admin.User(username=name, permissions=permissions)


@pytest.fixture
def mqvpn(tmp_path, monkeypatch):
    """Yields (state, mqvpn_api calls)."""
    server = tmp_path / "server.json"
    state = {"config": {"users": [{
                 "ha1": {"userid": 1, "lanips": ["192.168.50.1/24"], "lan_group": "ha"},
                 "ha2": {"userid": 2, "lanips": ["192.168.50.1/24"], "lan_group": "ha"},
                 "other": {"userid": 3, "lanips": ["192.168.50.1/25"]},
                 "wide": {"userid": 4, "lanips": ["192.168.48.1/22"], "mqvpn_routed": True}}]},
             "server": {"subnet": "10.255.220.0/24", "users": [{"name": "ha1", "key": "k"}]}}
    calls = []
    mocked_open = builtins.open

    def fake_open(path, *a, **kw):
        if str(path) == "/etc/mqvpn/server.json":
            server.write_text(json.dumps(state["server"]))
            return _REAL_OPEN(server, *a, **kw)
        return mocked_open(path, *a, **kw)

    def modif(user, changes):
        state["config"]["users"][0][user].update(changes)

    monkeypatch.setattr(omr_admin, "open", fake_open, raising=False)
    monkeypatch.setattr(omr_admin, "read_omr_config", lambda: json.loads(json.dumps(state["config"])))
    monkeypatch.setattr(omr_admin, "modif_config_user", modif)
    monkeypatch.setattr(omr_admin, "mqvpn_api", lambda cmd: calls.append(cmd) or {"ok": True})
    monkeypatch.setattr(omr_admin, "_atomic_write_json", lambda p, data, **kw: state.__setitem__("server", data))
    with patch("os.path.isfile", lambda p: p == "/etc/mqvpn/server.json"):
        yield state, calls


def _routed(name, enabled=True, permissions="rw"):
    return omr_admin.mqvpn_routed(params=omr_admin.MQVPNRouted(enabled=enabled),
                                  current_user=_user(name, permissions))


def test_pair_shares_identical_lan(mqvpn):
    state, calls = mqvpn
    del state["config"]["users"][0]["wide"]
    assert _routed("ha1")["result"] == "done"
    assert _routed("ha2")["result"] == "done"
    assert state["server"]["user_routes"] == [{"user": "ha1", "prefix": "192.168.50.0/24"},
                                              {"user": "ha2", "prefix": "192.168.50.0/24"}]
    assert calls[-1] == {"cmd": "set_user_routes", "name": "ha2", "routes": ["192.168.50.0/24"]}
    # an overlapping but different LAN is not shared
    assert _routed("other")["result"] == "conflict"
    assert "mqvpn_routed" not in state["config"]["users"][0]["other"]


def test_overlap_with_wider_routed_lan_refused(mqvpn):
    assert _routed("ha1")["result"] == "conflict"


def test_disable_and_ro(mqvpn):
    state, calls = mqvpn
    del state["config"]["users"][0]["wide"]
    assert _routed("ha1", permissions="ro")["result"] == "permission"
    _routed("ha1")
    assert _routed("ha1", enabled=False)["result"] == "done"
    assert "user_routes" not in state["server"]
    assert calls[-1]["routes"] == []


def test_lan_change_resyncs(mqvpn):
    state, calls = mqvpn
    del state["config"]["users"][0]["wide"]
    _routed("ha1")
    with patch.object(omr_admin, "_is_server_admin", lambda u: False):
        res = omr_admin.lan(lanconfig=omr_admin.Lanips(lanips=["192.168.60.1/24"]), current_user=_user("ha1"))
        assert res["result"] == "done"
        assert state["server"]["user_routes"] == [{"user": "ha1", "prefix": "192.168.60.0/24"}]
        # ha2 routed on .50, ha1 moving to a /23 over it is refused
        _routed("ha2")
        res = omr_admin.lan(lanconfig=omr_admin.Lanips(lanips=["192.168.50.1/23"]), current_user=_user("ha1"))
        assert res["result"] == "conflict"


def test_same_lan_without_group_refused(mqvpn):
    """Two sites left on one default LAN, or a router copying another's."""
    state, calls = mqvpn
    del state["config"]["users"][0]["wide"]
    del state["config"]["users"][0]["ha2"]["lan_group"]
    assert _routed("ha1")["result"] == "done"
    assert _routed("ha2")["result"] == "conflict"


def test_no_routable_lan_refused(mqvpn):
    state, calls = mqvpn
    state["config"]["users"][0]["ha1"]["lanips"] = []
    assert _routed("ha1")["result"] == "error"
    assert "mqvpn_routed" not in state["config"]["users"][0]["ha1"]
    assert calls == []


def test_resync_puts_routes_back(mqvpn):
    """A VPS update's server.json, or a resume, has none."""
    state, calls = mqvpn
    users = state["config"]["users"][0]
    del users["wide"]
    users["ha1"]["mqvpn_routed"] = True
    users["ha2"].update(mqvpn_routed=True, disabled="true")
    omr_admin.mqvpn_routed_resync()
    # not the suspended user's, until it is resumed
    assert state["server"]["user_routes"] == [{"user": "ha1", "prefix": "192.168.50.0/24"}]
    omr_admin.mqvpn_routed_resync("ha2")
    assert state["server"]["user_routes"][-1] == {"user": "ha2", "prefix": "192.168.50.0/24"}
    assert calls[-1] == {"cmd": "set_user_routes", "name": "ha2", "routes": ["192.168.50.0/24"]}


def test_leaving_group_with_shared_routed_lan_refused(mqvpn):
    state, calls = mqvpn
    del state["config"]["users"][0]["wide"]
    _routed("ha1")
    _routed("ha2")
    with patch.object(omr_admin, "_mutate_omr_config") as mutate:
        res = omr_admin.modify_user(params=omr_admin.ModifyUser(username="ha2", lan_group=""),
                                    current_user=_user("admin", "admin"), request=None)
    assert res["result"] == "conflict"
    mutate.assert_not_called()


@pytest.mark.parametrize("group, result", [("ha", "done"), (None, "conflict")])
def test_client2client_lan_shared_in_group_only(mqvpn, group, result):
    """/lan applies /mqvpn_routed's rule: the same LAN for an HA pair only."""
    state, calls = mqvpn
    config = state["config"]
    config["client2client"] = True
    users = config["users"][0]
    del users["wide"], users["other"]
    if group is None:
        del users["ha2"]["lan_group"]
    with patch.object(omr_admin, "_is_server_admin", lambda u: False):
        res = omr_admin.lan(lanconfig=omr_admin.Lanips(lanips=["192.168.50.1/24"]), current_user=_user("ha2"))
    assert res["result"] == result


class _BgpStub:
    """omr_bgp with ha1 given the public prefix 203.0.113.8/29."""
    @staticmethod
    def router_prefixes(username):
        return {"ipv4": "203.0.113.8/29"} if username == "ha1" else {}


def test_bgp_prefix_kept_with_routed_lans(mqvpn, monkeypatch):
    # set_user_routes replaces a user's whole list: /mqvpn_routed wiped
    # omr_bgp's prefix, and omr_bgp the routed LAN
    state, calls = mqvpn
    monkeypatch.setattr(omr_admin, "_omr_bgp_router", _BgpStub)
    del state["config"]["users"][0]["wide"]
    assert _routed("ha1")["result"] == "done"
    assert calls[-1] == {"cmd": "set_user_routes", "name": "ha1", "routes": ["192.168.50.0/24", "203.0.113.8/29"]}
    assert _routed("ha1", enabled=False)["result"] == "done"
    assert calls[-1] == {"cmd": "set_user_routes", "name": "ha1", "routes": ["203.0.113.8/29"]}
    assert state["server"]["user_routes"] == [{"user": "ha1", "prefix": "203.0.113.8/29"}]
    # omr_bgp's hook: the prefix alone, or with the routed LAN
    omr_admin._mqvpn_bgp_routes_sync("ha1")
    assert calls[-1]["routes"] == ["203.0.113.8/29"]
    state["config"]["users"][0]["ha1"]["mqvpn_routed"] = True
    omr_admin._mqvpn_bgp_routes_sync("ha1")
    assert calls[-1]["routes"] == ["192.168.50.0/24", "203.0.113.8/29"]
    # access cut (suspended): left alone
    n = len(calls)
    state["config"]["users"][0]["ha1"]["access_suspended"] = True
    omr_admin._mqvpn_bgp_routes_sync("ha1")
    assert len(calls) == n


def test_bgp_hook_keeps_a_lan_routed_meanwhile(mqvpn, monkeypatch):
    # /mqvpn_routed of the other worker, between the hook's read of the LANs
    # and its write: its route was replaced by the list of before. Held off
    # by the config lock, it can only come first.
    state, calls = mqvpn
    held = []
    read = omr_admin.read_omr_config
    monkeypatch.setattr(omr_admin, "read_omr_config",
                        lambda: held.append(getattr(omr_admin._omr_config_lock_state, "depth", 0)) or read())
    monkeypatch.setattr(omr_admin, "_omr_bgp_router", _BgpStub)
    omr_admin._mqvpn_bgp_routes_sync("ha1")
    assert held and all(held)
    del held[:]
    state["config"]["users"][0]["ha1"]["mqvpn_routed"] = True
    omr_admin.mqvpn_routed_resync("ha1")
    assert held and all(held)


def test_resync_does_not_wait_for_a_wedged_mqvpn(mqvpn, monkeypatch):
    # 5 s per routed user, before the API answers
    state, calls = mqvpn
    users = state["config"]["users"][0]
    users.clear()
    for i in range(1, 11):
        users[f"r{i}"] = {"userid": i, "lanips": [f"192.168.{i}.1/24"], "mqvpn_routed": True}
    now = [0.0]

    def wedged(cmd):
        calls.append(cmd)
        now[0] += 5
        return {"ok": False, "error": "timeout"}
    monkeypatch.setattr(omr_admin, "mqvpn_api", wedged)
    with patch("omr_admin.time.monotonic", lambda: now[0]):
        omr_admin.mqvpn_routed_resync()
    assert len(calls) == 4
    # all of them from mqvpn's next start
    assert len(state["server"]["user_routes"]) == 10
