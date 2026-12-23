"""
omr_bgp optional module: config endpoints, the generated BIRD and nft
configs, and the sync that announces only the connected routers.
"""

import builtins
import json
from unittest.mock import MagicMock, patch

import pytest

_REAL_OPEN = builtins.open

import omr_bgp
from conftest import omr_admin, app  # noqa: F401  (loads omradmin with omr_bgp)

_BGP = {"local_as": 65001,
        "neighbors": [{"name": "up1", "address": "192.0.2.1", "as": 64500, "password": "s3cret", "multihop": 2},
                      {"name": "up6", "address": "2001:db8::ffff", "as": 64500}],
        "pools": ["203.0.113.0/30", "2001:db8:1::/126"]}

_INNER = {"r1": {"ipv4": ["10.255.220.5"], "ipv6": ["fd00::a00:6", "fda2:b17b:c16e::/48"]},
          "r2": {"ipv4": ["10.255.220.6"]}}
_INNER_FILES = dict(_INNER, nofixed={"ipv6": ["fd00::a00:a"]},
                    r1=dict(_INNER["r1"], ipv4=["10.255.220.5", "192.168.1.0/24"]),
                    main={"ipv6": ["fd00::a00:2"]})


@pytest.fixture
def bgp(tmp_path, monkeypatch):
    monkeypatch.setattr(omr_bgp, "open", _REAL_OPEN, raising=False)
    monkeypatch.setattr(omr_bgp, "BGP_FILE", str(tmp_path / "omr-bgp.json"))
    monkeypatch.setattr(omr_bgp, "BIRD_CONF", str(tmp_path / "bird.conf"))
    monkeypatch.setattr(omr_bgp, "BIRD_INCLUDE", str(tmp_path / "omr-bgp.conf"))
    monkeypatch.setattr(omr_bgp, "MQVPN_FILE", str(tmp_path / "server.json"))
    monkeypatch.setattr(omr_bgp, "OMR_CONFIG_FILE", str(tmp_path / "omr-admin-config.json"))
    monkeypatch.setattr(omr_bgp, "OMR_6IN4_DIR", str(tmp_path / "omr-6in4"))
    monkeypatch.setattr(omr_bgp, "NET_CLASS_DIR", str(tmp_path / "net"))
    monkeypatch.setattr(omr_bgp, "_applied", None)
    monkeypatch.setattr(omr_bgp, "_failed", None)
    monkeypatch.setattr(omr_bgp, "_leader_fd", None)
    monkeypatch.setattr(omr_bgp, "_vps_addresses", lambda: set())
    (tmp_path / "server.json").write_text(json.dumps({"users": [
        {"name": "r1", "key": "k", "fixed_ip": "10.255.220.5"},
        {"name": "r2", "key": "k", "fixed_ip": "10.255.220.6"},
        {"name": "nofixed", "key": "k"},
        {"name": "bad", "key": "k", "fixed_ip": "10.0.0.1; flush ruleset"}],
        # r1's routed LAN (/mqvpn_routed), once; none for a user without a fixed IP
        "user_routes": [{"user": "r1", "prefix": "192.168.1.0/24"}, {"user": "r1", "prefix": "192.168.1.0/24"},
                        {"user": "r1", "prefix": "192.168.2.0/24 } accept"}, {"user": "r1", "prefix": "fd00::/64"},
                        {"user": "nofixed", "prefix": "192.168.3.0/24"}, "junk"]}))
    # trailing comma: omr-admin accepts it
    (tmp_path / "omr-admin-config.json").write_text(
        '{"users": [{"r1": {"userid": 1}, "r2": {"userid": 2}, "nofixed": {"userid": 3}, "bad": {"userid": 4},'
        ' "main": {"userid": 0},}]}')
    (tmp_path / "omr-6in4").mkdir()
    (tmp_path / "omr-6in4" / "user1").write_text(
        "LOCALIP=10.255.220.1\nREMOTEIP=10.255.220.5\nLOCALIP6=fd00::a00:5/126\nREMOTEIP6=fd00::a00:6/126\n"
        "ULA=fda2:b17b:c16e::/48\n")
    (tmp_path / "omr-6in4" / "user4").write_text("REMOTEIP6=fd00::1 } accept\n")
    # ULA=auto (the router picks it) keeps the endpoint
    (tmp_path / "omr-6in4" / "user3").write_text("REMOTEIP6=fd00::a00:a/126\nULA=auto\n")
    # the main router's global prefix is not NATed
    (tmp_path / "omr-6in4" / "user0").write_text("REMOTEIP6=fd00::a00:2/126\nULA=2001:db8:ab00::/56\n")
    (tmp_path / "bird.conf").write_text("router id 192.0.2.10;\n")
    yield tmp_path
    omr_bgp.stop()


def test_inner_addresses(bgp):
    # what can't be parsed never reaches nft
    assert omr_bgp._inner_addresses() == _INNER_FILES


def test_render():
    cfg = dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1", "ipv6": "2001:db8:1::1"},
                              "r2": {"ipv4": "203.0.113.2", "ipv6": "2001:db8:1::2"}})
    active = omr_bgp.active_routes(cfg, {"r1"}, _INNER)
    assert active == {"203.0.113.1": ["10.255.220.5"], "2001:db8:1::1": ["fd00::a00:6", "fda2:b17b:c16e::/48"]}
    # r2 connected, but without a 6in4 tunnel: only its IPv4
    assert set(omr_bgp.active_routes(cfg, {"r2"}, _INNER)) == {"203.0.113.2"}
    bird = omr_bgp.render_bird(cfg, active)
    assert "route 203.0.113.1/32 blackhole;" in bird and "route 2001:db8:1::1/128 blackhole;" in bird
    assert "203.0.113.2" not in bird
    assert "neighbor 192.0.2.1 as 64500;" in bird and 'password "s3cret";' in bird and "multihop 2;" in bird
    up1, up6 = bird.split("protocol bgp omr_up1")[1].split("protocol bgp omr_up6")
    assert 'ipv4 {' in up1 and 'proto = "omr_routers"' in up1 and 'ipv6' not in up1
    assert 'ipv6 {' in up6 and 'proto = "omr_routers6"' in up6
    nft = omr_bgp.render_nft(active)
    assert "table inet omr_bgp" in nft
    assert "ip daddr 203.0.113.1 dnat ip to 10.255.220.5" in nft
    assert "ip saddr { 10.255.220.5 } snat ip to 203.0.113.1" in nft
    assert "ip6 daddr 2001:db8:1::1 dnat ip6 to fd00::a00:6" in nft
    assert "ip6 saddr { fd00::a00:6, fda2:b17b:c16e::/48 } snat ip6 to 2001:db8:1::1" in nft


def test_admin_only(bgp, user_client):
    assert user_client.post("/bgp", json=_BGP).json()["result"] == "permission"
    assert user_client.get("/bgp").json()["result"] == "permission"


def test_endpoints(bgp, admin_client):
    def router(**kw):
        return admin_client.post("/bgp/router", json=kw).json()
    bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], password='a"b')])
    assert admin_client.post("/bgp", json=bad).json()["result"] == "error"
    assert admin_client.post("/bgp", json=_BGP).json()["result"] == "done"
    assert router(username="nofixed")["result"] == "error"
    assert router(username="r1")["public_ip"] == "203.0.113.1"
    assert router(username="r1", family=6)["public_ip"] == "2001:db8:1::1"
    assert router(username="r2", family=6)["reason"] == "User has no 6in4 tunnel"
    assert router(username="r2", public_ip="203.0.113.1")["result"] == "error"      # taken
    assert router(username="r2", public_ip="2001:db8:1::2", family=4)["result"] == "error"
    assert router(username="r2", public_ip="2001:db9::1")["result"] == "error"      # out of the pools
    assert router(username="r2")["public_ip"] == "203.0.113.2"
    # /30 hosts: .1 and .2 only, and the routers must stay in the pools
    assert admin_client.post("/bgp", json=dict(_BGP, pools=["203.0.113.0/30"])).json()["result"] == "error"
    assert omr_bgp._read_cfg()["routers"] == {"r1": {"ipv4": "203.0.113.1", "ipv6": "2001:db8:1::1"},
                                              "r2": {"ipv4": "203.0.113.2"}}
    with patch("omr_bgp.shutil.which", return_value=None), \
            patch("omr_bgp._mqvpn_status", lambda: {"clients": [{"user": "r1"}]}):
        routers = admin_client.get("/bgp").json()["routers"]
    assert routers[0] == {"username": "r1", "ipv4": "203.0.113.1", "ipv6": "2001:db8:1::1", "prefix4": None, "prefix6": None,
                          "fixed_ip": "10.255.220.5", "ipv6_endpoint": "fd00::a00:6", "connected": True,
                          "announced": ["2001:db8:1::1", "203.0.113.1"]}
    assert admin_client.post("/bgp/router/remove", json={"username": "r1", "family": 6}).json()["result"] == "done"
    assert admin_client.post("/bgp/router/remove", json={"username": "r2"}).json()["result"] == "done"
    assert omr_bgp._read_cfg()["routers"] == {"r1": {"ipv4": "203.0.113.1"}}


def test_sync(bgp, monkeypatch):
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={
        "r1": {"ipv4": "203.0.113.1", "ipv6": "2001:db8:1::1"}, "r2": {"ipv4": "203.0.113.2"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    run = MagicMock(return_value=MagicMock(returncode=0, stdout="Reconfigured\n", stderr=""))
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp.shutil.which", return_value="/usr/sbin/birdc"):
        omr_bgp.sync_once()
        assert run.call_count == 5   # birdc configure, nft -f (NAT, then bgp_forward), ip -4 and -6 route show
        conf = (bgp / "omr-bgp.conf").read_text()
        assert "203.0.113.1/32" in conf and "2001:db8:1::1/128" in conf
        assert 'include "%s";' % omr_bgp.BIRD_INCLUDE in (bgp / "bird.conf").read_text()
        omr_bgp.sync_once()
        assert run.call_count == 5   # nothing changed, nothing applied
        # control socket down: kept for a while, then every route withdrawn
        monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: None)
        for _ in range(omr_bgp.MQVPN_FAILURES_MAX - 1):
            omr_bgp.sync_once()
        assert run.call_count == 5
        omr_bgp.sync_once()
        assert "203.0.113.1" not in (bgp / "omr-bgp.conf").read_text()


def test_startup_waits_for_mqvpn(bgp, monkeypatch):
    # omr-admin up before mqvpn's control socket: every route BIRD announced
    # from its last config was withdrawn at once, at each boot
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_failures", 0)
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: None)
    run = MagicMock(return_value=MagicMock(returncode=0, stdout="Reconfigured\n", stderr=""))
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp.shutil.which", return_value="/usr/sbin/birdc"):
        for _ in range(omr_bgp.MQVPN_FAILURES_MAX - 1):
            omr_bgp.sync_once()
        assert run.call_count == 0
        omr_bgp.sync_once()
        assert run.call_count == 5


def test_password_newline_refused(bgp, admin_client):
    # match() took a trailing newline into BIRD's config, which then refused it
    bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], password="s3cret\n")])
    assert admin_client.post("/bgp", json=bad).json()["result"] == "error"
    bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], name="up1\n")])
    assert admin_client.post("/bgp", json=bad).json()["result"] == "error"
    bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], address="fe80::1")])
    assert admin_client.post("/bgp", json=bad).json()["result"] == "error"


def test_static_protocol_names_and_whole_internet_refused(bgp, admin_client):
    # omr_routers(6) are the static protocols: BIRD refused the whole config
    for name in ("routers", "routers6"):
        bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], name=name)])
        assert admin_client.post("/bgp", json=bad).json()["reason"] == "Invalid or duplicate neighbor name"
    for pool in ("0.0.0.0/0", "::/0"):
        assert admin_client.post("/bgp", json=dict(_BGP, pools=[pool])).json()["reason"] == "Invalid pool"


def test_vps_address_never_given(bgp, admin_client, monkeypatch):
    # its DNAT took SSH, the API and MQVPN itself to the router
    monkeypatch.setattr(omr_bgp, "_vps_addresses", lambda: {"203.0.113.1", "2001:db8:1:0::1"})
    assert admin_client.post("/bgp", json=_BGP).json()["result"] == "done"
    r = admin_client.post("/bgp/router", json={"username": "r1", "public_ip": "203.0.113.1"}).json()
    assert r["reason"] == "public_ip is an address of the VPS"
    assert admin_client.post("/bgp/router", json={"username": "r1"}).json()["public_ip"] == "203.0.113.2"
    assert admin_client.post("/bgp/router", json={"username": "r1", "family": 6}).json()["public_ip"] == "2001:db8:1::2"


def test_nat_applied_when_bird_refuses(bgp, monkeypatch):
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    run = MagicMock(return_value=MagicMock(returncode=0, stdout="Unable to connect\n", stderr=""))
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp.shutil.which", return_value="/usr/sbin/birdc"):
        omr_bgp.sync_once()
    assert [c.args[0][0] for c in run.call_args_list] == ["birdc", "nft", "nft", "ip", "ip"]
    assert omr_bgp._applied is None   # retried later


def test_back_to_applied_after_a_refused_config(bgp, monkeypatch):
    # BIRD down: a refused config still replaced the nft table, and going
    # back to the last applied one was skipped, its DNAT left out
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    apply = MagicMock(return_value=True)
    monkeypatch.setattr(omr_bgp, "_apply", apply)
    omr_bgp.sync_once()
    apply.return_value = False
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": []})
    omr_bgp.sync_once()
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    omr_bgp.sync_once()
    assert apply.call_count == 3
    assert "203.0.113.1" in apply.call_args.args[1]


def test_same_config_applied_again_after_file_removed(bgp, monkeypatch):
    # omr-bgp.json removed and written again unchanged: skipped as already
    # applied, the BGP sessions never came back
    (bgp / "omr-bgp.json").write_text(json.dumps(_BGP))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": []})
    apply = MagicMock(return_value=True)
    monkeypatch.setattr(omr_bgp, "_apply", apply)
    omr_bgp.sync_once()
    (bgp / "omr-bgp.json").unlink()
    omr_bgp.sync_once()
    (bgp / "omr-bgp.json").write_text(json.dumps(_BGP))
    omr_bgp.sync_once()
    assert apply.call_count == 2


def test_refused_config_retried_every_few_minutes_only(bgp, monkeypatch):
    # BIRD down: every 10 s round rewrote, reloaded and logged
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    apply = MagicMock(return_value=False)
    monkeypatch.setattr(omr_bgp, "_apply", apply)
    for _ in range(omr_bgp.APPLY_RETRY_ROUNDS + 1):
        omr_bgp.sync_once()
    assert apply.call_count == 1
    omr_bgp.sync_once()
    assert apply.call_count == 2
    # a changed config is tried at once
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": []})
    omr_bgp.sync_once()
    assert apply.call_count == 3


def test_corrupt_config_read_as_empty(bgp, admin_client):
    (bgp / "omr-bgp.json").write_text('{"local_as": 65001,')
    assert admin_client.get("/bgp").json()["config"] == {}
    assert admin_client.post("/bgp", json=_BGP).json()["result"] == "done"
    assert omr_bgp._read_cfg()["local_as"] == 65001


def test_broken_config_keeps_what_is_live(bgp, admin_client, monkeypatch):
    # read as empty, a trailing comma withdrew every router's public IP
    good = json.dumps(dict(_BGP, routers={"r1": {"ipv4": "203.0.113.1"}}))
    conf = bgp / "omr-bgp.json"
    conf.write_text(good)
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    apply = MagicMock(return_value=True)
    monkeypatch.setattr(omr_bgp, "_apply", apply)
    omr_bgp.sync_once()
    broken = good[:-1] + ",}"
    for text in (broken, "[]"):
        conf.write_text(text)
        omr_bgp.sync_once()
    assert apply.call_count == 1
    # POST /bgp replaces it, the assignments it held kept aside
    conf.write_text(broken)
    assert admin_client.post("/bgp", json=_BGP).json()["result"] == "done"
    assert (bgp / "omr-bgp.json.broken").read_text() == broken


@pytest.mark.parametrize("prefixes, ok", [({}, True), ({"203.0.113.8/29": "mqvpn0"}, False)])
def test_nat_applied_without_table_inet_omr(prefixes, ok):
    # in one transaction, nft refused the NAT with the bgp_forward chain
    scripts = []

    def run(cmd, **kw):
        if cmd[0] == "nft":
            scripts.append(kw["input"])
            return MagicMock(returncode=int("inet omr bgp_forward" in kw["input"]), stdout="", stderr="No such file")
        return MagicMock(returncode=0, stdout="", stderr="")
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp._apply_bird", return_value=True):
        # without a prefix nothing is missing: not retried for ever
        assert omr_bgp._apply("", omr_bgp.render_nft({"203.0.113.1": ["10.255.220.5"]}), prefixes) is ok
    assert "dnat ip to 10.255.220.5" in scripts[0] and "bgp_forward" not in scripts[0]


def test_ipv6_scope_refused(bgp, admin_client):
    # ip_address() takes '%' and anything after it, newlines included, and
    # str() gave it back into BIRD's config and nft's
    scoped = "2001:db8:1::5%x;}\nprotocol kernel k { ipv6 { export all; }; }\n#"
    bad = dict(_BGP, neighbors=[dict(_BGP["neighbors"][0], address=scoped)])
    assert admin_client.post("/bgp", json=bad).json()["reason"] == "Invalid neighbor address"
    assert admin_client.post("/bgp", json=_BGP).json()["result"] == "done"
    r = admin_client.post("/bgp/router", json={"username": "r1", "public_ip": "2001:db8:1::5%1"}).json()
    assert r["reason"] == "Invalid public_ip"


# ---- routed prefixes ---------------------------------------------------------

_POOLS = {"local_as": 65001, "neighbors": [], "pools": ["203.0.113.0/26", "2001:db8:1::/126"]}


def test_prefix_endpoints(bgp, admin_client, monkeypatch):
    hook = MagicMock()
    monkeypatch.setattr(omr_bgp, "_sync_routes", hook)
    assert admin_client.post("/bgp", json=_POOLS).json()["result"] == "done"
    def post(path, body):
        return admin_client.post(path, json=body).json()
    # routed to the router's MQVPN session: it needs an MQVPN account (no fixed IP)
    assert post("/bgp/prefix", {"username": "ghost"})["reason"] == "User has no MQVPN account"
    assert post("/bgp/prefix", {"username": "nofixed"})["prefix"] == "203.0.113.0/29"
    hook.assert_called_with("nofixed")
    assert omr_bgp.router_prefixes("nofixed") == {"ipv4": "203.0.113.0/29"}
    # a 1:1 address is never taken in a routed prefix, nor a prefix on one
    assert post("/bgp/router", {"username": "r1"})["public_ip"] == "203.0.113.8"
    assert post("/bgp/router", {"username": "r2", "public_ip": "203.0.113.5"})["reason"] == "public_ip is in a routed prefix"
    assert post("/bgp/prefix", {"username": "r2", "prefix": "203.0.113.8/29"})["result"] == "error"
    assert post("/bgp/prefix", {"username": "r2", "prefix": "203.0.113.0/28"})["result"] == "error"
    assert post("/bgp/prefix", {"username": "r2", "prefixlen": 29})["prefix"] == "203.0.113.16/29"
    # host bits, sizes, pools
    assert post("/bgp/prefix", {"username": "r2", "prefix": "203.0.113.17/29"})["reason"] == "Invalid prefix"
    assert post("/bgp/prefix", {"username": "r2", "prefix": "203.0.113.16/31"})["result"] == "error"
    assert admin_client.post("/bgp/prefix", json={"username": "r2", "prefixlen": 23}).status_code == 422
    assert post("/bgp/prefix", {"username": "r2", "prefix": "198.51.100.0/29"})["reason"] == "prefix is out of the pools"
    assert post("/bgp/prefix", {"username": "r2", "prefix": "2001:db8:1::/126"})["result"] == "error"
    # the pools must keep the prefixes
    assert post("/bgp", dict(_POOLS, pools=["203.0.113.0/29", "203.0.113.8/29"]))["result"] == "error"
    assert post("/bgp", dict(_POOLS, pools=["203.0.113.0/27"]))["result"] == "done"
    # /bgp/router/remove leaves the prefix, /bgp/prefix/remove takes it back
    assert post("/bgp/router/remove", {"username": "r1"})["result"] == "done"
    assert post("/bgp/router/remove", {"username": "r2"})["result"] == "done"
    assert omr_bgp._read_cfg()["routers"] == {"nofixed": {"prefix4": "203.0.113.0/29"},
                                              "r2": {"prefix4": "203.0.113.16/29"}}
    assert post("/bgp/prefix/remove", {"username": "r2"})["result"] == "done"
    hook.assert_called_with("r2")
    assert omr_bgp.router_prefixes("r2") == {}


def test_prefix6_endpoints(bgp, admin_client, monkeypatch):
    hook = MagicMock()
    monkeypatch.setattr(omr_bgp, "_sync_routes", hook)
    def post(path, body):
        return admin_client.post(path, json=body).json()
    assert post("/bgp", dict(_POOLS, pools=["203.0.113.0/26", "2001:db8:1::/48"]))["result"] == "done"
    # through the router's 6in4 tunnel, announced with its MQVPN session
    assert post("/bgp/prefix", {"username": "r2", "family": 6})["reason"] == "User has no 6in4 tunnel"
    assert post("/bgp/prefix", {"username": "main", "family": 6})["reason"] == "User has no MQVPN account"
    assert post("/bgp/prefix", {"username": "r1", "family": 6})["prefix"] == "2001:db8:1::/64"
    assert post("/bgp/prefix", {"username": "r1"})["prefix"] == "203.0.113.0/29"
    assert omr_bgp.router_prefixes("r1") == {"ipv4": "203.0.113.0/29", "ipv6": "2001:db8:1::/64"}
    # MQVPN's user_routes are IPv4 only
    with patch.object(omr_admin, "_omr_bgp_router", omr_bgp):
        assert [str(n) for n in omr_admin._omr_bgp_prefixes("r1")] == ["203.0.113.0/29"]
    # a 1:1 address skips the prefix at once (a /64's addresses, one by one, never end)
    assert post("/bgp/router", {"username": "nofixed", "family": 6})["public_ip"] == "2001:db8:1:1::"
    assert post("/bgp/prefix", {"username": "nofixed", "family": 6})["prefix"] == "2001:db8:1:2::/64"
    for prefix in ("2001:db8:1::/64", "2001:db8:1:1::/64", "2001:db8:1::/48", "2001:db8:1:5::/65", "2001:db8:2::/64",
                   "2001:db8:1:5::1/64", "2001:db8:1:5::%x/64"):
        assert post("/bgp/prefix", {"username": "nofixed", "prefix": prefix})["result"] == "error", prefix
    assert post("/bgp/prefix", {"username": "nofixed", "family": 4, "prefix": "2001:db8:1:5::/64"})["result"] == "error"
    assert post("/bgp/prefix", {"username": "nofixed", "family": 4, "prefixlen": 64})["result"] == "error"
    assert post("/bgp/prefix", {"username": "nofixed", "family": 6, "prefixlen": 29})["result"] == "error"
    # one family taken back, then both; the 1:1 address stays
    assert post("/bgp/prefix/remove", {"username": "r1", "family": 6})["result"] == "done"
    assert omr_bgp.router_prefixes("r1") == {"ipv4": "203.0.113.0/29"}
    for user in ("r1", "nofixed"):
        assert post("/bgp/prefix/remove", {"username": user})["result"] == "done"
    assert omr_bgp._read_cfg()["routers"] == {"nofixed": {"ipv6": "2001:db8:1:1::"}}


def test_render_prefixes():
    bird = omr_bgp.render_bird(_BGP, {}, ["203.0.113.8/29", "2001:db8:1::/64"])
    routers4, routers6 = (bird.split("protocol static %s {" % p)[1].split("}")[0] for p in ("omr_routers", "omr_routers6"))
    assert "route 203.0.113.8/29 blackhole;" in routers4 and "2001" not in routers4
    assert "route 2001:db8:1::/64 blackhole;" in routers6 and "203" not in routers6
    nft = omr_bgp.render_forward({"203.0.113.8/29": "mqvpn0", "2001:db8:1::/64": "6in4-user1"})
    assert "flush chain inet omr bgp_forward" in nft
    assert 'add rule inet omr bgp_forward ip daddr 203.0.113.8/29 oifname "mqvpn0" accept' in nft
    assert 'add rule inet omr bgp_forward ip6 daddr 2001:db8:1::/64 oifname "6in4-user1" accept' in nft
    # no prefix: the chain is emptied
    nft = omr_bgp.render_forward({})
    assert "flush chain inet omr bgp_forward" in nft and "add rule inet omr bgp_forward" not in nft


def test_sync_prefix6(bgp, monkeypatch):
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"r1": {"prefix6": "2001:db8:1::/64"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "r1"}]})
    kernel = {}

    def run(cmd, **kw):
        out = "Reconfigured\n"
        if cmd[:3] == ["ip", "-6", "route"]:
            out = "".join("%s dev %s metric 1024 pref medium\n" % kv for kv in kernel.items())
        elif cmd[0] == "ip" and cmd[2] == "show":
            out = ""
        elif cmd[:3] == ["ip", "route", "replace"]:
            kernel[cmd[3]] = cmd[5]
        elif cmd[:3] == ["ip", "route", "del"]:
            kernel.pop(cmd[3])
        return MagicMock(returncode=0, stdout=out, stderr="")
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp.shutil.which", return_value="/usr/sbin/birdc"):
        # no 6in4 tunnel up: nowhere to route it, not announced
        omr_bgp.sync_once()
        assert kernel == {} and "2001:db8:1::/64" not in (bgp / "omr-bgp.conf").read_text()
        (bgp / "net" / "6in4-user1").mkdir(parents=True)
        omr_bgp.sync_once()
        assert kernel == {"2001:db8:1::/64": "6in4-user1"}
        assert "route 2001:db8:1::/64 blackhole;" in (bgp / "omr-bgp.conf").read_text()
        (bgp / "omr-bgp.json").write_text(json.dumps(_BGP))
        omr_bgp.sync_once()
        assert kernel == {}


def test_sync_prefix(bgp, monkeypatch):
    (bgp / "omr-bgp.json").write_text(json.dumps(dict(_BGP, routers={"nofixed": {"prefix4": "203.0.113.8/29"}})))
    monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": [{"user": "nofixed"}]})
    kernel = {}
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        out = "Reconfigured\n"
        if cmd[:3] == ["ip", "-6", "route"]:
            out = ""
        elif cmd[:3] == ["ip", "-4", "route"]:
            out = "".join("%s dev %s proto 77 scope link\n" % kv for kv in kernel.items())
        elif cmd[:3] == ["ip", "route", "replace"]:
            kernel[cmd[3]] = cmd[5]
        elif cmd[:3] == ["ip", "route", "del"]:
            kernel.pop(cmd[3])
        return MagicMock(returncode=0, stdout=out, stderr="")
    with patch("omr_bgp.subprocess.run", run), patch("omr_bgp.shutil.which", return_value="/usr/sbin/birdc"):
        omr_bgp.sync_once()
        assert kernel == {"203.0.113.8/29": "mqvpn0"}
        assert "route 203.0.113.8/29 blackhole;" in (bgp / "omr-bgp.conf").read_text()
        nft = next(c for c in calls if c[0] == "nft")
        # disconnected: withdrawn, still routed (mqvpn drops it)
        monkeypatch.setattr(omr_bgp, "_mqvpn_status", lambda: {"clients": []})
        omr_bgp.sync_once()
        assert "203.0.113.8/29" not in (bgp / "omr-bgp.conf").read_text()
        assert kernel == {"203.0.113.8/29": "mqvpn0"}
        # mqvpn restarted: its new tun came without the route, put back next round
        kernel.clear()
        n = len(calls)
        omr_bgp.sync_once()
        assert kernel == {"203.0.113.8/29": "mqvpn0"} and not any(c[0] == "nft" for c in calls[n:])
        # taken back: its kernel route goes
        (bgp / "omr-bgp.json").write_text(json.dumps(_BGP))
        omr_bgp.sync_once()
        assert kernel == {}
    assert nft == ["nft", "-f", "-"]


def test_prefix_not_nated(bgp):
    # omradmin puts the prefix in r1's user_routes (mqvpn's anti-spoofing),
    # as a routed LAN: it leaves with its own addresses, not r1's public IP
    srv = json.loads((bgp / "server.json").read_text())
    srv["user_routes"].append({"user": "r1", "prefix": "203.0.113.8/29"})
    (bgp / "server.json").write_text(json.dumps(srv))
    assert "203.0.113.8/29" in omr_bgp._inner_addresses()["r1"]["ipv4"]
    assert omr_bgp._inner_addresses({"203.0.113.8/29": "r1"})["r1"]["ipv4"] == ["10.255.220.5", "192.168.1.0/24"]
