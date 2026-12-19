import pytest
from ezpanos.routing import Route, SyntheticRouteTable


def test_longest_prefix_wins_over_lower_metric():
    table = SyntheticRouteTable([
        Route("0.0.0.0/0", "192.0.2.1", "ethernet1/1", metric=1),
        Route("10.0.0.0/8", "192.0.2.2", "ethernet1/2", metric=100),
        Route("10.10.0.0/16", "192.0.2.3", "ethernet1/3", metric=200),
    ])
    out = table.lookup("10.10.20.10")
    assert out.selected.prefix == "10.10.0.0/16"
    assert out.selected.interface == "ethernet1/3"


def test_virtual_router_filter_and_ipv6():
    table = SyntheticRouteTable([
        Route("::/0", "2001:db8::1", "eth0", virtual_router="red"),
        Route("::/0", "2001:db8::2", "eth1", virtual_router="blue"),
    ])
    assert table.lookup("2001:db8:beef::3", virtual_router="blue").selected.interface == "eth1"
    assert table.lookup("2001:db8:beef::3", virtual_router="other").reason == "no_matching_route"


def test_equal_cost_deterministic():
    table = SyntheticRouteTable([Route("10.0.0.0/8", "192.0.2.2", "eth2"),
                                 Route("10.0.0.0/8", "192.0.2.1", "eth1")])
    decision = table.lookup("10.0.0.10")
    assert len(decision.equal_cost) == 2
    assert decision.selected.interface == "eth1"


def test_discard_and_recursion_loop():
    assert SyntheticRouteTable([Route("10.1.0.0/16", discard=True)]).lookup("10.1.2.3").reason == "discard_route"
    loop = SyntheticRouteTable([Route("10.0.0.0/8", next_hop="10.1.1.1")])
    assert loop.lookup("10.1.2.3", resolve_next_hops=True).reason == "recursive_route_loop"


def test_invalid_address_rejected():
    with pytest.raises(ValueError):
        Route("no-such-prefix")
    with pytest.raises(ValueError):
        SyntheticRouteTable([]).lookup("not-an-ip")


def test_panos_payload_adapter_and_unknown():
    table = SyntheticRouteTable.from_panos_payload({"response": {"result": {"entry": [
        {"destination": "192.0.2.0/24", "nexthop": "198.51.100.1", "interface": "ethernet1/1"},
        {"ignored": "other"}]}}})
    assert table.lookup("192.0.2.25").selected.prefix == "192.0.2.0/24"
    assert table.lookup("203.0.113.1").selected is None


def test_multiple_virtual_routers_require_explicit_scope():
    table = SyntheticRouteTable([
        Route("10.0.0.0/8", "192.0.2.1", "eth1", virtual_router="red"),
        Route("10.0.0.0/8", "192.0.2.2", "eth2", virtual_router="blue"),
    ])
    with pytest.raises(ValueError, match="virtual_router"):
        table.lookup("10.1.2.3")
    assert table.lookup("10.1.2.3", virtual_router="red").selected.interface == "eth1"
