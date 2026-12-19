from ezpanos.flow import simulate_flow
from ezpanos.routing import Route
from ezpanos.ruleset import SecurityRule


def test_flow_never_claims_live_enforcement():
    analysis = simulate_flow(routes=[Route("0.0.0.0/0", "192.0.2.1", "eth0")],
                             rules=[SecurityRule("rule-a", services=("service-http",), action="allow")],
                             source_ip="10.1.1.2", destination_ip="8.8.8.8",
                             from_zone="trust", to_zone="untrust",
                             application="web-browsing", service="service-http")
    assert analysis.route["selected"]["interface"] == "eth0"
    assert analysis.policy["outcome"] == "allow"
    assert analysis.status == "candidate_only"


def test_no_route_is_disclosed():
    analysis = simulate_flow(routes=[], rules=[], source_ip="192.0.2.1",
                             destination_ip="8.8.8.8", from_zone="inside", to_zone="outside")
    assert analysis.status == "no_route_in_snapshot"
