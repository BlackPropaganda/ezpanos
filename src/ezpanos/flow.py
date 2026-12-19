"""Conservative, offline flow analysis combining routing and security rules.

This analysis is NOT a PAN-OS dataplane or security-policy-match replacement.
Unresolved dependencies produce unknown, never a fabricated allow decision.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable
from .routing import Route, SyntheticRouteTable
from .ruleset import SecurityRule, simulate_rules


@dataclass(frozen=True)
class SyntheticFlowResult:
    route: dict[str, Any]
    policy: dict[str, Any]
    status: str
    limitations: tuple[str, ...] = (
        "No NAT, PBF, App-ID resolution, user identity, session state, or live dataplane validation",
    )


def simulate_flow(*, routes: Iterable[Route | dict[str, Any]],
                  rules: Iterable[SecurityRule], source_ip: str, destination_ip: str,
                  from_zone: str | None, to_zone: str | None,
                  application: str | None = None, service: str | None = None,
                  virtual_router: str | None = None) -> SyntheticFlowResult:
    routing = SyntheticRouteTable(routes).lookup(destination_ip, virtual_router=virtual_router)
    policy = simulate_rules(rules, source_ip=source_ip, destination_ip=destination_ip,
                            from_zone=from_zone, to_zone=to_zone,
                            application=application, service=service)
    if routing.reason in {"discard_route", "recursive_route_loop", "max_recursion_depth"}:
        status = "route_ineligible"
    elif routing.selected is None:
        status = "no_route_in_snapshot"
    elif policy["outcome"] == "unknown":
        status = "policy_unknown"
    else:
        status = "candidate_only"  # Never claim dataplane allow/deny from offline data.
    return SyntheticFlowResult(routing.as_dict(), policy, status)
