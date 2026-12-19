"""Deterministic, read-only synthetic routing against explicit route snapshots.

Longest-prefix match, metric selection, ECMP candidates, VR selection,
discard routes, and optional recursive next-hop resolution. No NAT, PBF,
live route programming, or guarantees about actual dataplane behavior.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import ipaddress
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class Route:
    prefix: str
    next_hop: str | None = None
    interface: str | None = None
    metric: int = 0
    virtual_router: str | None = None
    protocol: str | None = None
    discard: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "prefix", str(ipaddress.ip_network(self.prefix, strict=False)))
        if self.next_hop:
            ipaddress.ip_address(self.next_hop)
        if not isinstance(self.metric, int) or self.metric < 0:
            raise ValueError("route metric must be a non-negative integer")
        if not isinstance(self.discard, bool):
            raise TypeError("discard must be a bool")

    @classmethod
    def from_mapping(cls, obj: Mapping[str, Any]) -> "Route":
        def field(*names: str) -> Any:
            for name in names:
                value = obj.get(name)
                if value is not None and not isinstance(value, (list, dict)):
                    return value
            return None
        prefix = field("prefix", "destination", "dest", "network", "ip-netmask")
        if not prefix:
            raise ValueError("route requires a destination prefix")
        hop = field("next_hop", "next-hop", "nexthop", "nexthop-ip")
        metric = field("metric", "distance")
        return cls(
            prefix=str(prefix), next_hop=str(hop) if hop else None,
            interface=field("interface", "egress_interface", "egress-interface"),
            metric=int(metric) if metric is not None else 0,
            virtual_router=field("virtual_router", "virtual-router", "vr"),
            protocol=field("protocol", "type"),
            discard=str(field("discard", "drop") or "").lower() in {"true", "yes", "1"},
        )


@dataclass(frozen=True)
class RouteDecision:
    destination: str
    selected: Route | None
    equal_cost: tuple[Route, ...] = ()
    hops: tuple[Route, ...] = ()
    reason: str = "no_matching_route"

    @property
    def candidate_route_exists(self) -> bool:
        """This is NOT proof of actual dataplane reachability."""
        return self.selected is not None and self.reason == "selected"

    @property
    def inferred_egress_interface(self) -> str | None:
        if self.reason != "selected" or not self.hops:
            return None
        return self.hops[-1].interface

    def as_dict(self) -> dict[str, Any]:
        return {
            "destination": self.destination,
            "candidate_route_exists": self.candidate_route_exists,
            "reason": self.reason,
            "selected": asdict(self.selected) if self.selected else None,
            "equal_cost": [asdict(route) for route in self.equal_cost],
            "hops": [asdict(route) for route in self.hops],
            "inferred_egress_interface": self.inferred_egress_interface,
            "live_reachability_verified": False,
        }


class SyntheticRouteTable:
    def __init__(self, routes: Iterable[Route | Mapping[str, Any]]):
        self.routes = tuple(item if isinstance(item, Route) else Route.from_mapping(item)
                            for item in routes)
        # Parse route prefixes once per snapshot; deterministic ordering and
        # bounded lookup cost without repeated ip_network parsing.
        self._networks = tuple((ipaddress.ip_network(route.prefix), route) for route in self.routes)
        self._routers = {r.virtual_router for r in self.routes if r.virtual_router is not None}

    def lookup(self, destination: str, *, virtual_router: str | None = None,
               resolve_next_hops: bool = False, max_depth: int = 8) -> RouteDecision:
        target = ipaddress.ip_address(destination)
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1")
        if virtual_router is None and len(self._routers) > 1:
            raise ValueError("Specify virtual_router for a snapshot with multiple virtual routers")
        original_ip = target
        visited: set[tuple[str, str | None, str | None]] = set()
        path: list[Route] = []
        origin: Route | None = None
        origin_ecmp: tuple[Route, ...] = ()
        for _ in range(max_depth):
            matching = [(network, route) for network, route in self._networks
                        if network.version == target.version and target in network
                        and (virtual_router is None or route.virtual_router == virtual_router)]
            if not matching:
                return RouteDecision(str(original_ip), origin, origin_ecmp, tuple(path),
                                     "unresolved_next_hop" if path else "no_matching_route")
            most_specific = max(network.prefixlen for network, _ in matching)
            matches = [route for network, route in matching if network.prefixlen == most_specific]
            lowest_metric = min(r.metric for r in matches)
            equal_cost = tuple(sorted((r for r in matches if r.metric == lowest_metric),
                                      key=lambda r: (r.prefix, r.interface or "", r.next_hop or "")))
            chosen = equal_cost[0]
            if origin is None:
                origin = chosen
                origin_ecmp = equal_cost
            ident = (chosen.prefix, chosen.next_hop, chosen.interface)
            if ident in visited:
                return RouteDecision(str(original_ip), origin, origin_ecmp, tuple(path),
                                     "recursive_route_loop")
            visited.add(ident)
            path.append(chosen)
            if chosen.discard:
                return RouteDecision(str(original_ip), origin, origin_ecmp, tuple(path), "discard_route")
            if not resolve_next_hops or not chosen.next_hop or chosen.interface:
                return RouteDecision(str(original_ip), origin, origin_ecmp, tuple(path), "selected")
            target = ipaddress.ip_address(chosen.next_hop)
        return RouteDecision(str(original_ip), origin, origin_ecmp, tuple(path), "max_recursion_depth")

    @classmethod
    def from_panos_payload(cls, payload: Any) -> "SyntheticRouteTable":
        """Best-effort extraction; normalized explicit snapshots are preferred.

        Unrecognized PAN-OS formats are skipped, not speculatively inferred.
        """
        routes: list[Route] = []
        def walk(node: Any) -> None:
            if isinstance(node, list):
                for child in node:
                    walk(child)
            elif isinstance(node, dict):
                if any(k in node for k in ("prefix", "destination", "dest", "network")):
                    try:
                        routes.append(Route.from_mapping(node))
                    except (ValueError, TypeError):
                        pass
                for child in node.values():
                    if isinstance(child, (dict, list)):
                        walk(child)
        walk(payload)
        return cls(routes)


class RoutingMixin:
    def synthetic_route(self, destination: str, *,
                        routes: Iterable[Route | Mapping[str, Any]] | None = None,
                        virtual_router: str | None = None,
                        resolve_next_hops: bool = False) -> RouteDecision:
        """Simulate lookup. Explicit `routes` ensure reproducibility.

        With no explicit routes, best-effort extraction from the live FIB may
        produce an empty snapshot if the PAN-OS XML structure is unrecognized.
        """
        if routes is None:
            snapshot = self.get_operational_routing_table()
            routes = SyntheticRouteTable.from_panos_payload(
                snapshot.get("fib", {}).get("response", {})).routes
        return SyntheticRouteTable(routes).lookup(
            destination, virtual_router=virtual_router,
            resolve_next_hops=resolve_next_hops,
        )
