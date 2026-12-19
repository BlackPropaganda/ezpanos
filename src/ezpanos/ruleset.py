"""Explicit, reviewable rule plans and conservative offline policy simulation.

Read/list and plan are side-effect free. apply() requires confirm=True and
never commits a PAN-OS candidate configuration. The caller must commit
separately after reviewing the device's candidate diff.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping
import ipaddress
import xml.etree.ElementTree as ET


_ALLOWED_ACTIONS = {"allow", "deny", "drop", "reset-client", "reset-server", "reset-both"}
_FIELDS = {"from_zones": "from", "to_zones": "to", "sources": "source",
           "destinations": "destination", "applications": "application",
           "services": "service", "tags": "tag"}
_SCALARS = {"action", "description", "disabled", "log_start", "log_end"}


def _xpath_quote(value: str) -> str:
    if not value:
        raise ValueError("XPath name must not be empty")
    if "'" not in value:
        return "'" + value + "'"
    if '"' not in value:
        return '"' + value + '"'
    return "concat(" + ', "\'", '.join("'" + part + "'" for part in value.split("'")) + ")"


def _member_values(value: Iterable[str]) -> tuple[str, ...]:
    if isinstance(value, str):
        raise TypeError("Expected a sequence of names, not a string")
    items = tuple(str(x).strip() for x in value)
    if not items or any(not x for x in items):
        raise ValueError("Member list must contain non-empty names")
    return items


@dataclass(frozen=True)
class SecurityRule:
    name: str
    from_zones: tuple[str, ...] = ("any",)
    to_zones: tuple[str, ...] = ("any",)
    sources: tuple[str, ...] = ("any",)
    destinations: tuple[str, ...] = ("any",)
    applications: tuple[str, ...] = ("any",)
    services: tuple[str, ...] = ("application-default",)
    action: str = "deny"
    description: str = ""
    disabled: bool = False
    tags: tuple[str, ...] = ()
    log_start: bool = False
    log_end: bool = True

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("Security rule name is required")
        for flag in ("disabled", "log_start", "log_end"):
            if not isinstance(getattr(self, flag), bool):
                raise TypeError(f"{flag} must be bool")
        if self.action not in _ALLOWED_ACTIONS:
            raise ValueError(f"Invalid security rule action: {self.action}")
        for k in ("from_zones", "to_zones", "sources", "destinations", "applications", "services"):
            _member_values(getattr(self, k))

    def to_element(self) -> ET.Element:
        root = ET.Element("entry", {"name": self.name})
        for field, tag in _FIELDS.items():
            vals = getattr(self, field)
            if field == "tags" and not vals:
                continue
            parent = ET.SubElement(root, tag)
            for val in vals:
                ET.SubElement(parent, "member").text = val
        for field, tag in (("action", "action"), ("description", "description"),
                           ("disabled", "disabled"), ("log_start", "log-start"),
                           ("log_end", "log-end")):
            value = getattr(self, field)
            ET.SubElement(root, tag).text = ("yes" if value else "no") if isinstance(value, bool) else str(value)
        return root

    @classmethod
    def from_entry(cls, entry: Mapping[str, Any]) -> "SecurityRule":
        def members(field: str, default: tuple[str, ...]) -> tuple[str, ...]:
            block = entry.get(_FIELDS[field], {})
            if not isinstance(block, dict):
                return default
            values = block.get("member", default)
            if isinstance(values, str):
                return (values,)
            if isinstance(values, list):
                return tuple(str(x) for x in values)
            return default
        def enabled_flag(tag: str, default: str = "no") -> bool:
            return str(entry.get(tag, default)).lower() in {"yes", "true", "1"}
        return cls(str(entry.get("name", "")),
                   members("from_zones", ("any",)), members("to_zones", ("any",)),
                   members("sources", ("any",)), members("destinations", ("any",)),
                   members("applications", ("any",)), members("services", ("application-default",)),
                   str(entry.get("action", "deny")), str(entry.get("description", "")),
                   enabled_flag("disabled"), members("tags", ()), enabled_flag("log-start"),
                   enabled_flag("log-end", "yes"))


@dataclass(frozen=True)
class RuleChange:
    action: str
    xpath: str
    element: str | None = None
    extra: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class RulePlan:
    description: str
    changes: tuple[RuleChange, ...]

    def preview(self) -> dict[str, Any]:
        from dataclasses import asdict
        return {"description": self.description, "requires_confirmation": True,
                "commits": False, "changes": [asdict(c) for c in self.changes]}


@dataclass(frozen=True)
class RuleScope:
    """Explicit policy location. No implicit Panorama writes."""
    kind: str = "firewall"
    vsys: str = "vsys1"
    device_group: str | None = None
    tier: str = "local"

    def __post_init__(self) -> None:
        if self.kind not in {"firewall", "panorama"}:
            raise ValueError("kind must be firewall or panorama")
        if self.kind == "firewall" and (not self.vsys or self.device_group or self.tier != "local"):
            raise ValueError("Firewall scopes require a vsys and local rulebase")
        if self.kind == "panorama" and self.tier not in {"pre", "post"}:
            raise ValueError("Panorama scopes require pre or post rulebase")

    @classmethod
    def firewall(cls, vsys: str = "vsys1") -> "RuleScope":
        return cls("firewall", vsys=vsys)

    @classmethod
    def panorama(cls, device_group: str | None = None, *, tier: str = "pre") -> "RuleScope":
        return cls("panorama", device_group=device_group, tier=tier)

    def rules_xpath(self) -> str:
        if self.kind == "firewall":
            return ("/config/devices/entry/vsys/entry[@name=" + _xpath_quote(self.vsys)
                    + "]/rulebase/security/rules")
        prefix = "/config/shared" if self.device_group is None else (
            "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name="
            + _xpath_quote(self.device_group) + "]")
        return f"{prefix}/{self.tier}-rulebase/security/rules"

    def rule_xpath(self, name: str) -> str:
        return self.rules_xpath() + f"/entry[@name={_xpath_quote(name)}]"


def _scope(scope: RuleScope | None, vsys: str) -> RuleScope:
    if scope is not None and not isinstance(scope, RuleScope):
        raise TypeError("scope must be a RuleScope")
    return scope if scope is not None else RuleScope.firewall(vsys)


def _rules_xpath(vsys: str, rulebase: str = "local") -> str:
    if rulebase != "local":
        raise ValueError("Use RuleScope.panorama for Panorama pre/post rulebases")
    return RuleScope.firewall(vsys).rules_xpath()


def _rule_xpath(vsys: str, name: str) -> str:
    return RuleScope.firewall(vsys).rule_xpath(name)


def _field_element(field: str, value: Any) -> str:
    if field in _FIELDS:
        items = _member_values(value)
        node = ET.Element(_FIELDS[field])
        for item in items:
            ET.SubElement(node, "member").text = item
        return ET.tostring(node, encoding="unicode")
    if field not in _SCALARS:
        raise ValueError(f"Unsupported rule field: {field}")
    tag = field.replace("_", "-")
    if field == "action" and value not in _ALLOWED_ACTIONS:
        raise ValueError(f"Invalid rule action: {value}")
    if field in {"disabled", "log_start", "log_end"}:
        if not isinstance(value, bool):
            raise TypeError(f"{field} must be bool")
        value = "yes" if value else "no"
    node = ET.Element(tag)
    node.text = str(value)
    return ET.tostring(node, encoding="unicode")


class RuleManager:
    """Explicit read / plan / apply interface; does not auto-commit."""

    def __init__(self, client: Any):
        self.client = client

    def list(self, *, vsys: str = "vsys1", scope: RuleScope | None = None) -> list[SecurityRule]:
        resolved = _scope(scope, vsys)
        response = self.client.execute(api_type="config", api_action="get",
                                       api_xpath=resolved.rules_xpath())
        if not isinstance(response, dict):
            raise TypeError("Unexpected PAN-OS rule-list response")
        result = response.get("response", {}).get("result", {})
        if not isinstance(result, dict):
            return []
        node = result.get("rules", result)
        entries = node.get("entry") if isinstance(node, dict) else None
        if not entries:
            return []
        if isinstance(entries, dict):
            entries = [entries]
        if not isinstance(entries, list):
            raise TypeError("Unexpected PAN-OS rule entries")
        return [SecurityRule.from_entry(e) for e in entries if isinstance(e, dict)]

    def plan_create(self, rule: SecurityRule, *, vsys: str = "vsys1",
                    scope: RuleScope | None = None) -> RulePlan:
        if not isinstance(rule, SecurityRule):
            raise TypeError("rule must be a SecurityRule")
        resolved = _scope(scope, vsys)
        xml = ET.tostring(rule.to_element(), encoding="unicode")
        return RulePlan(f"Create rule {rule.name}",
                        (RuleChange("set", resolved.rules_xpath(), xml),))

    def plan_delete(self, name: str, *, vsys: str = "vsys1",
                    scope: RuleScope | None = None) -> RulePlan:
        resolved = _scope(scope, vsys)
        return RulePlan(f"Delete rule {name}",
                        (RuleChange("delete", resolved.rule_xpath(name)),))

    def plan_update(self, name: str, *, vsys: str = "vsys1",
                    scope: RuleScope | None = None, **fields: Any) -> RulePlan:
        if not fields:
            raise ValueError("No rule fields supplied")
        resolved = _scope(scope, vsys)
        changes = []
        for key, value in fields.items():
            node = _field_element(key, value)
            # edit replaces the individual field instead of appending
            # members to a previous list via set.
            tag = _FIELDS.get(key, key.replace("_", "-"))
            changes.append(RuleChange("edit", resolved.rule_xpath(name) + "/" + tag, node))
        return RulePlan(f"Update rule {name}", tuple(changes))

    def plan_move(self, name: str, *, where: str, anchor: str | None = None,
                  vsys: str = "vsys1", scope: RuleScope | None = None) -> RulePlan:
        if where not in {"top", "bottom", "before", "after"}:
            raise ValueError("where must be top, bottom, before, or after")
        if where in {"before", "after"} and not anchor:
            raise ValueError("anchor is required for before/after")
        if where in {"top", "bottom"} and anchor:
            raise ValueError("anchor is only valid for before/after")
        extra = {"where": where}
        if anchor:
            extra["dst"] = anchor
        return RulePlan(f"Move rule {name} {where} {anchor or ''}".strip(),
                        (RuleChange("move", _scope(scope, vsys).rule_xpath(name), extra=extra),))

    def plan_disable(self, name: str, *, disabled: bool = True,
                     scope: RuleScope | None = None, vsys: str = "vsys1") -> RulePlan:
        return self.plan_update(name, vsys=vsys, scope=scope, disabled=disabled)

    def plan_clone(self, name: str, new_name: str, *, vsys: str = "vsys1",
                   scope: RuleScope | None = None) -> RulePlan:
        # Preserve correctness: this normalized model covers only a subset of
        # PAN-OS rule fields. Refuse to clone an entry with extra conditions,
        # rather than silently dropping security-relevant semantics.
        response = self.client.execute(api_type="config", api_action="get",
                                       api_xpath=_scope(scope, vsys).rules_xpath())
        node = response.get("response", {}).get("result", {})
        node = node.get("rules", node) if isinstance(node, dict) else {}
        raw = node.get("entry", []) if isinstance(node, dict) else []
        raw = [raw] if isinstance(raw, dict) else raw
        candidates = [entry for entry in raw if isinstance(entry, dict) and entry.get("name") == name]
        if len(candidates) != 1:
            raise LookupError(f"Expected exactly one rule named {name}")
        supported = {"name", "from", "to", "source", "destination", "application",
                     "service", "tag", "action", "description", "disabled", "log-start", "log-end"}
        unsupported = set(candidates[0]) - supported
        if unsupported:
            raise NotImplementedError(f"Cannot safely clone unmodeled rule fields: {sorted(unsupported)}")
        if "action" not in candidates[0]:
            raise ValueError("Cannot safely clone rule without explicit action")
        return self.plan_create(replace(SecurityRule.from_entry(candidates[0]), name=new_name),
                                vsys=vsys, scope=scope)

    def plan_members(self, name: str, field: str, *, add: Iterable[str] = (),
                     remove: Iterable[str] = (), vsys: str = "vsys1",
                     scope: RuleScope | None = None) -> RulePlan:
        if field not in _FIELDS:
            raise ValueError(f"Not a member-list field: {field}")
        if isinstance(add, str) or isinstance(remove, str):
            raise TypeError("add and remove must be sequences, not strings")
        candidates = [rule for rule in self.list(vsys=vsys, scope=scope) if rule.name == name]
        if len(candidates) != 1:
            raise LookupError(f"Expected exactly one rule named {name}")
        existing = list(getattr(candidates[0], field))
        for item in add:
            if not item or not str(item).strip():
                raise ValueError("Member names must not be blank")
            if item not in existing:
                existing.append(item)
        removed = set(remove)
        existing = [item for item in existing if item not in removed]
        return self.plan_update(name, vsys=vsys, scope=scope, **{field: existing})

    def apply(self, plan: RulePlan, *, confirm: bool = False) -> list[dict[str, Any]]:
        if not isinstance(plan, RulePlan) or not plan.changes:
            raise ValueError("A nonempty RulePlan is required")
        if not confirm:
            raise PermissionError("Dry-run by default; pass confirm=True to stage candidate changes")
        results = []
        for change in plan.changes:
            result = self.client.execute(api_type="config", api_action=change.action,
                                         api_xpath=change.xpath, api_element=change.element,
                                         api_params=dict(change.extra))
            status = result.get("response", {}).get("status") if isinstance(result, dict) else None
            if status != "success":
                raise RuntimeError(f"PAN-OS did not confirm staged change {change.action}: {status}")
            results.append(result)
        return results


def _field_matches(items: tuple[str, ...], value: str | None, *, address: bool = False) -> bool | None:
    if "any" in items:
        return True
    if value is None:
        return None
    if address:
        ip = ipaddress.ip_address(value)
        unresolved = False
        for item in items:
            try:
                if ip in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                unresolved = True  # named address/group, dynamic object or FQDN
        return None if unresolved else False
    return value in items


def simulate_rules(rules: Iterable[SecurityRule], *, source_ip: str, destination_ip: str,
                   from_zone: str | None, to_zone: str | None,
                   application: str | None = None, service: str | None = None) -> dict[str, Any]:
    """Conservative first-match dry-run. Unknown objects or app-default => unknown.

    No NAT, dynamic address groups, App-ID, URL categories, users, schedules,
    HIP profiles, policy inheritance, or inter-zone implicit defaults are modeled.
    """
    ipaddress.ip_address(source_ip)
    ipaddress.ip_address(destination_ip)
    for rule in rules:
        if rule.disabled:
            continue
        checks = (
            _field_matches(rule.from_zones, from_zone),
            _field_matches(rule.to_zones, to_zone),
            _field_matches(rule.sources, source_ip, address=True),
            _field_matches(rule.destinations, destination_ip, address=True),
            _field_matches(rule.applications, application),
            None if "application-default" in rule.services else _field_matches(rule.services, service),
        )
        if False in checks:
            continue
        if None in checks:
            return {"outcome": "unknown", "rule": rule.name,
                    "reason": "unresolved_object_or_unmodeled_match_field"}
        return {"outcome": rule.action, "rule": rule.name, "reason": "first_matching_rule"}
    return {"outcome": "unknown", "rule": None,
            "reason": "no_explicit_match; implicit PAN-OS rule handling not modeled"}


class RuleManagementMixin:
    @property
    def rules(self) -> RuleManager:
        return RuleManager(self)
