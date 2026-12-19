# EzPanOS

**Python-first PAN-OS operational automation, with explainable route and policy analysis.**

EzPanOS reduces the work needed to interact with Palo Alto Networks firewalls and
Panorama: express operational commands using familiar PAN-OS syntax, receive
structured responses, inspect an estate, and build safe change plans.

It complements — rather than replaces — Palo Alto Networks' official SDK.

## Features

- **Command-tree-informed CLI to XML:** translation for supported PAN-OS
  operational commands, with structured XML-to-dictionary output.
- **Panorama and estate discovery:** enumerate managed devices, maintain
  device/controller relationships, device groups, templates and template stacks.
- **Network understanding:** inspect interfaces, zones, static routes, RIB/FIB,
  rulebases, URL categories, logs, applications, addresses, services and groups.
- **Recursive policy-object expansion:** resolve nested address and service
  references, show unresolved objects and retain application-port metadata.
- **Rule management:** explicit scope for firewall and Panorama pre/post rules,
  plan and preview changes, clone/modify/move/delete rules, and deliberately
  stage candidate changes without automatically committing.
- **Synthetic route and policy helpers:** longest-prefix selection, metrics,
  virtual routers, ECMP candidates and conservative first-match rule analysis.
  Missing or unsupported data is reported as unknown — **not** as proof that a
  packet is permitted through a live firewall.
- **Operations:** job extraction/polling, configuration export, bounded
  multi-device concurrency and explicit HTTPS timeouts.

## Install

Requires Python 3.10 or later.

```bash
pip install ezpanos
```

For development from this branch:

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
```

## Basic usage

```python
from ezpanos import EzPanOS

fw = EzPanOS(
    endpoint="fw.example.com",
    username="admin",
    verify_tls="/path/to/management-ca.pem",
)
result = fw.execute("show system info")
print(result)
```

The certificate is verified by default. When using a private management CA,
pass its CA bundle path. Disabling certificate verification requires the
explicit insecure `verify_tls=False` override. Credentials and API keys are
not placed in URL query strings.

## Rule change planning

```python
from ezpanos import EzPanOS, SecurityRule, RuleScope

fw = EzPanOS("fw.example.com", api_key="...", connect_on_init=False)
scope = RuleScope.firewall("vsys1")
plan = fw.rules.plan_create(SecurityRule(
    name="allow-web",
    from_zones=("trust",), to_zones=("untrust",),
    applications=("web-browsing",),
    action="allow",
), scope=scope)
print(plan.preview())               # No change to the firewall
fw.rules.apply(plan, confirm=True)  # Stages candidate only; does not commit
# Review the candidate diff and obtain operator approval before fw.commit().
```

Use `RuleScope.panorama("Production", tier="pre")` or `tier="post"`
to target Panorama-specific policy tiers.

## Deterministic synthetic routing

```python
from ezpanos import Route, SyntheticRouteTable

routes = [
    Route("0.0.0.0/0", interface="ethernet1/1"),
    Route("10.0.0.0/8", interface="ethernet1/2"),
]
decision = SyntheticRouteTable(routes).lookup("10.24.0.7")
print(decision.as_dict())
```

Synthetic analysis is **offline, bounded, and deliberately conservative**.
It does not fully model PAN-OS NAT, PBF, App-ID, session tables, live
reachability or every dataplane behavior. Real firewall results can differ.

## Agent / MCP boundary

The output of deterministic routing or rule evaluation can be exposed to an
MCP server, letting an LLM request evidence instead of guessing about
network decisions. **This repository does not currently ship a verified
Aegis MCP server or full multi-hop packet-traversal engine.** Do not equate
these offline helpers with authoritative live path validation.

See [modernization notes](docs/MODERNIZATION.md) for API details, caveats and
migration changes.

## License

MIT — see [LICENSE](LICENSE). The license change applies to this release of
the code; existing third-party licenses and earlier distributions are not
silently rewritten.
