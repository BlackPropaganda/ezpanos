# EzPanOS modernization — preview implementation

This branch-ready upgrade hardens the existing EzPanOS code and adds offline
synthetic routing plus a safer rule-management interface. **It is a proposed
breaking release, not yet production qualified.** Nothing automatically
commits a PAN-OS candidate configuration. The repository is now released under the MIT license, subject to copyright ownership and third-party notices.

## Design priorities

1. Keep authentication credentials out of URLs. Generate API keys with POST
   form fields and send subsequent keys through `X-PAN-KEY` headers.
2. Verify TLS certificates by default. Trust your management CA explicitly:
   `verify_tls="/path/to/management-ca.pem"`. `verify_tls=False` is available
   only as an explicit, insecure compatibility override, never as default.
3. Never silently suppress errors. `execute`, log queries, exports, and batch
   operations raise typed exceptions. No automatic replay of configuration
   writes, commits, or other potentially non-idempotent operations.
4. Preserve the existing `EzPanOS` entrypoint. New rules and routing features
   extend it rather than requiring consumers to rewrite their projects.
5. Default newly constructed rules to `deny` unless callers explicitly specify
   `action="allow"`.
6. Separate **read**, **plan**, **preview**, **apply to candidate config**, and
   **commit**. Explicit apply is required. Existing direct-write APIs remain
   for compatibility and must be used deliberately.
7. Keep synthetic routing and policy checks deterministic and offline.
   Unknown information produces `unknown`, not an invented accept decision.

## Initialization and transport

```python
from ezpanos import EzPanOS, PanosError

fw = EzPanOS(
    "fw.example.com", api_key="<API_KEY>",
    verify_tls="/etc/ssl/my-management-ca.pem",  # True works for public PKI
    connect_on_init=False,
)
try:
    print(fw.execute("show system info"))
except PanosError as exc:
    # A typed exception rather than an uninspectable `None` result.
    raise RuntimeError("PAN-OS request failed") from exc
```

Authentication against a self-signed management certificate requires either
an explicit CA bundle or the deliberate `verify_tls=False` override. This is
an expected migration change, not a regression.

`EzPanOS.request_api_key(endpoint, username, password, verify_tls=True)` now
sends credentials as HTTPS POST data. The core `execute()` sends XML as a form
parameter and returns an XML-as-dict representation. It no longer suppresses
transport exceptions. `get_logs`, `get_configuration`, and `batch_execute`
use the same transport. `export_configuration()` maintains JSON output,
using exclusive creation so existing export files are not overwritten.

## Rulesets: read / plan / review / stage / commit

```python
from ezpanos import EzPanOS, SecurityRule, RuleScope

fw = EzPanOS("fw.example.com", api_key="<API_KEY>", verify_tls=True,
             connect_on_init=False)

# Firewall-local rulebase or explicitly selected Panorama policy tier.
local = RuleScope.firewall(vsys="vsys1")
pre = RuleScope.panorama("Production", tier="pre")
post = RuleScope.panorama("Production", tier="post")
shared_pre = RuleScope.panorama(tier="pre")

existing = fw.rules.list(scope=pre)
plan = fw.rules.plan_create(
    SecurityRule(
        name="web-egress", from_zones=("trust",), to_zones=("untrust",),
        sources=("10.0.0.0/8",), destinations=("any",),
        applications=("web-browsing",), services=("application-default",),
        action="allow", description="Approved web egress",
    ), scope=pre,
)
print(plan.preview())          # No device mutation
fw.rules.apply(plan)            # Raises PermissionError, always dry-run by default
# Stage the intended changes ONLY after out-of-band review:
fw.rules.apply(plan, confirm=True)  # Candidate configuration; no commit
# Review the device's candidate configuration against running, then call
# fw.commit(wait_for_job=True) separately after explicit operator approval.
```

Other operations:

```python
fw.rules.plan_update("web-egress", scope=pre, action="deny", log_end=True)
fw.rules.plan_members("web-egress", "from_zones", add=["dmz"], scope=pre)
fw.rules.plan_disable("web-egress", scope=pre)
fw.rules.plan_move("web-egress", where="before", anchor="other-rule", scope=pre)
fw.rules.plan_clone("web-egress", "web-egress-copy", scope=pre)
fw.rules.plan_delete("web-egress", scope=pre)
```

The clone planner refuses rules containing unmodeled security conditions,
instead of silently dropping important fields. The update planner replaces
individual rule fields (`edit`), rather than
appending members with `set`. Rule updates are not transactions: partial
candidate changes may remain if a later operation fails. `apply()` stops on
the first unconfirmed response and does not auto-rollback. Use backups,
configuration locks, and candidate diffs in operational workflows.

**Security limitations:** The offline `simulate_rules` helper understands
explicit network CIDRs, literal zones, and string application/service names,
but does not resolve address groups, dynamic address objects, user identities,
App-ID policy-dependent defaults, NAT, URL categories, or rule inheritance.
It reports `unknown` whenever such elements could affect the first match.

## Bounded estate execution

```python
from ezpanos import Estate

estate = Estate(config="config.json", profile="production")
results = estate.execute_all_concurrent("show system info", max_workers=4)
for identity, entry in results.items():
    print(identity, entry["ok"], entry["error_type"])
```

Each device receives one operation; failures are isolated without retries.
The caller remains responsible for authorizing any command that modifies a
device. Repeated estate identifiers are rejected to avoid ambiguous results.

## Synthetic routing

```python
from ezpanos import Route, SyntheticRouteTable, simulate_flow, SecurityRule

snapshot = [
    Route("0.0.0.0/0", next_hop="192.0.2.1", interface="ethernet1/1",
          metric=10, virtual_router="default"),
    Route("10.0.0.0/8", next_hop="192.0.2.254", interface="ethernet1/2",
          metric=5, virtual_router="default"),
]
lookup = SyntheticRouteTable(snapshot).lookup("10.3.4.5", virtual_router="default")
print(lookup.as_dict())  # Longest prefix first, then metric; ECMP reported

flow = simulate_flow(
    routes=snapshot, rules=[SecurityRule("web", services=("service-http",))],
    source_ip="192.0.2.33", destination_ip="10.3.4.5",
    from_zone="trust", to_zone="untrust", application="web-browsing",
    service="service-http", virtual_router="default",
)
print(flow.status, flow.route, flow.policy)
```

The `fw.synthetic_route(destination, routes=snapshot)` convenience method also
accepts explicit normalized route snapshots. If `routes` is omitted, it
attempts best-effort extraction of the current FIB from the device. **Verify
extracted route counts and attributes before treating those results as
meaningful.** Unknown PAN-OS response shapes may produce an empty snapshot.

Synthetic routing models longest-prefix match, explicit VR selection, metrics,
ECMP candidates, discard routes and optional recursive next-hop lookup. It
**does not** model NAT, PBF, ECMP hashing, connected-interface state, dynamic
RIB/FIB convergence, session state, platform-specific route resolution,
policy inheritance or actual dataplane reachability. The flow simulation
never reports a packet as definitively permitted by the live firewall.

## Compatibility notes and remaining work

- **Breaking change:** API requests raise exceptions instead of silently
  returning `None`/empty lists on transport failure.
- **Breaking change:** TLS verification defaults to enabled; supply a CA or
  explicitly opt out for private test environments.
- **Breaking change:** `request_api_key()` now raises if generation fails.
- Python package metadata and parser command-tree data are included in wheels.
- Overshadowed duplicate methods in `ezpanos.py` are removed; the final method
  definitions remain authoritative.
- `Estate.execute_all` remains **sequential** for backward compatibility.
  `Estate.execute_all_concurrent(command, max_workers=4)` adds bounded
  concurrency with per-device structured successes/errors (worker cap: 32).
  Run it against a lab estate before issuing simultaneous operational writes.
- Existing `create_security_rule` / `delete_security_rule` still write directly
  to the PAN-OS candidate config. Prefer the new `fw.rules` API when operator
  previews are required.
- Parser behavior is not yet validated across every PAN-OS release. Add
  synthetic parser fixtures and real device fixtures before stable release.
- Tests here are unit tests and fake transport integration tests, **not live
  PAN-OS compatibility or production security certification**.
- Add HA failover behavior, configuration locks, explicit candidate diff,
  snapshot capture/versioning, large-config streaming, constrained retries of
  idempotent reads, and more extensive logging/auditing in follow-up PRs.

## Local verification

```sh
python -m pip install -e '.[dev]'
python -m pytest -q
python -m build
```

CI runs Python 3.10–3.13; deployment requires testing against actual firewall
and Panorama instances with scoped service credentials and trusted TLS.

## Licensing

MIT licensed as of this modernization branch. Retain all applicable third-party notices.
No source from the separate Aegis MCP has been incorporated into this release.
