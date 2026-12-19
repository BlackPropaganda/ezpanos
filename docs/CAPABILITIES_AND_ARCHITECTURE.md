# EzPanOS capabilities and architecture

EzPanOS provides a Python-first operational interface to PAN-OS firewalls and Panorama. It favors familiar CLI commands, normalized response data, and small automation scripts over requiring an application to recreate the entire PAN-OS configuration object hierarchy.

## In the public EzPanOS library

- **Operational command execution:** `EzPanOS.execute()` accepts CLI-style commands and explicit XML commands, as well as configuration actions and XPath parameters, and normalizes XML API responses into Python data.
- **Command-tree-informed XML translation:** the operational parser reads a PAN-OS 11.0 command hierarchy and uses root handlers, value-key inference and ambiguity fallbacks. Not every PAN-OS version or command form is guaranteed.
- **Panorama estate discovery:** `Estate` supports multiple endpoints and profiles. It can discover Panorama-managed firewalls and attach controller, serial, device-group, template and template-stack metadata to device records.
- **Configuration and operational data:** get/export configuration, retrieve interfaces, zones, DHCP data, static-route relationships, route/RIB/FIB responses, logs, URL categories, address and service objects.
- **Rule and object support:** create security rules, specify App-ID and service selectors, attach tags/logging settings, place a rule before/after another rule, delete rules, and monitor commit jobs. Resolve nested address/service groups into values and port hints, with unresolved selectors reported.
- **Asynchronous workflows:** retrieve log job results and extract/poll command and commit job IDs. `Estate.execute_all()` sends a command to each configured device sequentially.

These are software capabilities, **not** a claim of production qualification. Before deployment, address transport security, typed errors, tests and exception-safe file handling described in the internal audit.

## Routing and agent boundary

Public EzPanOS includes **route and zone inspection primitives**, but not a complete end-to-end synthetic route verifier. In particular, the current static route-to-zone helper is not a longest-prefix FIB resolver. It should not be used as an authoritative policy-path oracle.

The separately described **Aegis Policy Engine** explores the next layer: a deterministic, configuration-and-state-based engine for synthetic route traversal and policy-path analysis, exposed to automation and LLM tools through a narrow MCP interface. The intended separation is:

1. The operator or agent specifies source, destination, application/service and requested operation.
2. Deterministic code resolves interfaces, selected routes, next hops, policy scope, nested objects and matching rules against observed state; incomplete data yields an explicit unknown/incomplete result.
3. The MCP tool returns a structured, traceable result for the LLM to explain; the LLM does not infer routes or invent policy decisions.
4. A proposed write is previewed and requires explicit operator authorization. Committing remains a separate operation.

**Distribution boundary:** `ezpanos.mcp`, `ezpanos-mcp`, `trace_end_to_end_route`, and Aegis-specific policy analysis are *not included in this public repository revision*. They must not be represented as callable public library functions until separately published and verified.

## A practical difference

An SDK answers **how to operate the PAN-OS API**. A network reasoning layer additionally answers **what the observed configuration and forwarding state imply for this particular flow, and why**. That is the Aegis architectural thesis—not a claim that existing network verification tools lack deterministic analysis.

For context, Palo Alto's own SDK and `pan-python` already offer overlapping operational and CLI/XML functionality. Network verification systems such as Batfish already reason deterministically about network behavior. The potential differentiation here is a **focused PAN-OS operator experience integrated with bounded network reasoning**, measured in correctness and user code required for equivalent workflows.

## Documentation and qualification

Use synthetic, sanitized, reproducible fixtures and test devices before claiming complete multi-hop policy reachability, upgrade-orchestration parity or agent write safety. Routing results must expose data provenance, routing-table selection, unresolved dependencies and explicit limits such as NAT, PBF, App-ID, policy inheritance and state freshness.