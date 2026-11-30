# Security product roadmap

Proposed 2026-11-30; implementation beyond the local minimum is not started here.
The intended product completes the existing sibling ecosystem: `../systemapi.io`
is the infrastructure/control plane, `../sash` is the scripting interface, and
this repository provides robust security services. Reporting and policy-authorized
automatic corrective action are central product goals.
Baseline and evidence: [minimum-scope verification](minimum-scope.md).
Detailed agent/backend contract considerations: [integration handoff](CLAUDE-HANDOFF.md).

## Product direction

Build a Linux fleet security product around four operator tasks: identify exposed
or misconfigured hosts, investigate trustworthy evidence, prioritize changes,
and execute narrowly authorized fixes with recorded outcomes. The initial user
is a SystemAPI fleet operator. Keep the independently usable secsvc CLI and Unix
API for local operation and outages.

The first release should answer: Which machines need attention? Which checks
actually ran? What changed? How fresh is the evidence? Who authorized a change?
Zero findings must never imply safety when coverage is missing.

## Architecture and ownership

```mermaid
flowchart LR
    S[secsvc: checks, findings, local audit] -->|Unix API and scoped grants| A[SystemAPI agent: collector and bounded spool]
    A -->|Enrolled outbound transport| B[SystemAPI backend: tenant isolation, evidence and policy]
    B --> D[Fleet dashboard and investigation]
    B -->|Scoped command grant| A
    A -->|Authorized configuration or response| S
    S --> N[ntfy: minimal urgent notification]
```

* This repository owns local detectors, coverage semantics, evidence export,
  security policy application, and host action receipts.
* `systemapi.io` owns grant issuance, enrolled machine identity, collection,
  durable central ingestion, tenant authorization, user workflows and dashboards.
* sash/adssh are optional operator interfaces; SAH transport and supervisor
  components keep their existing responsibilities. No second fleet agent or
  public secsvc TCP listener is proposed.
* Treat host observations as untrusted input. A compromised root can forge new
  host observations and use the local anchor key. Remote retention preserves
  previously observed evidence; it is not proof of an uncompromised host.

## Detection-to-correction protocol

Reuse SystemAPI's existing signed command/lease delivery and outbound agent
connection. Inspect that implementation before defining an extension; do not
create a parallel command channel or assume its current grant format authorizes
secsvc. A SystemAPI command lease and a `secsvc/2` socket grant remain distinct.

1. secsvc emits a finding with evidence reference, occurrence identity, observed
   time, coverage state and configuration revision. The agent uploads it under
   its enrolled identity.
2. SystemAPI evaluates a versioned response rule scoped to tenant, host/group,
   detector and action. Rules have disabled, propose-only, approval-required and
   automatic modes. Automatic mode is an operator's prior authorization of that
   bounded rule; it does not require a fresh click for every matching detection.
3. The control-plane authority signs an action request binding the enrolled target,
   action type, exact parameters, evidence/occurrence reference, policy revision,
   issuance/expiry, unique action ID, nonce/lease and execution limits. Reuse the
   existing signature domain/canonicalization contract where applicable; define a
   versioned extension if the existing envelope cannot bind these fields.
4. The agent verifies signature, target, expiry, action entitlement, local action
   allowlist, policy constraints and persisted replay state before execution.
   Persist acceptance before side effects. Repeated delivery of an action ID
   returns its receipt/status rather than executing again. After an ambiguous
   crash, reconcile actual state before retrying; do not claim exactly-once effects.
5. Route OS corrections through typed agent executors or tightly constrained sash
   operations. Route secsvc configuration through its Unix API with a separately
   issued scoped `secsvc/2` grant. Grant-signing secrets stay out of secsvc, sash
   scripts, dashboard clients and the collecting agent.
6. Record accepted/running/succeeded/failed/expired/indeterminate results with the
   action ID and evidence references. Retain receipts during disconnection. Trigger
   an authorized follow-up observation and report separately whether execution
   succeeded and whether the finding actually resolved.

Start with one explicit, reversible action such as restoring an approved mode on
an allowlisted regular file. Bind the expected current file identity/mode and target
mode; refuse symlinks, changed targets and stale evidence. Capture rollback state
and test it. General script execution, service termination and network isolation
need separate action-specific designs before automatic enablement.

Each automatic rule needs cooldown, maximum attempts, per-host and fleet rate
limits, a circuit breaker and an operator disable control. Prevent a failed action
or its own side effects from generating an endless response loop. A central disable
stops new issuance; already-issued requests remain bounded by expiry and local
limits unless an explicit revocation protocol is implemented. Offline detection
continues, but new centrally authorized actions wait for connectivity; offline
autonomous response is a separate future policy model.

Prototype this flow on one disposable host alongside milestone 1 after the report
and command contracts are defined. Broader automatic rollout is gated by milestone
4 and the operational checks in milestone 5.

## Milestones and acceptance gates

Implement in order. Work in other repositories requires inspecting their current
contracts before changes; this document does not create remote endpoints.

### 1. Fleet visibility and independent audit evidence

Owners: secsvc contract documentation; SystemAPI agent, backend and frontend.

Deliver bounded snapshot collection of `/v1/report` and `/v1/status`, short-lived
read-grant provisioning, durable retry with jitter, idempotent ingestion, and
fleet/machine views. Store tenant and machine identity from enrollment, never
from the report's host label. Track upload order independently of host clocks.
Expose scan time, receipt time, enabled checks, coverage failures, retained
findings and configuration mismatch separately.

Collect signed audit heads using an enrollment-pinned key, store accepted heads
independently of the host, and post witnesses using a separate witness grant.
Alert on sequence regression, conflicting hashes, and unexpected key changes.
Do not silently re-pin a replacement key. Define credential rotation/recovery
and offline behavior before rollout.

Acceptance:

* A real Linux host reports through its enrolled agent into the correct tenant's
  dashboard; another tenant cannot ingest, query, or mutate that host's records.
* Duplicate and reordered uploads cannot regress current state; restart preserves
  queued uploads; queue overflow is bounded and visible.
* Expired/wrong-host grants, daemon outage, stale scans, disabled/failed checks,
  bad signatures, key changes and witness refusals have integration coverage.
* Operator can trace a redacted ntfy page reference to a finding and its evidence.

### 2. Durable event history and investigation

Owners: secsvc event store/export; agent spool; backend event store and UI.
Depends on milestone 1.

Define a versioned cursor protocol with stream epoch, monotonic sequence, bounded
pages, acknowledgements, retention and explicit gap/resync responses. Define crash
ordering between findings, audit and export so an acknowledged event cannot vanish
silently. Do not promote the capped findings log or newest-segment audit tail into
a reliable queue. Separate stable finding identity from each recurrence and from
individual event identity. Track opened, updated, resolved, withdrawn, and retained
states with coverage evidence.

Add machine timelines, filtering, evidence downloads, acknowledgement/assignment,
and expiring suppressions with owner, reason and audit trail. Suppression changes
notification/triage behavior; raw evidence remains available under retention policy.

Acceptance: an issue that opens and closes between polls survives collection;
restart and retry do not duplicate occurrences; disk pressure and retention yield
explicit gaps; disabling a detector never appears as successful remediation.

### 3. Broader and more accurate Linux detection

Owner: secsvc detectors and policy schemas. Depends on milestone 1; use milestone
2 for historical evidence. Ship each detector separately with bounded reads,
coverage reasons, fixtures, native validation and performance measurements.

Priority order:

1. Effective SSH configuration, service/persistence inventory, firewall exposure,
   IPv6/per-interface settings, and improved auth log rotation/journal support.
2. Package inventory and vendor advisory matching, with distro version semantics,
   source provenance, refresh time and explicit unsupported/EOL handling. Do not
   infer vulnerabilities from package names or upstream versions alone.
3. Runtime process/network correlation and optional kernel event collection after
   proving its privileges, kernel compatibility, overhead and event-loss behavior.

Acceptance: supported distro/architecture/version matrix is explicit; unreadable,
unsupported or partial observations cannot produce a clean result; adversarial
fixtures cover parsing and oversized inputs. Native host checks cover all six
profiles before claiming full six-profile support. Measure false positives on
pilot workloads and establish per-rule tuning criteria before enabling by default.

### 4. Versioned fleet policy and controlled response

Owners: secsvc validation/action execution; SystemAPI policy and command workflows.
Depends on milestones 1–3 for trustworthy state and history.

Add signed policy versions, exact desired/applied revision tracking, expiring
exceptions, previewable diffs and canary rollout with rollback. Protect full config
replacements with a revision precondition so concurrent editors cannot erase each
other's changes. Keep policy authority separate from evidence collection.

Start response with a small catalog of reversible, typed actions. Each action
declares required entitlements, bounded targets, preconditions, expected effects,
timeout, rollback and post-action verification. Bind authorization to the action
parameters and policy revision. Keep remote shell execution out of that catalog.
Handle baseline acceptance as a privileged trust change, not a way to clear alerts.

Acceptance: replay, stale revision, changed preconditions, timeout and partial
failure are tested; every attempt has a receipt; a rollback is verified; a pilot
canary failure stops further rollout. Network isolation remains deferred until an
independent recovery path is demonstrated.

### 5. Production operations and release readiness

Owner: all affected repositories. Begin this work with milestone 1; it gates a
supported release rather than waiting until feature work finishes.

Build repeatable native Linux installation/upgrade/uninstall tests, documented
permissions per detector, service-manager templates, state migrations and backup/
restore procedures. Add CI race tests, parser fuzzing, dependency checks, signed
release artifacts and provenance, plus a documented supported-version policy.
Exercise disk full, corrupt state, clock jumps, restart storms, slow collection,
notification outages and grant/anchor key rotation.

Publish scan duration, coverage age, queue depth/drop count, storage growth and
delivery latency without exposing secrets. Size central retention and quotas per
tenant. Audit access to sensitive evidence as well as policy changes.

Initial pilot targets (proposals to validate, not current guarantees):

| Measure | Proposed gate |
| --- | --- |
| Fleet pilot | 100 Linux hosts over 7 days; add a 1,000-agent ingestion load test |
| Default scan completion | p95 below the configured 30-second scan interval on a documented fixture workload |
| Fleet freshness | p95 visible within 2 minutes while connected; stale after 3 missed collection intervals |
| Offline delivery | Demonstrate a 24-hour disconnection within an explicitly sized spool; visible gaps when bounds are exceeded |
| Resource use | Publish CPU, peak RSS, disk/day and network/day on named hardware; set release budgets from the pilot |
| Evidence correctness | No silent loss in crash/retry tests; explicit gaps beyond configured retention |
| Authorization | All negative host/tenant/scope/replay integration cases pass |

## First implementation batch

1. Specify the collector envelope, upload ordering, tenant/machine binding,
   freshness rules, queue bounds and grant/key lifecycle in the SystemAPI repo.
2. Build one real daemon-to-agent-to-backend integration fixture and exercise
   denied access before adding UI polish.
3. Deliver read-only fleet/machine views and pinned audit-head collection.
4. Demonstrate one detection → policy → signed request → agent correction →
   receipt → verification loop on a disposable host, initially propose-only and
   then with one explicitly enabled automatic rule. Test forged/wrong-host/expired
   requests, duplicate delivery, restart during execution, stale preconditions,
   offline receipts and the rule's attempt limit.
5. Run the pilot and use its storage/latency/failure data to size milestone 2.

Initial assumptions: Linux-first, existing SystemAPI control plane, advisory
detection before automatic response, ntfy retained for urgent pages, and no
certification claims. Before widening the pilot, decide target fleet size,
hosting/data residency, evidence retention, priority distros, and which response
actions operators are willing to authorize. These decisions refine milestones;
they do not block starting the read-only integration.
