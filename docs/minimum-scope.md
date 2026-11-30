# Minimum-scope verification

Reviewed 2026-11-30. The original `DESIGN` requested ecosystem review,
API-managed security services/configuration with grants and entitlements,
extensive audit capabilities, lightweight IDS, and ntfy.sh notifications.
It allowed sash extensions as needed; it did not require a new scripting
language feature, fleet backend, dashboard, or automatic remediation.

The local implementation meets that minimum. No runtime additions were needed
for this closeout. This is a scope check, not a production security certification.

| Requirement | Implemented evidence | Existing regression coverage |
| --- | --- | --- |
| Security/configuration API | Unix HTTP routes in `internal/api/api.go`; config, contact, baseline, scan, status, findings, modules, reports | `internal/api/api_test.go`: `TestConfigContactAndAudit`, `TestScanAndBaseline`; `internal/api/modules_test.go` |
| Grants and entitlements | Ed25519 `secsvc/2`, host binding, purpose ceilings, path scope, expiry, persisted single-use mutation leases | `internal/grant/grant_test.go`: `TestVerifyRejects`, `TestIssuedAt`; `internal/engine/engine_test.go`: `TestCoverageAndBaselineSpend`, `TestCommitFailureStaysSpent` |
| Audit capabilities | Linked hash-chain segments, local anchor, verification, retention, signed heads, witness API; mutation/finding/page audit records | `internal/audit/audit_test.go`, `internal/audit/segment_test.go`; `internal/api/audit_test.go`: `TestAuditHeadSigned`, `TestWitnessRoute` |
| Lightweight IDS | Auth failure bursts, integrity changes, unexpected TCP listeners; explicit coverage failures; optional distro checks | `internal/ids/ids_test.go`: `TestScanAuth`, `TestIntegrity`, `TestListen`; `internal/engine/modules_test.go` |
| ntfy.sh notifications | Restricted HTTPS sender, bounded asynchronous queue, coalescing, pending-page persistence and retry, redacted default bodies | `internal/notify/notify_test.go`: `TestEgressAndSend`, `TestTransportPolicy`; `internal/engine/pages_test.go`; `internal/api/serve_pages_test.go` |

`TestIntegrityEdgesAndQuietRepeat` in `internal/engine/engine_test.go` exercises
configuration, baseline, detection, lease replay refusal, notification delivery,
and audit events together. Notification tests inject transport/DNS; they do not
send real pages to ntfy.sh.

## Ecosystem review

Reviewed the local sibling repositories under `~/development/`. These observations
describe the checked-out sources, not deployed versions or every SAH worktree.

| Repository / source | Integration boundary |
| --- | --- |
| `systemapi.io/README.md`, agent/control-plane sources and docs | Owns enrollment, tenant identity, command leases, outbound agent transport, fleet UI and control-plane audit. A targeted search found no secsvc report integration in those areas. The local handoff remains future work. |
| `adssh/README.md` | Now describes a governed programmable administrative shell, with policy, elevation, leases and session evidence. The original description as only an administrative SSH daemon is outdated. Keep its session evidence distinct from host audit. |
| `sash-init/README.md`, `docs/execution.md` | Supervisor with readiness and explicit numeric execution identity; can supervise without becoming PID 1. Our unit uses readiness but does not select an identity. Validate permissions before deploying a dedicated account. |
| `sash/README.md` | Grant-controlled language and agent verbs. `docs/sash-verb.md` is our proposed adapter contract; no sash changes are needed for the local CLI/API minimum. |
| `sahsync/README.md`, `sahxfer/README.md` | File sync/copy and bulk transfer; reuse enrolled identity and evidence references rather than introducing transfer credentials in secsvc. |
| `sahlink/README.md`, `sahinetd/README.md`, `sahcore/README.md` | Forwarding/debugging, governed listeners, and suite context. secsvc detects host exposure; these components retain transport/listener ownership. |

## Verification and limits

Closeout checks passed: `go test -count=1 -race ./...`, `go vet ./...`, and
`go build -o /tmp/secsvc-minimum-review ./cmd/secsvc`.
The standard suite exercises fixtures and local API/daemon behavior. The opt-in
`TestNativeContainerSmoke` skips without `SECSVC_SMOKE_PROFILE`; this review does
not establish native Linux service-manager, SELinux/AppArmor, or all-distro
deployment coverage. See `scripts/test-distros.sh` for the container smoke path.

The service manages its own security configuration, not arbitrary OS settings.
Root can rewrite local state; off-host collection is still needed to retain
evidence independently. Snapshot polling can miss findings between polls.
These are product expansion items in [the roadmap](security-product-roadmap.md),
not claims implied by retiring the original `DESIGN` file.
