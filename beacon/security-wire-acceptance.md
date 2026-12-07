# Issue #87 acceptance record

Scope: the full feature, including Phase 1, compared with commit
`734e6c3a6a9a62f8dc838a744ff8be623c0c5f1d` (`923fa77ce^`). The protobuf contract
remains pinned to `beacon-spec` commit `6135e24ed8a9926a58212a5ad41fd0056d5e610c`.
Fingerprint v1 and detection rules are unchanged.

| Issue acceptance criterion | Implementation and evidence |
| --- | --- |
| Findings and SBOM without OTLP Logs | `test_security_delivery.py` runs both real transports and both signal families with `OTEL_LOGS_EXPORTER=none`; OTel logger access/flush fails the test. |
| Same wire vectors over HTTP and gRPC | All 16 vectors have deterministic binary/JSON codec checks and are transmitted through both local servers. Invalid IDs/times receive per-event nonretryable rejections. |
| Partial success and retry | Only explicitly retryable rejections are resent. Tests verify unchanged IDs/payloads, retry hints, HTTP 429/503/date Retry-After, gRPC status mapping, bounded attempts/elapsed time and batch splitting. |
| Independent bounded queues | Existing admission, priority reserve, rate budget and loss tests remain. A stalled SBOM HTTP response does not block a finding request. No retry/disk replay queue is introduced. |
| SBOM collection identity and multipart | Shared collection/hash/time/process metadata, unique part IDs, actual protobuf size planning and complete-empty snapshots. The receiver oracle checks missing/duplicate/inconsistent/older parts and atomic replacement. Change-driven publication and resend/admission tests remain. |
| SDK resource identity | Typed SDK Resource attributes and scope/producer context are mapped without a second service-name setting. `test_wire_mapping.py` checks the SDK resource wins and primitive/array types survive. |
| Canonical configuration, no Logs fallback | `Settings` implements the documented keys and per-signal overrides. Tests check an OTLP Logs endpoint cannot enable Security export, missing endpoints disable signals, and malformed configuration fails closed with redacted diagnostics. |
| Local diagnostics unchanged | Local Body/attribute envelopes remain separate. Wire-only SBOM fields are omitted from diagnostic JSON. Existing schema, byte-budget, rotation and local-file failure tests pass. |
| Python 3.10–3.14 / CI | `.github/workflows/ci.yml` runs generation drift and the protocol suite on all five versions with Logs disabled. Detection integration remains supported on standard-GIL CPython 3.11–3.14. See executed results below. |
| Documentation and release validation | README documents configuration, TLS/mTLS, migration and transport semantics. Changelog and Kubernetes example updated. Wheel/source builds and generated-artifact metadata validation run without runtime protoc. |

## Executed validation

- Python 3.14: 416 Beacon package/Security tests and 11 subtests pass with Logs disabled.
- Python 3.10, 3.11, 3.12, 3.13 and 3.14: 110 protocol acceptance tests per version pass against the final installed wheel, without `grpcio-tools`.
- Beacon Ruff lint and format checks, offline `uv lock --check`, exact offline proto regeneration and wheel provenance checks pass.
- Global upstream pre-commit Ruff has pre-existing findings in unrelated files; those auto-fixes were restored in Phase 1. This feature's changed Python files pass the upstream Ruff configuration as well.

Reproduce in an environment containing the package plus pytest/jsonschema:

```sh
OTEL_LOGS_EXPORTER=none python -m pytest -q beacon/tests beacon-otel/tests
python beacon/scripts/check-version.py --wheel /path/to/beacon_otel-1.5.0-py3-none-any.whl
python beacon/scripts/generate-security-proto.py --check
uv lock --check --offline
```

Full framework integration additionally uses the dependencies listed in the CI
runtime-test step. Transport/codec tests also run on 3.10, where modeled-flow
instrumentation intentionally remains disabled. Local test results do not claim
that a remote GitHub Actions run or production backend has passed.

## Shared-vector contribution

The pinned spec contains the vector plan but no binaries. The 16 Python fixtures
have been copied byte-for-byte into an isolated spec contribution at
`/tmp/beacon-spec-wire-vectors`, branch `codex/security-wire-v1-vectors`, commit
`4871fd4175be03da67e95a6263de4d4df422d079`. The contribution includes an offline
regenerator and CI drift checks. Its Python vector check and existing
`node scripts/check.mjs` pass. No protobuf definition is changed.

Publication to the configured personal fork was blocked by automatic approval
review because that separate external destination was not explicitly authorized.
No push/PR was created and no workaround was attempted. The user subsequently explicitly chose to keep this contribution local and not
publish it yet. No external publication remains authorized. The Python producer
consumes these exact files locally; upstream adoption is not claimed.

## Standards

No hard documented-standard violations or actionable baseline smells remain.
The initial review found HTTP deadline and shutdown ownership correctness issues.
Absolute header/body deadlines, late-request guards and atomic terminal outcome
claims now address them. The reviewer independently reran the four original
focused regression cases successfully.

## Spec

The initial review found four issues: total HTTP response deadlines, SDK empty
array values, remote SBOM limits affecting local output, and missing/duplicate
shutdown loss. Each was fixed with regression coverage. A further Python 3.10
run exposed the normal flush-task cleanup path; both close paths now use the
same atomic active-entry cleanup. The reviewer independently reran the six
final deadline/shutdown cases and the earlier eight focused regressions.

Final follow-up independently reran the six focused DNS/shutdown/deadline cases
against the completed cleanup paths; all passed. No actionable implementation
finding remains. OS DNS resolution may outlive
its socket/request budget on the existing daemon worker; caller shutdown remains
bounded and a late lookup cannot send an expired HTTP request. This limitation
is documented and tested. Shared-vector upstream publication is deferred by
explicit user choice, and remote GitHub Actions execution is not claimed.

Final review: Standards — 0 open findings; Spec — 0 open implementation findings,
with the documented DNS boundary and deferred upstream vector publication.
