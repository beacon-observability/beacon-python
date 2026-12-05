# Beacon Python

Beacon Python 1.4.0 sends compact v2 Security JSON directly in the OTel Logs
Body. Event time and occurrence identity move to native log metadata; the 1.3.0
SIEM envelope is no longer produced. Read the [release notes](../beacon/releases/1.4.0.md)
before updating consumers. Individual instrumentation extras and `[all]` remain
available.

`beacon-otel` is the main Beacon Python installation package. Install the base
package in the application's Python environment:

```bash
pip install beacon-otel
```

The base installation includes the OpenTelemetry SDK, OTLP exporters, the
auto-instrumentation launcher and the threading plugin. It does not install all
framework and client instrumentation packages. Select the plugins needed by
the application, or install the complete supported plugin set:

```bash
pip install 'beacon-otel[fastapi,redis,pymysql]'
pip install 'beacon-otel[all]'
```

Extras add dependencies to the base installation. They install instrumentation
plugins, not the business frameworks or database drivers themselves. For example,
`mysql`, `mysqlclient` and `pymysql` select plugins for `mysql-connector-python`,
`mysqlclient` and `PyMySQL`, respectively. The application manages those drivers.

`all` contains the 51 conventional instrumentation packages listed in
[`beacon/instrumentation-extras.json`](../beacon/instrumentation-extras.json).
Each name in that list is also available as an individual extra. This includes
logging and system metrics plugins as well as framework and client plugins.
The set follows Beacon's OTel Contrib baseline; it excludes the development-only
Valkey and GenAI packages in this checkout. Plugin availability does not imply
that every version of its target library is supported.

Profiling is a separate optional capability and is not included in `all`:

```bash
pip install 'beacon-otel[fastapi,profiling]'
pip install 'beacon-otel[all,profiling]'
```

Activate the virtual environment where Beacon is installed, configure the OTLP endpoint, and then start the application. You can also pass the full path of an executable in that virtual environment after `beacon`:

```bash
export OTEL_SERVICE_NAME=my-service
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
beacon uvicorn myapp:app
```

`beacon --version` displays the Beacon Python product version. The launcher uses
installed plugins; it does not download plugins at startup. Installing `all`
prepares the supported plugin set without a separate bootstrap step. For a base
installation, `opentelemetry-bootstrap -a install` remains available to detect
installed business libraries and install matching plugins from OTel's catalog.
Control automatic loading with `OTEL_PYTHON_DISABLED_INSTRUMENTATIONS`.

Installing `all` applies the combined dependency constraints of every plugin,
including unused ones. At the current baseline, asyncclick requires `wrapt < 2`
and `typing-extensions >= 4.12, < 5`; ASGI requires `asgiref >= 3, < 4`; system
metrics requires `psutil >= 5.9.0, < 8`. Use selected extras when an application's
dependency constraints cannot satisfy the complete set. Refer to the release
notes and acceptance records for the supported scope of each Beacon release.

Optional dependencies install only the corresponding auto-instrumentation plugins; the application must install the framework itself. Do not install another profiling distribution that registers a conflicting auto-instrumentation entry point in the same Python environment.

By default, `beacon` selects the Beacon OpenTelemetry distro and configurator and uses the standard `OTEL_*` environment variables. Explicitly configured `OTEL_PYTHON_DISTRO` or `OTEL_PYTHON_CONFIGURATOR` values are not overwritten. Profiling is disabled by default; see the [profiling documentation](../sdk-extension/beacon-profiling/README.rst) to enable it.

## Beacon Security

Beacon Python `1.1.0` includes opt-in Beacon Security in the same `beacon-otel`
wheel and command. It does not require a second Security distribution or a
second version lifecycle.

Security currently supports standard-GIL CPython 3.11 through 3.14. The master
switch enables its lifecycle and runtime SBOM; an application-module prefix is
also required for modeled data-flow collection:

```bash
export BEACON_SECURITY_ENABLED=true
export BEACON_SECURITY_PYTHON_INCLUDE=orders
export OTEL_SERVICE_NAME=orders
export OTEL_RESOURCE_ATTRIBUTES=service.namespace=shop
export OTEL_LOGS_EXPORTER=otlp
export OTEL_EXPORTER_OTLP_PROTOCOL=grpc
export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4317

beacon uvicorn orders.asgi:application --host 0.0.0.0 --port 8000
```

`BEACON_SECURITY_PYTHON_INCLUDE` contains Python module prefixes, not file-system
paths. Without it, the enabled lifecycle can report the runtime SBOM but does
not transform application code or collect findings. The runtime transforms only
included application modules and excludes the standard library, OpenTelemetry,
Beacon Security itself, and explicitly configured prefixes. Findings are
bounded modeled-flow observations or candidate risks, not confirmed
vulnerability reports.

Call rewriting preserves the caller module for standard-library namedtuple,
typing and Enum factories. Standard logging and `warnings.warn` ignore Security
helper frames when interpreting `stacklevel`, including aliases and partials.
Custom frame-inspecting callables and exception tracebacks can still expose
the call observation helpers.

Collection eligibility (the enabled flag, include selector and runtime support)
is captured when a Security runtime starts; environment changes require a
restart. Control-file pause/resume and verification runs remain dynamic.

String and bytes `+=` propagation includes variable, attribute and subscript
targets. Target reads, right-hand expressions and writes retain native order;
setters can observe the propagated marks. Generator suspension in a right-hand
expression reports `generator_iadd_propagation`; marked inputs to custom
`__iadd__` implementations report `unmodeled_iadd`.

Runtime SBOM collection is enabled by default only after Security itself is
enabled. Findings and dependency inventories use the existing OpenTelemetry Logs
pipeline. Local files are off by default:

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `BEACON_SECURITY_ENABLED` | `false` | Enable the Security lifecycle and its runtime SBOM. |
| `BEACON_SECURITY_PYTHON_INCLUDE` | empty | Comma-separated application module prefixes required for finding collection. |
| `BEACON_SECURITY_PYTHON_EXCLUDE` | empty | Comma-separated exclusions, which take precedence. |
| `BEACON_SECURITY_SBOM_ENABLED` | `true` | Enable runtime SBOM within an enabled lifecycle. |
| `BEACON_SECURITY_SBOM_REFRESH_SECONDS` | `300` | Delay after each completed inventory collection. |
| `BEACON_SECURITY_SBOM_CACHE_SECONDS` | `300` | Reuse unchanged artifact metadata. |
| `BEACON_SECURITY_LOCAL_OUTPUT_ENABLED` | `false` | Enable process-local diagnostic files. |
| `BEACON_SECURITY_OUTPUT` | `./beacon-security-output/<instance-id>` | Diagnostic snapshot directory. |
| `BEACON_SECURITY_EVIDENCE_FILE` | unset | Optional diagnostic JSONL file. |

For local inspection without an OTLP backend, additionally set
`BEACON_SECURITY_LOCAL_OUTPUT_ENABLED=true`, choose the output paths, and set
`OTEL_LOGS_EXPORTER=none`. Local files are diagnostic evidence, not durable or
cluster-wide delivery.
`BEACON_SECURITY_EVIDENCE_FILE` can be enabled independently of the other local
snapshots.

Gunicorn must initialize OpenTelemetry after each worker fork. Do not prefix
this command with `beacon` or `opentelemetry-instrument`, and do not enable
`preload_app`:

```bash
gunicorn -c python:beacon_security.gunicorn orders.wsgi:application
```

For Kubernetes, bake the `beacon-otel` release into the application
image and use the checked-in [Deployment example](examples/kubernetes/deployment.yaml).
The example needs only the normal application command, environment variables,
and an OTLP Collector endpoint; it deliberately leaves local output disabled.

The language-neutral event, identity, configuration, fingerprint, and runtime
SBOM contract is maintained in
[Beacon Security specification](https://github.com/beacon-observability/beacon-spec/blob/main/SECURITY-SPEC.md).
This wheel carries an immutable contract revision in
[`security-spec.properties`](src/beacon_security/security-spec.properties).

### Security telemetry

The OTel Logs Body contains one compact v2 JSON object. Event time is carried
only by native `time_unix_nano`; the finding occurrence ID is carried only by
LogRecord `attributes.event_id`. All other v2 fields retain their existing paths. Output contains
only two INFO events:

| `source` | `event_name` | Trigger |
| --- | --- | --- |
| `beacon_security` | `beacon.security.finding` | One matched finding per request and fingerprint. |
| `beacon_security_sbom` | `beacon.security.sbom.inventory` | First valid collection, a dependency change (including an empty list), a timed resend, or recovery after local admission fails. |

The inventory worker starts asynchronously and waits 300 seconds after each
collection by default (`BEACON_SECURITY_SBOM_REFRESH_SECONDS`). An unchanged list
is due for resend after 1800 seconds (`BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS`).
Set both intervals to the same value to publish after every successful collection.
A failed or incomplete collection emits nothing, leaving the last successful list
intact. If a part fails local admission, the next valid collection retries the
complete current list. Consumers assessing freshness should allow for the resend
interval and normal collection delay.
Each embedded payload contains `instance_id`, `observed_at`, process `started_at`,
`uptime_ms`, and the complete current `dependencies` list. Each loaded library
is identified by `name`, `version`, and an MD5 identity key over the compact
JSON array `[name,version]`; the key is not a content digest. Large inventories
use `part_index` and `part_count` only when split. Consumers should replace the
previous list only after all parts for one `instance_id + observed_at` arrive.

Findings retain a stable `finding_id` (fingerprint v1), a per-request
`occurrence_id`, rule, sink, attack-evidence status and reason, request and Trace
correlation, and sampled propagation evidence. The normal full-evidence sample
interval is 300 seconds (`BEACON_SECURITY_FINDINGS_SAMPLE_SECONDS`). An
unsampled occurrence still reports the finding with `evidence_sampled=false`
and `evidence_sample_reason=interval`; this is not a real truncation. Only
actual capacity or serialization loss sets `truncated=true`.

The embedded payload omits service/runtime/code fields already in the OTel
Resource, empty optional fields, fixed placeholders, `evidence_id`, and online
`occurrences_total`. Resolved `component` data directly carries
`name`/`version`/`hash`; unresolved components are omitted. The backend can
deduplicate by `instance_id + occurrence_id` and group by `finding_id`.
Security does not send separate health, summary, collection-failure, dropped,
or truncated-record diagnostic events. Queues and rate budgets are bounded;
failed or oversized events can be dropped. Stronger attack evidence retains a
20% security-channel budget reserve. OTel API emission is not a backend ACK.
Full representative evidence and cumulative finding counters remain in memory
only when local diagnostic output is enabled. Local `control.json` exception
scopes match the stable `finding_id`, so a process restart does not invalidate
an exception. The opt-in `application.cdx.json` file is a compact CycloneDX 1.7 snapshot.
`BEACON_SECURITY_SBOM_LOCAL_OUTPUT_MODE` defaults to `full`, which retains all
existing fields. Select `package` to omit component locations and redundant
diagnostics while keeping component identities, references and dependency edges.

### Request body tracking budgets

Raw request-body byte buffers have a separate reservation inside the existing
request/process tracking limits. By default they may use one quarter of the
request byte and object budgets, leaving capacity for parsed JSON/form fields.
Set `BEACON_SECURITY_MAX_BODY_BUFFER_BYTES` to adjust the raw byte reservation
(at most the request's total byte limit). Oversized/excess raw buffers are not
retained and produce a `raw_body_buffer_budget` collection gap; later parsed
fields can still be tracked and analyzed. Raw-body coverage is therefore
bounded explicitly, and unchanged request/process memory limits still apply.

### Request-specific attack evidence

A finding's `attack_evidence` status is `unknown` for unsupported or imprecise
analysis, `no_evidence` when supported analysis finds no exploitation evidence,
or `suspected` when tainted input controls supported syntax. Reasons are bounded
machine-readable values without captured request data. An invocation, normal
return, or HTTP status cannot establish
successful exploitation. `no_evidence` is not a safety verdict.

Set `BEACON_SECURITY_ANALYSIS_SQL_DIALECT=ansi` to enable the bounded ANSI lexical
subset; the default is `unknown`. It supports single/double quoted strings and
identifiers, doubled SQL quotes, numeric literals, and simple SQL operators and
comments. This is not a SQL parser or complete dialect implementation. Other
dialects, backslash/dollar quoting, unsupported syntax, imprecise ranges, and
inputs exceeding 8192 code points or 64 marks retain uncertainty. Fixed SQL
parameter binding remains separate from untrusted dynamic templates.
Within the supported subset, a tainted quote that closes a fixed quoted
region (or a fixed quote that closes a tainted region) is structural evidence.
Doubled quote escapes and ordinary values inside fixed quotes are not promoted
on that basis. Placeholder dialects such as `%s`, `%(name)s`, and `:name`
are currently outside this lexical subset and remain `unknown`; bound values
in a fixed SQL template remain separate from SQL-template pollution.

The shell subset supports simple POSIX `sh`, `bash`, `dash`, `ksh`, and `zsh`
commands, quoting, escapes, and control separators. Expansion, redirection,
compound syntax, and other shells remain `unknown`. Executable control requires
policy; ordinary argv and fixed-destination path/query input remain separate
observations. Network allowlist and filesystem-root policies are not implemented,
so related boundary decisions remain `unknown`. Normalization alone does not
prove safety. Byte strings are not interpreted as a known textual dialect.

Within a request, `suspected > unknown > no_evidence` selects the retained
occurrence without changing its ID or counting it twice. Stronger evidence
bypasses ordinary detail sampling. Each later request retains its own status;
a weaker request cannot replace a stronger representative.
`attack_evidence_counts` partitions process-local request occurrences by the
three statuses, and `strongest_attack_evidence` describes the strongest retained
status. These counters do not represent confirmed attacks or exploit successes.

### Exporting findings without attack evidence

Findings with `attack_evidence.status=no_evidence` are excluded from OpenTelemetry Logs and
the evidence JSONL stream by default. Set `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true`
to include them. `unknown` and `suspected` remain eligible for export, and SBOM inventories
are unaffected. Filtering happens before queue admission and is not counted as export loss.
Detection, request deduplication, and stronger evidence upgrades still run; optional local
finding snapshots and span summaries can retain observations excluded from event export.
This changes the previous default, which exported all three statuses. `no_evidence` remains
a classification, not a safety verdict.

### Security log export

Security exports follow the pinned [log binding](https://github.com/beacon-observability/beacon-spec/blob/e6cc821991b8e7ae5ac73937fe36dee3a197f868/spec/log-record-binding.md).
Body is compact, single-line UTF-8 JSON validated by
[`log-body-v1.schema.json`](src/beacon_security/log-body-v1.schema.json).
There is no SIEM envelope or `message` wrapper. `schema_version` stays 2;
fingerprint version 1 is unchanged. Body omits only `observed_at` and
`occurrence_id` from the logical v2 event. `source`, `event_name`, evidence,
request details, dependencies and existing correlation fields retain their paths.

Native event time is derived exactly from `observed_at`, retaining up to nine
fractional digits. Invalid, unset or signed-int64-overflowing times fail export
explicitly instead of using flush time. Findings move their occurrence ID to
LogRecord `event_id`; inventory uses the unchanged deterministic SHA-256 ID per
collection and part. `source` and `event.name` remain LogRecord attributes.
Finding and inventory logs include `language_version` from
`platform.python_version()`, for example `3.12.3`. Diagnostic evidence JSONL
retains the same attribute.
Resource, scope, INFO severity, transport and trace/span associations are unchanged.
`span_id` identifies the span active at detection; missing context is omitted.

Record Body limits and multipart planning measure final compact UTF-8 Body bytes.
Export rate budgets also reserve native metadata and attribute bytes; Resource
and request batching remain with the OTLP exporter. Inventory splitting retains
each dependency exactly once. Existing evidence
sampling and declared byte-limit reduction apply before serialization; events
that still do not fit fail explicitly (`security.failed` or `sbom.failed`).
Diagnostic evidence JSONL stores `time_unix_nano` as a decimal string, the exact
Body string in `body`, and LogRecord `attributes` outside Body, followed by one LF.
This diagnostic wrapper is never transmitted as the OTLP Body.

Receivers must read time and occurrence identity from native metadata and parse
Body once for all other fields. Inventory assembly uses Body `instance_id`,
native event time, and Body `part_index`/`part_count`. Historical SIEM-wrapped
records require their original decoder. Producer and receiver adoption must be
coordinated; production backend compatibility is not established by local tests.
