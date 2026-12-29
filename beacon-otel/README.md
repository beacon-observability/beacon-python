# Beacon Python

Beacon Security exports findings and runtime SBOM using the Beacon-owned
protobuf v1 protocol over HTTP or gRPC. Configure `BEACON_SECURITY_EXPORTER_*`
independently of application logs. Existing OTLP Logs consumers must adopt the
new Security receiver contract before enabling this exporter.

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

## Database component aliases

Set `BEACON_SERVICE_MAPPING` before starting the Beacon configurator. Restart
to change the mapping. SQL comments can stay disabled.

```bash
export BEACON_SERVICE_MAPPING='postgres=Orders DB,redis=orders-cache'
beacon python app.py
```

For database `CLIENT` spans, Beacon uses the first nonblank string from
`db.system.name`, then `db.system`. A match sets `db.system.alias` before
export, replacing any manual alias. A miss leaves the span unchanged, even
if the other system attribute would match. Peer and endpoint attributes,
Resource, span name and trace context keep their original values. Standard
SDK sampling, attribute limits and exporter settings still apply.

Each comma-separated entry needs one `=`. Beacon trims ASCII whitespace,
lowercases ASCII letters in system names and applies the
[system aliases](https://github.com/beacon-observability/beacon-spec/blob/60a7141df8b00731bedee493f7daf7fb2c29b5e1/test-vectors/trace-db-service-mapping.json)
once to both keys and span values. For example, `postgres` matches
`postgresql`. Keys must match `[a-z][a-z0-9._-]*`. Aliases preserve case
and internal spaces and must be nonempty and free of ASCII control characters.
Unset or blank mappings disable the processor. Empty entries and identical
duplicates are harmless. Malformed entries and keys with conflicting aliases
are skipped with one startup warning that omits values.

Supported with OpenTelemetry SDK 1.45.2 and Contrib 0.66b2. The exact scope
names below have the prefix `opentelemetry.instrumentation.`:

| Instrumentation | Scope suffixes |
| --- | --- |
| DB-API and SQL drivers | `dbapi`, `aiopg`, `aiopg.wrappers`, `asyncpg`, `mysql`, `mysqlclient`, `psycopg`, `psycopg2`, `pymssql`, `pymysql`, `sqlite3` |
| ORM | `sqlalchemy`, `tortoiseorm` |
| Amazon DynamoDB | `botocore.dynamodb` with `rpc.service=DynamoDB` |
| Other databases and caches | `cassandra`, `pymemcache`, `pymongo`, `redis` |

For DynamoDB, install the `botocore` extra and set, for example,
`BEACON_SERVICE_MAPPING=aws.dynamodb=orders-db`. Botocore 1.x emits the
legacy `dynamodb` system through the Contrib 0.66b2 extension. Offline
Stubber tests with botocore 1.45.9 cover DynamoDB and exclude S3 even
when an application adds a database attribute. The generic botocore
scope and other AWS services are excluded.

Other scope names (including custom DB-API names), non-client spans and
spans without system attributes are excluded. Scope matching uses the name.
The versions above identify the supported package baseline. DBM uses the
same mapping for its narrower set of SQL drivers. For PyMySQL, the span's
system selects the alias even when the server banner identifies MariaDB.

For a live check, install both the psycopg and redis extras, psycopg 3
and redis-py. Run `python beacon-otel/tests/live_mapping.py PG1 PG2 REDIS1 REDIS2`
from the repository root with four distinct private loopback ports. Both
PostgreSQL instances must accept local connections to the postgres database
as postgres, and both Redis instances must accept PING. The fixture supplies
a test peer rule for the first port of each pair. It compares exported spans
with mapping off and on and checks SQL via `current_query()`. Remaining scopes
are covered at the SDK span boundary.

## Database monitoring (DBM) SQL comments

Beacon Python 1.5.2 implements the [Beacon DBM contract](https://github.com/beacon-observability/beacon-spec/blob/96826568a93065c906321b1726124d141a2bcf5f/spec/trace-dbm-context-propagation.md).
Install the matching driver extra alongside your application driver.
For example, run a PostgreSQL application with the Beacon configurator:

```bash
pip install 'beacon-otel[psycopg2]==1.5.2' psycopg2-binary
export OTEL_SERVICE_NAME=orders
export OTEL_RESOURCE_ATTRIBUTES='service.version=1.0,deployment.environment.name=prod'
export BEACON_DBM_PROPAGATION_MODE=full
export BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT=false
beacon python app.py
```

The configurator reads both settings and caches Resource identity at startup.
Restart after changes. Blank values use defaults. Invalid nonblank values
produce one warning without values and default independently.

- `BEACON_DBM_PROPAGATION_MODE` defaults to `disabled`. Set it to `disabled`
  and restart to remove Beacon rewriting. An explicit mode takes precedence
  over SQLCommenter on the supported DB-API and SQLAlchemy paths.
- `service` adds available `db.namespace`, `db.system.alias`, `db.system.name`,
  `deployment.environment.name`, `server.address`, `service.name` and
  `service.version`. Component aliases use the startup mapping above.
- `full` adds the database CLIENT span's W3C `traceparent` for direct
  executions, including unsampled spans with their actual flags. Unsampled
  traces may be unavailable downstream. Prepared SQL and calls without a
  valid database span retain static attribution only. No execution-level
  correlation is implied when `traceparent` is absent.
- `BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT` defaults to `false`. Set it to
  `true` for routers that need the first keyword intact. Beacon normally
  prepends, appends for CALL, MySQL escape calls and PostgreSQL optimizer
  hints, and skips PostgreSQL escape calls, existing boundary markers and
  unsafe append positions such as unterminated line comments.

Comments are visible in server logs, slow logs, process views and statement
digest tables. Use non-sensitive metadata. Only the allowlisted fields enter
the comment. The driver receives the original bind arguments, and span SQL
attributes retain the original template. Parameter capture remains independent
and off by default. DBM issues no additional database calls.

### Verified synchronous paths

Tested on CPython 3.12.3 with OpenTelemetry Contrib 0.66b2. Versions below
identify the tested combinations. Other versions have not been certified.

| Server | Extra and driver | Verified behavior |
| --- | --- | --- |
| PostgreSQL 16.15 | `psycopg2` psycopg2-binary 2.9.13 | Direct execute |
| PostgreSQL 16.15 | `psycopg` psycopg 3.3.10, psycopg-pool 3.3.4 | Direct with `prepare=False`, pooled explicit prepare |
| MySQL 8.4.9 | `pymysql` PyMySQL 1.2.4 | Direct execute |
| MySQL 8.4.9 | `mysqlclient` mysqlclient 2.3.2 | Direct execute |
| MySQL 8.4.9 | `mysql` mysql-connector-python 26.10.0 (pure Python) | Direct and prepared cursors |
| MariaDB 10.11.7 | `pymysql` PyMySQL 1.2.4 | Direct execute, MariaDB identified from the handshake |

Psycopg 3 also uses static comments when automatic preparation is possible
(the default). With `prepare_threshold=None`, ordinary executions are direct.
Explicit SQL PREPARE and prepared batches retain static comments. SQLAlchemy
requires the underlying driver instrumentation. Async drivers, other engines,
binary or composable SQL, callproc and ordinary batches are outside this
matrix. The shared formatter only allows dynamic IDs for the three listed
systems, protecting Oracle, SQL Server and unverified engines.

### Reproducing DBM checks

Run `python -m pytest -q beacon-otel/tests/dbm` with the DB-API extra for
the pinned vectors and driver boundary tests. For the live checks install
all drivers and extras in the table, then set `DBM_TEST_POSTGRES`,
`DBM_TEST_MYSQL` and `DBM_TEST_MARIADB` to JSON objects of driver connection
arguments for disposable databases (use `dbname` for PostgreSQL). The script
reads the current server query and checks a one-connection pool across two
request traces.

```bash
OTEL_SERVICE_NAME='Test café' OTEL_SEMCONV_STABILITY_OPT_IN=database/dup \
OTEL_TRACES_EXPORTER=none OTEL_LOGS_EXPORTER=none OTEL_METRICS_EXPORTER=none \
BEACON_DBM_PROPAGATION_MODE=full BEACON_DBM_ALWAYS_APPEND_SQL_COMMENT=false \
beacon python beacon-otel/tests/dbm/live.py
```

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
export OTEL_LOGS_EXPORTER=none
export BEACON_SECURITY_EXPORTER_MODE=http
export BEACON_SECURITY_EXPORTER_ENDPOINT=http://127.0.0.1:8080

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
enabled. Findings and dependency inventories use the independent Security
exporter described below. Remote export and local files are off by default:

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

For local inspection, set `BEACON_SECURITY_EXPORTER_MODE=none`,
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
The example uses the normal application command and environment variables;
it leaves local output disabled. The Security endpoint must implement the
Beacon Security protocol; an ordinary OTLP Logs endpoint cannot receive it.

The language-neutral event, identity, configuration, fingerprint, and runtime
SBOM contract is maintained in
[Beacon Security specification](https://github.com/beacon-observability/beacon-spec/blob/main/SECURITY-SPEC.md).
This wheel carries an immutable contract revision in
[`security-spec.properties`](src/beacon_security/security-spec.properties).

### Security telemetry

Only two event families are exported. They share the protobuf definitions,
resource and producer context across HTTP and gRPC:

| Protobuf event | Trigger | Transport operation |
| --- | --- | --- |
| `Finding` | One matched finding per request and fingerprint. | `ExportFindings` / `POST /v1/security/findings` |
| `SbomSnapshot` | First valid collection, a dependency change, a timed resend, or recovery after local admission fails. | `PublishSbom` / `POST /v1/security/sbom/snapshots` |

Each request carries the SDK Resource, an `io.beacon.security` scope and
producer language/build information. `OTEL_SERVICE_NAME`,
`OTEL_RESOURCE_ATTRIBUTES` and the configured SDK Resource continue to supply
identity. There is no additional Security service-name setting.

The inventory worker starts asynchronously and waits 300 seconds after each
collection by default (`BEACON_SECURITY_SBOM_REFRESH_SECONDS`). An unchanged list
is due for resend after 1800 seconds (`BEACON_SECURITY_SBOM_RESEND_INTERVAL_SECONDS`).
Set both intervals to the same value to publish after every successful collection.
A failed or incomplete collection emits nothing, leaving the last successful list
intact. If a part fails local admission, the next valid collection retries the
complete current list. Consumers assessing freshness should allow for the resend
interval and normal collection delay.
Each snapshot part carries `instance_id`, `collection_id`, `event_id`,
`time_unix_nano`, optional process start/uptime, dependencies and `snapshot_hash`.
All parts share the collection metadata and SHA-256 of the full canonical
Component list. Canonicalization maps the metadata key to `identity_hash`,
includes name/version (including an unknown empty version), includes present
identity/artifact hashes, sorts object keys and then objects by their compact
JSON, and hashes UTF-8 JSON with no whitespace and unescaped Unicode. Metadata
identity hashes are never labelled artifact digests. Single-part snapshots omit
both part fields; multipart snapshots retain each dependency exactly once.
Receivers replace inventory only after all parts arrive, ignore duplicate parts,
and prevent late older collections from replacing newer complete inventories.
A complete empty snapshot clears the previous inventory.

Findings retain fingerprint v1 in `finding_id`. `event_id` identifies the
occurrence, remains unchanged across retries, and is independent of the stable
fingerprint. Observation times retain nanosecond precision and are never replaced
by queue/retry time. Request, sink, trace, component and structural evidence are
typed protobuf fields. `span_id` identifies the span active at detection. No raw
request values, SQL or scripts are added to the wire payload.

Every finding carries `attack_evidence` with an explicit `status` of `unknown`,
`no_evidence`, or `suspected`. When analysis is unavailable, the exporter supplies
`unknown` with reason `analysis_unavailable`. Explicit invalid statuses or
non-string reasons are rejected locally before queue admission; the protobuf
mapper also rejects a missing attack-evidence object or status.

The normal full-evidence sample interval is 300 seconds
(`BEACON_SECURITY_FINDINGS_SAMPLE_SECONDS`). An unsampled occurrence has
`coverage.evidence_sampled=false` and `coverage.evidence_sample_reason=interval`
with omitted evidence. This is distinct from actual truncation, which sets
`coverage.truncated` and a reason. Missing evidence does not imply safety.
The implemented rules remain `sql_injection`, `command_execution`,
`command_injection`, `ssrf`, `http_request_input` and `path_traversal`.

Security sends no separate health, summary, collection-failure or loss events.
Findings and SBOM use independent bounded queues and network connections;
stronger attack evidence keeps its 20% finding-budget reserve. Transport retries
run on the existing workers with bounded attempts and elapsed time. Receiver
acceptance acknowledges processing, not backend storage/query completion.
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

Findings with `attack_evidence.status=no_evidence` are excluded from remote export and
the evidence JSONL stream by default. Set `BEACON_SECURITY_EXPORT_NO_EVIDENCE_ENABLED=true`
to include them. `unknown` and `suspected` remain eligible for export, and SBOM inventories
are unaffected. Filtering happens before queue admission and is not counted as export loss.
Detection, request deduplication, and stronger evidence upgrades still run; optional local
finding snapshots and span summaries can retain observations excluded from event export.
This changes the previous default, which exported all three statuses. `no_evidence` remains
a classification, not a safety verdict.

### Independent Security exporter

The pinned [wire protocol](https://github.com/beacon-observability/beacon-spec/blob/6135e24ed8a9926a58212a5ad41fd0056d5e610c/spec/security/wire-protocol.md)
uses the same protobuf request/response messages over both transports. HTTP uses
`application/x-protobuf` for `Content-Type` and `Accept`; gRPC exposes
`beacon.security.v1.SecurityExportService`. Both support gzip, authentication
headers, request timeouts, custom CAs and mutual TLS.

| Canonical key (`beacon.security.` prefix) | Environment variable (`BEACON_SECURITY_` prefix) | Default |
| --- | --- | --- |
| `exporter.mode` | `EXPORTER_MODE` | `none` (`none`, `http`, `grpc`) |
| `exporter.endpoint` | `EXPORTER_ENDPOINT` | unset |
| `exporter.headers` | `EXPORTER_HEADERS` | unset |
| `exporter.compression` | `EXPORTER_COMPRESSION` | `gzip` (`gzip`, `none`) |
| `exporter.timeout_ms` | `EXPORTER_TIMEOUT_MS` | `10000` |
| `exporter.tls.ca_file` | `EXPORTER_TLS_CA_FILE` | unset |
| `exporter.tls.cert_file` | `EXPORTER_TLS_CERT_FILE` | unset |
| `exporter.tls.key_file` | `EXPORTER_TLS_KEY_FILE` | unset |
| `exporter.retry.max_attempts` | `EXPORTER_RETRY_MAX_ATTEMPTS` | `5` (initial attempt included) |
| `exporter.retry.initial_backoff_ms` | `EXPORTER_RETRY_INITIAL_BACKOFF_MS` | `200` |
| `exporter.retry.max_backoff_ms` | `EXPORTER_RETRY_MAX_BACKOFF_MS` | `10000` |
| `exporter.retry.max_elapsed_ms` | `EXPORTER_RETRY_MAX_ELAPSED_MS` | `30000` (Python elapsed retry bound) |
| `exporter.batch.max_events` | `EXPORTER_BATCH_MAX_EVENTS` | `1000` |
| `exporter.batch.max_bytes` | `EXPORTER_BATCH_MAX_BYTES` | `1048576` (uncompressed request) |
| `exporter.batch.flush_interval_ms` | `EXPORTER_BATCH_FLUSH_INTERVAL_MS` | `5000` |
| `exporter.sbom.max_bytes` | `EXPORTER_SBOM_MAX_BYTES` | `4194304` (Python SBOM request bound) |
| `findings.exporter.enabled` | `FINDINGS_EXPORTER_ENABLED` | `true` |
| `findings.exporter.endpoint` | `FINDINGS_EXPORTER_ENDPOINT` | unset |
| `sbom.exporter.enabled` | `SBOM_EXPORTER_ENABLED` | `true` |
| `sbom.exporter.endpoint` | `SBOM_EXPORTER_ENDPOINT` | unset |

Configure a base URL including `http://` or `https://` for either transport.
HTTP appends the two paths listed above to the base path. A signal-specific
HTTP endpoint is a complete URL including its path; a gRPC endpoint has no path.
An unset endpoint disables remote delivery for that signal. `mode=none` disables
both signals. The exporter never falls back to `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`
or `OTEL_LOGS_EXPORTER`, and never installs or flushes an OTel logger provider.
Changing exporter configuration requires restarting the runtime.

For gRPC:

```bash
export OTEL_LOGS_EXPORTER=none
export BEACON_SECURITY_EXPORTER_MODE=grpc
export BEACON_SECURITY_EXPORTER_ENDPOINT=https://example.com:443
export BEACON_SECURITY_EXPORTER_HEADERS='authorization=Bearer%20TOKEN'
```

Headers are comma-separated `key=value` pairs with percent-encoded values.
Bearer credentials travel in `authorization` metadata/headers. URLs containing
credentials are rejected, and local diagnostics never print headers or full
payloads. Set both client certificate and key for mutual TLS; otherwise the
platform trust store (or configured CA file) verifies the server. `protobuf` and
`grpcio` are explicit core dependencies; `grpcio-tools` is development-only.

Findings batch until an event/byte limit, flush interval or explicit flush.
Oversized requests split before sending; HTTP 413 and gRPC
`RESOURCE_EXHAUSTED` also cause bounded finding-batch splitting. An individual
event that still cannot fit is dropped and counted. SBOM is partitioned before
publication and sent immediately, with the existing evidence/rate budgets also
constraining part size.

Successful responses may carry per-event rejections. Only events explicitly
marked `retryable=true` are retried; accepted events and nonretryable rejections
are not resent. HTTP 429/503, connection failures, and gRPC `UNAVAILABLE`,
`RESOURCE_EXHAUSTED` and `DEADLINE_EXCEEDED` are retryable. Backoff is exponential
with jitter and respects HTTP `Retry-After` (seconds or date) and protobuf
`retry_after_ms`. Attempts, elapsed time and shutdown deadlines bound delivery;
there is no durable replay. System DNS resolution may outlive its network
budget on the existing daemon worker; a completed late lookup cannot send an
expired request. Caller shutdown remains bounded and reports pending loss.
Shutdown drains until its deadline, cancels transport
work and counts the remaining loss. `delivery()` reports transport readiness,
success timestamps, request attempts and per-channel failure/loss counters.

### Local diagnostic format and conformance

Local evidence JSONL keeps its existing compact v2 JSON Body and diagnostic
wrapper: decimal-string `time_unix_nano`, the exact JSON `body`, legacy
`attributes`, then one LF. Process snapshots and optional CycloneDX files retain
their existing formats. Wire-only SBOM IDs and hashes are not added to diagnostic
JSON. Local diagnostic output is independent of the remote exporter and survives
remote failures; it is not a durable delivery queue.

Generation/provenance instructions are in [`beacon/proto`](../beacon/proto/README.md).
The committed [wire vectors](tests/security/fixtures/wire-v1/manifest.json)
cover minimal/full/sampled/truncated/Unicode findings, invalid IDs/times, and
single/empty/multipart/missing/duplicate/older SBOM collections. Tests check
exact deterministic bytes, both local HTTP and gRPC servers, partial success,
retry limits, TLS/mTLS, independent signals and bounded shutdown. A test-only
receiver oracle verifies idempotency and atomic SBOM assembly. These are producer
conformance tests, not a production receiver/storage implementation.

CI runs codec, HTTP, gRPC and `OTEL_LOGS_EXPORTER=none` checks on Python 3.10–3.14.
Modeled-flow runtime integration remains limited to supported CPython 3.11–3.14.
See the [issue #87 acceptance record](../beacon/security-wire-acceptance.md) for
reproducible checks and the distinction between configured CI coverage and
locally executed Python versions.
