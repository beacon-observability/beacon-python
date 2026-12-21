# Beacon Python Development Guide

This standalone repository maintains the complete [OpenTelemetry Python Contrib](https://github.com/open-telemetry/opentelemetry-python-contrib) source and history; it is not a GitHub fork. See [Beacon Docs](https://beacon-observability.github.io/docs/) for the product overview and user guides. This source tree prepares [`1.5.2`](releases/1.5.2.md); publication and public-artifact acceptance are separate. Earlier public-artifact verification is retained in [`validation/1.2.3.md`](validation/1.2.3.md).

The primary development branch is `main`. The initial import preserved the legacy `gtrace` commit history and merged the official `v0.65b0` release tag. The [version file](version.properties) is the only manually maintained source for the Beacon Python development version. The tags and full commits for Contrib `v0.66b2` and the corresponding Core `v1.45.2` are recorded in the [baseline record](upstream.lock.json). Actual Core development dependencies remain defined by the root [pyproject.toml](../pyproject.toml) and [uv.lock](../uv.lock) and are verified by the version-check script. See [upstream synchronization](UPSTREAM.md) for future upgrades.

Stable release `1.2.1` fixes Security request lifecycles, propagation and SQL analysis, and bounds Profiling collection, shutdown and export overhead. See [release notes](releases/1.2.1.md) for all fixes.

Stable release `1.2.2` publishes the Contrib `v0.66b1` / Core `v1.45.1` baseline while preserving Beacon Security and Profiling. See [release notes](releases/1.2.2.md) and the [public-artifact acceptance record](validation/1.2.2.md).

Stable release `1.2.3` publishes Security telemetry schema v2 after [PR #66](https://github.com/beacon-observability/beacon-python/pull/66). See [release notes](releases/1.2.3.md) and [public-artifact verification](validation/1.2.3.md).

## Code and Validation Resources

| Item | Location |
| --- | --- |
| Main Beacon installation package, `beacon` command, and opt-in Security source | [beacon-otel](../beacon-otel/) |
| Upstream auto-instrumentation distribution | [opentelemetry-distro](../opentelemetry-distro/) |
| First-party profiling extension | [beacon-profiling](../sdk-extension/beacon-profiling/) |
| Upstream auto-instrumentation and tests | [instrumentation](../instrumentation/) |
| Build and contribution guidelines | [CONTRIBUTING.md](../CONTRIBUTING.md) |
| Beacon version and upstream baseline checks | [check-version.py](scripts/check-version.py) |
| Published instrumentation extras included in `[all]` | [instrumentation-extras.json](instrumentation-extras.json) |
| FastAPI Demo | [examples/fastapi-demo](examples/fastapi-demo/) |
| Release preparation | [RELEASING.md](RELEASING.md) |

Run the following development checks from the repository root. The full upstream matrix still requires an environment prepared according to the [contributing guide](../CONTRIBUTING.md):

```bash
python beacon/scripts/check-version.py
python -m unittest discover -s beacon/tests
uvx --from uv==0.12.1 uv lock --check
uvx --from uv==0.12.1 uv run --frozen --package beacon-otel --with pytest pytest -q beacon-otel/tests
uvx --from uv==0.12.1 uv run --frozen --package beacon-profiling --with pytest pytest -q sdk-extension/beacon-profiling/tests
```

To add a supported instrumentation extra, update
[`instrumentation-extras.json`](instrumentation-extras.json), then run
`python beacon/scripts/check-version.py --sync` and refresh `uv.lock`. The script
generates both the individual extras and `[all]` at the pinned Contrib version;
profiling remains a separate extra at the Beacon product version. Confirm that
each added plugin is published at the pinned version before adding it to the
manifest. If it is a new workspace dependency, also add its workspace binding
to `tool.uv.sources` in the root `pyproject.toml`. The wheel metadata check
verifies that the built extras match this manifest and that `[all]` does not
include profiling.

The repository currently provides `beacon-otel`, the `beacon` command, and `beacon-profiling`. Security is embedded in `beacon-otel`, remains disabled by default, and does not create local files unless explicitly enabled. Release `1.2.3` follows the pinned Security schema v2 and fingerprint v1 contract. Its migration and contract provenance are recorded in [`security-migration.lock.json`](security-migration.lock.json), while language-specific use and Kubernetes configuration are documented in the [`beacon-otel` README](../beacon-otel/README.md#beacon-security). The default profile export interval is configurable and set to 60 seconds. See [`validation/1.2.3.md`](validation/1.2.3.md) for earlier public release verification and [`validation/0.1.0rc2.md`](validation/0.1.0rc2.md) for backend evidence. The legacy `gtrace` distribution has been removed from this repository. Inherited upstream or legacy-repository release workflows must not be treated as Beacon release entry points.

- [Container distribution](docker/python/README.md)

## Profiling HTTP export in 1.2.7

```sh
export OTEL_PROFILING_ENABLED=true
export OTEL_PROFILING_EXPORTER=http
export OTEL_PROFILING_ENDPOINT=http://127.0.0.1:9529/profiling/v1/input
```

See [1.2.7 release notes](releases/1.2.7.md) for migration from 1.2.6. The
`http` uploader retains the existing multipart/pprof contract. The `otlp` name
is reserved for future environment-selected OTLP Profiles support.
