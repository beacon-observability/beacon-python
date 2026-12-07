# Beacon Security protobuf sources

The files under `beacon/security/v1/` are copied byte for byte from
[`beacon-spec` at `6135e24ed8a9926a58212a5ad41fd0056d5e610c`](https://github.com/beacon-observability/beacon-spec/tree/6135e24ed8a9926a58212a5ad41fd0056d5e610c/proto/beacon/security/v1).
They are the source of truth for the generated Python bindings. Their SHA-256
digests and the generated artifact digests are recorded in
`beacon/security-migration.lock.json`; the packaged pin includes
`wireProfile=beacon-security-proto-v1`. Update the spec first when changing the
wire contract. Do not edit these sources or generated bindings by hand.

Install the development-only compiler once, then regenerate without network
access or a sibling spec checkout:

```sh
uv venv .security-proto-env
uv pip install --python .security-proto-env/bin/python -r beacon/requirements-security-proto.txt
.security-proto-env/bin/python beacon/scripts/generate-security-proto.py
.security-proto-env/bin/python beacon/scripts/generate-security-proto.py --check
python beacon/scripts/check-version.py
```

The compiler and its protobuf/gRPC dependencies are pinned. Generation rewrites
Python imports and message module names into `beacon_security.proto`, preserving
the protobuf package and gRPC method names. `--check` compares the complete file
set and contents against a fresh temporary generation. Version checks also
validate the source and generated artifact digests, including wheel contents.
When deliberately updating the pin or generator, review the regenerated output
and update the digests in the migration lock.

Wheel builds and protobuf message serialization do not require `protoc` or
`grpcio-tools`. Generated gRPC stubs require `grpcio>=1.78.0`, currently installed
by the existing OTLP dependencies. A dedicated Security gRPC dependency policy
will be established with the gRPC transport implementation.

This adds the generated wire contract only. Runtime event mapping, transports,
and SBOM publication remain subsequent phases of issue #87. The existing
`exportProfile` and JSON schema digests still describe the current runtime log
binding and local diagnostics; `wireProfile` identifies the new generated
contract independently.
