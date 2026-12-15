# Python Security wire fixtures

The [pinned specification](https://github.com/beacon-observability/beacon-spec/tree/bed177330af64af71d044e78f0533bd57c7ae4a8/test-vectors/security-wire-v1)
owns the manifest, 33 request/response pairs, snapshot hash vectors,
partial-success cases and receiver scenarios. Copy the data files together
when updating the spec pin. Regenerate bindings using the instructions in
[beacon/proto](../../../../../beacon/proto/README.md).

Run the wire tests against an installed wheel with Logs disabled. Each request
uses a fresh receiver for its expected response. Only the scenarios share
receiver state between steps. Unknown additive fields may be ignored.
