# Python Security wire fixtures

The protobuf definitions remain pinned to `proto_revision` in `manifest.json`.
Finding fixtures marked valid include the required `attack_evidence` message
with status `unknown`, `no_evidence`, or `suspected`. Minimal findings use
`unknown` with reason `analysis_unavailable`.

The missing-object, empty-status, and invalid-status fixtures are negative
cases. Invalid-ID and invalid-time fixtures retain valid attack evidence so
each isolates its named validation failure. JSON and deterministic protobuf
bytes describe the same request; response JSON describes receiver expectations.

These local expectations do not change the pinned protobuf field definitions.
