#!/usr/bin/env python3
"""Generate Security bindings offline from the vendored, pinned proto files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[2]
PROTO_ROOT = ROOT / "beacon/proto"
OUTPUT = ROOT / "beacon-otel/src/beacon_security/proto"
PACKAGE = "beacon_security.proto"


def generate(destination: Path) -> None:
    for package, expected in (
        ("grpcio-tools", "1.78.0"),
        ("grpcio", "1.78.0"),
        ("protobuf", "6.33.6"),
    ):
        if version(package) != expected:
            raise ValueError(f"Generation requires {package}=={expected}")

    contract = json.loads(
        (ROOT / "beacon/security-migration.lock.json").read_text(
            encoding="utf-8"
        )
    )["contract"]
    sources = contract["protoSha256"]
    actual = {
        path.relative_to(PROTO_ROOT).as_posix()
        for path in PROTO_ROOT.rglob("*.proto")
    }
    if actual != set(sources):
        raise ValueError("Security proto source files differ from lock")
    for name, expected in sources.items():
        if (
            hashlib.sha256((PROTO_ROOT / name).read_bytes()).hexdigest()
            != expected
        ):
            raise ValueError(
                f"Security proto differs from pinned contract: {name}"
            )

    result = protoc.main(
        [
            "grpc_tools.protoc",
            f"--proto_path={PROTO_ROOT}",
            f"--python_out={destination}",
            f"--grpc_python_out={destination}",
            *sorted(sources),
        ]
    )
    if result:
        raise RuntimeError(f"protoc failed with exit code {result}")
    for path in sorted(destination.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        source = re.sub(
            r"^from beacon\.security\.v1 import ",
            f"from {PACKAGE}.beacon.security.v1 import ",
            source,
            flags=re.MULTILINE,
        )
        # Message classes must have importable module names (e.g. for pickle).
        source = re.sub(
            r"'beacon\.security\.v1\.(\w+_pb2)'",
            rf"'{PACKAGE}.beacon.security.v1.\1'",
            source,
        )
        path.write_text(source, encoding="utf-8")
        for parent in path.relative_to(destination).parents:
            (destination / parent / "__init__.py").write_text(
                '"""Generated Beacon Security protobuf package."""\n',
                encoding="utf-8",
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Fail if committed bindings drift"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        destination = Path(directory)
        generate(destination)
        expected = {
            path.relative_to(destination): path.read_bytes()
            for path in destination.rglob("*.py")
        }
        actual = {
            path.relative_to(OUTPUT): path.read_bytes()
            for path in OUTPUT.rglob("*.py")
        }
        if args.check:
            if actual != expected:
                sys.exit(
                    "Security bindings drift; run "
                    "python beacon/scripts/generate-security-proto.py"
                )
        else:
            for name in actual.keys() - expected.keys():
                (OUTPUT / name).unlink()
            for name, content in expected.items():
                path = OUTPUT / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)


if __name__ == "__main__":
    main()
