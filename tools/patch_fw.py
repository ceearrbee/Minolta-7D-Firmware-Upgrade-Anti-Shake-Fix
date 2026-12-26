#!/usr/bin/env python3
import argparse
import hashlib
import shutil

from fw_defs import (
    ALL_TARGETS,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
    EXPECTED_BRD_SHA256,
    OUT_ROOT,
    RELEASE_TARGETS,
    STOCK_APP,
    STOCK_BRD,
    get_patches,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_target(name: str, stock_app: bytes, stock_brd: bytes) -> None:
    buf = bytearray(stock_app)
    print(f"Building target: {name}")
    for offset, expected, replacement, desc in get_patches(name, stock_app):
        actual = bytes(buf[offset : offset + len(expected)])
        if actual != expected:
            raise SystemExit(
                f"ERROR: mismatch at 0x{offset:08x} ({desc}): expected {expected.hex()}, got {actual.hex()}"
            )
        if len(expected) != len(replacement):
            raise SystemExit(f"ERROR: length mismatch for patch at 0x{offset:08x}")
        buf[offset : offset + len(replacement)] = replacement
        print(f"  PATCH 0x{offset:08x}: {expected.hex()} -> {replacement.hex()} ({desc})")

    out_dir = OUT_ROOT / name
    out_dir.mkdir(parents=True, exist_ok=True)
    out_app = out_dir / "km023.app"
    out_brd = out_dir / "km023.brd"
    out_app.write_bytes(buf)
    shutil.copy2(STOCK_BRD, out_brd)
    print(f"  OUT APP: {out_app} ({len(buf)} bytes, sha256={sha256_bytes(buf)})")
    print(f"  OUT BRD: {out_brd} ({len(stock_brd)} bytes, sha256={sha256_bytes(out_brd.read_bytes())})")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=[*ALL_TARGETS, "all", "release", "all-legacy"], required=True)
    args = parser.parse_args()

    stock_app = STOCK_APP.read_bytes()
    stock_brd = STOCK_BRD.read_bytes()
    if len(stock_app) != EXPECTED_APP_SIZE or sha256_bytes(stock_app) != EXPECTED_APP_SHA256:
        raise SystemExit("ERROR: stock km023.app size or SHA-256 mismatch")
    if sha256_bytes(stock_brd) != EXPECTED_BRD_SHA256:
        raise SystemExit("ERROR: stock km023.brd SHA-256 mismatch")

    if args.target in ("all", "release"):
        selected = list(RELEASE_TARGETS)
    elif args.target == "all-legacy":
        selected = list(ALL_TARGETS)
    else:
        selected = [args.target]
    for name in selected:
        build_target(name, stock_app, stock_brd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
