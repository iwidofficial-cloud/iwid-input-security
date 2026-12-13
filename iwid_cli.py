"""Offline demonstration and reproducible local benchmarks using synthetic data."""

from __future__ import annotations

import argparse
import math
import platform
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path

from iwid_keyguard import Binding, BoxKey, Denied, Guard, Intent, approve, public, signing_key

EXAMPLE = Intent("DEMO-S-0071", "모의은행", "DEMO-A-0417", "가람부품", "250000", "0")


def exercise(path: str, iterations: int) -> None:
    device = signing_key()
    pk = public(device.public_key())
    with Guard(
        path, service="demo.invalid", issuer=signing_key(), receiver=BoxKey.generate()
    ) as server:
        server.enroll("demo-user", pk)
        marker = secrets.token_bytes(24)
        samples = []
        for n in range(iterations):
            ctx = Binding("demo-user", "example-session", f"test-{n}", "synthetic")
            started = time.perf_counter_ns()
            packet = server.issue(ctx, EXAMPLE, device=pk)
            issued = time.perf_counter_ns()
            # No UI in this benchmark. The sample expectation is an independent constant.
            reply = approve(
                packet,
                trust=server.trust,
                device=device,
                expected=EXAMPLE,
                binding=ctx,
                field=marker,
                confirm=lambda _: True,
            )
            signed = time.perf_counter_ns()
            receipt = server.consume(
                reply,
                binding=ctx,
                expected=EXAMPLE,
                check_field=lambda v, _: secrets.compare_digest(v, marker),
            )
            finished = time.perf_counter_ns()
            if receipt.operation != ctx.operation:
                raise RuntimeError("unexpected receipt")
            samples.append(
                (issued - started, signed - issued, finished - signed, finished - started)
            )
        try:
            server.consume(
                reply,
                binding=ctx,
                expected=EXAMPLE,
                check_field=lambda v, _: secrets.compare_digest(v, marker),
            )
        except Denied as e:
            if str(e) != "inactive":
                raise
        else:
            raise RuntimeError("duplicate accepted")
        print(f"Accepted {iterations} synthetic operations. Duplicate refused. No payment.")
        if iterations > 1:
            print(
                f"{platform.system()} {platform.machine()} | Python {platform.python_version()} | SQLite {sqlite3.sqlite_version}"
            )
            for name, values in zip(("issue", "approve", "consume", "total"), zip(*samples)):
                times = sorted(x / 1_000_000 for x in values)
                print(
                    name,
                    *(
                        f"p{q}={times[math.ceil(q * iterations / 100) - 1]:.3f}ms"
                        for q in (50, 95, 99)
                    ),
                )
            print(f"serial core ops/s: {iterations * 1e9 / sum(r[3] for r in samples):.1f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["demo", "bench"], nargs="?", default="demo")
    parser.add_argument("--runs", type=int, default=500)
    parser.add_argument(
        "--disk", action="store_true", help="SQLite WAL, synchronous FULL, temporary local file"
    )
    args = parser.parse_args()
    if not 2 <= args.runs <= 100000:
        parser.error("runs must be 2 to 100000")
    n = args.runs if args.mode == "bench" else 1
    if args.disk:
        print("Storage: temporary SQLite file")
        with tempfile.TemporaryDirectory() as folder:
            exercise(str(Path(folder) / "test.sqlite"), n)
    else:
        print("Storage: SQLite memory")
        exercise(":memory:", n)


if __name__ == "__main__":
    main()
