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

from iwid_input_security import Binding, BoxKey, Denied, Intent, signing_key
from iwid_private import Device, PrivateGuard, approve_private, review_private

EXAMPLE = Intent("DEMO-S-0071", "모의은행", "DEMO-A-0417", "가람부품", "250000", "0")


def exercise(path: str, iterations: int, dual: bool = False) -> None:
    device = Device()
    reviewer = Device() if dual else None
    pk = device.address
    second = reviewer.address if reviewer else None
    with PrivateGuard(
        path,
        service="demo.invalid",
        issuer=signing_key(),
        receiver=BoxKey.generate(),
        index_key=secrets.token_bytes(32),
        dual_from=250000 if dual else 1000000,
    ) as server:
        server.enroll("demo-user", pk)
        if second:
            server.enroll("demo-user", second)
        marker = secrets.token_bytes(24)
        samples = []
        for n in range(iterations):
            ctx = Binding("demo-user", "example-session", f"test-{n}", "synthetic")
            started = time.perf_counter_ns()
            job = server.issue(ctx, EXAMPLE, device=pk, reviewer=second)
            issued = time.perf_counter_ns()
            # No UI in this benchmark. The sample expectation is an independent constant.
            reply = approve_private(
                job.primary,
                trust=server.trust,
                device=device,
                expected=EXAMPLE,
                binding=ctx,
                read_field=lambda: marker,
                paired=dual,
                confirm=lambda _: True,
            )
            review = None
            if reviewer and job.review:
                review = review_private(
                    job.review,
                    device=reviewer,
                    binding=ctx,
                    trust=server.trust,
                    expected=EXAMPLE,
                    confirm=lambda _: True,
                )
            signed = time.perf_counter_ns()
            receipt = server.consume(
                reply,
                binding=ctx,
                expected=EXAMPLE,
                device=pk,
                reviewer=second,
                review=review,
                check_field=lambda v: secrets.compare_digest(v, marker),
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
                device=pk,
                reviewer=second,
                review=review,
                check_field=lambda v: secrets.compare_digest(v, marker),
            )
        except Denied as e:
            if str(e) != "inactive":
                raise
        else:
            raise RuntimeError("duplicate accepted")
        print(
            f"KG2 | keys: {2 if dual else 1} | response bytes: {len(reply)} + {len(review or '')}"
        )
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
    parser.add_argument(
        "--dual", action="store_true", help="Require two separately enrolled key pairs"
    )
    args = parser.parse_args()
    if not 2 <= args.runs <= 100000:
        parser.error("runs must be 2 to 100000")
    n = args.runs if args.mode == "bench" else 1
    if args.disk:
        print("Storage: temporary SQLite file")
        with tempfile.TemporaryDirectory() as folder:
            exercise(str(Path(folder) / "test.sqlite"), n, args.dual)
    else:
        print("Storage: SQLite memory")
        exercise(":memory:", n, args.dual)


if __name__ == "__main__":
    main()
