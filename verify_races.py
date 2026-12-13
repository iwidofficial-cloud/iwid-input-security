"""Repeat 100 single-use races across 8 independent SQLite connections."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from secrets import token_bytes
from tempfile import TemporaryDirectory
from threading import Barrier

from iwid_cli import EXAMPLE
from iwid_input_security import Binding, BoxKey, Denied, signing_key
from iwid_private import Device, PrivateGuard, approve_private, review_private


def race(
    pool: ThreadPoolExecutor,
    guards: list[PrivateGuard],
    binding: Binding,
    reply: str,
    review: str,
    device: str,
    reviewer: str,
    packet: str,
) -> int:
    gate = Barrier(len(guards), timeout=15)
    checks: list[bool] = []

    def check(data: bytes) -> bool:
        checks.append(True)
        return data == b"TEST"

    def handle(g: PrivateGuard) -> int:
        gate.wait()
        try:
            receipt = g.consume(
                reply,
                binding=binding,
                expected=EXAMPLE,
                check_field=check,
                device=device,
                reviewer=reviewer,
                review=review,
            )
            assert receipt.operation == binding.operation
            return 1
        except Denied as exc:
            assert str(exc) == "inactive"
            return 0

    winners = sum(pool.map(handle, guards))
    assert winners == 1 and checks == [True]
    assert guards[0].outcome(binding, EXAMPLE, packet) == "accepted"
    return winners


def main() -> None:
    if not __debug__:
        raise SystemExit("Run this verification without -O.")
    with (
        TemporaryDirectory() as work,
        ExitStack() as stack,
        ThreadPoolExecutor(max_workers=8) as pool,
    ):
        path = Path(work) / "trial.sqlite"
        issuer, receiver = signing_key(), BoxKey.generate()

        index = token_bytes(32)

        def connect() -> PrivateGuard:
            return PrivateGuard(
                path,
                service="demo.invalid",
                issuer=issuer,
                receiver=receiver,
                index_key=index,
                dual_from=1,
            )

        guards = [stack.enter_context(connect()) for _ in range(8)]
        primary = guards[0]
        dev, reviewer = Device(), Device()
        pk = dev.address
        primary.enroll("trial", reviewer.address)
        history = []
        primary.enroll("trial", pk)
        approvals = duplicates = 0
        for i in range(100):
            binding = Binding("trial", "local", f"b{i}", "marker")
            req = primary.issue(binding, EXAMPLE, device=pk, reviewer=reviewer.address)
            assert req.review is not None
            history.append((binding, req.primary))
            reply = approve_private(
                req.primary,
                paired=True,
                trust=primary.trust,
                device=dev,
                binding=binding,
                expected=EXAMPLE,
                read_field=lambda: b"TEST",
                confirm=lambda _: True,
            )
            review = review_private(
                req.review,
                trust=primary.trust,
                device=reviewer,
                binding=binding,
                expected=EXAMPLE,
                confirm=lambda _: True,
            )
            winners = race(pool, guards, binding, reply, review, pk, reviewer.address, req.primary)
            approvals += winners
            duplicates += 8 - winners
        print(
            "100 operations, 800 submissions,",
            approvals,
            "accepted,",
            duplicates,
            "duplicates rejected, no repeated field checks",
        )
        with connect() as verify:
            assert all(
                verify.outcome(ctx, EXAMPLE, packet) == "accepted" for ctx, packet in history
            )
        print("100 committed operations present on independent reopen")


if __name__ == "__main__":
    main()
