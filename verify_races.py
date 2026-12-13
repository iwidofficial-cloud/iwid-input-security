"""Repeat 100 single-use races across 8 independent SQLite connections."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

from iwid_cli import EXAMPLE
from iwid_keyguard import Binding, BoxKey, Denied, Guard, Request, approve, public, signing_key


def race(pool: ThreadPoolExecutor, guards: list[Guard], binding: Binding, reply: str) -> int:
    gate = Barrier(len(guards), timeout=15)
    checks = []

    def check(data: bytes, request: Request) -> bool:
        checks.append(request.binding)
        return data == b"TEST"

    def handle(g: Guard) -> int:
        gate.wait()
        try:
            receipt = g.consume(reply, binding=binding, expected=EXAMPLE, check_field=check)
            assert receipt.operation == binding.operation
            return 1
        except Denied as exc:
            assert str(exc) == "inactive"
            return 0

    winners = sum(pool.map(handle, guards))
    assert winners == 1 and checks == [binding]
    assert guards[0].status("trial", binding.operation) == "accepted"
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

        def connect() -> Guard:
            return Guard(path, service="demo.invalid", issuer=issuer, receiver=receiver)

        guards = [stack.enter_context(connect()) for _ in range(8)]
        primary = guards[0]
        dev = signing_key()
        pk = public(dev.public_key())
        primary.enroll("trial", pk)
        approvals = duplicates = 0
        for i in range(100):
            binding = Binding("trial", "local", f"b{i}", "marker")
            req = primary.issue(binding, EXAMPLE, device=pk)
            reply = approve(
                req,
                trust=primary.trust,
                device=dev,
                binding=binding,
                expected=EXAMPLE,
                field=b"TEST",
                confirm=lambda _: True,
            )
            winners = race(pool, guards, binding, reply)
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
            assert all(verify.status("trial", f"b{i}") == "accepted" for i in range(100))
        print("100 committed operations present on independent reopen")


if __name__ == "__main__":
    main()
