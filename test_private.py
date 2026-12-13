"""KG2 synthetic privacy, authority and failure tests."""

import secrets
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier
from types import SimpleNamespace

import pytest

from iwid_cli import EXAMPLE
from iwid_input_security import BoxKey, Guard, signing_key
from iwid_private import (
    Binding,
    Denied,
    Device,
    PrivateGuard,
    approve_private,
    review_private,
)
from iwid_protocol import SUITE, b64, sign, unpack
from iwid_sealed import DELIVER, ISSUE2, SIGN2

BINDING = Binding("fixture-owner", "fixture-session", "fixture-operation", "fixture-field")
INPUT = b"fixture-generated-field"


@pytest.fixture()
def flow(tmp_path):
    f = SimpleNamespace(a=Device(), b=Device(), now=1_800_000_000, db=tmp_path / "private.sqlite")
    f.config = {
        "issuer": signing_key(),
        "receiver": BoxKey.generate(),
        "index_key": secrets.token_bytes(32),
        "service": "sandbox.invalid",
        "dual_from": 250000,
        "clock": lambda: f.now,
    }
    f.open = lambda: PrivateGuard(f.db, **f.config)
    with f.open() as g:
        f.g = g
        for d in (f.a, f.b):
            g.enroll(BINDING.user, d.address)
        f.keys = {"device": f.a.address, "reviewer": f.b.address}
        f.job = g.issue(BINDING, EXAMPLE, **f.keys)
        f.mode = {
            "trust": g.trust,
            "expected": EXAMPLE,
            "binding": BINDING,
            "clock": lambda: f.now,
            "confirm": lambda _: True,
        }
        f.read = {"device": f.a, "paired": True, "read_field": lambda: INPUT}
        f.sign = lambda: approve_private(f.job.primary, **f.mode, **f.read)
        f.reply = f.sign()
        f.review = review_private(f.job.review, device=f.b, **f.mode)
        f.args = dict(
            binding=BINDING,
            expected=EXAMPLE,
            review=f.review,
            **f.keys,
            check_field=lambda value: value == INPUT,
        )
        f.send = lambda: g.consume(f.reply, **f.args)
        f.state = lambda: g.outcome(BINDING, EXAMPLE, f.job.primary)
        yield f


def test_login_free_fixture_check_and_response_recovery(flow):
    f = flow
    assert f.state() == "pending"
    assert f.send().intent == EXAMPLE
    assert f.state() == "accepted"
    with f.open() as other:
        assert other.outcome(BINDING, EXAMPLE, f.job.primary) == "accepted"
        with pytest.raises(Denied):
            other.consume(f.reply, **f.args)
    with pytest.raises(Denied):
        f.g.cancel(BINDING, EXAMPLE, f.job.primary)
    with pytest.raises(Denied):
        f.g.outcome(replace(BINDING, session="unrelated"), EXAMPLE, f.job.primary)
    with pytest.raises(Denied):
        f.g.outcome(BINDING, replace(EXAMPLE, fee="1"), f.job.primary)


def test_fixed_size_and_private_storage(flow):
    f = flow
    assert (len(f.job.primary), len(f.job.review), len(f.reply), len(f.review)) == (
        1604,
        1604,
        285,
        134,
    )
    assert f.job.primary != f.job.review
    assert f.reply != f.sign()
    receipt = f.send()
    blobs = [p.read_bytes() for p in f.db.parent.glob("private.sqlite*")]
    blobs += [unpack(p.split(".")[1]) for p in (f.job.primary, f.job.review)]
    blobs += [
        f.reply.encode(),
        f.review.encode(),
        repr((f.a, BINDING, EXAMPLE, f.g.trust, f.job, receipt)).encode(),
    ]
    for value in (
        EXAMPLE.source,
        EXAMPLE.account,
        EXAMPLE.name,
        EXAMPLE.bank,
        BINDING.user,
        BINDING.session,
        BINDING.operation,
        BINDING.field,
        f.a.address,
        f.b.address,
        f.g.trust.issuer,
        f.g.trust.receiver,
        f.g.trust.service,
        INPUT.decode(),
    ):
        assert all(value.encode() not in b for b in blobs)
    for value in (
        f.config["index_key"],
        f.config["receiver"].private_bytes_raw(),
        f.a.inbox.private_bytes_raw(),
    ):
        assert all(value not in b for b in blobs)


def test_largest_accepted_intent_and_smallest_are_equal_length(flow):
    f = flow
    tiny = replace(EXAMPLE, amount="1", source="ABC", account="XYZ", bank="A", name="B")
    big = replace(
        EXAMPLE,
        source="X" * 40,
        account="Y" * 40,
        name="가" * 40,
        bank="나" * 40,
        amount="9" * 12,
        fee="9" * 12,
    )
    binding = Binding("a" * 64, "s" * 64, "o" * 64, "f" * 64)
    with PrivateGuard(":memory:", **(f.config | {"service": "t" * 64})) as g:
        g.enroll(binding.user, f.a.address)
        g.enroll(binding.user, f.b.address)
        one = g.issue(replace(binding, operation="x"), tiny, device=f.a.address)
        two = g.issue(binding, big, **f.keys)
        assert len(two.primary) == len(one.primary) == 1604
        assert one.review is None
        approve_private(
            two.primary,
            **(f.mode | {"trust": g.trust, "expected": big, "binding": binding}),
            **f.read,
        )


@pytest.mark.parametrize(
    "which", ["first", "second", "both", "none", "changed", "other-review", "swapped", "wrong-box"]
)
def test_two_consent_policy(flow, which):
    f = flow
    updates = {
        "first": {"review": None},
        "second": {"reviewer": None},
        "both": {"review": None, "reviewer": None},
        "none": {"review": ""},
        "changed": {"expected": replace(EXAMPLE, fee="1")},
        "other-review": {"review": f.reply},
        "swapped": {"device": f.b.address, "reviewer": f.a.address},
        "wrong-box": {"reviewer": Device(f.b.signer).address},
    }
    with pytest.raises(Denied):
        f.g.consume(
            f.reply,
            **(f.args | updates[which] | {"check_field": lambda _: pytest.fail("early check")}),
        )
    assert f.state() == "pending"


@pytest.mark.parametrize("item", ["device", "reviewer"])
def test_revoked_after_consent(flow, item):
    f = flow
    with f.open() as other:
        other.revoke(BINDING.user, f.keys[item])
    with pytest.raises(Denied):
        f.send()
    assert f.state() == "cancelled"
    with pytest.raises(Denied):
        f.g.enroll(BINDING.user, f.keys[item])


def test_roles_and_threshold_include_fees(flow):
    f = flow
    near = replace(EXAMPLE, amount="249999", fee="1")
    ctx = replace(BINDING, operation="boundary")
    for kwargs in ({"device": f.a.address}, {"device": f.a.address, "reviewer": f.a.address}):
        with pytest.raises(Denied):
            f.g.issue(ctx, near, **kwargs)
    for d in (
        Device(f.a.signer),
        Device(inbox=f.b.inbox),
        Device(f.config["issuer"]),
        Device(inbox=f.config["receiver"]),
    ):
        with pytest.raises(Denied):
            f.g.enroll(BINDING.user, d.address)
    with pytest.raises(Denied):
        f.g.enroll("alternate", f.b.address)
    with pytest.raises(Denied):
        f.g.enroll("alternate", ".".join(["KD2", Device().address.split(".")[1], b64(bytes(32))]))
    small = replace(near, fee="0")
    job = f.g.issue(ctx, small, device=f.a.address)
    options = f.mode | {"binding": ctx, "expected": small}
    reply = approve_private(job.primary, **options, **(f.read | {"paired": False}))
    args = {
        "device": f.a.address,
        "binding": ctx,
        "expected": small,
        "check_field": lambda v: v == INPUT,
    }
    with pytest.raises(Denied):
        f.g.consume(reply, **args, review=f.review, reviewer=f.b.address)
    assert f.g.consume(reply, **args).intent == small


def test_cancel_and_replacement_are_bound_to_original(flow):
    f = flow
    with pytest.raises(Denied):
        f.g.issue(BINDING, EXAMPLE, **f.keys)
    with pytest.raises(Denied):
        f.g.issue(BINDING, replace(EXAMPLE, name="B"), replaces=f.job.primary, **f.keys)
    new = f.g.issue(BINDING, EXAMPLE, replaces=f.job.primary, **f.keys)
    assert new.reference != f.job.reference
    with pytest.raises(Denied):
        f.send()
    with pytest.raises(Denied):
        f.state()
    with pytest.raises(Denied):
        f.g.cancel(BINDING, EXAMPLE, f.job.primary)
    current = approve_private(new.primary, **f.mode, **f.read)
    with pytest.raises(Denied):
        f.g.consume(current, **f.args)
    f.g.cancel(BINDING, EXAMPLE, new.primary)
    assert f.g.outcome(BINDING, EXAMPLE, new.primary) == "cancelled"
    with pytest.raises(Denied):
        f.g.issue(BINDING, EXAMPLE, **f.keys, replaces=new.primary)


def test_redirection_and_downgrade_before_read(flow):
    f = flow
    reads = []

    def early():
        reads.append(1)
        return INPUT

    for update in [
        {"device": f.b},
        {"device": Device(inbox=f.a.inbox)},
        {"binding": replace(BINDING, session="other")},
        {"expected": replace(EXAMPLE, amount="999")},
        {"paired": False},
        {"trust": replace(f.g.trust, service="other")},
        {"confirm": lambda _: 1},
        {"trust": replace(f.g.trust, issuer=Device().address.split(".")[1])},
    ]:
        with pytest.raises(Denied):
            approve_private(f.job.primary, **(f.mode | f.read | {"read_field": early} | update))
    for packet in ("KG1." + f.job.primary[4:], f.job.review, f.job.primary + "=", f.reply, None):
        with pytest.raises(Denied):
            approve_private(packet, **(f.mode | f.read | {"read_field": early}))
    with pytest.raises(Denied):
        review_private(f.job.primary, device=f.a, **f.mode)
    assert not reads


@pytest.mark.parametrize(
    "target", ["primary", "secondary", "ref", "box", "signature", "review", "review-ref"]
)
def test_envelope_integrity(flow, target):
    f = flow

    def change(s, i):
        parts = s.split(".")
        v = unpack(parts[i])
        parts[i] = b64(bytes([v[0] ^ 1]) + v[1:])
        return ".".join(parts)

    with pytest.raises(Denied):
        if target == "primary":
            approve_private(change(f.job.primary, 1), **f.mode, **f.read)
        elif target == "secondary":
            review_private(change(f.job.review, 1), device=f.b, **f.mode)
        elif target.startswith("review"):
            f.g.consume(
                f.reply,
                **(f.args | {"review": change(f.review, 1 if target == "review-ref" else 2)}),
            )
        else:
            f.g.consume(change(f.reply, {"ref": 1, "box": 2, "signature": 3}[target]), **f.args)
    assert f.state() == "pending"


def test_cooldown_survives_restart_and_enforces_owner_scope(flow):
    f = flow
    for i in range(5):
        ctx = replace(BINDING, operation=f"trial-{i}")
        intent = replace(EXAMPLE, amount="1")
        job = f.g.issue(ctx, intent, device=f.a.address)
        reply = approve_private(
            job.primary,
            **(f.mode | {"binding": ctx, "expected": intent}),
            **(f.read | {"paired": False}),
        )
        with pytest.raises(Denied, match="field"):
            f.g.consume(
                reply, device=f.a.address, binding=ctx, expected=intent, check_field=lambda _: 1
            )
        assert f.g.outcome(ctx, intent, job.primary) == "denied"
    with f.open() as g:
        with pytest.raises(Denied, match="cooldown"):
            g.issue(replace(BINDING, operation="next"), EXAMPLE, **f.keys)
        with pytest.raises(Denied, match="cooldown"):
            g.consume(f.reply, **f.args)
        other = Device()
        g.enroll("other", other.address)
        g.issue(
            replace(BINDING, user="other", operation="independent"), intent, device=other.address
        )
    f.now += 60
    assert f.send().intent == EXAMPLE


def test_authority_and_storage_separation(flow):
    f = flow
    for update in (
        {"index_key": secrets.token_bytes(32)},
        {"index_key": bytes(32)},
        {"dual_from": 1},
        {"issuer": signing_key()},
        {"receiver": BoxKey.generate()},
        {"service": "other"},
    ):
        with pytest.raises(Denied):
            PrivateGuard(f.db, **(f.config | update))
    old = {k: f.config[k] for k in ("service", "issuer", "receiver")}
    with pytest.raises(Denied, match="storage"):
        Guard(f.db, **old)
    legacy = f.db.parent / "legacy.sqlite"
    with Guard(legacy, **old):
        pass
    with pytest.raises(Denied, match="storage"):
        PrivateGuard(legacy, **f.config)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE approvals SET state='accepted'",
        "UPDATE approvals SET expires=expires+10",
        "UPDATE registered SET active=0",
        "UPDATE approvals SET reviewer=''",
    ],
)
def test_edited_records_fail_closed(flow, sql):
    f = flow
    db = sqlite3.connect(f.db, isolation_level=None)
    try:
        db.execute(sql)
    finally:
        db.close()
    with pytest.raises(Denied, match="integrity"):
        f.state()
    with pytest.raises(Denied):
        f.send()


def test_checker_exception_expiry_and_rollback(flow):
    f = flow

    def offline(_):
        raise TimeoutError()

    with pytest.raises(TimeoutError):
        f.g.consume(f.reply, **(f.args | {"check_field": offline}))
    assert f.state() == "pending"

    def late(_):
        f.now += 90
        return True

    with pytest.raises(Denied, match="expired"):
        f.g.consume(f.reply, **(f.args | {"check_field": late}))
    assert f.state() == "expired"
    with pytest.raises(Denied, match="expired"):
        f.sign()


def test_independent_writers_check_only_once(flow):
    f = flow
    barrier = Barrier(8, timeout=20)
    calls = []

    def run(_):
        with f.open() as server:
            barrier.wait()
            try:
                server.consume(
                    f.reply, **(f.args | {"check_field": lambda v: calls.append(v) is None})
                )
                return True
            except Denied as exc:
                assert str(exc) == "inactive"
                return False

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(run, range(8))) == 1
    assert calls == [INPUT]


def test_cryptographic_provider_error_never_returns_a_response(flow, monkeypatch):
    class Unavailable:
        decrypt = staticmethod(SUITE.decrypt)

        @staticmethod
        def encrypt(*args):
            raise ValueError

    monkeypatch.setattr("iwid_sealed.SUITE", Unavailable())
    with pytest.raises(Denied, match="encryption"):
        flow.sign()
    with pytest.raises(Denied, match="encryption"):
        flow.g.issue(replace(BINDING, operation="new"), EXAMPLE, **flow.keys)
    assert flow.state() == "pending"


def test_issuer_format_failure_does_not_read_the_field(flow):
    f = flow
    raw = b"{"
    sig = unpack(sign(f.config["issuer"], ISSUE2 + raw))
    block = (len(raw).to_bytes(2) + raw + sig).ljust(1152, b"\0")
    bad = "KG2." + b64(SUITE.encrypt(block, f.a.inbox.public_key(), DELIVER))
    with pytest.raises(Denied, match="format"):
        approve_private(
            bad, **f.mode, **(f.read | {"read_field": lambda: pytest.fail("early input")})
        )


def test_authenticated_field_for_wrong_context_is_denied(flow):
    f = flow
    box = SUITE.encrypt(bytes(64), f.config["receiver"].public_key(), b"another-purpose")
    proof = sign(f.a.signer, SIGN2 + unpack(f.job.reference) + box)
    with pytest.raises(Denied, match="field"):
        f.g.consume(".".join(("KR2", f.job.reference, b64(box), proof)), **f.args)
    assert f.state() == "pending"


def test_invalid_database_is_closed_without_overwriting_file(flow):
    target = flow.db.with_name("bad.sqlite")
    sample = b"synthetic invalid file" * 40
    target.write_bytes(sample)
    with pytest.raises(sqlite3.DatabaseError):
        PrivateGuard(target, **flow.config)
    assert target.read_bytes() == sample
    target.rename(target.with_suffix(".closed"))


def test_unrelated_review_and_storage_write_failure(flow):
    f = flow
    other = replace(BINDING, operation="unrelated")
    second = f.g.issue(other, EXAMPLE, **f.keys)
    proof = review_private(second.review, device=f.b, **(f.mode | {"binding": other}))
    with pytest.raises(Denied, match="review"):
        f.g.consume(f.reply, **(f.args | {"review": proof}))
    db = sqlite3.connect(f.db, isolation_level=None)
    try:
        db.execute(
            "CREATE TRIGGER offline BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT,'fixture'); END"
        )
        with pytest.raises(sqlite3.IntegrityError):
            f.send()
        assert f.state() == "pending"
        db.execute("DROP TRIGGER offline")
    finally:
        db.close()
    assert f.send().intent == EXAMPLE
