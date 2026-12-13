"""Behavioral tests with generated keys and synthetic markers only."""

import concurrent.futures
import json
import os
import secrets
import sqlite3
import subprocess
import threading
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from iwid_cli import EXAMPLE
from iwid_input_security import Binding, BoxKey, Denied, Guard, approve, public, signing_key
from iwid_protocol import (
    FIELD,
    ISSUE,
    ORDER,
    SIGN,
    SUITE,
    b64,
    digest,
    field_value,
    inspect,
    sign,
    unpack,
    wire,
)

HERE = Path(__file__).resolve().parent
PIN = b"NOT-A-REAL-SECRET"
CTX = Binding("user", "session-42", "order-2026", "demo-field")


@pytest.fixture()
def flow(tmp_path):
    key, handset, receiver = signing_key(), signing_key(), BoxKey.generate()
    state = SimpleNamespace(
        now=1800000000,
        user="user",
        handset=handset,
        pub=public(handset.public_key()),
        issuer=key,
        receiver=receiver,
        db=tmp_path / "shared.db",
    )
    state.open = lambda: Guard(
        state.db, service="demo.invalid", issuer=key, receiver=receiver, clock=lambda: state.now
    )
    with state.open() as g:
        state.g = g
        g.enroll(state.user, state.pub)
        state.issue = lambda: g.issue(CTX, EXAMPLE, device=state.pub)
        state.p = state.issue()
        state.args = {
            "trust": g.trust,
            "device": handset,
            "expected": EXAMPLE,
            "binding": CTX,
            "field": PIN,
            "confirm": lambda r: True,
            "clock": lambda: state.now,
        }
        state.r = approve(state.p, **state.args)
        state.options = {
            "binding": CTX,
            "expected": EXAMPLE,
            "check_field": lambda value, _: secrets.compare_digest(value, PIN),
        }
        state.submit = lambda r: g.consume(r, **state.options)
        yield state


def test_fresh_boxes_and_replay(flow):
    f = flow
    new = approve(f.p, **f.args)
    assert len(unpack(new.split(".")[3])) == 112
    assert new.split(".")[3] != f.r.split(".")[3]
    assert f.submit(f.r).intent == EXAMPLE
    assert f.g.status(f.user, CTX.operation) == "accepted"
    for packet in (new, f.r):
        with pytest.raises(Denied, match="inactive"):
            f.submit(packet)
    with pytest.raises(Denied):
        f.issue()
    with pytest.raises(Denied):
        f.g.cancel(CTX, f.p)
    with f.open() as fresh:
        assert fresh.status(f.user, CTX.operation) == "accepted"
        with pytest.raises(Denied):
            fresh.consume(f.r, **f.options)


@pytest.mark.parametrize(
    "update",
    [
        {"account": "DEMO-B-0417"},
        {"source": "DEMO-S-0072"},
        {"bank": "다른은행"},
        {"amount": "2500000"},
        {"name": "가람상사"},
        {"fee": "500"},
    ],
)
def test_independent_intent(flow, update):
    f = flow
    edited = replace(EXAMPLE, **update)
    with pytest.raises(Denied, match="mismatch"):
        approve(
            f.p, **(f.args | {"expected": edited, "confirm": lambda _: pytest.fail("early prompt")})
        )
    with pytest.raises(Denied):
        f.g.consume(f.r, **(f.options | {"expected": edited}))


@pytest.mark.parametrize("key", ["user", "session", "operation", "field"])
def test_session_and_role_binding(flow, key):
    f = flow
    other = replace(CTX, **{key: "different"})
    with pytest.raises(Denied):
        f.g.consume(f.r, **(f.options | {"binding": other}))
    with pytest.raises(Denied):
        approve(f.p, **(f.args | {"binding": other}))


@pytest.mark.parametrize(
    "change",
    [
        {"amount": "0"},
        {"amount": "025"},
        {"amount": 25},
        {"amount": "25.0"},
        {"amount": "9000000000000"},
        {"amount": "２５"},
        {"name": "다른\u202e곳"},
        {"account": "123\n"},
        {"account": "lower"},
        {"name": "한"},
        {"fee": "-2"},
        {"fee": "0000"},
    ],
)
def test_input_policy(change):
    with pytest.raises(Denied):
        replace(EXAMPLE, **change)


@pytest.mark.parametrize("i", range(5))
def test_each_envelope_part(flow, i):
    f = flow
    parts = f.r.split(".")
    parts[i] = ("A" if parts[i][0] != "A" else "B") + parts[i][1:]
    with pytest.raises(Denied):
        f.submit(".".join(parts))
    assert f.g.status(f.user, CTX.operation) == "pending"


def test_trust_identity(flow):
    f = flow
    for replacement in [
        {"issuer": public(signing_key().public_key())},
        {"receiver": b64(BoxKey.generate().public_key().public_bytes_raw())},
        {"service": "another.invalid"},
    ]:
        with pytest.raises(Denied):
            approve(f.p, **(f.args | {"trust": replace(f.g.trust, **replacement)}))
    with pytest.raises(Denied):
        approve(f.p, **(f.args | {"device": signing_key()}))
    with pytest.raises(Denied):
        f.g.enroll("other", f.pub)
    with pytest.raises(Denied):
        f.g.enroll("user", f.g.trust.issuer)
    with pytest.raises(Denied):
        Guard(f.db, service="demo.invalid", issuer=signing_key(), receiver=f.receiver)


def test_unusable_authority_and_device_keys(flow):
    with pytest.raises(Denied, match="key"):
        flow.g.enroll("user", b64(b"\x04" + bytes(64)))
    with pytest.raises(Denied, match="receiver"):
        replace(flow.g.trust, receiver=b64(bytes(32)))


def test_provider_failure_cannot_create_a_reply(flow, monkeypatch):
    class Unavailable:
        def encrypt(self, *args):
            raise ValueError

    monkeypatch.setattr("iwid_protocol.SUITE", Unavailable())
    with pytest.raises(Denied, match="encryption"):
        approve(flow.p, **flow.args)
    assert flow.g.status(flow.user, CTX.operation) == "pending"


def test_noncanonical_signature_and_wire(flow):
    f = flow
    parts = f.r.split(".")
    sig = unpack(parts[-1])
    twin = b64(sig[:32] + (ORDER - int.from_bytes(sig[32:])).to_bytes(32))
    for x in [
        ".".join(parts[:-1] + [twin]),
        f.r + ".",
        f.r + "=",
        f.r + " ",
        "x" * 3073,
        "",
        None,
        ". ".join(parts),
        f.p + ".X.Y",
        "KG1.A.A.A.A",
    ]:
        with pytest.raises(Denied):
            f.submit(x)
    values = json.loads(unpack(parts[1]))
    for bad in [
        wire(["basic", *values[1:]]),
        wire(values + ["extension"]),
        wire(values).replace(b",", b", "),
        b"{}",
        b"NaN",
        b"[]",
        b"\xff",
    ]:
        altered = "KG1." + b64(bad) + "." + sign(f.issuer, ISSUE + bad)
        with pytest.raises(Denied):
            inspect(altered, f.g.trust)


@pytest.mark.parametrize("v", [None, 0, 1, False, "true"])
def test_consent_and_checker_require_true(flow, v):
    f = flow
    with pytest.raises(Denied, match="cancelled"):
        approve(f.p, **(f.args | {"confirm": lambda _: v}))
    with pytest.raises(Denied, match="field"):
        f.g.consume(f.r, **(f.options | {"check_field": lambda *_: v}))
    assert f.g.status(f.user, CTX.operation) == "denied"
    with pytest.raises(Denied):
        f.submit(f.r)


def test_wrong_field_is_terminal(flow):
    f = flow
    with pytest.raises(Denied):
        f.submit(approve(f.p, **(f.args | {"field": b"different"})))
    with pytest.raises(Denied):
        f.submit(f.r)
    for value in [b"", b"a" * 64, "abc"]:
        with pytest.raises(Denied):
            approve(f.p, **(f.args | {"field": value}))
    for value in [bytes(64), bytes([1]) * 64, bytes(63)]:
        with pytest.raises(Denied):
            field_value(value)


def test_hpke_context_with_valid_device_signature(flow):
    f = flow
    ref = digest(f.p.encode("ascii"))
    box = SUITE.encrypt(
        b"\x01x" + bytes(62), f.receiver.public_key(), FIELD + secrets.token_bytes(32)
    )
    with pytest.raises(Denied, match="field"):
        f.submit(f.p + "." + b64(box) + "." + sign(f.handset, SIGN + ref + box))
    assert f.g.status(f.user, CTX.operation) == "pending"


def test_supersession_and_cancel(flow):
    f = flow
    new = f.g.issue(CTX, EXAMPLE, device=f.pub, replaces=f.p)
    with pytest.raises(Denied):
        f.submit(f.r)
    with pytest.raises(Denied):
        f.g.cancel(CTX, f.p)
    f.g.cancel(CTX, new)
    with pytest.raises(Denied):
        f.submit(approve(new, **f.args))
    with pytest.raises(Denied):
        f.g.issue(CTX, EXAMPLE, device=f.pub, replaces=new)


def test_reissue_cannot_redirect_a_business_operation(flow):
    f = flow
    for binding, intent in [
        (replace(CTX, session="other-session"), EXAMPLE),
        (replace(CTX, field="other-field"), EXAMPLE),
        (CTX, replace(EXAMPLE, fee="500")),
        (CTX, replace(EXAMPLE, account="DEMO-B-0417")),
    ]:
        with pytest.raises(Denied, match="replacement"):
            f.g.issue(binding, intent, device=f.pub, replaces=f.p)
    assert f.submit(f.r).operation == CTX.operation


def test_revoke_after_signing(flow):
    f = flow
    f.g.revoke(f.user, f.pub)
    assert f.g.status(f.user, CTX.operation) == "cancelled"
    with pytest.raises(Denied):
        f.submit(f.r)
    with pytest.raises(Denied):
        f.g.enroll(f.user, f.pub)


def test_expiry_and_clock_boundary(flow):
    f = flow
    start = f.now
    for t in (start - 1, start + 90, start + 91):
        f.now = t
        with pytest.raises(Denied):
            f.submit(f.r)
        with pytest.raises(Denied):
            approve(f.p, **f.args)
    assert f.g.status(f.user, CTX.operation) == "expired"


def test_expiry_while_user_or_validator_is_busy(flow):
    f = flow

    def slow(*args):
        f.now += 90
        return True

    with pytest.raises(Denied):
        approve(f.p, **(f.args | {"confirm": slow}))
    f.now -= 90
    with pytest.raises(Denied):
        f.g.consume(f.r, **(f.options | {"check_field": slow}))
    assert f.g.status(f.user, CTX.operation) == "expired"


def test_callback_rollback_and_persistence(flow):
    f = flow

    def unavailable(*args):
        raise TimeoutError

    with pytest.raises(TimeoutError):
        f.g.consume(f.r, **(f.options | {"check_field": unavailable}))
    assert f.g.status(f.user, CTX.operation) == "pending"
    with sqlite3.connect(f.db) as db:
        db.execute(
            "CREATE TRIGGER broken BEFORE UPDATE ON requests BEGIN SELECT RAISE(ABORT,'simulated'); END;"
        )
        with pytest.raises(sqlite3.IntegrityError):
            f.submit(f.r)
        db.execute("DROP TRIGGER broken")
    db.close()
    assert f.g.status(f.user, CTX.operation) == "pending"
    f.submit(f.r)
    for file in f.db.parent.glob("shared.db*"):
        data = file.read_bytes()
        for plain in (
            PIN,
            EXAMPLE.account.encode(),
            EXAMPLE.name.encode(),
            CTX.session.encode(),
            f.r.encode(),
        ):
            assert plain not in data


def test_eight_independent_writers(flow):
    f = flow
    barrier = threading.Barrier(8, timeout=20)

    def contender(_):
        with f.open() as other:
            barrier.wait()
            try:
                other.consume(f.r, **f.options)
                return 1
            except Denied as e:
                assert str(e) == "inactive"
                return 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(contender, range(8))) == 1


def test_webcrypto_interop(tmp_path):
    if not (HERE / "node_modules" / "@hpke" / "core").exists():
        if os.environ.get("KG_REQUIRE_WEB") == "1":
            pytest.fail("Run npm ci first")
        pytest.skip("Run npm ci for Web Crypto interop")
    with subprocess.Popen(
        ["node", "test_client.mjs", "bridge"],
        cwd=HERE,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    ) as peer:
        device = json.loads(peer.stdout.readline())["device"]
        with Guard(
            tmp_path / "interop.db",
            service="demo.invalid",
            issuer=signing_key(),
            receiver=BoxKey.generate(),
        ) as g:
            g.enroll(CTX.user, device)
            packet = g.issue(CTX, EXAMPLE, device=device)
            data = {
                "packet": packet,
                "binding": asdict(CTX),
                "expected": asdict(EXAMPLE),
                "trust": asdict(g.trust),
                "marker": PIN.decode(),
            }
            out, _ = peer.communicate(json.dumps(data) + "\n", timeout=20)
            assert peer.returncode == 0
            received = json.loads(out)["reply"]
            receipt = g.consume(
                received, binding=CTX, expected=EXAMPLE, check_field=lambda v, _: v == PIN
            )
            assert receipt.intent == EXAMPLE
