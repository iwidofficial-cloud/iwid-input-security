"""KG2. Fixed-size private requests and role-specific responses."""

from __future__ import annotations

import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import astuple, dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from iwid_protocol import (
    MAX_AGE,
    SUITE,
    Binding,
    BoxKey,
    Denied,
    Intent,
    Request,
    SigningKey,
    Trust,
    b64,
    digest,
    field_block,
    public,
    require,
    sign,
    signing_key,
    unpack,
    verify,
    verify_key,
    wire,
)

ISSUE2 = b"IWID/KG2/issue:"
DELIVER = b"IWID/KG2/request:"
FIELD2 = b"IWID/KG2/field:"
SIGN2 = b"IWID/KG2/approve:"
REVIEW = b"IWID/KG2/review:"
BLOCK = 1152
PACKET_SIZE = 1604


def address(value: str) -> tuple[str, str]:
    require(type(value) is str and len(value) == 135, "address")
    parts = value.split(".")
    require(len(parts) == 3 and parts[0] == "KD2", "address")
    verify_key(parts[1])
    raw = unpack(parts[2], 32)
    require(int.from_bytes(raw, "little") < 2**255 - 19, "address")
    return parts[1], parts[2]


@dataclass(frozen=True, slots=True, repr=False)
class Device:
    """Keep private keys on the device. Only 'address' is for trusted enrollment."""

    signer: SigningKey = field(default_factory=signing_key)
    inbox: BoxKey = field(default_factory=BoxKey.generate)

    @property
    def address(self) -> str:
        return ".".join(
            (
                "KD2",
                public(self.signer.public_key()),
                b64(self.inbox.public_key().public_bytes_raw()),
            )
        )


def seal_request(
    trust: Trust,
    issuer: SigningKey,
    device: str,
    binding: Binding,
    intent: Intent,
    now: int,
    ttl: int,
    role: str,
) -> str:
    _, inbox = address(device)
    require(type(ttl) is int and 1 <= ttl <= MAX_AGE, "ttl")
    require(10**9 <= now < 10**10 - ttl, "clock")
    raw = wire(
        [
            role,
            trust.service,
            "transfer",
            "KRW",
            *astuple(binding),
            *astuple(intent),
            device,
            trust.receiver,
            b64(secrets.token_bytes(32)),
            str(now),
            str(now + ttl),
        ]
    )
    require(len(raw) <= BLOCK - 66)
    signed = len(raw).to_bytes(2) + raw + unpack(sign(issuer, ISSUE2 + raw), 64)
    try:
        enc = SUITE.encrypt(
            signed.ljust(BLOCK, b"\0"),
            X25519PublicKey.from_public_bytes(unpack(inbox, 32)),
            DELIVER,
        )
    except ValueError:
        raise Denied("encryption") from None
    return "KG2." + b64(enc)


def reference(packet: str) -> bytes:
    require(
        type(packet) is str and len(packet) == PACKET_SIZE and packet.startswith("KG2."), "packet"
    )
    unpack(packet[4:], BLOCK + 48)
    return digest(packet.encode("ascii"))


def _open(
    packet: str, trust: Trust, device: Device, expected: Intent, binding: Binding, role: str
) -> tuple[Request, bytes]:
    ref = reference(packet)
    try:
        plain = SUITE.decrypt(unpack(packet[4:]), device.inbox, DELIVER)
    except (ValueError, InvalidTag):
        raise Denied("packet") from None
    n = int.from_bytes(plain[:2])
    require(0 < n <= BLOCK - 66 and not any(plain[66 + n :]), "padding")
    raw = plain[2 : n + 2]
    verify(verify_key(trust.issuer), ISSUE2 + raw, b64(plain[n + 2 : n + 66]))
    try:
        p = json.loads(raw.decode("utf8"))
        require(type(p) is list and len(p) == 19 and all(type(v) is str for v in p))
        require(wire(p) == raw)
    except (ValueError, UnicodeError, RecursionError):
        raise Denied("format") from None
    require(type(binding) is Binding and type(expected) is Intent)
    require(p[:4] == [role, trust.service, "transfer", "KRW"], "policy")
    require(p[4:14] == [*astuple(binding), *astuple(expected)], "mismatch")
    require(p[14:16] == [device.address, trust.receiver], "device")
    require(address(p[14])[0] != trust.issuer and address(p[14])[1] != trust.receiver, "role")
    unpack(p[16], 32)
    require(all(re.fullmatch("[1-9][0-9]{9}", v) for v in p[17:]))
    start, end = int(p[17]), int(p[18])
    require(0 < end - start <= MAX_AGE, "ttl")
    return Request(binding, expected, p[14], p[16], start, end), ref


def approve_private(
    packet: str,
    *,
    trust: Trust,
    device: Device,
    expected: Intent,
    binding: Binding,
    confirm: Callable[[Request], bool],
    read_field: Callable[[], bytes],
    paired: bool = False,
    clock: Callable[[], float] = time.time,
) -> str:
    """The input callback runs only after independent review of a verified request."""
    require(type(paired) is bool)
    req, ref = _open(packet, trust, device, expected, binding, "primary" if paired else "single")
    req.check_time(int(clock()))
    require(confirm(req) is True, "cancelled")
    req.check_time(int(clock()))
    block = field_block(read_field())
    req.check_time(int(clock()))
    try:
        box = SUITE.encrypt(
            block, X25519PublicKey.from_public_bytes(unpack(trust.receiver, 32)), FIELD2 + ref
        )
    except ValueError:
        raise Denied("encryption") from None
    proof = sign(device.signer, SIGN2 + ref + box)
    req.check_time(int(clock()))
    return ".".join(("KR2", b64(ref), b64(box), proof))


def review_private(
    packet: str,
    *,
    trust: Trust,
    device: Device,
    expected: Intent,
    binding: Binding,
    confirm: Callable[[Request], bool],
    clock: Callable[[], float] = time.time,
) -> str:
    """The reviewer sees the transaction but never needs the first device's field."""
    req, ref = _open(packet, trust, device, expected, binding, "review")
    req.check_time(int(clock()))
    require(confirm(req) is True, "cancelled")
    req.check_time(int(clock()))
    proof = sign(device.signer, REVIEW + ref)
    req.check_time(int(clock()))
    return ".".join(("KC2", b64(ref), proof))
