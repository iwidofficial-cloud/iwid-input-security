"""IWID Input Security v1. Strict wire format and single-field device protocol."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import astuple, dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils, x25519
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
ISSUE = b"IWID/KG1/issue:"
FIELD = b"IWID/KG1/field:"
SIGN = b"IWID/KG1/approve:"
MAX_AGE = 120
MAX_PACKET = 3072
SigningKey = ec.EllipticCurvePrivateKey
VerifyKey = ec.EllipticCurvePublicKey
BoxKey = x25519.X25519PrivateKey


class Denied(Exception):
    """Do not expose internal reason codes to untrusted callers."""


def require(ok: bool, reason: str = "invalid") -> None:
    if not ok:
        raise Denied(reason)


def digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unpack(s: str, length: int | None = None) -> bytes:
    require(type(s) is str and 0 < len(s) <= MAX_PACKET and len(s) % 4 != 1)
    require(re.fullmatch(r"[a-zA-Z0-9_-]+", s) is not None)
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    require((length is None or length == len(raw)) and b64(raw) == s)
    return raw


def signing_key() -> SigningKey:
    return ec.generate_private_key(ec.SECP256R1())


def public(key: VerifyKey) -> str:
    require(isinstance(key.curve, ec.SECP256R1), "curve")
    return b64(
        key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )


def verify_key(encoded: str) -> VerifyKey:
    raw = unpack(encoded, 65)
    require(raw[0] == 4)
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise Denied("key") from None


def sign(key: SigningKey, data: bytes) -> str:
    r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return b64(r.to_bytes(32) + min(s, ORDER - s).to_bytes(32))


def verify(key: VerifyKey, data: bytes, signature: str) -> None:
    raw = unpack(signature, 64)
    r, s = int.from_bytes(raw[:32]), int.from_bytes(raw[32:])
    require(0 < r < ORDER and 0 < s <= ORDER // 2, "signature")
    try:
        key.verify(utils.encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Denied("signature") from None


def identifier(value: str) -> None:
    require(
        type(value) is str and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", value) is not None
    )


@dataclass(frozen=True, slots=True, repr=False)
class Binding:
    """Opaque, non-secret references supplied by the authenticated host."""

    user: str
    session: str
    operation: str
    field: str

    def __post_init__(self) -> None:
        for v in astuple(self):
            identifier(v)


@dataclass(frozen=True, slots=True, repr=False)
class Intent:
    """Full identifiers. Amount and fee use decimal won, never floats."""

    source: str
    bank: str
    account: str
    name: str
    amount: str
    fee: str

    def __post_init__(self) -> None:
        require(all(type(x) is str for x in astuple(self)))
        for x in (self.source, self.account):
            require(re.fullmatch(r"[A-Z0-9][A-Z0-9-]{2,39}", x) is not None, "account")
        for x in (self.name, self.bank):
            require(
                re.fullmatch(r"[가-힣A-Za-z0-9]+(?: [가-힣A-Za-z0-9]+)*", x) is not None
                and len(x) <= 40,
                "label",
            )
        require(re.fullmatch(r"[1-9][0-9]{0,11}", self.amount) is not None, "amount")
        require(re.fullmatch(r"0|[1-9][0-9]{0,11}", self.fee) is not None, "fee")


@dataclass(frozen=True, slots=True, repr=False)
class Trust:
    """Pinned out-of-band. Never build this from a QR or an incoming request."""

    service: str
    issuer: str
    receiver: str

    def __post_init__(self) -> None:
        identifier(self.service)
        verify_key(self.issuer)
        key = x25519.X25519PublicKey.from_public_bytes(unpack(self.receiver, 32))
        try:
            # Reject low-order public keys before prompting for any input.
            BoxKey.generate().exchange(key)
        except ValueError:
            raise Denied("receiver") from None


@dataclass(frozen=True, slots=True, repr=False)
class Request:
    binding: Binding
    intent: Intent
    device: str
    nonce: str
    issued: int
    expires: int

    def check_time(self, now: int) -> None:
        require(type(now) is int and self.issued <= now < self.expires, "expired")


def wire(values: list[str]) -> bytes:
    return json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def create(
    trust: Trust,
    issuer: SigningKey,
    device: str,
    binding: Binding,
    intent: Intent,
    now: int,
    ttl: int,
) -> str:
    require(type(ttl) is int and 1 <= ttl <= MAX_AGE, "ttl")
    require(type(now) is int and 10**9 <= now < 10**10 - ttl, "clock")
    values = [
        "paired-1",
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
    raw = wire(values)
    return ".".join(("KG1", b64(raw), sign(issuer, ISSUE + raw)))


def split(packet: str, count: int) -> list[str]:
    require(type(packet) is str and 0 < len(packet) <= MAX_PACKET and packet.isascii())
    parts = packet.split(".")
    require(len(parts) == count and parts[0] == "KG1")
    return parts


def inspect(packet: str, trust: Trust) -> Request:
    _, body, proof = split(packet, 3)
    raw = unpack(body)
    verify(verify_key(trust.issuer), ISSUE + raw, proof)
    try:
        parts = json.loads(raw.decode("utf-8"))
        require(type(parts) is list and len(parts) == 19 and all(type(x) is str for x in parts))
        require(wire(parts) == raw)
    except (UnicodeError, ValueError, RecursionError):
        raise Denied("format") from None
    require(parts[:4] == ["paired-1", trust.service, "transfer", "KRW"], "policy")
    require(parts[15] == trust.receiver and parts[14] != trust.issuer, "key")
    unpack(parts[16], 32)
    require(all(re.fullmatch("[1-9][0-9]{9}", v) for v in parts[17:]))
    start, end = int(parts[17]), int(parts[18])
    require(0 < end - start <= MAX_AGE, "ttl")
    return Request(Binding(*parts[4:8]), Intent(*parts[8:14]), parts[14], parts[16], start, end)


def field_block(field: bytes) -> bytes:
    require(type(field) is bytes and 1 <= len(field) <= 63, "field")
    return (bytes([len(field)]) + field).ljust(64, b"\0")


def field_value(block: bytes) -> bytes:
    require(len(block) == 64 and 1 <= block[0] <= 63, "field")
    require(not any(block[block[0] + 1 :]), "padding")
    return block[1 : block[0] + 1]


def approve(
    packet: str,
    *,
    trust: Trust,
    device: SigningKey,
    expected: Intent,
    binding: Binding,
    field: bytes,
    confirm: Callable[[Request], bool],
    clock: Callable[[], float] = time.time,
) -> str:
    """Compare independently known intent BEFORE asking for user consent."""
    req = inspect(packet, trust)
    req.check_time(int(clock()))
    require(req.binding == binding and req.intent == expected, "mismatch")
    require(req.device == public(device.public_key()), "device")
    block = field_block(field)
    require(confirm(req) is True, "cancelled")
    req.check_time(int(clock()))
    ref = digest(packet.encode("ascii"))
    key = x25519.X25519PublicKey.from_public_bytes(unpack(trust.receiver, 32))
    try:
        sealed = SUITE.encrypt(block, key, FIELD + ref)
    except ValueError:
        raise Denied("encryption") from None
    proof = sign(device, SIGN + ref + sealed)
    return ".".join((packet, b64(sealed), proof))
