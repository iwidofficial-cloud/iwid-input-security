"""Server-side KG2 policy, private indexes and atomic decisions."""

from __future__ import annotations

import hmac
import sqlite3
import time
from collections.abc import Callable
from dataclasses import astuple, dataclass, replace
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from iwid_input_security import Receipt, _Ledger
from iwid_protocol import (
    SUITE,
    Binding,
    BoxKey,
    Denied,
    Intent,
    SigningKey,
    Trust,
    b64,
    field_value,
    identifier,
    public,
    require,
    unpack,
    verify,
    verify_key,
    wire,
)
from iwid_sealed import (
    FIELD2,
    REVIEW,
    SIGN2,
    Device,
    address,
    approve_private,
    reference,
    review_private,
    seal_request,
)

__all__ = [
    "Binding",
    "Challenge",
    "Denied",
    "Device",
    "Intent",
    "PrivateGuard",
    "Trust",
    "approve_private",
    "review_private",
]


@dataclass(frozen=True, slots=True, repr=False)
class Challenge:
    primary: str
    review: str | None

    @property
    def reference(self) -> str:
        return b64(reference(self.primary))


@dataclass(frozen=True, slots=True, repr=False)
class _Record:
    op: str
    owner: str
    context: str
    device: str
    reviewer: str
    ref: str
    review_ref: str
    issued: int
    expires: int
    state: str = "pending"
    settled: int = 0

    def authenticated(self) -> list[str]:
        return [
            self.op,
            self.owner,
            self.context,
            self.device,
            self.reviewer,
            self.ref,
            self.review_ref,
            str(self.issued),
            str(self.expires),
            self.state,
            str(self.settled),
        ]


class PrivateGuard(_Ledger):
    """A dedicated KG2 file and three independent host-managed secrets."""

    def __init__(
        self,
        path: str | Path,
        *,
        service: str,
        issuer: SigningKey,
        receiver: BoxKey,
        index_key: bytes,
        dual_from: int = 1_000_000,
        clock: Callable[[], float] = time.time,
    ):
        require(
            type(index_key) is bytes and len(index_key) == 32 and len(set(index_key)) > 1,
            "index-key",
        )
        require(type(dual_from) is int and 1 <= dual_from <= 1_999_999_999_998, "policy")
        self._index_key = index_key
        self._issuer = issuer
        self._receiver = receiver
        self._clock = clock
        self._dual_from = dual_from
        self.trust = Trust(
            service, public(issuer.public_key()), b64(receiver.public_key().public_bytes_raw())
        )
        self._domain = self._mac("authority", *astuple(self.trust), str(dual_from))
        super().__init__(path)
        try:
            with self._write() as db:
                app_id = db.execute("PRAGMA application_id").fetchone()[0]
                if app_id == 0:
                    require(
                        not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone(), "storage"
                    )
                    db.execute("PRAGMA application_id=1262957058")
                    db.execute(
                        "CREATE TABLE config(id INTEGER PRIMARY KEY CHECK(id=1), tag TEXT NOT NULL)"
                    )
                    db.execute("INSERT INTO config VALUES(1,?)", (self._domain,))
                    db.execute("""CREATE TABLE registered(
                        device TEXT PRIMARY KEY, owner TEXT NOT NULL, signer TEXT NOT NULL UNIQUE,
                        inbox TEXT NOT NULL UNIQUE, active INTEGER NOT NULL CHECK(active IN (0,1)),
                        tag TEXT NOT NULL) STRICT""")
                    db.execute("""CREATE TABLE approvals(
                        op TEXT PRIMARY KEY,owner TEXT NOT NULL,context TEXT NOT NULL,
                        device TEXT NOT NULL,reviewer TEXT NOT NULL,ref TEXT UNIQUE NOT NULL,
                        review_ref TEXT NOT NULL,issued INTEGER NOT NULL,expires INTEGER NOT NULL,
                        state TEXT NOT NULL CHECK(state IN ('pending','accepted','denied','cancelled')),
                        settled INTEGER NOT NULL,tag TEXT NOT NULL) STRICT""")
                    db.execute(
                        "CREATE INDEX budget ON approvals(owner,settled) WHERE state='denied'"
                    )
                else:
                    require(app_id == 1262957058, "storage")
                require(
                    db.execute("SELECT tag FROM config WHERE id=1").fetchone() == (self._domain,),
                    "authority",
                )
        except BaseException:
            self.close()
            raise

    def _mac(self, purpose: str, *items: str) -> str:
        return b64(hmac.digest(self._index_key, wire(["IWID/KG2", purpose, *items]), "sha256"))

    def _id(self, purpose: str, *items: str) -> str:
        return self._mac(purpose, self._domain, *items)

    def _owner(self, user: str) -> str:
        identifier(user)
        return self._id("owner", user)

    def _tag(self, r: _Record) -> str:
        return self._id("record", *r.authenticated())

    def _context(self, binding: Binding, intent: Intent) -> str:
        require(type(binding) is Binding and type(intent) is Intent)
        return self._id("context", *astuple(binding), *astuple(intent))

    def _registered(self, db: sqlite3.Connection, owner: str, key: str) -> bool:
        row = db.execute(
            "SELECT signer,inbox,active,tag FROM registered WHERE device=? AND owner=?",
            (key, owner),
        ).fetchone()
        require(row is not None, "device")
        signer, inbox, active, tag = row
        require(
            hmac.compare_digest(
                tag, self._id("registered", key, owner, signer, inbox, str(active))
            ),
            "integrity",
        )
        return bool(active == 1)

    def _live(self, db: sqlite3.Connection, r: _Record) -> bool:
        return self._registered(db, r.owner, r.device) and (
            not r.reviewer or self._registered(db, r.owner, r.reviewer)
        )

    def enroll(self, user: str, device: str) -> None:
        """Privileged. Verify identity and possession of both keys out of band."""
        owner = self._owner(user)
        signer, inbox = address(device)
        require(signer != self.trust.issuer and inbox != self.trust.receiver, "role")
        try:
            BoxKey.generate().exchange(X25519PublicKey.from_public_bytes(unpack(inbox, 32)))
        except ValueError:
            raise Denied("address") from None
        data = (
            self._id("device", device),
            owner,
            self._id("signer", signer),
            self._id("inbox", inbox),
        )
        with self._write() as db:
            require(
                db.execute(
                    "INSERT OR IGNORE INTO registered VALUES(?,?,?,?,1,?)",
                    (*data, self._id("registered", *data, "1")),
                ).rowcount
                == 1,
                "device-exists",
            )

    def revoke(self, user: str, device: str) -> None:
        owner = self._owner(user)
        signer, inbox = address(device)
        data = (
            self._id("device", device),
            owner,
            self._id("signer", signer),
            self._id("inbox", inbox),
        )
        with self._write() as db:
            require(self._registered(db, data[1], data[0]), "device")
            require(
                db.execute(
                    "UPDATE registered SET active=0,tag=? WHERE device=? AND owner=? AND active=1",
                    (self._id("registered", *data, "0"), data[0], owner),
                ).rowcount
                == 1,
                "device",
            )

    def _read(self, db: sqlite3.Connection, op: str, owner: str) -> _Record:
        row = db.execute("SELECT * FROM approvals WHERE op=? AND owner=?", (op, owner)).fetchone()
        require(row is not None, "unknown")
        record = _Record(*row[:-1])
        require(hmac.compare_digest(self._tag(record), row[-1]), "integrity")
        return record

    def _budget(self, db: sqlite3.Connection, owner: str, now: int) -> None:
        count = db.execute(
            """SELECT 1 FROM approvals WHERE owner=? AND state='denied'
                            AND settled>? LIMIT 5""",
            (owner, now - 60),
        ).fetchall()
        require(len(count) < 5, "cooldown")

    def issue(
        self,
        binding: Binding,
        intent: Intent,
        *,
        device: str,
        reviewer: str | None = None,
        ttl: int = 90,
        replaces: str | None = None,
    ) -> Challenge:
        context = self._context(binding, intent)
        required = int(intent.amount) + int(intent.fee) >= self._dual_from
        require(not required or reviewer is not None, "review-required")
        require(reviewer is None or reviewer != device, "distinct")
        owner = self._owner(binding.user)
        op = self._id("operation", binding.operation)
        now = int(self._clock())
        first = seal_request(
            self.trust,
            self._issuer,
            device,
            binding,
            intent,
            now,
            ttl,
            "single" if reviewer is None else "primary",
        )
        second = (
            None
            if reviewer is None
            else seal_request(
                self.trust, self._issuer, reviewer, binding, intent, now, ttl, "review"
            )
        )
        result = Challenge(first, second)
        record = _Record(
            op,
            owner,
            context,
            self._id("device", device),
            self._id("device", reviewer) if reviewer else "",
            result.reference,
            b64(reference(second)) if second else "",
            now,
            now + ttl,
        )
        with self._write() as db:
            require(self._live(db, record), "device")
            current = int(self._clock())
            require(now <= current < record.expires, "expired")
            self._budget(db, owner, current)
            if replaces is None:
                require(
                    db.execute(
                        "INSERT OR IGNORE INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (*astuple(record), self._tag(record)),
                    ).rowcount
                    == 1,
                    "operation",
                )
            else:
                previous = self._read(db, op, owner)
                require(
                    previous.state == "pending"
                    and previous.ref == b64(reference(replaces))
                    and previous.context == context
                    and previous.device == record.device
                    and previous.reviewer == record.reviewer,
                    "replacement",
                )
                require(
                    db.execute(
                        """UPDATE approvals SET ref=?,review_ref=?,issued=?,expires=?,tag=?
                    WHERE op=? AND ref=? AND state='pending'""",
                        (
                            record.ref,
                            record.review_ref,
                            now,
                            record.expires,
                            self._tag(record),
                            op,
                            previous.ref,
                        ),
                    ).rowcount
                    == 1,
                    "inactive",
                )
        return result

    def _settle(self, db: sqlite3.Connection, r: _Record, state: str, now: int) -> None:
        updated = replace(r, state=state, settled=now)
        require(
            db.execute(
                """UPDATE approvals SET state=?,settled=?,tag=?
            WHERE op=? AND ref=? AND state='pending'""",
                (state, now, self._tag(updated), r.op, r.ref),
            ).rowcount
            == 1,
            "inactive",
        )

    def cancel(self, binding: Binding, intent: Intent, primary: str) -> None:
        context = self._context(binding, intent)
        with self._write() as db:
            r = self._read(db, self._id("operation", binding.operation), self._owner(binding.user))
            require(context == r.context and b64(reference(primary)) == r.ref, "binding")
            self._settle(db, r, "cancelled", int(self._clock()))

    def outcome(self, binding: Binding, expected: Intent, primary: str) -> str:
        """Authenticated backend reconciliation only. Never issues a second receipt."""
        context = self._context(binding, expected)
        with self._lock:
            r = self._read(
                self._db, self._id("operation", binding.operation), self._owner(binding.user)
            )
            require(context == r.context and b64(reference(primary)) == r.ref, "binding")
            if r.state != "pending":
                return r.state
            if not self._live(self._db, r):
                return "cancelled"
            return "pending" if r.issued <= int(self._clock()) < r.expires else "expired"

    def consume(
        self,
        reply: str,
        *,
        binding: Binding,
        expected: Intent,
        device: str,
        check_field: Callable[[bytes], bool],
        reviewer: str | None = None,
        review: str | None = None,
    ) -> Receipt:
        """Return only on a fresh durable transition to accepted."""
        context = self._context(binding, expected)
        owner = self._owner(binding.user)
        op = self._id("operation", binding.operation)
        require(type(reply) is str and len(reply) == 285 and reply.isascii())
        parts = reply.split(".")
        require(len(parts) == 4 and parts[0] == "KR2")
        _, ref, cipher, signature = parts
        raw_ref = unpack(ref, 32)
        box = unpack(cipher, 112)
        signer, _ = address(device)
        with self._lock:
            record = self._read(self._db, op, owner)
            require(record.state == "pending" and record.ref == ref, "inactive")
            require(
                record.context == context and self._id("device", device) == record.device, "binding"
            )
            require(record.issued <= int(self._clock()) < record.expires, "expired")
            require(self._live(self._db, record), "device")
        verify(verify_key(signer), SIGN2 + raw_ref + box, signature)
        if record.reviewer:
            if reviewer is None or review is None:
                raise Denied("review-required")
            require(
                self._id("device", reviewer) == record.reviewer,
                "review-required",
            )
            require(
                type(review) is str and len(review) == 134 and review.isascii(), "review-required"
            )
            steps = review.split(".")
            require(len(steps) == 3 and steps[:2] == ["KC2", record.review_ref], "review")
            verify(verify_key(address(reviewer)[0]), REVIEW + unpack(steps[1], 32), steps[2])
        else:
            require(reviewer is None and review is None, "policy")
        try:
            value = field_value(SUITE.decrypt(box, self._receiver, FIELD2 + raw_ref))
        except (ValueError, InvalidTag):
            raise Denied("field") from None
        with self._write() as db:
            require(record == self._read(db, op, owner), "inactive")
            require(self._live(db, record), "device")
            start = int(self._clock())
            require(record.issued <= start < record.expires, "expired")
            self._budget(db, owner, start)
            ok = check_field(value) is True
            now = int(self._clock())
            require(start <= now < record.expires, "expired")
            self._settle(db, record, "accepted" if ok else "denied", now)
        require(ok, "field")
        return Receipt(binding.operation, ref, now, expected)
