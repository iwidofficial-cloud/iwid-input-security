"""Transactional approval verifier. Hosts own identity, enrollment and business execution."""

from __future__ import annotations

import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Self

from cryptography.exceptions import InvalidTag

from iwid_protocol import (
    FIELD,
    SIGN,
    SUITE,
    Binding,
    BoxKey,
    Denied,
    Intent,
    Request,
    SigningKey,
    Trust,
    approve,
    b64,
    create,
    digest,
    field_value,
    identifier,
    inspect,
    public,
    require,
    signing_key,
    split,
    unpack,
    verify,
    verify_key,
)

__all__ = [
    "Binding",
    "BoxKey",
    "Denied",
    "Guard",
    "Intent",
    "Receipt",
    "Request",
    "Trust",
    "approve",
    "public",
    "signing_key",
]


@dataclass(frozen=True, slots=True, repr=False)
class Receipt:
    """A local approval fact. Never accept a receipt object from the network."""

    operation: str
    reference: str
    accepted_at: int
    intent: Intent


class _Ledger:
    def __init__(self, path: str | Path):
        self._lock = threading.RLock()
        db = self._db = sqlite3.connect(
            str(path),
            isolation_level=None,
            timeout=5,
            check_same_thread=False,
            cached_statements=64,
        )
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
        except BaseException:
            db.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            db = self._db
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise


class Guard(_Ledger):
    """One authority per SQLite file. Use only from trusted backend code."""

    def __init__(
        self,
        path: str | Path,
        *,
        service: str,
        issuer: SigningKey,
        receiver: BoxKey,
        clock: Callable[[], float] = time.time,
    ):
        self._issuer = issuer
        self._receiver = receiver
        self._clock = clock
        self.trust = Trust(
            service, public(issuer.public_key()), b64(receiver.public_key().public_bytes_raw())
        )
        super().__init__(path)
        try:
            with self._write() as db:
                require(db.execute("PRAGMA application_id").fetchone()[0] == 0, "storage")
                db.execute("""CREATE TABLE IF NOT EXISTS authority(
                    id INTEGER PRIMARY KEY CHECK(id=1), service TEXT NOT NULL,
                    issuer TEXT NOT NULL, receiver TEXT NOT NULL)""")
                db.execute(
                    "INSERT OR IGNORE INTO authority VALUES(1,?,?,?)",
                    (service, self.trust.issuer, self.trust.receiver),
                )
                require(
                    db.execute("SELECT * FROM authority").fetchone()
                    == (1, service, self.trust.issuer, self.trust.receiver),
                    "authority",
                )
                db.execute("""CREATE TABLE IF NOT EXISTS devices(
                    key TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1)))""")
                db.execute("""CREATE TABLE IF NOT EXISTS requests(
                    op TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL,
                    device TEXT NOT NULL REFERENCES devices(key), ref BLOB UNIQUE NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('pending','cancelled','denied','accepted')),
                    deadline INTEGER NOT NULL, accepted_at INTEGER)""")
                db.execute(
                    "CREATE INDEX IF NOT EXISTS by_device ON requests(device) WHERE state='pending'"
                )
        except BaseException:
            self.close()
            raise

    def enroll(self, user: str, key: str) -> None:
        """Privileged. Authenticate owner and prove possession before invoking."""
        identifier(user)
        verify_key(key)
        require(key != self.trust.issuer, "role")
        with self._write() as db:
            require(
                db.execute("INSERT OR IGNORE INTO devices VALUES(?,?,1)", (key, user)).rowcount
                == 1,
                "device-exists",
            )

    def revoke(self, user: str, key: str) -> None:
        with self._write() as db:
            require(
                db.execute(
                    "UPDATE devices SET active=0 WHERE key=? AND owner=? AND active=1", (key, user)
                ).rowcount
                == 1,
                "device",
            )
            db.execute(
                "UPDATE requests SET state='cancelled' WHERE device=? AND state='pending'", (key,)
            )

    @staticmethod
    def _active(db: sqlite3.Connection, user: str, key: str) -> None:
        require(
            db.execute(
                "SELECT 1 FROM devices WHERE owner=? AND key=? AND active=1", (user, key)
            ).fetchone()
            is not None,
            "device",
        )

    def issue(
        self,
        binding: Binding,
        intent: Intent,
        *,
        device: str,
        ttl: int = 90,
        replaces: str | None = None,
    ) -> str:
        """Use the same stable operation ID for the life of a business action."""
        require(type(binding) is Binding and type(intent) is Intent)
        if replaces is not None:
            previous = inspect(replaces, self.trust)
            require(
                previous.binding == binding
                and previous.intent == intent
                and previous.device == device,
                "replacement",
            )
        with self._write() as db:
            self._active(db, binding.user, device)
            now = int(self._clock())
            packet = create(self.trust, self._issuer, device, binding, intent, now, ttl)
            ref = digest(packet.encode("ascii"))
            if replaces is None:
                n = db.execute(
                    """INSERT OR IGNORE INTO requests VALUES(?,?,?,?,'pending',?,NULL)""",
                    (binding.operation, binding.user, device, ref, now + ttl),
                ).rowcount
            else:
                n = db.execute(
                    """UPDATE requests SET ref=?,deadline=? WHERE op=? AND owner=?
                  AND device=? AND state='pending' AND ref=?""",
                    (
                        ref,
                        now + ttl,
                        binding.operation,
                        binding.user,
                        device,
                        digest(replaces.encode("ascii")),
                    ),
                ).rowcount
            require(n == 1, "operation")
            return packet

    def cancel(self, binding: Binding, packet: str) -> None:
        req = inspect(packet, self.trust)
        require(req.binding == binding, "binding")
        with self._write() as db:
            n = db.execute(
                """UPDATE requests SET state='cancelled'
                WHERE op=? AND owner=? AND ref=? AND state='pending'""",
                (binding.operation, binding.user, digest(packet.encode("ascii"))),
            ).rowcount
            require(n == 1, "inactive")

    def consume(
        self,
        reply: str,
        *,
        binding: Binding,
        expected: Intent,
        check_field: Callable[[bytes, Request], bool],
    ) -> Receipt:
        """Return only after commit. Supply fresh server context, never client claims.

        check_field must be a short, pure, local check. False burns the request.
        The host must enforce identity, rate limits and idempotent downstream use.
        """
        require(type(binding) is Binding and type(expected) is Intent)
        prefix, body, proof, cipher, signature = split(reply, 5)
        packet = f"{prefix}.{body}.{proof}"
        req = inspect(packet, self.trust)
        require(req.binding == binding and req.intent == expected, "binding")
        req.check_time(int(self._clock()))
        ref = digest(packet.encode("ascii"))
        sealed = unpack(cipher, 112)
        verify(verify_key(req.device), SIGN + ref + sealed, signature)
        try:
            block = SUITE.decrypt(sealed, self._receiver, FIELD + ref)
        except (InvalidTag, ValueError):
            raise Denied("field") from None
        value = field_value(block)
        with self._write() as db:
            self._active(db, binding.user, req.device)
            row = db.execute(
                """SELECT ref,deadline FROM requests
                WHERE op=? AND owner=? AND device=? AND state='pending'""",
                (binding.operation, binding.user, req.device),
            ).fetchone()
            require(
                row is not None and secrets.compare_digest(ref, row[0]) and row[1] == req.expires,
                "inactive",
            )
            req.check_time(int(self._clock()))
            ok = check_field(value, req) is True
            now = int(self._clock())
            req.check_time(now)
            n = db.execute(
                """UPDATE requests SET state=?,accepted_at=?
               WHERE op=? AND ref=? AND state='pending' AND deadline>?""",
                ("accepted" if ok else "denied", now if ok else None, binding.operation, ref, now),
            ).rowcount
            require(n == 1, "inactive")
        require(ok, "field")
        return Receipt(binding.operation, b64(ref), now, req.intent)

    def status(self, user: str, operation: str) -> str:
        """Backend only. Check ownership before presenting even a status."""
        with self._lock:
            row = self._db.execute(
                "SELECT state,deadline FROM requests WHERE owner=? AND op=?", (user, operation)
            ).fetchone()
        require(row is not None, "unknown")
        return "expired" if row[0] == "pending" and int(self._clock()) >= row[1] else str(row[0])
