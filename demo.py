"""Loopback-only two-origin teaching demo. Synthetic records and volatile keys."""

from __future__ import annotations

import argparse
import json
import secrets
import threading
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self

from iwid_cli import EXAMPLE
from iwid_keyguard import Binding, BoxKey, Denied, Guard, signing_key

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
MODES = ("normal", "keypad", "account", "amount", "revoked", "repeat")
MARKER = b"IWID-DEMO-FIELD"


class Lab:
    """One test run at a time. Never expose this enrollment path to a network."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.current: Guard | None = None
        self.run = ""

    def close(self) -> None:
        with self.lock:
            if self.current:
                self.current.close()
                self.current = None

    def process(self, data: Any) -> dict[str, Any]:
        if not isinstance(data, dict) or not all(type(x) is str for x in data.values()):
            raise Denied()
        with self.lock:
            if set(data) == {"mode", "device"} and data["mode"] in MODES:
                if self.current:
                    self.current.close()
                self.current = Guard(
                    ":memory:",
                    service="demo.invalid",
                    issuer=signing_key(),
                    receiver=BoxKey.generate(),
                )
                server = self.current
                self.run = secrets.token_hex(16)
                self.binding = Binding("demo-user", "local-session", self.run, "synthetic")
                self.device = data["device"]
                self.mode = data["mode"]
                server.enroll(self.binding.user, self.device)
                self.draft = {
                    "account": replace(EXAMPLE, account="DEMO-B-0417"),
                    "amount": replace(EXAMPLE, amount="2500000"),
                }.get(self.mode, EXAMPLE)
                packet = server.issue(self.binding, self.draft, device=self.device, ttl=120)
                meta: dict[str, Any] = {
                    "packet": packet,
                    "binding": asdict(self.binding),
                    "trust": asdict(server.trust),
                }
                self.marker = MARKER
                if self.mode == "keypad":
                    sample = "".join(secrets.choice("ABCDEF") for _ in range(4))
                    self.marker = sample.encode("ascii")
                    meta["sample"] = sample
                return meta
            if not self.current or set(data) != {"run", "reply"} or data["run"] != self.run:
                raise Denied()
            server = self.current
            if self.mode == "revoked":
                server.revoke(self.binding.user, self.device)
                try:
                    server.consume(
                        data["reply"],
                        binding=self.binding,
                        expected=self.draft,
                        check_field=lambda value, _: secrets.compare_digest(value, MARKER),
                    )
                except Denied:
                    return {"state": "revoked"}
                raise RuntimeError("Revocation invariant failed")

            def submit() -> None:
                server.consume(
                    data["reply"],
                    binding=self.binding,
                    expected=self.draft,
                    check_field=lambda value, _: secrets.compare_digest(value, self.marker),
                )

            try:
                submit()
            except Denied as exc:
                if (
                    self.mode == "keypad"
                    and str(exc) == "field"
                    and server.status(self.binding.user, self.run) == "denied"
                ):
                    return {"state": "incorrect"}
                raise
            if self.mode == "keypad":
                return {"state": "matched"}
            if self.mode == "repeat":
                try:
                    submit()
                except Denied as e:
                    if str(e) == "inactive":
                        return {"state": "once"}
                    raise
                raise RuntimeError("Single-use invariant failed")
            return {"state": "accepted"}


class Local(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, role: str, lab: Lab):
        self.role = role
        self.other = ""
        self.lab = lab
        super().__init__((HOST, 0), Handler)
        self.host = f"{HOST}:{self.server_port}"
        self.origin = "http://" + self.host

    def handle_error(self, request: Any, client_address: Any) -> None:
        # No request contents, URLs, bodies or stack frames in demo logs.
        return


class Handler(BaseHTTPRequestHandler):
    server: Local

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(6)

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _send(self, code: int, body: bytes = b"", kind: str = "text/plain") -> None:
        pc = self.server.role == "pc"
        rules = (
            "frame-src " + self.server.other + "; frame-ancestors 'none'"
            if pc
            else "frame-src 'none'; frame-ancestors " + self.server.other
        )
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; " + rules,
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _host(self) -> bool:
        return self.headers.get_all("Host") == [self.server.host]

    def do_GET(self) -> None:
        if not self._host():
            self._send(403)
            return
        role = self.server.role
        files = {
            "/": (role + ".html", "text/html"),
            "/style.css": ("style.css", "text/css"),
            "/app.mjs": ("pc.mjs" if role == "pc" else "dist/phone.mjs", "text/javascript"),
        }
        if self.path not in files:
            self._send(404)
            return
        path, kind = files[self.path]
        body = (ROOT / path).read_bytes()
        if self.path == "/":
            body = body.replace(b"OTHER_ORIGIN", self.server.other.encode("ascii"))
        self._send(200, body, kind)

    def do_POST(self) -> None:
        if not (
            self.server.role == "phone"
            and self.path == "/action"
            and self._host()
            and self.headers.get_all("Origin") == [self.server.origin]
            and self.headers.get_all("Content-Type") == ["application/json"]
            and self.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
            and "Transfer-Encoding" not in self.headers
            and len(self.headers.get_all("Content-Length", [])) == 1
        ):
            self._send(403)
            return
        try:
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 4096:
                raise Denied()
            data = json.loads(self.rfile.read(size))
            result = self.server.lab.process(data)
        except (ValueError, Denied, RecursionError):
            self._send(400, b'{"state":"denied"}', "application/json")
            return
        self._send(200, json.dumps(result).encode(), "application/json")


class Demo:
    def __init__(self) -> None:
        self.lab = Lab()
        self.phone = Local("phone", self.lab)
        self.pc = Local("pc", self.lab)
        self.pc.other = self.phone.origin
        self.phone.other = self.pc.origin

    def __enter__(self) -> Self:
        for s in (self.phone, self.pc):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *args: object) -> None:
        for s in (self.pc, self.phone):
            s.shutdown()
            s.server_close()
        self.lab.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", default=600, type=int)
    seconds = parser.parse_args().seconds
    if not 1 <= seconds <= 3600:
        parser.error("seconds must be between 1 and 3600")
    if not (ROOT / "dist/phone.mjs").is_file():
        raise SystemExit("Run npm ci --ignore-scripts and npm run build first.")
    with Demo() as demo:
        print(demo.pc.origin + "/", flush=True)
        try:
            threading.Event().wait(seconds)
        except KeyboardInterrupt:
            pass
