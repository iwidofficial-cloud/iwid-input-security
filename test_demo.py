"""Loopback HTTP behavior and integration with synthetic data only."""

import json
from http.client import HTTPConnection

import pytest

from demo import MARKER, Demo, Lab
from iwid_cli import EXAMPLE
from iwid_private import Binding, Denied, Device, Trust, approve_private


@pytest.mark.parametrize(
    ("mode", "result"),
    [
        ("normal", "accepted"),
        ("keypad", "matched"),
        ("keypad", "incorrect"),
        ("amount", "mismatch"),
        ("account", "mismatch"),
        ("revoked", "revoked"),
        ("repeat", "once"),
    ],
)
def test_demo_flow(mode, result):
    lab = Lab()
    try:
        device = Device()
        meta = lab.process({"mode": mode, "device": device.address})
        binding = Binding(**meta["binding"])

        def consent(req):
            return True

        try:
            reply = approve_private(
                meta["packet"],
                binding=binding,
                device=device,
                expected=EXAMPLE,
                read_field=lambda: (
                    (b"XXXX" if result == "incorrect" else meta["sample"].encode())
                    if mode == "keypad"
                    else MARKER
                ),
                trust=Trust(**meta["trust"]),
                confirm=consent,
            )
        except Denied as exc:
            assert result == "mismatch" and str(exc) == "mismatch"
        else:
            assert lab.process({"run": binding.operation, "reply": reply}) == {"state": result}
    finally:
        lab.close()


def test_lab_origins_and_data_minimization():
    with Demo() as lab:

        def request(server, method, path, headers=None, body=None):
            con = HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                con.request(method, path, body=body, headers=headers or {})
                r = con.getresponse()
                return r.status, r.headers, r.read()
            finally:
                con.close()

        assert lab.phone.server_port != lab.pc.server_port
        good = {"Origin": lab.phone.origin, "Content-Type": "application/json"}
        start = json.dumps({"device": Device().address, "mode": "normal"})
        for s in (lab.pc, lab.phone):
            status, h, _ = request(s, "GET", "/")
            assert status == 200
            assert "no-store" in h["Cache-Control"]
            assert "default-src 'none'" in h["Content-Security-Policy"]
            assert request(s, "GET", "/unknown")[0] == 404
            assert request(s, "GET", "/", {"Host": "untrusted.invalid"})[0] == 403
            for origin in ("null", lab.pc.origin, "https://example.invalid"):
                assert request(s, "POST", "/action", good | {"Origin": origin}, start)[0] == 403
        assert request(lab.pc, "POST", "/action", good, start)[0] == 403
        assert request(lab.phone, "POST", "/action", good, b"{" * 4097)[0] == 400
        assert request(lab.phone, "POST", "/action", good, b"malformed")[0] == 400
        status, h, body = request(lab.phone, "POST", "/action", good, start)
        assert status == 200
        assert set(json.loads(body)) == {"trust", "packet", "binding"}
        assert "Access-Control-Allow-Origin" not in h
        assert MARKER not in body
