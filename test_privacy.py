"""Check redaction rules using synthetic fragments only."""

import pytest

from verify_privacy import inspect_file


@pytest.mark.parametrize(
    "name,sample",
    [
        ("example.key", b""),
        ("signing.jks", b""),
        ("private.dpapi", b""),
        ("release.keystore", b""),
        (".env.local", b""),
        ("../out.txt", b""),
        ("module.py", b"ghp_" + b"x" * 40),
        ("module.py", b"-----BEGIN " + b"PRIVATE KEY-----"),
        ("module.py", b"access_token=" + b"'" + b"x" * 16 + b"'"),
        ("module.py", b"example" + b"@example.invalid"),
        ("module.py", b"home = " + b"C:" + b"/Users/" + b"fixture"),
        ("test.exe", ("C:" + "/Users/" + "fixture").encode("utf-16le")),
    ],
)
def test_synthetic_markers_are_rejected(name, sample):
    with pytest.raises(ValueError) as info:
        inspect_file(name, sample)
    assert "fixture" not in str(info.value)
