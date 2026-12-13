"""Build an unsigned Android APK and verify its offline protocol. JDK 21, SDK 36."""

import hashlib
import hmac
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent / "packages"
SDK = Path(os.environ["ANDROID_HOME"])
JAVA = Path(os.environ["JAVA_HOME"]) / "bin"
TOOLS = SDK / "build-tools" / "36.0.0"
PLATFORM = SDK / "platforms" / "android-36" / "android.jar"
SUFFIX = ".exe" if os.name == "nt" else ""


def fetch(url: str, name: str, digest: str) -> Path:
    dest = ROOT.parent / "build" / "pinned" / name
    dest.parent.mkdir(exist_ok=True, parents=True)
    if not dest.is_file():
        with urllib.request.urlopen(url, timeout=45) as response:
            content = response.read(2_000_000)
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("Dependency mismatch")
        dest.write_bytes(content)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
        raise ValueError("Dependency mismatch")
    return dest


def vectors() -> bytes:
    cases = []
    for i in range(128):
        now = int(time.time())
        key = secrets.token_bytes(32)
        tag = hmac.digest(key, b"IWID3/request", "sha256")
        sign = hmac.digest(key, b"IWID3/response", "sha256")
        identity = secrets.token_hex(8).upper()
        fields = [str(now)]
        for kind in ("P", "CU"[i % 2]):
            body = f"IWID3.{kind}.{identity}.{secrets.token_hex(16).upper()}.{now + 120}"
            field = key if kind == "P" else hmac.digest(tag, body.encode(), "sha256")
            mac = hmac.digest(sign, body.encode(), "sha256")
            pos = mac[-1] & 15
            value = int.from_bytes(mac[pos : pos + 4]) & 0x7FFFFFFF
            fields.extend([body + "." + field.hex().upper(), f"{value % 100000000:08}"])
        cases.append(" ".join(fields))
    return "\n".join(cases).encode("ascii")


def run(*args: Path | str, data: bytes | None = None) -> None:
    subprocess.run([str(s) for s in args], input=data, check=True, cwd=ROOT)


def interop(java: Path, classes: str, zxing: Path) -> None:
    helper = ROOT.parent / "build/interop/QrRoundTrip.exe"
    cp = os.pathsep.join(map(str, (classes, zxing)))
    # Test-only anonymous pipes. Neither QR payloads nor responses go to a terminal.
    with subprocess.Popen([helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as pc:
        try:
            android = subprocess.run(
                [java, "-Djava.awt.headless=true", "-cp", cp, "kr.iwid.keyguard.auth.QrTest"],
                stdin=pc.stdout,
                stdout=pc.stdin,
                timeout=45,
                check=False,
            )
            if android.returncode or pc.wait(timeout=10):
                raise RuntimeError("QR round-trip failed")
        finally:
            if pc.poll() is None:
                pc.kill()
    print("Windows to Android QR enrollment, approval, unlink and replay checks passed.")


def build(work: Path) -> None:
    zxing = fetch(
        "https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.4/core-3.5.4.jar",
        "core-3.5.4.jar",
        "71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13",
    )
    license_text = fetch(
        "https://www.apache.org/licenses/LICENSE-2.0.txt",
        "apache.txt",
        "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    )
    java = JAVA / ("java" + SUFFIX)
    javac = JAVA / ("javac" + SUFFIX)
    aapt = TOOLS / ("aapt2" + SUFFIX)
    classes = work / "classes"
    tests = work / "tests"
    dex = work / "dex"
    for dest in (classes, tests, dex):
        dest.mkdir()
    flags = ("--release", "11", "-encoding", "UTF-8", "-g:none")
    run(javac, *flags, "-d", tests, ROOT / "src/Request.java", ROOT / "tests/ProtocolTest.java")
    run(java, "-cp", tests, "kr.iwid.keyguard.auth.ProtocolTest", data=vectors())
    run(
        javac,
        *flags,
        "-cp",
        os.pathsep.join(map(str, (PLATFORM, zxing))),
        "-d",
        classes,
        *sorted((ROOT / "src").glob("*.java")),
    )
    if sys.argv[1:] == ["--interop"]:
        run(
            javac,
            *flags,
            "-cp",
            os.pathsep.join(map(str, (classes, zxing))),
            "-d",
            tests,
            ROOT / "tests/QrTest.java",
        )
        interop(java, os.pathsep.join(map(str, (classes, tests))), zxing)
    archive = work / "app.jar"
    with ZipFile(archive, "w") as jar:
        for file in sorted(classes.rglob("*.class")):
            jar.write(file, file.relative_to(classes).as_posix())
    run(
        java,
        "-cp",
        TOOLS / "lib/d8.jar",
        "com.android.tools.r8.D8",
        "--release",
        "--min-api",
        "30",
        "--lib",
        PLATFORM,
        "--output",
        dex,
        archive,
        zxing,
    )
    raw = work / "base.apk"
    res = work / "res.zip"
    run(aapt, "compile", "--dir", "res", "-o", res)
    run(aapt, "link", "-I", PLATFORM, "--manifest", "AndroidManifest.xml", "-o", raw, res)
    with ZipFile(raw, "a", ZIP_DEFLATED) as apk:
        apk.write(dex / "classes.dex", "classes.dex")
        apk.write(license_text, "assets/Apache-2.0.txt")
        apk.writestr("assets/NOTICE.txt", "ZXing Core 3.5.4, ZXing authors, Apache License 2.0\n")
    aligned = Path("../packages") / "IWID-Auth-0.3.0-unsigned.apk"
    run(TOOLS / ("zipalign" + SUFFIX), "-f", "-p", "4", raw, aligned)
    run(TOOLS / ("zipalign" + SUFFIX), "-c", "4", aligned)
    print("Unsigned APK built. Sign with your own Android signing key before installation.")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        build(Path(directory))
