"""Check tracked files and selected release artifacts without echoing matches."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

RULES = {
    "local path": rb"(?:[A-Za-z]:[\\/]+(?:users|documents and settings)[\\/]+|/(?:home|Users)/[^/ <>\r\n]{1,120}/)",
    "private key": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "credential URL": rb"https?://[^ /:<>\r\n]{1,200}:[^ /<>\r\n]{1,250}@",
    "header": rb"authorization\s*:\s*(?:bearer|basic)\s+[A-Z0-9_./+=-]{8,}",
    "credential": rb"(?:github_pat_[A-Za-z0-9_]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16})",
    "literal secret": rb"""(?:password|access_token|client_secret|api_key|index_key)\s*[:=]\s*["'][^"'\r\n]{8,}["']""",
    "email address": rb"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
}
BLOCKED = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".keystore",
    ".jks",
    ".dpapi",
    ".idsig",
    ".db",
    ".sqlite",
    ".log",
    ".bak",
    ".pdb",
    ".dmp",
    ".pyc",
    ".crt",
    ".kdbx",
}
FORMATS = {
    ".py",
    ".mjs",
    ".md",
    ".html",
    ".css",
    ".toml",
    ".in",
    ".json",
    ".yml",
    ".txt",
    ".ps1",
    ".cs",
    ".manifest",
    ".xml",
    ".java",
    ".swift",
    ".pbxproj",
}
LIMIT = 3_000_000


def inspect_file(name: str, data: bytes, *, source: bool = False) -> None:
    p = PurePosixPath(name)
    if (
        len(data) > LIMIT
        or p.is_absolute()
        or ".." in p.parts
        or "\\" in name
        or ":" in name
        or p.suffix.lower() in BLOCKED
        or any(item.lower().startswith(".env") for item in p.parts)
    ):
        raise ValueError("unexpected file type or path")
    if source and name == "ios/IWIDAuth/Assets.xcassets/AppIcon.appiconset/Icon.png":
        if hashlib.sha256(data).hexdigest() != (
            "6be8bc646c51a597506bc55eda704af10660eaef89e472866e1092311bdafca7"
        ):
            raise ValueError("unreviewed icon")
        source = False
    if source and p.name not in {"LICENSE", ".gitignore"} and p.suffix.lower() not in FORMATS:
        raise ValueError("unreviewed source format")
    if source:
        data.decode("utf8")
    for rule, pattern in RULES.items():
        if any(re.search(pattern, b, re.IGNORECASE) for b in (data, data.replace(b"\0", b""))):
            raise ValueError(rule)


def release(path: Path) -> None:
    if path.stat().st_size > LIMIT:
        raise ValueError("size limit")
    if path.suffix in {".whl", ".zip", ".apk"}:
        if path.suffix == ".apk":
            inspect_file(path.name, path.read_bytes())
        with zipfile.ZipFile(path) as z:
            files = [e for e in z.infolist() if not e.is_dir()]
            if sum(e.file_size for e in files) > LIMIT or len({f.filename for f in files}) != len(
                files
            ):
                raise ValueError("archive contents")
            for item in files:
                inspect_file(item.filename, z.read(item))
    elif path.name.endswith(".tar.gz"):
        with tarfile.open(path, mode="r:gz") as t:
            total = 0
            seen = set()
            for member in t:
                if member.isdir():
                    continue
                total += member.size
                if total > LIMIT or not member.isfile() or member.name in seen:
                    raise ValueError("archive contents")
                seen.add(member.name)
                stream = t.extractfile(member)
                if stream is None:
                    raise ValueError("archive type")
                inspect_file(member.name, stream.read())
    elif path.suffix in {".exe", ".txt", ".msi"}:
        inspect_file(path.name, path.read_bytes())
    else:
        raise ValueError("unsupported package")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, nargs="*")
    args = parser.parse_args()
    listing = subprocess.check_output(["git", "ls-files", "--cached", "-z"]).decode("utf8")
    files = [x for x in listing.split("\0") if x]
    if not files:
        raise SystemExit("No tracked source files")
    try:
        for i, name in enumerate(files, 1):
            path = Path(name)
            if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
                raise ValueError("file type or size")
            inspect_file(name, path.read_bytes(), source=True)
        for i, artifact in enumerate(args.artifacts, 1):
            release(artifact)
    except (UnicodeError, OSError, tarfile.TarError, zipfile.BadZipFile):
        raise SystemExit("Privacy check stopped on unreadable data.") from None
    except ValueError as exc:
        raise SystemExit(
            f"Privacy check stopped at item {i} ({exc}). No matching content printed."
        ) from None
    print(
        f"Privacy rules passed for {len(files)} source files and {len(args.artifacts)} release files."
    )


if __name__ == "__main__":
    main()
