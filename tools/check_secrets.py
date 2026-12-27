"""Fail if any commit or staged file holds a key, an env file or a credential file.

Checks the whole history, not just the latest files, because a pushed commit keeps what was
later deleted. It never prints a secret, only the file it is in.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD", re.I)
BAD_FILE = re.compile(r"(\.env(\..+)?|.+\.env|client_secret.*\.json|credentials.*\.json|token.*\.json|"
                      r".+\.(pem|key|pfx|p12)|id_(rsa|ed25519|ecdsa))", re.I)
PATTERNS = {
    "Google API key": rb"AIza[0-9A-Za-z_-]{35}",
    "Google client secret": rb"GOCSPX-[0-9A-Za-z_-]{20,}",
    "Google access token": rb"ya29\.[0-9A-Za-z_-]{30,}",
    "Google refresh token": rb"1//0[0-9A-Za-z_-]{30,}",
    "GitHub token": rb"gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}",
    "Anthropic or OpenAI key": rb"sk-(ant-)?[0-9A-Za-z_-]{30,}",
    "AWS access key": rb"AKIA[0-9A-Z]{16}",
    "Slack token": rb"xox[abprs]-[0-9A-Za-z-]{20,}",
    "private key": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----",
}


def git(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", *args], input=data, capture_output=True, check=True).stdout


def known_secrets(root: Path) -> list[bytes]:
    """The values of your own keys, from the environment and .env."""
    pairs = list(os.environ.items())
    env = root / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            name, sep, value = line.partition("=")
            if sep:
                pairs.append((name.strip(), value.strip().strip("'\"")))
    return [v.encode() for k, v in pairs if SECRET_NAME.search(k) and len(v) >= 8]


def blobs() -> dict[str, str]:
    """Object id -> path, for everything in any commit or in the index."""
    found = {}
    for line in git("rev-list", "--objects", "--all").decode(errors="replace").splitlines():
        oid, _, path = line.partition(" ")
        if path:
            found[oid] = path
    for line in git("ls-files", "-s", "-z").decode(errors="replace").split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            found[meta.split()[1]] = path
    return found


def main() -> int:
    root = Path(git("rev-parse", "--show-toplevel").decode().strip())
    os.chdir(root)
    secrets, found = known_secrets(root), blobs()
    problems = set()
    out = git("cat-file", "--batch", data="".join(f"{oid}\n" for oid in found).encode())
    at = 0
    for oid, path in found.items():
        end = out.index(b"\n", at)
        _, kind, size = out[at:end].split()
        body = out[end + 1:end + 1 + int(size)]
        at = end + 2 + int(size)
        if kind != b"blob":
            continue
        name = PurePosixPath(path).name
        if BAD_FILE.fullmatch(name) and not name.endswith(".example"):
            problems.add(f"{path}: env or credential file")
        if any(s in body for s in secrets):
            problems.add(f"{path}: contains one of your keys")
        problems.update(f"{path}: looks like a {label}" for label, rx in PATTERNS.items() if re.search(rx, body))
    if problems:
        print("SECRET CHECK FAILED, do not push:\n  " + "\n  ".join(sorted(problems)), file=sys.stderr)
        return 1
    print(f"secret check passed: {len(found)} objects, {len(secrets)} known keys")
    return 0


if __name__ == "__main__":
    sys.exit(main())
