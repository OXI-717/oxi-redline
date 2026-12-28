"""Validate a signed Trivy air-gap bundle and print normalized evidence lines."""

import hashlib
from pathlib import Path
import re
import subprocess
import sys

MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]{1,64})$")
MAX_MANIFEST_BYTES = 1024 * 1024


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate(bundle_dir, manifest, signature, signer):
    paths = [Path(value) for value in (bundle_dir, manifest, signature)]
    if not all(path.is_absolute() for path in paths):
        return 2
    if not re.fullmatch("[a-fA-F0-9]{40}", signer):
        return 2
    bundle, manifest_path, signature_path = paths
    if not bundle.is_dir() or not manifest_path.is_file():
        return 2
    if not signature_path.is_file():
        print("bundle_signature missing")
        return 1
    verify = subprocess.run(
        ["gpg", "--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve",
         "--auto-key-locate", "local", "--status-fd", "1",
         "--verify", str(signature_path), str(manifest_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    # A revoked or expired key still prints VALIDSIG with exit code 0, so only
    # GOODSIG plus the absence of revocation and expiry marks proves a valid
    # signature from the expected signer.
    revoked_or_expired = False
    goodsig = False
    validsig = False
    for line in verify.stdout.decode("utf-8", "replace").splitlines():
        if not line.startswith("[GNUPG:] "):
            continue
        fields = line.split()
        tag = fields[1] if len(fields) > 1 else ""
        if tag in ("REVKEYSIG", "EXPKEYSIG", "EXPSIG", "KEYREVOKED"):
            revoked_or_expired = True
        if tag == "GOODSIG" and len(fields) >= 3 and signer.lower().endswith(fields[2].lower()):
            goodsig = True
        if tag == "VALIDSIG" and len(fields) >= 3 and fields[2].lower() == signer.lower():
            validsig = True
    if verify.returncode != 0 or not (goodsig and validsig) or revoked_or_expired:
        print("bundle_signature invalid")
        return 1
    try:
        raw = manifest_path.read_bytes()
    except OSError:
        return 2
    if len(raw) > MAX_MANIFEST_BYTES:
        return 2
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return 2
    entries = []
    for line in text.splitlines():
        if line == "":
            continue
        match = MANIFEST_LINE.fullmatch(line)
        if not match:
            return 2
        digest, name = match.groups()
        target = bundle / name
        if target.is_symlink() or not target.is_file():
            return 2
        if file_sha256(target) != digest:
            print("bundle_signature invalid")
            return 1
        entries.append((name, digest))
    if not entries:
        return 2
    print("bundle_signature valid")
    for name, digest in entries:
        print(f"bundle_file {name} {digest}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(validate(*sys.argv[1:]) if len(sys.argv) == 5 else 2)
    except (OSError, subprocess.SubprocessError):
        sys.exit(2)
