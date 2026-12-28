"""Sign and encrypt one local restore report with pre-provisioned GnuPG keys."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def seal(agent, signer, recipient, output):
    if not Path(agent).is_absolute() or not all(
        re.fullmatch("[a-fA-F0-9]{40}", key) for key in (signer, recipient)
    ):
        return 2
    report = subprocess.run(
        [agent, "check", "--module", "backups", "--restore-stdin"],
        stdout=subprocess.PIPE,
        check=False,
    )
    if report.returncode not in (0, 1) or not report.stdout.startswith(b'{"module":"backups",'):
        return 2
    with tempfile.NamedTemporaryFile(dir=Path(output).parent) as encrypted:
        subprocess.run(
            ["gpg", "--no-options", "--batch", "--no-tty", "--no-auto-key-retrieve",
             "--auto-key-locate", "local", "--local-user", signer, "--recipient",
             recipient, "--sign", "--encrypt"],
            input=report.stdout, stdout=encrypted, check=True,
        )
        os.fsync(encrypted.fileno())
        os.link(encrypted.name, output)
    return report.returncode


if __name__ == "__main__":
    try:
        sys.exit(seal(*sys.argv[1:]) if len(sys.argv) == 5 else 2)
    except (OSError, subprocess.SubprocessError):
        sys.exit(2)
