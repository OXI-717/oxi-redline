"""Sign and encrypt one NDJSON outpost report with pre-provisioned GnuPG keys."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def seal(agent, signer, recipient, output, *agent_args):
    if (
        not Path(agent).is_absolute()
        or not all(re.fullmatch("[a-fA-F0-9]{40}", key) for key in (signer, recipient))
        or not agent_args
        or agent_args[0] not in ("check", "self-test", "heartbeat")
    ):
        return 2
    output_path = Path(output)
    if not output_path.parent.is_dir():
        return 2
    report = subprocess.run([agent, *agent_args], stdout=subprocess.PIPE, check=False)
    if report.returncode not in (0, 1) or not report.stdout:
        return 2
    for line in report.stdout.splitlines():
        if not line.startswith(b"{") or not line.endswith(b"}"):
            return 2
        try:
            document = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return 2
        if (
            not isinstance(document, dict)
            or document.get("schema_version") != "1.0.0"
            or document.get("status") not in ("pass", "fail", "no_data", "not_supported")
        ):
            return 2
    with tempfile.NamedTemporaryFile(dir=output_path.parent) as encrypted:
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
        sys.exit(seal(*sys.argv[1:]) if len(sys.argv) >= 5 else 2)
    except (OSError, subprocess.SubprocessError):
        sys.exit(2)
