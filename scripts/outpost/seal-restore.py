"""Sign and encrypt one local restore report with pre-provisioned GnuPG keys."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def restore_report(stdout, code):
    """One restore report: the module format, or what older agents printed."""
    try:
        report = json.loads(stdout)
    except ValueError:
        return False
    if not isinstance(report, dict) or report.get("module") != "backups":
        return False
    if "schema_version" not in report:
        # Older agents printed results, or only a status for an empty input.
        return isinstance(report.get("results"), list) or report.get("reason") == "empty"
    status = report.get("status")
    return (
        report["schema_version"] == "1.0.0"
        and isinstance(report.get("results"), list)
        and status in ("pass", "fail", "no_data", "not_supported")
        and (status == "pass") == (code == 0)
    )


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
    if report.returncode not in (0, 1) or not restore_report(report.stdout, report.returncode):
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
