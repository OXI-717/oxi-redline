# Security policy

## Report a vulnerability

Do not describe a vulnerability in a public issue, pull request or discussion.

Open the **Security** tab of this repository and choose **Report a
vulnerability**. If the button is missing, open an issue that contains only the
words "security contact needed". A maintainer will offer a private channel.

Include the affected version, the steps to reproduce, and the impact. Use
synthetic data. Never send real credentials or data of a tested system.

We aim to answer within five working days and to agree on a disclosure date with
you. There is no bug bounty.

## Supported versions

Only the latest release receives fixes.

## What counts as a vulnerability

These promises are security boundaries. Breaking one is a vulnerability:

- A secret matched by `schemas/v1/sanitizer-rules.json` reaches the store, a log,
  a hash input or the screen.
- A provider starts without human approval, with a different binary or descriptor
  than the approved one, or through a shell.
- A provider outlives its session, writes into another run, or marks a finding as
  reproduced.
- A model hides a finding, or an unchecked item counts as passed.
- Traffic leaves the scope of the target manifest.
- `outpost-agent` opens a network connection or changes the host it inspects.

These are known limits, not vulnerabilities:

- An approved provider runs with the permissions of your user. There is no
  sandbox in this release.
- The approval setting protects against changed or announced programs. It does not
  protect against someone who can already change your BB settings.
- Providers do not run on Windows: the host refuses with `not_supported` until it can
  stop a whole process tree there.
- The sanitizer knows common secret formats. It cannot recognize every secret.

## Misuse

OXI Redline is for systems you own or have written permission to test. See
[AUTHORIZATION.md](AUTHORIZATION.md). Report misuse to the operator of the
affected system and to the responsible authority.
