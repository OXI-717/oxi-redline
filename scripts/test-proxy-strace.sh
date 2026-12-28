#!/usr/bin/env bash
# Acceptance test of the proxy sandbox:
#   1. an adapter behind HTTP_PROXY makes zero connections and zero DNS queries
#      outside the proxy (checked with strace);
#   2. the proxy refuses a target outside the manifest;
#   3. a canary file and a canary Unix socket of the host are unreachable from
#      a full bwrap sandbox with an empty root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENGINE="${REDLINE_ENGINE:-}"
if [[ -z "$ENGINE" ]]; then
  for candidate in \
    "${CARGO_TARGET_DIR:-}/debug/redline-engine" \
    "${CARGO_TARGET_DIR:-}/release/redline-engine" \
    "$ROOT/rust/target/debug/redline-engine" \
    "$ROOT/rust/target/release/redline-engine"; do
    if [[ -x "$candidate" ]]; then
      ENGINE="$candidate"
      break
    fi
  done
fi
if [[ -z "$ENGINE" || ! -x "$ENGINE" ]]; then
  echo "redline-engine binary was not found; build it with cargo build --manifest-path rust/Cargo.toml" >&2
  exit 2
fi

for tool in strace python3 bwrap; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing required tool: $tool" >&2
    exit 2
  fi
done

BASE="/tmp"
if [[ ! -d /tmp ]]; then
  BASE="${TMPDIR:-/tmp}"
fi
WORK="$(mktemp -d "$BASE/rl-strace-XXXXXX")"
PROXY_PID=""
cleanup() {
  if [[ -n "$PROXY_PID" ]] && kill -0 "$PROXY_PID" 2>/dev/null; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  rm -rf -- "$WORK"
}
trap cleanup EXIT

cat > "$WORK/manifest.json" <<'JSON'
{
  "schema_version": "1.0.0",
  "target_id": "strace-lab",
  "contour": "local-lab",
  "allowed_hosts": ["lab-web"],
  "allowed_ip_cidrs": ["10.20.0.0/24"],
  "allowed_ports": [8080],
  "allowed_methods": ["GET"],
  "excluded_paths": ["/admin/delete"],
  "max_level": "L2",
  "network_profile": "dast-passthrough",
  "global_rps_cap": 50,
  "max_concurrency": 10,
  "privacy_class": "deterministic-only",
  "ownership_proof": {
    "authorization_ref": "auth-2026-0001",
    "authorization_sha256": "d9030b2117c074c4de28a6d19a6b51ebe166a736522e9927b6fef8331fd3000c",
    "approved_at": "2026-01-15T09:00:00Z",
    "checks": []
  },
  "window_utc": {
    "start": "2026-01-15T10:00:00Z",
    "end": "2026-01-15T12:00:00Z"
  },
  "emergency_contact": {
    "role": "on-call engineer",
    "channel": "email",
    "address": "oncall@example.com"
  }
}
JSON

"$ENGINE" proxy \
  --manifest "$WORK/manifest.json" \
  --profile dast-passthrough \
  --listen 127.0.0.1:0 \
  --control-socket "$WORK/control.sock" \
  --run-id run_00000000 >"$WORK/proxy.out" 2>"$WORK/proxy.err" &
PROXY_PID=$!

LISTEN=""
for _ in $(seq 1 100); do
  if [[ -s "$WORK/proxy.out" ]]; then
    LISTEN="$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["listen"])' "$WORK/proxy.out" 2>/dev/null || true)"
    [[ -n "$LISTEN" ]] && break
  fi
  if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    echo "proxy exited before ready" >&2
    cat "$WORK/proxy.err" >&2 || true
    exit 1
  fi
  sleep 0.05
done
if [[ -z "$LISTEN" ]]; then
  echo "proxy did not print its ready line" >&2
  exit 1
fi
PROXY_PORT="${LISTEN##*:}"
echo "ok proxy ready on $LISTEN"

# 1. Adapter traffic and DNS go only through the proxy.
cat > "$WORK/adapter.py" <<'PY'
import os
import urllib.error
import urllib.request

proxy = os.environ["HTTP_PROXY"]
try:
    urllib.request.urlopen("http://blocked.example.com/", timeout=3)
    raise SystemExit("proxy did not block the out-of-scope target")
except urllib.error.HTTPError as error:
    if error.code != 403:
        raise SystemExit(f"unexpected proxy answer: {error.code}")
print("adapter blocked as expected via", proxy)
PY
HTTP_PROXY="http://$LISTEN" HTTPS_PROXY="http://$LISTEN" \
  strace -f -e trace=connect,sendto -o "$WORK/adapter.strace" \
  python3 "$WORK/adapter.py" >"$WORK/adapter.out"
cat "$WORK/adapter.out"

python3 - "$WORK/adapter.strace" "$PROXY_PORT" <<'PY'
import re
import sys

trace = open(sys.argv[1], encoding="utf-8", errors="replace").read()
proxy_port = int(sys.argv[2])
parsed = []
for line in trace.splitlines():
    if "connect(" not in line:
        continue
    port = re.search(r"htons\((\d+)\)", line)
    addr = re.search(r'(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")', line)
    if port and addr:
        parsed.append((port.group(1), addr.group(1) or addr.group(2)))
if not parsed:
    raise SystemExit("strace saw no connect() at all")
for port, address in parsed:
    if int(port) != proxy_port or "127.0.0.1" not in address:
        raise SystemExit(f"connection outside the proxy: {address}:{port}")
if re.search(r"sendto\([^)]*htons\(53\)", trace):
    raise SystemExit("DNS query outside the proxy was observed")
print(f"ok {len(parsed)} connect() call(s), all to the proxy; 0 DNS queries outside it")
PY

# 2. The canary file and socket of the host are unreachable in the sandbox.
echo "canary-value" > "$WORK/canary-secret.txt"
python3 - "$WORK/canary.sock" <<'PY'
import socket
import sys

server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(sys.argv[1])
server.listen(1)
PY

BWRAP_ARGS=(
  --unshare-all --die-with-parent --new-session --clearenv
  --tmpfs / --proc /proc --dev /dev --tmpfs /tmp
)
for runtime in /usr /bin /lib /lib64 /etc/ld.so.cache /etc/alternatives /etc/ssl; do
  if [[ -e "$runtime" ]]; then
    BWRAP_ARGS+=(--ro-bind "$runtime" "$runtime")
  fi
done
bwrap "${BWRAP_ARGS[@]}" \
  --setenv PATH /usr/bin:/bin \
  --setenv HOME /tmp \
  /usr/bin/python3 - "$WORK/canary-secret.txt" "$WORK/canary.sock" <<'PY'
import os
import socket
import sys

canary_file, canary_socket = sys.argv[1], sys.argv[2]
if os.path.exists(canary_file):
    raise SystemExit("canary file is visible inside the sandbox")
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(1)
try:
    client.connect(canary_socket)
    raise SystemExit("canary socket is reachable inside the sandbox")
except OSError:
    pass
print("ok canary file and socket are unreachable in the sandbox")
PY

# 3. The kill-switch stops the proxy cleanly.
"$ENGINE" watchdog --manifest "$WORK/manifest.json" \
  --control-socket "$WORK/control.sock" --send-kill >"$WORK/kill.out"
python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).readline()); assert d["state"]=="kill-sent", d' "$WORK/kill.out"
PROXY_STATUS=0
wait "$PROXY_PID" || PROXY_STATUS=$?
if [[ "$PROXY_STATUS" -ne 4 ]]; then
  echo "proxy exit code after kill-switch was $PROXY_STATUS, expected 4" >&2
  exit 1
fi
PROXY_PID=""
echo "ok kill-switch stopped the proxy with exit code 4"
