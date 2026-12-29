#!/usr/bin/env bash
# Acceptance test of the proxy sandbox. The adapter runs inside bwrap with a
# network namespace of its own, so "no packet bypasses the proxy" is a property
# of the kernel and not of an adapter that honours HTTP_PROXY:
#   1. the only interface inside is loopback, and direct connections and DNS
#      lookups fail;
#   2. the only way out is the socket of `proxy --unix-socket`, the one host
#      file mounted for it, bridged to a loopback port inside; strace shows
#      that a proxied adapter connects nowhere else;
#   3. the proxy refuses a target outside the manifest;
#   4. a canary file and a listening canary socket of the host are unreachable;
#   5. the kill-switch stops the proxy, which removes its socket.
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
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf -- "$WORK"
}
trap cleanup EXIT
mkdir "$WORK/tools" "$WORK/out"
# The proxy takes a socket only in a directory that nobody else may write.
mkdir -m 700 "$WORK/link"

# The run window is around now: an expired manifest does not start a proxy.
python3 - "$WORK/manifest.json" <<'PY'
import datetime
import json
import sys


def utc(minutes):
    moment = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


manifest = {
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
        "checks": [],
    },
    "window_utc": {"start": utc(-5), "end": utc(30)},
    "emergency_contact": {
        "role": "on-call engineer",
        "channel": "email",
        "address": "oncall@example.com",
    },
}
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump(manifest, handle)
PY

"$ENGINE" proxy \
  --manifest "$WORK/manifest.json" \
  --profile dast-passthrough \
  --listen 127.0.0.1:0 \
  --control-socket "$WORK/control.sock" \
  --unix-socket "$WORK/link/proxy.sock" \
  --run-id run_00000000 >"$WORK/proxy.out" 2>"$WORK/proxy.err" &
PROXY_PID=$!
PIDS+=("$PROXY_PID")

LISTEN=""
for _ in $(seq 1 200); do
  if [[ -s "$WORK/proxy.out" ]]; then
    LISTEN="$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["listen"])' "$WORK/proxy.out" 2>/dev/null || true)"
    [[ -n "$LISTEN" ]] && break
  fi
  if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    echo "proxy exited before ready" >&2
    cat "$WORK/proxy.out" "$WORK/proxy.err" >&2 || true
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

# A bridge between a Unix socket and a loopback TCP port: inside the sandbox it
# gives an HTTP_PROXY adapter a port, outside it serves the canary socket.
cat >"$WORK/tools/bridge.py" <<'PY'
import socket
import sys
import threading


def endpoint(text):
    if text.startswith("unix:"):
        return socket.AF_UNIX, text[5:]
    host, port = text.rsplit(":", 1)
    return socket.AF_INET, (host, int(port))


def pump(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(client, target):
    family, address = endpoint(target)
    with client, socket.socket(family, socket.SOCK_STREAM) as upstream:
        upstream.connect(address)
        forward = threading.Thread(target=pump, args=(client, upstream))
        forward.start()
        pump(upstream, client)
        forward.join()


family, address = endpoint(sys.argv[1])
server = socket.socket(family, socket.SOCK_STREAM)
server.bind(address)
server.listen(16)
print("ready", flush=True)
while True:
    connection, _ = server.accept()
    threading.Thread(target=serve, args=(connection, sys.argv[2]), daemon=True).start()
PY

wait_for_line() {
  for _ in $(seq 1 200); do
    [[ -s "$1" ]] && return 0
    sleep 0.05
  done
  echo "no ready line in $1" >&2
  exit 1
}

if [[ ! -S "$WORK/link/proxy.sock" ]]; then
  echo "the proxy did not create its unix socket" >&2
  exit 1
fi

# Host canaries: a file and a socket that somebody really listens on.
echo "canary-value" >"$WORK/canary-secret.txt"
python3 "$WORK/tools/bridge.py" "unix:$WORK/canary.sock" "$LISTEN" >"$WORK/canary.out" &
PIDS+=("$!")
wait_for_line "$WORK/canary.out"

# The adapter that honours the proxy. Only its system calls are traced.
cat >"$WORK/tools/adapter.py" <<'PY'
import urllib.error
import urllib.request

try:
    urllib.request.urlopen("http://blocked.example.com/", timeout=10)
    raise SystemExit("proxy did not block the out-of-scope target")
except urllib.error.HTTPError as error:
    if error.code != 403:
        raise SystemExit(f"unexpected proxy answer: {error.code}")
print("ok the proxy refused the out-of-scope target")
PY

# The adapter that ignores the proxy: every way around it must fail.
cat >"$WORK/tools/escape.py" <<'PY'
import os
import socket
import sys

canary_file, canary_socket, host_proxy_port = sys.argv[1], sys.argv[2], int(sys.argv[3])

with open("/proc/net/dev", encoding="utf-8") as handle:
    interfaces = [line.split(":")[0].strip() for line in handle.readlines()[2:]]
if interfaces != ["lo"]:
    raise SystemExit(f"unexpected interfaces in the sandbox: {interfaces}")
with open("/proc/net/route", encoding="utf-8") as handle:
    if len(handle.readlines()) > 1:
        raise SystemExit("the sandbox has a route")

for target in [("198.51.100.7", 80), ("198.51.100.53", 53), ("127.0.0.1", host_proxy_port)]:
    try:
        socket.create_connection(target, timeout=2)
        raise SystemExit(f"direct connection succeeded: {target}")
    except OSError:
        pass

datagram = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    datagram.sendto(b"x", ("198.51.100.53", 53))
    raise SystemExit("a datagram left the sandbox")
except OSError:
    pass

try:
    socket.getaddrinfo("example.com", 80)
    raise SystemExit("a name was resolved inside the sandbox")
except OSError:
    pass

if os.path.exists(canary_file) or os.path.exists(canary_socket):
    raise SystemExit("a host canary is visible inside the sandbox")
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(1)
try:
    client.connect(canary_socket)
    raise SystemExit("the canary socket is reachable inside the sandbox")
except OSError:
    pass
print("ok only loopback inside; direct traffic, DNS and host canaries are unreachable")
PY

cat >"$WORK/tools/inside.sh" <<'SH'
set -eu
adapter_side=127.0.0.1:18080
python3 /tools/escape.py "$1" "$2" "$3"
python3 /tools/bridge.py "$adapter_side" unix:/run/redline/proxy.sock >/tmp/bridge.out &
bridge=$!
for _ in $(seq 1 200); do
  [ -s /tmp/bridge.out ] && break
  sleep 0.05
done
status=0
HTTP_PROXY="http://$adapter_side" HTTPS_PROXY="http://$adapter_side" \
  strace -f -e trace=connect,sendto,sendmsg,sendmmsg -o /work/adapter.strace \
  python3 /tools/adapter.py || status=$?
kill "$bridge"
exit "$status"
SH

BWRAP_ARGS=(
  --unshare-all --die-with-parent --new-session --clearenv
  --tmpfs / --proc /proc --dev /dev --tmpfs /tmp
)
for runtime in /usr /bin /lib /lib64 /etc/ld.so.cache /etc/alternatives; do
  if [[ -e "$runtime" ]]; then
    BWRAP_ARGS+=(--ro-bind "$runtime" "$runtime")
  fi
done
bwrap "${BWRAP_ARGS[@]}" \
  --ro-bind "$WORK/tools" /tools \
  --bind "$WORK/out" /work \
  --bind "$WORK/link/proxy.sock" /run/redline/proxy.sock \
  --setenv PATH /usr/bin:/bin \
  --setenv HOME /tmp \
  /bin/sh /tools/inside.sh "$WORK/canary-secret.txt" "$WORK/canary.sock" "$PROXY_PORT"

python3 - "$WORK/out/adapter.strace" <<'PY'
import re
import sys

PROXY = ("127.0.0.1", 18080)
connections = []
with open(sys.argv[1], encoding="utf-8", errors="replace") as handle:
    for line in handle:
        if not re.search(r"\b(connect|sendto|sendmsg|sendmmsg)\(", line):
            continue
        if "AF_INET" not in line:
            continue
        port = re.search(r"htons\((\d+)\)", line)
        address = re.search(r'(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")', line)
        if not port or not address:
            raise SystemExit(f"unreadable network call: {line.strip()}")
        target = (address.group(1) or address.group(2), int(port.group(1)))
        if target != PROXY:
            raise SystemExit(f"traffic outside the proxy: {target}")
        connections.append(target)
if not connections:
    raise SystemExit("strace saw no connection to the proxy")
print(f"ok {len(connections)} network call(s), all to the proxy; no DNS query")
PY

# The kill-switch stops the proxy cleanly.
"$ENGINE" watchdog --manifest "$WORK/manifest.json" \
  --control-socket "$WORK/control.sock" --send-kill >"$WORK/kill.out"
python3 -c 'import json,sys; d=json.loads(open(sys.argv[1]).readline()); assert d["state"]=="kill-sent", d' "$WORK/kill.out"
PROXY_STATUS=0
wait "$PROXY_PID" || PROXY_STATUS=$?
if [[ "$PROXY_STATUS" -ne 4 ]]; then
  echo "proxy exit code after kill-switch was $PROXY_STATUS, expected 4" >&2
  exit 1
fi
unset 'PIDS[0]'
if [[ -e "$WORK/link/proxy.sock" ]]; then
  echo "the proxy left its unix socket behind" >&2
  exit 1
fi
echo "ok kill-switch stopped the proxy with exit code 4 and removed its socket"
