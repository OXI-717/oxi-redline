# Load scenarios

Run `redline-engine load --manifest approved.json --scenario scenario.yml --proxy 127.0.0.1:18080 --virtual-users 2` inside the approved lab. The CLI has no direct route to the target. Each user gets one HTTP pool and optionally one simultaneous WebSocket. Both go through the same fixed CONNECT route. Use a load-profile proxy that enforces the manifest's address policy and proof of ownership. It must not intercept TLS.

The example uses a synthetic lab host. Supply an approved load manifest with an exact host, port, methods and an open time window. `load` and `proxy` apply one authorization rule: every contour except `local-lab` needs a current ownership check for the host, and an external contour needs a pinned-IP check for load. A `local-lab` host needs no check, but a declared one must be current for the whole run. Allow enough time for warm-up, measurement and one second of shutdown. The proxy must pin the upstream IP. The full scenario and any credentials belong outside the repository.

Optional `--target-ca-file <path>` (and the `target_ca_file` parameter of `serve --stdio` `action=load`) adds a private CA to the HTTP and WebSocket trust roots. The file must be an existing regular non-symlink PEM file of at most 256 KiB containing only valid `CERTIFICATE` blocks; an empty or malformed file is refused. It is refused fail-closed on an `external-owned` manifest. TLS verification is never disabled.

```yaml
run_id: run_local001
host: lab-web
port: 8443
request_timeout_ms: 1500
warmup_ms: 5000
duration_ms: 20000
window_ms: 1000
model: {type: arrival_rate, iterations_per_second: 10}
watchdog:
  proxy_health: 127.0.0.1:18081
  target_metrics: 127.0.0.1:18082
  interval_ms: 250
  timeout_ms: 150
  max_misses: 3
  max_value: 80
websocket:
  path: /events
  timestamp_pointer: /sent_ms
  control_pointer: /server_ms
scenarios:
  - weight: 3
    steps:
      - method: GET
        path: "/item?user={{vu_id}}&page={{iteration}}"
        extract: {name: item, pointer: /id}
      - method: GET
        path: "/stock?item={{item}}"
  - weight: 1
    steps:
      - method: GET
        path: /summary
```

* Use `model: {type: closed, expected_interval_ms: 50}` for sequential iterations with histogram correction at the expected sampling interval. Arrival rate counts scenario starts across all users. Latency includes scheduling delay on the first step. Each missed slot increments the counter once. Its wait contributes to each window until the user is free or the run ends. The manifest's rolling request cap covers steps, refreshes and WS upgrades.
* Only query values and optional request `body` strings support substitution. Query values are percent encoded. Body substitutions are literal. Extractors take a JSON Pointer to a scalar from an earlier step in the same iteration. The body limit for extraction and WS frames is 256 KiB. Redirects are disabled.
* Optional `proxy_authorization` is the complete CONNECT authorization value. Optional `additional_proxies` is a list of loopback `{address, health}` pairs. Assignment uses the user index modulo the number of routes, starting with the CLI proxy. Each route is monitored independently. There is no failover.
* Optional `jwt` accepts a refresh `path`, a complete `authorization` header for that POST, `token_pointer`, `ahead_ms` and `jitter_ms`. Extracted credentials stay with the user. The untrusted expiration claim only schedules the next refresh. The timer runs independently of scenario steps. Target timeouts and HTTP 408, 429 and 5xx responses count as errors and trigger a refresh retry under the same request cap. The delay doubles from 100 ms to a maximum of 2 seconds and resets on success. A proxy failure, invalid token or insufficient remaining lifetime stops the run. Only successful scenario steps count toward completion. The service validates credentials. Replacing a token reopens the authenticated WS.
* Provide separate local health adapters. Every proxy must answer `GET /health` with 204. A single failure stops the run. The out-of-band target collector returns a numeric sample such as `{"value": 25}` from `GET /metrics`. A value over the threshold stops immediately. Consecutive missing samples stop at `max_misses`. No VU starts until both inputs are healthy. The engine opens no management port. An external supervisor owns shutdown of the proxy after the engine stops.
* The WS timestamps are Unix milliseconds. The optional control event anchors the monotonic clock. The upgrade response's Date header provides a fallback with one-second resolution. Missing calibration counts as an error.
* Stdout carries v1 NDJSON. Each window emits a corrected p99 in microseconds plus counters, raw p99, corrected p50 and WS freshness p99 in labels. A window with missed arrivals still reports corrected percentiles. Raw p99 requires a finished request. The in_flight and in_flight_max_us labels count outstanding requests and give the oldest age. The terminal window adds their ages to the corrected distribution and reports unfinished separately from completed requests. A refused tunnel is timed before it is asked for its cause, so that wait is neither latency nor in flight; if the run ends first, the attempt counts as unfinished. The writer reserves a queue slot for that window. The writer emits at most ten metrics per second. `metrics_dropped` is cumulative. A stalled or broken output must not delay cancellation. SIGINT and Unix SIGTERM request an aborted commit. Require a completed commit and successful process exit before consuming a run as complete.

## Local acceptance profiles

Run the fast tests with `cargo test --locked -p redline-engine` from the Rust workspace. They generate a temporary TLS certificate and use only loopback sockets. To run large profiles separately on a dedicated Linux machine, use these commands.

```sh
cargo test --release --locked -p redline-engine --bin redline-engine thousands_of_users -- --ignored --nocapture
cargo test --release --locked -p redline-engine --bin redline-engine thirty_minute_soak -- --ignored --nocapture
cargo test --release --locked -p redline-engine --bin redline-engine reference_rps -- --ignored --nocapture
```

The first profile measures startup with shared and independent TLS configurations and opens 1,000 then 5,000 HTTP/2 and WS pairs. The rig shares the process descriptor table with the proxy and target. The soak uses one user at 70% of the measured CONNECT rate. The reference profile needs `oha` on PATH. It compares a single HTTP/2 stream on the direct and authenticated tunnel paths. These are local transport measurements. The production proxy ceilings for load and TLS interception require the corresponding proxy builds and an authorized integration lab.
