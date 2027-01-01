# bloodhound

**Pure-Blood observability, distributed tracing, HDR latency percentiles, metrics, logs & alerting** (`Blood 0.0.30`, `0 unsafe`, `0` lint findings, MIT licensed) — a small, powerful Datadog-in-a-box built for [Bloodstack](https://bloodstack.org).

Replaces Prometheus + Grafana + Tempo + Loki + Alertmanager with a **single native binary** backed by pure-Blood SQLite 3 (`bsqlite`), statically-linked **AWS-LC TLS 1.3 & Ed25519 Peer mTLS**, multiplexed **HTTP/2 (`h2`/`h2c`)**, **`b4` (`4+2` RS) cold snapshot archiving**, an embedded **`blood-web` dashboard**, and a live **`--top` TUI**.

*(Note: `bloodhound` is a Bloodstack observability server — unrelated to SpecterOps's Active Directory security tool.)*

## Highlights

- **OTLP/gRPC (`:4317`) & OTLP/HTTP JSON + Protobuf (`:4318`):** Plug-and-play ingestion for `POST /v1/{traces,metrics,logs}` (`application/json` & `application/x-protobuf`) and standard OTLP/gRPC over HTTP/2 (`TraceService/Export`, `MetricsService/Export`, `LogsService/Export` with `grpc-status` trailers via `--grpc-listen 127.0.0.1:4317` or shared on `:4318`) — decoded by a pure `caps: []` wire parser with constant-time Bearer `--ingest-token` auth. Works out of the box with Bloodstack daemons **and** stock Go, Rust, Python, Java, .NET, and Node OpenTelemetry SDKs.
- **HDR Latency Percentiles (`pkg/hdr`, `caps: []`):** Fixed-memory 22.5 KiB log-linear HDR histograms (`0..255 µs` 1 µs exact, `<=0.39%` relative error up to 268 s) computing real **P50 / P95 / P99** per service (`/api/overview`), per endpoint (`/api/endpoints`), and in Prometheus `/metrics` (`bloodhound_service_latency_us`).
- **Non-Blocking HTTP & HTTPS (`tls.Tls` + `std.sys.Dns`) Scraping, Monitors & Webhooks:** Resolves real DNS hostnames (`https://demo.bloodstack.org/health`) and IPs, runs plain-HTTP scrapes and synthetic monitors asynchronously on the `std.sys.Poll` reactor (zero A→B→A re-entrant OTLP deadlocks, bounded 3s read timeouts), supports HTTPS (`--ca-cert` or OS roots), evaluates error-rate rules (`[[alerts]]`), and dispatches deduplicated `firing → resolved` JSON webhooks.
- **`b4` (`4+2` RS) Cold Snapshot Archiving & Restore CLI:** Checkpoints the `bsqlite` WAL, hashes the snapshot with BLAKE3-128, and uploads `<bucket>/bloodhound-<ts>.sqlite` + `latest.json` via AWS-LC `AWS4-HMAC-SHA256` SigV4 (`--snapshot-interval-sec` or `POST /api/snapshot`). Restore any snapshot fail-closed with `bloodhound restore --b4 ...` (verifies SQLite 3 magic + BLAKE3-128).
- **Ed25519 Peer mTLS 1.3 Federation:** Mutually-authenticated `MTLS1`/`AUTH1`/`OK` TLS 1.3 server enforcement (`--peer-ca`) and multi-collector fleet rollup (`GET /api/federation`, `--federation-peers`), wire-compatible with `bloodrow`, `bloodpact`, and `b4`.
- **Fail-Closed Public Read-Only Mode (`--readonly-ui`), `--redact`, `--ingest-listen` & `--base-path`:** Expose a public live observability console behind `bloodbal`/`bloodmist` (e.g. `--readonly-ui --redact --base-path /observability --ingest-listen 127.0.0.1:4319`) with `READ-ONLY UI` + `REDACTED` badges, automatic scrubbing of loopback/private IPs, ports, `unix:` sockets, filesystem paths, query strings, and auth tokens, 30s idle/slowloris eviction, strict `403`/`401` write gating on the public listener, and a dedicated internal-only OTLP ingest listener.
- **Embedded `blood-web` Dashboard & `--top` TUI:** Time-range picker (`15m / 1h / 6h / 24h`), interactive pure-SVG time-series charts (Span Throughput & Errors, HDR Latency P50/P95/P99 over time, and Prometheus Metric min/avg/max via `/api/timeseries`), indented parent→child **Distributed Trace Waterfall** with clickable span attributes inspector, Metrics, Logs with live `EventSource` SSE streaming toggle, Monitors & Alerts, `bloodhound query`, and live `bloodhound --top`.

## Measured Performance (`bloodwrk`, Apple Silicon, `--opt 3 --lto thin`)

| Workload | Throughput | P50 / P95 Latency | Notes |
|---|---:|---:|---|
| `GET /health` (`c=8, t=2`) | **46,151 req/s** | `147 µs` / `299 µs` | `337 µs` P99, 0 errors |
| `POST /v1/traces` (`c=4, t=2`, 1 span/req) | **3,981 req/s** | `145 µs` / `267 µs` | Live `bsqlite` WAL commit per request, 0 errors |

## Quickstart

```sh
# 1. Check, lint (0 findings), test, and build target/bloodhound
./scripts/build.sh

# 2. Run single-binary observability server (HTTP :4318 + OTLP/gRPC :4317)
./target/bloodhound server --config examples/bloodhound.toml --grpc-listen 127.0.0.1:4317

# 3. Or run in public read-only UI mode behind a reverse proxy (with b4 cold archiving)
./target/bloodhound server --listen 127.0.0.1:4318 --base-path /observability \
  --readonly-ui --ingest-token "$BH_TOKEN" \
  --b4 http://127.0.0.1:9000 --b4-bucket bloodhound-snapshots --snapshot-interval-sec 300

# 4. Restore the latest BLAKE3-verified cold snapshot from b4
./target/bloodhound restore --b4 http://127.0.0.1:9000 --b4-bucket bloodhound-snapshots \
  --b4-access-key b4admin --b4-secret-key b4secret --data ./restored_data

# 5. Point any Bloodstack service (or any OTel SDK) at bloodhound
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318/v1/traces \
  ./target/bloodmist --config config/workers.toml --port 8080

# 6. Open http://127.0.0.1:4318/ or inspect from the terminal:
./target/bloodhound --top --target 127.0.0.1:4318
./target/bloodhound query endpoints --target 127.0.0.1:4318

# 7. Run the 17-part E2E observability probe (incl. OTLP/gRPC, HTTP/protobuf & --redact hardening)
python3 tools/bloodhound_probe.py ./target/bloodhound
```

## License

MIT — Copyright (c) 2026 Matt Croydon. Part of [Bloodstack](https://bloodstack.org).
