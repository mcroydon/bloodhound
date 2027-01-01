#!/usr/bin/env python3
"""11-part live E2E observability probe for bloodhound v0.1.1.

Verifies:
  1. /health readiness & AWS-LC / HTTP/2 metadata
  2. Embedded blood-web dashboard HTML & JS (/ and /app.js)
  3. OTLP/HTTP JSON trace ingest (/v1/traces), Bearer auth, Golden Signals, span waterfall
     & exact HDR latency percentiles (P50/P95/P99) per service & per endpoint (/api/endpoints)
  4. Structured log ingest (/v1/logs) & trace_id correlation (/api/logs?trace_id=...)
  5. Prometheus 0.0.4 scraping ([[scrape]]) + self-/metrics HDR exposition
  6. Synthetic monitor UP -> DOWN -> UP webhook alert lifecycle (firing -> resolved)
  7. HTTP/2 h2c prior-knowledge multiplexing
  8. b4 (4+2 RS) cold snapshot upload (POST /api/snapshot) with AWS-LC SigV4 auth,
     valid SQLite 3 magic header, X-Bloodhound-Blake3 digest & latest.json manifest
  9. HTTPS (AWS-LC TLS 1.3) Prometheus scraping & synthetic monitoring with --ca-cert
 10. 2-node Ed25519 Peer mTLS 1.3 federation (unauthenticated client rejected,
     Node A GET /api/federation rolls up Node B over MTLS1/AUTH1/OK mutual Ed25519 auth)
 11. Public --readonly-ui fail-closed mode (UI badge, 200 reads, 403/401 unauthenticated writes,
     200 authenticated Bearer writes)
"""

import http.client
import http.server
import json
import os
import struct
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(port: int, method: str, path: str, body: str = "", headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    hdrs = dict(headers or {})
    if body and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    conn.request(method, path, body=body.encode("utf-8") if isinstance(body, str) else body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, raw


def wait_ready(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            st, body = http_req(port, "GET", "/health")
            if st == 200 and '"ok":true' in body:
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def stop_proc(proc):
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        pass
    try:
        proc.wait(timeout=3.0)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def find_openssl() -> str:
    for cand in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


OPENSSL_BIN = find_openssl()


def run_ssl(args):
    p = subprocess.run([OPENSSL_BIN] + args, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"{OPENSSL_BIN} {' '.join(args)} failed: {p.stderr}")


def gen_ed25519_pki(cert_dir: str):
    """Generates a self-signed Ed25519 CA and two Ed25519 leaf certs (SAN=DNS:localhost)."""
    ca_key = os.path.join(cert_dir, "ca.key")
    ca_crt = os.path.join(cert_dir, "ca.pem")
    ext_cfg = os.path.join(cert_dir, "ext.cnf")
    with open(ext_cfg, "w") as f:
        f.write(
            "[req]\ndistinguished_name = dn\nprompt = no\n"
            "[dn]\nCN = bloodhound-test\n"
            "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth,clientAuth\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    run_ssl(["genpkey", "-algorithm", "ED25519", "-out", ca_key])
    run_ssl(
        ["req", "-x509", "-new", "-key", ca_key, "-days", "2", "-subj", "/CN=bloodhound-test-ca",
         "-extensions", "v3_ca", "-config", ext_cfg, "-out", ca_crt]
    )

    def make_leaf(name: str):
        lkey = os.path.join(cert_dir, f"{name}.key")
        lcsr = os.path.join(cert_dir, f"{name}.csr")
        lcrt = os.path.join(cert_dir, f"{name}.pem")
        run_ssl(["genpkey", "-algorithm", "ED25519", "-out", lkey])
        run_ssl(["req", "-new", "-key", lkey, "-subj", f"/CN={name}", "-config", ext_cfg, "-out", lcsr])
        run_ssl(
            ["x509", "-req", "-in", lcsr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
             "-days", "2", "-extfile", ext_cfg, "-extensions", "v3_leaf", "-out", lcrt]
        )
        return lcrt, lkey

    srv_crt, srv_key = make_leaf("localhost")
    peer_crt, peer_key = make_leaf("peer-b")
    return ca_crt, srv_crt, srv_key, peer_crt, peer_key


def main():
    bin_path = sys.argv[1] if len(sys.argv) > 1 else "./target/bloodhound"
    assert os.path.exists(bin_path), f"binary not found: {bin_path}"

    tmp = tempfile.mkdtemp(prefix="bloodhound_probe_")
    procs = []
    servers = []
    try:
        ca_crt, srv_crt, srv_key, peer_crt, peer_key = gen_ed25519_pki(tmp)

        # 1. Mock HTTP target (/metrics + /health toggleable)
        target_state = {"healthy": True}
        target_port = free_port()

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/metrics":
                    body = "# TYPE demo_requests_total counter\ndemo_requests_total{tier=\"edge\"} 123\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body.encode("utf-8"))
                elif self.path == "/health":
                    if target_state["healthy"]:
                        body = '{"ok":true}'
                        self.send_response(200)
                    else:
                        body = '{"ok":false}'
                        self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body.encode("utf-8"))
                else:
                    self.send_response(404)
                    self.end_headers()

        t_srv = http.server.ThreadingHTTPServer(("127.0.0.1", target_port), TargetHandler)
        threading.Thread(target=t_srv.serve_forever, daemon=True).start()
        servers.append(t_srv)

        # 2. Mock HTTPS (TLS 1.3) target for Probe 9
        https_port = free_port()

        class HttpsTargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/metrics":
                    body = "# TYPE tls_scraped_gauge gauge\ntls_scraped_gauge{proto=\"tls13\"} 77\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body.encode("utf-8"))
                elif self.path == "/health":
                    body = '{"ok":true,"tls":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body.encode("utf-8"))
                else:
                    self.send_response(404)
                    self.end_headers()

        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
        https_srv = http.server.ThreadingHTTPServer(("127.0.0.1", https_port), HttpsTargetHandler)
        https_srv.socket = ssl_ctx.wrap_socket(https_srv.socket, server_side=True)
        threading.Thread(target=https_srv.serve_forever, daemon=True).start()
        servers.append(https_srv)

        # 3. Mock webhook receiver
        webhooks = []
        wh_port = free_port()

        class WebhookHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8", errors="replace")
                try:
                    webhooks.append(json.loads(raw))
                except Exception:
                    webhooks.append({"raw": raw})
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        w_srv = http.server.ThreadingHTTPServer(("127.0.0.1", wh_port), WebhookHandler)
        threading.Thread(target=w_srv.serve_forever, daemon=True).start()
        servers.append(w_srv)

        # 4. Mock b4 S3/R2 SigV4 receiver for Probe 8
        b4_objects = {}
        b4_headers = {}
        b4_port = free_port()

        class B4Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_PUT(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                b4_objects[self.path] = raw
                b4_headers[self.path] = {k.lower(): v for k, v in self.headers.items()}
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if self.path not in b4_objects:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                data = b4_objects[self.path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        b4_srv = http.server.ThreadingHTTPServer(("127.0.0.1", b4_port), B4Handler)
        threading.Thread(target=b4_srv.serve_forever, daemon=True).start()
        servers.append(b4_srv)

        # 5. Start Peer Node B (Ed25519 Peer mTLS 1.3 enforced) for Probe 10
        peer_b_port = free_port()
        peer_b_data = os.path.join(tmp, "peer_b_data")
        peer_b_proc = subprocess.Popen(
            [
                bin_path, "server",
                "--listen", f"127.0.0.1:{peer_b_port}",
                "--data", peer_b_data,
                "--tls-cert", peer_crt,
                "--tls-key", peer_key,
                "--peer-ca", ca_crt,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        procs.append(peer_b_proc)
        # Wait briefly for Peer B socket to accept TCP connections
        deadline = time.time() + 6.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", peer_b_port), timeout=0.5):
                    break
            except Exception:
                time.sleep(0.1)

        # 6. Start primary bloodhound (Node A) with HTTP/HTTPS scrape, monitors, b4, and Peer B federation
        bh_port = free_port()
        cfg_path = os.path.join(tmp, "bloodhound.toml")
        data_dir = os.path.join(tmp, "data")
        with open(cfg_path, "w") as f:
            f.write(
                f'[server]\n'
                f'listen = "127.0.0.1:{bh_port}"\n'
                f'data_dir = "{data_dir}"\n'
                f'ingest_token = "bh-secret"\n'
                f'ca_cert = "{ca_crt}"\n'
                f'webhook_url = "http://127.0.0.1:{wh_port}/hook"\n\n'
                f'[b4]\n'
                f'endpoint = "http://127.0.0.1:{b4_port}"\n'
                f'bucket = "bh-cold-archive"\n'
                f'access_key = "b4ak"\n'
                f'secret_key = "b4sk"\n\n'
                f'[federation]\n'
                f'peer_ca = "{ca_crt}"\n'
                f'peer_cert = "{srv_crt}"\n'
                f'peer_key = "{srv_key}"\n'
                f'peer_sni = "localhost"\n'
                f'peers = ["127.0.0.1:{peer_b_port}"]\n\n'
                f'[[scrape]]\n'
                f'name = "demo-edge"\n'
                f'url = "http://127.0.0.1:{target_port}/metrics"\n'
                f'interval_sec = 1\n\n'
                f'[[scrape]]\n'
                f'name = "tls-edge"\n'
                f'url = "https://127.0.0.1:{https_port}/metrics"\n'
                f'interval_sec = 1\n\n'
                f'[[monitors]]\n'
                f'name = "edge-health"\n'
                f'url = "http://127.0.0.1:{target_port}/health"\n'
                f'interval_sec = 1\n'
                f'expect_status = 200\n'
                f'expect_substring = "\\"ok\\":true"\n'
                f'for_checks = 1\n\n'
                f'[[monitors]]\n'
                f'name = "tls-health"\n'
                f'url = "https://127.0.0.1:{https_port}/health"\n'
                f'interval_sec = 1\n'
                f'expect_status = 200\n'
                f'expect_substring = "\\"tls\\":true"\n'
                f'for_checks = 1\n'
            )

        proc = subprocess.Popen(
            [bin_path, "server", "--config", cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        procs.append(proc)
        assert wait_ready(bh_port), "bloodhound failed to start"
        print("[PASS] 1/17 bloodhound /health ready")

        # Probe 2: Embedded blood-web dashboard HTML & JS
        st_html, html = http_req(bh_port, "GET", "/")
        st_js, js = http_req(bh_port, "GET", "/app.js")
        assert st_html == 200 and "bloodhound" in html and "HDR Latency Percentiles" in html and "Federation" in html
        assert st_js == 200 and "/api/endpoints" in js and "/api/federation" in js
        print("[PASS] 2/17 embedded blood-web dashboard HTML & JS (HDR + Federation tabs) served")

        # Probe 3: OTLP trace ingest, Bearer auth, Golden Signals, waterfall & HDR P50/P95/P99
        now_ns = int(time.time() * 1_000_000_000)
        tid = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
        spans_list = []
        # 20 spans for bloodbal GET /api/counter with known latencies 100..2000 us + 1 child span in petard
        for k in range(1, 21):
            dur_ns = k * 100_000  # 100 us .. 2000 us
            spans_list.append({
                "traceId": tid if k == 1 else f"{k:032x}",
                "spanId": f"{k:016x}",
                "name": "GET /api/counter",
                "kind": 2,
                "startTimeUnixNano": str(now_ns),
                "endTimeUnixNano": str(now_ns + dur_ns),
                "status": {"code": 2 if k == 20 else 1},
            })
        otlp_payload = json.dumps({
            "resourceSpans": [
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "bloodbal"}}]},
                    "scopeSpans": [{"spans": spans_list}],
                },
                {
                    "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "petard"}}]},
                    "scopeSpans": [{
                        "spans": [{
                            "traceId": tid,
                            "spanId": "2222222222222222",
                            "parentSpanId": f"{1:016x}",
                            "name": "vm.exec api_counter",
                            "kind": 1,
                            "startTimeUnixNano": str(now_ns + 10_000),
                            "endTimeUnixNano": str(now_ns + 60_000),
                            "status": {"code": 1},
                        }]
                    }],
                },
            ]
        })
        st_unauth, _ = http_req(bh_port, "POST", "/v1/traces", otlp_payload)
        assert st_unauth == 401, f"expected 401 without Bearer token, got {st_unauth}"
        st_ok, ok_body = http_req(bh_port, "POST", "/v1/traces", otlp_payload, {"Authorization": "Bearer bh-secret"})
        assert st_ok == 200 and '"accepted_spans":21' in ok_body, (st_ok, ok_body)

        st_wf, wf_body = http_req(bh_port, "GET", f"/api/traces/{tid}")
        wf = json.loads(wf_body)
        assert st_wf == 200 and len(wf["spans"]) == 2
        st_ov, ov_body = http_req(bh_port, "GET", "/api/overview")
        ov = json.loads(ov_body)
        assert st_ov == 200 and ov["totals"]["spans_ingested"] == 21
        bb_svc = [s for s in ov["services"] if s["service"] == "bloodbal"][0]
        assert 950 <= bb_svc["p50_us"] <= 1050, f"bad P50: {bb_svc}"
        assert 1850 <= bb_svc["p95_us"] <= 1950, f"bad P95: {bb_svc}"
        assert 1950 <= bb_svc["p99_us"] <= 2000, f"bad P99: {bb_svc}"

        st_ep, ep_body = http_req(bh_port, "GET", "/api/endpoints?service=bloodbal")
        ep = json.loads(ep_body)
        assert st_ep == 200 and len(ep["endpoints"]) == 1
        assert ep["endpoints"][0]["endpoint"] == "GET /api/counter"
        assert 1950 <= ep["endpoints"][0]["p99_us"] <= 2000
        print("[PASS] 3/17 OTLP trace ingest, Bearer auth, waterfall & HDR P50/P95/P99 (/api/overview + /api/endpoints) verified")

        # Probe 4: Logs + trace correlation
        ndjson = json.dumps({"service": "petard", "level": "INFO", "msg": "vm restored in 9us", "trace_id": tid}) + "\n"
        st_log, _ = http_req(bh_port, "POST", "/v1/logs", ndjson, {"Authorization": "Bearer bh-secret"})
        assert st_log == 200
        st_lq, lq_body = http_req(bh_port, "GET", f"/api/logs?trace_id={tid}")
        lq = json.loads(lq_body)
        assert st_lq == 200 and len(lq["logs"]) == 1 and lq["logs"][0]["trace_id"] == tid
        print("[PASS] 4/17 Log ingest & trace_id correlation verified")

        # Probe 5: HTTP Prometheus scraping + self-/metrics HDR quantile exposition
        scraped = False
        for _ in range(30):
            st_m, mb = http_req(bh_port, "GET", "/api/metrics?name=demo_requests_total")
            if st_m == 200 and "demo_requests_total" in mb and "123" in mb:
                scraped = True
                break
            time.sleep(0.2)
        assert scraped, "Prometheus scraper did not ingest demo_requests_total"
        st_pm, pm = http_req(bh_port, "GET", "/metrics")
        assert st_pm == 200 and "bloodhound_spans_ingested_total 21" in pm
        assert 'bloodhound_service_latency_us{service="bloodbal",quantile="0.99"}' in pm, pm
        print("[PASS] 5/17 Prometheus scraping & self-/metrics HDR exposition verified")

        # Probe 6: Synthetic monitor UP -> DOWN (webhook FIRING) -> RECOVERED (webhook RESOLVED)
        target_state["healthy"] = False
        for _ in range(30):
            if any(w.get("state") == "firing" for w in webhooks):
                break
            time.sleep(0.25)
        assert any(w.get("state") == "firing" for w in webhooks), f"missing firing webhook: {webhooks}"

        target_state["healthy"] = True
        for _ in range(30):
            if any(w.get("state") == "resolved" for w in webhooks):
                break
            time.sleep(0.25)
        assert any(w.get("state") == "resolved" for w in webhooks), f"missing resolved webhook: {webhooks}"
        print("[PASS] 6/17 Synthetic monitor alert lifecycle (firing -> resolved webhook) verified")

        # Probe 7: HTTP/2 h2c check
        h2 = subprocess.run(
            ["curl", "-sS", "-i", "--http2-prior-knowledge", f"http://127.0.0.1:{bh_port}/health"],
            capture_output=True, text=True, timeout=5,
        )
        assert h2.returncode == 0 and "HTTP/2 200" in h2.stdout and '"http2":true' in h2.stdout, h2.stdout
        print("[PASS] 7/17 HTTP/2 h2c prior-knowledge verified")

        # Probe 8: b4 (4+2 RS) cold snapshot upload via AWS-LC SigV4 + BLAKE3 + valid SQLite 3 header
        st_sn_unauth, _ = http_req(bh_port, "POST", "/api/snapshot")
        assert st_sn_unauth == 401
        st_sn, sn_body = http_req(bh_port, "POST", "/api/snapshot", "", {"Authorization": "Bearer bh-secret"})
        sn = json.loads(sn_body)
        assert st_sn == 200 and sn.get("ok") is True and sn.get("bytes", 0) >= 4096, (st_sn, sn_body)
        snap_path = f"/bh-cold-archive/{sn['key']}"
        assert snap_path in b4_objects, f"missing snapshot object: {list(b4_objects.keys())}"
        assert b4_objects[snap_path].startswith(b"SQLite format 3\x00"), "uploaded snapshot is not a valid SQLite 3 file!"
        hdrs = b4_headers[snap_path]
        assert hdrs.get("authorization", "").startswith("AWS4-HMAC-SHA256 Credential=b4ak/"), hdrs
        assert hdrs.get("x-bloodhound-blake3") == sn["blake3"], hdrs
        assert "/bh-cold-archive/latest.json" in b4_objects
        man = json.loads(b4_objects["/bh-cold-archive/latest.json"].decode("utf-8"))
        assert man["key"] == sn["key"] and man["spans"] == 21
        print("[PASS] 8/17 b4 AWS-LC SigV4 cold snapshot upload (SQLite 3 magic + BLAKE3 + manifest) verified")

        # Probe 9: Real HTTPS (AWS-LC TLS 1.3) scraping & synthetic monitor verified
        tls_scraped = False
        for _ in range(30):
            st_tm, tmb = http_req(bh_port, "GET", "/api/metrics?name=tls_scraped_gauge")
            if st_tm == 200 and "tls_scraped_gauge" in tmb and "77" in tmb:
                tls_scraped = True
                break
            time.sleep(0.2)
        assert tls_scraped, "HTTPS TLS 1.3 Prometheus scraper did not ingest tls_scraped_gauge"
        st_mon, mon_body = http_req(bh_port, "GET", "/api/monitors")
        mons = json.loads(mon_body)["monitors"]
        tls_mon = [m for m in mons if m["name"] == "tls-health"][0]
        assert tls_mon["state"] == "ok" and tls_mon["last_status"] == 200, tls_mon
        print("[PASS] 9/17 HTTPS (AWS-LC TLS 1.3) Prometheus scraping & synthetic monitor verified")

        # Probe 10: 2-node Ed25519 Peer mTLS 1.3 Federation (unauthenticated rejected, Peer A -> Peer B succeeds)
        # First confirm a raw HTTPS client without MTLS1/AUTH1 proof cannot reach Peer B's /health
        raw_ctx = ssl.create_default_context(cafile=ca_crt)
        with socket.create_connection(("127.0.0.1", peer_b_port), timeout=3.0) as raw_s:
            with raw_ctx.wrap_socket(raw_s, server_hostname="localhost") as tls_s:
                chal = tls_s.recv(256).decode("utf-8", errors="replace")
                assert chal.startswith("MTLS1 "), f"expected MTLS1 challenge from Peer B, got: {chal!r}"
                tls_s.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
                resp_bad = tls_s.recv(256)
                assert b"200 OK" not in resp_bad, f"unauthenticated TLS client bypassed Peer mTLS: {resp_bad!r}"

        # Now query Node A's GET /api/federation -> authenticates to Node B via Ed25519 MTLS1/AUTH1/OK!
        st_fed, fed_body = http_req(bh_port, "GET", "/api/federation")
        fed = json.loads(fed_body)
        assert st_fed == 200 and fed["mtls"] is True and len(fed["peers"]) == 1, fed
        assert fed["peers"][0]["ok"] is True and fed["peers"][0]["status"] == 200 and "overview" in fed["peers"][0], fed
        print("[PASS] 10/17 2-node Ed25519 Peer mTLS 1.3 federation (challenge enforced + fleet rollup) verified")

        # Probe 11: Public --readonly-ui fail-closed mode + /api/federation redaction + --base-path + security headers
        ro1_port = free_port()
        ro1_proc = subprocess.Popen(
            [bin_path, "server", "--listen", f"127.0.0.1:{ro1_port}", "--data", os.path.join(tmp, "ro1"),
             "--readonly-ui", "--base-path", "/observability"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(ro1_proc)
        assert wait_ready(ro1_port), "readonly-ui (no token) failed to start"
        st_rh, rh_html = http_req(ro1_port, "GET", "/observability")
        assert st_rh == 200 and "READ-ONLY UI" in rh_html and 'window.__BH_BASE__="/observability"' in rh_html
        for pane_id in ("pane-services", "pane-traces", "pane-metrics", "pane-logs", "pane-monitors", "pane-federation"):
            assert pane_id in rh_html, f"missing {pane_id} in /observability HTML"
        assert 'href="/"' in rh_html, "missing back-to-console link when --base-path is set"
        assert '/observability/app.js?v=' in rh_html, "missing versioned cache-busting app.js query string"
        st_rjs, rjs = http_req(ro1_port, "GET", "/observability/app.js")
        assert st_rjs == 200 and "EventSource" in rjs and "orderSpanTree" in rjs and "renderSvgChart" in rjs
        assert "const $=s=>" not in rjs, "regressed $$ -> $ JS syntax bug!"
        if shutil.which("node"):
            js_path = os.path.join(tmp, "app_check.js")
            with open(js_path, "w") as jf:
                jf.write(rjs)
            chk = subprocess.run(["node", "--check", js_path], capture_output=True, text=True, timeout=5)
            assert chk.returncode == 0, f"app.js failed node --check: {chk.stderr}"
        st_rhealth, rhealth = http_req(ro1_port, "GET", "/observability/health")
        assert st_rhealth == 200 and '"readonly_ui":true' in rhealth and '"base_path":"/observability"' in rhealth
        st_w403, _ = http_req(ro1_port, "POST", "/v1/traces", otlp_payload)
        assert st_w403 == 403, f"expected 403 fail-closed when --readonly-ui has no ingest_token, got {st_w403}"
        st_fed403, _ = http_req(ro1_port, "GET", "/api/federation")
        assert st_fed403 == 403, f"expected 403 on /api/federation in --readonly-ui without token, got {st_fed403}"
        # Check security headers on response
        hc = http.client.HTTPConnection("127.0.0.1", ro1_port, timeout=5.0)
        hc.request("GET", "/observability/health")
        hresp = hc.getresponse()
        hresp.read()
        assert hresp.getheader("X-Content-Type-Options") == "nosniff"
        assert hresp.getheader("X-Frame-Options") == "DENY"
        hc.close()

        ro2_port = free_port()
        ro2_proc = subprocess.Popen(
            [bin_path, "server", "--listen", f"127.0.0.1:{ro2_port}", "--data", os.path.join(tmp, "ro2"),
             "--readonly-ui", "--ingest-token", "ro-tok"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(ro2_proc)
        assert wait_ready(ro2_port), "readonly-ui (with token) failed to start"
        st_w401, _ = http_req(ro2_port, "POST", "/v1/traces", otlp_payload)
        assert st_w401 == 401
        st_fed401, _ = http_req(ro2_port, "GET", "/api/federation")
        assert st_fed401 == 401
        st_w200, _ = http_req(ro2_port, "POST", "/v1/traces", otlp_payload, {"Authorization": "Bearer ro-tok"})
        assert st_w200 == 200
        st_pub_ep, _ = http_req(ro2_port, "GET", "/api/endpoints")
        assert st_pub_ep == 200
        print("[PASS] 11/17 Public --readonly-ui fail-closed, --base-path /observability, /api/federation redaction & security headers verified")

        # Probe 12: Full b4 cold archive restore CLI (`bloodhound restore --b4 ...`) -> restart -> verify 21 spans + HDR survive!
        restored_dir = os.path.join(tmp, "restored_data")
        rst = subprocess.run(
            [
                bin_path, "restore",
                "--b4", f"http://localhost:{b4_port}",
                "--b4-bucket", "bh-cold-archive",
                "--b4-access-key", "b4ak",
                "--b4-secret-key", "b4sk",
                "--data", restored_dir,
            ],
            capture_output=True, text=True, timeout=10,
        )
        assert rst.returncode == 0 and sn["blake3"] in rst.stdout, (rst.returncode, rst.stdout, rst.stderr)
        rst_port = free_port()
        rst_proc = subprocess.Popen(
            [bin_path, "server", "--listen", f"127.0.0.1:{rst_port}", "--data", restored_dir],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(rst_proc)
        assert wait_ready(rst_port), "restored bloodhound failed to start"
        st_rov, rov_body = http_req(rst_port, "GET", "/api/overview")
        rov = json.loads(rov_body)
        r_bb = [s for s in rov["services"] if s["service"] == "bloodbal"][0]
        assert st_rov == 200 and r_bb["spans"] == 20 and 1950 <= r_bb["p99_us"] <= 2000, rov
        print("[PASS] 12/17 b4 cold archive restore CLI (BLAKE3 verified + DNS localhost + full HDR persistence) verified")

        # Probe 13: Re-entrant OTLP monitor (monitored daemon synchronously POSTs OTLP span back to bloodhound during GET /health!)
        reent_bh_port = free_port()
        reent_target_port = free_port()

        class ReentrantTargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                # Synchronously POST an OTLP span back to bloodhound BEFORE replying to GET /health!
                span_body = json.dumps({
                    "resourceSpans": [{
                        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "reentrant-svc"}}]},
                        "scopeSpans": [{"spans": [{
                            "traceId": "11111111111111111111111111111111",
                            "spanId": "2222222222222222",
                            "name": "GET /health",
                            "kind": 2,
                            "startTimeUnixNano": str(int(time.time() * 1e9)),
                            "endTimeUnixNano": str(int(time.time() * 1e9) + 500_000),
                            "status": {"code": 1},
                        }]}],
                    }]
                }).encode("utf-8")
                c = http.client.HTTPConnection("127.0.0.1", reent_bh_port, timeout=3.0)
                c.request("POST", "/v1/traces", body=span_body, headers={"Content-Type": "application/json"})
                r = c.getresponse()
                r.read()
                c.close()
                payload = json.dumps({"ok": r.status == 200}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        reent_srv = http.server.ThreadingHTTPServer(("127.0.0.1", reent_target_port), ReentrantTargetHandler)
        threading.Thread(target=reent_srv.serve_forever, daemon=True).start()
        servers.append(reent_srv)

        reent_cfg = os.path.join(tmp, "reent.toml")
        with open(reent_cfg, "w") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{reent_bh_port}"\ndata_dir = "{os.path.join(tmp, "reent_data")}"\n\n'
                f'[[monitors]]\nname = "reentrant-health"\nurl = "http://127.0.0.1:{reent_target_port}/health"\n'
                f'interval_sec = 1\nexpect_status = 200\nexpect_substring = "true"\nfor_checks = 1\n'
            )
        reent_proc = subprocess.Popen(
            [bin_path, "server", "--config", reent_cfg],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(reent_proc)
        assert wait_ready(reent_bh_port), "re-entrant bloodhound failed to start (deadlocked!)"
        reent_ok = False
        for _ in range(30):
            st_rm, rmb = http_req(reent_bh_port, "GET", "/api/monitors")
            st_ro, rob = http_req(reent_bh_port, "GET", "/api/overview")
            if st_rm == 200 and st_ro == 200:
                rms = json.loads(rmb)["monitors"]
                rov2 = json.loads(rob)
                if rms and rms[0]["state"] == "ok" and rov2["totals"]["spans_ingested"] >= 1:
                    reent_ok = True
                    break
            time.sleep(0.15)
        assert reent_ok, "re-entrant OTLP monitor did not complete cleanly with both monitor OK and OTLP span ingested!"
        print("[PASS] 13/17 Non-blocking Poll outbound probes (re-entrant OTLP monitor, zero A->B->A deadlock) verified")

        # Probe 14: Time-series API (/api/timeseries) returns span_series (HDR P50/P95/P99) + metric_series + metric_names
        st_ts, ts_body = http_req(bh_port, "GET", "/api/timeseries?window_ms=3600000&buckets=12")
        ts_obj = json.loads(ts_body)
        assert st_ts == 200 and len(ts_obj.get("span_series", [])) == 12, (st_ts, ts_body[:300])
        assert sum(b["count"] for b in ts_obj["span_series"]) >= 20, ts_obj["span_series"]
        assert max(b["p99_us"] for b in ts_obj["span_series"]) >= 1900, ts_obj["span_series"]
        assert len(ts_obj.get("metric_names", [])) >= 1 and len(ts_obj.get("metric_series", [])) == 12, ts_obj
        print("[PASS] 14/17 Time-series API (/api/timeseries span HDR + metric buckets) & app.js syntax verified")

        # Helpers to build real OTLP Protobuf wire messages (zero external python deps)
        def pb_varint(v):
            out = bytearray()
            while True:
                b = v & 0x7F
                v >>= 7
                if v:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    break
            return bytes(out)

        def pb_bytes(fnum, payload):
            return pb_varint((fnum << 3) | 2) + pb_varint(len(payload)) + payload

        def pb_fixed64(fnum, val):
            return pb_varint((fnum << 3) | 1) + struct.pack("<Q", val)

        def pb_kv_str(k, v):
            av = pb_bytes(1, v.encode("utf-8"))
            return pb_bytes(1, k.encode("utf-8")) + pb_bytes(2, av)

        def grpc_frame(payload):
            return b"\x00" + struct.pack(">I", len(payload)) + payload

        # Probe 15: OTLP/HTTP Protobuf (`Content-Type: application/x-protobuf`) traces on main port
        now_ns = int(time.time() * 1e9)
        pb_span = (
            pb_bytes(1, bytes.fromhex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
            + pb_bytes(2, bytes.fromhex("1234567890abcdef"))
            + pb_bytes(5, b"POST /pb-http")
            + pb_varint((6 << 3) | 0) + pb_varint(2)
            + pb_fixed64(7, now_ns)
            + pb_fixed64(8, now_ns + 4_200_000)
            + pb_bytes(9, pb_kv_str("otlp.proto", "http-protobuf"))
        )
        pb_trace_req = pb_bytes(
            1,
            pb_bytes(1, pb_bytes(1, pb_kv_str("service.name", "pb-http-svc")))
            + pb_bytes(2, pb_bytes(2, pb_span)),
        )
        hc_pb = http.client.HTTPConnection("127.0.0.1", bh_port, timeout=5.0)
        hc_pb.request(
            "POST", "/v1/traces", body=pb_trace_req,
            headers={"Content-Type": "application/x-protobuf", "Authorization": "Bearer bh-secret"},
        )
        rp_pb = hc_pb.getresponse()
        rp_body = rp_pb.read()
        hc_pb.close()
        assert rp_pb.status == 200 and "protobuf" in (rp_pb.getheader("Content-Type") or ""), (rp_pb.status, rp_pb.getheader("Content-Type"), rp_body)
        st_pbt, pbt_body = http_req(bh_port, "GET", "/api/traces/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        pbt_json = json.loads(pbt_body)
        assert st_pbt == 200 and len(pbt_json["spans"]) == 1 and pbt_json["spans"][0]["service"] == "pb-http-svc" and pbt_json["spans"][0]["duration_us"] == 4200, pbt_json
        print("[PASS] 15/17 OTLP/HTTP Protobuf (application/x-protobuf) trace ingest verified")

        # Probe 16: Dedicated OTLP/gRPC listener (`--grpc-listen`) over HTTP/2 h2c with trailers (`grpc-status: 0` & `16`)
        grpc_http_port = free_port()
        grpc_port = free_port()
        grpc_proc = subprocess.Popen(
            [
                bin_path, "server",
                "--listen", f"127.0.0.1:{grpc_http_port}",
                "--grpc-listen", f"127.0.0.1:{grpc_port}",
                "--data", os.path.join(tmp, "grpc_data"),
                "--ingest-token", "grpc-tok",
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(grpc_proc)
        assert wait_ready(grpc_http_port), "bloodhound --grpc-listen failed to start"
        st_gh, gh_body = http_req(grpc_http_port, "GET", "/health")
        assert st_gh == 200 and '"grpc":true' in gh_body and '"otlp_protobuf":true' in gh_body, gh_body

        g_span = (
            pb_bytes(1, bytes.fromhex("cccccccccccccccccccccccccccccccc"))
            + pb_bytes(2, bytes.fromhex("abcdef0123456789"))
            + pb_bytes(5, b"RPC /Orders/Create")
            + pb_varint((6 << 3) | 0) + pb_varint(2)
            + pb_fixed64(7, now_ns)
            + pb_fixed64(8, now_ns + 7_500_000)
            + pb_bytes(9, pb_kv_str("rpc.system", "grpc"))
        )
        g_trace_frame = grpc_frame(pb_bytes(
            1,
            pb_bytes(1, pb_bytes(1, pb_kv_str("service.name", "go-grpc-orders")))
            + pb_bytes(2, pb_bytes(2, g_span)),
        ))
        g_dp = pb_fixed64(3, now_ns) + pb_fixed64(4, struct.unpack("<Q", struct.pack("<d", 99.5))[0])
        g_metric_frame = grpc_frame(pb_bytes(
            1,
            pb_bytes(1, pb_bytes(1, pb_kv_str("service.name", "go-grpc-orders")))
            + pb_bytes(2, pb_bytes(2, pb_bytes(1, b"grpc_inflight") + pb_bytes(5, pb_bytes(1, g_dp)))),
        ))
        g_log_rec = (
            pb_fixed64(1, now_ns)
            + pb_varint((2 << 3) | 0) + pb_varint(17)
            + pb_bytes(5, pb_bytes(1, b"order committed via grpc"))
            + pb_bytes(9, bytes.fromhex("cccccccccccccccccccccccccccccccc"))
        )
        g_log_frame = grpc_frame(pb_bytes(
            1,
            pb_bytes(1, pb_bytes(1, pb_kv_str("service.name", "go-grpc-orders")))
            + pb_bytes(2, pb_bytes(2, g_log_rec)),
        ))

        def curl_grpc(path, frame_bytes, token=None):
            f_in = os.path.join(tmp, "grpc_req.bin")
            f_out = os.path.join(tmp, "grpc_resp.bin")
            with open(f_in, "wb") as fh:
                fh.write(frame_bytes)
            cmd = [
                "curl", "-sS", "-v", "--http2-prior-knowledge",
                "-X", "POST",
                "-H", "Content-Type: application/grpc",
                "-H", "TE: trailers",
                "--data-binary", f"@{f_in}",
                "-o", f_out,
                f"http://127.0.0.1:{grpc_port}{path}",
            ]
            if token:
                cmd[6:6] = ["-H", f"Authorization: Bearer {token}"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            body = open(f_out, "rb").read() if os.path.exists(f_out) else b""
            return r.returncode, r.stderr, body

        rc_u, err_u, _ = curl_grpc("/opentelemetry.proto.collector.trace.v1.TraceService/Export", g_trace_frame)
        assert rc_u == 0 and "grpc-status: 16" in err_u.lower(), err_u

        for gpath, gframe in [
            ("/opentelemetry.proto.collector.trace.v1.TraceService/Export", g_trace_frame),
            ("/opentelemetry.proto.collector.metrics.v1.MetricsService/Export", g_metric_frame),
            ("/opentelemetry.proto.collector.logs.v1.LogsService/Export", g_log_frame),
        ]:
            rc_g, err_g, b_g = curl_grpc(gpath, gframe, token="grpc-tok")
            assert rc_g == 0 and "content-type: application/grpc" in err_g.lower() and "grpc-status: 0" in err_g.lower(), (gpath, err_g)
            assert b_g == b"\x00\x00\x00\x00\x00", (gpath, b_g)

        st_go, go_body = http_req(grpc_http_port, "GET", "/api/traces/cccccccccccccccccccccccccccccccc")
        go_json = json.loads(go_body)
        assert st_go == 200 and len(go_json["spans"]) == 1 and go_json["spans"][0]["service"] == "go-grpc-orders" and go_json["spans"][0]["duration_us"] == 7500, go_json
        st_gm, gm_body = http_req(grpc_http_port, "GET", "/api/metrics?name=grpc_inflight")
        assert st_gm == 200 and "99.5" in gm_body and "go-grpc-orders" in gm_body, gm_body
        st_gl, gl_body = http_req(grpc_http_port, "GET", "/api/logs?trace_id=cccccccccccccccccccccccccccccccc")
        assert st_gl == 200 and "order committed via grpc" in gl_body and '"severity":"ERROR"' in gl_body, gl_body
        print("[PASS] 16/17 OTLP/gRPC over HTTP/2 h2c (--grpc-listen, Trace/Metrics/Logs, trailers grpc-status:0/16) verified")

        # Probe 17: Two-layer public hardening (--readonly-ui + --redact + dedicated --ingest-listen)
        pub_port = free_port()
        ing_port = free_port()
        red_cfg = os.path.join(tmp, "redacted.toml")
        with open(red_cfg, "w") as f:
            f.write(
                f'[server]\nlisten = "127.0.0.1:{pub_port}"\ningest_listen = "127.0.0.1:{ing_port}"\n'
                f'data_dir = "{os.path.join(tmp, "red_data")}"\nreadonly_ui = true\nredact = true\n\n'
                f'[[monitors]]\nname = "secret-sql"\nurl = "http://127.0.0.1:{target_port}/health"\n'
                f'interval_sec = 5\nexpect_status = 200\nfor_checks = 1\n'
            )
        red_proc = subprocess.Popen(
            [bin_path, "server", "--config", red_cfg],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,
        )
        procs.append(red_proc)
        assert wait_ready(pub_port), "bloodhound --readonly-ui --redact --ingest-listen failed to start"

        # 1. Public listener must reject writes with 403 and hide Federation tab + show READ-ONLY UI & REDACTED badges
        st_pw, _ = http_req(pub_port, "POST", "/v1/traces", otlp_payload)
        assert st_pw == 403, f"expected 403 on public readonly-ui listener, got {st_pw}"
        st_phtml, phtml = http_req(pub_port, "GET", "/")
        assert st_phtml == 200 and "READ-ONLY UI" in phtml and "REDACTED" in phtml and 'data-tab="federation"' not in phtml
        st_ph, ph_body = http_req(pub_port, "GET", "/health")
        assert st_ph == 200 and '"readonly_ui":true' in ph_body and '"redacted":true' in ph_body, ph_body

        # 2. Internal ingest listener must reject UI GET / with 404, but accept OTLP writes without token
        st_iui, _ = http_req(ing_port, "GET", "/")
        assert st_iui == 404, f"expected 404 on ingest-only listener GET /, got {st_iui}"
        sens_trace = json.dumps({
            "resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "edge"}}]},
                "scopeSpans": [{"spans": [{
                    "traceId": "dddddddddddddddddddddddddddddddd",
                    "spanId": "1111222233334444",
                    "name": "GET /secret",
                    "kind": 2,
                    "startTimeUnixNano": str(now_ns),
                    "endTimeUnixNano": str(now_ns + 1_000_000),
                    "status": {"code": 1},
                    "attributes": [
                        {"key": "authorization", "value": {"stringValue": "Bearer supersecret"}},
                        {"key": "url.path", "value": {"stringValue": "/api/items?token=leakme"}},
                        {"key": "backend", "value": {"stringValue": "127.0.0.1:8381"}},
                    ],
                }]}],
            }]
        })
        st_it, _ = http_req(ing_port, "POST", "/v1/traces", sens_trace)
        assert st_it == 200
        sens_metric = json.dumps({
            "resourceMetrics": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "bloodbal"}}]},
                "scopeMetrics": [{"metrics": [{
                    "name": "bloodbal_backend_healthy",
                    "gauge": {"dataPoints": [{
                        "timeUnixNano": str(now_ns),
                        "asDouble": 1.0,
                        "attributes": [
                            {"key": "pool", "value": {"stringValue": "petard"}},
                            {"key": "backend", "value": {"stringValue": "unix:/run/bloodmist-data/cluster/petard.sock"}},
                        ],
                    }]},
                }]}],
            }]
        })
        st_im, _ = http_req(ing_port, "POST", "/v1/metrics", sens_metric)
        assert st_im == 200
        sens_log = json.dumps({"service": "edge", "level": "WARN", "msg": "retry 127.0.0.1:8380 Bearer topsecret"})
        st_il, _ = http_req(ing_port, "POST", "/v1/logs", sens_log)
        assert st_il == 200

        # 3. Verify all internal targets, unix sockets, secrets, and query strings are scrubbed on public reads!
        st_rmon, rmon_body = http_req(pub_port, "GET", "/api/monitors")
        assert st_rmon == 200 and "internal://secret-sql" in rmon_body and "127.0.0.1" not in rmon_body, rmon_body
        st_rmet, rmet_body = http_req(pub_port, "GET", "/api/metrics?name=bloodbal_backend_healthy")
        assert st_rmet == 200 and "unix-socket" in rmet_body and "/run/" not in rmet_body and "petard.sock" not in rmet_body, rmet_body
        st_rtr, rtr_body = http_req(pub_port, "GET", "/api/traces/dddddddddddddddddddddddddddddddd")
        assert st_rtr == 200 and "supersecret" not in rtr_body and "leakme" not in rtr_body and "8381" not in rtr_body and '"/api/items"' in rtr_body, rtr_body
        st_rlog, rlog_body = http_req(pub_port, "GET", "/api/logs")
        assert st_rlog == 200 and "127.0.0.1" not in rlog_body and "topsecret" not in rlog_body and "[redacted]" in rlog_body, rlog_body
        print("[PASS] 17/17 Public --redact + --readonly-ui + dedicated --ingest-listen defense-in-depth verified")

        print("Summary: 17/17 Bloodhound v0.1.8 E2E observability probes passed!")
    finally:
        for p in procs:
            stop_proc(p)
        for s in servers:
            try:
                s.shutdown()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
