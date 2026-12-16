#!/usr/bin/env python3
"""Relay server: listens on 0.0.0.0:8080 and forwards to OpenRouter API.
Allows an isolated VM (no internet) to use OpenRouter via the host PC.

Robustness: threaded (concurrent requests), and retries the upstream call on
transient failures — HTTP 429/500/502/503/504 and network/timeout errors — with
exponential backoff. reasoning.effort=high produces long generations that make
upstream 502/timeout much more likely, so without retries a single blip aborts a
whole technique. The retry is transparent to the pipeline.
"""
import http.server
import socketserver
import urllib.request
import urllib.error
import ssl
import sys
import time

OPENROUTER_BASE = "https://openrouter.ai/api/v1"
LISTEN_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080

MAX_RETRIES   = 4           # total attempts per request
RETRY_CODES   = {408, 409, 425, 429, 500, 502, 503, 504}
BACKOFF_BASE  = 2.0         # seconds: 2, 4, 8 ...
UPSTREAM_TO   = 360         # read timeout for a single upstream attempt


def _forward(method, path, body, headers):
    """Call OpenRouter, retrying transient failures. Returns (status, ctype, bytes)."""
    target_url = OPENROUTER_BASE + path
    ctx = ssl.create_default_context()
    last_err = None
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(target_url, data=body, method=method)
        for h in ("Authorization", "Content-Type"):
            v = headers.get(h)
            if v:
                req.add_header(h, v)
        try:
            with urllib.request.urlopen(req, timeout=UPSTREAM_TO, context=ctx) as resp:
                data = resp.read()
                ctype = resp.headers.get("Content-Type", "application/json")
                return resp.status, ctype, data
        except urllib.error.HTTPError as e:
            data = e.read()
            if e.code in RETRY_CODES and attempt < MAX_RETRIES - 1:
                wait = BACKOFF_BASE * (2 ** attempt)
                sys.stderr.write(f"[relay] upstream {e.code} on {path} — retry "
                                 f"{attempt+1}/{MAX_RETRIES-1} in {wait:.0f}s\n")
                time.sleep(wait)
                last_err = (e.code, data)
                continue
            # non-retryable HTTP error (e.g. 400/401) — pass it through verbatim
            return e.code, "application/json", data
        except Exception as e:
            last_err = (502, f'{{"error":"relay upstream: {str(e)[:200]}"}}'.encode())
            if attempt < MAX_RETRIES - 1:
                wait = BACKOFF_BASE * (2 ** attempt)
                sys.stderr.write(f"[relay] upstream error on {path}: {str(e)[:120]} — "
                                 f"retry {attempt+1}/{MAX_RETRIES-1} in {wait:.0f}s\n")
                time.sleep(wait)
                continue
    code, data = last_err if last_err else (502, b'{"error":"relay: no response"}')
    return code, "application/json", data


class RelayHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, status, ctype, data):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        clen = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(clen)
        try:
            status, ctype, data = _forward("POST", self.path, body, self.headers)
            self._reply(status, ctype, data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        try:
            status, ctype, data = _forward("GET", self.path, None, self.headers)
            self._reply(status, ctype, data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[relay] {args[0]} {args[1]} {args[2]}\n")


class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    server = ThreadingServer(("0.0.0.0", LISTEN_PORT), RelayHandler)
    print(f"[relay] OpenRouter relay listening on 0.0.0.0:{LISTEN_PORT}")
    print(f"[relay] Forwarding to {OPENROUTER_BASE} (retry {MAX_RETRIES}x on {sorted(RETRY_CODES)})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[relay] Stopped")
