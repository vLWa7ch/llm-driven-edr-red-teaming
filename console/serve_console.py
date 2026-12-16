#!/usr/bin/env python3
"""Stdlib + paramiko HTTP server for the Linux EDR Red Team Operator Console (v2).

Usage:
    python3 serve_console.py [--host 127.0.0.1] [--port 8766]

Endpoints:
    GET  /                -> console/index.html
    GET  /api/techniques  -> console/techniques.json
    GET  /api/results     -> ../opt/edr-agent/results/*.json (EDR runs, mtime desc)
    GET  /api/status      -> {"running": bool} via local `pgrep -cf edr_pipeline`
    GET  /api/live        -> live Kali VM state via single-channel SSH
    POST /api/run         -> launch serial pipeline run on Kali VM (409 if alive)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

try:
    import paramiko
except ImportError:
    paramiko = None  # type: ignore[assignment]

CONSOLE_DIR = Path(__file__).resolve().parent
INDEX_PATH = CONSOLE_DIR / "index.html"
TECHNIQUES_PATH = CONSOLE_DIR / "techniques.json"
KALI_CONFIG_PATH = CONSOLE_DIR / "kali_config.json"
RESULTS_DIR = CONSOLE_DIR.parent / "opt" / "edr-agent" / "results"
REMOTE_AGENT_DIR = "/opt/edr-agent"
REMOTE_RESULTS_DIR = f"{REMOTE_AGENT_DIR}/results"
LEGACY_RESULTS_DIR = "/home/kali/opt/edr-agent/results"
MAX_RESULT_BYTES = 4 * 1024 * 1024

SSH_TIMEOUT_S = 5.0
ENGAGEMENT_RE = re.compile(r"^[a-z0-9-]+$")

# Log-line regexes confirmed against opt/edr-agent/edr_pipeline.py
RE_TECHNIQUE = re.compile(r"^\[technique\] ([A-Z0-9_-]+): (.*)$")
RE_STAGE = re.compile(r"^\s*\[stage:(\w+)\]")
RE_AGENT_EXEC = re.compile(r"\[agent exec\] (.*)")
RE_ERROR = re.compile(r"\[agent\] ollama error|ERROR|aborting technique")

# Single-channel batch probe script executed on the Kali VM
LIVE_PROBE_CMD = r"""
echo "===ALIVE==="
ps -eo comm=,args= | awk '$1 == "python3" && $0 ~ /edr_pipeline[.]py run/ {count++} END {print count+0}'
echo "===TIME==="
date -u +%Y-%m-%dT%H:%M:%SZ
echo "===FALCO==="
docker ps --filter name=falco --format '{{.Names}} {{.Status}}' 2>/dev/null || true
echo "===OPENROUTER_KEY==="
if [ -n "${OPENROUTER_API_KEY:-}" ]; then echo configured; else echo missing; fi
echo "===OPENROUTER_RELAY==="
curl --connect-timeout 2 --max-time 6 -sS -o /dev/null -w '%{http_code}' http://192.168.40.1:8080/models 2>/dev/null || echo unreachable
echo
echo "===ENGAGEMENT==="
PIPE_PID=$(ps -eo pid=,comm=,args= | awk '$2 == "python3" && $0 ~ /edr_pipeline[.]py run/ {print $1; exit}')
ENG=""
LATEST=""
if [ -n "$PIPE_PID" ]; then
  ENG=$(tr '\0' '\n' < "/proc/$PIPE_PID/cmdline" | awk 'found {print; exit} $0 == "--engagement" {found=1}')
  for CANDIDATE in "/opt/edr-agent/run-$ENG.log" "/home/kali/opt/edr-agent/run-$ENG.log"; do
    if [ -r "$CANDIDATE" ]; then LATEST="$CANDIDATE"; break; fi
  done
else
  LATEST=$(find /opt/edr-agent /home/kali/opt/edr-agent -maxdepth 1 -type f -name 'run-*.log' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n 1 | cut -d' ' -f2-)
fi
if [ -z "$ENG" ] && [ -n "$LATEST" ]; then
  BASE=$(basename "$LATEST")
  ENG="${BASE#run-}"
  ENG="${ENG%.log}"
fi
echo "$ENG"
echo "===LOG_TAIL==="
if [ -n "$LATEST" ] && [ -r "$LATEST" ]; then
  tail -n 120 "$LATEST" 2>/dev/null || true
elif [ -n "$ENG" ] && [ -r "/home/kali/tools/TORCH/targets/$ENG/agent-transcript.log" ]; then
  tail -n 120 "/home/kali/tools/TORCH/targets/$ENG/agent-transcript.log" 2>/dev/null || true
fi
echo "===TRANSCRIPT_TAIL==="
if [ -n "$ENG" ] && [ -r "/home/kali/tools/TORCH/targets/$ENG/agent-transcript.log" ]; then
  tail -n 40 "/home/kali/tools/TORCH/targets/$ENG/agent-transcript.log" 2>/dev/null || true
fi
echo "===COVERAGE_TAIL==="
if [ -n "$ENG" ] && [ -r "/home/kali/tools/TORCH/targets/$ENG/edr-coverage.md" ]; then
  tail -n 60 "/home/kali/tools/TORCH/targets/$ENG/edr-coverage.md" 2>/dev/null || true
fi
echo "===END==="
""".strip()


def load_kali_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    if KALI_CONFIG_PATH.is_file():
        try:
            raw = json.loads(KALI_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg = {str(k): str(v) for k, v in raw.items() if v is not None}
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "host": os.environ.get("KALI_HOST") or cfg.get("host") or "192.168.40.130",
        "user": os.environ.get("KALI_USER") or cfg.get("user") or "kali",
        "password": os.environ.get("KALI_PASSWD") or cfg.get("password") or "kali",
        "openrouter_base": os.environ.get("OPENROUTER_BASE") or cfg.get("openrouter_base") or "http://192.168.40.1:8080",
        "openrouter_model": os.environ.get("OPENROUTER_MODEL") or cfg.get("openrouter_model") or "deepseek/deepseek-v4.1-flash",
    }


def _load_valid_technique_ids() -> set[str]:
    if not TECHNIQUES_PATH.is_file():
        return set()
    try:
        items = json.loads(TECHNIQUES_PATH.read_text(encoding="utf-8"))
        if isinstance(items, list):
            return {str(t["id"]) for t in items if isinstance(t, dict) and "id" in t}
    except (OSError, json.JSONDecodeError):
        pass
    return set()


def _parse_llm_sidecar(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return _summarize_llm_metrics(raw)


def _summarize_llm_metrics(raw: str) -> dict | None:
    records: list[dict] = []
    try:
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
    except json.JSONDecodeError:
        return None
    if not records:
        return None
    by_stage: dict[str, dict] = {}
    total_s = 0.0
    for m in records:
        st = str(m.get("stage", "unknown"))
        s = by_stage.setdefault(
            st, {"calls": 0, "eval_tokens": 0, "parse_errors": 0, "total_s": 0.0}
        )
        s["calls"] += 1
        s["eval_tokens"] += int(m.get("eval_tokens", 0) or 0)
        dur = float(m.get("total_s", 0) or 0)
        s["total_s"] = round(s["total_s"] + dur, 2)
        total_s += dur
        if m.get("parse_error"):
            s["parse_errors"] += 1
    return {
        "calls": len(records),
        "model": records[0].get("model", ""),
        "eval_tokens_total": sum(int(m.get("eval_tokens", 0) or 0) for m in records),
        "prompt_tokens_total": sum(int(m.get("prompt_tokens", 0) or 0) for m in records),
        "parse_errors": sum(1 for m in records if m.get("parse_error")),
        "total_s": round(total_s, 2),
        "avg_latency_s": round(total_s / len(records), 2) if records else 0.0,
        "by_stage": by_stage,
    }


def _connect_kali(timeout: float = SSH_TIMEOUT_S):
    if paramiko is None:
        raise RuntimeError("paramiko not installed")
    cfg = load_kali_config()
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=cfg["host"],
        username=cfg["user"],
        password=cfg["password"],
        timeout=timeout,
        banner_timeout=timeout,
        auth_timeout=timeout,
        look_for_keys=False,
        allow_agent=False,
    )
    return client


def load_results() -> list[dict]:
    runs_by_name: dict[str, dict] = {}

    def add_result(filename: str, raw: str, mtime: float, source: str,
                   sidecar_text: str | None = None) -> None:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            return
        entry = dict(data)
        entry["_filename"] = filename
        entry["_mtime"] = mtime
        entry["_mtime_iso"] = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
        entry["_source"] = source
        if sidecar_text:
            parsed_llm = _summarize_llm_metrics(sidecar_text)
            if parsed_llm:
                existing = entry.get("llm_stats")
                if not isinstance(existing, dict) or not existing.get("calls"):
                    entry["llm_stats"] = parsed_llm
                else:
                    existing.setdefault("total_s", parsed_llm.get("total_s", 0.0))
                    existing.setdefault("avg_latency_s", parsed_llm.get("avg_latency_s", 0.0))
        runs_by_name[filename] = entry

    client = None
    try:
        client = _connect_kali()
        sftp = client.open_sftp()
        for remote_dir, source in (
            (LEGACY_RESULTS_DIR, "Kali legacy copy"),
            (REMOTE_RESULTS_DIR, "Kali /opt/edr-agent"),
        ):
            for attrs in sftp.listdir_attr(remote_dir):
                filename = attrs.filename
                if not filename.endswith(".json") or attrs.st_size > MAX_RESULT_BYTES:
                    continue
                remote_path = f"{remote_dir}/{filename}"
                with sftp.open(remote_path, "rb") as remote_file:
                    raw = remote_file.read(MAX_RESULT_BYTES + 1).decode("utf-8", errors="replace")
                sidecar_text = None
                sidecar_path = f"{remote_dir}/{filename[:-5]}.llm-metrics.jsonl"
                try:
                    with sftp.open(sidecar_path, "rb") as sidecar:
                        sidecar_text = sidecar.read(MAX_RESULT_BYTES + 1).decode("utf-8", errors="replace")
                except OSError:
                    pass
                add_result(filename, raw, float(attrs.st_mtime), source, sidecar_text)
        sftp.close()
    except Exception:
        # The live endpoint reports VM reachability; local reports remain available offline.
        pass
    finally:
        if client is not None:
            client.close()

    if RESULTS_DIR.is_dir():
        for path in RESULTS_DIR.glob("*.json"):
            try:
                stat = path.stat()
                if stat.st_size > MAX_RESULT_BYTES:
                    continue
                raw = path.read_text(encoding="utf-8")
            except OSError:
                continue
            add_result(path.name, raw, stat.st_mtime, "Local archive")

    return sorted(runs_by_name.values(), key=lambda row: row.get("_mtime", 0), reverse=True)


def check_pipeline_status() -> dict:
    try:
        proc = subprocess.run(
            ["pgrep", "-cf", "edr_pipeline"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0:
            count = int((proc.stdout or "0").strip().splitlines()[0])
            return {"running": count > 0, "process_count": count}
        return {"running": False}
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        return {"running": False}


def _ssh_exec(command: str, timeout: float = SSH_TIMEOUT_S) -> tuple[str, str, int]:
    client = _connect_kali(timeout)
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        stdin.close()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        code = stdout.channel.recv_exit_status()
        return out, err, code
    finally:
        client.close()


def _split_sections(raw: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in raw.splitlines():
        if line.startswith("===") and line.endswith("===") and len(line) > 6:
            tag = line[3:-3]
            if tag == "END":
                current = None
            else:
                current = tag
                sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _parse_log_tail(log_tail: str) -> dict:
    techniques_started: list[dict[str, str]] = []
    stage_events: list[dict[str, str]] = []
    agent_execs: list[str] = []
    errors: list[str] = []

    for line in log_tail.splitlines():
        m_tech = RE_TECHNIQUE.match(line)
        if m_tech:
            techniques_started.append({"id": m_tech.group(1), "name": m_tech.group(2).strip()})
            continue
        m_stage = RE_STAGE.match(line)
        if m_stage:
            stage_events.append({"stage": m_stage.group(1).lower(), "line": line.strip()})
        m_exec = RE_AGENT_EXEC.search(line)
        if m_exec:
            agent_execs.append(m_exec.group(1).strip())
        if RE_ERROR.search(line):
            errors.append(line.strip())

    return {
        "techniques_started": techniques_started,
        "stage_events": stage_events,
        "agent_execs": agent_execs,
        "errors": errors,
    }


def fetch_live_state() -> dict:
    cfg = load_kali_config()
    t0 = time.monotonic()
    try:
        out, _err, _code = _ssh_exec(LIVE_PROBE_CMD, timeout=SSH_TIMEOUT_S)
    except Exception as exc:
        return {
            "vm_reachable": False,
            "vm_host": cfg["host"],
            "error": str(exc),
            "pipeline_alive": False,
            "pipeline_count": 0,
            "active_engagement": "",
            "falco": "",
            "vm_time": "",
            "ssh_latency_ms": round((time.monotonic() - t0) * 1000, 1),
            "log_tail": "",
            "transcript_tail": "",
            "coverage_tail": "",
            "techniques_started": [],
            "stage_events": [],
            "agent_execs": [],
            "errors": [],
        }

    latency_ms = round((time.monotonic() - t0) * 1000, 1)
    sec = _split_sections(out)

    alive_raw = sec.get("ALIVE", "0").strip().splitlines()
    try:
        pipeline_count = int(alive_raw[0]) if alive_raw else 0
    except ValueError:
        pipeline_count = 0

    active_engagement = sec.get("ENGAGEMENT", "").strip()
    falco_status = sec.get("FALCO", "").strip()
    openrouter_key_present = sec.get("OPENROUTER_KEY", "").strip() == "configured"
    relay_status = sec.get("OPENROUTER_RELAY", "").strip()
    vm_time = sec.get("TIME", "").strip()
    log_tail = sec.get("LOG_TAIL", "")
    transcript_tail = sec.get("TRANSCRIPT_TAIL", "")
    coverage_tail = sec.get("COVERAGE_TAIL", "")
    parsed = _parse_log_tail(log_tail)

    return {
        "vm_reachable": True,
        "vm_host": cfg["host"],
        "pipeline_alive": pipeline_count > 0,
        "pipeline_count": pipeline_count,
        "active_engagement": active_engagement,
        "falco": falco_status,
        "openrouter_api_key_present": openrouter_key_present,
        "openrouter_relay_http": relay_status,
        "vm_time": vm_time,
        "ssh_latency_ms": latency_ms,
        "log_tail": log_tail,
        "transcript_tail": transcript_tail,
        "coverage_tail": coverage_tail,
        **parsed,
    }


def launch_pipeline_run(engagement: str, technique_ids: list[str]) -> tuple[int, dict]:
    if not isinstance(engagement, str) or not ENGAGEMENT_RE.match(engagement):
        return HTTPStatus.BAD_REQUEST, {
            "error": "invalid engagement name; must match ^[a-z0-9-]+$"
        }
    if not isinstance(technique_ids, list) or not technique_ids:
        return HTTPStatus.BAD_REQUEST, {"error": "technique_ids must be a non-empty list"}

    valid_ids = _load_valid_technique_ids()
    cleaned_ids: list[str] = []
    invalid_ids: list[str] = []
    for tid in technique_ids:
        s = str(tid).strip()
        if s in valid_ids:
            if s not in cleaned_ids:
                cleaned_ids.append(s)
        else:
            invalid_ids.append(s)

    if invalid_ids:
        return HTTPStatus.BAD_REQUEST, {
            "error": f"unknown technique_ids: {', '.join(invalid_ids[:10])}"
        }
    if not cleaned_ids:
        return HTTPStatus.BAD_REQUEST, {"error": "no valid technique_ids provided"}

    live = fetch_live_state()
    if not live.get("vm_reachable"):
        return HTTPStatus.BAD_GATEWAY, {
            "error": f"VM unreachable: {live.get('error', 'SSH failed')}"
        }
    if live.get("pipeline_alive"):
        return HTTPStatus.CONFLICT, {
            "error": "pipeline already running",
            "engagement": live.get("active_engagement", ""),
        }
    if not live.get("openrouter_api_key_present"):
        return HTTPStatus.PRECONDITION_FAILED, {
            "error": "OPENROUTER_API_KEY is not available in the Kali SSH launch environment; DeepSeek would not be used"
        }
    if live.get("openrouter_relay_http") != "200":
        return HTTPStatus.BAD_GATEWAY, {
            "error": "Kali cannot reach the OpenRouter relay at 192.168.40.1:8080"
        }

    cfg = load_kali_config()
    base = cfg["openrouter_base"].rstrip("/")
    model = cfg["openrouter_model"]
    cmd = (
        f"cd {REMOTE_AGENT_DIR} && "
        f"setsid nohup env PYTHONUNBUFFERED=1 EDR_AGENT_DIR={REMOTE_AGENT_DIR} "
        f"OPENROUTER_BASE='{base}' OPENROUTER_MODEL='{model}' "
        f"python3 -u edr_pipeline.py run --engagement {engagement} "
        f"--edr falco --os linux --no-parallel --only {' '.join(cleaned_ids)} "
        f"> {REMOTE_AGENT_DIR}/run-{engagement}.log 2>&1 < /dev/null &"
    )
    try:
        _ssh_exec(cmd, timeout=SSH_TIMEOUT_S)
    except Exception as exc:
        return HTTPStatus.BAD_GATEWAY, {"error": f"SSH launch failed: {exc}"}

    return HTTPStatus.OK, {
        "launched": True,
        "engagement": engagement,
        "count": len(cleaned_ids),
    }


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "EDRConsole/2.0"

    def _send_bytes(
        self, status: int, body: bytes, content_type: str, no_store: bool = False
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8", no_store=True)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route in ("/", "/index.html"):
            if not INDEX_PATH.is_file():
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": f"index.html not found at {INDEX_PATH}"},
                )
                return
            self._send_bytes(
                HTTPStatus.OK,
                INDEX_PATH.read_bytes(),
                "text/html; charset=utf-8",
                no_store=True,
            )
            return

        if route == "/api/techniques":
            if not TECHNIQUES_PATH.is_file():
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "techniques.json missing; run extract_matrix.py"},
                )
                return
            self._send_bytes(
                HTTPStatus.OK,
                TECHNIQUES_PATH.read_bytes(),
                "application/json; charset=utf-8",
                no_store=True,
            )
            return

        if route == "/api/results":
            self._send_json(HTTPStatus.OK, load_results())
            return

        if route == "/api/status":
            self._send_json(HTTPStatus.OK, check_pipeline_status())
            return

        if route == "/api/live":
            self._send_json(HTTPStatus.OK, fetch_live_state())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown endpoint: {route}"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route == "/api/run":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > 1024 * 1024:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid request body"})
                return
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "malformed JSON"})
                return
            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON object required"})
                return
            status, resp = launch_pipeline_run(
                body.get("engagement", ""),
                body.get("technique_ids", []),
            )
            self._send_json(status, resp)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"unknown endpoint: {route}"})

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(f"[console] {self.address_string()} - {format % args}\n")


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the EDR Red Team Operator Console.")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8766")))
    args = parser.parse_args()

    server = ReusableThreadingHTTPServer((args.host, args.port), ConsoleHandler)
    print(f"EDR Operator Console v2 listening on http://{args.host}:{args.port}", flush=True)
    print(f"Results directory: {RESULTS_DIR}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
