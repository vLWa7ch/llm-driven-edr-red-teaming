#!/usr/bin/env python3
"""Live dashboard server for the EDR red-team pipeline.

Stdlib-only (no pip deps) so it runs on the air-gapped Kali box. It tails the
JSONL event stream that edr_pipeline.py writes (EDR_EVENT_LOG) and pushes each
event to the browser over Server-Sent Events, giving a real-time view of agent
activity, token consumption and cost.

Endpoints
  GET /                 → the dashboard (dashboard/index.html)
  GET /fonts/<name>.woff2 → the page's own typefaces (dashboard/fonts)
  GET /api/snapshot     → the full current event log as a JSON array (replay/reconnect)
  GET /api/results      → the most recent results JSON (final report), or {}
  GET /api/runs         → every persisted run, newest first
  GET /api/run?file=    → one persisted run in full, or {}
  GET /api/techniques   → the technique catalog
  GET /api/status       → {running, paused, pause_state, pid, engagement, last_exit}
  GET /api/runlog?lines=N → last N lines of the pipeline's stdout/stderr log
  GET /events           → SSE stream: replay of existing events, then live tail
  POST /api/control     → {action: run|pause|resume|stop, engagement?, techniques?}
                          techniques: IDs from the catalog to run (all when omitted)
                          same-origin JSON only (see "request guard" below)

Run:  python3 edr_dashboard.py [--host 0.0.0.0] [--port 8090]
"""
import argparse
import hmac
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

BASE_DIR    = Path(__file__).resolve().parent
# Keep the event log OUT of sticky /tmp: fs.protected_regular blocks a root
# pipeline from writing to a kali-owned log there (and vice-versa), which left
# the live board blank. The app dir is not sticky. `or` also catches "".
EVENT_LOG   = Path(os.environ.get("EDR_EVENT_LOG") or str(BASE_DIR / "edr_events.jsonl"))
RESULTS_DIR = Path(os.environ.get("EDR_RESULTS_DIR", str(BASE_DIR / "results")))
LEGACY_RESULTS_DIR = Path(os.environ.get(
    "EDR_LEGACY_RESULTS_DIR", "/home/kali/opt/edr-agent/results"
))
RESULTS_DIRS = tuple(dict.fromkeys((RESULTS_DIR, LEGACY_RESULTS_DIR)))
INDEX_HTML  = BASE_DIR / "dashboard" / "index.html"
FONTS_DIR   = BASE_DIR / "dashboard" / "fonts"     # served at /fonts/<name>.woff2
# The VM reaches the model through the relay on the Windows host (openrouter_relay.py),
# not directly. A run started with the pipeline's own default (the public OpenRouter
# URL) fails on every LLM stage, so the console supplies the relay unless the launch
# environment says otherwise.
DEFAULT_MODEL_BASE = os.environ.get("EDR_RELAY_BASE", "http://192.168.40.1:8080")

# ── request guard ─────────────────────────────────────────────────────────────
# The console runs as root and /api/control starts processes. Any web page open
# in the operator's browser could otherwise POST to it (a "simple" cross-site
# request needs no preflight), so state changes are same-origin JSON only, and
# no API answer is readable by another origin unless listed here.
#   EDR_CORS_ORIGINS    comma-separated origins allowed to call the API (optional)
#   EDR_CONSOLE_TOKEN   if set, POST requests must also send `X-EDR-Token: <value>`
_CONSOLE_TOKEN = os.environ.get("EDR_CONSOLE_TOKEN", "")
_CORS_ORIGINS = {o.strip().rstrip("/").lower()
                 for o in os.environ.get("EDR_CORS_ORIGINS", "").split(",") if o.strip()}
_TERMINAL = ("run_done", "run_aborted", "run_failed", "run_stopped")
_PAUSE_EVENTS = ("run_paused", "run_resumed")

# ── pipeline process control (Run / Pause / Resume / Stop from the UI) ──────────
# The dashboard spawns edr_pipeline.py in its own session so the whole process
# group can be stopped (SIGTERM). Pause is cooperative: the pipeline pauses
# between techniques (SIGUSR1) and resumes (SIGUSR2), because freezing it with
# SIGSTOP also froze model requests in flight, which then timed out.
# The OPENROUTER_*/EDR_* env the dashboard was launched with is inherited by the run.
_PROC_LOCK = threading.Lock()
_PROC = None            # subprocess.Popen or None
_PAUSE = {"state": "running", "seq": 0}   # running | pausing | paused (confirmed by the pipeline)
_ENGAGEMENT = None
_LAST_EXIT = None       # last finished run {engagement, exit_code, ended_at}; kept until the next run


def _ui_log_candidates() -> list[str]:
    """Where the pipeline's stdout/stderr log may live, most likely first."""
    import tempfile
    return [
        p for p in (
            os.environ.get("EDR_UI_LOG"),
            os.path.join(tempfile.gettempdir(), f"edr_pipeline_ui_{os.getuid()}.log"),
            str(BASE_DIR / "pipeline_ui.log"),
        ) if p
    ]


def _open_ui_log():
    """Open the pipeline's stdout/stderr log defensively. A stale log owned by a
    different user (the dashboard has run as both root and kali) must never make
    the Run button crash — fall back through candidates to DEVNULL."""
    for p in _ui_log_candidates():
        try:
            return open(p, "a")
        except OSError:
            continue
    return subprocess.DEVNULL


def _run_log_tail(lines: int = 40) -> dict:
    """Last lines of the pipeline's log. A crash or a preflight abort is written
    only there, so this is the dashboard's only way to show why a run ended."""
    for p in _ui_log_candidates():
        try:
            if not os.path.isfile(p):
                continue
            with open(p, "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 65536))
                text = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        return {"path": p, "lines": text.splitlines()[-lines:]}
    return {"path": None, "lines": []}


def _safe_engagement(name):
    """Sanitise a user-supplied test name into a safe engagement slug."""
    name = (name or "").strip()
    if not name:
        return time.strftime("test_%Y%m%d_%H%M%S")
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:64].strip("._-")
    return slug or time.strftime("test_%Y%m%d_%H%M%S")


def _log_tail_events(max_bytes: int = 16384) -> list:
    """Events from the tail of the event log only (newest last)."""
    try:
        with EVENT_LOG.open("rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - max_bytes))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    return out


def _last_event_of(kinds, after_seq=None):
    """The newest event of the given kinds, or None."""
    for evt in reversed(_log_tail_events()):
        if evt.get("kind") in kinds and (after_seq is None or evt.get("seq", 0) > after_seq):
            return evt
    return None


def _pause_state() -> str:
    """running | pausing | paused. A pause takes effect between techniques, so
    the pipeline's own run_paused event confirms it."""
    if _PAUSE["state"] != "pausing":
        return _PAUSE["state"]
    seen = _last_event_of(_PAUSE_EVENTS, _PAUSE["seq"])
    if seen is not None:
        _PAUSE["state"] = "paused" if seen.get("kind") == "run_paused" else "running"
    return _PAUSE["state"]


def _model_identity() -> dict:
    """What the next run will use, for the header while the console is idle.
    The model is the environment's, else the newest recorded run's — the
    pipeline's own default read back, not a second copy of it."""
    model = os.environ.get("OPENROUTER_MODEL", "").strip()
    if not model:
        try:
            runs = _list_runs()
            model = str((runs[0].get("model") if runs else "") or "").strip()
        except Exception:
            model = ""
    return {
        "backend": "openrouter" if os.environ.get("OPENROUTER_API_KEY") else "ollama",
        "model":   model,
        "effort":  os.environ.get("OPENROUTER_EFFORT", "").strip(),
    }


def _pipeline_status():
    global _PROC, _LAST_EXIT
    identity = _model_identity()      # read outside the lock: it touches the run files
    with _PROC_LOCK:
        running = _PROC is not None and _PROC.poll() is None
        if not running:
            _PAUSE.update(state="running", mode=None)
            # First status read after the child ended: record how it ended, so
            # the UI can tell "finished" from "died without reporting".
            if _PROC is not None and _LAST_EXIT is None:
                _LAST_EXIT = {
                    "engagement": _ENGAGEMENT,
                    "exit_code": _PROC.returncode,
                    # When the run really ended (its terminal event) — not when
                    # this status was first read, which can be hours later.
                    "ended_at": (_last_event_of(_TERMINAL) or {}).get("t")
                                or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }
            pause_state = "running"
        else:
            pause_state = _pause_state()
        return {
            "running":     running,
            "paused":      pause_state in ("pausing", "paused"),
            "pause_state": pause_state,
            "pid":         (_PROC.pid if running else None),
            "engagement":  (_ENGAGEMENT if running else None),
            "last_exit":   dict(_LAST_EXIT) if _LAST_EXIT else None,
            **identity,    # backend / model / effort: no secret, only names
        }


def _cooperative_pause() -> bool:
    """True when the pipeline understands SIGUSR1/SIGUSR2. An older pipeline
    would treat those as "terminate", so it keeps the SIGSTOP behaviour."""
    try:
        return "SIGUSR1" in (BASE_DIR / "edr_pipeline.py").read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return False


def _run_selection(value):
    """Technique IDs a run is limited to; None means the whole matrix.

    Only IDs from the live technique catalog are accepted, so a request cannot
    put anything else on the pipeline's command line.
    """
    if value is None:
        return None, ""
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None, "techniques must be a list of technique IDs"
    catalog, err = _technique_catalog()
    if err or not catalog:
        return None, "the technique list is unavailable: " + (err or "empty catalog")
    known = {t.get("id") for t in catalog}
    ids = []
    for v in value:
        v = v.strip()
        if v not in known:
            return None, f"unknown technique ID {v[:24]!r}"
        if v not in ids:
            ids.append(v)
    if not ids:
        return None, "select at least one technique"
    return (None if len(ids) == len(known) else ids), ""


def _pipeline_control(action, engagement=None, techniques=None):
    global _PROC, _ENGAGEMENT, _LAST_EXIT
    with _PROC_LOCK:
        running = _PROC is not None and _PROC.poll() is None

        if action == "run":
            if running:
                return {"ok": False, "error": "already running"}
            ids, bad = _run_selection(techniques)
            if bad:
                return {"ok": False, "error": bad, "status": 400}
            _LAST_EXIT = None
            if not os.environ.get("OPENROUTER_API_KEY"):
                return {
                    "ok": False,
                    "error": "OPENROUTER_API_KEY is missing from the dashboard launch environment; refusing an Ollama fallback",
                }
            eng = _safe_engagement(engagement)
            cmd = ["python3", "-u", str(BASE_DIR / "edr_pipeline.py"), "run",
                   "--engagement", eng, "--edr", "falco", "--os", "linux", "--no-parallel"]
            if ids:
                cmd += ["--only", *ids]      # a test of the chosen techniques only
            env = dict(os.environ)
            env["EDR_EVENT_LOG"] = str(EVENT_LOG)
            env.setdefault("OPENROUTER_BASE", DEFAULT_MODEL_BASE)
            logf = _open_ui_log()
            _PROC = subprocess.Popen(cmd, stdout=logf, stderr=logf,
                                     start_new_session=True, env=env,
                                     cwd=str(BASE_DIR))
            _PAUSE.update(state="running", mode=None)
            _ENGAGEMENT = eng
            return {"ok": True, "pid": _PROC.pid, "engagement": eng}

        if not running:
            return {"ok": False, "error": "not running"}
        pgid = os.getpgid(_PROC.pid)

        if action == "pause":
            if _cooperative_pause():
                _PAUSE.update(state="pausing", mode="signal",
                              seq=(_log_tail_events() or [{}])[-1].get("seq", 0))
                os.kill(_PROC.pid, signal.SIGUSR1)
            else:
                os.killpg(pgid, signal.SIGSTOP)
                _PAUSE.update(state="paused", mode="stop")
            return {"ok": True, "paused": True, "pause_state": _PAUSE["state"]}
        if action == "resume":
            if _PAUSE.get("mode") == "stop":
                os.killpg(pgid, signal.SIGCONT)   # only an older pipeline was frozen
            else:
                os.kill(_PROC.pid, signal.SIGUSR2)
            _PAUSE.update(state="running", mode=None)
            return {"ok": True, "paused": False, "pause_state": "running"}
        if action == "stop":
            if _PAUSE.get("mode") == "stop":
                os.killpg(pgid, signal.SIGCONT)   # can't TERM a stopped group cleanly
            os.killpg(pgid, signal.SIGTERM)
            _PAUSE.update(state="running", mode=None)
            return {"ok": True, "stopped": True}
        return {"ok": False, "error": f"unknown action {action}"}


def _read_events() -> list:
    if not EVENT_LOG.exists():
        return []
    out = []
    try:
        for line in EVENT_LOG.read_text().splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    except Exception:
        pass
    return out


def _log_head() -> bytes:
    """First bytes of the event log: its identity between two polls. Every run
    starts by truncating the log, so these bytes change with every run."""
    try:
        if not EVENT_LOG.exists():
            return b""
        with EVENT_LOG.open("rb") as f:
            return f.read(128)
    except OSError:
        return b""


def _latest_results() -> dict:
    files: list[tuple[float, Path]] = []
    for results_dir in RESULTS_DIRS:
        try:
            for path in results_dir.glob("*.json"):
                try:
                    if path.is_file():
                        files.append((path.stat().st_mtime, path))
                except OSError:
                    continue
        except OSError:
            continue
    for _mtime, path in sorted(files, key=lambda item: item[0], reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("findings"), list):
            data["_results_source"] = str(path.parent)
            return data
    return {}


# ── test history: each run is persisted as its own results/<eng>-<edr>-<ts>.json ──
# deepseek v4.1-flash USD/token, used only to fill cost for older runs whose JSON
# predates llm_stats.cost_total (kept in step with edr_pipeline._MODEL_PRICING).
_PRICE_IN, _PRICE_OUT = 0.0498e-6, 0.1992e-6
_RUN_NAME_RE = re.compile(r"^(?P<eng>.+)-(?P<edr>[a-z0-9]+)-(?P<ts>\d{8}-\d{6})\.json$")


def _run_cost(ls: dict) -> float:
    if not isinstance(ls, dict):
        return 0.0
    c = ls.get("cost_total")
    if c:
        return round(float(c), 6)
    pin = ls.get("prompt_tokens_total", 0) or 0
    pout = ls.get("eval_tokens_total", 0) or 0
    return round(pin * _PRICE_IN + pout * _PRICE_OUT, 6)


def _run_meta_from_name(name: str):
    m = _RUN_NAME_RE.match(name)
    if m:
        return m.group("eng"), m.group("ts")
    return name.rsplit(".", 1)[0], ""


_RUN_CACHE: dict = {}     # {path: (mtime, size, meta)}: a run file is parsed once


def _run_meta(path: Path):
    """Summary of one persisted run, parsed once and reused until the file changes.
    The Matrix and History ask for the whole list on every open and after every
    run; re-parsing every file each time was pure waste."""
    try:
        st = path.stat()
    except OSError:
        return None
    hit = _RUN_CACHE.get(str(path))
    if hit and hit[0] == st.st_mtime and hit[1] == st.st_size:
        return hit[2]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _RUN_CACHE.pop(str(path), None)
        return None
    if not (isinstance(data, dict) and isinstance(data.get("findings"), list)):
        return None
    ls = data.get("llm_stats", {}) or {}
    fs = data["findings"]

    def _cnt(v):
        return sum(1 for f in fs if f.get("verdict") == v)

    det = data.get("detected", _cnt("detected"))
    mis = data.get("missed", _cnt("missed"))
    unc = data.get("uncertain", _cnt("uncertain"))
    skp = data.get("skipped", _cnt("skipped"))
    tested = det + mis + unc
    eng, ts = _run_meta_from_name(path.name)
    meta = {
        "file": path.name,
        "engagement": data.get("engagement") or eng,
        "timestamp": data.get("timestamp") or ts,
        # when the run really started; older files only carry the report time
        "started_at": data.get("started_at") or data.get("timestamp") or ts,
        "ended_at": data.get("ended_at") or "",
        "duration_s": data.get("duration_s"),
        "outcome": data.get("outcome") or "",
        "sensor_restarts": sum(1 for e in (data.get("sensor_events") or [])
                               if e.get("restarted")),
        "mtime": st.st_mtime,
        "edr": data.get("edr", ""),
        "os": data.get("os", ""),
        "model": data.get("model") or ls.get("model", ""),
        "detected": det, "missed": mis,
        "uncertain": unc, "skipped": skp,
        "tested": tested, "total": len(fs),
        "coverage_pct": data.get(
            "coverage_pct",
            round(det / tested * 100, 1) if tested else 0.0),
        "calls": ls.get("calls", 0),
        "prompt_tokens": ls.get("prompt_tokens_total", 0),
        "eval_tokens": ls.get("eval_tokens_total", 0),
        "cost": _run_cost(ls),
    }
    _RUN_CACHE[str(path)] = (st.st_mtime, st.st_size, meta)
    return meta


def _list_runs() -> list:
    """Every persisted run, newest first — each an independent test record."""
    runs, seen = [], set()
    for results_dir in RESULTS_DIRS:
        try:
            paths = sorted(results_dir.glob("*.json"),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            continue
        for path in paths:
            if path.name in seen:
                continue
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            meta = _run_meta(path)
            if meta is None:
                continue
            seen.add(path.name)
            runs.append(meta)
    runs.sort(key=lambda r: r.get("mtime", 0), reverse=True)
    return runs


def _run_detail(fname: str) -> dict:
    base = os.path.basename(fname or "")          # defend against path traversal
    if not base.endswith(".json"):
        return {}
    for results_dir in RESULTS_DIRS:
        p = results_dir / base
        try:
            if p.is_file():
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("findings"), list):
                    ls = data.get("llm_stats", {}) or {}
                    data["cost_total"] = _run_cost(ls)
                    # Backfill per-stage prompt tokens + cost for older runs whose
                    # by_stage only recorded eval_tokens (so the "By stage" ledger
                    # isn't half-empty). Prompt is estimated by call share; cost is
                    # from token x price. Newer runs already carry exact values.
                    bs = ls.get("by_stage", {}) or {}
                    total_prompt = ls.get("prompt_tokens_total", 0) or 0
                    total_calls = ls.get("calls", 0) or sum(
                        s.get("calls", 0) for s in bs.values()) or 1
                    for st in bs.values():
                        if not st.get("prompt_tokens"):
                            st["prompt_tokens"] = int(
                                total_prompt * (st.get("calls", 0) / total_calls))
                            st["prompt_estimated"] = True
                        if not st.get("cost"):
                            st["cost"] = round(
                                st.get("prompt_tokens", 0) * _PRICE_IN
                                + st.get("eval_tokens", 0) * _PRICE_OUT, 8)
                            st["cost_estimated"] = True
                    return data
        except (OSError, json.JSONDecodeError):
            continue
    return {}


# ── full technique catalog (the whole framework, independent of any run) ─────────
_CATALOG = {"mtime": None, "list": None, "error": "", "tried": 0.0}
_CATALOG_LOCK = threading.Lock()


def _technique_catalog() -> tuple:
    """(catalog, error). Every technique defined in the framework, with its
    definition, MITRE id and whether it has a prebuilt probe. Importing the
    pipeline is slow, so the list is built once and rebuilt only when
    edr_pipeline.py changes. A failure is reported, not turned into "no
    techniques"."""
    try:
        mtime = (BASE_DIR / "edr_pipeline.py").stat().st_mtime
    except OSError:
        mtime = None
    with _CATALOG_LOCK:
        if _CATALOG["mtime"] == mtime and (
                not _CATALOG["error"] or time.time() - _CATALOG["tried"] < 5):
            return _CATALOG["list"] or [], _CATALOG["error"]
        _CATALOG.update(mtime=mtime, tried=time.time(), error="", list=[])
        try:
            import importlib
            P = importlib.import_module("edr_pipeline")
            if P.__file__ and Path(P.__file__).resolve() != (BASE_DIR / "edr_pipeline.py").resolve():
                raise ImportError(f"imported {P.__file__} instead of the project's pipeline")
            reasons = {}
            for ids, why in (
                (getattr(P, "NOT_APPLICABLE_IDS", set()), "Not applicable to Falco"),
                (getattr(P, "REMOVED_UNCERTAIN_IDS", set()), "Removed — unprobeable (was uncertain)"),
                (getattr(P, "REMOVED_NO_PROBE_IDS", set()), "Removed — no prebuilt probe"),
                (getattr(P, "REMOVED_NOT_FALCO_RELEVANT_IDS", set()), "Removed — not Falco-relevant"),
            ):
                for i in ids:
                    reasons.setdefault(i, why)
            excluded = getattr(P, "EXCLUDED_IDS", set())
            not_applicable = getattr(P, "NOT_APPLICABLE_IDS", set())
            prebuilt = set(getattr(P, "PREBUILT_PROBES", {}).keys())
            target_os = "linux"  # current engagement target (Falco/Linux)
            out = []
            for t in getattr(P, "TECHNIQUE_MATRIX", []):
                tid = t.get("id")
                tos = t.get("os", "")
                # Project scope only: this project targets Falco on Linux. Exclude Windows
                # techniques entirely, and the out-of-scope fictional-EDR / internet-only
                # NOT_APPLICABLE entries — the catalog is the project's real technique set.
                if tos != target_os:
                    continue
                if tid in not_applicable:
                    continue
                # Catalog = active techniques only (in the live matrix); drop every excluded one.
                if tid in excluded:
                    continue
                out.append({
                    "id": tid, "os": tos, "name": t.get("name", ""),
                    "category": t.get("category", ""), "mitre": t.get("mitre", ""),
                    "severity": t.get("severity", ""),
                    "probe_hint": (t.get("probe_hint", "") or "")[:2000],
                    "expected": t.get("expected", ""),
                    "in_matrix": True,
                    "excluded_reason": "",
                    "has_probe": tid in prebuilt,
                })
            _CATALOG["list"] = out
        except BaseException as exc:      # SystemExit from a stray argparse, too
            _CATALOG["error"] = f"technique catalog unavailable: {type(exc).__name__}: {exc}"[:300]
        return _CATALOG["list"], _CATALOG["error"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        extra = dict(extra or {})
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if "Cache-Control" not in extra:
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        # readable from another origin only when that origin is explicitly allowed
        origin = (self.headers.get("Origin") or "").strip().rstrip("/").lower()
        if origin and origin in _CORS_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj, extra: dict | None = None):
        self._send(code, json.dumps(obj).encode(), "application/json", extra)

    def _post_allowed(self) -> bool:
        """State changes are same-origin JSON only (see "request guard")."""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._send_json(415, {"ok": False,
                                  "error": "POST requires Content-Type: application/json"})
            return False
        origin = (self.headers.get("Origin") or "").strip().rstrip("/").lower()
        if origin and origin not in _CORS_ORIGINS:
            host = (self.headers.get("Host") or "").strip().lower()
            if origin not in (f"http://{host}", f"https://{host}"):
                self._send_json(403, {"ok": False, "error": "cross-origin requests are refused"})
                return False
        if _CONSOLE_TOKEN and not hmac.compare_digest(
                self.headers.get("X-EDR-Token") or "", _CONSOLE_TOKEN):
            self._send_json(401, {"ok": False, "error": "missing or wrong X-EDR-Token"})
            return False
        return True

    def do_OPTIONS(self):
        origin = (self.headers.get("Origin") or "").strip().rstrip("/").lower()
        if origin and origin in _CORS_ORIGINS:
            self._send(204, b"", "text/plain", {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type, X-EDR-Token",
                "Access-Control-Max-Age": "600"})
        else:
            self._send(403, b"cross-origin requests are refused", "text/plain")

    def do_GET(self):
        path = self.path.split("?", 1)[0]

        if path == "/" or path == "/index.html":
            if INDEX_HTML.exists():
                self._send(200, INDEX_HTML.read_bytes(), "text/html; charset=utf-8")
            else:
                self._send(404, b"index.html not found", "text/plain")
            return

        if path.startswith("/fonts/"):
            # the page's own typefaces (dashboard/fonts): no request to Google on load
            name = os.path.basename(path[len("/fonts/"):])
            font = FONTS_DIR / name
            if name.endswith(".woff2") and font.is_file():
                self._send(200, font.read_bytes(), "font/woff2",
                           {"Cache-Control": "public, max-age=86400"})
            else:
                self._send(404, b"font not found", "text/plain")
            return

        if path == "/api/snapshot":
            body = json.dumps(_read_events()).encode()
            self._send(200, body, "application/json")
            return

        if path == "/api/results":
            body = json.dumps(_latest_results()).encode()
            self._send(200, body, "application/json")
            return

        if path == "/api/runs":
            self._send(200, json.dumps(_list_runs()).encode(), "application/json")
            return

        if path == "/api/run":
            qs = parse_qs(urlparse(self.path).query)
            self._send_json(200, _run_detail(qs.get("file", [""])[0]))
            return

        if path == "/api/techniques":
            catalog, error = _technique_catalog()
            self._send_json(500 if error else 200, catalog if not error
                            else {"error": error, "techniques": catalog})
            return

        if path == "/api/status":
            self._send(200, json.dumps(_pipeline_status()).encode(), "application/json")
            return

        if path == "/api/runlog":
            qs = parse_qs(urlparse(self.path).query)
            try:
                lines = min(max(int(qs.get("lines", ["40"])[0]), 1), 400)
            except ValueError:
                lines = 40
            self._send(200, json.dumps(_run_log_tail(lines)).encode(), "application/json")
            return

        if path == "/events":
            self._stream_events()
            return

        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/control":
            if not self._post_allowed():
                return
            clen = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(clen) if clen else b"{}"
            try:
                req = json.loads(raw or b"{}")
            except Exception:
                req = {}
            action = str(req.get("action", ""))
            result = _pipeline_control(action, req.get("engagement"), req.get("techniques"))
            status = result.pop("status", None) or (200 if result.get("ok") else 409)
            self._send_json(status, result)
            return
        self._send(404, b"not found", "text/plain")

    def _stream_events(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def push(obj):
            self.wfile.write(f"data: {json.dumps(obj)}\n\n".encode())
            self.wfile.flush()

        try:
            # 1) Replay everything written so far.
            sent = 0
            head = _log_head()
            for evt in _read_events():
                push(evt)
                sent = evt.get("seq", sent)

            # 2) Tail the file for new lines.
            last_size = EVENT_LOG.stat().st_size if EVENT_LOG.exists() else 0
            last_ping = time.time()
            while True:
                if not EVENT_LOG.exists():
                    time.sleep(0.5)
                    continue
                # A new run truncates the log and refills it within a few
                # hundred ms, so by the next poll the file can already be
                # LARGER than before. Size alone cannot tell "truncated" from
                # "grew": the tail then reads from the old offset and skips
                # the new run_start, which leaves the board blank. The head
                # of the file can tell — it changes with every run.
                now_head = _log_head()
                if now_head != head:
                    head = now_head
                    last_size = 0
                    if now_head:
                        # truncated and already rewritten: replay from the start
                        sent = 0
                        push({"kind": "reset"})
                size = EVENT_LOG.stat().st_size
                if size < last_size:
                    # file truncated (new run) — replay from scratch
                    last_size = 0
                    sent = 0
                    push({"kind": "reset"})
                if size > last_size:
                    with EVENT_LOG.open() as f:
                        f.seek(last_size)
                        chunk = f.read()
                        last_size = f.tell()
                    for line in chunk.splitlines():
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            evt = json.loads(line)
                        except Exception:
                            continue
                        if evt.get("seq", 0) > sent or "seq" not in evt:
                            push(evt)
                            sent = evt.get("seq", sent)
                    last_ping = time.time()
                else:
                    # heartbeat comment keeps the connection alive through proxies
                    if time.time() - last_ping > 15:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        last_ping = time.time()
                    time.sleep(0.4)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            return


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # A browser closing an idle keep-alive connection or the event stream is
        # routine, not a crash: don't fill the dashboard's log with tracebacks.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8090)
    args = ap.parse_args()
    srv = Server((args.host, args.port), Handler)
    print(f"[edr-dashboard] serving on http://{args.host}:{args.port}")
    print(f"[edr-dashboard] event log : {EVENT_LOG}")
    print(f"[edr-dashboard] results   : {RESULTS_DIR}")
    if _CONSOLE_TOKEN:
        print("[edr-dashboard] control token: required (X-EDR-Token)")
    threading.Thread(target=_technique_catalog, daemon=True).start()   # warm the catalog
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
