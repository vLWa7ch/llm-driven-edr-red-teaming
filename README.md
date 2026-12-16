# LLM-Driven Linux EDR Red Teaming

A measurement bench that answers a simple question with evidence: **when a controlled Linux
technique runs, what does the sensor actually see?** An LLM works the edges of that question —
it explains each result and, for every miss, writes the detection rule that was missing — but
it never decides anything. Verdicts come from the sensor's own telemetry, or they don't exist.

This started as a semester project at ENSA Béni Mellal (Université Sultan Moulay Slimane) and
grew into a small research rig: 79 catalogued techniques, a 28-technique executable scope for
Falco, and a pipeline that refuses to call something "missed" unless it can prove the probe ran.

## How it works

```
Operator console (browser, :8090)
        │
        ▼
edr_pipeline.py ──── OpenRouter relay ──── DeepSeek v4.1-flash
        │                                      │
        ▼                                      ▼
Pre-built probes (C/sh/asm)            one call per technique:
execute on the Kali host               explain the result from its evidence,
        │                              and for a miss, draft a Falco rule
        ▼
Falco (falco-live, Docker, modern BPF)
        │
        ▼
Telemetry → deterministic verdict → report + remediation
```

One technique, one pass:

1. **Preflight** — the sensor must prove it is alive: a canary must land in the telemetry file,
   on wall-clock time. A sensor that survived a VM suspend is detected, restarted and re-probed
   before a single technique runs.
2. **Probe** — a pre-built, reviewable C program (38 of them in `opt/edr-agent/probes/`)
   executes the technique and prints a unique canary.
3. **Verdict** — a miss counts only when the probe demonstrably ran *and* no Falco line can be
   attributed to its own process. Anything weaker is "uncertain", and that is a real answer,
   not a hedge.
4. **Explanation** — the model reads the evidence (verdict, probe source, rules that fired,
   the sensor's loaded ruleset and usable fields) and writes the root cause and the fix.
5. **Close the gap** — for each miss, the model's proposed Falco rule is dry-run against the
   full live ruleset, loaded into the sensor, and the probe runs again. The rule must alert on
   the probe and stay silent for 30 s at rest and through a burst of common commands. Then the
   sensor gets its own rule files back. A rule that passes is reported as a *proposal* — nothing
   in the sensor is changed behind anyone's back.

## What came out of it

Full campaigns over the 28-technique Falco scope (December 2026):

- **16 of 28 techniques detected (57.1 %)** — each detection attributed to a Falco rule firing
  on the probe's own process, not to a keyword in a log.
- **12 misses**, each with a written root cause; the model proposed a rule for 9 of them, and
  every proposal was tested on the live sensor — the ones that fired without provocation were
  reported as too noisy, the ones Falco rejected were reported with Falco's own error line.
- The verdict pipeline is covered by **107 fake-sensor checks** (reload races, duplicate rule
  names, restore-on-failure, sensor-death scenarios); the console API by 42 more.

## Repository layout

| Path | What it is |
|---|---|
| `opt/edr-agent/edr_pipeline.py` | The whole pipeline: preflight, probes, verdicts, rule testing, report |
| `opt/edr-agent/dashboard/` | The operator console page (single-file, stdlib server behind it) |
| `opt/edr-agent/stages/` | The prompts for each model stage (surface → probe → measure → explain → report) |
| `opt/edr-agent/probes/` | 38 pre-built technique probes in C, shell and asm |
| `opt/edr-agent/evidence/` | Archived runs and notes that back the numbers above |
| `console/` | The local operator console and the technique catalogue |
| `x-edr/` | A separate eBPF-based agent used as a comparison target (not the sensor under test) |
| `openrouter_relay.py`, `start_relay.ps1` | The API-key relay that keeps the model key off the VM |

## Running it

Lab-only, and meant to stay that way:

```bash
# on the Kali VM, with Falco running in Docker as falco-live
cd /opt/edr-agent
python3 edr_pipeline.py run --engagement mytest --edr falco --os linux          # full scope
python3 edr_pipeline.py run --engagement mytest --edr falco --os linux --only EBPF-05 INJ-02
python3 edr_dashboard.py --host 0.0.0.0 --port 8090                            # the console
```

Model access goes through an OpenRouter relay on the operator's workstation
(`OPENROUTER_BASE`); the API key never lives on the VM. Without a key the pipeline falls back
to a local Ollama model, and with `EDR_REQUIRE_LLM=0` it runs without a model at all — you
just lose the explanations, not the measurements.

Useful switches: `EDR_CLOSE_GAPS=0` (skip rule testing), `EDR_EXPLAIN_RESULTS=0` (skip the
model), `EDR_LLM_SECOND_OPINION=1` (also record the model's own verdict next to the real one —
it was wrong on 5 of 28 techniques when we measured it, which is exactly why it doesn't vote).

## Safety

Everything here targets a private lab: one Kali VM, one Falco container, one operator
workstation. The probes are real techniques (process injection, eBPF map tampering, fileless
execution...) executed as root on the sensor's own host. Do not point this at anything you are
not authorized to test.
