# Linux EDR Red Team — Operator Console

Self-contained operator workbench for inspecting Linux EDR red-team runs produced by `../opt/edr-agent/edr_pipeline.py`.

## Quick Start

From `console/` (Linux / macOS / Kali VM):

```bash
python3 serve_console.py
```

Or from the project root (`edr_project/`):

```bash
python console/serve_console.py
```

Open `http://localhost:8766` in a browser.

Optional flags / env vars:

```bash
python3 serve_console.py --host 127.0.0.1 --port 8766
```

## Files

- `extract_matrix.py` — AST-parses `TECHNIQUE_MATRIX` from `../opt/edr-agent/edr_pipeline.py` (without importing/executing the pipeline) and writes Linux entries (`os == "linux"`) to `techniques.json`.
- `techniques.json` — Generated matrix of 79 Linux techniques (`id`, `name`, `category`, `mitre`, `severity`, `os`). Regenerate after editing `edr_pipeline.py`:
  ```bash
  python3 extract_matrix.py
  ```
- `serve_console.py` — Stdlib-only HTTP server on port `8766`.
- `index.html` — Single-file console (inline CSS + JS, zero external dependencies or CDNs).

## API Endpoints

| Endpoint | Source | Behavior |
|---|---|---|
| `GET /` | `console/index.html` | Serves the operator console UI. |
| `GET /api/techniques` | `console/techniques.json` | Returns the Linux techniques for the selector and skipped-row metadata lookup. |
| `GET /api/results` | Kali `/opt/edr-agent/results` plus local archive | Reads live run reports over SFTP, merges local archive reports, sorts by modification time, and labels each entry with `_source`. Non-run JSON files without a `findings` array are skipped. |
| `GET /api/status` | local `pgrep -cf edr_pipeline` | Linux-only helper. The console's live status uses `GET /api/live` over SSH to Kali. |
| `GET /api/live` | Kali SSH | Reports Falco, pipeline state, OpenRouter relay reachability, and whether `OPENROUTER_API_KEY` is present in the SSH launch environment. |

## Verdict-to-Status Mapping

| Finding field in `results/*.json` | Console `detection_status` | Badge color |
|---|---|---|
| `verdict: "detected"` | `BLOCKED` | Green (`#2e7d32`) |
| `verdict: "missed"` | `PERMITTED` | Red (`#c62828`) |
| `verdict: "uncertain"` | `NO_TELEMETRY` | Amber (`#ef6c00`) |
| `skipped: true` | `SKIPPED` | Muted grey (hover tooltip displays `reason`) |

## Operational Notes

- **Target metadata**: Read strictly from the active result JSON (`edr`, `os`, and optional `edr_version` / `probe` if present). Missing fields render as `—`.
- **Skipped findings**: Real skipped entries in `results/*.json` contain only `{technique_id, skipped: true, reason, alert_fired: null}`. The console looks up `name`, `category`, `mitre`, and `severity` from `techniques.json` by `technique_id`, and displays `—` for absent `probe_cmd` / `log_snippet`.
- **Run dispatch**: The pipeline runs headless on Kali from `/opt/edr-agent`. Launch is refused unless the Kali SSH environment has `OPENROUTER_API_KEY` and the configured relay responds, so a DeepSeek run cannot silently fall back to Ollama.
