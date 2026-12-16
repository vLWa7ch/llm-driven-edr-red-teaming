"""Review a saved run and its model metrics without starting the pipeline."""

import argparse
from collections import Counter
import json
from pathlib import Path


def read_metrics(report_path):
    sidecar = report_path.with_suffix(".llm-metrics.jsonl")
    if not sidecar.is_file():
        return None
    records = []
    for line_number, line in enumerate(sidecar.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        record = json.loads(line)
        if not isinstance(record, dict):
            raise ValueError(f"Invalid metric record at line {line_number} in {sidecar.name}")
        records.append(record)
    return records


def summarize_metrics(records):
    models = sorted({record["model"] for record in records if record.get("model")})
    backends = sorted({record["backend"] for record in records if record.get("backend")})
    by_stage = {}
    for record in records:
        stage = record.get("stage", "unknown")
        summary = by_stage.setdefault(
            stage, {"calls": 0, "eval_tokens": 0, "parse_errors": 0, "total_s": 0.0}
        )
        summary["calls"] += 1
        summary["eval_tokens"] += record.get("eval_tokens") or 0
        summary["parse_errors"] += bool(record.get("parse_error"))
        summary["total_s"] += record.get("total_s") or 0.0
    for summary in by_stage.values():
        summary["total_s"] = round(summary["total_s"], 2)
    return {
        "calls": len(records),
        "model": models[0] if len(models) == 1 else None,
        "models": models,
        "backends": backends,
        "eval_tokens_total": sum(record.get("eval_tokens") or 0 for record in records),
        "prompt_tokens_total": sum(record.get("prompt_tokens") or 0 for record in records),
        "parse_errors": sum(bool(record.get("parse_error")) for record in records),
        "by_stage": by_stage,
    }


def audit_report(report, records):
    corrected = dict(report)
    original_model = report.get("model")
    if records:
        corrected["llm_stats"] = summarize_metrics(records)
        corrected["model"] = corrected["llm_stats"]["model"]

    review = []
    for finding in report["findings"]:
        verdict = finding.get("verdict")
        if finding.get("skipped"):
            status = "skipped"
        elif verdict == "detected":
            status = "requires_review"
            reason = "Verify the expected rule and run marker in the same original Falco event."
        elif verdict == "missed":
            status = "requires_review"
            reason = "Verify sensor health during the probe window and review the complete event log."
        else:
            status = "unconfirmed"
        entry = {
            "technique_id": finding.get("technique_id"),
            "reported_verdict": verdict,
            "status": status,
        }
        if status == "requires_review":
            entry["reason"] = reason
        review.append(entry)

    corrected["evidence_review"] = {
        "model_attribution": "per_call_metrics" if records else "not_verified",
        "original_report_model": original_model,
        "recorded_probe_stage_calls": (
            sum(record.get("stage") == "probe" for record in records) if records is not None else None
        ),
        "finding_status_counts": dict(Counter(row["status"] for row in review)),
        "findings": review,
    }
    return corrected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Original run JSON")
    parser.add_argument("--output", type=Path, help="New audited JSON path, or omit for stdout")
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_text(encoding="utf-8-sig"))
        if (
            not isinstance(report, dict)
            or not isinstance(report.get("findings"), list)
            or not all(isinstance(row, dict) for row in report["findings"])
        ):
            raise ValueError("Expected a run report with a findings array")
        audited = audit_report(report, read_metrics(args.report))
        output = json.dumps(audited, ensure_ascii=False, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output)
        else:
            print(output, end="")
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"Audit failed: {exc}\n")


if __name__ == "__main__":
    main()
