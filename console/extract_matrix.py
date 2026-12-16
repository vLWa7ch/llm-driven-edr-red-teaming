#!/usr/bin/env python3
"""Extract Linux techniques from ../opt/edr-agent/edr_pipeline.py into techniques.json.

Uses AST literal evaluation so edr_pipeline.py is never imported or executed.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

CONSOLE_DIR = Path(__file__).resolve().parent
PIPELINE_PATH = CONSOLE_DIR.parent / "opt" / "edr-agent" / "edr_pipeline.py"
OUTPUT_PATH = CONSOLE_DIR / "techniques.json"
FIELDS = ("id", "name", "category", "mitre", "severity", "os", "required_edr")


def extract_linux_techniques(pipeline_path: Path) -> list[dict[str, object]]:
    source = pipeline_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(pipeline_path))

    matrix = None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "TECHNIQUE_MATRIX":
                    matrix = ast.literal_eval(node.value)
                    break
        if matrix is not None:
            break

    if not isinstance(matrix, list):
        raise RuntimeError(f"TECHNIQUE_MATRIX not found as a list in {pipeline_path}")

    linux_items: list[dict[str, object]] = []
    for entry in matrix:
        if not isinstance(entry, dict):
            continue
        if entry.get("os") != "linux":
            continue
        item = {k: entry.get(k, "") for k in FIELDS}
        tid = str(entry.get("id", ""))
        if tid.startswith("X-"):
            item["required_edr"] = "x_edr"
        elif tid in {"EBPF-12", "EBPF-13", "EBPF-14", "EBPF-15"}:
            item["required_edr"] = "aven"
        linux_items.append(item)

    return linux_items


def main() -> int:
    if not PIPELINE_PATH.is_file():
        print(f"ERROR: pipeline file not found: {PIPELINE_PATH}", file=sys.stderr)
        return 1

    techniques = extract_linux_techniques(PIPELINE_PATH)
    OUTPUT_PATH.write_text(
        json.dumps(techniques, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(techniques)} Linux techniques to {OUTPUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
