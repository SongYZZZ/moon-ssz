#!/usr/bin/env python3
"""Count effective non-empty, non-comment MoonBit lines in SongYZZZ/moon-ssz."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

EXCLUDE_DIRS = {"_build", ".git", ".mooncakes", "target", "__pycache__"}


def count_effective_lines(path: Path) -> tuple[int, int]:
    total = 0
    effective = 0
    with path.open("r", encoding="utf-8") as fh:
        for raw in fh:
            total += 1
            stripped = raw.strip()
            if not stripped or stripped.startswith("//"):
                continue
            effective += 1
    return total, effective


def classify(rel: Path) -> str:
    parts = rel.parts
    if parts[0] == "cmd":
        return "cli"
    if parts[0] == "examples":
        return "examples"
    if rel.name.endswith("_test.mbt"):
        return "tests"
    return "core"


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    buckets: dict[str, dict[str, int]] = {
        "core": {"files": 0, "total": 0, "effective": 0},
        "tests": {"files": 0, "total": 0, "effective": 0},
        "cli": {"files": 0, "total": 0, "effective": 0},
        "examples": {"files": 0, "total": 0, "effective": 0},
    }
    per_file: list[dict[str, object]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        for fname in sorted(filenames):
            if not fname.endswith(".mbt"):
                continue
            full = Path(dirpath) / fname
            rel = full.relative_to(root)
            cat = classify(rel)
            total, eff = count_effective_lines(full)
            buckets[cat]["files"] += 1
            buckets[cat]["total"] += total
            buckets[cat]["effective"] += eff
            per_file.append(
                {
                    "path": rel.as_posix(),
                    "category": cat,
                    "total_lines": total,
                    "effective_lines": eff,
                }
            )

    summary = {
        "buckets": buckets,
        "grand_total_files": sum(b["files"] for b in buckets.values()),
        "grand_total_lines": sum(b["total"] for b in buckets.values()),
        "grand_effective_lines": sum(b["effective"] for b in buckets.values()),
        "files": per_file,
    }

    if "--json" in sys.argv:
        print(json.dumps(summary, indent=2))
    else:
        print("MoonBit Effective LOC Summary (non-empty, non-comment lines):")
        for cat in ("core", "tests", "cli", "examples"):
            b = buckets[cat]
            print(
                f"  {cat:<10} files={b['files']:>2}  effective={b['effective']:>5}  total={b['total']:>5}"
            )
        print("-" * 58)
        print(
            f"  {'TOTAL':<10} files={summary['grand_total_files']:>2}  "
            f"effective={summary['grand_effective_lines']:>5}  "
            f"total={summary['grand_total_lines']:>5}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
