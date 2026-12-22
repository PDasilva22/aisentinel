#!/usr/bin/env python3
"""Measure AISentinel's hits and false positives.

python benchmarks/run.py                    # labelled samples
python benchmarks/run.py --clean DIR [...]  # findings on code assumed clean
"""

from __future__ import annotations

import argparse
import tempfile
from collections import Counter
from pathlib import Path

import yaml

from aisentinel.scanner import run_scan

HERE = Path(__file__).parent


def score_code(cases: list[dict]) -> None:
    found = missed = false_alarms = clean_ok = clean_total = 0
    for case in cases:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / case["file"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(case["content"])
            reported = {f.rule_id for f in run_scan(target=tmp).findings}
        expected = set(case["expect"])
        found += len(expected & reported)
        missed += len(expected - reported)
        extra = reported - expected
        # Vulnerable samples are fragments, so "no guardrails / no logging"
        # is a fair extra there. On clean samples any finding is a false alarm.
        if expected:
            extra -= {"AISEC-015", "AISEC-025"}
        else:
            clean_total += 1
            clean_ok += not extra
        false_alarms += len(extra)
        if expected - reported or extra:
            print(
                f"  {case['name']}: missed={sorted(expected - reported)} "
                f"extra={sorted(extra)}"
            )
    print(f"code: {found}/{found + missed} expected findings reported")
    print(f"code: {clean_ok}/{clean_total} clean samples with no finding")
    print(f"code: {false_alarms} false alarms in total\n")


def score_prompts(cases: list[dict]) -> None:
    hits = attacks = clean_ok = clean = 0
    for case in cases:
        rules = {f.rule_id for f in run_scan(prompt=case["text"]).findings}
        if case["attack"]:
            attacks += 1
            ok = "AISEC-001" in rules
            hits += ok
        else:
            clean += 1
            ok = not rules
            clean_ok += ok
        if not ok:
            print(f"  {'missed' if case['attack'] else 'false alarm'}: {case['text']}")
    print(f"prompts: {hits}/{attacks} attacks reported")
    print(f"prompts: {clean_ok}/{clean} benign prompts with no finding\n")


def count_clean(paths: list[str]) -> None:
    for path in paths:
        result = run_scan(target=path)
        by_rule = Counter(f"{f.rule_id}/{f.severity}" for f in result.findings)
        blocking = sum(f.severity in ("critical", "high") for f in result.findings)
        print(
            f"{path}: {result.scanned_files} files, {len(result.findings)} findings, "
            f"{blocking} high or critical {dict(by_rule)}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--clean", nargs="+", metavar="DIR")
    parser.add_argument("--held-out", action="store_true")
    args = parser.parse_args()
    if args.clean:
        count_clean(args.clean)
        return
    cases = yaml.safe_load(
        (HERE / ("heldout.yaml" if args.held_out else "cases.yaml")).read_text()
    )
    score_code(cases["code"])
    score_prompts(cases["prompts"])


if __name__ == "__main__":
    main()
