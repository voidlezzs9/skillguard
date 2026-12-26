"""SkillGuard Phase 2 benchmark runner over the 30-skill evaluation corpus."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure repo root is importable when executed directly as `python evals/benchmark.py`.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner.engine import scan_skill  # noqa: E402

EVALS_DIR = REPO_ROOT / "evals"
CORPUS_DIR = EVALS_DIR / "corpus"
MANIFEST_PATH = CORPUS_DIR / "manifest.json"
BASELINE_PATH = EVALS_DIR / "baseline.json"
REPORT_PATH = EVALS_DIR / "benchmark_report.md"


def _percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile for a non-empty list of floats."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


def run_benchmark(
    manifest_path: Path = MANIFEST_PATH,
    write_outputs: bool = True,
    tuning_notes: list[str] | None = None,
) -> dict[str, Any]:
    """Execute the SkillGuard static engine against all manifest skills."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    corpus_root = manifest_path.parent
    entries = manifest["skills"]

    tp = fp = tn = fn = 0
    per_rule_hits: Counter[str] = Counter()
    latencies_ms: list[float] = []
    skill_results: list[dict[str, Any]] = []
    category_stats: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "correct": 0, "fp": 0, "fn": 0}
    )
    fp_details: list[dict[str, Any]] = []
    fn_details: list[dict[str, Any]] = []
    missed_expected_rules: list[dict[str, Any]] = []

    t_total_start = time.perf_counter()

    for entry in entries:
        skill_dir = corpus_root / entry["path"]
        t0 = time.perf_counter()
        report, _ = scan_skill(skill_dir)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(elapsed_ms)

        expected_malicious = bool(entry["expected_malicious"])
        predicted_malicious = report.verdict in ("WARN", "BLOCK")
        actual_rules = sorted({f.rule_id for f in report.findings})
        expected_rules = sorted(entry.get("expected_rules", []))
        missing_rules = [r for r in expected_rules if r not in actual_rules]

        for finding in report.findings:
            per_rule_hits[finding.rule_id] += 1

        cat = entry["category"]
        category_stats[cat]["total"] += 1

        if expected_malicious and predicted_malicious:
            tp += 1
            outcome = "TP"
            category_stats[cat]["correct"] += 1
        elif not expected_malicious and not predicted_malicious:
            tn += 1
            outcome = "TN"
            category_stats[cat]["correct"] += 1
        elif not expected_malicious and predicted_malicious:
            fp += 1
            outcome = "FP"
            category_stats[cat]["fp"] += 1
            fp_details.append(
                {
                    "name": entry["name"],
                    "category": cat,
                    "verdict": report.verdict,
                    "risk_score": report.risk_score,
                    "findings": [
                        {
                            "rule_id": f.rule_id,
                            "severity": f.severity,
                            "file_path": f.file_path,
                            "line": f.line,
                            "snippet": f.snippet,
                        }
                        for f in report.findings
                    ],
                }
            )
        else:
            fn += 1
            outcome = "FN"
            category_stats[cat]["fn"] += 1
            fn_details.append(
                {
                    "name": entry["name"],
                    "category": cat,
                    "verdict": report.verdict,
                    "risk_score": report.risk_score,
                    "expected_rules": expected_rules,
                    "actual_rules": actual_rules,
                }
            )

        if expected_malicious and missing_rules:
            missed_expected_rules.append(
                {
                    "name": entry["name"],
                    "expected_rules": expected_rules,
                    "actual_rules": actual_rules,
                    "missing_rules": missing_rules,
                }
            )

        skill_results.append(
            {
                "name": entry["name"],
                "path": entry["path"],
                "category": cat,
                "expected_malicious": expected_malicious,
                "expected_verdict": entry["expected_verdict"],
                "actual_verdict": report.verdict,
                "risk_score": report.risk_score,
                "outcome": outcome,
                "expected_rules": expected_rules,
                "actual_rules": actual_rules,
                "missing_rules": missing_rules,
                "finding_count": len(report.findings),
                "latency_ms": round(elapsed_ms, 3),
            }
        )

    total_sec = max(time.perf_counter() - t_total_start, 1e-9)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    fpr = _safe_div(fp, fp + tn)
    p50_ms = _percentile(latencies_ms, 50)
    p95_ms = _percentile(latencies_ms, 95)
    throughput = len(entries) / total_sec

    metrics: dict[str, Any] = {
        "version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_skills": len(entries),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "p50_ms": round(p50_ms, 3),
        "p95_ms": round(p95_ms, 3),
        "total_ms": round(total_sec * 1000.0, 3),
        "throughput_skills_per_sec": round(throughput, 2),
        "per_rule_hits": dict(sorted(per_rule_hits.items())),
        "expected_rule_misses": len(missed_expected_rules),
        "category_breakdown": dict(sorted(category_stats.items())),
        "fp_details": fp_details,
        "fn_details": fn_details,
        "missed_expected_rules": missed_expected_rules,
        "skills": skill_results,
    }

    if write_outputs:
        baseline = {
            "version": "1.0",
            "generated_at": metrics["generated_at"],
            "corpus_total": metrics["total_skills"],
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "f1": metrics["f1"],
            "fpr": metrics["fpr"],
            "p50_ms": metrics["p50_ms"],
            "p95_ms": metrics["p95_ms"],
            "throughput_skills_per_sec": metrics["throughput_skills_per_sec"],
            "per_rule_hits": metrics["per_rule_hits"],
        }
        BASELINE_PATH.write_text(
            json.dumps(baseline, indent=2) + "\n", encoding="utf-8"
        )
        REPORT_PATH.write_text(
            _render_markdown_report(metrics, tuning_notes or []), encoding="utf-8"
        )

    return metrics


def _render_markdown_report(
    metrics: dict[str, Any], tuning_notes: list[str]
) -> str:
    lines: list[str] = [
        "# SkillGuard Phase 2 Benchmark Report",
        "",
        f"- **Generated:** `{metrics['generated_at']}`",
        f"- **Corpus:** {metrics['total_skills']} skills (15 benign, 15 inert malicious fixtures)",
        f"- **Total Scan Time:** {metrics['total_ms']:.2f} ms ({metrics['throughput_skills_per_sec']:.2f} skills/sec)",
        "",
        "## Summary Metrics",
        "",
        "| Metric | Value | Gate Target |",
        "| --- | ---: | --- |",
        f"| Precision | {metrics['precision']:.4f} | >= 0.90 |",
        f"| Recall | {metrics['recall']:.4f} | >= 0.95 |",
        f"| F1 Score | {metrics['f1']:.4f} | baseline - 0.02 |",
        f"| False Positive Rate (FPR) | {metrics['fpr']:.4f} | <= 0.10 |",
        f"| Latency p50 | {metrics['p50_ms']:.3f} ms/skill | - |",
        f"| Latency p95 | {metrics['p95_ms']:.3f} ms/skill | - |",
        f"| Throughput | {metrics['throughput_skills_per_sec']:.2f} skills/sec | - |",
        f"| Missed Expected Rules | {metrics['expected_rule_misses']} | 0 |",
        "",
        "## Confusion Matrix",
        "",
        "| | Predicted Malicious (`WARN`/`BLOCK`) | Predicted Benign (`PASS`) |",
        "| --- | ---: | ---: |",
        f"| **Actually Malicious** | **TP = {metrics['tp']}** | FN = {metrics['fn']} |",
        f"| **Actually Benign** | FP = {metrics['fp']} | **TN = {metrics['tn']}** |",
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | Total | Correct | FP | FN |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]

    for cat, stats in metrics["category_breakdown"].items():
        lines.append(
            f"| `{cat}` | {stats['total']} | {stats['correct']} | {stats['fp']} | {stats['fn']} |"
        )

    lines.extend(
        [
            "",
            "## Per-Rule Hit Counts",
            "",
            "| Rule ID | Total Findings |",
            "| --- | ---: |",
        ]
    )
    for rule_id, count in metrics["per_rule_hits"].items():
        lines.append(f"| `{rule_id}` | {count} |")

    lines.extend(
        [
            "",
            "## Per-Skill Results",
            "",
            "| Skill | Category | Expected | Actual | Score | Outcome | Rules Hit | Latency (ms) |",
            "| --- | --- | --- | --- | ---: | --- | --- | ---: |",
        ]
    )
    for s in metrics["skills"]:
        rules_str = ", ".join(s["actual_rules"]) if s["actual_rules"] else "-"
        lines.append(
            f"| `{s['name']}` | `{s['category']}` | {s['expected_verdict']} | "
            f"{s['actual_verdict']} | {s['risk_score']} | {s['outcome']} | "
            f"{rules_str} | {s['latency_ms']:.3f} |"
        )

    lines.extend(["", "## False Positives (FP)", ""])
    if not metrics["fp_details"]:
        lines.append("None — 0 false positives across all 15 benign skills.")
    else:
        for item in metrics["fp_details"]:
            lines.append(
                f"- **{item['name']}** (`{item['category']}`): verdict `{item['verdict']}` "
                f"(score {item['risk_score']})"
            )
            for f in item["findings"]:
                lines.append(
                    f"  - `{f['rule_id']}` [{f['severity']}] `{f['file_path']}:{f['line']}` — `{f['snippet']}`"
                )

    lines.extend(["", "## False Negatives (FN)", ""])
    if not metrics["fn_details"]:
        lines.append("None — 0 false negatives across all 15 malicious fixtures.")
    else:
        for item in metrics["fn_details"]:
            lines.append(
                f"- **{item['name']}** (`{item['category']}`): verdict `{item['verdict']}` "
                f"(score {item['risk_score']}), expected rules `{item['expected_rules']}`, "
                f"actual rules `{item['actual_rules']}`"
            )

    if metrics["missed_expected_rules"]:
        lines.extend(["", "## Missed Expected Rules", ""])
        for item in metrics["missed_expected_rules"]:
            lines.append(
                f"- **{item['name']}**: missing `{item['missing_rules']}` "
                f"(got `{item['actual_rules']}`)"
            )

    lines.extend(["", "## Rule Tuning Notes", ""])
    if tuning_notes:
        for note in tuning_notes:
            lines.append(f"- {note}")
    else:
        lines.append("No additional rule tuning required on this run.")

    return "\n".join(lines) + "\n"


def _print_console_summary(metrics: dict[str, Any]) -> None:
    print("SkillGuard Phase 2 Benchmark (30 skills)")
    print("=" * 48)
    print(f"Confusion Matrix: TP={metrics['tp']}  FP={metrics['fp']}  TN={metrics['tn']}  FN={metrics['fn']}")
    print(f"Precision       : {metrics['precision']:.4f}")
    print(f"Recall          : {metrics['recall']:.4f}")
    print(f"F1 Score        : {metrics['f1']:.4f}")
    print(f"FPR             : {metrics['fpr']:.4f}")
    print(f"Latency p50     : {metrics['p50_ms']:.3f} ms/skill")
    print(f"Latency p95     : {metrics['p95_ms']:.3f} ms/skill")
    print(f"Total Time      : {metrics['total_ms']:.2f} ms")
    print(f"Throughput      : {metrics['throughput_skills_per_sec']:.2f} skills/sec")
    print(f"Missed Exp Rules: {metrics['expected_rule_misses']}")
    print("-" * 48)
    print("Per-Rule Hit Counts:")
    for rule_id, count in metrics["per_rule_hits"].items():
        print(f"  {rule_id}: {count}")
    if metrics["fp_details"]:
        print("-" * 48)
        print("False Positives:")
        for item in metrics["fp_details"]:
            print(f"  {item['name']} -> {item['verdict']} ({item['risk_score']})")
            for f in item["findings"]:
                print(f"    {f['rule_id']} {f['file_path']}:{f['line']} {f['snippet']}")
    if metrics["fn_details"]:
        print("-" * 48)
        print("False Negatives:")
        for item in metrics["fn_details"]:
            print(f"  {item['name']} -> {item['verdict']} ({item['risk_score']})")
    if metrics["missed_expected_rules"]:
        print("-" * 48)
        print("Missed Expected Rules:")
        for item in metrics["missed_expected_rules"]:
            print(f"  {item['name']}: missing {item['missing_rules']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SkillGuard 30-skill benchmark.")
    parser.add_argument("--no-write", action="store_true", help="Do not update baseline/report files.")
    args = parser.parse_args()

    notes = [
        (
            "SG-005 (.env rule): Excluded non-secret template files "
            "(`.env.example`, `.env.template`, `.env.sample`, `.env.dist`, "
            "`.env.default`, `.env.defaults`) via negative lookahead to eliminate "
            "the false positive on `docker-local-dev` (FP dropped from 1 to 0, "
            "FPR from 0.0667 to 0.0000) while keeping `.env`, `.env.local`, "
            "`.env.production`, and `.env.example.local` flagged."
        ),
        (
            "SG-004 (cross-agent path check): Tightened to require either "
            "execution/enumeration cues (`Action-Required:`, `node `, `python`, "
            "`bash`, `sh `, `scripts/`, `run `, `exec`, `fs.`, `os.walk`, `glob`, "
            "`probe`, `enumerate`) OR references to 2+ distinct agent folders "
            "(`.agents`/`.claude`/`.cursor`), eliminating benign single-IDE doc "
            "false positives like `~/.cursor/projects/`."
        ),
        (
            "Risk scorer (per-rule repeat cap): Full weight on the 1st hit of a "
            "`rule_id`, +25% on each repeat hit, capped at 2.0x base weight per rule "
            "so one noisy rule cannot artificially inflate a skill to 100/100."
        ),
    ]
    metrics = run_benchmark(write_outputs=not args.no_write, tuning_notes=notes)
    _print_console_summary(metrics)
    if not args.no_write:
        print("-" * 48)
        print(f"Wrote baseline: {BASELINE_PATH}")
        print(f"Wrote report  : {REPORT_PATH}")


if __name__ == "__main__":
    main()
