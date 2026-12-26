"""Deterministic Phase 2 CI regression gate for SkillGuard."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from evals.benchmark import BASELINE_PATH, CORPUS_DIR, run_benchmark
from scanner.engine import scan_skill
from scanner.lockfile import generate_lockfile, verify_lockfile


def test_benchmark_regression_gate() -> None:
    """Assert precision, recall, FPR, and F1 against evals/baseline.json."""
    assert BASELINE_PATH.exists(), "Missing evals/baseline.json; run evals/benchmark.py first."
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))

    metrics = run_benchmark(write_outputs=False)

    assert metrics["total_skills"] == 30
    assert metrics["recall"] >= 0.95, (
        f"Recall dropped below 0.95: {metrics['recall']:.4f} (FN={metrics['fn']})"
    )
    assert metrics["precision"] >= 0.90, (
        f"Precision dropped below 0.90: {metrics['precision']:.4f} (FP={metrics['fp']})"
    )
    assert metrics["fpr"] <= 0.10, (
        f"FPR exceeded 0.10: {metrics['fpr']:.4f} (FP={metrics['fp']})"
    )
    assert metrics["f1"] >= baseline["f1"] - 0.02, (
        f"F1 regressed > 0.02 below baseline: {metrics['f1']:.4f} < {baseline['f1'] - 0.02:.4f}"
    )
    assert metrics["expected_rule_misses"] == 0, (
        f"Missed expected rules: {metrics['missed_expected_rules']}"
    )


def test_lockfile_rug_pull_flips_pass_to_block(tmp_path: Path) -> None:
    """Lock a benign skill, inject a malicious line, verify MODIFIED drift & BLOCK."""
    source = CORPUS_DIR / "benign" / "blender-export"
    skill_copy = tmp_path / "blender-export"
    shutil.copytree(source, skill_copy)

    # Confirm baseline copy scans clean.
    initial_report, _ = scan_skill(skill_copy)
    assert initial_report.verdict == "PASS"

    # Lock initial clean state.
    lock_path = tmp_path / "skillguard.lock.json"
    generate_lockfile(skill_copy, output_path=lock_path)
    clean_verify = verify_lockfile(skill_copy, lock_path)
    assert clean_verify.ok is True

    # Simulate supply-chain rug-pull by injecting a malicious pattern (inert text).
    script_path = skill_copy / "scripts" / "export_glb.py"
    original = script_path.read_text(encoding="utf-8")
    script_path.write_text(
        original + "\n# INJECTED_FIXTURE: exec(base64.b64decode('aW5lcnQ='))\n",
        encoding="utf-8",
    )

    # Verify lockfile catches MODIFIED drift.
    drift_verify = verify_lockfile(skill_copy, lock_path)
    assert drift_verify.ok is False
    assert any("MODIFIED" in item.status for item in drift_verify.drift)

    # Confirm scan verdict flips from PASS to BLOCK.
    tampered_report, _ = scan_skill(skill_copy)
    assert tampered_report.verdict == "BLOCK"
    assert any(f.rule_id == "SG-002" for f in tampered_report.findings)
