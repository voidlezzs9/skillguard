"""SARIF 2.1.0 JSON exporter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from scanner import __version__
from scanner.models import ScanSummary
from scanner.rules import RULE_CATALOG

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_TO_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[str, str] = {
    "CRITICAL": "9.5",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.5",
}


def _artifact_uri(scanned_path: str, skill_path: str, file_path: str) -> str:
    """Build a normalized POSIX URI relative to scanned_path for SARIF results."""
    root = Path(scanned_path)
    skill = Path(skill_path)
    rel_file = file_path.replace("\\", "/").lstrip("/")
    try:
        rel_skill = skill.relative_to(root).as_posix()
    except ValueError:
        rel_skill = ""
    if rel_skill and rel_skill != ".":
        return f"{rel_skill.strip('/')}/{rel_file}"
    return rel_file


def _build_rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for meta in sorted(RULE_CATALOG.values(), key=lambda m: m.rule_id):
        level = _SEVERITY_TO_LEVEL.get(meta.severity, "warning")
        sec_score = _SEVERITY_TO_SECURITY_SCORE.get(meta.severity, "5.0")
        rules.append(
            {
                "id": meta.rule_id,
                "name": meta.name,
                "shortDescription": {"text": meta.short_description},
                "fullDescription": {"text": meta.rationale},
                "defaultConfiguration": {"level": level},
                "help": {
                    "text": f"{meta.rationale}\n\nRemediation: {meta.remediation}",
                    "markdown": (
                        f"{meta.rationale}\n\n**Remediation:** {meta.remediation}"
                    ),
                },
                "properties": {
                    "tags": ["security", "agent-skills", meta.category],
                    "problem.severity": level,
                    "security-severity": sec_score,
                },
            }
        )
    return rules


def summary_to_sarif(summary: ScanSummary) -> dict[str, Any]:
    """Convert a ScanSummary into a SARIF 2.1.0 dictionary."""
    results: list[dict[str, Any]] = []

    for skill in summary.skills:
        for finding in skill.findings:
            level = _SEVERITY_TO_LEVEL.get(finding.severity, "warning")
            uri = _artifact_uri(summary.scanned_path, skill.path, finding.file_path)
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": level,
                    "message": {
                        "text": (
                            f"[{finding.severity}] ({skill.skill_name}) "
                            f"{finding.rationale}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": uri,
                                    "uriBaseId": "%SRCROOT%",
                                },
                                "region": {
                                    "startLine": max(1, finding.line),
                                    "snippet": {"text": finding.snippet},
                                },
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": finding.fingerprint(skill.skill_name)
                    },
                    "properties": {
                        "skillName": skill.skill_name,
                        "skillVerdict": skill.verdict,
                        "skillRiskScore": skill.risk_score,
                        "category": finding.category,
                        "severity": finding.severity,
                    },
                }
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": __version__,
                        "informationUri": "https://github.com/skillguard/skillguard",
                        "rules": _build_rules(),
                    }
                },
                "results": results,
            }
        ],
    }


def summary_to_sarif_json(summary: ScanSummary) -> str:
    """Serialize a ScanSummary to indented SARIF 2.1.0 JSON."""
    return json.dumps(summary_to_sarif(summary), indent=2) + "\n"
