"""Pydantic data models for SkillGuard findings, reports, lockfiles, and summaries."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Verdict = Literal["PASS", "WARN", "BLOCK"]
DriftStatus = Literal["ADDED", "REMOVED", "MODIFIED/RUG_PULL"]


class Finding(BaseModel):
    """A single deterministic static security finding."""

    rule_id: str
    severity: Severity
    category: str
    file_path: str
    line: int = Field(ge=1)
    snippet: str
    rationale: str
    remediation: str

    def fingerprint(self, skill_name: str = "") -> str:
        """Compute a deterministic SHA-256 fingerprint for baseline suppression."""
        normalized_path = self.file_path.replace("\\", "/").strip()
        normalized_snippet = " ".join(self.snippet.split())
        raw = f"{self.rule_id}|{skill_name}|{normalized_path}|{normalized_snippet}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class SkillReport(BaseModel):
    """Security scan report for a single AI agent skill folder."""

    skill_name: str
    path: str
    sha256_tree_hash: str
    risk_score: int = Field(ge=0, le=100)
    verdict: Verdict
    findings: list[Finding] = Field(default_factory=list)
    extracted_domains: list[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Aggregate summary for a SkillGuard scan run."""

    scanned_path: str
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    total_skills: int = Field(ge=0)
    passed: int = Field(ge=0)
    warned: int = Field(ge=0)
    blocked: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    suppressed_findings: int = Field(default=0, ge=0)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    skills: list[SkillReport] = Field(default_factory=list)


class LockfileEntry(BaseModel):
    """Integrity record for a single locked skill directory."""

    skill_name: str
    sha256_tree_hash: str
    file_count: int = Field(ge=0)


class Lockfile(BaseModel):
    """SHA-256 lockfile schema (skillguard.lock.json)."""

    version: str = "1.0"
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    root: str
    skills: dict[str, LockfileEntry] = Field(default_factory=dict)


class DriftItem(BaseModel):
    """A single difference detected between disk state and lockfile."""

    key: str
    skill_name: str
    status: DriftStatus
    expected_hash: str | None = None
    actual_hash: str | None = None


class VerifyResult(BaseModel):
    """Outcome of verifying a directory tree against skillguard.lock.json."""

    ok: bool
    lockfile_path: str
    scanned_path: str
    checked_skills: int = Field(ge=0)
    drift: list[DriftItem] = Field(default_factory=list)
