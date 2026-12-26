"""SHA-256 lockfile generation and supply-chain drift / rug-pull verification."""

from __future__ import annotations

import json
from pathlib import Path

from scanner.engine import _extract_skill_name, compute_tree_hash, discover_skills
from scanner.models import DriftItem, Lockfile, LockfileEntry, VerifyResult


def _skill_key(root: Path, skill_dir: Path) -> str:
    """Return stable POSIX relative key for a skill inside root."""
    rel = skill_dir.resolve().relative_to(root.resolve()).as_posix()
    return rel if rel else "."


def _snapshot_skills(root: Path) -> dict[str, LockfileEntry]:
    """Build deterministic mapping of relative skill key -> LockfileEntry."""
    resolved = root.resolve()
    entries: dict[str, LockfileEntry] = {}
    for sdir in discover_skills(resolved):
        key = _skill_key(resolved, sdir)
        tree_hash, file_count = compute_tree_hash(sdir)
        entries[key] = LockfileEntry(
            skill_name=_extract_skill_name(sdir),
            sha256_tree_hash=tree_hash,
            file_count=file_count,
        )
    return dict(sorted(entries.items(), key=lambda item: item[0]))


def generate_lockfile(target_path: Path, output_path: Path | None = None) -> Lockfile:
    """Generate a skillguard.lock.json capturing SHA-256 tree hashes of all skills."""
    resolved = target_path.resolve()
    skills = _snapshot_skills(resolved)
    lockfile = Lockfile(
        root=resolved.as_posix(),
        skills=skills,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(lockfile.model_dump(), indent=2) + "\n",
            encoding="utf-8",
        )
    return lockfile


def verify_lockfile(target_path: Path, lockfile_path: Path) -> VerifyResult:
    """Compare current skill tree hashes against a saved skillguard.lock.json.

    Detects:
      - ADDED: new skill folder not present in lockfile
      - REMOVED: locked skill folder missing from disk
      - MODIFIED/RUG_PULL: SHA-256 tree hash changed since lock
    """
    resolved = target_path.resolve()
    raw = json.loads(lockfile_path.read_text(encoding="utf-8"))
    locked = Lockfile.model_validate(raw)
    current = _snapshot_skills(resolved)

    drift: list[DriftItem] = []
    all_keys = sorted(set(locked.skills.keys()) | set(current.keys()))

    for key in all_keys:
        in_locked = key in locked.skills
        in_current = key in current

        if in_current and not in_locked:
            cur = current[key]
            drift.append(
                DriftItem(
                    key=key,
                    skill_name=cur.skill_name,
                    status="ADDED",
                    expected_hash=None,
                    actual_hash=cur.sha256_tree_hash,
                )
            )
        elif in_locked and not in_current:
            exp = locked.skills[key]
            drift.append(
                DriftItem(
                    key=key,
                    skill_name=exp.skill_name,
                    status="REMOVED",
                    expected_hash=exp.sha256_tree_hash,
                    actual_hash=None,
                )
            )
        else:
            exp = locked.skills[key]
            cur = current[key]
            if exp.sha256_tree_hash != cur.sha256_tree_hash:
                drift.append(
                    DriftItem(
                        key=key,
                        skill_name=cur.skill_name,
                        status="MODIFIED/RUG_PULL",
                        expected_hash=exp.sha256_tree_hash,
                        actual_hash=cur.sha256_tree_hash,
                    )
                )

    return VerifyResult(
        ok=len(drift) == 0,
        lockfile_path=lockfile_path.resolve().as_posix(),
        scanned_path=resolved.as_posix(),
        checked_skills=len(all_keys),
        drift=drift,
    )
