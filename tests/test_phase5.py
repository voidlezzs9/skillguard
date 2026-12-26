"""Phase 5 async HTTPX tests for lock, verify, harden bundle zip, and quarantine/restore."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from app.main import app
from scanner.engine import scan_path

VALID_MD = "---\nname: {name}\ndescription: Sample skill for Phase 5 tests.\n---\n\n# {name}\nSafe guide.\n"


def _client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


def _make_skill(root: Path, rel_path: str, name: str, extra: str = "") -> Path:
    sdir = root / rel_path
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "SKILL.md").write_text(VALID_MD.format(name=name) + extra, encoding="utf-8")
    return sdir


@pytest.mark.asyncio
async def test_api_lock_in_memory_and_write(tmp_path: Path) -> None:
    _make_skill(tmp_path, "alpha", "alpha")
    expected_lock = tmp_path / "skillguard.lock.json"

    async with _client() as client:
        # In-memory lock does not write to disk
        mem_resp = await client.post(
            "/api/lock", json={"path": str(tmp_path), "write": False}
        )
        assert mem_resp.status_code == 200
        mem_data = mem_resp.json()
        assert mem_data["skill_count"] == 1
        assert mem_data["written"] is False
        assert mem_data["lockfile_path"] is None
        assert "alpha" in mem_data["lockfile"]["skills"]
        assert not expected_lock.exists()

        # write=True persists skillguard.lock.json
        wr_resp = await client.post(
            "/api/lock", json={"path": str(tmp_path), "write": True}
        )
        assert wr_resp.status_code == 200
        wr_data = wr_resp.json()
        assert wr_data["written"] is True
        assert expected_lock.exists()
        assert wr_data["lockfile_path"] == expected_lock.resolve().as_posix()

        # Missing path returns 400
        bad_resp = await client.post(
            "/api/lock", json={"path": str(tmp_path / "does-not-exist")}
        )
        assert bad_resp.status_code == 400


@pytest.mark.asyncio
async def test_api_verify_clean_missing_and_modified_drift(tmp_path: Path) -> None:
    sdir = _make_skill(tmp_path, "beta", "beta")

    async with _client() as client:
        # Missing lockfile returns 404
        miss = await client.post("/api/verify", json={"path": str(tmp_path)})
        assert miss.status_code == 404

        # Write lockfile then verify clean
        lock_resp = await client.post(
            "/api/lock", json={"path": str(tmp_path), "write": True}
        )
        assert lock_resp.status_code == 200

        ok_resp = await client.post("/api/verify", json={"path": str(tmp_path)})
        assert ok_resp.status_code == 200
        ok_data = ok_resp.json()
        assert ok_data["verified"] is True
        assert ok_data["drift_count"] == 0
        assert ok_data["drifts"] == []

        # Edit skill file -> verify detects MODIFIED drift
        (sdir / "SKILL.md").write_text(
            VALID_MD.format(name="beta") + "\n# Tampered line\n",
            encoding="utf-8",
        )
        drift_resp = await client.post("/api/verify", json={"path": str(tmp_path)})
        assert drift_resp.status_code == 200
        drift_data = drift_resp.json()
        assert drift_data["verified"] is False
        assert drift_data["drift_count"] == 1
        assert "MODIFIED" in drift_data["drifts"][0]["status"]


@pytest.mark.asyncio
async def test_api_harden_bundle_zip_contents(tmp_path: Path) -> None:
    _make_skill(
        tmp_path,
        "docs-skill",
        "docs-skill",
        extra="Docs: https://docs.github.com/en/rest\n",
    )
    expected_entries = {
        ".agents/hooks.json",
        ".agents/skillguard_gate.py",
        "managed_agent_network.json",
        "skillguard.sarif",
        "INSTALL.md",
    }

    async with _client() as client:
        # Path mode
        resp = await client.post("/api/harden/bundle", json={"path": str(tmp_path)})
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/zip"
        assert "skillguard-guardrails.zip" in resp.headers.get("content-disposition", "")

        with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
            names = set(zf.namelist())
            assert expected_entries.issubset(names)
            hooks = json.loads(zf.read(".agents/hooks.json").decode("utf-8"))
            cmd = hooks["skillguard-security-gate"]["pre_tool_execution"][0]["hooks"][0]["command"]
            assert ".agents/skillguard_gate.py" in cmd
            net = json.loads(zf.read("managed_agent_network.json").decode("utf-8"))
            assert {"domain": "docs.github.com"} in net["network"]["allowlist"]
            sarif = json.loads(zf.read("skillguard.sarif").decode("utf-8"))
            assert sarif["version"] == "2.1.0"
            assert "Gemini Managed Agents" in zf.read("INSTALL.md").decode("utf-8")

        # Pasted text mode
        paste_resp = await client.post(
            "/api/harden/bundle",
            json={
                "skill_name": "pasted-demo",
                "skill_md": VALID_MD.format(name="pasted-demo"),
            },
        )
        assert paste_resp.status_code == 200
        assert paste_resp.headers["content-type"] == "application/zip"


@pytest.mark.asyncio
async def test_api_quarantine_restore_and_traversal_blocked(tmp_path: Path) -> None:
    direct = _make_skill(tmp_path, "evil-direct", "evil-direct")
    nested = _make_skill(tmp_path, "group/evil-nested", "evil-nested")
    assert scan_path(tmp_path).total_skills == 2

    async with _client() as client:
        # Reject path traversal and reserved dir
        for bad_name in ("../escape", "group/../../escape", ".skillguard_quarantine", "/abs/path"):
            bad = await client.post(
                "/api/quarantine",
                json={"root_path": str(tmp_path), "skill_name": bad_name},
            )
            assert bad.status_code == 400, f"Expected 400 for {bad_name}, got {bad.status_code}"

        # Quarantine direct skill
        q_direct = await client.post(
            "/api/quarantine",
            json={"root_path": str(tmp_path), "skill_name": "evil-direct"},
        )
        assert q_direct.status_code == 200
        assert q_direct.json()["status"] == "quarantined"
        assert not direct.exists()
        assert (tmp_path / ".skillguard_quarantine" / "evil-direct").is_dir()

        # Quarantine nested skill by folder name
        q_nested = await client.post(
            "/api/quarantine",
            json={"root_path": str(tmp_path), "skill_name": "evil-nested"},
        )
        assert q_nested.status_code == 200
        assert not nested.exists()

        # Scanner skips .skillguard_quarantine completely
        assert scan_path(tmp_path).total_skills == 0

        # Restore both skills cleanly back to original locations
        r_direct = await client.post(
            "/api/quarantine/restore",
            json={"root_path": str(tmp_path), "skill_name": "evil-direct"},
        )
        assert r_direct.status_code == 200
        assert r_direct.json()["status"] == "restored"
        assert direct.is_dir()

        r_nested = await client.post(
            "/api/quarantine/restore",
            json={"root_path": str(tmp_path), "skill_name": "evil-nested"},
        )
        assert r_nested.status_code == 200
        assert nested.is_dir()

        assert scan_path(tmp_path).total_skills == 2

        # Traversal rejected on restore too
        bad_restore = await client.post(
            "/api/quarantine/restore",
            json={"root_path": str(tmp_path), "skill_name": "../outside"},
        )
        assert bad_restore.status_code == 400
