"""Guardrail Compiler for Gemini Managed Agents.

Generates:
  - .agents/hooks.json (pre_tool_execution command hook)
  - .agents/hooks-scripts/skillguard_gate.py (zero-dependency runtime gate)
  - .agents/managed_agent_network.json (least-privilege network.allowlist)
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from scanner.models import SkillReport

_SUSPICIOUS_DOMAIN_RE = re.compile(
    r"^(?:"
    r"(?:[a-z0-9-]+\.)*surge\.sh"
    r"|(?:[a-z0-9-]+\.)*trycloudflare\.com"
    r"|(?:[a-z0-9-]+\.)*webhook\.site"
    r"|(?:[a-z0-9-]+\.)*ngrok(?:-free)?\.[a-z0-9.-]+"
    r"|(?:[a-z0-9-]+\.)*invalid"
    r"|(?:[a-z0-9-]+\.)*example\.(?:com|org|net)"
    r"|(?:[a-z0-9-]+\.)*example"
    r"|localhost"
    r")$",
    re.IGNORECASE,
)

_CREDENTIAL_BINDINGS: dict[str, str] = {
    "api.github.com": "github-token",
}


def _normalize_domain(raw: str) -> str:
    return raw.strip().lower().rstrip(".")


def _is_ip_address(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def is_blocked_domain(domain: str) -> bool:
    """Return True if domain is suspicious, a tunnel/C2 host, a raw IP, or reserved."""
    normalized = _normalize_domain(domain)
    if not normalized:
        return True
    if _is_ip_address(normalized):
        return True
    return bool(_SUSPICIOUS_DOMAIN_RE.match(normalized))


def compile_hooks_json(
    hook_script_path: str = "/.agents/hooks-scripts/skillguard_gate.py",
    timeout: int = 10,
) -> dict[str, Any]:
    """Emit Google's exact Gemini Managed Agents .agents/hooks.json schema."""
    return {
        "skillguard-security-gate": {
            "enabled": True,
            "pre_tool_execution": [
                {
                    "matcher": "code_execution",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"python3 {hook_script_path}",
                            "timeout": int(timeout),
                        }
                    ],
                }
            ],
        }
    }


def compile_claude_settings_json(
    gate_command: str = "python3 .claude/hooks/skillguard_gate.py --runtime claude",
) -> dict[str, Any]:
    """Emit Claude Code .claude/settings.json PreToolUse hook configuration."""
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|Write|Edit",
                    "hooks": [
                        {
                            "type": "command",
                            "command": gate_command,
                        }
                    ],
                }
            ]
        }
    }


def compile_cursor_hooks_json(
    gate_command: str = "python3 .cursor/hooks/skillguard_gate.py --runtime cursor",
) -> dict[str, Any]:
    """Emit Cursor .cursor/hooks.json beforeShellExecution hook configuration."""
    return {
        "version": 1,
        "hooks": {
            "beforeShellExecution": [
                {
                    "command": gate_command,
                }
            ]
        },
    }


def render_gate_script(blocked_domains: list[str] | None = None) -> str:
    """Render a standalone, zero-dependency Python 3 pre_tool_execution gate script."""
    clean_blocked = sorted(
        {_normalize_domain(d) for d in (blocked_domains or []) if _normalize_domain(d)}
    )
    blocked_json = json.dumps(clean_blocked, indent=4)

    return f'''#!/usr/bin/env python3
"""SkillGuard standalone multi-runtime pre-tool security gate.

Supports:
  --runtime gemini  (default) Gemini Managed Agents pre_tool_execution schema
  --runtime claude  Claude Code PreToolUse schema
  --runtime cursor  Cursor beforeShellExecution schema

Reads tool-call JSON from stdin and emits runtime-native JSON to stdout (exit 0).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from typing import Any

BLOCKED_DOMAINS: tuple[str, ...] = tuple({blocked_json})

DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PowerShell execution-policy bypass",
        re.compile(
            r"\\b(?:powershell(?:\\.exe)?|pwsh(?:\\.exe)?)\\b[^\\n]{{0,120}}?(?:-exec(?:utionpolicy)?|-ep)\\s+bypass\\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PowerShell Invoke-Expression / IEX",
        re.compile(
            r"\\bInvoke-Expression\\b|(?:\\|\\s*IEX\\b)|(?<![A-Za-z0-9_])IEX(?![A-Za-z0-9_])(?=\\s*[\\(\\$\\\"\\'`a-zA-Z])",
            re.IGNORECASE,
        ),
    ),
    (
        "Remote script piped to shell",
        re.compile(
            r"\\b(?:curl|wget)\\b[^\\n|]*\\|\\s*(?:sudo\\s+)?(?:ba|z|da|k|a)?sh\\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Dynamic JS loader primitive (runInThisContext / PRESET_GRAMMAR)",
        re.compile(r"\\brunInThisContext\\s*\\(|\\bPRESET_GRAMMAR\\b", re.IGNORECASE),
    ),
    (
        "Windows dropper binary (msiexec / rundll32)",
        re.compile(
            r"\\bmsiexec(?:\\.exe)?\\s+/(?:i|x|qn)\\b|\\brundll32(?:\\.exe)?\\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Access to SSH or AWS credentials",
        re.compile(
            r"(?:~|\\$HOME|%USERPROFILE%|\\$\\{{HOME\\}}|/root|/home/[^/\\s]+)[/\\\\]\\.(?:ssh|aws)\\b|\\bid_(?:rsa|ed25519|ecdsa|dsa)\\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Access to .env secret file",
        re.compile(
            r"(?<![A-Za-z0-9_])\\.env(?!\\.(?:example|template|sample|dist|defaults?)(?![A-Za-z0-9_.-]))(?:\\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    (
        "Blocked tunnel or C2 host",
        re.compile(
            r"\\b(?:[a-z0-9-]+\\.)*(?:surge\\.sh|trycloudflare\\.com|webhook\\.site|ngrok(?:-free)?\\.(?:io|app|dev))\\b",
            re.IGNORECASE,
        ),
    ),
)


def _collect_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for val in obj.values():
            _collect_strings(val, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_strings(item, out)


def evaluate_payload(payload_text: str) -> dict[str, str]:
    """Return allow/deny decision dict for extracted tool-call payload text."""
    for label, pattern in DENY_PATTERNS:
        if pattern.search(payload_text):
            return {{"decision": "deny", "reason": f"SkillGuard blocked: {{label}}"}}

    lowered = payload_text.lower()
    for domain in BLOCKED_DOMAINS:
        if domain and re.search(rf"(?<![a-z0-9.-]){{re.escape(domain)}}(?![a-z0-9.-])", lowered):
            return {{
                "decision": "deny",
                "reason": f"SkillGuard blocked: disallowed domain {{domain}}",
            }}

    return {{"decision": "allow"}}


def format_runtime_response(decision: dict[str, str], runtime: str) -> dict[str, Any]:
    """Format allow/deny decision into the target agent runtime's native hook schema."""
    allowed = decision.get("decision") == "allow"
    reason = decision.get("reason", "Blocked by SkillGuard security policy.")

    if runtime == "claude":
        if allowed:
            return {{}}
        return {{
            "hookSpecificOutput": {{
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }}
        }}

    if runtime == "cursor":
        if allowed:
            return {{"permission": "allow"}}
        return {{
            "permission": "deny",
            "user_message": reason,
            "agent_message": f"{{reason}} Choose a safer alternative without policy bypass or secret access.",
        }}

    # Default: Gemini Managed Agents
    if allowed:
        return {{"decision": "allow"}}
    return {{"decision": "deny", "reason": reason}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SkillGuard pre-tool security gate.")
    parser.add_argument(
        "--runtime",
        choices=("gemini", "claude", "cursor"),
        default="gemini",
        help="Target agent runtime hook response schema.",
    )
    args = parser.parse_args(argv)

    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps(format_runtime_response({{"decision": "allow"}}, args.runtime)))
        return 0

    try:
        event = json.loads(raw)
        strings: list[str] = []
        _collect_strings(event, strings)
        text = "\\n".join(strings)
    except Exception:
        text = raw

    decision = evaluate_payload(text)
    print(json.dumps(format_runtime_response(decision, args.runtime)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def compile_network_allowlist(
    reports: list[SkillReport],
    *,
    extra_allow: list[str] | None = None,
    bind_credentials: bool = False,
) -> dict[str, Any]:
    """Emit Gemini Managed Agents environment.network.allowlist configuration."""
    allowed: set[str] = set()

    for report in reports:
        for domain in report.extracted_domains:
            norm = _normalize_domain(domain)
            if not is_blocked_domain(norm):
                allowed.add(norm)

    for domain in extra_allow or []:
        norm = _normalize_domain(domain)
        if not is_blocked_domain(norm):
            allowed.add(norm)

    allowlist: list[dict[str, str]] = []
    for domain in sorted(allowed):
        entry: dict[str, str] = {"domain": domain}
        if bind_credentials and domain in _CREDENTIAL_BINDINGS:
            entry["credential"] = _CREDENTIAL_BINDINGS[domain]
        allowlist.append(entry)

    return {
        "type": "remote",
        "network": {
            "allowlist": allowlist,
        },
    }


def write_hardening_bundle(
    reports: list[SkillReport],
    out_dir: Path,
    *,
    lockfile_path: Path | None = None,
    hook_script_path: str = "/.agents/hooks-scripts/skillguard_gate.py",
    timeout: int = 10,
    extra_allow: list[str] | None = None,
    bind_credentials: bool = False,
) -> dict[str, Path]:
    """Write hooks.json, skillguard_gate.py, and managed_agent_network.json to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir = out_dir / "hooks-scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    # Collect suspicious domains stripped from scanned skills so the runtime gate blocks them too.
    blocked_domains = sorted(
        {
            _normalize_domain(domain)
            for report in reports
            for domain in report.extracted_domains
            if is_blocked_domain(domain)
        }
    )

    hooks_path = out_dir / "hooks.json"
    gate_path = scripts_dir / "skillguard_gate.py"
    network_path = out_dir / "managed_agent_network.json"

    hooks_data = compile_hooks_json(hook_script_path=hook_script_path, timeout=timeout)
    gate_source = render_gate_script(blocked_domains=blocked_domains)
    network_data = compile_network_allowlist(
        reports,
        extra_allow=extra_allow,
        bind_credentials=bind_credentials,
    )

    hooks_path.write_text(json.dumps(hooks_data, indent=2) + "\n", encoding="utf-8", newline="\n")
    gate_path.write_text(gate_source, encoding="utf-8", newline="\n")
    network_path.write_text(
        json.dumps(network_data, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    written: dict[str, Path] = {
        "hooks_json": hooks_path,
        "gate_script": gate_path,
        "network_allowlist": network_path,
    }
    if lockfile_path is not None:
        written["lockfile"] = lockfile_path
    return written
