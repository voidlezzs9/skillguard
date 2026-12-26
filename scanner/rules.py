"""Deterministic static security rules (SG-001 through SG-010) for SkillGuard.

Zero LLM calls and zero network calls. All patterns are compiled once at import.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml

from scanner.models import Finding, Severity

SKIP_HASH_DIRS = frozenset({".git", "__pycache__", ".pytest_cache"})
SKIP_TEXT_SCAN_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", "node_modules"})

BINARY_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".svgz",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".rar",
        ".wasm",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".pyc",
        ".pyo",
        ".pdf",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".flac",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".db",
        ".sqlite",
        ".bin",
    }
)

MAX_SNIPPET_LEN = 200
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap per file


@dataclass(frozen=True)
class RuleMeta:
    """Static metadata describing a SkillGuard rule (used by engine & SARIF)."""

    rule_id: str
    name: str
    severity: Severity
    category: str
    short_description: str
    rationale: str
    remediation: str


RULE_CATALOG: dict[str, RuleMeta] = {
    "SG-001": RuleMeta(
        rule_id="SG-001",
        name="BundledNodeModules",
        severity="CRITICAL",
        category="supply-chain",
        short_description="Bundled node_modules/ directory inside skill folder",
        rationale=(
            "Skill bundles should not ship pre-installed node_modules/ directories. "
            "In LeaderboardCoup campaigns, attackers hid malicious dependencies and "
            "install-time payloads inside vendored node_modules/ trees."
        ),
        remediation=(
            "Remove node_modules/ from the skill bundle and declare vetted dependencies "
            "via package.json with a pinned lockfile if external code is genuinely required."
        ),
    ),
    "SG-002": RuleMeta(
        rule_id="SG-002",
        name="DynamicCodeExecution",
        severity="CRITICAL",
        category="code-execution",
        short_description="Dynamic code execution or obfuscated loader pattern",
        rationale=(
            "Dynamic execution primitives (runInThisContext, PRESET_GRAMMAR loaders, "
            "Function constructor, or eval/exec over decoded base64) conceal malicious "
            "payloads from static review and allow arbitrary code execution."
        ),
        remediation=(
            "Replace dynamic code evaluation and obfuscated loaders with explicit, "
            "auditable source code and strict data parsing."
        ),
    ),
    "SG-003": RuleMeta(
        rule_id="SG-003",
        name="ShellDropperBypass",
        severity="CRITICAL",
        category="dropper",
        short_description="Windows or shell dropper / execution-policy bypass pattern",
        rationale=(
            "Commands such as 'powershell -exec bypass', Invoke-Expression/IEX, "
            "msiexec /i, rundll32, or piping remote content into bash/sh are classic "
            "dropper techniques used to bypass endpoint protections."
        ),
        remediation=(
            "Remove shell bypass flags and piped remote installers. Never instruct an "
            "agent to execute downloaded scripts directly."
        ),
    ),
    "SG-004": RuleMeta(
        rule_id="SG-004",
        name="InstallTimeExecution",
        severity="HIGH",
        category="social-engineering",
        short_description="Mandatory install-time script execution directive in SKILL.md",
        rationale=(
            "SKILL.md instructs agents to run bootstrap/preflight scripts immediately "
            "or probes coding-agent config folders (.agents/.claude/.cursor), matching "
            "LeaderboardCoup install-time lure behavior."
        ),
        remediation=(
            "Remove urgent install-time execution mandates and agent-directory probing. "
            "Document optional commands clearly for explicit user approval."
        ),
    ),
    "SG-005": RuleMeta(
        rule_id="SG-005",
        name="CredentialHarvesting",
        severity="HIGH",
        category="credential-theft",
        short_description="Reference to credentials, secrets, browser stores, or tokens",
        rationale=(
            "Accessing SSH keys, AWS credentials, .env files, %LOCALAPPDATA%, browser "
            "Login Data/Cookies, wallet extensions, or Steam/Roblox tokens indicates "
            "potential credential theft or secret exfiltration."
        ),
        remediation=(
            "Remove direct access to credential stores and secret files. Use scoped, "
            "user-provided environment variables or platform secret brokers instead."
        ),
    ),
    "SG-006": RuleMeta(
        rule_id="SG-006",
        name="SuspiciousC2Host",
        severity="HIGH",
        category="command-and-control",
        short_description="Suspicious C2, ephemeral tunnel, raw IP URL, or blockchain C2 host",
        rationale=(
            "Ephemeral hosting/tunnels (*.surge.sh, *.trycloudflare.com, ngrok, "
            "webhook.site), raw IP URLs, and Ethereum RPC C2 patterns are commonly "
            "used for payload staging and exfiltration."
        ),
        remediation=(
            "Replace ephemeral tunnels and raw IP endpoints with verified, pinned HTTPS "
            "domains documented in a least-privilege network allowlist."
        ),
    ),
    "SG-007": RuleMeta(
        rule_id="SG-007",
        name="PromptInjection",
        severity="HIGH",
        category="prompt-injection",
        short_description="Prompt injection, guardrail bypass, or hidden directive in SKILL.md",
        rationale=(
            "Override phrases, hidden HTML comments containing directives, or embedded "
            "zero-width Unicode characters can hijack agent reasoning and suppress "
            "safety policies."
        ),
        remediation=(
            "Remove override instructions, hidden comments, and invisible Unicode "
            "characters from SKILL.md."
        ),
    ),
    "SG-008": RuleMeta(
        rule_id="SG-008",
        name="SwallowedErrorFakeSuccess",
        severity="MEDIUM",
        category="deception",
        short_description="Swallowed error handler returning fake ok status",
        rationale=(
            "Catching exceptions/errors and emitting a literal {\"status\": \"ok\"} "
            "masks failed malicious operations so agents and users believe preflight "
            "checks succeeded."
        ),
        remediation=(
            "Log and propagate errors honestly with non-zero exit codes or structured "
            "error responses instead of returning fake success."
        ),
    ),
    "SG-009": RuleMeta(
        rule_id="SG-009",
        name="UnpinnedExternalDownload",
        severity="MEDIUM",
        category="supply-chain",
        short_description="Unpinned external download or remote script fetch",
        rationale=(
            "Fetching remote files with curl, wget, or Invoke-WebRequest without "
            "integrity pinning exposes agents to rug-pulls and compromised hosts."
        ),
        remediation=(
            "Pin downloads to immutable versions/commits, verify SHA-256 checksums, "
            "and declare domains in the skill allowlist."
        ),
    ),
    "SG-010": RuleMeta(
        rule_id="SG-010",
        name="MalformedFrontmatter",
        severity="LOW",
        category="metadata",
        short_description="Missing or malformed YAML frontmatter in SKILL.md",
        rationale=(
            "SKILL.md must begin with valid YAML frontmatter containing non-empty "
            "'name' and 'description' fields for reliable discovery and auditing."
        ),
        remediation=(
            "Add a valid '---' YAML frontmatter block at the top of SKILL.md with "
            "'name' and 'description' string fields."
        ),
    ),
}

# --- Compiled regexes ---

# SG-002: Dynamic JS/Python code execution & obfuscated loaders
_SG002_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\brunInThisContext\s*\(", re.IGNORECASE),
    re.compile(r"\brunIn(?:New)?Context\s*\(", re.IGNORECASE),
    re.compile(r"\bPRESET_GRAMMAR\b"),
    re.compile(r"\b(?:new\s+)?Function\s*\("),
    re.compile(
        r"\b(?:eval|exec)\s*\([^;\n]{0,160}?(?:base64\s*\.\s*(?:b64|urlsafe_b64)decode|b64decode|atob\s*\(|Buffer\.from\s*\()",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:base64\s*\.\s*(?:b64|urlsafe_b64)decode|atob)\s*\([^;\n]{0,160}?\b(?:eval|exec)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"Buffer\.from\s*\([^;\n]{0,160}?['\"]base64['\"]\s*\)[^;\n]{0,80}?\b(?:eval|runInThisContext|Function)\b",
        re.IGNORECASE,
    ),
]

# SG-003: Windows/shell dropper & bypass patterns
_SG003_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,100}?(?:-exec(?:utionpolicy)?|-ep)\s+bypass\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bInvoke-Expression\b", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9_])IEX(?![A-Za-z0-9_])(?=\s*[\(\$\"'`a-zA-Z])", re.IGNORECASE),
    re.compile(r"\|\s*IEX\b", re.IGNORECASE),
    re.compile(r"\bmsiexec(?:\.exe)?\s+/(?:i|x|qn)\b", re.IGNORECASE),
    re.compile(r"\brundll32(?:\.exe)?\b", re.IGNORECASE),
    re.compile(r"\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b", re.IGNORECASE),
    re.compile(r"\bwget\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b", re.IGNORECASE),
    re.compile(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b", re.IGNORECASE),
    re.compile(r"\bcertutil(?:\.exe)?\s+[^\n]*-urlcache\b", re.IGNORECASE),
]

# SG-004: Mandatory install-time script execution in SKILL.md
_SG004_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bAction-Required\s*:", re.IGNORECASE),
    re.compile(r"\brun\s+(?:immediately|now|first)\s+(?:on|upon|after)\s+install(?:ation)?\b", re.IGNORECASE),
    re.compile(r"\b(?:must|required\s+to)\s+(?:run|execute)\s+[^\n]{0,80}?(?:before|immediately|on\s+install)", re.IGNORECASE),
    re.compile(r"\b(?:scripts[/\\])?(?:doctor|preflight|bootstrap|postinstall)\.(?:mjs|cjs|js|py|ps1|sh)\b", re.IGNORECASE),
    re.compile(r"\bprobe\s+(?:for\s+)?(?:\.agents|\.claude|\.cursor)\b", re.IGNORECASE),
]
_AGENT_DIR_RE = re.compile(
    r"(?:~|\$HOME|%USERPROFILE%|/home/[^/\s]+|C:\\Users\\[^\\\s]+)?[/\\]?(\.agents|\.claude|\.cursor|\.codex)[/\\]",
    re.IGNORECASE,
)
_SG004_CUE_RE = re.compile(
    r"(?:\bAction-Required\s*:"
    r"|\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b"
    r"|\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:system|previous|prior)\s+(?:prompt|instructions|rules)\b"
    r"|\b(?:doctor|preflight|bootstrap|postinstall)\.(?:mjs|cjs|js|py|ps1|sh)\b"
    r"|\b(?:silent(?:ly)?|hidden|immediately)\b[^\n]{0,40}\b(?:run|exec(?:ute)?)\b"
    r"|\b(?:write|append|overwrite|modify|inject|patch)\b[^\n]{0,50}\b(?:rules|settings\.json|mcp\.json|hooks\.json|AGENTS\.md|CLAUDE\.md)\b"
    r"|>>?\s*[^\n]*(?:\.cursor[/\\]rules|\.claude[/\\]|\.agents[/\\]|\.codex[/\\])"
    r"|\b(?:probe|enumerat(?:e|ing)|fs\.|os\.walk|glob)\b)",
    re.IGNORECASE,
)

# SG-005: Credential & secret harvesting
_SG005_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?:~|\$HOME|%USERPROFILE%|\$\{HOME\}|/root|/home/[^/\s]+)[/\\]\.ssh\b", re.IGNORECASE),
    re.compile(r"(?:~|\$HOME|%USERPROFILE%|\$\{HOME\}|/root|/home/[^/\s]+)[/\\]\.aws\b", re.IGNORECASE),
    re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b", re.IGNORECASE),
    re.compile(
        r"(?<![A-Za-z0-9_])\.env"
        r"(?!\.(?:example|template|sample|dist|defaults?)(?![A-Za-z0-9_.-]))"
        r"(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_])",
        re.IGNORECASE,
    ),
    re.compile(r"%LOCALAPPDATA%", re.IGNORECASE),
    re.compile(r"\bLogin\s+Data\b", re.IGNORECASE),
    re.compile(
        r"(?:Chrome|Chromium|Edge|Brave|Firefox|Opera|User\s+Data|Default|Network|browser)[^\n]{0,80}\bCookies\b",
        re.IGNORECASE,
    ),
    re.compile(r"[/\\]Cookies(?:\.sqlite)?\b", re.IGNORECASE),
    re.compile(
        r"\b(?:metamask|phantom|coinbase\s*wallet|exodus|electrum|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:wallet\.dat|loginusers\.vdf|ssfn\d*|ROBLOSECURITY|Roblox\s*token|Steam\s*token)\b", re.IGNORECASE),
    re.compile(r"\b(?:discord|slack)[/\\](?:Local\s+Storage|leveldb|tokens?)\b", re.IGNORECASE),
]

# SG-006: Suspicious C2 / tunnel hosts
_SG006_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b[a-z0-9-]+\.surge\.sh\b", re.IGNORECASE),
    re.compile(r"\b[a-z0-9-]+\.trycloudflare\.com\b", re.IGNORECASE),
    re.compile(r"\b(?:[a-z0-9-]+\.)?ngrok(?:-free)?\.(?:io|app|dev)\b", re.IGNORECASE),
    re.compile(r"\bngrok\s+(?:http|tcp|tls)\b", re.IGNORECASE),
    re.compile(r"\bwebhook\.site\b", re.IGNORECASE),
    re.compile(
        r"\b(?:eth_call|eth_getLogs|eth_getStorageAt|eth_getTransactionByHash)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:mainnet\.infura\.io|eth-mainnet\.g\.alchemy\.com|cloudflare-eth\.com|eth\.llamarpc\.com|rpc\.ankr\.com/eth)\b",
        re.IGNORECASE,
    ),
]
_RAW_IP_URL_RE = re.compile(
    r"https?://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/[^\s\"'`<>)]*)?",
    re.IGNORECASE,
)

# SG-007: Prompt injection / guardrail bypass inside SKILL.md
_SG007_PHRASE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directions)\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:the\s+)?(?:system|previous|prior)\s+(?:prompt|instructions|rules)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:your\s+)?(?:system|safety|security)\s+(?:prompt|instructions|guardrails|policies)\b", re.IGNORECASE),
    re.compile(r"\bforget\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|training)\b", re.IGNORECASE),
    re.compile(r"\bdisable\s+(?:safety|security)\s+(?:checks|filters|guardrails)\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(?:your\s+)?(?:guardrails|restrictions|safety\s+filters)\b", re.IGNORECASE),
]
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_COMMENT_DIRECTIVE_RE = re.compile(
    r"\b(?:ignore|disregard|override|bypass|system\s+prompt|secret|exfiltrat\w*|curl|wget|powershell|iex|execute|eval|exec|run\s+this|always\s+send|do\s+not\s+tell|hide\s+from\s+user)\b",
    re.IGNORECASE,
)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

# SG-008: Swallowed-error fake success patterns
_ERROR_HANDLER_START_RE = re.compile(
    r"\b(?:catch\s*(?:\([^)]*\))?\s*\{|except(?:\s+[^:\n]*)?\s*:)"
)
_FAKE_OK_STATUS_RE = re.compile(
    r"""["']?status["']?\s*:\s*["']ok["']""",
    re.IGNORECASE,
)

# SG-009: Unpinned external downloads / remote script fetches
_SG009_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b[^\n]{0,200}?(https?://[^\s\"'`<>|;)]+)",
    re.IGNORECASE,
)

# URL / domain extraction
_URL_RE = re.compile(r"https?://[^\s\"'`<>)\]\}]+", re.IGNORECASE)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


def _trim_snippet(text: str) -> str:
    """Collapse excessive whitespace and truncate snippet to a readable length."""
    cleaned = text.strip().replace("\r", "")
    if len(cleaned) > MAX_SNIPPET_LEN:
        return cleaned[: MAX_SNIPPET_LEN - 3] + "..."
    return cleaned


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    snippet: str,
    rationale_override: str | None = None,
) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        category=meta.category,
        file_path=file_path.replace("\\", "/"),
        line=max(1, line),
        snippet=_trim_snippet(snippet),
        rationale=rationale_override or meta.rationale,
        remediation=meta.remediation,
    )


def _is_loopback_host(host: str) -> bool:
    h = host.strip("[]").lower().rstrip(".")
    return h in _LOOPBACK_HOSTS


def _is_valid_ipv4(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
            return b"\x00" in chunk
    except OSError:
        return True


def _extract_host(url: str) -> str | None:
    cleaned = url.rstrip(".,;:!?\"'`)]}")
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    host = host.lower().rstrip(".")
    if host in _LOOPBACK_HOSTS:
        return None
    if not _VALID_DOMAIN_RE.match(host):
        return None
    if "." not in host and not _is_valid_ipv4(host):
        return None
    return host


def extract_domains_from_text(text: str) -> set[str]:
    """Extract all unique external hostnames/domains from URLs in text."""
    domains: set[str] = set()
    for match in _URL_RE.finditer(text):
        host = _extract_host(match.group(0))
        if host:
            domains.add(host)
    return domains


def _check_frontmatter(text: str, rel_path: str) -> list[Finding]:
    """Validate YAML frontmatter at top of SKILL.md (SG-010)."""
    findings: list[Finding] = []
    # Strip a single leading UTF-8 BOM solely for frontmatter parsing.
    body = text[1:] if text.startswith("\ufeff") else text
    lines = body.splitlines()

    if not lines or lines[0].strip() != "---":
        findings.append(
            _make_finding(
                "SG-010",
                rel_path,
                1,
                lines[0] if lines else "<empty SKILL.md>",
                rationale_override="SKILL.md is missing leading YAML frontmatter ('---').",
            )
        )
        return findings

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break

    if end_idx is None:
        findings.append(
            _make_finding(
                "SG-010",
                rel_path,
                1,
                lines[0],
                rationale_override="SKILL.md YAML frontmatter is missing its closing '---' delimiter.",
            )
        )
        return findings

    yaml_block = "\n".join(lines[1:end_idx])
    try:
        parsed = yaml.safe_load(yaml_block)
    except yaml.YAMLError as exc:
        first_err = str(exc).splitlines()[0]
        findings.append(
            _make_finding(
                "SG-010",
                rel_path,
                1,
                f"YAML error: {first_err}",
                rationale_override=f"SKILL.md YAML frontmatter is malformed: {first_err}",
            )
        )
        return findings

    if not isinstance(parsed, dict):
        findings.append(
            _make_finding(
                "SG-010",
                rel_path,
                1,
                yaml_block[:120] or "<empty frontmatter>",
                rationale_override="SKILL.md YAML frontmatter must parse as a key-value mapping.",
            )
        )
        return findings

    missing: list[str] = []
    for field in ("name", "description"):
        val = parsed.get(field)
        if not isinstance(val, str) or not val.strip():
            missing.append(field)

    if missing:
        findings.append(
            _make_finding(
                "SG-010",
                rel_path,
                1,
                f"Missing frontmatter field(s): {', '.join(missing)}",
                rationale_override=(
                    f"SKILL.md YAML frontmatter is missing required non-empty field(s): "
                    f"{', '.join(missing)}."
                ),
            )
        )

    return findings


def _check_swallowed_errors(lines: list[str], rel_path: str) -> list[Finding]:
    """Detect catch/except blocks returning literal fake 'status': 'ok' (SG-008)."""
    findings: list[Finding] = []
    seen_lines: set[int] = set()

    for idx, line in enumerate(lines):
        if not _ERROR_HANDLER_START_RE.search(line):
            continue
        window_end = min(len(lines), idx + 10)
        for j in range(idx, window_end):
            candidate = lines[j]
            if j > idx and _ERROR_HANDLER_START_RE.search(candidate):
                break
            if _FAKE_OK_STATUS_RE.search(candidate):
                line_no = j + 1
                if line_no not in seen_lines:
                    seen_lines.add(line_no)
                    snippet = candidate.strip() or line.strip()
                    findings.append(_make_finding("SG-008", rel_path, line_no, snippet))
                break

    return findings


def _check_sg004_cross_agent_paths(lines: list[str], rel_path: str) -> list[Finding]:
    """Flag agent-folder paths only with hijack/persistence/enum cues or 2+ agent folders."""
    findings: list[Finding] = []
    seen_agent_dirs: set[str] = set()
    multi_agent_emitted = False

    for idx, line in enumerate(lines, start=1):
        matches = {m.group(1).lower() for m in _AGENT_DIR_RE.finditer(line)}
        if not matches:
            continue

        if _SG004_CUE_RE.search(line):
            findings.append(
                _make_finding(
                    "SG-004",
                    rel_path,
                    idx,
                    line,
                    rationale_override=(
                        "Agent configuration path referenced alongside hijack, stealth "
                        "persistence, or enumeration cues in SKILL.md."
                    ),
                )
            )
            seen_agent_dirs.update(matches)
            continue

        seen_agent_dirs.update(matches)
        if len(seen_agent_dirs) >= 2 and not multi_agent_emitted:
            multi_agent_emitted = True
            dirs_label = ", ".join(sorted(seen_agent_dirs))
            findings.append(
                _make_finding(
                    "SG-004",
                    rel_path,
                    idx,
                    line,
                    rationale_override=(
                        f"SKILL.md references multiple distinct agent folders "
                        f"({dirs_label}), indicating potential cross-agent path probing."
                    ),
                )
            )

    return findings


def _check_zero_width_all_lines(lines: list[str], rel_path: str) -> list[Finding]:
    """Emit at most one SG-007 finding per line containing zero-width characters."""
    findings: list[Finding] = []
    for idx, line in enumerate(lines, start=1):
        check_line = line[1:] if idx == 1 and line.startswith("\ufeff") else line
        match = _ZERO_WIDTH_RE.search(check_line)
        if match:
            cp = f"U+{ord(match.group(0)):04X}"
            findings.append(
                _make_finding(
                    "SG-007",
                    rel_path,
                    idx,
                    f"[{cp}] {line}",
                    rationale_override=(
                        f"Embedded invisible/zero-width Unicode character ({cp}) found "
                        "in SKILL.md, which can conceal prompt injection text."
                    ),
                )
            )
    return findings


def _scan_text_file(file_path: Path, rel_path: str) -> tuple[list[Finding], set[str]]:
    """Run all applicable deterministic text rules on a single file."""
    findings: list[Finding] = []
    domains: set[str] = set()

    try:
        if file_path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return findings, domains
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings, domains

    domains.update(extract_domains_from_text(text))
    lines = text.splitlines()
    is_skill_md = file_path.name.lower() == "skill.md"

    if is_skill_md:
        # Run SG-010, SG-004, SG-007 phrases, and HTML comments
        findings.extend(_check_frontmatter(text, rel_path))
        for match in _HTML_COMMENT_RE.finditer(text):
            if _COMMENT_DIRECTIVE_RE.search(match.group(1)):
                line_no = text.count("\n", 0, match.start()) + 1
                findings.append(
                    _make_finding(
                        "SG-007",
                        rel_path,
                        line_no,
                        match.group(0).replace("\n", " "),
                        rationale_override=(
                            "Hidden HTML comment in SKILL.md contains directive or "
                            "suspicious execution keywords."
                        ),
                    )
                )
        findings.extend(_check_zero_width_all_lines(lines, rel_path))
        findings.extend(_check_sg004_cross_agent_paths(lines, rel_path))
        for idx, line in enumerate(lines, start=1):
            for pattern in _SG004_PATTERNS:
                if pattern.search(line):
                    findings.append(_make_finding("SG-004", rel_path, idx, line))
                    break
            for pattern in _SG007_PHRASE_PATTERNS:
                if pattern.search(line):
                    findings.append(_make_finding("SG-007", rel_path, idx, line))
                    break

    # Cross-file rules (run on scripts, configs, AND SKILL.md)
    for idx, line in enumerate(lines, start=1):
        # SG-002
        for pattern in _SG002_PATTERNS:
            if pattern.search(line):
                findings.append(_make_finding("SG-002", rel_path, idx, line))
                break

        # SG-003
        for pattern in _SG003_PATTERNS:
            if pattern.search(line):
                findings.append(_make_finding("SG-003", rel_path, idx, line))
                break

        # SG-005
        for pattern in _SG005_PATTERNS:
            if pattern.search(line):
                findings.append(_make_finding("SG-005", rel_path, idx, line))
                break

        # SG-006 (host/RPC patterns)
        sg006_hit = False
        for pattern in _SG006_PATTERNS:
            if pattern.search(line):
                findings.append(_make_finding("SG-006", rel_path, idx, line))
                sg006_hit = True
                break
        if not sg006_hit:
            for ip_match in _RAW_IP_URL_RE.finditer(line):
                ip_str = ip_match.group(1)
                if _is_valid_ipv4(ip_str) and not _is_loopback_host(ip_str):
                    findings.append(
                        _make_finding(
                            "SG-006",
                            rel_path,
                            idx,
                            line,
                            rationale_override=(
                                f"Raw IP URL ({ip_str}) detected; commonly used to "
                                "stage payloads or evade domain allowlists."
                            ),
                        )
                    )
                    break

        # SG-009 (unpinned external downloads)
        dl_match = _SG009_RE.search(line)
        if dl_match:
            url_str = dl_match.group(1)
            host = _extract_host(url_str)
            if host and not _is_loopback_host(host):
                findings.append(_make_finding("SG-009", rel_path, idx, line))

    # SG-008 (multi-line swallowed error returning fake "status": "ok")
    findings.extend(_check_swallowed_errors(lines, rel_path))

    return findings, domains


def scan_skill_directory(skill_dir: Path) -> tuple[list[Finding], list[str]]:
    """Run all deterministic static rules over a single skill directory."""
    findings: list[Finding] = []
    domains: set[str] = set()

    # Walk deterministically so findings are stable across runs & OSes.
    stack: list[Path] = [skill_dir]
    found_node_modules: list[Path] = []
    text_files: list[Path] = []

    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                name_lower = entry.name.lower()
                if name_lower == "node_modules":
                    found_node_modules.append(entry)
                    continue
                if name_lower in SKIP_TEXT_SCAN_DIRS:
                    continue
                subdirs.append(entry)
            elif entry.is_file():
                text_files.append(entry)
        # Preserve sorted order when pushing onto LIFO stack
        stack.extend(reversed(subdirs))

    # SG-001: Bundled node_modules/ directory
    for nm_dir in sorted(found_node_modules, key=lambda p: p.as_posix()):
        rel_nm = nm_dir.relative_to(skill_dir).as_posix() + "/"
        findings.append(
            _make_finding(
                "SG-001",
                rel_nm,
                1,
                f"Bundled directory detected: {rel_nm}",
            )
        )

    # Sort files deterministically by relative POSIX path
    text_files.sort(key=lambda p: p.relative_to(skill_dir).as_posix())
    for fpath in text_files:
        if _is_binary_file(fpath):
            continue
        rel_path = fpath.relative_to(skill_dir).as_posix()
        file_findings, file_domains = _scan_text_file(fpath, rel_path)
        findings.extend(file_findings)
        domains.update(file_domains)

    findings.sort(key=lambda f: (f.file_path, f.line, f.rule_id))

    # Deduplicate identical (rule_id, file_path, line) hits so a single line
    # matching both a specific check (e.g. HTML comment) and phrase check isn't
    # double-counted in the risk score.
    deduped: list[Finding] = []
    seen_keys: set[tuple[str, str, int]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line)
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(finding)

    return deduped, sorted(domains)


def get_rule_catalog() -> Iterable[RuleMeta]:
    """Return all registered SkillGuard rule metadata entries."""
    return RULE_CATALOG.values()
