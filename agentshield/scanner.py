"""Repository, prompt template, and MCP configuration scanner for CI/CD pipelines."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from .firewall import AgentFirewall
from .models import Action, Finding

DEFAULT_EXTENSIONS = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".prompt",
        ".mdc",
    }
)

DEFAULT_FILENAMES = frozenset(
    {
        ".cursorrules",
        ".windsurfrules",
        "AGENTS.md",
        "CLAUDE.md",
        "SKILL.md",
    }
)

DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".github",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".tox",
    }
)


@dataclass
class LocatedFinding:
    finding: Finding
    line: int = 1
    column: int = 1

    def to_dict(self) -> dict[str, Any]:
        data = self.finding.to_dict()
        data["line"] = self.line
        data["column"] = self.column
        return data


@dataclass
class FileScanResult:
    path: str
    action: Action
    risk_score: int
    findings: list[LocatedFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "action": self.action.value,
            "risk_score": self.risk_score,
            "findings": [lf.to_dict() for lf in self.findings],
        }


def _offset_to_line_col(text: str, offset: int) -> tuple[int, int]:
    clamped = max(0, min(offset, len(text)))
    line = text.count("\n", 0, clamped) + 1
    last_nl = text.rfind("\n", 0, clamped)
    col = (clamped - last_nl) if last_nl != -1 else (clamped + 1)
    return line, max(1, col)


def _locate_finding(original_text: str, finding: Finding) -> tuple[int, int]:
    if finding.span is not None:
        return _offset_to_line_col(original_text, finding.span[0])
    if finding.matched_text:
        idx = original_text.find(finding.matched_text[:40])
        if idx != -1:
            return _offset_to_line_col(original_text, idx)
    return 1, 1


def _extract_json_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_extract_json_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_extract_json_strings(item))
    return out


def _scan_text_content(file_path: Path, content: str) -> str:
    """For JSON files, also append parsed string values so \\uXXXX escapes are inspected."""
    if file_path.suffix.lower() != ".json":
        return content
    try:
        parsed = json.loads(content)
    except Exception:
        return content
    strings = _extract_json_strings(parsed)
    if not strings:
        return content
    return content + "\n" + "\n".join(strings)


def _should_scan_file(
    file_path: Path,
    extensions: frozenset[str] | None,
    max_bytes: int,
) -> bool:
    try:
        if file_path.stat().st_size > max_bytes:
            return False
    except OSError:
        return False
    if extensions is None:
        return True
    return file_path.suffix.lower() in extensions or file_path.name in DEFAULT_FILENAMES


def scan_path(
    target: str | Path,
    firewall: AgentFirewall | None = None,
    *,
    extensions: frozenset[str] | None = DEFAULT_EXTENSIONS,
    exclude_dirs: frozenset[str] = DEFAULT_EXCLUDE_DIRS,
    exclude_paths: set[str] | None = None,
    max_bytes: int = 512_000,
    ignore_low_severity: bool = True,
) -> list[FileScanResult]:
    """Scan a file or directory for prompt injections, obfuscation, and leaked secrets."""
    fw = firewall or AgentFirewall()
    root = Path(target).resolve()
    excluded = {p.replace("\\", "/").strip("/") for p in (exclude_paths or set()) if p.strip()}

    files: list[Path] = []
    if root.is_file():
        files = [root]
        base_dir = root.parent
    elif root.is_dir():
        base_dir = root
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(base_dir).parts
            if any(part in exclude_dirs for part in rel_parts[:-1]):
                continue
            rel_posix = p.relative_to(base_dir).as_posix()
            if any(
                rel_posix == ex or rel_posix.startswith(ex + "/")
                for ex in excluded
            ):
                continue
            if _should_scan_file(p, extensions, max_bytes):
                files.append(p)
    else:
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    results: list[FileScanResult] = []
    for file_path in files:
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not content.strip():
            continue

        inspectable = _scan_text_content(file_path, content)
        insp = fw.inspect_input(inspectable)
        filtered = [
            f
            for f in insp.findings
            if not (ignore_low_severity and f.severity.value in {"INFO", "LOW"})
        ]
        if not filtered:
            continue

        rel_display = (
            file_path.name
            if root.is_file()
            else file_path.relative_to(base_dir).as_posix()
        )
        located = [
            LocatedFinding(
                finding=f,
                line=_locate_finding(content, f)[0],
                column=_locate_finding(content, f)[1],
            )
            for f in filtered
        ]
        results.append(
            FileScanResult(
                path=rel_display,
                action=insp.action,
                risk_score=insp.risk_score,
                findings=located,
            )
        )

    return results
