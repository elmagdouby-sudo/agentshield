"""SARIF 2.1.0 report generator for GitHub Code Scanning & CI/CD integration."""

from __future__ import annotations

from typing import Any

from .models import Severity
from .scanner import FileScanResult

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _severity_to_security_score(severity: Severity) -> str:
    mapping = {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.2",
        Severity.LOW: "2.5",
        Severity.INFO: "1.0",
    }
    return mapping[severity]


def to_sarif(
    scan_results: list[FileScanResult],
    *,
    tool_version: str = "1.1.0",
    info_uri: str = "https://github.com/elmagdouby-sudo/agentshield",
) -> dict[str, Any]:
    """Convert FileScanResult list into a GitHub-compatible SARIF 2.1.0 payload."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for file_res in scan_results:
        uri = file_res.path.replace("\\", "/")
        for lf in file_res.findings:
            f = lf.finding
            if f.rule_id not in rules_by_id:
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title.replace(" ", ""),
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.detail},
                    "defaultConfiguration": {
                        "level": _severity_to_sarif_level(f.severity),
                    },
                    "properties": {
                        "tags": ["security", "ai-agent", f.owasp_id, f.category],
                        "security-severity": _severity_to_security_score(f.severity),
                    },
                }

            sarif_results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _severity_to_sarif_level(f.severity),
                    "message": {
                        "text": f"[{f.owasp_id}] {f.title}: {f.detail}"
                        + (f" (match: {f.matched_text})" if f.matched_text else "")
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {
                                    "startLine": lf.line,
                                    "startColumn": lf.column,
                                },
                            }
                        }
                    ],
                    "properties": {
                        "owasp": f.owasp_id,
                        "category": f.category,
                        "severity": f.severity.value,
                    },
                }
            )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentShield",
                        "version": tool_version,
                        "informationUri": info_uri,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
