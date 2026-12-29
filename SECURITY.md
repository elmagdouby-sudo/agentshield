# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |

## Reporting a Vulnerability or Firewall Bypass

AgentShield is a security tool—we welcome responsible reports of:
- Prompt-injection de-obfuscation bypasses (Unicode, encoding, homoglyphs, MCP metadata)
- SSRF, path traversal, shell, or SQL guard bypasses
- Secret/PII DLP evasion or ReDoS (regular-expression denial of service) inputs
- Issues in `MCPStdioProxy` or the local web console server

### How to Report
1. **For sensitive vulnerabilities (e.g., ReDoS, proxy bypass, or RCE):** Please open a private **GitHub Security Advisory** via the repository's **Security → Advisories → Report a vulnerability** page.
2. **For non-sensitive detection gaps or false positives:** You may open a regular GitHub Issue using the **New Attack Vector / Bypass** or **False Positive** issue template.

### What to Include
- Minimal reproduction snippet or CLI command
- Expected verdict (`BLOCK` / `REDACT` / `ALLOW`) vs. actual output
- Python version and OS

We aim to acknowledge security reports within **48 hours** and release verified fixes with regression tests promptly.
