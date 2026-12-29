# Changelog

All notable changes to **AgentShield** (`agentshield-zero`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

### Added
- **OpenAI Agents SDK integration** (`agentshield.integrations.openai_agents`): zero-dependency `create_openai_input_guardrail`, `create_openai_output_guardrail`, `guard_openai_tool`, and structured message extraction.
- **Bidirectional MCP Security Firewall & Stdio Proxy** (`agentshield.integrations.mcp` & `agentshield mcp-proxy`):
  - Audits `tools/list` definitions to strip poisoned MCP tools (`<IMPORTANT>` hijack directives, Unicode Tag & Variation Selector smuggling).
  - Blocks malicious `tools/call` invocations with spec-compliant JSON-RPC 2.0 error code `-32001`.
  - Redacts leaked credentials and neutralizes indirect prompt injections in `tools/call` responses.
- **Repository Scanner & SARIF 2.1.0 Output** (`agentshield scan-path`, `agentshield.scanner`, `agentshield.sarif`) plus a zero-install composite **GitHub Action** (`action.yml`) compatible with GitHub Code Scanning.
- **Unicode Variation Selector (Emoji Smuggling) & URL Percent-Encoding** de-obfuscation in Stage 1 (`normalizer.py`).
- **Expanded Secret DLP detectors** for Anthropic API keys, Slack tokens, Stripe live keys, HuggingFace tokens, PyPI/npm registry tokens, and database connection URIs with embedded passwords.
- **Hardened SSRF Defense** covering IPv6-mapped IPv4 (`[::ffff:169.254.169.254]`), decimal/hex/octal/short IPv4 encodings (`2852039166`, `0x7f000001`, `0177.0.0.1`, `127.1`), AWS IPv6 IMDS (`fd00:ec2::254`), Alibaba IMDS (`100.100.100.200`), DNS rebinding wildcard domains (`*.nip.io`, `*.sslip.io`), URL userinfo `@` host spoofing, and URL-encoded path traversal.
- **`async def` support** in `@AgentFirewall.protect_tool(...)` and JSON policy serialization (`FirewallPolicy.to_dict`, `from_dict`, `from_json_file`).
- **40-case Adversarial Benchmark** (28 attacks + 12 benign controls) achieving 100% F1 and 0% false-positive rate at sub-millisecond latency.
- Full cross-platform CI matrix (Linux/Windows/macOS × Python 3.10–3.13), PEP 561 `py.typed` marker, and automated PyPI Trusted Publishing workflow.

### Fixed
- Fixed a bug in `inspect_tool_invocation` where disabling `enable_deobfuscation` inadvertently skipped `enable_injection_guard`.
