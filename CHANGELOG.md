# Changelog

All notable changes to **AgentShield** (`agentshield-zero`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-30

Thanks to `@pixelnotestudio` on Dev.to for the detailed SSRF, DLP, BiDi logging, and worst-case benchmarking review!

### Added
- **Anti-DNS-Rebinding Pinned Fetch (`resolve_and_validate_url` & `safe_http_fetch`):** Resolves hostnames once via `socket.getaddrinfo()`, verifies every resolved address against all non-public/IMDS/CGNAT/`0.0.0.0/8`/IPv6-mapped ranges, connects directly to the pinned IP (preserving `Host` header and TLS SNI), and re-validates every HTTP redirect up to a 3-hop cap.
- **Hardened IP Parsing:** Added explicit `0.0.0.0/8` (RFC 1122) blocking, IPv6 zone-ID stripping (`[fe80::1%eth0]` / `[fe80::1%25eth0]`), and regression tests for mixed hex/dotted forms (`0x7f.0.0.1`) and hex IPv6-mapped loopback (`[::ffff:7f00:1]`).
- **Stricter Payment Card & IBAN False-Positive Reduction:** Added `card_iin_is_valid()` (Visa, Mastercard, Amex, Discover, Diners, JCB, UnionPay prefixes & lengths) alongside Luhn mod-10, plus `IBAN_COUNTRY_LENGTHS` (80+ official ISO 13616 per-country lengths) inside `iban_is_valid()`.
- **BiDi-Safe Terminal Logging (`sanitize_for_log`):** Strips Unicode Tags, Variation Selectors, zero-width characters, and BiDi Trojan Source overrides (`U+202A..U+202E`, `U+2066..U+2069`) before emitting CLI and `MCPStdioProxy` logs.
- **1 MB Worst-Case Stress Benchmark (`run_stress_benchmark` & `agentshield benchmark --stress`):** Benchmarks full pipeline throughput on a 1 MB payload densely packed with invisible Unicode Tags (~650 ms, linear-time, zero ReDoS), alongside expanding the adversarial benchmark to **46 cases** (32 attacks + 14 benign controls).

### Fixed
- Fixed a multi-run Unicode Tag word-gluing edge case discovered by the 1 MB stress test (non-contiguous tag runs now separate cleanly across boundaries) and replaced Python per-character normalization loops with C-backed `str.translate` and compiled regex fast paths (~2x faster normal prompt latency).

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
