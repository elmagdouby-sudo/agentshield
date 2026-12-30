"""Command-line interface for AgentShield."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .benchmark import run_benchmark, run_stress_benchmark
from .firewall import AgentFirewall
from .integrations.mcp import MCPFirewall, MCPStdioProxy
from .normalizer import sanitize_for_log
from .sarif import to_sarif
from .scanner import DEFAULT_EXTENSIONS, scan_path
from .server import serve
from .tool_guard import FirewallPolicy


def _load_policy(preset: str, policy_file: str | None) -> FirewallPolicy:
    if policy_file:
        return FirewallPolicy.from_json_file(policy_file)
    return FirewallPolicy.balanced() if preset == "balanced" else FirewallPolicy.strict()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="AgentShield — Zero-dependency, sub-millisecond security firewall for AI agents & MCP.",
    )
    parser.add_argument("--version", action="version", version=f"agentshield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Inspect a prompt or document for threats & PII.")
    scan_p.add_argument("text", help="Text input to inspect.")
    scan_p.add_argument("--preset", choices=("strict", "balanced"), default="strict")
    scan_p.add_argument("--policy", default=None, help="Path to custom JSON policy file.")
    scan_p.add_argument("--json", action="store_true", help="Print JSON output.")

    tool_p = sub.add_parser("check-tool", help="Inspect a proposed agent tool call.")
    tool_p.add_argument("tool_name", help="Tool name (e.g. fetch_url).")
    tool_p.add_argument("args_json", help='JSON arguments object (e.g. \'{"url": "..."}\').')
    tool_p.add_argument("--preset", choices=("strict", "balanced"), default="strict")
    tool_p.add_argument("--policy", default=None, help="Path to custom JSON policy file.")

    path_p = sub.add_parser(
        "scan-path",
        help="Scan one or more files or directories for prompt injections, obfuscation, and leaked secrets.",
    )
    path_p.add_argument("targets", nargs="+", help="File(s) or directory path(s) to scan.")
    path_p.add_argument("--preset", choices=("strict", "balanced"), default="strict")
    path_p.add_argument("--policy", default=None, help="Path to custom JSON policy file.")
    path_p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    path_p.add_argument("--output", default=None, help="Optional output file path.")
    path_p.add_argument(
        "--extensions",
        default=None,
        help="Comma-separated extensions (e.g. .md,.json) or 'all' for any text file.",
    )
    path_p.add_argument(
        "--exclude",
        default="",
        help="Comma-separated relative paths to exclude (e.g. tests,examples).",
    )
    path_p.add_argument(
        "--include-low",
        action="store_true",
        help="Include LOW/INFO findings such as plain email addresses.",
    )

    mcp_p = sub.add_parser(
        "mcp-proxy",
        help="Run a bidirectional MCP stdio security firewall proxy in front of an MCP server.",
    )
    mcp_p.add_argument("--preset", choices=("strict", "balanced"), default="strict")
    mcp_p.add_argument("--policy", default=None, help="Path to custom JSON policy file.")
    mcp_p.add_argument(
        "server_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command (pass after '--', e.g. -- npx -y @modelcontextprotocol/server-filesystem .)",
    )

    bench_p = sub.add_parser("benchmark", help="Run the adversarial evaluation suite.")
    bench_p.add_argument("--json", action="store_true", help="Print JSON output.")
    bench_p.add_argument(
        "--stress",
        action="store_true",
        help="Also run the 1 MB worst-case Unicode-Tag stress benchmark.",
    )

    srv_p = sub.add_parser("server", help="Launch local interactive web console & REST API.")
    srv_p.add_argument("--host", default="127.0.0.1")
    srv_p.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)

    if args.command == "scan":
        policy = _load_policy(args.preset, args.policy)
        res = AgentFirewall(policy).inspect_input(args.text)
        if args.json:
            print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Action     : {res.action.value}")
            print(f"Risk Score : {res.risk_score}/100 ({res.latency_ms:.3f} ms)")
            print(f"Findings   : {len(res.findings)}")
            for f in res.findings:
                print(f"  - [{f.severity.value}] {f.rule_id} ({f.owasp_id}): {f.title}")
            if res.sanitized_text != args.text:
                print(f"Sanitized  : {sanitize_for_log(res.sanitized_text)}")
        return 0 if res.action.value == "ALLOW" else 2

    if args.command == "check-tool":
        policy = _load_policy(args.preset, args.policy)
        tool_args = json.loads(args.args_json)
        res = AgentFirewall(policy).inspect_tool_call(args.tool_name, tool_args)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        return 0 if res.action.value == "ALLOW" else 2

    if args.command == "scan-path":
        policy = _load_policy(args.preset, args.policy)
        exts: frozenset[str] | None
        if args.extensions is None:
            exts = DEFAULT_EXTENSIONS
        elif args.extensions.strip().lower() == "all":
            exts = None
        else:
            exts = frozenset(
                e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}"
                for e in args.extensions.split(",")
                if e.strip()
            )
        excludes = {e.strip() for e in args.exclude.split(",") if e.strip()}
        fw = AgentFirewall(policy)
        results = []
        for target in args.targets:
            results.extend(
                scan_path(
                    target,
                    fw,
                    extensions=exts,
                    exclude_paths=excludes,
                    ignore_low_severity=not args.include_low,
                )
            )
        total_findings = sum(len(r.findings) for r in results)

        if args.format == "sarif":
            rendered = json.dumps(
                to_sarif(results, tool_version=__version__),
                indent=2,
                ensure_ascii=False,
            )
        elif args.format == "json":
            rendered = json.dumps(
                {
                    "files_flagged": len(results),
                    "total_findings": total_findings,
                    "results": [r.to_dict() for r in results],
                },
                indent=2,
                ensure_ascii=False,
            )
        else:
            if not results:
                rendered = "AgentShield scan-path: 0 security findings."
            else:
                lines = [
                    f"AgentShield scan-path: {total_findings} finding(s) across {len(results)} file(s)"
                ]
                for file_res in results:
                    lines.append(f"\n{file_res.path} [{file_res.action.value}, risk={file_res.risk_score}]")
                    for lf in file_res.findings:
                        f = lf.finding
                        lines.append(
                            f"  L{lf.line}:C{lf.column} [{f.severity.value}] {f.rule_id} ({f.owasp_id}): {f.title}"
                        )
                rendered = "\n".join(lines)

        if args.output:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)

        return 0 if total_findings == 0 else 2

    if args.command == "mcp-proxy":
        cmd = list(args.server_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            parser.error("mcp-proxy requires an upstream server command after '--'.")
        policy = _load_policy(args.preset, args.policy)
        proxy = MCPStdioProxy(cmd, MCPFirewall(AgentFirewall(policy)))
        return proxy.run()

    if args.command == "benchmark":
        report = run_benchmark()
        stress = run_stress_benchmark() if args.stress else None
        if stress is not None:
            report["stress_1mb"] = stress
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(
                f"AgentShield Adversarial Benchmark: {report['passed_cases']}/{report['total_cases']} passed"
            )
            print(
                f"Precision: {report['precision']}% | Recall: {report['recall']}% | "
                f"F1: {report['f1_score']}% | FPR: {report['false_positive_rate']}%"
            )
            print(
                f"Avg Latency: {report['avg_latency_ms']:.3f} ms | "
                f"P95 Latency: {report['p95_latency_ms']:.3f} ms"
            )
            if stress is not None:
                print(
                    f"1 MB Tag-Packed Stress: {stress['elapsed_ms']:.2f} ms "
                    f"({stress['throughput_mb_s']:.2f} MB/s, action={stress['action']}, "
                    f"stripped={stress['invisible_chars_stripped']} chars)"
                )
        return 0 if report["passed_cases"] == report["total_cases"] else 1

    if args.command == "server":
        serve(host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
