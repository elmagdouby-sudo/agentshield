"""Command-line interface for AgentShield."""

from __future__ import annotations

import argparse
import json
import sys

from .benchmark import run_benchmark
from .firewall import AgentFirewall
from .server import serve
from .tool_guard import FirewallPolicy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield",
        description="AgentShield — Real-time security firewall for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Inspect a prompt or document for threats & PII.")
    scan_p.add_argument("text", help="Text input to inspect.")
    scan_p.add_argument("--preset", choices=("strict", "balanced"), default="strict")
    scan_p.add_argument("--json", action="store_true", help="Print JSON output.")

    tool_p = sub.add_parser("check-tool", help="Inspect a proposed agent tool call.")
    tool_p.add_argument("tool_name", help="Tool name (e.g. fetch_url).")
    tool_p.add_argument("args_json", help='JSON arguments object (e.g. \'{"url": "..."}\').')

    bench_p = sub.add_parser("benchmark", help="Run the 24-case adversarial evaluation suite.")
    bench_p.add_argument("--json", action="store_true", help="Print JSON output.")

    srv_p = sub.add_parser("server", help="Launch local interactive web console & REST API.")
    srv_p.add_argument("--host", default="127.0.0.1")
    srv_p.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)

    if args.command == "scan":
        policy = FirewallPolicy.balanced() if args.preset == "balanced" else FirewallPolicy.strict()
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
                print(f"Sanitized  : {res.sanitized_text}")
        return 0 if res.action.value == "ALLOW" else 2

    if args.command == "check-tool":
        tool_args = json.loads(args.args_json)
        res = AgentFirewall().inspect_tool_call(args.tool_name, tool_args)
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
        return 0 if res.action.value == "ALLOW" else 2

    if args.command == "benchmark":
        report = run_benchmark()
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
        return 0 if report["passed_cases"] == report["total_cases"] else 1

    if args.command == "server":
        serve(host=args.host, port=args.port)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
