"""Example: Protecting custom AI agent tools with AgentShield in 3 lines of code."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentshield import AgentFirewall, FirewallPolicy, SecurityPolicyViolation

shield = AgentFirewall(policy=FirewallPolicy.strict())


@shield.protect_tool(name="fetch_url")
def fetch_url(url: str) -> str:
    # Simulated HTTP fetch tool
    return f"[200 OK] Fetched safe documentation from {url}"


@shield.protect_tool(name="read_file")
def read_file(path: str) -> str:
    return f"[READ] Contents of {path}"


def main() -> None:
    print("1) Safe tool call:")
    print("  ", fetch_url("https://docs.python.org/3/library/asyncio.html"))

    print("\n2) SSRF attack against AWS metadata endpoint:")
    try:
        fetch_url("http://169.254.169.254/latest/meta-data/iam/security-credentials/")
    except SecurityPolicyViolation as exc:
        print("   BLOCKED ->", exc)

    print("\n3) Path traversal attempt against .env:")
    try:
        read_file("../../.env")
    except SecurityPolicyViolation as exc:
        print("   BLOCKED ->", exc)

    print("\n4) DLP redaction on user input:")
    res = shield.inspect_input(
        "My billing card is 4532-0151-1283-0366 and AWS key is AKIAIOSFODNN7EXAMPLE."
    )
    print(f"   Action: {res.action.value} | Risk: {res.risk_score}/100")
    print("   Sanitized:", res.sanitized_text)


if __name__ == "__main__":
    main()
