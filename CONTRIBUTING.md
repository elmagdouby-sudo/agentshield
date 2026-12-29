# Contributing to AgentShield

Thank you for your interest in improving **AgentShield**! Contributions of new attack vectors, evasion fixes, false-positive reductions, ecosystem integrations, and documentation improvements are very welcome.

## Core Design Principles

1. **Zero mandatory runtime dependencies:** Everything inside `agentshield/` must run on **Python 3.10+ standard library only**. Integrations with third-party frameworks (like `openai-agents`) must use lazy/optional imports or duck-typing.
2. **Sub-millisecond performance:** Avoid catastrophic backtracking regexes (ReDoS) and heavy allocations in hot paths.
3. **Low false-positive rate:** Every new detection rule must be paired with both positive attack tests and benign control tests to prevent flagging legitimate developer text.
4. **Full test coverage:** All PRs must pass the automated test suite and the adversarial benchmark.

## Development Setup

```bash
git clone https://github.com/elmagdouby-sudo/agentshield.git
cd agentshield
pip install -e ".[dev]"
```

## Running Tests, Benchmarks & Linting

```bash
# Run all unit & integration tests
python -W default -m unittest discover -s tests -v

# Run the 40-case adversarial benchmark
python -m agentshield benchmark

# Lint with Ruff
ruff check agentshield tests examples
```

## Adding a New Detection Rule or Bypass Fix

1. Add the rule in the appropriate stage (`normalizer.py`, `injection.py`, `dlp.py`, or `tool_guard.py`) with a unique `rule_id` and OWASP LLM Top 10 mapping.
2. Add at least **one attack test** and **one benign control test** in `tests/`.
3. If applicable, add a benchmark case in `agentshield/benchmark.py` and confirm `FPR = 0.0%` and `F1 = 100.0%`.
4. Update `CHANGELOG.md` under `Unreleased`.

## Pull Request Checklist

- [ ] Zero third-party dependencies added to runtime code
- [ ] `python -m unittest discover -s tests -v` passes with zero warnings
- [ ] `python -m agentshield benchmark` passes 100%
- [ ] `ruff check agentshield tests examples` reports no issues
