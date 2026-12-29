## Summary

Describe what this pull request adds or fixes.

## Type of Change

- [ ] Bug fix / False-positive reduction
- [ ] New detection rule / Bypass fix
- [ ] Framework / MCP integration
- [ ] Documentation / Tests / CI

## Verification Checklist

- [ ] Zero third-party runtime dependencies added to `agentshield/`
- [ ] `python -W default -m unittest discover -s tests -v` passes cleanly
- [ ] `python -m agentshield benchmark` passes 100% with 0.0% FPR
- [ ] Added unit tests (including benign control cases for any new detection rule)
- [ ] Updated `CHANGELOG.md` if user-facing
