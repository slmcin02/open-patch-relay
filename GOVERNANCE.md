# Governance & Human-Validation Gates

## Mandatory Escalation Gates

No candidate security finding may be escalated to an upstream maintainer until a human reviewer verifies and records all five gates in the evidence ledger:

1. **Authorization:** Target repository, commit SHA, and explicit scope/policy reference recorded.
2. **Reproducibility:** Deterministic isolated reproduction confirmed with expected vs. observed behavior.
3. **Deduplication:** Checked against existing issues, advisories, and commits.
4. **Remediation Readiness:** Minimal patch and regression/invariant test prepared (or concrete blocker documented).
5. **Sanitization:** Zero credentials, private target identifiers, or unpatched exploit payloads in any public artifact.

## Maintainer Control

Upstream maintainers always retain control over severity classification, patch adoption, and public disclosure timing.
