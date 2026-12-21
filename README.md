# Open Patch Relay

A defense-first, human-validated workflow and evidence ledger helping small open-source maintainers turn noisy AI-assisted security candidates into reproducible evidence, regression tests, and review-ready patches without increasing maintainer burden.

## Core Principles

1. **Authorization first:** Operate only on owned repositories or projects whose maintainers explicitly invite or permit security research.
2. **Human validation before escalation:** Every AI-generated finding is an untrusted hypothesis until reproduced and verified in isolation.
3. **Fixes over findings:** Confirmed issues pair minimal remediation patches with regression or invariant tests.
4. **No maintainer spam:** Deduplicate and reject weak or non-reproducible candidates before any upstream contact.
5. **No sensitive data in public ledgers:** Never publish unpatched exploit mechanics, credentials, or private target data.

## Repository Contents

- `docs/DEFENSIVE_SECURITY_PROGRAM.md` — 90-day program methodology and metrics.
- `docs/OPEN_PATCH_RELAY_PROPOSAL.md` — 12-week pilot design and research questions.
- `SECURITY.md`, `GOVERNANCE.md`, `CONTRIBUTING.md` — disclosure, authorization, and review gates.
- `templates/AUTHORIZATION_SCOPE_TEMPLATE.md` & `templates/DISCLOSURE_WORKFLOW.md` — reusable authorization and coordinated disclosure templates.
- `src/open_patch_relay/ledger.py` — stdlib-only evidence ledger schema, secret/exploit guard, and remediation metrics calculator.

## Quickstart

```bash
python -m pip install -e ".[dev]"
pytest -v
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
