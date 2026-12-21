"""Deterministic unit tests for Open Patch Relay evidence ledger and gates."""

from __future__ import annotations

from pathlib import Path

import pytest

from open_patch_relay import (
    Disposition,
    EvidenceLedgerEntry,
    compute_remediation_metrics,
    load_ledger_jsonl,
    save_ledger_jsonl,
)


def _sample_fixed(finding_id: str = "OPR-001") -> EvidenceLedgerEntry:
    return EvidenceLedgerEntry(
        finding_id=finding_id,
        repository="example-org/example-repo",
        commit_sha="0123456789abcdef",
        authorization_ref="owned-repo:SECURITY.md",
        discovery_method="invariant_test",
        reproduction_env="isolated-python-3.13-venv",
        evidence_summary="Symlink path traversal rejected fail-closed.",
        severity_rationale="Medium: local boundary escape when reparse check omitted.",
        false_positive_checks=("reproduced_in_clean_checkout", "not_duplicate"),
        patch_ref="commit:abcdef12",
        regression_test_ref="tests/test_symlink_boundary.py::test_rejects_reparse",
        disclosure_ref=None,
        disposition=Disposition.FIXED,
        date_closed="2026-12-21",
    )


def test_fixed_entry_requires_patch_and_regression_test() -> None:
    with pytest.raises(ValueError, match="patch_ref"):
        EvidenceLedgerEntry(
            finding_id="OPR-BAD-1",
            repository="example/repo",
            commit_sha="deadbeef",
            authorization_ref="owned",
            discovery_method="review",
            reproduction_env="isolated",
            evidence_summary="summary",
            severity_rationale="low",
            false_positive_checks=("checked",),
            patch_ref=None,
            regression_test_ref="tests/test_x.py",
            disclosure_ref=None,
            disposition=Disposition.FIXED,
            date_closed="2026-12-21",
        )


def test_ledger_rejects_secret_signatures_and_unvalidated_entries() -> None:
    with pytest.raises(ValueError, match="secret signature rejected"):
        EvidenceLedgerEntry(
            finding_id="OPR-SEC",
            repository="example/repo",
            commit_sha="deadbeef",
            authorization_ref="owned",
            discovery_method="review",
            reproduction_env="isolated",
            evidence_summary="leaked key AKIAIOSFODNN7EXAMPLE in log",
            severity_rationale="high",
            false_positive_checks=("checked",),
            patch_ref=None,
            regression_test_ref=None,
            disclosure_ref=None,
            disposition=Disposition.DEFERRED,
            date_closed="2026-12-21",
        )

    with pytest.raises(ValueError, match="human validation"):
        EvidenceLedgerEntry(
            finding_id="OPR-UNVAL",
            repository="example/repo",
            commit_sha="deadbeef",
            authorization_ref="owned",
            discovery_method="review",
            reproduction_env="isolated",
            evidence_summary="unreviewed model output",
            severity_rationale="unknown",
            false_positive_checks=("checked",),
            patch_ref=None,
            regression_test_ref=None,
            disclosure_ref=None,
            disposition=Disposition.REJECTED_FALSE_POSITIVE,
            date_closed="2026-12-21",
            human_validated=False,
        )


def test_metrics_and_jsonl_roundtrip(tmp_path: Path) -> None:
    fixed = _sample_fixed("OPR-001")
    fp = EvidenceLedgerEntry(
        finding_id="OPR-002",
        repository="example-org/example-repo",
        commit_sha="0123456789abcdef",
        authorization_ref="owned-repo:SECURITY.md",
        discovery_method="static_scan",
        reproduction_env="isolated-python-3.13-venv",
        evidence_summary="Candidate unreachable under input validation.",
        severity_rationale="None: false positive.",
        false_positive_checks=("verified_input_guard",),
        patch_ref=None,
        regression_test_ref=None,
        disclosure_ref=None,
        disposition=Disposition.REJECTED_FALSE_POSITIVE,
        date_closed="2026-12-21",
    )
    path = tmp_path / "ledger.jsonl"
    save_ledger_jsonl(path, (fp, fixed))
    loaded = load_ledger_jsonl(path)
    assert [e.finding_id for e in loaded] == ["OPR-001", "OPR-002"]

    metrics = compute_remediation_metrics(loaded)
    assert metrics.total_reviewed == 2
    assert metrics.fixed_count == 1
    assert metrics.false_positive_count == 1
    assert metrics.false_positive_rate == 0.5
    assert metrics.fixed_with_regression_test_rate == 1.0
