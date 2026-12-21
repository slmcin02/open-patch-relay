"""Typed, sanitized evidence ledger and remediation metrics for Open Patch Relay."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path

_SECRET_PATTERN = re.compile(
    r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b)"
)


class Disposition(StrEnum):
    FIXED = "fixed"
    REJECTED_FALSE_POSITIVE = "rejected_false_positive"
    DUPLICATE = "duplicate"
    DEFERRED = "deferred"


@dataclass(frozen=True, slots=True)
class EvidenceLedgerEntry:
    """One sanitized defensive security evidence record."""

    finding_id: str
    repository: str
    commit_sha: str
    authorization_ref: str
    discovery_method: str
    reproduction_env: str
    evidence_summary: str
    severity_rationale: str
    false_positive_checks: tuple[str, ...]
    patch_ref: str | None
    regression_test_ref: str | None
    disclosure_ref: str | None
    disposition: Disposition
    date_closed: str
    human_validated: bool = True

    def __post_init__(self) -> None:
        required_text = {
            "finding_id": self.finding_id,
            "repository": self.repository,
            "commit_sha": self.commit_sha,
            "authorization_ref": self.authorization_ref,
            "discovery_method": self.discovery_method,
            "reproduction_env": self.reproduction_env,
            "evidence_summary": self.evidence_summary,
            "severity_rationale": self.severity_rationale,
            "date_closed": self.date_closed,
        }
        for field_name, val in required_text.items():
            if not val.strip():
                raise ValueError(f"{field_name} is required")
            if _SECRET_PATTERN.search(val):
                raise ValueError(f"secret signature rejected in {field_name}")

        if not self.human_validated:
            raise ValueError("ledger entries require explicit human validation")
        if not self.false_positive_checks:
            raise ValueError("at least one false_positive_checks note is required")
        if self.disposition is Disposition.FIXED:
            if not self.patch_ref or not self.patch_ref.strip():
                raise ValueError("fixed disposition requires patch_ref")
            if not self.regression_test_ref or not self.regression_test_ref.strip():
                raise ValueError("fixed disposition requires regression_test_ref")


@dataclass(frozen=True, slots=True)
class RemediationMetrics:
    total_reviewed: int
    confirmed_count: int
    fixed_count: int
    false_positive_count: int
    duplicate_count: int
    deferred_count: int
    false_positive_rate: float
    fixed_with_regression_test_rate: float


def compute_remediation_metrics(entries: tuple[EvidenceLedgerEntry, ...]) -> RemediationMetrics:
    """Compute honest aggregate remediation quality metrics from reviewed entries."""
    total = len(entries)
    if total == 0:
        return RemediationMetrics(0, 0, 0, 0, 0, 0, 0.0, 0.0)
    fixed = [e for e in entries if e.disposition is Disposition.FIXED]
    fp = [e for e in entries if e.disposition is Disposition.REJECTED_FALSE_POSITIVE]
    dup = [e for e in entries if e.disposition is Disposition.DUPLICATE]
    deferred = [e for e in entries if e.disposition is Disposition.DEFERRED]
    confirmed = len(fixed) + len(deferred)
    fixed_with_test = sum(1 for e in fixed if e.regression_test_ref)
    return RemediationMetrics(
        total_reviewed=total,
        confirmed_count=confirmed,
        fixed_count=len(fixed),
        false_positive_count=len(fp),
        duplicate_count=len(dup),
        deferred_count=len(deferred),
        false_positive_rate=round(len(fp) / total, 4),
        fixed_with_regression_test_rate=round(fixed_with_test / len(fixed), 4) if fixed else 0.0,
    )


def save_ledger_jsonl(path: Path, entries: tuple[EvidenceLedgerEntry, ...]) -> None:
    lines = []
    for entry in sorted(entries, key=lambda e: e.finding_id):
        payload = asdict(entry)
        payload["disposition"] = entry.disposition.value
        payload["false_positive_checks"] = list(entry.false_positive_checks)
        lines.append(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def load_ledger_jsonl(path: Path) -> tuple[EvidenceLedgerEntry, ...]:
    entries: list[EvidenceLedgerEntry] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        entries.append(
            EvidenceLedgerEntry(
                finding_id=raw["finding_id"],
                repository=raw["repository"],
                commit_sha=raw["commit_sha"],
                authorization_ref=raw["authorization_ref"],
                discovery_method=raw["discovery_method"],
                reproduction_env=raw["reproduction_env"],
                evidence_summary=raw["evidence_summary"],
                severity_rationale=raw["severity_rationale"],
                false_positive_checks=tuple(raw["false_positive_checks"]),
                patch_ref=raw.get("patch_ref"),
                regression_test_ref=raw.get("regression_test_ref"),
                disclosure_ref=raw.get("disclosure_ref"),
                disposition=Disposition(raw["disposition"]),
                date_closed=raw["date_closed"],
                human_validated=bool(raw.get("human_validated", False)),
            )
        )
    return tuple(entries)
