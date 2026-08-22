from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from typing import Any


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    path: str = ""
    line: int | None = None
    evidence: str = ""
    remediation: str = ""

    @property
    def fingerprint(self) -> str:
        raw = "|".join((self.rule_id, self.path, str(self.line or 0), self.message))
        return sha256(raw.encode()).hexdigest()[:16]

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True, slots=True)
class Metric:
    category: str
    score: float
    rationale: str


@dataclass(slots=True)
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    metrics: list[Metric] = field(default_factory=list)
    files_scanned: int = 0
    source_files: int = 0
    test_files: int = 0
    languages: list[str] = field(default_factory=list)
    weights: dict[str, float] = field(default_factory=dict)

    @property
    def score(self) -> float:
        if not self.metrics:
            return 0.0
        total_weighted_score = 0.0
        total_weight = 0.0
        for m in self.metrics:
            weight = self.weights.get(m.category, 1.0)
            total_weighted_score += m.score * weight
            total_weight += weight
        return round(total_weighted_score / total_weight, 1) if total_weight > 0 else 0.0

    @property
    def counts(self) -> dict[str, int]:
        return {s.value: sum(f.severity == s for f in self.findings) for s in Severity}


@dataclass(frozen=True, slots=True)
class Policy:
    fail_on: Severity = Severity.HIGH
    min_score: float = 0.0
    baseline: frozenset[str] = frozenset()
