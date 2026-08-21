from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
from pathlib import Path
from typing import Any, Protocol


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

    @property
    def score(self) -> float:
        return round(sum(m.score for m in self.metrics) / len(self.metrics), 1) if self.metrics else 0.0

    @property
    def counts(self) -> dict[str, int]:
        return {s.value: sum(f.severity == s for f in self.findings) for s in Severity}


@dataclass(frozen=True, slots=True)
class Policy:
    fail_on: Severity = Severity.HIGH
    min_score: float = 0.0
    baseline: frozenset[str] = frozenset()


class Rule(Protocol):
    __name__: str

    def __call__(self, snapshot: Any, files: list[Path]) -> list[Finding]: ...
