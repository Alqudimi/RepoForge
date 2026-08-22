from __future__ import annotations

from pathlib import Path

from .models import Finding, Metric, Policy, ScanResult, Severity
from .rules import RULES, SOURCE_EXTENSIONS
from .snapshot import RepositorySnapshot

WEIGHTS = {
    "documentation": 1.0,
    "testing": 1.2,
    "automation": 1.0,
    "security": 1.4,
    "dependencies": 1.0,
    "maintainability": 1.0,
}
PENALTY = {Severity.CRITICAL: 30, Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.LOW: 2, Severity.INFO: 0}


def _metric_score(findings: list[Finding], category: str) -> float:
    score = 100.0
    for finding in findings:
        score -= PENALTY[finding.severity]
    return max(0.0, round(score, 1))


def scan(root: Path) -> ScanResult:
    snapshot = RepositorySnapshot(root)
    files = snapshot.files()
    findings = [finding for rule in RULES for finding in rule(snapshot, files)]
    metrics: list[Metric] = []
    for category in WEIGHTS:
        category_findings = [f for f in findings if f.category == category]
        score = _metric_score(category_findings, category)
        rationale = "No findings detected." if not category_findings else f"{len(category_findings)} finding(s) affected this category."
        metrics.append(Metric(category, score, rationale))
    source_files = [p for p in files if p.suffix.lower() in SOURCE_EXTENSIONS]
    test_files = [p for p in files if any(h in p.name.lower() or h in str(p.parent).lower() for h in ("test", "spec", "__tests__"))]
    languages = sorted({p.suffix.lower().lstrip(".") for p in source_files})
    return ScanResult(
        str(snapshot.root),
        findings,
        metrics,
        len(files),
        len(source_files),
        len(test_files),
        languages,
        WEIGHTS,
    )


def apply_policy(result: ScanResult, policy: Policy) -> tuple[list[Finding], bool]:
    active = [f for f in result.findings if f.fingerprint not in policy.baseline]
    severity_order = list(Severity)
    threshold = severity_order.index(policy.fail_on)
    failed = result.score < policy.min_score or any(severity_order.index(f.severity) <= threshold for f in active)
    return active, failed
