from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import Finding, Rule, Severity
from .snapshot import RepositorySnapshot

tomllib: Any
try:
    import tomllib
except ImportError:
    # Fallback for Python < 3.11 if needed, though project requires 3.11+
    tomllib = None

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".tsx", ".go", ".rs", ".cpp", ".c", ".java", ".kt", ".s"}
TEST_HINTS = ("test", "spec", "__tests__")
SECRET_PATTERNS = {
    "AWS access key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "generic token assignment": re.compile(
        r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{12,}['\"]"
    ),
}


def _finding(
    rule: str,
    severity: Severity,
    category: str,
    message: str,
    *,
    path: str = "",
    line: int | None = None,
    evidence: str = "",
    remediation: str = "",
) -> Finding:
    return Finding(rule, severity, category, message, path, line, evidence[:120], remediation)


def metadata_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    names = {p.name.lower() for p in files}
    findings: list[Finding] = []
    if not any(n.startswith("readme") for n in names):
        findings.append(
            _finding(
                "DOC001",
                Severity.HIGH,
                "documentation",
                "No README file was found.",
                remediation="Add a concise README with setup, usage, and troubleshooting.",
            )
        )
    if not any(n in names for n in ("license", "license.md", "license.txt")):
        findings.append(
            _finding(
                "DOC002",
                Severity.MEDIUM,
                "documentation",
                "No license file was found.",
                remediation="Choose and commit an OSI-approved license.",
            )
        )
    if not any(n in names for n in ("contributing.md", "code_of_conduct.md", "security.md")):
        findings.append(
            _finding(
                "OSS001",
                Severity.LOW,
                "documentation",
                "Community governance files are incomplete.",
                remediation="Add contribution, conduct, and security guidance.",
            )
        )
    return findings


def python_metadata_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    """Validates the health of pyproject.toml if present."""
    pyproject = next((p for p in files if p.name == "pyproject.toml"), None)
    if not pyproject or not tomllib:
        return []

    findings: list[Finding] = []
    try:
        content = tomllib.loads(snapshot.read_text(pyproject))
        project = content.get("project", {})
        if not project:
            findings.append(
                _finding(
                    "PYP001",
                    Severity.MEDIUM,
                    "metadata",
                    "pyproject.toml is missing the [project] table.",
                    path="pyproject.toml",
                    remediation="Add a [project] table with name, version, and dependencies.",
                )
            )
            return findings

        # Check for critical publishing metadata
        missing = []
        if "version" not in project and "dynamic" not in project:
            missing.append("version")
        if "authors" not in project:
            missing.append("authors")
        if "dependencies" not in project and "dynamic" not in project:
            missing.append("dependencies")

        if missing:
            findings.append(
                _finding(
                    "PYP002",
                    Severity.LOW,
                    "metadata",
                    f"pyproject.toml is missing critical metadata: {', '.join(missing)}",
                    path="pyproject.toml",
                    remediation="Complete the [project] table to ensure release readiness.",
                )
            )
    except Exception:  # noqa: BLE001
        findings.append(
            _finding(
                "PYP003",
                Severity.MEDIUM,
                "metadata",
                "pyproject.toml is not a valid TOML file.",
                path="pyproject.toml",
                remediation="Fix the TOML syntax errors in pyproject.toml.",
            )
        )
    return findings


def testing_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    source = [p for p in files if p.suffix.lower() in SOURCE_EXTENSIONS]
    tests = [p for p in files if any(h in snapshot.relative(p).lower() for h in TEST_HINTS)]
    if source and not tests:
        return [
            _finding(
                "TEST001",
                Severity.HIGH,
                "testing",
                "Source files exist but no test files were detected.",
                remediation="Add unit tests for domain behavior and failure paths.",
            )
        ]
    if source and len(tests) / len(source) < 0.1:
        return [
            _finding(
                "TEST002",
                Severity.MEDIUM,
                "testing",
                "Test-to-source file ratio is below 10%.",
                evidence=f"{len(tests)} test files for {len(source)} source files",
                remediation="Increase coverage around public interfaces and edge cases.",
            )
        ]
    return []


def automation_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    workflow = [
        p for p in files if ".github/workflows" in p.as_posix() and p.suffix in {".yml", ".yaml"}
    ]
    if not workflow:
        return [
            _finding(
                "CI001",
                Severity.MEDIUM,
                "automation",
                "No GitHub Actions workflow was detected.",
                remediation="Add CI for linting, typing, tests, and security checks.",
            )
        ]
    return []


def dependency_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    names = {p.name.lower() for p in files}
    if any(
        n in names
        for n in ("requirements.txt", "pyproject.toml", "package.json", "go.mod", "cargo.toml")
    ) and not any(
        "lock" in n or n in ("poetry.lock", "uv.lock", "pipfile.lock") for n in names
    ):
        return [
            _finding(
                "DEP001",
                Severity.MEDIUM,
                "dependencies",
                "A dependency manifest exists but no lockfile was detected.",
                remediation="Commit a lockfile or document why reproducibility is managed elsewhere.",
            )
        ]
    return []


def security_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    ignored = {".env.example", ".env.template"}
    for path in files:
        # SEC002: Detect presence of .env files
        if path.name == ".env":
            findings.append(
                _finding(
                    "SEC002",
                    Severity.HIGH,
                    "security",
                    "A .env file was detected in the repository.",
                    path=snapshot.relative(path),
                    remediation="Remove .env from the repository and use a secret manager or environment variables.",
                )
            )

        if path.name.lower() in ignored or path.suffix.lower() not in {
            ".py",
            ".js",
            ".ts",
            ".tsx",
            ".json",
            ".yaml",
            ".yml",
            ".toml",
            ".env",
        }:
            continue
        text = snapshot.read_text(path)
        for line_no, line in enumerate(text.splitlines(), 1):
            for label, pattern in SECRET_PATTERNS.items():
                if pattern.search(line):
                    findings.append(
                        _finding(
                            "SEC001",
                            Severity.CRITICAL,
                            "security",
                            f"Possible hard-coded {label} detected.",
                            path=snapshot.relative(path),
                            line=line_no,
                            evidence="value redacted",
                            remediation="Remove the secret, rotate it, and load it from a secret manager.",
                        )
                    )
                    break
    return findings


def maintainability_rule(snapshot: RepositorySnapshot, files: list[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for path in files:
        if path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        text = snapshot.read_text(path)
        for line_no, line in enumerate(text.splitlines(), 1):
            if re.search(r"\b(TODO|FIXME|XXX)\b", line):
                findings.append(
                    _finding(
                        "MAINT001",
                        Severity.LOW,
                        "maintainability",
                        "Unresolved maintenance marker found.",
                        path=snapshot.relative(path),
                        line=line_no,
                        evidence=line.strip(),
                        remediation="Resolve the marker or track it as an issue with context.",
                    )
                )
    return findings


RULES: tuple[Rule, ...] = (
    metadata_rule,
    python_metadata_rule,
    testing_rule,
    automation_rule,
    dependency_rule,
    security_rule,
    maintainability_rule,
)
