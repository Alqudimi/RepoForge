from pathlib import Path

from repoforge.cli import main
from repoforge.models import Metric, ScanResult, Severity
from repoforge.service import scan


def test_weighted_score_prioritizes_security() -> None:
    result = ScanResult("root", metrics=[Metric("security", 50, "risk"), Metric("documentation", 100, "ok")], weights={"security": 1.4, "documentation": 1.0})
    assert result.score == 70.8


def test_env_file_is_high_severity(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("API_KEY=redacted-example\n")
    findings = scan(tmp_path).findings
    env_finding = next(f for f in findings if f.rule_id == "SEC002")
    assert env_finding.severity == Severity.HIGH
    assert env_finding.path == ".env"


def test_invalid_baseline_returns_actionable_error(tmp_path: Path, capsys) -> None:
    baseline = tmp_path / "bad.json"
    baseline.write_text("not json")
    assert main(["scan", str(tmp_path), "--baseline", str(baseline)]) == 2
    assert "Invalid baseline report" in capsys.readouterr().err


def test_invalid_compare_returns_error(tmp_path: Path, capsys) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text("{}")
    after.write_text("bad")
    assert main(["compare", str(before), str(after)]) == 2
    assert "unable to compare reports" in capsys.readouterr().err
