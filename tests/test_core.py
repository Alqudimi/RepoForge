from pathlib import Path

from repoforge.models import Policy, Severity
from repoforge.reporters import as_json, as_markdown, as_sarif
from repoforge.service import apply_policy, scan
from repoforge.snapshot import RepositorySnapshot, SnapshotError


def make_repo(tmp_path: Path, *, good: bool = False) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    if good:
        (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
        (tmp_path / "LICENSE").write_text("MIT\n", encoding="utf-8")
        (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
        (tmp_path / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (tmp_path / ".github/workflows").mkdir(parents=True)
        (tmp_path / ".github/workflows/ci.yml").write_text("name: CI\n", encoding="utf-8")
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests/test_app.py").write_text("def test_add(): pass\n", encoding="utf-8")
    return tmp_path


def test_snapshot_rejects_non_directory(tmp_path: Path) -> None:
    file = tmp_path / "file"
    file.write_text("x")
    try:
        RepositorySnapshot(file)
    except SnapshotError:
        pass
    else:
        raise AssertionError("expected SnapshotError")


def test_scan_finds_missing_quality_signals(tmp_path: Path) -> None:
    result = scan(make_repo(tmp_path))
    ids = {f.rule_id for f in result.findings}
    assert {"DOC001", "DOC002", "TEST001", "CI001", "DEP001"}.issubset(ids)
    assert result.score < 100


def test_good_repo_has_no_high_findings(tmp_path: Path) -> None:
    result = scan(make_repo(tmp_path, good=True))
    active, failed = apply_policy(result, Policy(Severity.HIGH))
    assert not any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in active)
    assert not failed


def test_secret_is_redacted(tmp_path: Path) -> None:
    make_repo(tmp_path)
    (tmp_path / "src" / "config.py").write_text("API_KEY = '12345678901234567890'\n", encoding="utf-8")
    result = scan(tmp_path)
    secret = next(f for f in result.findings if f.rule_id == "SEC001")
    assert secret.severity == Severity.CRITICAL
    assert "123456" not in secret.evidence


def test_reporters_are_valid(tmp_path: Path) -> None:
    result = scan(make_repo(tmp_path))
    payload = as_json(result)
    assert '"findings"' in payload
    assert "# RepoForge report" in as_markdown(result)
    assert '"version": "2.1.0"' in as_sarif(result)


def test_baseline_can_clear_failure(tmp_path: Path) -> None:
    result = scan(make_repo(tmp_path))
    baseline = frozenset(f.fingerprint for f in result.findings)
    active, failed = apply_policy(result, Policy(Severity.HIGH, baseline=baseline))
    assert active == []
    assert failed is False
