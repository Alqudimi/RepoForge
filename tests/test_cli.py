import json
from pathlib import Path

import pytest

from repoforge.cli import main


def test_cli_scan_writes_json_and_policy_passes(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# x\n")
    (tmp_path / "LICENSE").write_text("MIT\n")
    output = tmp_path / "report.json"
    assert main(["scan", str(tmp_path), "--format", "json", "--output", str(output), "--fail-on", "critical"]) == 0
    assert json.loads(output.read_text())["score"] >= 0


def test_cli_rules_lists_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert "metadata_rule" in capsys.readouterr().out


def test_cli_compare_reports_delta(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps({"score": 60, "findings": [{"fingerprint": "a"}]}))
    after.write_text(json.dumps({"score": 75, "findings": [{"fingerprint": "b"}]}))
    assert main(["compare", str(before), str(after)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"score_delta": 15, "new_findings": 1, "resolved_findings": 1}
