from repoforge.models import Finding, Metric, ScanResult, Severity
from repoforge.reporters import as_terminal


def test_rich_terminal_output() -> None:
    metrics = [Metric("security", 100.0, "OK")]
    findings = [
        Finding("SEC001", Severity.CRITICAL, "security", "Secret found", path="file.py", line=1)
    ]
    result = ScanResult("root", metrics=metrics, findings=findings)
    output = as_terminal(result, findings)
    
    assert "RepoForge score" in output
    assert "CRITICAL" in output
    assert "SEC001" in output
    assert "file.py:1" in output
    # Check for Rich formatting characters or structure
    assert "Summary" in output
    assert "Findings" in output
