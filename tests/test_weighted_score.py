from repoforge.models import Metric, ScanResult


def test_weighted_score_calculation() -> None:
    metrics = [
        Metric("security", 50.0, "Findings"),
        Metric("documentation", 100.0, "No findings"),
    ]
    # security weight is 1.4, documentation is 1.0
    # Expected score: (50*1.4 + 100*1.0) / (1.4 + 1.0) = 170 / 2.4 = 70.833... -> 70.8
    weights = {"security": 1.4, "documentation": 1.0}
    result = ScanResult("root", metrics=metrics, weights=weights)
    assert result.score == 70.8

def test_weighted_score_default_weight() -> None:
    metrics = [
        Metric("unknown", 50.0, "Findings"),
        Metric("documentation", 100.0, "No findings"),
    ]
    # Default weight is 1.0
    # Expected score: (50*1.0 + 100*1.0) / (1.0 + 1.0) = 75.0
    weights = {"documentation": 1.0}
    result = ScanResult("root", metrics=metrics, weights=weights)
    assert result.score == 75.0
