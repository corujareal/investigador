import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import risk  # noqa: E402


def test_high_severity_credentials_confirmed_is_high_risk():
    result = risk.compute_finding_risk("HIGH", "credentials", "CONFIRMED")
    assert result["score"] >= 70, "achado confirmado, HIGH, categoria sensível deve dar risco alto"


def test_info_severity_low_sensitivity_new_is_low_risk():
    result = risk.compute_finding_risk("INFO", "subdomains", "NEW")
    assert result["score"] < 40, "achado INFO em categoria pouco sensível deve dar risco baixo"


def test_confirmed_always_scores_higher_than_new_same_finding():
    new_result = risk.compute_finding_risk("HIGH", "credentials", "NEW")
    confirmed_result = risk.compute_finding_risk("HIGH", "credentials", "CONFIRMED")
    assert confirmed_result["score"] > new_result["score"], "confirmar manualmente deve aumentar o risco (mais confiável)"


def test_false_positive_scores_lower_than_new():
    new_result = risk.compute_finding_risk("HIGH", "credentials", "NEW")
    fp_result = risk.compute_finding_risk("HIGH", "credentials", "FALSE_POSITIVE")
    assert fp_result["score"] < new_result["score"]


def test_risk_breakdown_sums_to_score():
    result = risk.compute_finding_risk("MEDIUM", "files", "NEW")
    breakdown_sum = sum(result["breakdown"].values())
    assert breakdown_sum == result["score"]


def test_risk_never_exceeds_100():
    result = risk.compute_finding_risk("HIGH", "credentials", "CONFIRMED")
    assert result["score"] <= 100


def test_unknown_severity_and_category_use_safe_defaults():
    result = risk.compute_finding_risk("UNKNOWN_SEV", "unknown_category", "NEW")
    assert 0 <= result["score"] <= 100


def test_aggregate_risk_overall_is_max_not_average():
    findings = [
        risk.compute_finding_risk("INFO", "subdomains", "NEW"),
        risk.compute_finding_risk("HIGH", "credentials", "CONFIRMED"),
    ]
    agg = risk.aggregate_risk(findings)
    assert agg["overall"] == max(f["score"] for f in findings), "um achado crítico não deve ser diluído pela média"


def test_aggregate_risk_empty_list():
    agg = risk.aggregate_risk([])
    assert agg["overall"] == 0
