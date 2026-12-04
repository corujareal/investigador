import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import correlation  # noqa: E402


def test_correlates_wordpress_with_wp_config_finding():
    technologies = [{"technology": "WordPress", "category": "cms", "confidence": 91}]
    dork_results = [{
        "dork_id": "D1", "query": "site:example.com inurl:wp-config.php", "category": "credentials",
        "severity": "HIGH", "result_count": 2,
    }]
    correlations = correlation.correlate(technologies, dork_results)
    assert len(correlations) == 1
    assert correlations[0]["technology"] == "WordPress"
    assert len(correlations[0]["related_findings"]) == 1
    assert correlations[0]["related_findings"][0]["dork_id"] == "D1"


def test_no_correlation_when_finding_unrelated_to_tech():
    technologies = [{"technology": "Nginx", "category": "web_server", "confidence": 80}]
    dork_results = [{
        "dork_id": "D1", "query": "site:example.com filetype:pdf", "category": "files",
        "severity": "LOW", "result_count": 3,
    }]
    correlations = correlation.correlate(technologies, dork_results)
    assert correlations == []


def test_ignores_findings_with_zero_results():
    technologies = [{"technology": "WordPress", "category": "cms", "confidence": 91}]
    dork_results = [{
        "dork_id": "D1", "query": "site:example.com inurl:wp-config.php", "category": "credentials",
        "severity": "HIGH", "result_count": 0,
    }]
    correlations = correlation.correlate(technologies, dork_results)
    assert correlations == []


def test_multiple_technologies_each_get_own_correlation():
    technologies = [
        {"technology": "WordPress", "category": "cms", "confidence": 91},
        {"technology": "MySQL", "category": "database", "confidence": 60},
    ]
    dork_results = [
        {"dork_id": "D1", "query": "site:example.com wp-content", "category": "exposure", "severity": "MEDIUM", "result_count": 1},
        {"dork_id": "D2", "query": "site:example.com filetype:sql mysqldump", "category": "backups", "severity": "HIGH", "result_count": 1},
    ]
    correlations = correlation.correlate(technologies, dork_results)
    techs_found = {c["technology"] for c in correlations}
    assert techs_found == {"WordPress", "MySQL"}


def test_correlations_sorted_by_number_of_related_findings():
    technologies = [
        {"technology": "WordPress", "category": "cms", "confidence": 91},
        {"technology": "PHP", "category": "language", "confidence": 55},
    ]
    dork_results = [
        {"dork_id": "D1", "query": "site:example.com wp-admin", "category": "exposure", "severity": "LOW", "result_count": 1},
        {"dork_id": "D2", "query": "site:example.com wp-json", "category": "exposure", "severity": "LOW", "result_count": 1},
        {"dork_id": "D3", "query": "site:example.com filetype:php", "category": "files", "severity": "LOW", "result_count": 1},
    ]
    correlations = correlation.correlate(technologies, dork_results)
    assert correlations[0]["technology"] == "WordPress"  # 2 achados relacionados > 1


def test_narrative_mentions_technology_and_count():
    technologies = [{"technology": "WordPress", "category": "cms", "confidence": 91}]
    dork_results = [{"dork_id": "D1", "query": "site:example.com wp-config", "category": "credentials", "severity": "HIGH", "result_count": 1}]
    correlations = correlation.correlate(technologies, dork_results)
    assert "WordPress" in correlations[0]["narrative"]
    assert "91%" in correlations[0]["narrative"]
