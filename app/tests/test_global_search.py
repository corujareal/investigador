import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import db  # noqa: E402


def test_search_analyses_matches_partial_target():
    db.create_analysis("searchable-unique-name.com")
    results = db.search_analyses("searchable-unique-name")
    assert any(r["target"] == "searchable-unique-name.com" for r in results)


def test_search_analyses_no_match_returns_empty():
    results = db.search_analyses("this-will-never-match-xyz-123")
    assert results == []


def test_search_assets_matches_partial_value():
    aid = db.create_analysis("search-asset-test.com")
    db.upsert_asset(aid, "subdomain", "uniquesubdomain123.search-asset-test.com", "dns")
    results = db.search_assets("uniquesubdomain123")
    assert len(results) == 1
    assert results[0]["analysis_target"] == "search-asset-test.com"


def test_search_findings_matches_query_or_category():
    aid = db.create_analysis("search-finding-test.com")
    db.bulk_insert_dork_results(aid, [{
        "dork_id": "SEARCH-TEST-1", "category": "uniquecategoryxyz", "severity": "HIGH",
        "query": "site:search-finding-test.com filetype:pdf", "status": "RESULTS_FOUND",
        "result_count": 2, "evidence": {}, "search_url": "https://example.com",
    }])
    by_category = db.search_findings("uniquecategoryxyz")
    assert len(by_category) == 1
    by_query = db.search_findings("filetype:pdf")
    assert len(by_query) >= 1


def test_search_findings_ignores_zero_result_findings():
    aid = db.create_analysis("search-finding-zero.com")
    db.bulk_insert_dork_results(aid, [{
        "dork_id": "SEARCH-TEST-ZERO", "category": "zerocategoryabc", "severity": "LOW",
        "query": "site:search-finding-zero.com filetype:txt", "status": "NO_RESULTS",
        "result_count": 0, "evidence": {}, "search_url": "https://example.com",
    }])
    results = db.search_findings("zerocategoryabc")
    assert results == [], "findings sem resultado não devem aparecer na busca"
