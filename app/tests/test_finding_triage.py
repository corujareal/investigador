import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import db  # noqa: E402


def _make_finding(analysis_id: int, dork_id: str = "TEST-001") -> int:
    db.bulk_insert_dork_results(analysis_id, [{
        "dork_id": dork_id, "category": "files", "severity": "MEDIUM",
        "query": "site:example.com filetype:pdf", "status": "RESULTS_FOUND",
        "result_count": 3, "evidence": {}, "search_url": "https://example.com",
    }])
    rows = db.get_dork_results(analysis_id, only_with_results=False, include_false_positives=True)
    return rows[0]["id"]


def test_new_finding_defaults_to_new_status():
    aid = db.create_analysis("triage-test1.com")
    _make_finding(aid)
    rows = db.get_dork_results(aid, only_with_results=False, include_false_positives=True)
    assert rows[0]["finding_status"] == "NEW"


def test_update_finding_status_to_confirmed():
    aid = db.create_analysis("triage-test2.com")
    row_id = _make_finding(aid)
    ok = db.update_finding_status(row_id, "CONFIRMED", notes="verifiquei manualmente")
    assert ok is True
    rows = db.get_dork_results(aid, only_with_results=False, include_false_positives=True)
    assert rows[0]["finding_status"] == "CONFIRMED"
    assert rows[0]["notes"] == "verifiquei manualmente"


def test_false_positive_excluded_by_default():
    aid = db.create_analysis("triage-test3.com")
    row_id = _make_finding(aid)
    db.update_finding_status(row_id, "FALSE_POSITIVE")
    visible = db.get_dork_results(aid, only_with_results=True, include_false_positives=False)
    assert len(visible) == 0, "falso positivo confirmado não deve aparecer na lista padrão"
    all_rows = db.get_dork_results(aid, only_with_results=True, include_false_positives=True)
    assert len(all_rows) == 1, "mas deve continuar existindo se pedirmos explicitamente"


def test_invalid_status_rejected():
    aid = db.create_analysis("triage-test4.com")
    row_id = _make_finding(aid)
    try:
        db.update_finding_status(row_id, "NOT_A_REAL_STATUS")
        assert False, "deveria ter levantado ValueError"
    except ValueError:
        pass


def test_update_nonexistent_finding_returns_false():
    ok = db.update_finding_status(999999, "CONFIRMED")
    assert ok is False
