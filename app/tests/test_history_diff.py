import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import db  # noqa: E402


def test_get_previous_analysis_finds_most_recent_done_for_same_target():
    aid1 = db.create_analysis("diff-test.com")
    db.finish_analysis(aid1, {"ok": True})
    aid2 = db.create_analysis("diff-test.com")
    db.finish_analysis(aid2, {"ok": True})

    previous = db.get_previous_analysis("diff-test.com", aid2)
    assert previous is not None
    assert previous["id"] == aid1


def test_get_previous_analysis_ignores_other_targets():
    aid1 = db.create_analysis("diff-test-other.com")
    db.finish_analysis(aid1, {"ok": True})
    aid2 = db.create_analysis("diff-test-mine.com")
    db.finish_analysis(aid2, {"ok": True})

    previous = db.get_previous_analysis("diff-test-mine.com", aid2)
    assert previous is None


def test_get_previous_analysis_ignores_unfinished_runs():
    aid1 = db.create_analysis("diff-test-running.com")  # nunca chamamos finish_analysis
    aid2 = db.create_analysis("diff-test-running.com")
    db.finish_analysis(aid2, {"ok": True})

    previous = db.get_previous_analysis("diff-test-running.com", aid2)
    assert previous is None, "uma análise que nunca terminou não deve contar como 'anterior'"


def test_asset_diff_detects_new_and_removed():
    aid1 = db.create_analysis("diff-assets.com")
    db.upsert_asset(aid1, "subdomain", "old.diff-assets.com", "dns")
    db.upsert_asset(aid1, "subdomain", "stays.diff-assets.com", "dns")
    db.finish_analysis(aid1, {"ok": True})

    aid2 = db.create_analysis("diff-assets.com")
    db.upsert_asset(aid2, "subdomain", "stays.diff-assets.com", "dns")
    db.upsert_asset(aid2, "subdomain", "new.diff-assets.com", "dns")
    db.finish_analysis(aid2, {"ok": True})

    prev_keys = {(a["type"], a["value"]) for a in db.list_assets(aid1)}
    curr_assets = db.list_assets(aid2)
    curr_keys = {(a["type"], a["value"]) for a in curr_assets}

    new_assets = [a for a in curr_assets if (a["type"], a["value"]) not in prev_keys]
    removed = prev_keys - curr_keys

    assert {a["value"] for a in new_assets} == {"new.diff-assets.com"}
    assert removed == {("subdomain", "old.diff-assets.com")}
