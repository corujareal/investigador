import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app import db  # noqa: E402


def test_upsert_asset_creates_new():
    aid = db.create_analysis("dedup-test.com")
    db.upsert_asset(aid, "ip", "203.0.113.10", "dns", confidence=90, status="UNVERIFIED")
    assets = db.list_assets(aid)
    assert len(assets) == 1
    assert assets[0]["value"] == "203.0.113.10"
    assert assets[0]["source"] == "dns"


def test_upsert_asset_dedupes_same_value():
    aid = db.create_analysis("dedup-test2.com")
    db.upsert_asset(aid, "subdomain", "api.dedup-test2.com", "dns", confidence=70)
    db.upsert_asset(aid, "subdomain", "api.dedup-test2.com", "crt.sh", confidence=90)
    assets = db.list_assets(aid, asset_type="subdomain")
    assert len(assets) == 1, "o mesmo ativo visto por duas fontes não deve virar duas linhas"
    merged = assets[0]
    assert merged["confidence"] == 90, "deve manter a MAIOR confiança observada"
    assert set(merged["source"].split(",")) == {"dns", "crt.sh"}, "deve acumular as fontes, não sobrescrever"


def test_count_assets_by_type():
    aid = db.create_analysis("dedup-test3.com")
    db.upsert_asset(aid, "ip", "203.0.113.1", "dns")
    db.upsert_asset(aid, "ip", "203.0.113.2", "dns")
    db.upsert_asset(aid, "technology", "nginx", "techfingerprint")
    counts = db.count_assets_by_type(aid)
    assert counts["ip"] == 2
    assert counts["technology"] == 1


def test_assets_scoped_per_analysis():
    aid1 = db.create_analysis("scope-a.com")
    aid2 = db.create_analysis("scope-b.com")
    db.upsert_asset(aid1, "domain", "scope-a.com", "target")
    db.upsert_asset(aid2, "domain", "scope-b.com", "target")
    assert len(db.list_assets(aid1)) == 1
    assert len(db.list_assets(aid2)) == 1
    assert db.list_assets(aid1)[0]["value"] == "scope-a.com"
