import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.modules import dork_engine  # noqa: E402


def test_load_all_dorks_returns_thousands():
    dorks = dork_engine.load_all_dorks()
    assert len(dorks) >= 1000, "A base de dorks deve conter milhares de entradas."


def test_dork_ids_are_unique():
    dorks = dork_engine.load_all_dorks()
    ids = [d.id for d in dorks]
    assert len(ids) == len(set(ids)), "IDs de dorks devem ser únicos."


def test_render_query_replaces_domain():
    query = dork_engine._render_query("site:{DOMAIN} filetype:pdf", "exemplo.com")
    assert query == "site:exemplo.com filetype:pdf"


def test_categories_present():
    categories = dork_engine.list_categories()
    for expected in ["files", "exposure", "credentials", "paste-sites", "vulnerabilities"]:
        assert expected in categories
