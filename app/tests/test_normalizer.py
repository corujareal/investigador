import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.modules.normalizer import normalize_target  # noqa: E402


def test_https_url():
    r = normalize_target("https://site.com")
    assert r.target_type == "domain"
    assert r.domain == "site.com"
    assert r.protocol == "https"


def test_http_with_path():
    r = normalize_target("http://site.com/qualquer/caminho")
    assert r.domain == "site.com"
    assert r.path == "/qualquer/caminho"


def test_www_stripped():
    r = normalize_target("https://www.site.com")
    assert r.domain == "site.com"


def test_bare_domain():
    r = normalize_target("cash.app")
    assert r.domain == "cash.app"


def test_ipv4():
    r = normalize_target("192.0.2.10")
    assert r.target_type == "ipv4"
    assert r.ip == "192.0.2.10"


def test_subdomain_split():
    r = normalize_target("https://api.site.com")
    assert r.domain == "site.com"
    assert r.subdomain == "api"


def test_compound_tld():
    r = normalize_target("https://loja.exemplo.com.br")
    assert r.domain == "exemplo.com.br"
    assert r.subdomain == "loja"


def test_invalid_input():
    r = normalize_target("")
    assert r.target_type == "invalid"


def test_invalid_host():
    r = normalize_target("http://###")
    assert r.target_type == "invalid"
