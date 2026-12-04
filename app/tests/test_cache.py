import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import cache  # noqa: E402
from app import db  # noqa: E402


def test_cache_miss_when_nothing_stored():
    assert cache.get_cached("dns", "never-cached-xyz.com") is None


def test_cache_hit_returns_stored_data():
    cache.set_cached("dns", "cache-hit-test.com", {"ipv4": ["1.2.3.4"]}, ttl_seconds=3600)
    result = cache.get_cached("dns", "cache-hit-test.com")
    assert result == {"ipv4": ["1.2.3.4"]}


def test_cache_expired_entry_is_a_miss():
    cache.set_cached("dns", "expired-test.com", {"ipv4": ["9.9.9.9"]}, ttl_seconds=-1)  # já nasce expirado
    assert cache.get_cached("dns", "expired-test.com") is None


def test_cache_is_scoped_per_category():
    cache.set_cached("dns", "scoped-test.com", {"a": 1}, ttl_seconds=3600)
    assert cache.get_cached("technology", "scoped-test.com") is None


def test_cache_is_case_insensitive_for_target():
    cache.set_cached("dns", "CaseTest.com", {"a": 1}, ttl_seconds=3600)
    assert cache.get_cached("dns", "casetest.com") == {"a": 1}


def test_set_cached_overwrites_previous_entry():
    cache.set_cached("whois", "overwrite-test.com", {"registrar": "old"}, ttl_seconds=3600)
    cache.set_cached("whois", "overwrite-test.com", {"registrar": "new"}, ttl_seconds=3600)
    assert cache.get_cached("whois", "overwrite-test.com") == {"registrar": "new"}


def test_default_ttl_used_when_not_specified():
    cache.set_cached("subdomains", "default-ttl-test.com", {"entries": []})
    age = cache.cache_age_seconds("subdomains", "default-ttl-test.com")
    assert age is not None and age < 5


def test_clear_cache_by_category():
    cache.set_cached("dns", "clear-test-a.com", {"a": 1}, ttl_seconds=3600)
    cache.set_cached("technology", "clear-test-b.com", {"b": 1}, ttl_seconds=3600)
    db.clear_cache("dns")
    assert cache.get_cached("dns", "clear-test-a.com") is None
    assert cache.get_cached("technology", "clear-test-b.com") is not None


def test_cache_stats_reports_entries_per_category():
    db.clear_cache()
    cache.set_cached("dns", "stats-test-1.com", {"a": 1}, ttl_seconds=3600)
    cache.set_cached("dns", "stats-test-2.com", {"a": 1}, ttl_seconds=3600)
    stats = db.cache_stats()
    assert stats["dns"]["entries"] == 2
