import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import normalizer  # noqa: E402


def _danger_for(raw: str):
    return normalizer.is_dangerous_target(normalizer.normalize_target(raw))


def test_loopback_ip_is_blocked():
    assert _danger_for("127.0.0.1") is not None


def test_localhost_hostname_is_blocked():
    assert _danger_for("http://localhost") is not None
    assert _danger_for("http://localhost:8080") is not None


def test_private_network_ip_is_blocked():
    assert _danger_for("192.168.1.10") is not None
    assert _danger_for("10.0.0.5") is not None
    assert _danger_for("172.16.0.1") is not None


def test_cloud_metadata_link_local_is_blocked():
    assert _danger_for("169.254.169.254") is not None


def test_ipv6_loopback_is_blocked():
    assert _danger_for("::1") is not None


def test_public_domain_is_not_blocked():
    assert _danger_for("https://example.com") is None


def test_public_ip_is_not_blocked():
    assert _danger_for("8.8.8.8") is None


# --- SSRF pós-resolução DNS -------------------------------------------
# Um domínio público e válido pode resolver para um endereço interno.
# Checar só o que o usuário digitou não é suficiente.

def test_resolved_loopback_ip_is_blocked():
    assert normalizer.is_dangerous_ip("127.0.0.1") is not None


def test_resolved_private_ip_is_blocked():
    assert normalizer.is_dangerous_ip("192.168.0.50") is not None
    assert normalizer.is_dangerous_ip("10.1.2.3") is not None


def test_resolved_cloud_metadata_ip_is_blocked():
    assert normalizer.is_dangerous_ip("169.254.169.254") is not None


def test_resolved_public_ip_is_allowed():
    assert normalizer.is_dangerous_ip("93.184.216.34") is None


def test_any_resolved_ip_dangerous_catches_mixed_list():
    # Um domínio pode resolver para vários IPs — se QUALQUER um for
    # interno, tem que bloquear.
    assert normalizer.any_resolved_ip_is_dangerous(["93.184.216.34", "127.0.0.1"]) is not None


def test_any_resolved_ip_dangerous_allows_all_public():
    assert normalizer.any_resolved_ip_is_dangerous(["93.184.216.34", "8.8.8.8"]) is None


def test_any_resolved_ip_dangerous_empty_list():
    assert normalizer.any_resolved_ip_is_dangerous([]) is None


def test_invalid_ip_string_does_not_crash():
    assert normalizer.is_dangerous_ip("not-an-ip") is None
