import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.modules import search_providers as sp  # noqa: E402


def test_extract_domain_from_query():
    assert sp._extract_domain_from_query("site:example.com filetype:pdf") == "example.com"
    assert sp._extract_domain_from_query("site:api.example.com \"password\"") == "api.example.com"
    assert sp._extract_domain_from_query("intitle:\"index of\"") == ""


def test_hostname_matches_domain_exact_and_subdomain():
    assert sp._hostname_matches_domain("example.com", "example.com") is True
    assert sp._hostname_matches_domain("www.example.com", "example.com") is True
    assert sp._hostname_matches_domain("api.example.com", "example.com") is True
    assert sp._hostname_matches_domain("example.com", "www.example.com") is True


def test_hostname_matches_domain_rejects_unrelated_and_lookalike():
    assert sp._hostname_matches_domain("evil-example.com", "example.com") is False
    assert sp._hostname_matches_domain("example.com.evil.net", "example.com") is False
    assert sp._hostname_matches_domain("notexample.com", "example.com") is False
    assert sp._hostname_matches_domain("youtube.com", "example.com") is False


def test_resolve_ddg_redirect_extracts_real_url():
    wrapped = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fsecret.pdf&rut=abc123"
    assert sp._resolve_ddg_redirect(wrapped) == "https://example.com/secret.pdf"


def test_resolve_ddg_redirect_passthrough_when_not_wrapped():
    direct = "https://example.com/page"
    assert sp._resolve_ddg_redirect(direct) == direct


def test_count_matching_hrefs_filters_out_unrelated_domains():
    hrefs = [
        "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa.pdf",
        "//duckduckgo.com/l/?uddg=https%3A%2F%2Fsomeunrelatedsite.com%2Fb.pdf",
        "https://example.com/c.pdf",
        "https://another-unrelated.net/d.pdf",
    ]
    # das 4, só 2 são de fato do domínio pesquisado
    assert sp._count_matching_hrefs(hrefs, "example.com") == 2


def test_count_matching_hrefs_no_expected_domain_counts_all():
    hrefs = ["https://a.com/1", "https://b.com/2"]
    assert sp._count_matching_hrefs(hrefs, "") == 2


def test_build_all_engine_links_has_all_engines():
    links = sp.build_all_engine_links("site:example.com filetype:pdf")
    assert set(links.keys()) == {"duckduckgo", "google", "bing", "startpage", "yandex"}
    assert "example.com" in links["google"] or "example.com" in links["google"].replace("%3A", ":")


def test_extract_ddg_hrefs_works_regardless_of_attribute_order():
    # class ANTES de href (ordem que a regex antiga exigia)
    html_class_first = '<a class="result__a" href="https://example.com/a.pdf">A</a>'
    # href ANTES de class (a regex antiga falhava silenciosamente aqui —
    # esse foi o bug real por trás de contagens erradas)
    html_href_first = '<a href="https://example.com/b.pdf" class="result__a">B</a>'
    # múltiplas classes no mesmo atributo
    html_multi_class = '<a href="https://example.com/c.pdf" class="some-other result__a extra">C</a>'

    assert sp._extract_ddg_hrefs(html_class_first) == ["https://example.com/a.pdf"]
    assert sp._extract_ddg_hrefs(html_href_first) == ["https://example.com/b.pdf"], \
        "href antes de class não pode fazer a extração falhar"
    assert sp._extract_ddg_hrefs(html_multi_class) == ["https://example.com/c.pdf"]


def test_extract_ddg_hrefs_ignores_non_result_links():
    html = '<a href="https://ads.example.com/x" class="ad__a">Ad</a><a href="https://example.com/real.pdf" class="result__a">Real</a>'
    assert sp._extract_ddg_hrefs(html) == ["https://example.com/real.pdf"]


def test_extract_filetype_from_query():
    assert sp._extract_filetype_from_query("site:example.com filetype:pdf") == "pdf"
    assert sp._extract_filetype_from_query('site:example.com filetype:pdf "backup"') == "pdf"
    assert sp._extract_filetype_from_query("site:example.com intitle:\"index of\"") == ""


def test_url_matches_filetype_rejects_clear_mismatch():
    assert sp._url_matches_filetype("https://example.com/report.html", "pdf") is False
    assert sp._url_matches_filetype("https://example.com/file.pdf", "pdf") is True


def test_url_matches_filetype_lenient_when_no_extension_present():
    # link de download dinâmico sem extensão na URL — não temos como
    # refutar com segurança, não deve virar falso negativo
    assert sp._url_matches_filetype("https://example.com/download?id=42", "pdf") is True


def test_count_matching_hrefs_filters_by_filetype_too():
    hrefs = [
        "https://example.com/real.pdf",
        "https://example.com/fake.html",
        "https://example.com/dynamic-download",  # sem extensão, deve contar (lenient)
    ]
    assert sp._count_matching_hrefs(hrefs, "example.com", "pdf") == 2

