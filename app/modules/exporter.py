"""
Exportação de relatórios de análise para JSON, CSV, HTML e PDF.

O PDF é gerado a partir do HTML usando apenas bibliotecas Python puras
(sem dependência de motores de navegador externos), mantendo a instalação
leve e compatível com Arch/Debian/Termux.
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any, Dict, List


def to_json(report: Dict[str, Any]) -> bytes:
    return json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")


def to_csv(report: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["categoria", "severidade", "status", "query", "resultados", "search_url"])
    for r in report.get("dork_results", []):
        writer.writerow([r["category"], r["severity"], r["status"], r["query"], r["result_count"], r["search_url"]])
    return buf.getvalue().encode("utf-8")


def _html_escape(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def to_html(report: Dict[str, Any]) -> bytes:
    target = report.get("target", "")
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    rows = ""
    for r in report.get("dork_results", []):
        rows += (
            f"<tr><td>{_html_escape(r['category'])}</td>"
            f"<td class='sev-{r['severity'].lower()}'>{_html_escape(r['severity'])}</td>"
            f"<td>{_html_escape(r['query'])}</td>"
            f"<td>{r['result_count']}</td>"
            f"<td><a href='{_html_escape(r['search_url'])}' target='_blank'>abrir</a></td></tr>"
        )

    tech_rows = ""
    for t in report.get("technologies", []):
        tech_rows += (
            f"<tr><td>{_html_escape(t['technology'])}</td><td>{_html_escape(t['category'])}</td>"
            f"<td>{t['confidence']}%</td><td>{_html_escape(', '.join(t.get('evidence', [])))}</td></tr>"
        )

    subdomain_rows = "".join(
        f"<tr><td>{_html_escape(s['hostname'])}</td><td>{_html_escape(s['status'])}</td></tr>"
        for s in report.get("subdomains", [])
    )

    coverage = report.get("coverage", {})
    provider_rows = "".join(
        f"<tr><td>{_html_escape(p['provider'])}</td><td>{_html_escape(p['category'])}</td>"
        f"<td>{_html_escape(p['status'])}</td><td>{p['duration_ms']}ms</td>"
        f"<td>{_html_escape(p.get('error') or '—')}</td></tr>"
        for p in report.get("provider_results", [])
    )
    limitations_items = "".join(f"<li>{_html_escape(item)}</li>" for item in report.get("limitations", []))
    asset_counts = report.get("asset_counts", {})
    asset_rows = "".join(f"<tr><td>{_html_escape(k)}</td><td>{v}</td></tr>" for k, v in asset_counts.items())
    risk_summary = report.get("risk_summary", {})
    dork_summary = report.get("dork_summary", {})

    executive_summary = f"""
    <div class="exec-box">
      <p>Esta análise cobriu <strong>{_html_escape(target)}</strong>, identificando
      <strong>{sum(asset_counts.values())}</strong> ativos únicos e
      <strong>{dork_summary.get('results', 0)}</strong> dorks com potencial exposição
      (de {dork_summary.get('total_dorks', 0)} testados). A cobertura da análise foi de
      <strong>{coverage.get('percent', 0)}%</strong> ({coverage.get('completed', 0)} de
      {coverage.get('total', 0)} providers concluídos com sucesso). O Risk Score geral
      calculado foi <strong>{risk_summary.get('overall', 0)}/100</strong>
      ({risk_summary.get('high', 0)} achados de alto risco,
      {risk_summary.get('medium', 0)} de médio, {risk_summary.get('low', 0)} de baixo).</p>
      <p><strong>Todos os achados de dork listados abaixo são indicações automáticas
      ("potencial exposição"), não confirmações</strong> — a menos que tenham sido
      verificados manualmente e marcados como CONFIRMADO.</p>
    </div>
    """

    html = f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>Relatório Investigador — {_html_escape(target)}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0b0b10; color:#e6e6f0; margin:0; padding:32px; }}
h1,h2 {{ color:#b388ff; }}
table {{ width:100%; border-collapse:collapse; margin-bottom:32px; }}
th,td {{ border:1px solid #2a2a38; padding:8px 10px; font-size:13px; text-align:left; }}
th {{ background:#161620; }}
.sev-high {{ color:#ff5470; font-weight:bold; }}
.sev-medium {{ color:#ffb454; }}
.sev-low {{ color:#7ee787; }}
.sev-info {{ color:#7aa2f7; }}
.meta {{ color:#9aa0b4; margin-bottom:24px; }}
.exec-box {{ background:#161620; border-left:3px solid #b388ff; padding:14px 18px; margin-bottom:32px; font-size:14px; }}
.limitations {{ background:#241a12; border-left:3px solid #ffb454; padding:14px 18px; margin-bottom:32px; }}
.limitations li {{ margin-bottom:6px; font-size:13px; }}
</style></head>
<body>
<h1>Relatório de Análise OSINT</h1>
<div class="meta">Alvo: <strong>{_html_escape(target)}</strong> — Gerado em {generated} pelo Investigador</div>

<h2>Resumo Executivo</h2>
{executive_summary}

<h2>Ativos por Tipo</h2>
<table><tr><th>Tipo</th><th>Quantidade</th></tr>
{asset_rows}
</table>

<h2>Coverage / Provider Health</h2>
<table><tr><th>Provider</th><th>Categoria</th><th>Status</th><th>Latência</th><th>Erro</th></tr>
{provider_rows}
</table>

<h2>Estatísticas de Dorks</h2>
<table>
<tr><th>Total de dorks</th><th>Analisados</th><th>Com resultado</th><th>Sem resultado</th></tr>
<tr><td>{dork_summary.get('total_dorks', 0)}</td>
<td>{dork_summary.get('analyzed', 0)}</td>
<td>{dork_summary.get('results', 0)}</td>
<td>{dork_summary.get('no_results', 0)}</td></tr>
</table>

<h2>Resultados de Dorks (Potencial Exposição)</h2>
<table><tr><th>Categoria</th><th>Severidade</th><th>Consulta</th><th>Resultados</th><th>Link</th></tr>
{rows}
</table>

<h2>Tecnologias Detectadas</h2>
<table><tr><th>Tecnologia</th><th>Categoria</th><th>Confiança</th><th>Evidência</th></tr>
{tech_rows}
</table>

<h2>Subdomínios</h2>
<table><tr><th>Host</th><th>Status</th></tr>
{subdomain_rows}
</table>

<h2>Limitations</h2>
<div class="limitations"><ul>
{limitations_items}
</ul></div>

</body></html>"""
    return html.encode("utf-8")


def _sanitize_pdf_text(text: str, limit: int = 90) -> str:
    """fpdf2 (fonte padrão Helvetica) só suporta latin-1; substitui caracteres
    fora do conjunto para nunca quebrar a geração do PDF."""
    text = str(text)[:limit]
    return text.encode("latin-1", errors="replace").decode("latin-1")


def to_pdf(report: Dict[str, Any]) -> bytes:
    """Gera um PDF simples e legível usando fpdf2 — biblioteca pura em Python,
    sem extensões nativas, o que garante instalação sem compilação em
    Arch, Debian e Termux."""
    from fpdf import FPDF

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(91, 42, 134)
    pdf.cell(0, 10, _sanitize_pdf_text(f"Relatorio OSINT - {report.get('target', '')}"), ln=1)

    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, _sanitize_pdf_text(f"Gerado em {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"), ln=1)
    pdf.ln(4)

    coverage = report.get("coverage", {})
    risk_summary = report.get("risk_summary", {})
    asset_counts = report.get("asset_counts", {})
    summary = report.get("dork_summary", {})

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(0, 8, "Resumo Executivo", ln=1)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 5.5, _sanitize_pdf_text(
        f"Alvo com {sum(asset_counts.values())} ativos unicos e {summary.get('results', 0)} dorks com "
        f"potencial exposicao (de {summary.get('total_dorks', 0)} testados). Cobertura: {coverage.get('percent', 0)}% "
        f"({coverage.get('completed', 0)}/{coverage.get('total', 0)} providers OK). Risk Score geral: "
        f"{risk_summary.get('overall', 0)}/100 ({risk_summary.get('high', 0)} alto, {risk_summary.get('medium', 0)} "
        f"medio, {risk_summary.get('low', 0)} baixo). Todos os achados de dork sao POTENCIAIS (indicacao "
        f"automatica), nao confirmados, a menos que marcados como CONFIRMADO no Modo Manual.", 500
    ))
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Coverage / Provider Health", ln=1)
    pdf.set_font("Helvetica", "B", 8)
    for w, h in zip([35, 30, 30, 25, 70], ["Provider", "Categoria", "Status", "Latencia", "Erro"]):
        pdf.cell(w, 7, h, border=1)
    pdf.ln()
    pdf.set_font("Helvetica", "", 7.5)
    for p in report.get("provider_results", []):
        pdf.cell(35, 6, _sanitize_pdf_text(p["provider"], 24), border=1)
        pdf.cell(30, 6, _sanitize_pdf_text(p["category"], 20), border=1)
        pdf.cell(30, 6, _sanitize_pdf_text(p["status"], 20), border=1)
        pdf.cell(25, 6, _sanitize_pdf_text(f"{p['duration_ms']}ms", 15), border=1)
        pdf.cell(70, 6, _sanitize_pdf_text(p.get("error") or "-", 55), border=1)
        pdf.ln()
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Estatisticas de Dorks", ln=1)
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(0, 6, _sanitize_pdf_text(
        f"Total: {summary.get('total_dorks', 0)}  |  Analisados: {summary.get('analyzed', 0)}  |  "
        f"Com resultado: {summary.get('results', 0)}  |  Sem resultado: {summary.get('no_results', 0)}"
    ), ln=1)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Resultados de Dorks (top 150)", ln=1)
    pdf.set_font("Helvetica", "B", 8)
    col_widths = [28, 22, 110, 20]
    headers = ["Categoria", "Severidade", "Consulta", "Resultados"]
    for w, h in zip(col_widths, headers):
        pdf.cell(w, 7, h, border=1)
    pdf.ln()
    pdf.set_font("Helvetica", "", 7.5)
    for r in report.get("dork_results", [])[:150]:
        pdf.cell(col_widths[0], 6, _sanitize_pdf_text(r["category"], 20), border=1)
        pdf.cell(col_widths[1], 6, _sanitize_pdf_text(r["severity"], 14), border=1)
        pdf.cell(col_widths[2], 6, _sanitize_pdf_text(r["query"], 78), border=1)
        pdf.cell(col_widths[3], 6, _sanitize_pdf_text(str(r["result_count"]), 10), border=1)
        pdf.ln()

    technologies = report.get("technologies", [])
    if technologies:
        pdf.ln(6)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Tecnologias Detectadas", ln=1)
        pdf.set_font("Helvetica", "", 8.5)
        for t in technologies[:50]:
            pdf.cell(0, 6, _sanitize_pdf_text(f"- {t['technology']} ({t['category']}) - confianca {t['confidence']}%", 110), ln=1)

    limitations = report.get("limitations", [])
    if limitations:
        pdf.ln(6)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(150, 100, 20)
        pdf.cell(0, 8, "Limitations", ln=1)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_text_color(60, 60, 60)
        for item in limitations:
            pdf.multi_cell(0, 5.5, _sanitize_pdf_text(f"- {item}", 500))

    return bytes(pdf.output(dest="S"))
