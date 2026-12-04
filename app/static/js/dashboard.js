const DashboardView = {
  cacheKey() { return APP_STATE.currentAnalysisId; },

  async render() {
    if (!APP_STATE.currentAnalysisId) {
      return `
        <div class="view-header">
          <div>
            <div class="view-title">Dashboard</div>
            <div class="view-subtitle">Visão geral da última análise executada</div>
          </div>
        </div>
        <div class="empty-state">
          Nenhuma análise carregada ainda.<br><br>
          <button class="btn btn-primary" onclick="navigateTo('website')">Iniciar nova análise em Website OSINT</button>
        </div>
      `;
    }

    let data;
    try {
      data = await API.getAnalysis(APP_STATE.currentAnalysisId, false);
    } catch (e) {
      return `<div class="empty-state">Não foi possível carregar a análise: ${escapeHtml(e.message)}</div>`;
    }

    const summary = data.analysis.summary_json ? JSON.parse(data.analysis.summary_json) : {};
    const evidence = data.evidence || [];
    const dns = evidence.find(e => e.module === "dns");
    const whois = evidence.find(e => e.module === "whois_rdap");
    const tech = evidence.find(e => e.module === "techfingerprint");
    const subs = evidence.find(e => e.module === "subdomains");

    const dnsDetail = dns ? JSON.parse(dns.detail_json) : {};
    const whoisDetail = whois ? JSON.parse(whois.detail_json) : {};
    const techDetail = tech ? JSON.parse(tech.detail_json) : { findings: [] };
    const subsDetail = subs ? JSON.parse(subs.detail_json) : { entries: [] };
    const findings = (techDetail.findings || []).slice().sort((a, b) => b.confidence - a.confidence);

    let diff = null;
    try {
      diff = await API.get(`/api/target/analyze/${APP_STATE.currentAnalysisId}/diff`);
    } catch (e) { /* seção de diff só não aparece se falhar */ }

    const bySeverity = summary.by_severity || {};

    const severityChartData = [
      { label: "HIGH", value: bySeverity.HIGH ?? 0, color: "var(--sev-high)" },
      { label: "MEDIUM", value: bySeverity.MEDIUM ?? 0, color: "var(--sev-medium)" },
      { label: "LOW", value: bySeverity.LOW ?? 0, color: "var(--sev-low)" },
      { label: "INFO", value: bySeverity.INFO ?? 0, color: "var(--sev-info)" },
    ];

    const assetCounts = {};
    (data.assets || []).forEach(a => { assetCounts[a.type] = (assetCounts[a.type] || 0) + 1; });
    const assetTypeColors = {
      domain: "var(--accent)", subdomain: "#4d8dff", ip: "#3ce682", technology: "#f2cf3a",
      organization: "#ff6ec7", url: "#ff9d4d", certificate: "#3ce6e0", service: "#9152ff",
    };
    const assetTypeChartData = Object.entries(assetCounts).map(([type, value]) => ({
      label: (typeof ASSET_TYPE_LABELS !== "undefined" && ASSET_TYPE_LABELS[type]) || type, value, color: assetTypeColors[type] || "var(--muted)",
    }));

    const providerLatencyData = (data.provider_results || []).map(p => ({
      label: p.provider, value: p.duration_ms, displayValue: `${p.duration_ms}ms`,
      color: p.status === "OK" || p.status === "NO_RESULT" ? "var(--sev-low)" : p.status === "TIMEOUT" ? "var(--sev-medium)" : "var(--sev-high)",
    }));

    const riskSummary = data.risk_summary || { overall: 0, high: 0, medium: 0, low: 0 };


    const stages = ["started", "dns", "whois", "technology", "subdomains", "dorks", "done"];
    const stageLabels = {
      started: "Scan iniciado", dns: "Alvo normalizado / DNS resolvido", whois: "WHOIS / RDAP",
      technology: "Detecção de tecnologia", subdomains: "Dork engine (subdomínios)", dorks: "Dork engine",
      done: "Resultados",
    };

    const fmtDate = (d) => {
      if (!d) return "—";
      const parsed = new Date(d);
      return isNaN(parsed) ? escapeHtml(d) : parsed.toLocaleDateString("pt-BR");
    };

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Dashboard</div>
          <div class="view-subtitle">Análise de <strong>${escapeHtml(data.analysis.target)}</strong> — status: ${escapeHtml(data.analysis.status)}</div>
        </div>
        <div>
          <button class="btn" onclick="navigateTo('website')">Nova análise</button>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Alvo</div>
        <div class="card-grid">
          <div class="card stat-card">
            <div class="stat-label">DOMAIN</div>
            <div class="stat-value small">${escapeHtml(data.analysis.target)}</div>
          </div>
          <div class="card stat-card">
            <div class="stat-label">IPV4</div>
            <div class="stat-value small">${(dnsDetail.ipv4 || []).join(", ") || "—"}</div>
          </div>
          <div class="card stat-card">
            <div class="stat-label">TECHNOLOGIES</div>
            <div class="stat-value small">${findings.length}</div>
          </div>
          <div class="card stat-card">
            <div class="stat-label">SUBDOMAINS</div>
            <div class="stat-value small">${(subsDetail.entries || []).length}</div>
          </div>
        </div>
      </div>

      <div class="grid-2">
        <div class="section">
          <div class="section-title">WHOIS / RDAP</div>
          <div class="card">
            ${whoisDetail.error ? `<div class="empty-state">${escapeHtml(whoisDetail.error)}</div>` : `
            <table>
              <tbody>
                <tr><th>Registrar</th><td>${escapeHtml(whoisDetail.registrar || "—")}</td></tr>
                <tr><th>Registro</th><td>${fmtDate(whoisDetail.registration_date)}</td></tr>
                <tr><th>Expiração</th><td>${fmtDate(whoisDetail.expiration_date)}</td></tr>
                <tr><th>Última atualização</th><td>${fmtDate(whoisDetail.updated_date)}</td></tr>
                <tr><th>Nameservers</th><td>${(whoisDetail.nameservers || []).map(escapeHtml).join("<br>") || "—"}</td></tr>
                <tr><th>Status</th><td>${(whoisDetail.status || []).map(escapeHtml).join("<br>") || "—"}</td></tr>
                <tr><th>Fonte</th><td><span class="badge badge-INFO">${escapeHtml(whoisDetail.raw_source || "—")}</span></td></tr>
              </tbody>
            </table>
            `}
          </div>
        </div>

        <div class="section">
          <div class="section-title">Tecnologias detectadas</div>
          <div class="card" style="max-height:320px; overflow-y:auto;">
            ${findings.length ? `
            <table>
              <thead><tr><th>Tecnologia</th><th>Categoria</th><th>Confiança</th><th>Evidência</th></tr></thead>
              <tbody>
                ${findings.map(f => `
                  <tr>
                    <td><strong>${escapeHtml(f.technology)}</strong></td>
                    <td>${escapeHtml(f.category)}</td>
                    <td>${f.confidence}%</td>
                    <td style="font-size:11px; color:var(--muted);">${(f.evidence || []).map(escapeHtml).join(", ")}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
            ` : `<div class="empty-state">Nenhuma tecnologia identificada com confiança suficiente.${techDetail.error ? `<br>${escapeHtml(techDetail.error)}` : ""}</div>`}
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Dork Scan</div>
        <div class="card-grid">
          <div class="card stat-card"><div class="stat-label">TOTAL DORKS</div><div class="stat-value">${summary.total_dorks ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">ANALYZED</div><div class="stat-value">${summary.analyzed ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">RESULTS</div><div class="stat-value">${summary.results ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">HIGH</div><div class="stat-value" style="color:var(--sev-high)">${bySeverity.HIGH ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">MEDIUM</div><div class="stat-value" style="color:var(--sev-medium)">${bySeverity.MEDIUM ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">LOW / INFO</div><div class="stat-value" style="color:var(--sev-low)">${(bySeverity.LOW ?? 0) + (bySeverity.INFO ?? 0)}</div></div>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Gráficos <span style="font-weight:400; color:var(--muted); font-size:11.5px;">— dados reais desta análise, não decorativos</span></div>
        <div class="card-grid" style="grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));">
          <div class="card">
            <div class="stat-label" style="margin-bottom:10px;">Achados por severidade</div>
            ${severityChartData.some(d => d.value > 0)
              ? renderBarChart(severityChartData, { height: 120 })
              : `<div class="empty-state" style="padding:20px;">Sem achados ainda.</div>`}
          </div>
          <div class="card" style="display:flex; gap:14px; align-items:center;">
            <div>
              <div class="stat-label" style="margin-bottom:10px;">Ativos por tipo</div>
              ${renderDonutChart(assetTypeChartData)}
            </div>
            <div style="flex:1; min-width:0;">${renderLegend(assetTypeChartData.filter(d => d.value > 0))}</div>
          </div>
          <div class="card">
            <div class="stat-label" style="margin-bottom:10px;">Latência por provider</div>
            ${providerLatencyData.length
              ? renderHBarChart(providerLatencyData, { rowHeight: 24 })
              : `<div class="empty-state" style="padding:20px;">Nenhum provider rodou ainda.</div>`}
          </div>
          <div class="card" style="display:flex; flex-direction:column; align-items:center;">
            <div class="stat-label" style="margin-bottom:6px; align-self:flex-start;">Risk Score geral</div>
            ${renderGauge(riskSummary.overall || 0, 100, { color: (riskSummary.overall || 0) >= 70 ? "var(--sev-high)" : (riskSummary.overall || 0) >= 40 ? "var(--sev-medium)" : "var(--sev-low)" })}
            <div style="font-size:10.5px; color:var(--muted); text-align:center;">${riskSummary.high || 0} alto · ${riskSummary.medium || 0} médio · ${riskSummary.low || 0} baixo</div>
          </div>
        </div>
      </div>

      ${diff && diff.has_previous ? `
      <div class="section">
        <div class="section-title">O que mudou desde o scan anterior</div>
        <div class="card">
          <div class="card-grid" style="margin-bottom: ${diff.new_assets.length || diff.removed_assets.length ? '14px' : '0'};">
            <div class="stat-card"><div class="stat-label">NOVOS ATIVOS</div><div class="stat-value small" style="color:var(--sev-low);">+${diff.new_assets.length}</div></div>
            <div class="stat-card"><div class="stat-label">ATIVOS REMOVIDOS</div><div class="stat-value small" style="color:var(--sev-high);">-${diff.removed_assets.length}</div></div>
            <div class="stat-card"><div class="stat-label">NOVOS ACHADOS</div><div class="stat-value small" style="color:var(--sev-medium);">+${diff.new_findings.length}</div></div>
            <div class="stat-card"><div class="stat-label">ACHADOS RESOLVIDOS</div><div class="stat-value small">${diff.resolved_findings_count}</div></div>
          </div>
          ${diff.new_assets.length ? `<div style="font-size:12px; color:var(--muted); margin-top:8px;">Novos: ${diff.new_assets.slice(0, 8).map(a => escapeHtml(a.value)).join(", ")}${diff.new_assets.length > 8 ? "..." : ""}</div>` : ""}
        </div>
      </div>
      ` : ""}

      <div class="grid-2">
        <div class="section">
          <div class="section-title">Linha do tempo</div>
          <div class="card timeline">
            ${stages.map(s => `<div class="timeline-step done"><span class="timeline-dot"></span>${stageLabels[s]}</div>`).join("")}
          </div>
        </div>
        <div class="section">
          <div class="section-title">Ações</div>
          <div class="card" style="display:flex; flex-direction:column; gap:10px;">
            <button class="btn" onclick="navigateTo('website')">Ver resultados detalhados dos dorks</button>
            <button class="btn" onclick="navigateTo('attacksurface')">Ver Attack Surface completa</button>
            <a class="btn" style="text-align:center; text-decoration:none;" href="${API.exportUrl(APP_STATE.currentAnalysisId, 'json')}" download>Exportar JSON</a>
            <a class="btn" style="text-align:center; text-decoration:none;" href="${API.exportUrl(APP_STATE.currentAnalysisId, 'html')}" download>Exportar HTML</a>
            <a class="btn" style="text-align:center; text-decoration:none;" href="${API.exportUrl(APP_STATE.currentAnalysisId, 'pdf')}" download>Exportar PDF</a>
          </div>
        </div>
      </div>
    `;
  },
};
