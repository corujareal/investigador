const ASSET_TYPE_LABELS = {
  domain: "Domínios", subdomain: "Subdomínios", ip: "IPs", url: "URLs",
  certificate: "Certificados", technology: "Tecnologias", service: "Serviços",
  organization: "Organizações",
};

const PROVIDER_STATUS_ICON = { OK: "✓", NO_RESULT: "○", UNAVAILABLE: "–", FAILED: "✗", TIMEOUT: "⏱" };
const PROVIDER_STATUS_COLOR = {
  OK: "var(--sev-low)", NO_RESULT: "var(--muted)", UNAVAILABLE: "var(--muted)",
  FAILED: "var(--sev-high)", TIMEOUT: "var(--sev-medium)",
};

const AttackSurfaceView = {
  cacheKey() { return APP_STATE.currentAnalysisId; },
  _typeFilter: "",

  async render() {
    if (!APP_STATE.currentAnalysisId) {
      return `
        <div class="view-header">
          <div>
            <div class="view-title">Attack Surface</div>
            <div class="view-subtitle">Visão consolidada e deduplicada de tudo que foi descoberto sobre o alvo</div>
          </div>
        </div>
        <div class="empty-state">
          Nenhuma análise carregada ainda.<br><br>
          <button class="btn btn-primary" onclick="navigateTo('website')">Iniciar uma análise em Website OSINT</button>
        </div>
      `;
    }

    let data;
    try {
      data = await API.getAnalysis(APP_STATE.currentAnalysisId, false);
    } catch (e) {
      return `<div class="empty-state">Não foi possível carregar: ${escapeHtml(e.message)}</div>`;
    }

    const assets = data.assets || [];
    const providerResults = data.provider_results || [];
    const evidenceList = data.evidence || [];
    const correlations = data.correlations || [];
    const summary = data.analysis.summary_json ? JSON.parse(data.analysis.summary_json) : {};

    const counts = {};
    assets.forEach(a => { counts[a.type] = (counts[a.type] || 0) + 1; });

    const coveragePct = summary.coverage ?? null;
    const graphResult = renderAssetGraph(assets, data.analysis.target);
    this._graphNodeMeta = graphResult.nodeMeta;

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Attack Surface</div>
          <div class="view-subtitle">Superfície pública de <strong>${escapeHtml(data.analysis.target)}</strong> — ${assets.length} ativos únicos (deduplicados entre fontes)</div>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Asset Graph <span style="font-weight:400; color:var(--muted); font-size:11.5px;">— clique num nó pra ver detalhes</span></div>
        <div class="card" style="display:flex; gap:16px; flex-wrap:wrap; align-items:flex-start;">
          <div style="flex:1; min-width:280px; display:flex; justify-content:center;">${graphResult.svg}</div>
          <div style="width:220px; flex-shrink:0;">
            <div id="graph-node-detail" class="empty-state" style="padding:16px; font-size:11.5px;">Clique num nó do grafo para ver os detalhes do ativo.</div>
            ${graphResult.overflowNotes.length ? `<div style="margin-top:10px; font-size:10.5px; color:var(--muted);">${graphResult.overflowNotes.map(n => `<div>• ${escapeHtml(n)}</div>`).join("")}</div>` : ""}
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Coverage</div>
        <div class="card">
          <div style="display:flex; align-items:center; gap:16px;">
            <div class="stat-value" style="font-size:32px;">${coveragePct === null ? "—" : coveragePct + "%"}</div>
            <div style="color:var(--muted); font-size:12.5px; flex:1;">
              ${summary.providers_completed ?? 0} de ${summary.providers_total ?? 0} providers completaram com sucesso (OK ou sem resultado).
              Coverage não é certeza — é a fração de fontes que responderam.
            </div>
          </div>
        </div>
      </div>

      <div class="section">
        <div class="section-title">Ativos por tipo</div>
        <div class="card-grid">
          ${Object.entries(ASSET_TYPE_LABELS).map(([type, label]) => `
            <div class="card stat-card" style="cursor:pointer;" onclick="AttackSurfaceView.filterType('${type}')">
              <div class="stat-label">${label.toUpperCase()}</div>
              <div class="stat-value small">${counts[type] || 0}</div>
            </div>
          `).join("")}
        </div>
      </div>

      <div class="section">
        <div class="section-title">Provider Health</div>
        <div class="card">
          ${providerResults.length ? `
          <table>
            <thead><tr><th>Provider</th><th>Categoria</th><th>Status</th><th>Latência</th><th>Erro</th></tr></thead>
            <tbody>
              ${providerResults.map(p => `
                <tr>
                  <td>${escapeHtml(p.provider)}</td>
                  <td style="color:var(--muted); font-size:11.5px;">${escapeHtml(p.category)}</td>
                  <td style="color:${PROVIDER_STATUS_COLOR[p.status] || 'var(--text)'}; font-weight:600;">
                    ${PROVIDER_STATUS_ICON[p.status] || "?"} ${escapeHtml(p.status)}
                  </td>
                  <td>${p.duration_ms} ms</td>
                  <td style="color:var(--muted); font-size:11.5px;">${escapeHtml(p.error || "—")}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
          ` : `<div class="empty-state">Nenhum provider rodou ainda para esta análise.</div>`}
        </div>
      </div>

      <div class="section">
        <div class="section-title">Ativos descobertos</div>
        <div class="card" style="margin-bottom:12px; display:flex; gap:8px; align-items:center;">
          <label style="margin:0;">Filtrar por tipo:</label>
          <select id="asset-type-filter" style="max-width:220px;">
            <option value="">Todos (${assets.length})</option>
            ${Object.entries(ASSET_TYPE_LABELS).map(([type, label]) =>
              `<option value="${type}" ${this._typeFilter === type ? "selected" : ""}>${label} (${counts[type] || 0})</option>`
            ).join("")}
          </select>
        </div>
        <div id="asset-table-area"></div>
      </div>

      <div class="section">
        <div class="section-title">Correlações <span style="font-weight:400; color:var(--muted); font-size:11.5px;">— tecnologias detectadas cruzadas com achados de dork consistentes</span></div>
        ${correlations.length ? correlations.map(c => `
          <div class="card" style="margin-bottom:10px; border-left: 3px solid var(--accent);">
            <div style="display:flex; align-items:center; gap:10px; margin-bottom:8px;">
              <strong>${escapeHtml(c.technology)}</strong>
              <span class="badge badge-INFO">${c.technology_confidence}% confiança</span>
              <span class="badge badge-MEDIUM">${c.related_findings.length} achado(s) relacionado(s)</span>
            </div>
            <p style="font-size:12.5px; color:var(--muted); margin:0 0 10px;">${escapeHtml(c.narrative)}</p>
            <table>
              <thead><tr><th>Consulta</th><th>Severidade</th><th>Resultados</th><th>Palavra-chave</th></tr></thead>
              <tbody>
                ${c.related_findings.map(f => `
                  <tr>
                    <td class="result-row-query">${escapeHtml(f.query)}</td>
                    <td><span class="badge badge-${f.severity}">${f.severity}</span></td>
                    <td>${f.result_count}</td>
                    <td style="color:var(--muted); font-size:11px;">${escapeHtml(f.matched_keyword)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `).join("") : `<div class="empty-state">Nenhuma correlação encontrada entre tecnologias detectadas e achados de dork nesta análise.</div>`}
      </div>

      <div class="section">
        <div class="section-title">Evidence Viewer <span style="font-weight:400; color:var(--muted); font-size:11.5px;">— de onde veio cada descoberta</span></div>
        ${evidenceList.length ? evidenceList.map((e, i) => {
          const detail = e.detail_json ? JSON.parse(e.detail_json) : {};
          const when = new Date(e.created_at * 1000).toLocaleString("pt-BR");
          const sourceBadge = e.source_kind === "OFFLINE_SOURCE"
            ? `<span class="badge badge-INFO">OFFLINE SOURCE</span>`
            : e.source_kind === "LIVE_PUBLIC_SOURCE"
              ? `<span class="badge badge-LOW">LIVE PUBLIC SOURCE</span>`
              : `<span class="badge badge-INFO">${escapeHtml(e.source_kind)}</span>`;
          return `
          <details class="card" style="margin-bottom:10px;">
            <summary style="cursor:pointer; display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
              <strong>${escapeHtml(e.module)}</strong>
              <span style="color:var(--muted); font-size:12px;">${escapeHtml(e.finding)}</span>
              ${sourceBadge}
              <span style="margin-left:auto; font-size:11px; color:var(--muted);">confiança: ${e.confidence}% · ${when}</span>
            </summary>
            <pre style="margin-top:10px; font-size:11px; color:var(--muted); background:var(--surface-2); padding:10px; border-radius:4px; overflow-x:auto; max-height:260px;">${escapeHtml(JSON.stringify(detail, null, 2))}</pre>
          </details>
        `;
        }).join("") : `<div class="empty-state">Nenhuma evidência registrada para esta análise ainda.</div>`}
      </div>
    `;
  },

  afterRender() {
    const select = document.getElementById("asset-type-filter");
    if (select) {
      select.addEventListener("change", () => {
        this._typeFilter = select.value;
        this.renderTable();
      });
    }
    this.renderTable();

    document.querySelectorAll(".graph-node").forEach(node => {
      node.addEventListener("click", () => {
        const meta = (this._graphNodeMeta || []).find(m => m.id === node.dataset.nodeId);
        const detailBox = document.getElementById("graph-node-detail");
        if (!meta || !detailBox) return;
        detailBox.classList.remove("empty-state");
        detailBox.innerHTML = `
          <div class="card" style="padding:12px;">
            <div style="font-size:10px; color:var(--muted); text-transform:uppercase;">${escapeHtml(ASSET_TYPE_LABELS[meta.type] || meta.type)}</div>
            <div style="font-family:var(--font-mono); font-size:12.5px; margin:4px 0 8px; word-break:break-all;">${escapeHtml(meta.value)}</div>
            <div style="font-size:11px; color:var(--muted);">Confiança: <strong style="color:var(--text);">${meta.confidence}%</strong></div>
            <div style="font-size:11px; color:var(--muted);">Status: <span class="badge badge-INFO">${escapeHtml(meta.status)}</span></div>
          </div>
        `;
      });
    });
  },

  filterType(type) {
    this._typeFilter = type;
    const select = document.getElementById("asset-type-filter");
    if (select) select.value = type;
    this.renderTable();
  },

  async renderTable() {
    const area = document.getElementById("asset-table-area");
    if (!area) return;
    let res;
    try {
      res = await API.getAssets(APP_STATE.currentAnalysisId, this._typeFilter || undefined);
    } catch (e) {
      area.innerHTML = `<div class="empty-state">Erro: ${escapeHtml(e.message)}</div>`;
      return;
    }
    const assets = res.assets || [];
    if (!assets.length) {
      area.innerHTML = `<div class="empty-state">Nenhum ativo desse tipo encontrado.</div>`;
      return;
    }
    area.innerHTML = `
      <table>
        <thead><tr><th>Tipo</th><th>Valor</th><th>Fonte(s)</th><th>Confiança</th><th>Status</th></tr></thead>
        <tbody>
          ${assets.map(a => `
            <tr>
              <td style="color:var(--muted); font-size:11.5px;">${escapeHtml(ASSET_TYPE_LABELS[a.type] || a.type)}</td>
              <td class="result-row-query">${escapeHtml(a.value)}</td>
              <td style="font-size:11.5px; color:var(--muted);">${escapeHtml(a.source)}</td>
              <td>${a.confidence}%</td>
              <td><span class="badge badge-${a.status === 'LIVE' ? 'LOW' : a.status === 'INACTIVE' ? 'HIGH' : 'INFO'}">${escapeHtml(a.status)}</span></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  },
};
