const WebsiteView = {
  _polling: null,
  _categoryCounts: {},
  _settings: null,
  _lastAnalysisId: null,

  cacheKey() { return APP_STATE.currentAnalysisId; },

  async render() {
    let categoryCounts = {};
    try {
      const res = await API.listDorks();
      for (const d of (res.dorks || [])) {
        categoryCounts[d.category] = (categoryCounts[d.category] || 0) + 1;
      }
    } catch (e) { /* segue sem categorias, usa todas */ }
    this._categoryCounts = categoryCounts;

    try { this._settings = await API.getSettings(); } catch (e) { this._settings = {}; }

    const categories = Object.keys(categoryCounts).sort();
    const totalDorks = Object.values(categoryCounts).reduce((a, b) => a + b, 0);

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Website OSINT</div>
          <div class="view-subtitle">Normalização de alvo, DNS/IP intelligence, WHOIS/RDAP, fingerprinting e Dork Engine</div>
        </div>
      </div>

      <div class="target-form">
        <input type="text" id="target-input" placeholder="https://exemplo.com, exemplo.com ou 192.0.2.10" />
        <button class="btn btn-primary" id="btn-analyze">Analisar</button>
        <button class="btn" id="btn-test-connection" title="Faz 1 consulta de teste e diz na hora se o provedor está bloqueado">Testar conexão</button>
      </div>

      <div id="connection-test-result"></div>

      <details class="card" style="margin-bottom:10px;" open>
        <summary style="cursor:pointer; color:var(--muted); font-size:12.5px;">Categorias de dorks habilitadas (${categories.length} categorias, ${totalDorks} dorks no total)</summary>
        <div style="display:flex; gap:8px; margin: 12px 0 6px;">
          <button class="btn btn-ghost" id="btn-select-all-cats" style="font-size:11.5px; padding:6px 10px;">Adicionar todos</button>
          <button class="btn btn-ghost" id="btn-select-none-cats" style="font-size:11.5px; padding:6px 10px;">Remover todos</button>
        </div>
        <div style="display:grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap:6px;">
          ${categories.map(c => `
            <label class="checkbox-row">
              <input type="checkbox" class="cat-checkbox" value="${escapeHtml(c)}" checked /> ${escapeHtml(c)} <span style="color:var(--muted);">(${categoryCounts[c]})</span>
            </label>
          `).join("")}
        </div>
      </details>

      <div id="scan-estimate" class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent; margin-bottom:20px;"></div>

      <div id="scan-progress-area"></div>
      <div id="scan-results-area"></div>
    `;
  },

  afterRender() {
    document.getElementById("btn-analyze").addEventListener("click", () => WebsiteView.startScan());
    document.getElementById("target-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") WebsiteView.startScan();
    });
    document.getElementById("btn-test-connection").addEventListener("click", () => WebsiteView.testConnection());
    document.getElementById("btn-select-all-cats").addEventListener("click", () => {
      document.querySelectorAll(".cat-checkbox").forEach(cb => { cb.checked = true; });
      this.updateEstimate();
    });
    document.getElementById("btn-select-none-cats").addEventListener("click", () => {
      document.querySelectorAll(".cat-checkbox").forEach(cb => { cb.checked = false; });
      this.updateEstimate();
    });
    document.querySelectorAll(".cat-checkbox").forEach(cb => {
      cb.addEventListener("change", () => WebsiteView.updateEstimate());
    });
    this.updateEstimate();

    // Se chegamos nesta view com uma análise já selecionada (ex.: vindo do
    // Histórico ou do Dashboard), mostra os resultados dela direto, sem
    // precisar rodar nada de novo.
    if (APP_STATE.currentAnalysisId) {
      if (APP_STATE.currentTarget) {
        const input = document.getElementById("target-input");
        if (input) input.value = APP_STATE.currentTarget;
      }
      this.loadResults(APP_STATE.currentAnalysisId, { skipPolling: true });
    }
  },

  async testConnection() {
    const area = document.getElementById("connection-test-result");
    area.innerHTML = `<div class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent;">Testando...</div>`;
    try {
      const res = await API.post("/api/settings/test-connection");
      const cls = res.ok ? "" : "limitation-note";
      const color = res.ok ? "var(--sev-low)" : "var(--sev-high)";
      area.innerHTML = `<div class="limitation-note" style="color:${color}; border-color:${color}; background:transparent;">
        ${res.ok ? "✓" : "✗"} ${escapeHtml(res.message)}
      </div>`;
    } catch (e) {
      area.innerHTML = `<div class="limitation-note">Erro ao testar: ${escapeHtml(e.message)}</div>`;
    }
  },

  updateEstimate() {
    const el = document.getElementById("scan-estimate");
    if (!el) return;
    const selected = this.getSelectedCategories();
    let count;
    if (selected[0] === "*") {
      count = Object.values(this._categoryCounts).reduce((a, b) => a + b, 0);
    } else {
      count = selected.reduce((sum, c) => sum + (this._categoryCounts[c] || 0), 0);
    }
    const provider = (this._settings && this._settings.search_provider) || "duckduckgo";
    if (provider === "none" || count === 0) {
      el.textContent = count === 0 ? "Nenhuma categoria selecionada." : `${count} dorks selecionados — verificação desativada (só gera os links).`;
      el.style.color = "var(--muted)";
      return;
    }
    const concurrency = (this._settings && this._settings.max_concurrent_requests) || 1;
    const delayMs = (this._settings && this._settings.request_delay_ms) || 1500;
    const estSeconds = Math.ceil((count / concurrency) * (delayMs / 1000 + 0.4));
    const estLabel = estSeconds < 60 ? `~${estSeconds}s` : `~${Math.ceil(estSeconds / 60)}min`;
    const engineLabel = provider === "duckduckgo" ? "DuckDuckGo" : provider;

    if (count > 600) {
      el.style.color = "var(--sev-medium)";
      el.textContent = `${count} dorks selecionados — tempo estimado: ${estLabel} via ${engineLabel}. Isso é bastante volume para um provedor sem API: buscadores tendem a limitar/bloquear bem antes disso. Considere selecionar menos categorias, ou usar o Modo Manual para volumes grandes.`;
    } else {
      el.style.color = "var(--muted)";
      el.textContent = `${count} dorks selecionados — tempo estimado: ${estLabel} via ${engineLabel} (ritmo deliberadamente lento para não ser bloqueado). Você pode pausar a qualquer momento.`;
    }
  },

  getSelectedCategories() {
    const boxes = document.querySelectorAll(".cat-checkbox");
    const all = Array.from(boxes);
    const checked = all.filter(b => b.checked).map(b => b.value);
    if (checked.length === all.length) return ["*"];
    return checked;
  },

  async startScan() {
    const input = document.getElementById("target-input");
    const target = input.value.trim();
    if (!target) { showToast("Informe um domínio, URL ou IP.", true); return; }

    const categories = this.getSelectedCategories();
    if (categories.length === 0) { showToast("Selecione ao menos uma categoria de dorks.", true); return; }

    const progressArea = document.getElementById("scan-progress-area");
    const resultsArea = document.getElementById("scan-results-area");
    resultsArea.innerHTML = "";
    progressArea.innerHTML = `<div class="empty-state">Normalizando alvo e iniciando pipeline...</div>`;

    let started;
    try {
      started = await API.analyzeTarget(target, categories);
    } catch (e) {
      progressArea.innerHTML = `<div class="empty-state">Erro: ${escapeHtml(e.message)}</div>`;
      return;
    }

    APP_STATE.currentAnalysisId = started.analysis_id;
    APP_STATE.currentTarget = started.target;
    refreshViewCacheKey("website"); // evita que a própria troca de análise force um re-render desta view
    setTopbarTarget(started.target);

    this.pollProgress(started.analysis_id);
  },

  pollProgress(analysisId) {
    if (this._polling) clearInterval(this._polling);
    const progressArea = document.getElementById("scan-progress-area");
    const stageLabels = {
      started: "Scan iniciado", dns: "Resolução de DNS/IP", whois: "Consultando WHOIS/RDAP",
      technology: "Technology Fingerprinting", subdomains: "Descoberta de subdomínios",
      dorks: "Executando Dork Engine", done: "Concluído", error: "Erro",
    };

    const renderControls = (progress) => `
      <div style="display:flex; gap:8px; margin-top:10px;">
        ${progress.can_pause && !progress.paused ? `<button class="btn" id="btn-pause-scan">⏸ Pausar</button>` : ""}
        ${progress.can_pause && progress.paused ? `<button class="btn btn-primary" id="btn-resume-scan">▶ Retomar</button>` : ""}
        ${progress.can_pause ? `<button class="btn btn-ghost" id="btn-stop-scan">⏹ Parar e ver parcial</button>` : ""}
      </div>
    `;

    const wireControls = (analysisId) => {
      const pauseBtn = document.getElementById("btn-pause-scan");
      const resumeBtn = document.getElementById("btn-resume-scan");
      const stopBtn = document.getElementById("btn-stop-scan");
      if (pauseBtn) pauseBtn.addEventListener("click", () => API.post(`/api/target/analyze/${analysisId}/pause`).catch(() => {}));
      if (resumeBtn) resumeBtn.addEventListener("click", () => API.post(`/api/target/analyze/${analysisId}/resume`).catch(() => {}));
      if (stopBtn) stopBtn.addEventListener("click", () => {
        if (confirm("Parar o scan agora e ver os resultados parciais (o que já foi verificado até aqui)?")) {
          API.post(`/api/target/analyze/${analysisId}/stop`).catch(() => {});
        }
      });
    };

    this._polling = setInterval(async () => {
      let progress;
      try {
        progress = await API.getProgress(analysisId);
      } catch (e) {
        clearInterval(this._polling);
        progressArea.innerHTML = `<div class="empty-state">Erro ao consultar progresso: ${escapeHtml(e.message)}</div>`;
        return;
      }

      if (progress.status === "done" || progress.stage === "error") {
        clearInterval(this._polling);
        if (progress.stage === "error") {
          progressArea.innerHTML = `<div class="empty-state">Falha na pipeline: ${escapeHtml(progress.error || "erro desconhecido")}</div>`;
          return;
        }
        // Limpa o card de progresso em vez de deixar "Concluído X/X" pendurado
        // aqui — se o scan foi interrompido (manual ou por bloqueio), esse
        // texto seria enganoso. O resumo de verdade (incluindo o aviso de
        // interrupção, se houver) já vem em loadResults() logo abaixo.
        progressArea.innerHTML = "";
        await WebsiteView.loadResults(analysisId, { skipPolling: true });
        return;
      }

      const pct = progress.total > 0 ? Math.round((progress.analyzed / progress.total) * 100) : 10;
      progressArea.innerHTML = `
        <div class="card" style="margin-bottom:20px;">
          <div style="display:flex; justify-content:space-between; font-size:12.5px; color:var(--muted);">
            <span>${progress.paused ? "⏸ Pausado — " : ""}${stageLabels[progress.stage] || progress.stage}</span>
            <span>${progress.analyzed || 0} / ${progress.total || "?"} dorks</span>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
          ${renderControls(progress)}
        </div>
      `;
      wireControls(analysisId);
    }, 900);
  },

  async loadResults(analysisId, opts = {}) {
    const resultsArea = document.getElementById("scan-results-area");
    let data;
    try {
      data = await API.getAnalysis(analysisId, true, "count_asc");
    } catch (e) {
      resultsArea.innerHTML = `<div class="empty-state">Erro ao carregar resultados: ${escapeHtml(e.message)}</div>`;
      return;
    }

    // Se essa análise ainda está rodando (ex.: chegamos aqui via afterRender
    // com uma análise em andamento) e ainda não estamos com o polling ativo
    // para ela, liga o polling em vez de só mostrar um resultado parcial parado.
    if (data.analysis.status === "running" && !opts.skipPolling && this._lastAnalysisId !== analysisId) {
      this.pollProgress(analysisId);
    }
    this._lastAnalysisId = analysisId;

    const summary = data.analysis.summary_json ? JSON.parse(data.analysis.summary_json) : {};
    const results = data.dork_results || [];

    const providerLabels = {
      none: "Verificação desativada — apenas consultas geradas, sem contagem.",
      duckduckgo: "Verificado via DuckDuckGo (sem necessidade de API/chave).",
      google_cse: "Verificado via Google Programmable Search (fechado para novos cadastros desde 2026).",
      bing: "Verificado via Bing Web Search API (aposentada pela Microsoft em ago/2025 — só funciona com chave antiga).",
      serper: "Verificado via Serper.dev (API paga com cadastro gratuito).",
      searxng: "Verificado via sua instância SearXNG.",
      manual: "Verificado manualmente por você (Modo Manual).",
    };
    const providerNote = providerLabels[summary.provider] || "";

    const plural = (n) => (n === 1 ? "resultado" : "resultados");

    resultsArea.innerHTML = `
      <div class="section">
        <div class="section-title">DORK SCAN — Estatísticas</div>
        <div class="card-grid">
          <div class="card stat-card"><div class="stat-label">TOTAL DE DORKS</div><div class="stat-value">${summary.total_dorks ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">VERIFICADOS DE VERDADE</div><div class="stat-value">${(summary.analyzed ?? 0) - (summary.not_verified ?? 0)}</div></div>
          <div class="card stat-card"><div class="stat-label">RESULTS</div><div class="stat-value">${summary.results ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">NO RESULTS</div><div class="stat-value">${summary.no_results ?? 0}</div></div>
          <div class="card stat-card"><div class="stat-label">PULADOS / NÃO VERIFICADOS</div><div class="stat-value" style="color:${(summary.not_verified ?? 0) > 0 ? 'var(--sev-medium)' : 'var(--text)'};">${summary.not_verified ?? 0}</div></div>
        </div>
        ${(summary.not_verified ?? 0) > 0 ? `
        <div class="limitation-note" style="color:var(--sev-medium); border-color:var(--sev-medium); background:transparent; margin-top:10px;">
          <strong>${summary.not_verified} de ${summary.total_dorks} dorks nunca chegaram a ser verificados de verdade</strong> —
          "0 resultados" nas duas primeiras colunas NÃO significa "nada encontrado", significa que quase nada foi
          checado ainda. Isso acontece quando o scan é interrompido (manualmente ou por bloqueio do buscador)
          antes de terminar.
        </div>` : ""}
      </div>

      ${summary.provider === "none" ? `
      <div class="limitation-note">
        <strong>Verificação desativada.</strong> Ative um provedor em Configurações → Fontes de OSINT
        (DuckDuckGo já funciona sem cadastro) para ver aqui somente os dorks que realmente retornaram algo.
      </div>` : `<div class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent;">${escapeHtml(providerNote)}</div>`}

      ${summary.manually_stopped ? `
      <div class="limitation-note" style="color:var(--sev-info); border-color:var(--sev-info); background:transparent;">
        Scan interrompido manualmente por você. Os resultados abaixo são os que já tinham sido verificados até a pausa.
      </div>` : ""}

      ${summary.circuit_breaker_tripped ? `
      <div class="limitation-note">
        <strong>Scan interrompido antes do fim.</strong> O buscador sinalizou bloqueio/limite de taxa de forma
        persistente — o Investigador já tentou pausar e retomar ${summary.backoff_cycles_used ?? 0}x antes de
        desistir, mas o bloqueio continuou. Os resultados abaixo são reais e parciais. Sugestões: espere alguns
        minutos e tente de novo, rode menos categorias por vez, ou use o Modo Manual / uma API paga (Serper,
        SearXNG próprio) para volumes grandes.
      </div>` : ""}

      <div class="section">
        <div class="section-title">RESULTS <span style="font-weight:400; color:var(--muted); font-size:11.5px;">— todos os dorks com resultado, dos mais raros/específicos para os mais genéricos</span></div>
        <div class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent; font-size:11.5px;">
          Dorks com <strong>menos resultados</strong> tendem a ser mais precisos (mais fácil de checar um por um) —
          por isso aparecem primeiro. Abra o link e use a coluna Status para registrar o que você verificou de
          verdade (isso também ajusta o Risk Score).
        </div>
        ${results.length ? `
        <table>
          <thead><tr><th>Dork</th><th>Descrição</th><th>Quantidade</th><th>Resultado</th><th>Risco</th><th>Status</th><th>Navegador</th></tr></thead>
          <tbody>
            ${results.map(r => {
              const ev = r.evidence_json ? JSON.parse(r.evidence_json) : {};
              const riskScore = r.risk ? r.risk.score : null;
              const riskColor = riskScore >= 70 ? "var(--sev-high)" : riskScore >= 40 ? "var(--sev-medium)" : "var(--sev-low)";
              const status = r.finding_status || "NEW";
              const confirmed = status === "CONFIRMED";
              return `
              <tr data-finding-id="${r.id}">
                <td class="result-row-query">${escapeHtml(r.query)}</td>
                <td>${escapeHtml(ev.description || r.category)}</td>
                <td><strong>${r.result_count}</strong> ${plural(r.result_count)}</td>
                <td><span class="badge badge-${confirmed ? 'LOW' : 'INFO'}">${confirmed ? 'CONFIRMADO' : 'POTENCIAL'}</span></td>
                <td><strong style="color:${riskColor};" title="Exposure ${r.risk?.breakdown?.exposure ?? '?'} + Sensitivity ${r.risk?.breakdown?.sensitivity ?? '?'} + Persistence ${r.risk?.breakdown?.persistence ?? '?'} + Confidence ${r.risk?.breakdown?.confidence ?? '?'}">${riskScore ?? "—"}</strong></td>
                <td>
                  <select class="finding-status-select" style="font-size:11px; padding:4px 6px;">
                    ${["NEW", "CONFIRMED", "FALSE_POSITIVE", "RESOLVED", "IGNORED"].map(s =>
                      `<option value="${s}" ${status === s ? "selected" : ""}>${s}</option>`
                    ).join("")}
                  </select>
                </td>
                <td>${renderEngineLinks(r.query)}</td>
              </tr>
            `;
            }).join("")}
          </tbody>
        </table>
        ` : `<div class="empty-state">Nenhum dork retornou resultados relevantes até o momento.</div>`}
      </div>

      <div class="section">
        <div class="section-title">Exportar relatório</div>
        <div style="display:flex; gap:10px;">
          <a class="btn" href="${API.exportUrl(analysisId, 'json')}" download>JSON</a>
          <a class="btn" href="${API.exportUrl(analysisId, 'csv')}" download>CSV</a>
          <a class="btn" href="${API.exportUrl(analysisId, 'html')}" download>HTML</a>
          <a class="btn" href="${API.exportUrl(analysisId, 'pdf')}" download>PDF</a>
        </div>
      </div>
    `;

    if (data.analysis.status !== "running") {
      showToast(`Análise concluída: ${summary.results ?? 0} dorks com resultado, de ${summary.total_dorks ?? 0} testados.`);
    }

    document.querySelectorAll(".finding-status-select").forEach(select => {
      select.addEventListener("change", async (e) => {
        const row = e.target.closest("tr[data-finding-id]");
        const findingId = row.dataset.findingId;
        try {
          await API.post(`/api/findings/${findingId}/status`, { status: e.target.value });
          showToast(`Marcado como ${e.target.value}.`);
          await WebsiteView.loadResults(analysisId, { skipPolling: true });
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  },
};
