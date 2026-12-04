const ManualView = {
  _analysisId: null,
  _target: null,
  _categories: [],
  _filters: { category: "", severity: "", search: "" },
  _offset: 0,
  _limit: 100,
  _lastPage: null,

  async render() {
    try {
      const res = await API.listDorkCategories();
      this._categories = res.categories || [];
    } catch (e) { this._categories = []; }

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Modo Manual</div>
          <div class="view-subtitle">Todos os dorks da base já com o alvo preenchido — sem nenhum scan automático. Você clica, confere no navegador e (se quiser) anota quantos resultados encontrou.</div>
        </div>
      </div>

      <div class="target-form">
        <input type="text" id="manual-target-input" placeholder="https://exemplo.com, exemplo.com ou 192.0.2.10" />
        <button class="btn btn-primary" id="btn-manual-load">Carregar dorks</button>
      </div>

      <div id="manual-body"></div>
    `;
  },

  afterRender() {
    document.getElementById("btn-manual-load").addEventListener("click", () => this.startManual());
    document.getElementById("manual-target-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") this.startManual();
    });
  },

  async startManual() {
    const input = document.getElementById("manual-target-input");
    const target = input.value.trim();
    if (!target) { showToast("Informe um domínio, URL ou IP.", true); return; }

    const body = document.getElementById("manual-body");
    body.innerHTML = `<div class="empty-state">Carregando base de dorks para o alvo...</div>`;

    try {
      const started = await API.startManual(target);
      this._analysisId = started.analysis_id;
      this._target = started.target;
      APP_STATE.currentAnalysisId = started.analysis_id;
      APP_STATE.currentTarget = started.target;
      setTopbarTarget(started.target);
      this._offset = 0;
      this._filters = { category: "", severity: "", search: "" };
      await this.loadPage();
    } catch (e) {
      body.innerHTML = `<div class="empty-state">Erro: ${escapeHtml(e.message)}</div>`;
    }
  },

  async loadPage() {
    const body = document.getElementById("manual-body");
    let page;
    try {
      page = await API.listManualDorks(this._analysisId, {
        category: this._filters.category,
        severity: this._filters.severity,
        search: this._filters.search,
        limit: this._limit,
        offset: this._offset,
      });
    } catch (e) {
      body.innerHTML = `<div class="empty-state">Erro ao carregar dorks: ${escapeHtml(e.message)}</div>`;
      return;
    }
    this._lastPage = page;
    body.innerHTML = this.renderBody(page);
    this.wireBody(page);
  },

  renderBody(page) {
    const start = page.offset + 1;
    const end = Math.min(page.offset + page.limit, page.total_filtered);
    const sevOptions = ["HIGH", "MEDIUM", "LOW", "INFO"];

    return `
      <div class="card-grid" style="margin-bottom:16px;">
        <div class="card stat-card"><div class="stat-label">TOTAL NA BASE</div><div class="stat-value small">${page.total_dorks}</div></div>
        <div class="card stat-card"><div class="stat-label">FILTRADOS</div><div class="stat-value small">${page.total_filtered}</div></div>
        <div class="card stat-card"><div class="stat-label">VOCÊ JÁ MARCOU</div><div class="stat-value small">${page.marked_count}</div></div>
      </div>

      <div class="card" style="display:flex; gap:12px; align-items:end; flex-wrap:wrap; margin-bottom:16px;">
        <div class="field" style="min-width:180px; margin-bottom:0;">
          <label>Categoria</label>
          <select id="manual-filter-category">
            <option value="">Todas</option>
            ${this._categories.map(c => `<option value="${escapeHtml(c)}" ${this._filters.category === c ? "selected" : ""}>${escapeHtml(c)}</option>`).join("")}
          </select>
        </div>
        <div class="field" style="min-width:140px; margin-bottom:0;">
          <label>Severidade</label>
          <select id="manual-filter-severity">
            <option value="">Todas</option>
            ${sevOptions.map(s => `<option value="${s}" ${this._filters.severity === s ? "selected" : ""}>${s}</option>`).join("")}
          </select>
        </div>
        <div class="field" style="flex:1; min-width:220px; margin-bottom:0;">
          <label>Buscar (nome, template ou descrição)</label>
          <input type="text" id="manual-filter-search" value="${escapeHtml(this._filters.search)}" placeholder="ex: pdf, wp-config, backup..." />
        </div>
        <button class="btn" id="manual-filter-apply">Filtrar</button>
      </div>

      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <span style="color:var(--muted); font-size:12.5px;">Mostrando ${page.items.length ? start : 0}–${end} de ${page.total_filtered}</span>
        <div style="display:flex; gap:8px;">
          <button class="btn" id="manual-prev" ${page.offset === 0 ? "disabled" : ""}>← Anterior</button>
          <button class="btn" id="manual-next" ${end >= page.total_filtered ? "disabled" : ""}>Próxima →</button>
        </div>
      </div>

      <table>
        <thead><tr><th>Sev.</th><th>Categoria</th><th>Consulta</th><th style="width:170px;">Seu resultado</th><th>Abrir em</th></tr></thead>
        <tbody>
          ${page.items.map(item => {
            const confirmed = item.marked_result_count !== null && item.marked_result_count !== undefined;
            const confirmedFound = confirmed && item.marked_result_count > 0;
            return `
            <tr data-dork-id="${escapeHtml(item.dork_id)}">
              <td><span class="badge badge-${item.severity}">${item.severity}</span></td>
              <td style="font-size:11.5px; color:var(--muted);">${escapeHtml(item.category)}</td>
              <td class="result-row-query" title="${escapeHtml(item.description)}">${escapeHtml(item.query)}</td>
              <td>
                <div style="display:flex; gap:4px; align-items:center;">
                  <input type="number" min="0" class="manual-count-input" style="width:64px; padding:6px 8px;"
                         value="${item.marked_result_count ?? ""}" placeholder="—" />
                  <button class="btn btn-ghost manual-save-btn" title="Salvar">✓</button>
                  ${confirmedFound ? `<span class="badge badge-LOW" title="Confirmado por você">CONFIRMADO</span>` : ""}
                </div>
              </td>
              <td>${renderEngineLinks(item.query)}</td>
            </tr>
          `;
          }).join("") || `<tr><td colspan="5"><div class="empty-state">Nenhum dork corresponde a esse filtro.</div></td></tr>`}
        </tbody>
      </table>

      <div style="display:flex; justify-content:flex-end; gap:8px; margin-top:14px;">
        <button class="btn" id="manual-prev-2" ${page.offset === 0 ? "disabled" : ""}>← Anterior</button>
        <button class="btn" id="manual-next-2" ${end >= page.total_filtered ? "disabled" : ""}>Próxima →</button>
      </div>
    `;
  },

  wireBody(page) {
    const applyFilters = () => {
      this._filters.category = document.getElementById("manual-filter-category").value;
      this._filters.severity = document.getElementById("manual-filter-severity").value;
      this._filters.search = document.getElementById("manual-filter-search").value.trim();
      this._offset = 0;
      this.loadPage();
    };
    document.getElementById("manual-filter-apply").addEventListener("click", applyFilters);
    document.getElementById("manual-filter-search").addEventListener("keydown", (e) => {
      if (e.key === "Enter") applyFilters();
    });

    const goPrev = () => { this._offset = Math.max(0, this._offset - this._limit); this.loadPage(); };
    const goNext = () => { this._offset = this._offset + this._limit; this.loadPage(); };
    document.getElementById("manual-prev").addEventListener("click", goPrev);
    document.getElementById("manual-next").addEventListener("click", goNext);
    document.getElementById("manual-prev-2").addEventListener("click", goPrev);
    document.getElementById("manual-next-2").addEventListener("click", goNext);

    document.querySelectorAll("tr[data-dork-id]").forEach(row => {
      const dorkId = row.dataset.dorkId;
      const input = row.querySelector(".manual-count-input");
      const saveBtn = row.querySelector(".manual-save-btn");
      const save = async () => {
        const raw = input.value.trim();
        const count = raw === "" ? 0 : parseInt(raw, 10);
        try {
          await API.markManualDork(this._analysisId, dorkId, isNaN(count) ? 0 : count);
          showToast(count > 0 ? `Salvo: ${count} resultado(s).` : "Marcado como sem resultado.");
        } catch (e) {
          showToast(e.message, true);
        }
      };
      saveBtn.addEventListener("click", save);
      input.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
    });
  },
};
