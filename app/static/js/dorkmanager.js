const DorkManagerView = {
  _allDorks: [],
  _filterCategory: "",

  async render() {
    let listing = { total: 0, dorks: [] };
    try { listing = await API.listDorks(); } catch (e) { /* segue vazio */ }
    this._allDorks = listing.dorks || [];

    const categories = [...new Set(this._allDorks.map(d => d.category))].sort();

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Dork Manager</div>
          <div class="view-subtitle">${listing.total} dorks carregados na base — habilite/desabilite categorias ou dorks individuais, adicione os seus</div>
        </div>
        <div style="display:flex; gap:10px;">
          <a class="btn" href="/api/dorks/export" download>Export Dorks (JSON)</a>
          <button class="btn btn-primary" id="btn-new-dork">+ Novo dork</button>
        </div>
      </div>

      <div class="card" style="margin-bottom:18px; display:flex; gap:14px; align-items:center;">
        <label style="margin:0;">Filtrar por categoria:</label>
        <select id="category-filter" style="max-width:240px;">
          <option value="">Todas (${this._allDorks.length})</option>
          ${categories.map(c => `<option value="${escapeHtml(c)}">${escapeHtml(c)} (${this._allDorks.filter(d => d.category === c).length})</option>`).join("")}
        </select>
        <input type="text" id="dork-search" placeholder="Buscar por nome ou template..." style="max-width:320px;" />
      </div>

      <div id="new-dork-form" style="display:none;" class="card" style="margin-bottom:18px;">
        <div class="grid-2">
          <div class="field"><label>Categoria</label><input type="text" id="nd-category" placeholder="custom" /></div>
          <div class="field"><label>Nome</label><input type="text" id="nd-name" /></div>
          <div class="field" style="grid-column: span 2;"><label>Template (use {DOMAIN})</label><input type="text" id="nd-template" placeholder='site:{DOMAIN} intext:"algo"' /></div>
          <div class="field" style="grid-column: span 2;"><label>Descrição</label><input type="text" id="nd-description" /></div>
          <div class="field"><label>Severidade</label>
            <select id="nd-severity"><option>INFO</option><option>LOW</option><option selected>MEDIUM</option><option>HIGH</option></select>
          </div>
        </div>
        <button class="btn btn-primary" id="btn-save-dork">Salvar dork</button>
      </div>

      <div id="dork-table-area"></div>
    `;
  },

  afterRender() {
    document.getElementById("category-filter").addEventListener("change", (e) => {
      this._filterCategory = e.target.value;
      this.renderTable();
    });
    document.getElementById("dork-search").addEventListener("input", () => this.renderTable());
    document.getElementById("btn-new-dork").addEventListener("click", () => {
      const form = document.getElementById("new-dork-form");
      form.style.display = form.style.display === "none" ? "block" : "none";
    });
    document.getElementById("btn-save-dork").addEventListener("click", () => this.saveNewDork());
    this.renderTable();
  },

  renderTable() {
    const area = document.getElementById("dork-table-area");
    const search = (document.getElementById("dork-search").value || "").toLowerCase();
    let dorks = this._allDorks;
    if (this._filterCategory) dorks = dorks.filter(d => d.category === this._filterCategory);
    if (search) dorks = dorks.filter(d => d.name.toLowerCase().includes(search) || d.template.toLowerCase().includes(search));
    dorks = dorks.slice(0, 300);

    area.innerHTML = `
      <div class="card-grid" style="margin-bottom: 14px;">
        <div class="card stat-card"><div class="stat-label">EXIBINDO</div><div class="stat-value small">${dorks.length}</div></div>
      </div>
      <table>
        <thead><tr><th>Ativo</th><th>Categoria</th><th>Nome</th><th>Template</th><th>Severidade</th><th>Fonte</th></tr></thead>
        <tbody>
          ${dorks.map(d => `
            <tr>
              <td><input type="checkbox" ${d.active ? "checked" : ""} onchange="DorkManagerView.toggle('${d.id}', this.checked)" /></td>
              <td>${escapeHtml(d.category)}</td>
              <td>${escapeHtml(d.name)}</td>
              <td class="result-row-query">${escapeHtml(d.template)}</td>
              <td><span class="badge badge-${d.severity}">${d.severity}</span></td>
              <td>${escapeHtml(d.source)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
      ${dorks.length === 300 ? `<div class="empty-state" style="margin-top:12px;">Mostrando os primeiros 300 resultados — refine a busca para ver mais.</div>` : ""}
    `;
  },

  async toggle(dorkId, active) {
    try {
      await API.toggleDork(dorkId, active);
      const d = this._allDorks.find(x => x.id === dorkId);
      if (d) d.active = active;
      showToast(`Dork ${active ? "ativado" : "desativado"}.`);
    } catch (e) {
      showToast(e.message, true);
    }
  },

  async saveNewDork() {
    const payload = {
      category: document.getElementById("nd-category").value.trim() || "custom",
      name: document.getElementById("nd-name").value.trim(),
      template: document.getElementById("nd-template").value.trim(),
      description: document.getElementById("nd-description").value.trim(),
      severity: document.getElementById("nd-severity").value,
      tags: [],
      active: true,
    };
    if (!payload.name || !payload.template) {
      showToast("Preencha nome e template.", true);
      return;
    }
    try {
      await API.createCustomDork(payload);
      showToast("Dork customizado salvo.");
      await navigateTo("dorks");
    } catch (e) {
      showToast(e.message, true);
    }
  },
};
