const HistoryView = {
  alwaysRefresh: true,

  async render() {
    let analyses = [];
    try {
      const res = await API.listHistory();
      analyses = res.analyses || [];
    } catch (e) {
      return `<div class="empty-state">Erro ao carregar histórico: ${escapeHtml(e.message)}</div>`;
    }

    if (!analyses.length) {
      return `
        <div class="view-header"><div class="view-title">Histórico</div></div>
        <div class="empty-state">Nenhuma análise registrada ainda.</div>
      `;
    }

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Histórico</div>
          <div class="view-subtitle">${analyses.length} análises armazenadas localmente</div>
        </div>
      </div>
      <div>
        ${analyses.map(a => {
          const summary = a.summary_json ? JSON.parse(a.summary_json) : {};
          const date = new Date(a.created_at * 1000).toLocaleString("pt-BR");
          return `
            <div class="history-item" onclick="HistoryView.open(${a.id}, '${escapeHtml(a.target)}')">
              <div>
                <div class="history-target">${escapeHtml(a.target)}</div>
                <div class="history-meta">${date} — ${summary.total_dorks ?? "?"} dorks, ${summary.results ?? "?"} resultados — status: ${escapeHtml(a.status)}</div>
              </div>
              <div style="display:flex; gap:8px;">
                <button class="btn btn-ghost" onclick="event.stopPropagation(); HistoryView.remove(${a.id})">Excluir</button>
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  },

  async open(analysisId, target) {
    APP_STATE.currentAnalysisId = analysisId;
    APP_STATE.currentTarget = target;
    setTopbarTarget(target);
    await navigateTo("dashboard");
  },

  async remove(analysisId) {
    if (!confirm("Excluir esta análise do histórico?")) return;
    try {
      await API.deleteHistoryItem(analysisId);
      showToast("Análise excluída.");
      await navigateTo("history");
    } catch (e) {
      showToast(e.message, true);
    }
  },
};
