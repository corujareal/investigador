const PersonView = {
  async render() {
    return `
      <div class="view-header">
        <div>
          <div class="view-title">Person OSINT</div>
          <div class="view-subtitle">Fluxo separado do Website OSINT — trabalha apenas com informações públicas fornecidas por você</div>
        </div>
      </div>

      <div class="limitation-note">
        Este módulo não acessa contas privadas, não tenta autenticação em serviços de terceiros e não coleta
        credenciais. Ele gera consultas de busca pública a partir dos dados informados abaixo.
      </div>

      <div class="card" style="margin-bottom:24px;">
        <div class="grid-2">
          <div class="field"><label>Nome completo</label><input type="text" id="p-name" placeholder="Ex: Maria Silva" /></div>
          <div class="field"><label>Username</label><input type="text" id="p-username" placeholder="Ex: mariasilva_dev" /></div>
          <div class="field"><label>E-mail (fornecido por você)</label><input type="email" id="p-email" placeholder="ex@dominio.com" /></div>
          <div class="field"><label>Organização</label><input type="text" id="p-org" placeholder="Ex: Empresa X" /></div>
          <div class="field"><label>Domínio associado (opcional)</label><input type="text" id="p-domain" placeholder="empresa.com" /></div>
        </div>
        <button class="btn btn-primary" id="btn-person-search">Gerar consultas OSINT</button>
      </div>

      <div id="person-results"></div>
    `;
  },

  afterRender() {
    document.getElementById("btn-person-search").addEventListener("click", () => PersonView.search());
  },

  async search() {
    const payload = {
      name: document.getElementById("p-name").value.trim() || null,
      username: document.getElementById("p-username").value.trim() || null,
      email: document.getElementById("p-email").value.trim() || null,
      organization: document.getElementById("p-org").value.trim() || null,
      domain: document.getElementById("p-domain").value.trim() || null,
    };
    const resultsEl = document.getElementById("person-results");
    try {
      const groups = await API.searchPerson(payload);
      const labels = {
        IDENTITY: "Identidade", SOCIAL: "Redes sociais", PUBLIC_PROFILES: "Perfis públicos",
        PUBLIC_DOCUMENTS: "Documentos públicos", PUBLIC_REPOSITORIES: "Repositórios públicos",
        PUBLIC_MENTIONS: "Menções públicas", DOMAIN_ASSOCIATIONS: "Associações de domínio",
      };
      const nonEmpty = Object.entries(groups).filter(([_, items]) => items.length > 0);
      if (!nonEmpty.length) {
        resultsEl.innerHTML = `<div class="empty-state">Nenhuma consulta gerada — preencha ao menos um campo.</div>`;
        return;
      }
      resultsEl.innerHTML = nonEmpty.map(([group, items]) => `
        <div class="section">
          <div class="section-title">${labels[group] || group}</div>
          <table>
            <thead><tr><th>Fonte</th><th>Consulta</th><th></th></tr></thead>
            <tbody>
              ${items.map(q => `
                <tr>
                  <td>${escapeHtml(q.label)}</td>
                  <td class="result-row-query">${escapeHtml(q.query)}</td>
                  <td><a class="link" href="${escapeHtml(q.url)}" target="_blank" rel="noopener">abrir ↗</a></td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      `).join("");
    } catch (e) {
      resultsEl.innerHTML = `<div class="empty-state">${escapeHtml(e.message)}</div>`;
    }
  },
};
