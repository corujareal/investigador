const SettingsViewModule = {
  alwaysRefresh: true,

  async render() {
    let settings = {};
    try { settings = await API.getSettings(); } catch (e) { /* fallback abaixo */ }

    return `
      <div class="view-header">
        <div>
          <div class="view-title">Configurações</div>
          <div class="view-subtitle">Todas as configurações ficam salvas localmente (SQLite/JSON) — nada é enviado para fora da sua máquina</div>
        </div>
      </div>

      <div class="grid-2">
        <div class="card section">
          <div class="section-title">Servidor local</div>
          <div class="field"><label>Porta (requer reiniciar o Investigador)</label>
            <input type="number" id="s-port" value="${settings.port ?? 8765}" /></div>
          <div class="checkbox-row"><input type="checkbox" id="s-open-browser" ${settings.open_browser ? "checked" : ""} /> Abrir navegador automaticamente ao iniciar</div>
        </div>

        <div class="card section">
          <div class="section-title">Dork Engine — throttle</div>
          <div class="field"><label>Máximo de consultas simultâneas</label>
            <input type="number" id="s-concurrency" value="${settings.max_concurrent_requests ?? 1}" /></div>
          <div class="field"><label>Atraso entre requisições (ms)</label>
            <input type="number" id="s-delay" value="${settings.request_delay_ms ?? 1500}" /></div>
          <div class="field"><label>Timeout (segundos)</label>
            <input type="number" id="s-timeout" value="${settings.timeout_seconds ?? 10}" /></div>
        </div>
      </div>

      <div class="card section">
        <div class="section-title">Fontes de OSINT — verificação de resultados de dorks</div>
        <div class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent;">
          Por padrão, o DuckDuckGo HTML já verifica sozinho, sem cadastro nenhum — mas buscadores reais bloqueiam
          tráfego automatizado rápido, então funciona melhor em lotes de dezenas/centenas por vez (uma categoria
          de cada vez, ou use o Modo Manual para volumes grandes). As opções abaixo existem para quem quer
          velocidade/confiabilidade maior e não se importa em configurar algo:
        </div>
        <div class="field"><label>Provedor de verificação</label>
          <select id="s-provider">
            <option value="duckduckgo" ${(!settings.search_provider || settings.search_provider === "duckduckgo") ? "selected" : ""}>DuckDuckGo HTML (padrão — sem cadastro, sujeito a bloqueio)</option>
            <option value="none" ${settings.search_provider === "none" ? "selected" : ""}>Nenhum (apenas gerar consultas, sem verificar)</option>
            <option value="searxng" ${settings.search_provider === "searxng" ? "selected" : ""}>SearXNG (sua própria instância — grátis e ilimitado)</option>
            <option value="serper" ${settings.search_provider === "serper" ? "selected" : ""}>Serper.dev (API paga — cadastro grátis com consultas de cortesia)</option>
            <option value="google_cse" ${settings.search_provider === "google_cse" ? "selected" : ""}>Google Programmable Search (fechada p/ novos cadastros desde 2026)</option>
            <option value="bing" ${settings.search_provider === "bing" ? "selected" : ""}>Bing Web Search API (aposentada pela Microsoft em ago/2025)</option>
          </select>
        </div>

        <div class="field">
          <label>SearXNG — URL da sua instância</label>
          <input type="text" id="s-searxng-url" value="${settings.searxng_url || ''}" placeholder="http://127.0.0.1:8080" />
        </div>
        <div class="limitation-note" style="color:var(--muted); border-color:var(--border); background:transparent; font-size:11.5px;">
          SearXNG é um meta-buscador open source. Rodando sua própria instância (ex.: <code>docker run -d -p 8080:8080 searxng/searxng</code>)
          você tem consultas ilimitadas, de graça, sem depender de bloqueio de terceiro — mas precisa habilitar
          <code>formats: [json]</code> em <code>settings.yml</code> da instância. Instâncias públicas geralmente
          vêm com o formato JSON desativado por segurança.
        </div>

        <div class="grid-2" style="margin-top:14px;">
          <div class="field"><label>Serper.dev — API Key</label><input type="password" id="s-serper-key" placeholder="${settings.serper_api_key || 'não configurado'}" /></div>
          <div class="field"><label>Google CSE — API Key</label><input type="password" id="s-google-key" placeholder="${settings.google_cse_api_key || 'não configurado'}" /></div>
          <div class="field"><label>Google CSE — CX</label><input type="text" id="s-google-cx" value="${settings.google_cse_cx || ''}" /></div>
          <div class="field"><label>Bing — API Key (legado)</label><input type="password" id="s-bing-key" placeholder="${settings.bing_api_key || 'não configurado'}" /></div>
        </div>
      </div>

      <button class="btn btn-primary" id="btn-save-settings">Salvar configurações</button>
    `;
  },

  afterRender() {
    document.getElementById("btn-save-settings").addEventListener("click", async () => {
      const payload = {
        port: parseInt(document.getElementById("s-port").value, 10),
        open_browser: document.getElementById("s-open-browser").checked,
        max_concurrent_requests: parseInt(document.getElementById("s-concurrency").value, 10),
        request_delay_ms: parseInt(document.getElementById("s-delay").value, 10),
        timeout_seconds: parseInt(document.getElementById("s-timeout").value, 10),
        search_provider: document.getElementById("s-provider").value,
        searxng_url: document.getElementById("s-searxng-url").value.trim(),
      };
      const googleKey = document.getElementById("s-google-key").value.trim();
      const googleCx = document.getElementById("s-google-cx").value.trim();
      const bingKey = document.getElementById("s-bing-key").value.trim();
      const serperKey = document.getElementById("s-serper-key").value.trim();
      if (googleKey) payload.google_cse_api_key = googleKey;
      if (googleCx) payload.google_cse_cx = googleCx;
      if (bingKey) payload.bing_api_key = bingKey;
      if (serperKey) payload.serper_api_key = serperKey;

      try {
        await API.updateSettings(payload);
        showToast("Configurações salvas.");
      } catch (e) {
        showToast(e.message, true);
      }
    });
  },
};
