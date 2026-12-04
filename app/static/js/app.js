const APP_STATE = {
  currentView: "dashboard",
  currentAnalysisId: null,
  currentTarget: null,
  theme: "purple",
};

function showToast(message, isError = false) {
  const stack = document.getElementById("toast-stack");
  const toast = document.createElement("div");
  toast.className = "toast" + (isError ? " error" : "");
  toast.textContent = message;
  stack.appendChild(toast);
  setTimeout(() => toast.remove(), 4500);
}

function setTopbarTarget(target) {
  const el = document.getElementById("topbar-target");
  el.innerHTML = target ? `Alvo atual: <strong>${escapeHtml(target)}</strong>` : "Nenhum alvo carregado";
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const VIEWS = {
  dashboard: DashboardView,
  website: WebsiteView,
  attacksurface: AttackSurfaceView,
  person: PersonView,
  manual: ManualView,
  dorks: DorkManagerView,
  history: HistoryView,
  settings: SettingsViewModule,
  credits: CreditsView,
};

// ---- Persistência de views entre trocas de aba -----------------------------
// Cada view ganha um <div> próprio que fica sempre no DOM (só escondido via
// display:none ao trocar de aba) — então o estado (formulários preenchidos,
// resultados na tela, um scan em andamento com seu setInterval de progresso)
// continua existindo de verdade quando você volta pra aba. Só é recriado do
// zero quando a própria view marca `alwaysRefresh` (histórico, configurações)
// ou quando `cacheKey()` muda (ex.: dashboard mostrando outra análise).
const VIEW_PANES = {};
const VIEW_CACHE_KEYS = {};

function refreshViewCacheKey(viewName) {
  const view = VIEWS[viewName];
  if (view && view.cacheKey) VIEW_CACHE_KEYS[viewName] = view.cacheKey();
}

async function renderViewPane(viewName) {
  const container = document.getElementById("view-container");
  let pane = VIEW_PANES[viewName];
  if (!pane) {
    pane = document.createElement("div");
    pane.className = "view-pane";
    pane.id = `view-pane-${viewName}`;
    container.appendChild(pane);
    VIEW_PANES[viewName] = pane;
  }
  pane.innerHTML = `<div class="empty-state">Carregando...</div>`;
  try {
    const html = await VIEWS[viewName].render();
    pane.innerHTML = html;
    if (VIEWS[viewName].afterRender) VIEWS[viewName].afterRender();
  } catch (err) {
    pane.innerHTML = `<div class="empty-state">Erro ao carregar a view: ${escapeHtml(err.message)}</div>`;
  }
}

async function navigateTo(viewName) {
  APP_STATE.currentView = viewName;
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });

  Object.entries(VIEW_PANES).forEach(([name, pane]) => {
    pane.style.display = name === viewName ? "block" : "none";
  });

  const view = VIEWS[viewName];
  const currentKey = view.cacheKey ? view.cacheKey() : undefined;
  const needsFresh = !VIEW_PANES[viewName] || view.alwaysRefresh ||
    (view.cacheKey && currentKey !== VIEW_CACHE_KEYS[viewName]);

  if (needsFresh) {
    VIEW_CACHE_KEYS[viewName] = currentKey;
    await renderViewPane(viewName);
    if (VIEW_PANES[viewName]) VIEW_PANES[viewName].style.display = "block";
    document.getElementById("view-container").scrollTop = 0;
  }
}

function applyTheme(theme) {
  APP_STATE.theme = theme;
  document.documentElement.setAttribute("data-theme", theme);
  document.querySelectorAll(".theme-dot").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.themeBtn === theme);
  });
  localStorage.setItem("investigador_theme", theme);
}

function buildEngineLinks(query) {
  const q = encodeURIComponent(query);
  return {
    duckduckgo: `https://html.duckduckgo.com/html/?q=${q}`,
    google: `https://www.google.com/search?q=${q}`,
    bing: `https://www.bing.com/search?q=${q}`,
    startpage: `https://www.startpage.com/sp/search?query=${q}`,
    yandex: `https://yandex.com/search/?text=${q}`,
  };
}

// Não uso as logos reais dos buscadores aqui de propósito — reproduzir (e
// ainda por cima recolorir para bater com o tema) o "G" do Google ou o
// pato do DuckDuckGo mexe com marca registrada de terceiros. Em vez disso,
// cada motor ganha uma FORMA própria (não só uma cor), pra ficar fácil de
// diferenciar num piscar de olhos sem imitar a identidade visual de ninguém.
const ENGINE_LABELS = { duckduckgo: "D", google: "G", bing: "B", startpage: "S", yandex: "Y" };
const ENGINE_NAMES = { duckduckgo: "DuckDuckGo", google: "Google", bing: "Bing", startpage: "Startpage", yandex: "Yandex" };
const ENGINE_COLORS = {
  duckduckgo: "#de5833", google: "#4285f4", bing: "#008373", startpage: "#6a3fb5", yandex: "#fc3f1d",
};
const ENGINE_SHAPES = {
  // círculo
  duckduckgo: "border-radius:50%;",
  // hexágono
  google: "clip-path: polygon(25% 5%, 75% 5%, 100% 50%, 75% 95%, 25% 95%, 0% 50%);",
  // quadrado arredondado
  bing: "border-radius:5px;",
  // losango
  startpage: "clip-path: polygon(50% 0%, 100% 50%, 50% 100%, 0% 50%); border-radius:2px;",
  // escudo (pentágono)
  yandex: "clip-path: polygon(50% 0%, 100% 20%, 100% 65%, 50% 100%, 0% 65%, 0% 20%);",
};

function renderEngineLinks(query) {
  const links = buildEngineLinks(query);
  return `<span class="engine-links">${Object.entries(links).map(([engine, url]) =>
    `<a class="engine-icon" style="background:${ENGINE_COLORS[engine]}; ${ENGINE_SHAPES[engine]}" href="${escapeHtml(url)}" target="_blank" rel="noopener" title="Abrir no ${ENGINE_NAMES[engine]}">${ENGINE_LABELS[engine]}</a>`
  ).join("")}</span>`;
}
function initGlobalSearch() {
  const input = document.getElementById("global-search-input");
  const resultsBox = document.getElementById("global-search-results");
  if (!input || !resultsBox) return;

  let debounceTimer = null;

  const renderEmpty = (msg) => {
    resultsBox.innerHTML = `<div class="gs-empty">${escapeHtml(msg)}</div>`;
    resultsBox.classList.add("visible");
  };

  const openAnalysis = async (analysisId, target, viewName) => {
    APP_STATE.currentAnalysisId = analysisId;
    APP_STATE.currentTarget = target;
    setTopbarTarget(target);
    resultsBox.classList.remove("visible");
    input.value = "";
    await navigateTo(viewName);
  };

  const runSearch = async (q) => {
    if (q.trim().length < 2) {
      renderEmpty("Digite pelo menos 2 caracteres...");
      return;
    }
    let data;
    try {
      data = await API.globalSearch(q);
    } catch (e) {
      renderEmpty(`Erro na busca: ${e.message}`);
      return;
    }

    const hasResults = data.analyses.length || data.assets.length || data.findings.length;
    if (!hasResults) {
      renderEmpty("Nada encontrado.");
      return;
    }

    let html = "";
    if (data.analyses.length) {
      html += `<div class="gs-group-label">Análises</div>`;
      data.analyses.forEach(a => {
        html += `<button class="gs-item" data-kind="analysis" data-id="${a.id}" data-target="${escapeHtml(a.target)}">
          ${escapeHtml(a.target)}<span class="gs-sub">Status: ${escapeHtml(a.status)}</span>
        </button>`;
      });
    }
    if (data.assets.length) {
      html += `<div class="gs-group-label">Ativos</div>`;
      data.assets.forEach(a => {
        html += `<button class="gs-item" data-kind="asset" data-id="${a.analysis_id}" data-target="${escapeHtml(a.analysis_target)}">
          ${escapeHtml(a.value)}<span class="gs-sub">${escapeHtml(a.type)} — em ${escapeHtml(a.analysis_target)}</span>
        </button>`;
      });
    }
    if (data.findings.length) {
      html += `<div class="gs-group-label">Achados</div>`;
      data.findings.forEach(f => {
        html += `<button class="gs-item" data-kind="finding" data-id="${f.analysis_id}" data-target="${escapeHtml(f.analysis_target)}">
          ${escapeHtml(f.query)}<span class="gs-sub">${f.result_count} resultado(s) — em ${escapeHtml(f.analysis_target)}</span>
        </button>`;
      });
    }
    resultsBox.innerHTML = html;
    resultsBox.classList.add("visible");

    resultsBox.querySelectorAll(".gs-item").forEach(btn => {
      btn.addEventListener("click", () => {
        const kind = btn.dataset.kind;
        const view = kind === "analysis" ? "dashboard" : kind === "asset" ? "attacksurface" : "website";
        openAnalysis(parseInt(btn.dataset.id, 10), btn.dataset.target, view);
      });
    });
  };

  input.addEventListener("input", () => {
    clearTimeout(debounceTimer);
    const q = input.value;
    debounceTimer = setTimeout(() => runSearch(q), 300);
  });

  input.addEventListener("focus", () => {
    if (input.value.trim().length >= 2) resultsBox.classList.add("visible");
  });

  document.addEventListener("click", (e) => {
    if (!document.getElementById("global-search").contains(e.target)) {
      resultsBox.classList.remove("visible");
    }
  });
}

function initNav() {
  document.querySelectorAll(".nav-item").forEach(btn => {
    btn.addEventListener("click", () => navigateTo(btn.dataset.view));
  });
  document.querySelectorAll(".theme-dot").forEach(btn => {
    btn.addEventListener("click", () => {
      applyTheme(btn.dataset.themeBtn);
      API.updateSettings({ theme: btn.dataset.themeBtn }).catch(() => {});
    });
  });
}

function initScrollControls() {
  const container = document.getElementById("view-container");
  const rail = document.getElementById("scroll-rail");
  const track = document.getElementById("scroll-rail-track");
  const thumb = document.getElementById("scroll-rail-thumb");
  const upBtn = document.getElementById("scroll-rail-up");
  const downBtn = document.getElementById("scroll-rail-down");
  if (!container || !rail || !track || !thumb) return;

  const STEP = 160; // pixels por clique de seta/trilha

  const isScrollable = () => container.scrollHeight - container.clientHeight > 40;

  const layoutThumb = () => {
    const trackHeight = track.clientHeight;
    const ratio = container.clientHeight / container.scrollHeight;
    const thumbHeight = Math.max(28, trackHeight * ratio);
    const maxThumbTop = trackHeight - thumbHeight;
    const scrollRatio = container.scrollTop / (container.scrollHeight - container.clientHeight || 1);
    const thumbTop = maxThumbTop * scrollRatio;
    thumb.style.height = `${thumbHeight}px`;
    thumb.style.top = `${thumbTop}px`;
  };

  const updateVisibility = () => {
    rail.classList.toggle("visible", isScrollable());
    if (isScrollable()) layoutThumb();
  };

  // ---- Arrastar a "pill" (thumb) para rolar ----
  let dragging = false;
  let dragStartY = 0;
  let dragStartScrollTop = 0;

  thumb.addEventListener("mousedown", (e) => {
    dragging = true;
    thumb.classList.add("dragging");
    dragStartY = e.clientY;
    dragStartScrollTop = container.scrollTop;
    e.preventDefault();
  });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    const trackHeight = track.clientHeight;
    const thumbHeight = thumb.clientHeight;
    const scrollableTrack = trackHeight - thumbHeight || 1;
    const scrollableContent = container.scrollHeight - container.clientHeight;
    const deltaY = e.clientY - dragStartY;
    const deltaScroll = (deltaY / scrollableTrack) * scrollableContent;
    container.scrollTop = dragStartScrollTop + deltaScroll;
  });
  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    thumb.classList.remove("dragging");
  });

  // Suporte a toque (tablets / telas sensíveis ao toque)
  thumb.addEventListener("touchstart", (e) => {
    dragging = true;
    thumb.classList.add("dragging");
    dragStartY = e.touches[0].clientY;
    dragStartScrollTop = container.scrollTop;
  }, { passive: true });
  window.addEventListener("touchmove", (e) => {
    if (!dragging) return;
    const trackHeight = track.clientHeight;
    const thumbHeight = thumb.clientHeight;
    const scrollableTrack = trackHeight - thumbHeight || 1;
    const scrollableContent = container.scrollHeight - container.clientHeight;
    const deltaY = e.touches[0].clientY - dragStartY;
    const deltaScroll = (deltaY / scrollableTrack) * scrollableContent;
    container.scrollTop = dragStartScrollTop + deltaScroll;
  }, { passive: true });
  window.addEventListener("touchend", () => {
    dragging = false;
    thumb.classList.remove("dragging");
  });

  // ---- Clicar na trilha (fora da pill) pula uma "página" na direção do clique ----
  track.addEventListener("click", (e) => {
    if (e.target === thumb) return;
    const rect = track.getBoundingClientRect();
    const clickY = e.clientY - rect.top;
    const thumbTop = thumb.offsetTop;
    const direction = clickY < thumbTop ? -1 : 1;
    container.scrollBy({ top: direction * container.clientHeight * 0.85, behavior: "smooth" });
  });

  // ---- Setas: passo pequeno, como uma scrollbar tradicional ----
  upBtn.addEventListener("click", () => container.scrollBy({ top: -STEP, behavior: "smooth" }));
  downBtn.addEventListener("click", () => container.scrollBy({ top: STEP, behavior: "smooth" }));

  container.addEventListener("scroll", () => { if (isScrollable()) layoutThumb(); });
  window.addEventListener("resize", updateVisibility);

  const observer = new MutationObserver(() => updateVisibility());
  observer.observe(container, { childList: true, subtree: true });
  updateVisibility();
}

async function initStatus() {
  const dot = document.getElementById("server-status-dot");
  const text = document.getElementById("server-status-text");
  try {
    await API.health();
    dot.classList.add("online");
    text.textContent = "servidor local ativo";
  } catch (e) {
    dot.classList.add("offline");
    text.textContent = "sem conexão";
  }
}

async function bootstrap() {
  initNav();
  initScrollControls();
  initGlobalSearch();
  await initStatus();

  let theme = localStorage.getItem("investigador_theme");
  try {
    const settings = await API.getSettings();
    theme = settings.theme || theme || "purple";
  } catch (e) { /* usa fallback local */ }
  applyTheme(theme || "purple");

  await navigateTo("dashboard");
}

document.addEventListener("DOMContentLoaded", bootstrap);
