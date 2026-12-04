const API = {
  base: "",

  async _request(method, path, body) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(this.base + path, opts);
    let data = null;
    try { data = await resp.json(); } catch (e) { /* corpo vazio, ok */ }
    if (!resp.ok) {
      const detail = (data && data.detail) ? data.detail : `Erro HTTP ${resp.status}`;
      throw new Error(detail);
    }
    return data;
  },

  get(path) { return this._request("GET", path); },
  post(path, body) { return this._request("POST", path, body ?? {}); },
  put(path, body) { return this._request("PUT", path, body ?? {}); },
  del(path) { return this._request("DELETE", path); },

  health() { return this.get("/api/health"); },
  normalizeTarget(target) { return this.post("/api/target/normalize", { target }); },
  analyzeTarget(target, categories) { return this.post("/api/target/analyze", { target, categories }); },
  getProgress(analysisId) { return this.get(`/api/target/analyze/${analysisId}/progress`); },
  getAnalysis(analysisId, onlyWithResults = true, orderBy = "severity") {
    return this.get(`/api/target/analyze/${analysisId}?only_with_results=${onlyWithResults}&order_by=${orderBy}`);
  },
  getAssets(analysisId, type) {
    return this.get(`/api/target/analyze/${analysisId}/assets${type ? "?type=" + encodeURIComponent(type) : ""}`);
  },

  listDorks(category) { return this.get(`/api/dorks${category ? "?category=" + encodeURIComponent(category) : ""}`); },
  listDorkCategories() { return this.get("/api/dorks/categories"); },
  toggleDork(dorkId, active) { return this.post("/api/dorks/toggle", { dork_id: dorkId, active }); },
  createCustomDork(payload) { return this.post("/api/dorks/custom", payload); },
  deleteCustomDork(id) { return this.del(`/api/dorks/custom/${id}`); },

  listHistory(limit = 100) { return this.get(`/api/history?limit=${limit}`); },
  deleteHistoryItem(id) { return this.del(`/api/history/${id}`); },

  startManual(target) { return this.post("/api/manual/start", { target }); },
  listManualDorks(analysisId, params = {}) {
    const q = new URLSearchParams(params).toString();
    return this.get(`/api/manual/${analysisId}/dorks${q ? "?" + q : ""}`);
  },
  markManualDork(analysisId, dorkId, resultCount) {
    return this.post(`/api/manual/${analysisId}/mark`, { dork_id: dorkId, result_count: resultCount });
  },
  unmarkManualDork(analysisId, dorkId) { return this.del(`/api/manual/${analysisId}/mark/${dorkId}`); },

  getSettings() { return this.get("/api/settings"); },
  updateSettings(payload) { return this.put("/api/settings", payload); },

  searchPerson(payload) { return this.post("/api/person/search", payload); },

  exportUrl(analysisId, fmt) { return `/api/export/${analysisId}/${fmt}`; },

  globalSearch(q) { return this.get(`/api/search?q=${encodeURIComponent(q)}`); },
};
