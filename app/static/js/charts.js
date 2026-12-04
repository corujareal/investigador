// Gráficos SVG simples e funcionais. Sem canvas, sem biblioteca externa —
// só SVG inline, o que deixa usar as variáveis CSS do tema diretamente
// (fill="var(--accent)" funciona porque o SVG faz parte da mesma árvore
// de renderização do documento).
//
// IMPORTANTE sobre escala: usamos preserveAspectRatio="none" de propósito
// (queremos que o gráfico preencha 100% da largura do card, sem sobrar
// espaço vazio). Mas isso só fica correto se o viewBox tiver uma largura
// PRÓXIMA da largura real em pixels que o card vai ter — senão o
// navegador estica tudo desproporcionalmente (texto e barras ficam
// achatados/esticados horizontalmente). Por isso os viewBox aqui usam 300
// unidades de largura (perto da largura real de um card no layout atual),
// em vez de um valor pequeno arbitrário como 100 — que era o bug.

const CHART_VIEWBOX_WIDTH = 300;

function renderBarChart(data, opts = {}) {
  // data: [{ label, value, color }]
  const width = opts.width || CHART_VIEWBOX_WIDTH;
  const height = opts.height || 130;
  const padBottom = 22;
  const padTop = 18;
  const gap = 14;
  const n = Math.max(1, data.length);
  const barWidth = (width - gap * (n - 1)) / n;
  const max = Math.max(1, ...data.map(d => d.value));

  const bars = data.map((d, i) => {
    const barHeight = Math.max(1, Math.round((d.value / max) * (height - padTop - padBottom)));
    const x = i * (barWidth + gap);
    const y = height - padBottom - barHeight;
    return `
      <rect x="${x.toFixed(1)}" y="${y}" width="${barWidth.toFixed(1)}" height="${barHeight}" fill="${d.color}" rx="3" opacity="0.9"></rect>
      <text x="${(x + barWidth / 2).toFixed(1)}" y="${y - 5}" font-size="11" text-anchor="middle" fill="${d.color}" font-weight="700">${d.value}</text>
      <text x="${(x + barWidth / 2).toFixed(1)}" y="${height - 7}" font-size="10" text-anchor="middle" fill="var(--muted)">${escapeHtml(d.label)}</text>
    `;
  }).join("");

  return `<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" style="width:100%; height:${height}px; overflow:visible;">${bars}</svg>`;
}

function renderHBarChart(data, opts = {}) {
  // Barras horizontais — melhor para labels longos (ex.: nomes de provider)
  const width = opts.width || CHART_VIEWBOX_WIDTH;
  const rowHeight = opts.rowHeight || 24;
  const height = data.length * rowHeight;
  const max = Math.max(1, ...data.map(d => d.value));
  const labelWidth = opts.labelWidth || 78;
  const valueWidth = opts.valueWidth || 46;
  const barAreaWidth = width - labelWidth - valueWidth - 8;

  const rows = data.map((d, i) => {
    const barWidth = Math.max(1, (d.value / max) * barAreaWidth);
    const y = i * rowHeight;
    return `
      <text x="0" y="${(y + rowHeight / 2 + 3.5).toFixed(1)}" font-size="10.5" fill="var(--muted)">${escapeHtml(d.label)}</text>
      <rect x="${labelWidth}" y="${y + 5}" width="${barAreaWidth}" height="${rowHeight - 12}" fill="var(--surface-2)" rx="3"></rect>
      <rect x="${labelWidth}" y="${y + 5}" width="${barWidth.toFixed(1)}" height="${rowHeight - 12}" fill="${d.color}" rx="3" opacity="0.9"></rect>
      <text x="${width}" y="${(y + rowHeight / 2 + 3.5).toFixed(1)}" font-size="10" text-anchor="end" fill="var(--text)">${d.displayValue ?? d.value}</text>
    `;
  }).join("");

  return `<svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" style="width:100%; height:${height}px;">${rows}</svg>`;
}

function renderDonutChart(data, opts = {}) {
  // data: [{ label, value, color }]
  const size = opts.size || 120;
  const thickness = opts.thickness || 16;
  const radius = (size - thickness) / 2;
  const cx = size / 2, cy = size / 2;
  const circumference = 2 * Math.PI * radius;
  const total = data.reduce((s, d) => s + d.value, 0);

  if (total === 0) {
    return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">
      <circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="var(--surface-2)" stroke-width="${thickness}"></circle>
      <text x="${cx}" y="${cy}" text-anchor="middle" dominant-baseline="central" font-size="13" fill="var(--muted)">sem dados</text>
    </svg>`;
  }

  let offset = 0;
  const segments = data.filter(d => d.value > 0).map(d => {
    const frac = d.value / total;
    const dash = frac * circumference;
    const seg = `<circle cx="${cx}" cy="${cy}" r="${radius}" fill="none" stroke="${d.color}" stroke-width="${thickness}"
      stroke-dasharray="${dash} ${circumference - dash}" stroke-dashoffset="${-offset}"
      transform="rotate(-90 ${cx} ${cy})" stroke-linecap="butt"></circle>`;
    offset += dash;
    return seg;
  }).join("");

  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">
    ${segments}
    <text x="${cx}" y="${cy - 2}" text-anchor="middle" dominant-baseline="central" font-size="20" font-weight="700" fill="var(--text)">${total}</text>
    <text x="${cx}" y="${cy + 14}" text-anchor="middle" font-size="8" fill="var(--muted)">ativos</text>
  </svg>`;
}

function renderLegend(data) {
  return `<div style="display:flex; flex-direction:column; gap:6px; font-size:11px;">
    ${data.map(d => `
      <div style="display:flex; align-items:center; gap:6px;">
        <span style="width:9px; height:9px; border-radius:2px; background:${d.color}; flex-shrink:0;"></span>
        <span style="color:var(--muted);">${escapeHtml(d.label)}</span>
        <span style="margin-left:auto; font-family:var(--font-mono); color:var(--text);">${d.value}</span>
      </div>
    `).join("")}
  </div>`;
}

function renderGauge(value, max, opts = {}) {
  // Semicírculo — usado para o Risk Score geral.
  const size = opts.size || 140;
  const thickness = opts.thickness || 14;
  const radius = (size - thickness) / 2;
  const cx = size / 2, cy = size / 2;
  const halfCirc = Math.PI * radius;
  const frac = Math.max(0, Math.min(1, value / max));
  const color = opts.color || "var(--accent)";

  return `<svg viewBox="0 0 ${size} ${size / 2 + 20}" width="${size}" height="${size / 2 + 20}">
    <path d="M ${thickness / 2} ${cy} A ${radius} ${radius} 0 0 1 ${size - thickness / 2} ${cy}"
      fill="none" stroke="var(--surface-2)" stroke-width="${thickness}" stroke-linecap="round"></path>
    <path d="M ${thickness / 2} ${cy} A ${radius} ${radius} 0 0 1 ${size - thickness / 2} ${cy}"
      fill="none" stroke="${color}" stroke-width="${thickness}" stroke-linecap="round"
      stroke-dasharray="${halfCirc}" stroke-dashoffset="${halfCirc * (1 - frac)}"></path>
    <text x="${cx}" y="${cy - 4}" text-anchor="middle" font-size="22" font-weight="700" fill="var(--text)">${value}</text>
    <text x="${cx}" y="${cy + 14}" text-anchor="middle" font-size="9" fill="var(--muted)">de ${max}</text>
  </svg>`;
}
