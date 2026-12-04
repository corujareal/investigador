// Asset Graph: representação visual das relações entre os ativos
// descobertos. Importante ser honesto sobre o que os dados realmente
// permitem: o Investigador não rastreia "qual subdomínio resolve para
// qual IP específico" — então o grafo mostra o DOMÍNIO no centro e cada
// tipo de ativo (subdomínios, IPs, tecnologias, organização) agrupado ao
// redor dele, ligado por uma linha. Isso é uma relação real (todos esses
// ativos pertencem à mesma investigação daquele domínio), só não é uma
// relação mais fina do tipo "nó A conecta especificamente ao nó B".

const ASSET_GRAPH_TYPE_CONFIG = {
  subdomain: { radius: 130, color: "#4d8dff", maxNodes: 14, label: "Subdomínio" },
  ip: { radius: 195, color: "#3ce682", maxNodes: 10, label: "IP" },
  technology: { radius: 260, color: "#f2cf3a", maxNodes: 12, label: "Tecnologia" },
  organization: { radius: 195, color: "#ff6ec7", maxNodes: 4, label: "Organização" },
  certificate: { radius: 260, color: "#3ce6e0", maxNodes: 6, label: "Certificado" },
};

function renderAssetGraph(assets, centerLabel, opts = {}) {
  const width = opts.width || 620;
  const height = opts.height || 560;
  const cx = width / 2, cy = height / 2;

  let edgesSvg = "";
  let nodesSvg = "";
  const overflowNotes = [];
  const nodeMeta = [];

  Object.entries(ASSET_GRAPH_TYPE_CONFIG).forEach(([type, cfg]) => {
    const allOfType = assets.filter(a => a.type === type);
    const items = allOfType.slice(0, cfg.maxNodes);
    const overflow = allOfType.length - items.length;
    const n = items.length;
    if (n === 0) return;

    items.forEach((asset, i) => {
      // Distribui os nós desse tipo num arco (não círculo completo) pra
      // não sobrepor visualmente os arcos de tipos diferentes.
      const arcSpan = Math.PI * 1.6;
      const angleStart = -arcSpan / 2 + (Object.keys(ASSET_GRAPH_TYPE_CONFIG).indexOf(type) * 0.3);
      const angle = n === 1 ? angleStart : angleStart + (arcSpan * i) / (n - 1);
      const x = cx + cfg.radius * Math.cos(angle);
      const y = cy + cfg.radius * Math.sin(angle);

      edgesSvg += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${cfg.color}" stroke-width="1" opacity="0.25"></line>`;
      const nodeId = `gnode-${type}-${i}`;
      nodesSvg += `
        <g class="graph-node" data-node-id="${nodeId}" style="cursor:pointer;">
          <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="8" fill="${cfg.color}" opacity="0.88" stroke="var(--bg)" stroke-width="1.5"></circle>
        </g>
      `;
      nodeMeta.push({ id: nodeId, type, value: asset.value, confidence: asset.confidence, status: asset.status, x, y });
    });

    if (overflow > 0) overflowNotes.push(`+${overflow} ${cfg.label.toLowerCase()}(s) não exibido(s) (mostrando os ${cfg.maxNodes} mais recentes)`);
  });

  const centerText = centerLabel.length > 16 ? centerLabel.slice(0, 14) + "…" : centerLabel;
  const svg = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" style="max-width:${width}px; overflow:visible;" id="asset-graph-svg">
      ${edgesSvg}
      <circle cx="${cx}" cy="${cy}" r="26" fill="var(--accent)" stroke="var(--bg)" stroke-width="2"></circle>
      <text x="${cx}" y="${cy + 4}" text-anchor="middle" font-size="9" font-weight="700" fill="#060608">${escapeHtml(centerText)}</text>
      ${nodesSvg}
    </svg>
  `;

  return { svg, overflowNotes, nodeMeta };
}
