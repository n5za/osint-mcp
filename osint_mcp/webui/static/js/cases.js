/* SIGNAL — Cases: local evidence graph + canvas visualisation. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  const KIND_COLORS = {
    person: "#c9f45b",
    organization: "#5fd7e8",
    org: "#5fd7e8",
    company: "#5fd7e8",
    domain: "#7fa8ff",
    host: "#7fa8ff",
    ip: "#7fa8ff",
    email: "#b69cff",
    username: "#f2b45f",
    handle: "#f2b45f",
    phone: "#74e39a",
    wallet: "#ffb86b",
    location: "#ff9ecd",
    document: "#d7c4a3",
    image: "#f2b45f",
    source: "#6c7c8d",
  };
  const colorFor = (node) => node.type === "source" ? KIND_COLORS.source : KIND_COLORS[node.kind] || "#9fb0c0";
  const hostOf = (url) => {
    try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return url || "source"; }
  };

  const enc = (value) => encodeURIComponent(value);

  function caseItem(item) {
    const active = item.name === S.state.activeCase;
    return `
      <button class="case-item ${active ? "active" : ""}" data-case="${S.esc(item.name)}">
        <strong>${S.esc(item.name)}</strong>
        ${item.description ? `<span class="case-desc">${S.esc(item.description)}</span>` : ""}
        <small><span><i>${item.entities ?? 0}</i> entities</span><span><i>${item.facts ?? 0}</i> facts</span><span><i>${item.sources ?? 0}</i> sources</span></small>
      </button>`;
  }

  function tabCounts(data) {
    return {
      facts: data.facts?.length || 0,
      sources: new Set([...(data.mentions || []).map((m) => m.source_url), ...(data.facts || []).map((f) => f.source_url)].filter(Boolean)).size,
      observations: data.observations?.length || 0,
    };
  }

  function factCard(fact) {
    return `
      <div class="fact-card">
        <div class="fact-line">
          <span class="fact-node">${S.esc(fact.subject)}</span>
          <span class="fact-pred">${S.esc(fact.predicate)}</span>
          <span class="fact-node">${S.esc(fact.object)}</span>
          <span class="badge ${fact.status === "sourced" ? "ok" : "warn"}">${S.esc(fact.status)}</span>
        </div>
        ${fact.evidence ? `<div class="fact-evidence">“${S.esc(fact.evidence)}”</div>` : ""}
        ${fact.source_url ? `<a class="source-link" href="${S.esc(fact.source_url)}" target="_blank" rel="noreferrer noopener">${S.esc(fact.source_url)}</a>` : `<span class="mono dim">no source — stored as a lead</span>`}
      </div>`;
  }

  function selectionFor(name) {
    const data = S.state.caseData;
    if (!data) return "";
    const node = (data.nodes || []).find((item) => item.name === name || item.id === name);
    const facts = (data.facts || []).filter((fact) => fact.subject === name || fact.object === name);
    const mentions = (data.mentions || []).filter((mention) => mention.name === name);
    const sources = new Map();
    facts.forEach((fact) => { if (fact.source_url) sources.set(fact.source_url, fact.source_url); });
    mentions.forEach((mention) => { if (mention.source_url) sources.set(mention.source_url, mention.title || mention.source_url); });
    return `
      <div class="node-inspector">
        <div style="display:flex;align-items:flex-start;gap:10px">
          <div style="flex:1;min-width:0">
            <h4>${S.esc(name)}</h4>
            <div class="node-meta">${node ? `${S.esc(node.kind || node.type)} · ${S.esc(node.type)}` : "entity"} · ${facts.length} fact${facts.length === 1 ? "" : "s"} · ${sources.size} source${sources.size === 1 ? "" : "s"}</div>
          </div>
          <button class="btn btn-sm" id="focusNode">${S.icon("zoom-in")}Focus graph</button>
        </div>
        <div class="node-facts">
          ${facts.length ? facts.map((fact) => `<div class="node-fact"><b>${S.esc(fact.subject)}</b> <span class="pred">${S.esc(fact.predicate)}</span> <b>${S.esc(fact.object)}</b>${fact.source_url ? ` — <a class="j-url" href="${S.esc(fact.source_url)}" target="_blank" rel="noreferrer noopener">source</a>` : " — <span class=\"dim\">lead</span>"}</div>`).join("") : `<div class="node-fact dim">No explicit relationships recorded for this node.</div>`}
        </div>
        ${sources.size ? `<div class="mini-chips" style="margin-top:10px">${[...sources.keys()].slice(0, 6).map((url) => `<a class="mini-chip link" href="${S.esc(url)}" target="_blank" rel="noreferrer noopener">${S.esc(hostOf(url))}</a>`).join("")}</div>` : ""}
      </div>`;
  }

  /* ---------------------------------------------------------------- */
  /* Force-directed canvas                                             */
  /* ---------------------------------------------------------------- */
  function mountGraph(shell, data) {
    const canvas = S.$("canvas", shell);
    const ctx = canvas.getContext("2d");
    const tooltip = S.$(".graph-tip", shell);
    const inspector = S.$("#nodeInspector");

    let width = shell.clientWidth;
    let height = shell.clientHeight;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const transform = { scale: 1, x: 0, y: 0 };

    const ids = new Set();
    const nodes = [];
    (data.nodes || []).forEach((node) => {
      if (ids.has(node.id)) return;
      ids.add(node.id);
      nodes.push({
        ...node,
        x: 0, y: 0, vx: 0, vy: 0,
        r: node.type === "source" ? 3.6 : node.type === "image" ? 4.4 : 4.6,
      });
    });
    const nodeMap = new Map(nodes.map((node) => [node.id, node]));
    const links = (data.edges || []).filter((edge) => nodeMap.has(edge.from) && nodeMap.has(edge.to));
    nodes.forEach((node, index) => {
      const angle = (index / Math.max(1, nodes.length)) * Math.PI * 2;
      const radius = 70 + (index % 5) * 26;
      node.x = Math.cos(angle) * radius;
      node.y = Math.sin(angle) * radius;
    });
    const degree = new Map();
    links.forEach((edge) => {
      degree.set(edge.from, (degree.get(edge.from) || 0) + 1);
      degree.set(edge.to, (degree.get(edge.to) || 0) + 1);
    });
    nodes.forEach((node) => { node.r += Math.min(5, (degree.get(node.id) || 0) * 0.45); });

    let alpha = 1;
    let hovered = null;
    let selected = null;
    let drag = null;
    let pan = null;
    let destroyed = false;

    const toWorld = (sx, sy) => ({ x: (sx - transform.x) / transform.scale, y: (sy - transform.y) / transform.scale });
    const toScreen = (wx, wy) => ({ x: wx * transform.scale + transform.x, y: wy * transform.scale + transform.y });

    function resize() {
      width = shell.clientWidth;
      height = shell.clientHeight;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      fit();
    }

    function fit() {
      if (!nodes.length) {
        transform.scale = 1;
        transform.x = width / 2;
        transform.y = height / 2;
        return;
      }
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      nodes.forEach((node) => {
        minX = Math.min(minX, node.x); maxX = Math.max(maxX, node.x);
        minY = Math.min(minY, node.y); maxY = Math.max(maxY, node.y);
      });
      const pad = 70;
      const bw = Math.max(80, maxX - minX);
      const bh = Math.max(80, maxY - minY);
      const scale = Math.min((width - pad * 2) / bw, (height - pad * 2) / bh, 1.6);
      transform.scale = Math.max(0.25, Math.min(scale, 2));
      transform.x = width / 2 - ((minX + maxX) / 2) * transform.scale;
      transform.y = height / 2 - ((minY + maxY) / 2) * transform.scale;
    }

    function step() {
      if (alpha < 0.008) return;
      alpha *= 0.992;
      const repulsion = 2400;
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j];
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          let d2 = dx * dx + dy * dy;
          if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
          const dist = Math.sqrt(d2);
          const force = repulsion / d2;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          a.vx -= fx; a.vy -= fy;
          b.vx += fx; b.vy += fy;
        }
      }
      links.forEach((edge) => {
        const a = nodeMap.get(edge.from);
        const b = nodeMap.get(edge.to);
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const target = edge.type === "fact" ? 135 : edge.type === "mention" ? 115 : 100;
        const force = (dist - target) * 0.012;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (!a.fixed) { a.vx += fx; a.vy += fy; }
        if (!b.fixed) { b.vx -= fx; b.vy -= fy; }
      });
      nodes.forEach((node) => {
        node.vx += (-node.x) * 0.0022;
        node.vy += (-node.y) * 0.0022;
        node.vx *= 0.86;
        node.vy *= 0.86;
        const speed = Math.hypot(node.vx, node.vy);
        if (speed > 18) { node.vx = (node.vx / speed) * 18; node.vy = (node.vy / speed) * 18; }
        if (!node.fixed) { node.x += node.vx; node.y += node.vy; }
      });
    }

    function draw() {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      ctx.save();
      ctx.translate(transform.x, transform.y);
      ctx.scale(transform.scale, transform.scale);

      links.forEach((edge) => {
        const a = nodeMap.get(edge.from);
        const b = nodeMap.get(edge.to);
        if (!a || !b) return;
        const isFact = edge.type === "fact";
        const isMention = edge.type === "mention";
        const active = selected && (edge.from === selected.id || edge.to === selected.id);
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        if (isFact) {
          ctx.strokeStyle = active ? "rgba(201,244,91,0.75)" : edge.status === "sourced" ? "rgba(116,227,154,0.32)" : "rgba(242,180,95,0.28)";
          ctx.lineWidth = active ? 1.8 : 1.15;
          ctx.setLineDash(edge.status === "sourced" ? [] : [4, 4]);
        } else if (isMention) {
          ctx.strokeStyle = active ? "rgba(95,215,232,0.6)" : "rgba(255,255,255,0.085)";
          ctx.lineWidth = active ? 1.2 : 0.7;
          ctx.setLineDash([]);
        } else {
          ctx.strokeStyle = active ? "rgba(182,156,255,0.6)" : "rgba(182,156,255,0.16)";
          ctx.lineWidth = 0.9;
          ctx.setLineDash([2, 3]);
        }
        ctx.stroke();
        ctx.setLineDash([]);
      });

      nodes.forEach((node) => {
        const color = colorFor(node);
        const isHover = hovered === node;
        const isSelected = selected === node;
        const dimmed = selected && !isSelected && !links.some((edge) =>
          (edge.from === selected.id && edge.to === node.id) || (edge.to === selected.id && edge.from === node.id));
        ctx.globalAlpha = dimmed ? 0.25 : 1;
        ctx.beginPath();
        ctx.arc(node.x, node.y, node.r + (isHover || isSelected ? 1.6 : 0), 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
        if (isSelected || isHover) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.r + 5, 0, Math.PI * 2);
          ctx.strokeStyle = color;
          ctx.lineWidth = 1.2;
          ctx.globalAlpha = 0.5;
          ctx.stroke();
          ctx.globalAlpha = dimmed ? 0.25 : 1;
        }
        if (node.type === "entity" && (transform.scale > 0.62 || isHover || isSelected)) {
          const label = node.name || "";
          ctx.font = `${isSelected || isHover ? "600" : "500"} ${Math.max(9, 10.5 / transform.scale)}px "Inter", sans-serif`;
          ctx.textAlign = "center";
          ctx.textBaseline = "top";
          ctx.fillStyle = isSelected || isHover ? "#e9eef4" : "rgba(230,238,246,0.72)";
          ctx.fillText(label.length > 26 ? `${label.slice(0, 25)}…` : label, node.x, node.y + node.r + 4 / transform.scale);
        }
        ctx.globalAlpha = 1;
      });
      ctx.restore();

      const selectedName = selected?.name ? `${selected.name} — ` : "";
      ctx.fillStyle = "rgba(140,154,169,0.7)";
      ctx.font = '10px "JetBrains Mono", monospace';
      ctx.textAlign = "right";
      ctx.textBaseline = "bottom";
      ctx.fillText(`${selectedName}${nodes.length} nodes · ${links.length} edges`, width - 12, height - 10);
    }

    function frame() {
      if (destroyed) return;
      step();
      draw();
      requestAnimationFrame(frame);
    }

    function hitTest(sx, sy) {
      for (let i = nodes.length - 1; i >= 0; i -= 1) {
        const node = nodes[i];
        const screen = toScreen(node.x, node.y);
        if (Math.hypot(screen.x - sx, screen.y - sy) <= node.r * transform.scale + 5) return node;
      }
      return null;
    }

    function showTooltip(node, sx, sy) {
      if (!tooltip) return;
      if (!node) { tooltip.hidden = true; return; }
      const label = node.name || hostOf(node.url);
      tooltip.innerHTML = `<strong>${S.esc(label)}</strong><span>${S.esc(node.kind || node.type)}</span>`;
      tooltip.style.left = `${Math.min(width - 180, sx + 12)}px`;
      tooltip.style.top = `${Math.min(height - 54, sy + 12)}px`;
      tooltip.hidden = false;
    }

    function pick(node) {
      selected = node;
      if (inspector) {
        inspector.innerHTML = node ? selectionFor(node.name || node.url) : "";
        S.$("#focusNode")?.addEventListener("click", () => {
          S.state.caseEntity = node.name || "";
          S.loadActiveCase?.();
        });
      }
      alpha = Math.max(alpha, 0.25);
    }

    canvas.addEventListener("pointerdown", (event) => {
      canvas.setPointerCapture(event.pointerId);
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      const node = hitTest(sx, sy);
      if (node) {
        drag = { node, moved: false, startX: sx, startY: sy };
        node.fixed = true;
        alpha = 0.5;
      } else {
        pan = { startX: sx, startY: sy, x: transform.x, y: transform.y, moved: false };
      }
    });
    canvas.addEventListener("pointermove", (event) => {
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      if (drag) {
        const world = toWorld(sx, sy);
        drag.node.x = world.x;
        drag.node.y = world.y;
        drag.node.vx = 0;
        drag.node.vy = 0;
        if (Math.hypot(sx - drag.startX, sy - drag.startY) > 3) drag.moved = true;
        alpha = Math.max(alpha, 0.3);
        return;
      }
      if (pan) {
        transform.x = pan.x + (sx - pan.startX);
        transform.y = pan.y + (sy - pan.startY);
        if (Math.hypot(sx - pan.startX, sy - pan.startY) > 3) pan.moved = true;
        return;
      }
      const node = hitTest(sx, sy);
      if (node !== hovered) {
        hovered = node;
        canvas.style.cursor = node ? "pointer" : "grab";
        showTooltip(node, sx, sy);
      } else if (node) {
        showTooltip(node, sx, sy);
      }
    });
    const endPointer = (event) => {
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      if (drag) {
        drag.node.fixed = false;
        if (!drag.moved) pick(drag.node);
        drag = null;
      } else if (pan) {
        if (!pan.moved) pick(null);
        pan = null;
      }
      showTooltip(null);
    };
    canvas.addEventListener("pointerup", endPointer);
    canvas.addEventListener("pointercancel", endPointer);
    canvas.addEventListener("pointerleave", () => { hovered = null; showTooltip(null); });
    canvas.addEventListener("wheel", (event) => {
      event.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      const before = toWorld(sx, sy);
      const factor = event.deltaY < 0 ? 1.12 : 0.89;
      transform.scale = S.clamp(transform.scale * factor, 0.2, 3.2);
      transform.x = sx - before.x * transform.scale;
      transform.y = sy - before.y * transform.scale;
    }, { passive: false });

    shell.querySelector("[data-graph-fit]")?.addEventListener("click", fit);
    shell.querySelector("[data-graph-in]")?.addEventListener("click", () => {
      transform.scale = S.clamp(transform.scale * 1.25, 0.2, 3.2);
    });
    shell.querySelector("[data-graph-out]")?.addEventListener("click", () => {
      transform.scale = S.clamp(transform.scale / 1.25, 0.2, 3.2);
    });

    const observer = new ResizeObserver(() => resize());
    observer.observe(shell);
    if (S.state.graphCleanup) {
      try { S.state.graphCleanup(); } catch { /* ignore */ }
    }
    const cleanup = () => {
      destroyed = true;
      observer.disconnect();
      if (S.state.graphCleanup === cleanup) S.state.graphCleanup = null;
    };
    S.state.graphCleanup = cleanup;
    S.onTeardown(cleanup);
    resize();
    frame();
    return cleanup;
  }

  /* ---------------------------------------------------------------- */
  /* Case detail                                                       */
  /* ---------------------------------------------------------------- */
  function renderTab(container, data) {
    const tab = S.state.caseTab;
    if (tab === "graph") {
      const hasNodes = (data.nodes || []).length > 0;
      container.innerHTML = `
        ${S.state.caseEntity ? `<div class="mini-chips" style="margin-bottom:9px"><span class="mini-chip" style="color:var(--accent)">focus: ${S.esc(S.state.caseEntity)}</span><button class="mini-chip" id="clearFocus" style="cursor:pointer">clear ✕</button></div>` : ""}
        <div class="graph-shell">
          <canvas aria-label="Case relationship graph"></canvas>
          <div class="graph-tools">
            <button data-graph-in title="Zoom in">${S.icon("zoom-in")}</button>
            <button data-graph-out title="Zoom out">${S.icon("zoom-out")}</button>
            <button data-graph-fit title="Fit graph">${S.icon("fit")}</button>
          </div>
          <div class="graph-legend">
            <span class="legend-item"><span class="legend-dot" style="background:#c9f45b"></span>person</span>
            <span class="legend-item"><span class="legend-dot" style="background:#5fd7e8"></span>org</span>
            <span class="legend-item"><span class="legend-dot" style="background:#7fa8ff"></span>infra</span>
            <span class="legend-item"><span class="legend-dot" style="background:#6c7c8d"></span>source</span>
            <span class="legend-item"><span class="legend-dot" style="background:rgba(116,227,154,0.8)"></span>sourced fact</span>
            <span class="legend-item"><span class="legend-dot" style="background:rgba(242,180,95,0.9)"></span>lead</span>
          </div>
          <div class="graph-tip" hidden></div>
          ${hasNodes ? "" : `<div class="graph-empty">${S.icon("folder")}<br>No graph yet. Add a sourced fact or run case research.</div>`}
        </div>
        <div id="nodeInspector" style="margin-top:11px"></div>`;
      if (hasNodes) mountGraph(S.$(".graph-shell", container), data);
      S.$("#clearFocus")?.addEventListener("click", () => {
        S.state.caseEntity = "";
        S.loadActiveCase();
      });
      return;
    }

    if (tab === "facts") {
      container.innerHTML = (data.facts || []).length
        ? `<div class="evidence-list">${data.facts.map(factCard).join("")}</div>`
        : `<div class="empty">${S.icon("hash")}<strong>No facts yet</strong><p>Add a relationship with a source and an evidence quote. Without both, it stays a lead.</p><button class="btn btn-sm" id="emptyAddFact">${S.icon("plus")}Add a fact</button></div>`;
      S.$("#emptyAddFact")?.addEventListener("click", () => S.openTool("case_add_fact", { case: S.state.activeCase }));
      return;
    }

    if (tab === "sources") {
      const map = new Map();
      (data.mentions || []).forEach((mention) => {
        if (!mention.source_url) return;
        if (!map.has(mention.source_url)) map.set(mention.source_url, { url: mention.source_url, title: mention.title, count: 0 });
        map.get(mention.source_url).count += 1;
      });
      (data.facts || []).forEach((fact) => {
        if (!fact.source_url) return;
        if (!map.has(fact.source_url)) map.set(fact.source_url, { url: fact.source_url, title: "", count: 0 });
        map.get(fact.source_url).count += 1;
      });
      const sources = [...map.values()];
      container.innerHTML = sources.length ? `
        <div class="panel"><div class="panel-body tight">
          <table class="data-table"><thead><tr><th>Source</th><th>Mentions</th><th>URL</th></tr></thead><tbody>
            ${sources.map((source) => `<tr>
              <td>${S.esc(source.title || hostOf(source.url))}</td>
              <td class="mono">${source.count}</td>
              <td class="mono"><a class="j-url" href="${S.esc(source.url)}" target="_blank" rel="noreferrer noopener">${S.esc(S.truncate(source.url, 90))}</a></td>
            </tr>`).join("")}
          </tbody></table>
        </div></div>` : `<div class="empty">${S.icon("link")}<strong>No sources yet</strong><p>Case research and sourced facts attach URLs here automatically.</p></div>`;
      return;
    }

    if (tab === "observations") {
      container.innerHTML = (data.observations || []).length ? `
        <div class="evidence-list">${data.observations.map((observation) => `
          <div class="obs-card"><span class="obs-kind">note</span><div><p>${S.esc(observation.text)}</p>${observation.source_url ? `<a class="source-link" href="${S.esc(observation.source_url)}" target="_blank" rel="noreferrer noopener">${S.esc(observation.source_url)}</a>` : ""}</div></div>`).join("")}
        </div>` : `<div class="empty">${S.icon("book")}<strong>No observations</strong><p>Visual notes and analyst observations will appear here.</p></div>`;
      return;
    }

    if (tab === "search") {
      container.innerHTML = `
        <form class="toolbar" id="caseSearchForm">
          <div class="search-field">${S.icon("search")}<input class="input" id="caseSearchInput" type="search" placeholder="Search entities, sources, observations and facts…" autocomplete="off"></div>
          <button class="btn btn-primary" type="submit">${S.icon("search")}Search</button>
        </form>
        <div id="caseSearchResults"><div class="empty">${S.icon("search")}<strong>Full-text case search</strong><p>FTS5 when available, substring fallback otherwise.</p></div></div>`;
      const form = S.$("#caseSearchForm", container);
      const input = S.$("#caseSearchInput", container);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const query = input.value.trim();
        if (!query) return;
        const results = S.$("#caseSearchResults", container);
        results.innerHTML = `<div class="empty"><div class="spinner"></div><p>Searching the case…</p></div>`;
        try {
          const payload = await S.api(`/api/cases/${enc(S.state.activeCase)}/search?q=${encodeURIComponent(query)}&limit=40`);
          const entities = payload.entities || [];
          const sources = payload.sources || [];
          const observations = payload.observations || [];
          const facts = payload.facts || [];
          const total = entities.length + sources.length + observations.length + facts.length;
          if (!total) {
            results.innerHTML = `<div class="empty">${S.icon("search")}<strong>No matches</strong><p>Nothing in this case mentions “${S.esc(query)}”.</p></div>`;
            return;
          }
          results.innerHTML = `
            <p class="mono dim" style="margin:0 0 12px">${total} matches · ${S.esc(payload.mode || "like")}</p>
            ${entities.length ? `<div class="group-label">Entities · ${entities.length}</div><div class="mini-chips">${entities.map((entity) => `<span class="mini-chip">${S.esc(entity.name)} <span class="dim">${S.esc(entity.kind)}</span></span>`).join("")}</div>` : ""}
            ${facts.length ? `<div class="group-label">Facts · ${facts.length}</div><div class="evidence-list">${facts.map(factCard).join("")}</div>` : ""}
            ${sources.length ? `<div class="group-label">Sources · ${sources.length}</div><div class="panel"><div class="panel-body tight"><table class="data-table"><tbody>${sources.map((source) => `<tr><td><a class="j-url" href="${S.esc(source.url)}" target="_blank" rel="noreferrer noopener">${S.esc(source.title || source.url)}</a></td></tr>`).join("")}</tbody></table></div></div>` : ""}
            ${observations.length ? `<div class="group-label">Observations · ${observations.length}</div><div class="evidence-list">${observations.map((observation) => `<div class="obs-card"><span class="obs-kind">note</span><p>${S.esc(observation.text)}</p></div>`).join("")}</div>` : ""}`;
        } catch (err) {
          results.innerHTML = `<div class="result-banner bad">${S.icon("alert")}<span>${S.esc(err.message)}</span></div>`;
        }
      });
      input.focus({ preventScroll: true });
    }
  }

  S.loadActiveCase = async () => {
    const name = S.state.activeCase;
    if (!name) return;
    const detail = S.$("#caseDetail");
    if (!detail) return;
    detail.innerHTML = `<div class="panel"><div class="empty"><div class="spinner"></div><p>Loading ${S.esc(name)}…</p></div></div>`;
    try {
      const data = await S.api(`/api/cases/${enc(name)}/graph?limit=400${S.state.caseEntity ? `&entity=${encodeURIComponent(S.state.caseEntity)}` : ""}`);
      S.state.caseData = data;
      const counts = tabCounts(data);
      const facts = data.facts || [];
      const sourced = facts.filter((fact) => fact.status === "sourced").length;
      const panel = S.$("#caseSideList");
      if (panel) S.$$(".case-item", panel).forEach((el) => {
        el.classList.toggle("active", el.dataset.case === name);
      });
      detail.innerHTML = `
        <div class="case-title-row">
          <div style="flex:1;min-width:0">
            <h2>${S.esc(data.case?.name || name)}</h2>
            <p>${S.esc(data.case?.description || "No description.")}</p>
          </div>
          <div class="case-kpis">
            <div class="case-kpi"><b>${facts.length}</b><span>facts</span></div>
            <div class="case-kpi"><b>${sourced}</b><span>sourced</span></div>
            <div class="case-kpi"><b>${(data.nodes || []).filter((node) => node.type === "entity").length}</b><span>entities</span></div>
            <div class="case-kpi"><b>${counts.sources}</b><span>sources</span></div>
          </div>
        </div>
        <div class="panel" style="overflow:visible">
          <div style="display:flex;align-items:center;gap:8px;padding:8px 12px;border-bottom:1px solid var(--line-soft);flex-wrap:wrap">
            <div class="case-tabs" style="border:0;flex:1">
              ${[["graph", "Graph", (data.nodes || []).length], ["facts", "Facts", facts.length], ["sources", "Sources", counts.sources], ["observations", "Observations", counts.observations], ["search", "Search", null]].map(([id, label, count]) => `
                <button class="case-tab ${S.state.caseTab === id ? "active" : ""}" data-tab="${id}">${label}${count != null ? `<span class="count">${count}</span>` : ""}</button>`).join("")}
            </div>
            <button class="btn btn-sm" data-action="research">${S.icon("globe")}Research</button>
            <button class="btn btn-sm" data-action="addfact">${S.icon("plus")}Add fact</button>
            <button class="btn btn-sm btn-ghost" data-action="export">${S.icon("download")}Export</button>
          </div>
          <div class="panel-body" id="caseTabBody"></div>
        </div>
        ${data.note ? `<p class="dim" style="font-size:10.5px;margin:0">${S.esc(data.note)}</p>` : ""}`;
      const body = S.$("#caseTabBody", detail);
      renderTab(body, data);
      S.$$("[data-tab]", detail).forEach((tab) => tab.addEventListener("click", () => {
        S.state.caseTab = tab.dataset.tab;
        S.$$("[data-tab]", detail).forEach((other) => other.classList.toggle("active", other === tab));
        renderTab(body, data);
      }));
      S.$$("[data-action]", detail).forEach((button) => button.addEventListener("click", () => {
        const action = button.dataset.action;
        if (action === "research") S.openTool("case_research", { case: name });
        if (action === "addfact") S.openTool("case_add_fact", { case: name });
        if (action === "export") S.openTool("case_export", { case: name });
      }));
    } catch (err) {
      detail.innerHTML = `<div class="panel"><div class="empty">${S.icon("alert")}<strong>Could not load case</strong><p>${S.esc(err.message)}</p></div></div>`;
    }
  };

  S.routes.cases = async (view, params, meta) => {
    const cases = await S.loadCases();
    if (params.get("case")) S.state.activeCase = params.get("case");
    if (S.state.activeCase && !cases.some((item) => item.name === S.state.activeCase)) S.state.activeCase = "";
    if (!S.state.activeCase && cases.length) S.state.activeCase = cases[0].name;
    S.state.caseData = null;
    S.state.caseTab = "graph";
    S.state.caseEntity = "";

    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "private investigations",
          title: "Cases, <span class=\"accent\">evidence-first.</span>",
          sub: "Entities, sources and explicit relationships stored in a local SQLite database. Mentions stay separate from facts; every claim needs a source and a quote.",
          actions: `<button class="btn" onclick="SIGNAL.openTool('case_create')">${S.icon("plus")}New case</button><button class="btn" onclick="SIGNAL.openTool('case_export')">${S.icon("download")}Export</button>`,
        })}
        <div class="cases-layout">
          <aside class="case-side">
            <div class="panel">
              <div class="panel-head"><h3>Case index</h3><span class="spacer"></span><span class="hint">${cases.length}</span></div>
              <div class="case-create">
                <input class="input" id="quickCaseName" placeholder="New case name…" autocomplete="off">
                <button class="btn btn-primary btn-sm" id="quickCaseCreate" title="Create case">${S.icon("plus")}</button>
              </div>
              <div class="panel-body tight"><div class="case-list" id="caseSideList">${cases.length ? cases.map(caseItem).join("") : `<div class="empty" style="padding:26px 14px">${S.icon("folder")}<strong>No cases</strong><p>Create one to start collecting evidence.</p></div>`}</div></div>
              ${S.state.casesError ? `<div class="panel-foot red">${S.esc(S.state.casesError)}</div>` : `<div class="panel-foot">${S.esc(meta.caseDb.path)}</div>`}
            </div>
          </aside>
          <section class="case-detail" id="caseDetail">
            ${S.state.activeCase ? "" : `<div class="panel"><div class="empty">${S.icon("folder")}<strong>No case selected</strong><p>Create a case on the left, or open one of the existing investigations.</p></div></div>`}
          </section>
        </div>
      </div>`;

    S.$$("#caseSideList .case-item").forEach((item) => item.addEventListener("click", () => {
      S.state.activeCase = item.dataset.case;
      S.state.caseTab = "graph";
      S.state.caseEntity = "";
      history.replaceState(null, "", `#/cases?case=${encodeURIComponent(item.dataset.case)}`);
      S.$$("#caseSideList .case-item").forEach((other) => other.classList.toggle("active", other === item));
      S.loadActiveCase();
    }));

    const create = async () => {
      const input = S.$("#quickCaseName");
      const name = input.value.trim();
      if (!name) { input.focus(); return; }
      const button = S.$("#quickCaseCreate");
      button.disabled = true;
      try {
        const job = await S.runJob("case_create", { name }, 60);
        if (job.status !== "succeeded") throw new Error(job.error?.message || "case_create failed");
        S.state.cases = null;
        S.state.activeCase = name;
        history.replaceState(null, "", `#/cases?case=${encodeURIComponent(name)}`);
        S.toast(`Case “${name}” created`, "ok");
        S.routes.cases(view, new URLSearchParams({ case: name }), meta);
      } catch (err) {
        button.disabled = false;
        S.toast(err.message, "err");
      }
    };
    S.$("#quickCaseCreate")?.addEventListener("click", create);
    S.$("#quickCaseName")?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") create();
    });

    if (S.state.activeCase) await S.loadActiveCase();
  };
})();
