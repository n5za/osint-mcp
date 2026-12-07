/* SIGNAL — Command palette. */
(() => {
  "use strict";
  const S = window.SIGNAL;
  const scrim = S.$("#paletteScrim");
  const input = S.$("#paletteInput");
  const results = S.$("#paletteResults");
  const count = S.$("#paletteCount");

  const NAV = [
    { id: "dashboard", label: "Command Center", icon: "grid", hint: "target console & activity" },
    { id: "tools", label: "Toolbox", icon: "wrench", hint: "all 88 tools" },
    { id: "playbooks", label: "Playbooks", icon: "book", hint: "repeatable flows" },
    { id: "cases", label: "Cases", icon: "folder", hint: "local evidence graph" },
    { id: "runs", label: "Runs", icon: "clock", hint: "job history" },
    { id: "doctor", label: "Diagnostics", icon: "pulse", hint: "engine & dependencies" },
  ];

  const CATEGORY_ICON = {
    overview: "globe", dns: "server", domain: "globe", ip: "server", surface: "terminal",
    intel: "shield", identity: "user", email: "mail", search: "search", browser: "eye",
    cases: "folder", utility: "hash",
  };

  function itemsFor(query) {
    const q = query.trim().toLowerCase();
    const items = [];
    NAV.forEach((nav) => items.push({ kind: "nav", id: nav.id, label: nav.label, hint: nav.hint, icon: nav.icon, route: nav.id }));
    S.state.tools.forEach((tool) => items.push({
      kind: "tool", id: tool.name, label: tool.title, hint: tool.name, icon: CATEGORY_ICON[tool.category] || "wrench",
      tool, mode: tool.mode, category: tool.category,
    }));
    (S.state.cases || []).forEach((item) => items.push({
      kind: "case", id: item.name, label: item.name,
      hint: `${item.entities ?? 0} entities · ${item.facts ?? 0} facts`, icon: "folder",
    }));
    if (!q) {
      const pinned = S.state.pins;
      const tools = [...items.filter((item) => item.kind === "tool")]
        .sort((a, b) => Number(pinned.has(b.id)) - Number(pinned.has(a.id)));
      const nav = items.filter((item) => item.kind === "nav");
      const cases = items.filter((item) => item.kind === "case");
      return [
        ...nav.map((item) => ({ ...item, group: "Jump to" })),
        ...tools.slice(0, 8).map((item) => ({ ...item, group: "Tools" })),
        ...cases.slice(0, 3).map((item) => ({ ...item, group: "Cases" })),
      ];
    }
    const scored = items.map((item) => {
      const haystack = `${item.label} ${item.hint} ${item.category || ""}`.toLowerCase();
      let score = haystack.includes(q) ? 1 : 0;
      if (item.kind === "nav" && item.label.toLowerCase().startsWith(q)) score += 6;
      if (item.label.toLowerCase().startsWith(q)) score += 4;
      if (item.hint.toLowerCase().startsWith(q)) score += 2;
      return { item, score };
    }).filter((entry) => entry.score > 0);
    scored.sort((a, b) => b.score - a.score || a.item.label.localeCompare(b.item.label));
    return scored.slice(0, 30).map((entry) => ({ ...entry.item, group: entry.item.kind === "tool" ? "Tools" : entry.item.kind === "case" ? "Cases" : "Jump to" }));
  }

  function paint() {
    const query = input.value;
    const items = itemsFor(query);
    S.state.paletteItems = items;
    if (S.state.paletteIndex >= items.length) S.state.paletteIndex = 0;
    if (!items.length) {
      results.innerHTML = `<div class="palette-empty">Nothing matches “${S.esc(query)}”. Try a tool name like <span class="mono">dns_lookup</span>.</div>`;
      count.textContent = "";
      return;
    }
    let lastGroup = "";
    results.innerHTML = items.map((item, index) => {
      let group = "";
      if (item.group !== lastGroup) {
        group = `<div class="palette-group">${S.esc(item.group)}</div>`;
        lastGroup = item.group;
      }
      const badges = [];
      if (item.kind === "tool" && item.mode !== "passive") badges.push(`<span class="badge ${S.esc(item.mode)}">${S.esc(item.mode)}</span>`);
      if (item.kind === "case") badges.push(`<span class="badge local">case</span>`);
      return `${group}<button class="palette-item ${index === S.state.paletteIndex ? "selected" : ""}" data-index="${index}">
        ${S.icon(item.icon)}
        <span class="pi-main"><strong>${S.esc(item.label)}</strong><small>${S.esc(item.hint)}</small></span>
        <span class="pi-badge">${badges.join("")}</span>
        ${S.icon("arrow")}
      </button>`;
    }).join("");
    count.textContent = `${items.length} result${items.length === 1 ? "" : "s"}`;
    S.$$(".palette-item", results).forEach((el) => {
      el.addEventListener("click", () => S.runPaletteItem(S.state.paletteItems[Number(el.dataset.index)]));
      el.addEventListener("pointermove", () => {
        S.state.paletteIndex = Number(el.dataset.index);
        S.$$(".palette-item", results).forEach((other) => other.classList.toggle("selected", other === el));
      });
    });
    S.$(".palette-item.selected", results)?.scrollIntoView({ block: "nearest" });
  }

  S.runPaletteItem = (item) => {
    if (!item) return;
    S.closePalette();
    if (item.kind === "tool") S.openTool(item.id);
    else if (item.kind === "case") S.navigate(`#/cases?case=${encodeURIComponent(item.id)}`);
    else S.navigate(`#/${item.route}`);
  };

  S.openPalette = async () => {
    S.state.paletteOpen = true;
    S.state.paletteIndex = 0;
    scrim.hidden = false;
    input.value = "";
    paint();
    input.focus();
    await S.loadCases();
    paint();
  };

  S.closePalette = () => {
    S.state.paletteOpen = false;
    scrim.hidden = true;
  };

  S.togglePalette = () => {
    if (S.state.paletteOpen) S.closePalette();
    else S.openPalette();
  };

  input.addEventListener("input", () => {
    S.state.paletteIndex = 0;
    paint();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const total = S.state.paletteItems.length;
      if (!total) return;
      const delta = event.key === "ArrowDown" ? 1 : -1;
      S.state.paletteIndex = (S.state.paletteIndex + delta + total) % total;
      paint();
    } else if (event.key === "Enter") {
      event.preventDefault();
      S.runPaletteItem(S.state.paletteItems[S.state.paletteIndex]);
    } else if (event.key === "Escape") {
      S.closePalette();
    }
  });
  scrim.addEventListener("click", (event) => {
    if (event.target === scrim) S.closePalette();
  });
})();
