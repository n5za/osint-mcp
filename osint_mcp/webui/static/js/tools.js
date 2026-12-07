/* SIGNAL — Toolbox. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  const FILTERS = [
    { id: "all", label: "All modes" },
    { id: "passive", label: "Passive" },
    { id: "active", label: "Active" },
    { id: "browser", label: "Browser" },
    { id: "local", label: "Local" },
  ];

  const matches = (tool, filter) => {
    const query = filter.q.trim().toLowerCase();
    if (filter.cat !== "all" && tool.category !== filter.cat) return false;
    if (filter.mode !== "all" && tool.mode !== filter.mode) return false;
    if (!query) return true;
    return [tool.name, tool.title, tool.brief, tool.description, tool.category]
      .join(" ").toLowerCase().includes(query);
  };

  function card(tool) {
    const pinned = S.state.pins.has(tool.name);
    const flags = [];
    if (tool.mode === "active") flags.push(`<span class="badge active">active</span>`);
    if (tool.mode === "browser") flags.push(`<span class="badge browser">browser</span>`);
    if (tool.mode === "local") flags.push(`<span class="badge local">local</span>`);
    if (tool.requiresAuthorization) flags.push(`<span class="badge auth">authorized</span>`);
    if (tool.requiresKeys?.length) flags.push(`<span class="badge key" title="Requires an API key">key</span>`);
    if (tool.returnsImage) flags.push(`<span class="badge image">image</span>`);
    return `
      <article class="tool-card" data-tool="${S.esc(tool.name)}" tabindex="0" role="button" aria-label="Open ${S.esc(tool.title)}">
        <div class="tool-card-top">
          <span class="tool-name">${S.esc(tool.name)}</span>
          <span class="spacer"></span>
          ${flags.join("")}
          <button class="pin-btn ${pinned ? "on" : ""}" data-pin="${S.esc(tool.name)}" title="${pinned ? "Unpin" : "Pin"} ${S.esc(tool.title)}" aria-label="${pinned ? "Unpin" : "Pin"}">${S.icon("star")}</button>
        </div>
        <h3>${S.esc(tool.title)}</h3>
        <p>${S.esc(tool.brief || "No description.")}</p>
        <div class="tool-card-foot">
          <span class="tool-cat">${S.esc(tool.category)}</span>
          <span class="tool-go">${S.icon("arrow")}</span>
        </div>
      </article>`;
  }

  function renderGrid(container) {
    const filter = S.state.toolFilter;
    const tools = S.state.tools.filter((tool) => matches(tool, filter));
    const count = S.$("#toolCount");
    if (count) count.textContent = `${tools.length} of ${S.state.tools.length} tools`;
    if (!tools.length) {
      container.innerHTML = `<div class="empty">${S.icon("search")}<strong>No tools match</strong><p>Try a different keyword, category or mode.</p><button class="btn btn-sm" id="clearFilter">Clear filters</button></div>`;
      S.$("#clearFilter")?.addEventListener("click", () => {
        S.state.toolFilter = { q: "", cat: "all", mode: "all" };
        S.$$("#catChips .chip").forEach((chip) => chip.classList.toggle("active", chip.dataset.cat === "all"));
        S.$$("#modeChips .chip").forEach((chip) => chip.classList.toggle("active", chip.dataset.mode === "all"));
        const search = S.$("#toolSearch");
        if (search) search.value = "";
        renderGrid(container);
      });
      return;
    }
    const groups = new Map();
    tools.forEach((tool) => {
      if (!groups.has(tool.category)) groups.set(tool.category, []);
      groups.get(tool.category).push(tool);
    });
    const order = S.state.categories.map((category) => category.id);
    const labels = new Map(S.state.categories.map((category) => [category.id, category.label]));
    container.innerHTML = order.filter((id) => groups.has(id)).map((id) => `
      <div class="group-label">${S.esc(labels.get(id) || id)} · ${groups.get(id).length}</div>
      <div class="tool-grid">${groups.get(id).map(card).join("")}</div>`).join("");
    wireCards(container);
  }

  function wireCards(container) {
    S.$$(".tool-card", container).forEach((el) => {
      const open = () => S.openTool(el.dataset.tool);
      el.addEventListener("click", (event) => {
        if (event.target.closest("[data-pin]")) return;
        open();
      });
      el.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          open();
        }
      });
    });
    S.$$("[data-pin]", container).forEach((btn) => btn.addEventListener("click", (event) => {
      event.stopPropagation();
      const name = btn.dataset.pin;
      if (S.state.pins.has(name)) S.state.pins.delete(name);
      else S.state.pins.add(name);
      S.savePins();
      S.paintSidebar();
      btn.classList.toggle("on", S.state.pins.has(name));
      S.toast(S.state.pins.has(name) ? "Pinned to sidebar" : "Unpinned", "info");
    }));
  }

  S.routes.tools = async (view, params, meta) => {
    if (params.get("q")) S.state.toolFilter.q = params.get("q");
    if (params.get("cat")) S.state.toolFilter.cat = params.get("cat");
    if (params.get("mode")) S.state.toolFilter.mode = params.get("mode");

    const categoryChips = [{ id: "all", label: "All", count: meta.toolCount }, ...meta.categories]
      .filter((category) => category.id === "all" || category.count > 0)
      .map((category) => `<button class="chip ${S.state.toolFilter.cat === category.id ? "active" : ""}" data-cat="${S.esc(category.id)}">${S.esc(category.label)}${category.count != null ? `<span class="count">${category.count}</span>` : ""}</button>`)
      .join("");
    const modeChips = FILTERS.map((filter) =>
      `<button class="chip ${S.state.toolFilter.mode === filter.id ? "active" : ""}" data-mode="${filter.id}">${filter.label}</button>`).join("");

    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "the toolbox",
          title: "Every tool, <span class=\"accent\">one runner.</span>",
          sub: `${meta.toolCount} tools grouped by job. Press <kbd class="mono">/</kbd> to search, click a card to open its schema-driven form. Pins live in the sidebar.`,
          actions: `<button class="btn" onclick="SIGNAL.openPalette()">${S.icon("command")}Command palette</button>`,
        })}
        <div class="toolbar">
          <div class="search-field">${S.icon("search")}<input class="input" id="toolSearch" type="search" placeholder="Search tools, categories, descriptions…" value="${S.esc(S.state.toolFilter.q)}" autocomplete="off"></div>
          <span class="toolbar-meta" id="toolCount"></span>
        </div>
        <div class="chip-row" id="catChips" style="margin-bottom:8px">${categoryChips}</div>
        <div class="chip-row" id="modeChips" style="margin-bottom:20px">${modeChips}</div>
        <div id="toolResults"></div>
      </div>`;

    const results = S.$("#toolResults");
    renderGrid(results);
    const search = S.$("#toolSearch");
    let debounce = null;
    search.addEventListener("input", () => {
      clearTimeout(debounce);
      debounce = setTimeout(() => {
        S.state.toolFilter.q = search.value;
        renderGrid(results);
      }, 90);
    });
    S.$$("#catChips .chip").forEach((chip) => chip.addEventListener("click", () => {
      S.state.toolFilter.cat = chip.dataset.cat;
      S.$$("#catChips .chip").forEach((other) => other.classList.toggle("active", other === chip));
      renderGrid(results);
    }));
    S.$$("#modeChips .chip").forEach((chip) => chip.addEventListener("click", () => {
      S.state.toolFilter.mode = chip.dataset.mode;
      S.$$("#modeChips .chip").forEach((other) => other.classList.toggle("active", other === chip));
      renderGrid(results);
    }));
    if (!params.get("q")) search.focus({ preventScroll: true });
  };
})();
