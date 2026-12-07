/* SIGNAL — core: state, API client, helpers, router.
   Classic script; everything hangs off window.SIGNAL. */
window.SIGNAL = window.SIGNAL || {};
(() => {
  "use strict";
  const S = window.SIGNAL;

  S.state = {
    meta: null,
    tools: [],
    toolMap: new Map(),
    categories: [],
    route: "dashboard",
    params: new URLSearchParams(),
    pins: new Set(readJSON("signal.pins", [])),
    cases: null,
    casesError: "",
    activeCase: sessionStorage.getItem("signal.case") || "",
    caseData: null,
    caseTab: "graph",
    caseEntity: "",
    toolFilter: { q: "", cat: "all", mode: "all" },
    activeJobId: null,
    currentJob: null,
    pollTimer: null,
    elapsedTimer: null,
    paletteOpen: false,
    paletteItems: [],
    paletteIndex: 0,
    token: sessionStorage.getItem("signal.token") || "",
    metaPromise: null,
    teardowns: [],
    viewTimer: null,
  };

  /* ---------------------------------------------------------------- */
  /* DOM + formatting helpers                                          */
  /* ---------------------------------------------------------------- */
  S.$ = (sel, root = document) => root.querySelector(sel);
  S.$$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  S.esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));

  S.icon = (name, cls = "") =>
    `<svg${cls ? ` class="${cls}"` : ""} viewBox="0 0 24 24" aria-hidden="true"><use href="#i-${name}"/></svg>`;

  S.clamp = (n, min, max) => Math.max(min, Math.min(max, n));

  S.fmtDuration = (ms) => {
    if (ms == null) return "—";
    if (ms < 1000) return `${ms} ms`;
    if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
    const m = Math.floor(ms / 60_000);
    const s = Math.round((ms % 60_000) / 1000);
    return `${m}m ${s}s`;
  };

  S.fmtTime = (iso) => {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };

  S.fmtDate = (iso) => {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleDateString([], { month: "short", day: "numeric" });
  };

  S.ago = (iso) => {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "—";
    const diff = (Date.now() - date.getTime()) / 1000;
    if (diff < 10) return "just now";
    if (diff < 60) return `${Math.floor(diff)}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  };

  S.uptime = (seconds) => {
    if (seconds == null) return "—";
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return m ? `${h}h ${m}m` : `${h}h`;
  };

  S.truncate = (text, n = 90) => {
    const str = String(text ?? "");
    return str.length > n ? str.slice(0, n - 1) + "…" : str;
  };

  S.readJSON = readJSON;
  function readJSON(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  S.savePins = () => {
    localStorage.setItem("signal.pins", JSON.stringify([...S.state.pins]));
  };

  S.modeBadge = (mode) => {
    const label = { passive: "passive", active: "active", browser: "browser", local: "local" }[mode] || mode;
    return `<span class="badge ${S.esc(mode)}">${S.esc(label)}</span>`;
  };

  S.statusBadge = (status) => {
    const labels = { succeeded: "done", failed: "failed", running: "running", queued: "queued", cancelled: "cancelled" };
    return `<span class="status-badge ${S.esc(status)}"><span class="dot"></span>${S.esc(labels[status] || status)}</span>`;
  };

  S.copy = async (text, message = "Copied to clipboard") => {
    try {
      await navigator.clipboard.writeText(text);
      S.toast(message, "ok");
    } catch {
      S.toast("Clipboard unavailable in this browser", "err");
    }
  };

  S.download = (filename, text, mime = "application/json") => {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  /* ---------------------------------------------------------------- */
  /* Toasts                                                            */
  /* ---------------------------------------------------------------- */
  S.toast = (message, kind = "info") => {
    const root = S.$("#toasts");
    if (!root) return;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    const iconName = kind === "ok" ? "check" : kind === "err" ? "alert" : "pulse";
    el.innerHTML = `${S.icon(iconName, "t-icon")}<span>${S.esc(message)}</span>`;
    root.appendChild(el);
    setTimeout(() => {
      el.classList.add("out");
      setTimeout(() => el.remove(), 220);
    }, 3600);
  };

  /* ---------------------------------------------------------------- */
  /* API client                                                        */
  /* ---------------------------------------------------------------- */
  S.api = async (path, options = {}) => {
    const headers = new Headers(options.headers || {});
    if (S.state.token) headers.set("x-osint-token", S.state.token);
    if (options.body && !(options.body instanceof Blob) && typeof options.body !== "string") {
      headers.set("content-type", "application/json");
      options.body = JSON.stringify(options.body);
    }
    let response;
    try {
      response = await fetch(path, { ...options, headers });
    } catch (err) {
      throw new Error(`Cannot reach the local console (${err.message})`);
    }
    if (response.status === 401) {
      S.showTokenGate();
      throw new Error("A web token is required");
    }
    const isJson = (response.headers.get("content-type") || "").includes("application/json");
    const payload = isJson ? await response.json().catch(() => null) : await response.text();
    if (!response.ok) {
      const detail = payload && (payload.detail || payload.error);
      throw new Error(typeof detail === "string" ? detail : `${response.status} ${response.statusText}`);
    }
    return payload;
  };

  S.showTokenGate = () => {
    const gate = S.$("#tokenGate");
    if (gate) gate.hidden = false;
  };

  S.ensureMeta = async (force = false) => {
    if (S.state.meta && !force) return S.state.meta;
    if (S.state.metaPromise && !force) return S.state.metaPromise;
    S.state.metaPromise = (async () => {
      const [meta, tools] = await Promise.all([S.api("/api/meta"), S.api("/api/tools")]);
      S.state.meta = meta;
      S.state.tools = tools.tools || [];
      S.state.toolMap = new Map(S.state.tools.map((tool) => [tool.name, tool]));
      S.state.categories = meta.categories || [];
      S.paintSidebar();
      S.paintStatus();
      return meta;
    })();
    try {
      return await S.state.metaPromise;
    } finally {
      S.state.metaPromise = null;
    }
  };

  /* ---------------------------------------------------------------- */
  /* Routing                                                           */
  /* ---------------------------------------------------------------- */
  S.routes = {};
  S.titles = {
    dashboard: "Command Center",
    tools: "Toolbox",
    playbooks: "Playbooks",
    cases: "Cases",
    runs: "Runs",
    doctor: "Diagnostics",
  };

  S.parseRoute = () => {
    const raw = (location.hash || "#/dashboard").replace(/^#\/?/, "");
    const [path, query = ""] = raw.split("?");
    const route = path.split("/")[0] || "dashboard";
    const params = new URLSearchParams(query);
    S.state.route = route;
    S.state.params = params;
    return { route, params };
  };

  S.navigate = (hash) => {
    if (location.hash === hash) S.route();
    else location.hash = hash;
  };

  S.onTeardown = (fn) => {
    S.state.teardowns.push(fn);
  };

  S.setCrumbs = (text) => {
    const el = S.$("#crumbs");
    if (el) el.textContent = text;
    document.title = `${text} — SIGNAL`;
  };

  S.setActiveNav = (route) => {
    S.$$("#nav a").forEach((link) => {
      link.classList.toggle("active", link.dataset.nav === route);
    });
  };

  S.route = async () => {
    const { route, params } = S.parseRoute();
    S.state.teardowns.forEach((fn) => {
      try { fn(); } catch { /* teardown should never break navigation */ }
    });
    S.state.teardowns = [];
    if (S.state.viewTimer) {
      clearInterval(S.state.viewTimer);
      S.state.viewTimer = null;
    }
    S.setActiveNav(route);
    const target = S.$("#view");
    target.innerHTML = `<div class="view-inner"><div class="empty"><div class="spinner"></div><p>Loading console…</p></div></div>`;
    try {
      const meta = await S.ensureMeta();
      S.setCrumbs(S.titles[route] || "Console");
      const renderer = S.routes[route] || S.routes.dashboard;
      await renderer(target, params, meta);
      target.scrollTop = 0;
    } catch (err) {
      S.setCrumbs("Console");
      target.innerHTML = `<div class="view-inner"><div class="panel"><div class="empty">${S.icon("alert")}<strong>Could not load</strong><p>${S.esc(err.message)}</p><button class="btn" onclick="SIGNAL.route()">Retry</button></div></div></div>`;
    }
    document.body.classList.remove("nav-open");
    S.$("#sidebar")?.classList.remove("open");
  };

  S.pageHead = ({ eyebrow, title, sub, actions = "" }) => `
    <div class="page-head">
      <div>
        ${eyebrow ? `<span class="eyebrow">${S.esc(eyebrow)}</span>` : ""}
        <h1 class="page-title">${title}</h1>
        ${sub ? `<p class="page-sub">${sub}</p>` : ""}
      </div>
      ${actions ? `<div class="page-actions">${actions}</div>` : ""}
    </div>`;

  /* ---------------------------------------------------------------- */
  /* Sidebar + status                                                  */
  /* ---------------------------------------------------------------- */
  S.paintSidebar = () => {
    const list = S.$("#pinnedList");
    if (!list) return;
    const pinned = [...S.state.pins].map((name) => S.state.toolMap.get(name)).filter(Boolean);
    if (!pinned.length) {
      list.innerHTML = `<p class="pinned-empty">Pin a tool from the toolbox.</p>`;
      return;
    }
    list.innerHTML = pinned.map((tool) => `
      <button class="pinned-item" data-tool="${S.esc(tool.name)}" title="${S.esc(tool.brief)}">
        <span class="pin-dot"></span><span>${S.esc(tool.title)}</span>
      </button>`).join("");
    S.$$("#pinnedList .pinned-item").forEach((btn) => {
      btn.addEventListener("click", () => S.openTool(btn.dataset.tool));
    });
  };

  S.paintStatus = () => {
    const meta = S.state.meta;
    if (!meta) return;
    const detail = S.$("#engineDetail");
    if (detail) detail.textContent = `${meta.toolCount} tools · v${meta.version}`;
    const pill = S.$("#statusText");
    if (pill) pill.textContent = meta.authRequired ? "token" : "local";
  };

  S.loadCases = async (force = false) => {
    if (S.state.cases && !force) return S.state.cases;
    try {
      const data = await S.api("/api/cases");
      S.state.cases = data.cases || [];
      S.state.casesError = "";
    } catch (err) {
      S.state.cases = [];
      S.state.casesError = err.message;
    }
    return S.state.cases;
  };

  /* Update the running job counter in the sidebar once in a while. */
  S.startStatusLoop = () => {
    setInterval(async () => {
      try {
        const meta = await S.api("/api/meta");
        S.state.meta = { ...S.state.meta, ...meta };
        S.paintStatus();
      } catch { /* console offline; keep quiet */ }
    }, 20_000);
  };
})();
