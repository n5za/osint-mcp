/* SIGNAL — Command Center. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  const QUICK = {
    domain: { tool: "recon_domain", field: "domain", hint: "example.com", placeholder: "example.com" },
    ip: { tool: "recon_ip", field: "ip", hint: "8.8.8.8", placeholder: "8.8.8.8" },
    url: { tool: "http_headers_audit", field: "url", hint: "https://example.com", placeholder: "https://example.com/path" },
    username: { tool: "identity_lookup", field: "identifier", hint: "nasa", placeholder: "handle, @handle, or email" },
    email: { tool: "identity_lookup", field: "identifier", hint: "name@example.com", placeholder: "name@example.com" },
  };

  function detectTarget(value) {
    const text = value.trim();
    if (!text) return "domain";
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(text)) return "email";
    if (/^https?:\/\//i.test(text)) return "url";
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(text) || /^[0-9a-f:]{6,}$/i.test(text) && text.includes(":")) return "ip";
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(text)) return "domain";
    return "username";
  }

  const PROFILE_HOSTS = {
    "instagram.com": "Instagram", "x.com": "X", "twitter.com": "X",
    "github.com": "GitHub", "tiktok.com": "TikTok", "threads.net": "Threads",
    "facebook.com": "Facebook", "reddit.com": "Reddit",
  };
  const NON_HANDLES = new Set(["p", "reel", "reels", "explore", "hashtag", "stories", "accounts", "about"]);

  function profileTarget(value) {
    let url;
    try { url = new URL(value.trim()); } catch { return null; }
    if (!/^https?:$/.test(url.protocol)) return null;
    const host = url.hostname.replace(/^www\./, "").toLowerCase();
    const platform = PROFILE_HOSTS[host];
    if (!platform) return null;
    const segment = url.pathname.split("/").filter(Boolean)[0] || "";
    const handle = decodeURIComponent(segment).replace(/^@/, "").trim();
    if (!handle || NON_HANDLES.has(handle.toLowerCase())) return null;
    return { platform, handle };
  }

  function statStrip(meta, cases, runs) {
    const keysOn = (meta.keys || []).filter((key) => key.present).length;
    return `
      <div class="stats-strip">
        <div class="stat"><span class="stat-label">Toolbox</span><span class="stat-value">${meta.toolCount}<small>tools</small></span><span class="stat-foot">${meta.categories.length} categories · one engine</span></div>
        <div class="stat"><span class="stat-label">Local cases</span><span class="stat-value">${cases == null ? "—" : cases.length}<small>saved</small></span><span class="stat-foot">SQLite · ${meta.caseDb.exists ? "on disk" : "will be created"}</span></div>
        <div class="stat"><span class="stat-label">Runs this session</span><span class="stat-value">${runs == null ? "—" : runs}<small>jobs</small></span><span class="stat-foot">bounded in-memory history</span></div>
        <div class="stat"><span class="stat-label">API keys</span><span class="stat-value">${keysOn}<small>of ${(meta.keys || []).length}</small></span><span class="stat-foot">${keysOn ? "enrichment enabled" : "keyless mode — still fully usable"}</span></div>
      </div>`;
  }

  function enginePanel(meta) {
    const keysOn = (meta.keys || []).filter((key) => key.present);
    return `
      <div class="panel engine-panel">
        <div class="panel-head"><h3>Engine</h3><span class="spacer"></span><span class="hint">local</span></div>
        <div class="panel-body">
          <div class="engine-line"><span>Version</span><strong>v${S.esc(meta.version)}</strong></div>
          <div class="engine-line"><span>Uptime</span><strong>${S.esc(S.uptime(meta.uptimeSeconds))}</strong></div>
          <div class="engine-line"><span>Python</span><strong>${S.esc(meta.python)}</strong></div>
          <div class="engine-line"><span>Private ranges</span><strong>${meta.allowPrivate ? "allowed" : "blocked"}</strong></div>
          <div class="engine-meter" aria-hidden="true"><i style="width:${Math.min(100, (keysOn.length / Math.max(1, (meta.keys || []).length)) * 100)}%"></i><i style="width:${meta.allowPrivate ? 12 : 0}%"></i></div>
          <p class="engine-note">${keysOn.length ? `${keysOn.map((key) => key.name).join(", ")} configured.` : "No provider keys — passive, keyless tools work out of the box."}</p>
          <button class="btn btn-sm block" onclick="SIGNAL.navigate('#/doctor')">${S.icon("pulse")}Run diagnostics</button>
        </div>
      </div>`;
  }


  function coverageGrid(meta) {
    const categories = (meta.categories || []).filter((category) => category.count > 0);
    if (!categories.length) return "";
    const max = Math.max(...categories.map((category) => category.count));
    return `
      <div class="console-coverage">
        <div class="coverage-head">
          <span class="console-prompt">tool coverage</span>
          <span class="hint">${categories.length} categories · ${meta.toolCount} tools</span>
        </div>
        <div class="coverage-grid">
          ${categories.map((category) => `
            <button class="coverage-cell" onclick="SIGNAL.navigate('#/tools?cat=${encodeURIComponent(category.id)}')" title="Open ${S.esc(category.label)} tools">
              <span class="coverage-label"><b>${S.esc(category.label)}</b><em>${category.count}</em></span>
              <span class="coverage-bar"><i style="width:${Math.round((category.count / max) * 100)}%"></i></span>
            </button>`).join("")}
        </div>
      </div>`;
  }

  function playbookCards() {
    return (S.playbooks || []).slice(0, 4).map((playbook) => `
      <button class="playbook-card" data-playbook="${S.esc(playbook.id)}">
        <span class="playbook-tag">${S.esc(playbook.tag)}</span>
        <h3>${S.esc(playbook.title)}</h3>
        <p>${S.esc(playbook.blurb)}</p>
        <div class="playbook-steps">${playbook.steps.slice(0, 4).map((step) => `<span class="playbook-step">${S.esc(step.tool)}</span>`).join("")}</div>
      </button>`).join("");
  }

  function activityHtml(jobs) {
    if (!jobs.length) {
      return `<div class="empty">${S.icon("clock")}<strong>No runs yet</strong><p>Pick a tool or start from the target console. Every run appears here.</p></div>`;
    }
    return jobs.map((job) => {
      const dot = job.status === "running" ? "run" : job.status === "failed" ? "fail" : job.status === "cancelled" ? "warn" : "";
      return `<button class="activity-item" data-job="${S.esc(job.id)}">
        <span class="activity-dot ${dot}"></span>
        <span class="activity-main"><strong>${S.esc(job.tool)}</strong><small>${S.esc(job.argumentsPreview || job.title)}</small></span>
        <span class="activity-time">${S.esc(job.status === "running" ? "now" : S.ago(job.createdAt))}</span>
      </button>`;
    }).join("");
  }

  function caseSpotlight(cases) {
    if (!cases || !cases.length) {
      return `<div class="panel"><div class="panel-head"><h3>Case graph</h3><span class="spacer"></span><span class="hint">local</span></div><div class="empty">${S.icon("folder")}<strong>No cases yet</strong><p>Cases keep sources, entities and evidenced facts on this machine.</p><button class="btn btn-sm" onclick="SIGNAL.navigate('#/cases')">Create a case</button></div></div>`;
    }
    const latest = cases[0];
    return `
      <div class="panel">
        <div class="panel-head"><h3>Latest case</h3><span class="spacer"></span><span class="hint">${S.esc(S.ago(latest.created_at))}</span></div>
        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px">
          <div>
            <strong style="font-size:13.5px">${S.esc(latest.name)}</strong>
            <p class="dim" style="margin:4px 0 0;font-size:11.5px;line-height:1.5">${S.esc(S.truncate(latest.description || "No description.", 130))}</p>
          </div>
          <div class="case-kpis">
            <div class="case-kpi"><b>${latest.entities ?? 0}</b><span>entities</span></div>
            <div class="case-kpi"><b>${latest.facts ?? 0}</b><span>facts</span></div>
            <div class="case-kpi"><b>${latest.sources ?? 0}</b><span>sources</span></div>
          </div>
          <button class="btn btn-sm block" onclick="SIGNAL.navigate('#/cases?case=${encodeURIComponent(latest.name)}')">${S.icon("arrow")}Open case map</button>
        </div>
      </div>`;
  }

  S.routes.dashboard = async (view, params, meta) => {
    const [cases, jobPayload] = await Promise.all([
      S.loadCases(),
      S.api("/api/jobs?limit=8").then((data) => data).catch(() => ({ jobs: [], total: 0 })),
    ]);
    const jobs = jobPayload.jobs || [];
    const runTotal = jobPayload.total ?? jobs.length;
    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "local intelligence console",
          title: "Start with a <span class=\"accent\">target.</span>",
          sub: "Ninety-one reconnaissance tools, one keyboard-first console. Passive by default, active only with authorization — all evidence stays on this machine.",
          actions: `<button class="btn" onclick="SIGNAL.navigate('#/tools')">${S.icon("wrench")}Browse toolbox</button><button class="btn btn-primary" onclick="SIGNAL.navigate('#/cases')">${S.icon("plus")}New case</button>`,
        })}
        <div class="hero-grid">
          <div class="target-console">
            <div class="console-top">
              <div class="console-title"><span class="console-prompt">target console</span><h2>What are you looking into?</h2><p>Auto-detects domains, IPs, URLs, emails and handles.</p></div>
              <div class="segmented" id="targetMode" role="tablist" aria-label="Target type">
                <button class="active" data-mode="auto">Auto</button>
                <button data-mode="domain">Domain</button>
                <button data-mode="ip">IP</button>
                <button data-mode="url">URL</button>
                <button data-mode="username">Handle</button>
              </div>
            </div>
            <form class="target-row" id="targetForm">
              <div class="target-field">${S.icon("search")}<input id="targetInput" type="text" placeholder="example.com" autocomplete="off" spellcheck="false" aria-label="Target"></div>
              <button class="btn btn-primary target-go" type="submit">${S.icon("arrow")}Run recon</button>
            </form>
            <div class="target-hints">
              <span>Try</span>
              <button class="hint-chip" data-example="example.com">example.com</button>
              <button class="hint-chip" data-example="https://example.com">https://example.com</button>
              <button class="hint-chip" data-example="8.8.8.8">8.8.8.8</button>
              <button class="hint-chip" data-example="nasa">nasa</button>
              <button class="hint-chip" data-example="name@example.com">name@example.com</button>
              <button class="hint-chip" data-example="https://www.instagram.com/example/">profile URL</button>
            </div>
            <p class="target-detect" id="targetDetect"><span class="pulse-dot"></span>Auto-classification ready — paste a profile URL, domain, IP or handle.</p>
            <p class="engine-note">The console picks the narrowest first-pass tool: domain recon, IP recon, header audit, a rendered social profile or a full identity lookup. Profile URLs open in the browser tool; handles and emails run <code>identity_lookup</code> for rich profiles plus broad existence checks.</p>
            ${coverageGrid(meta)}
          </div>
          <div class="hero-side">
            ${enginePanel(meta)}
            ${caseSpotlight(cases)}
          </div>
        </div>
        ${statStrip(meta, cases, runTotal)}
        <div class="dash-grid">
          <section>
            <div class="section-head"><h2>Playbooks</h2><span class="hint">repeatable flows</span><a href="#/playbooks">All playbooks ${S.icon("arrow")}</a></div>
            <div class="playbook-list">${playbookCards()}</div>
          </section>
          <section>
            <div class="section-head"><h2>Recent activity</h2><span class="hint">this session</span><a href="#/runs">All runs ${S.icon("arrow")}</a></div>
            <div class="panel"><div class="activity-list">${activityHtml(jobs)}</div></div>
          </section>
        </div>
      </div>`;

    let mode = "auto";
    const input = S.$("#targetInput");
    const form = S.$("#targetForm");
    const detect = S.$("#targetDetect");
    const HINT = {
      domain: ["Domain", "recon_domain"], ip: ["IP address", "recon_ip"],
      url: ["URL", "http_headers_audit"], username: ["Handle", "identity_lookup"],
      email: ["Email", "identity_lookup"],
    };
    const paintHint = () => {
      if (!detect) return;
      const value = input.value.trim();
      if (!value) {
        detect.innerHTML = `<span class="pulse-dot"></span>Auto-classification ready — paste a profile URL, domain, IP or handle.`;
        return;
      }
      const profile = profileTarget(value);
      if (profile) {
        detect.innerHTML = `<span class="pulse-dot"></span>${S.esc(profile.platform)} profile <b>@${S.esc(profile.handle)}</b> → browser_open`;
        return;
      }
      const kind = mode === "auto" ? detectTarget(value) : mode;
      const hint = HINT[kind];
      detect.innerHTML = hint
        ? `<span class="pulse-dot"></span>${S.esc(hint[0])} detected → <b>${S.esc(hint[1])}</b>`
        : `<span class="pulse-dot"></span>Auto-classification ready.`;
    };
    input.addEventListener("input", paintHint);
    paintHint();

    S.$$("#targetMode button").forEach((button) => button.addEventListener("click", () => {
      mode = button.dataset.mode;
      S.$$("#targetMode button").forEach((other) => other.classList.toggle("active", other === button));
      const config = QUICK[mode] || { placeholder: "example.com, 8.8.8.8, https://…, handle or email" };
      input.placeholder = config.placeholder || "target";
      paintHint();
      input.focus();
    }));
    S.$$("[data-example]").forEach((chip) => chip.addEventListener("click", () => {
      input.value = chip.dataset.example;
      input.focus();
    }));
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      const value = input.value.trim();
      if (!value) { input.focus(); return; }
      const profile = profileTarget(value);
      if (profile && (mode === "auto" || mode === "username")) {
        S.toast(`${profile.platform} profile → @${profile.handle} · rendered page`, "info");
        S.openTool("browser_open", { url: value }, { autorun: true });
        return;
      }
      const kind = mode === "auto" ? detectTarget(value) : mode === "username" ? "username" : mode;
      const config = QUICK[kind];
      if (!config) { S.toast("Could not classify that target", "err"); return; }
      S.openTool(config.tool, { [config.field]: value }, { autorun: true });
    });
    S.$$("[data-playbook]").forEach((card) => card.addEventListener("click", () => {
      S.navigate(`#/playbooks?playbook=${encodeURIComponent(card.dataset.playbook)}`);
    }));
    S.$$("[data-job]").forEach((item) => item.addEventListener("click", () => S.openJob(item.dataset.job)));
    input.focus({ preventScroll: true });
  };
})();
