/* SIGNAL — Runs history + Diagnostics. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  /* ---------------------------------------------------------------- */
  /* Runs                                                              */
  /* ---------------------------------------------------------------- */
  const STATUS_FILTERS = [
    { id: "", label: "All" },
    { id: "succeeded", label: "Succeeded" },
    { id: "failed", label: "Failed" },
    { id: "running,queued", label: "Live" },
    { id: "cancelled", label: "Cancelled" },
  ];

  S.routes.runs = async (view, params, meta) => {
    let status = params.get("status") || "";
    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "run history",
          title: "Everything you <span class=\"accent\">ran.</span>",
          sub: "In-memory, per-process job history. Click any row to reopen its arguments and full result. History is capped and cleared when the console restarts.",
          actions: `<button class="btn" id="refreshRuns">${S.icon("refresh")}Refresh</button><button class="btn btn-danger" id="clearRuns">${S.icon("trash")}Clear finished</button>`,
        })}
        <div class="history-filters" id="runFilters">
          ${STATUS_FILTERS.map((filter) => `<button class="chip ${status === filter.id ? "active" : ""}" data-status="${filter.id}">${filter.label}</button>`).join("")}
          <span class="toolbar-meta" id="runMeta"></span>
        </div>
        <div id="runResults"></div>
      </div>`;

    const results = S.$("#runResults");

    const load = async (quiet = false) => {
      if (!quiet) results.innerHTML = `<div class="panel"><div class="empty"><div class="spinner"></div><p>Loading runs…</p></div></div>`;
      try {
        const data = await S.api(`/api/jobs?limit=200${status ? `&status=${encodeURIComponent(status)}` : ""}`);
        const jobs = data.jobs || [];
        const metaEl = S.$("#runMeta");
        if (metaEl) metaEl.textContent = `${jobs.length} run${jobs.length === 1 ? "" : "s"}`;
        if (!jobs.length) {
          results.innerHTML = `<div class="panel"><div class="empty">${S.icon("clock")}<strong>No runs${status ? " in this state" : " yet"}</strong><p>Open a tool from the toolbox and press Run — the result will land here.</p><button class="btn btn-sm" onclick="SIGNAL.navigate('#/tools')">Open toolbox</button></div></div>`;
          return;
        }
        results.innerHTML = `
          <div class="history-table-wrap">
            <table class="history-table">
              <thead><tr><th>Tool</th><th>Status</th><th class="hide-sm">Duration</th><th class="hide-sm">When</th><th></th></tr></thead>
              <tbody>${jobs.map((job) => `
                <tr data-job="${S.esc(job.id)}">
                  <td><div class="history-tool"><strong>${S.esc(job.tool)}</strong><small>${S.esc(job.argumentsPreview || job.title)}</small></div></td>
                  <td>${S.statusBadge(job.status)}</td>
                  <td class="hide-sm"><span class="history-dur">${S.fmtDuration(job.durationMs)}</span></td>
                  <td class="hide-sm"><span class="history-time" title="${S.esc(job.createdAt)}">${S.esc(S.ago(job.createdAt))}</span></td>
                  <td><span class="tool-go" style="opacity:1;transform:none">${S.icon("arrow")}</span></td>
                </tr>`).join("")}
              </tbody>
            </table>
          </div>`;
        S.$$("[data-job]", results).forEach((row) => row.addEventListener("click", () => S.openJob(row.dataset.job)));
      } catch (err) {
        results.innerHTML = `<div class="panel"><div class="empty">${S.icon("alert")}<strong>Could not load runs</strong><p>${S.esc(err.message)}</p></div></div>`;
      }
    };

    S.$$("#runFilters .chip").forEach((chip) => chip.addEventListener("click", () => {
      status = chip.dataset.status;
      S.$$("#runFilters .chip").forEach((other) => other.classList.toggle("active", other === chip));
      load();
    }));
    S.$("#refreshRuns").addEventListener("click", () => load());
    S.$("#clearRuns").addEventListener("click", async () => {
      try {
        const data = await S.api("/api/jobs", { method: "DELETE" });
        S.toast(`Cleared ${data.removed} finished run${data.removed === 1 ? "" : "s"}`, "info");
        load();
      } catch (err) {
        S.toast(err.message, "err");
      }
    });
    await load();
    S.state.viewTimer = setInterval(() => {
      if (document.visibilityState === "visible") load(true);
    }, 3500);
  };

  /* ---------------------------------------------------------------- */
  /* Diagnostics                                                       */
  /* ---------------------------------------------------------------- */
  const STATE_LABEL = {
    ok: "ok",
    fail: "fail",
    keyless: "keyless",
    "needs-key": "needs key",
    "optional-missing": "optional",
    active: "active",
    DISABLED: "disabled",
  };

  const SHORTCUTS = [
    ["⌘ K", "Command palette"],
    ["1 – 6", "Jump between sections"],
    ["/", "Focus toolbox search"],
    ["⌘ ↵", "Run tool from the drawer"],
    ["Esc", "Close drawer or palette"],
    ["?", "This list"],
  ];

  S.routes.doctor = async (view, params, meta) => {
    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "diagnostics",
          title: "Know the <span class=\"accent\">engine.</span>",
          sub: "Dependencies, browser, keys, database and the SSRF guard in one report. Refresh after installing an extra or adding a provider key.",
          actions: `<button class="btn" id="refreshDoctor">${S.icon("refresh")}Re-run checks</button>`,
        })}
        <div class="doctor-grid">
          <div class="panel" id="doctorChecks"><div class="empty"><div class="spinner"></div><p>Running diagnostics…</p></div></div>
          <div style="display:flex;flex-direction:column;gap:14px">
            <div class="panel">
              <div class="panel-head"><h3>Environment</h3><span class="spacer"></span><span class="hint">read only</span></div>
              <div class="env-list">
                <div class="env-row"><span>Version</span><code>${S.esc(meta.version)}</code></div>
                <div class="env-row"><span>Python</span><code>${S.esc(meta.python)}</code></div>
                <div class="env-row"><span>Platform</span><code>${S.esc(meta.platform)}</code></div>
                <div class="env-row"><span>Uptime</span><code>${S.esc(S.uptime(meta.uptimeSeconds))}</code></div>
                <div class="env-row"><span>Case DB</span><code>${S.esc(meta.caseDb.path)}</code></div>
                <div class="env-row"><span>Uploads</span><code>${S.esc(meta.uploadsDir)}</code></div>
                <div class="env-row"><span>SSRF guard</span><code class="${meta.allowPrivate ? "amber" : "green"}">${meta.allowPrivate ? "private ranges allowed" : "private ranges blocked"}</code></div>
                <div class="env-row"><span>Web token</span><code>${meta.authRequired ? "required" : "not set (loopback only)"}</code></div>
              </div>
            </div>
            <div class="panel">
              <div class="panel-head"><h3>Provider keys</h3><span class="spacer"></span><span class="hint">optional</span></div>
              <div class="key-grid">${(meta.keys || []).map((key) => `<span class="key-pill ${key.present ? "on" : ""}"><span class="dot"></span>${S.esc(key.name)}</span>`).join("")}</div>
              <div class="panel-foot">Keys unlock enrichment only. Keyless tools still cover DNS, web surface, archives, search and the case graph.</div>
            </div>
            <div class="panel">
              <div class="panel-head"><h3>Keyboard</h3><span class="spacer"></span><span class="hint">global</span></div>
              <div class="env-list">${SHORTCUTS.map(([keys, label]) => `<div class="env-row"><span>${S.esc(label)}</span><code>${S.esc(keys)}</code></div>`).join("")}</div>
            </div>
          </div>
        </div>
      </div>`;

    const target = S.$("#doctorChecks");
    const load = async (refresh = false) => {
      target.innerHTML = `<div class="empty"><div class="spinner"></div><p>${refresh ? "Re-running checks…" : "Running diagnostics…"}</p></div>`;
      try {
        const data = await S.api(`/api/doctor${refresh ? "?refresh=true" : ""}`);
        const checks = data.checks || [];
        target.innerHTML = `
          <div class="panel-head">
            <h3>System checks</h3>
            <span class="spacer"></span>
            <span class="badge ${data.ok ? "ok" : "fail"}">${S.esc(data.summary || (data.ok ? "ready" : "attention"))}</span>
            <span class="hint">${S.esc(S.fmtTime(data.checked_at))}</span>
          </div>
          <div class="check-list">
            ${checks.map((check) => `
              <div class="check-item">
                <span class="check-state ${S.esc(check.state)}"></span>
                <span class="check-main"><strong>${S.esc(check.name)}</strong>${check.detail ? `<small>${S.esc(check.detail)}</small>` : ""}</span>
                <span class="badge ${check.state === "ok" || check.state === "active" ? "ok" : check.state === "fail" || check.state === "DISABLED" ? "fail" : check.state === "keyless" || check.state === "optional-missing" ? "" : "warn"}">${S.esc(STATE_LABEL[check.state] || check.state)}</span>
              </div>`).join("")}
          </div>
          <div class="panel-foot">${data.ok ? (checks.some((check) => check.state === "needs-key") ? "All required checks passed. Tools marked <strong>needs key</strong> will not return data until you add that provider's key." : "All required checks passed. Optional items can be installed later.") : `${data.fail_count} required check${data.fail_count === 1 ? "" : "s"} failed — fix those before relying on affected tools.`}</div>`;
      } catch (err) {
        target.innerHTML = `<div class="empty">${S.icon("alert")}<strong>Diagnostics failed</strong><p>${S.esc(err.message)}</p><button class="btn btn-sm" id="retryDoctor">Retry</button></div>`;
        S.$("#retryDoctor")?.addEventListener("click", () => load(true));
      }
    };
    S.$("#refreshDoctor").addEventListener("click", () => load(true));
    await load(false);
  };
})();
