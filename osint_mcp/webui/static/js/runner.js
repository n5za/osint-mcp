/* SIGNAL — tool runner: schema forms, jobs, result rendering. */
(() => {
  "use strict";
  const S = window.SIGNAL;
  const drawer = S.$("#drawer");
  const drawerBody = S.$("#drawerBody");
  const scrim = S.$("#drawerScrim");

  const LONG_TEXT = new Set([
    "evidence", "text", "note", "notes", "observations", "prompt", "body", "html",
    "script", "content", "message", "comment", "description", "ports", "headers", "json",
  ]);

  const labelize = (key) => {
    const special = { url: "URL", uri: "URI", api: "API", id: "ID", ids: "IDs", ip: "IP", dns: "DNS", cve: "CVE", jwt: "JWT", ocr: "OCR", qr: "QR", js: "JS", html: "HTML", exif: "EXIF" };
    return String(key)
      .replace(/_/g, " ")
      .replace(/\b\w/g, (ch) => ch.toUpperCase())
      .replace(/\b(Url|Uri|Api|Id|Ids|Ip|Dns|Cve|Jwt|Ocr|Qr|Js|Html|Exif)\b/g, (word) => special[word.toLowerCase()] || word);
  };

  const fieldKind = (spec = {}) => {
    if (spec.anyOf) {
      spec = spec.anyOf.find((part) => part.type && part.type !== "null") || {};
    }
    if (spec.enum) return "enum";
    if (spec.type === "boolean") return "boolean";
    if (spec.type === "integer" || spec.type === "number") return "number";
    if (spec.type === "array") return "array";
    if (spec.type === "object") return "object";
    return "string";
  };

  const isUploadField = (tool, key) =>
    ["image", "path", "image_path", "file"].includes(key) ||
    (/^image_/.test(tool.name) && key === "target");

  function fieldHtml(tool, key, spec, required) {
    const kind = fieldKind(spec);
    const id = `f-${key}`;
    const help = spec.description ? `<span class="field-help">${S.esc(spec.description)}</span>` : "";
    const typeLabel = `<span class="type">${S.esc(spec.format || spec.type || kind)}${required ? "" : " · optional"}</span>`;
    const head = `<div class="field-head"><label for="${id}">${S.esc(labelize(key))}</label>${required ? '<span class="req">*</span>' : ""}${typeLabel}</div>`;
    const classes = `field${kind === "object" || LONG_TEXT.has(key) ? " full" : ""}`;
    let control = "";

    if (kind === "boolean") {
      const checked = spec.default === true ? " checked" : "";
      control = `<label class="check"><input type="checkbox" id="${id}" data-key="${S.esc(key)}" data-type="boolean"${checked}><span>${S.esc(spec.description || "Enable")}</span></label>`;
      return `<div class="${classes}">${head}${control}</div>`;
    }

    if (kind === "enum") {
      const options = (spec.enum || []).map((value) => `<option value="${S.esc(value)}">${S.esc(value)}</option>`).join("");
      control = `<select class="input" id="${id}" data-key="${S.esc(key)}" data-type="string">${required ? "" : '<option value="">— default —</option>'}${options}</select>`;
    } else if (kind === "array" && (spec.items?.type === "object" || spec.items?.type === "array")) {
      control = `<textarea class="input" id="${id}" data-key="${S.esc(key)}" data-type="array" placeholder='["item", "item"]' spellcheck="false"></textarea>`;
    } else if (kind === "array") {
      control = `<input class="input" id="${id}" data-key="${S.esc(key)}" data-type="array" placeholder="comma, separated, values" autocomplete="off">`;
    } else if (kind === "object") {
      control = `<textarea class="input" id="${id}" data-key="${S.esc(key)}" data-type="object" placeholder='{"key": "value"}' spellcheck="false"></textarea>`;
    } else if (kind === "number") {
      const step = spec.type === "integer" ? "1" : "any";
      control = `<input class="input" id="${id}" data-key="${S.esc(key)}" data-type="${S.esc(spec.type)}" type="number" step="${step}"${spec.default != null ? ` value="${S.esc(spec.default)}"` : ""} placeholder="${spec.default != null ? "" : "number"}">`;
    } else if (LONG_TEXT.has(key) || (spec.description || "").length > 160) {
      control = `<textarea class="input" id="${id}" data-key="${S.esc(key)}" data-type="string" placeholder="${S.esc(spec.default ?? "")}" spellcheck="false"></textarea>`;
    } else {
      const value = spec.default != null && spec.default !== "" ? ` value="${S.esc(spec.default)}"` : "";
      control = `<input class="input" id="${id}" data-key="${S.esc(key)}" data-type="string" type="text"${value} placeholder="${S.esc(key.includes("url") || key === "target" ? "https://…" : key)}" autocomplete="off" spellcheck="false">`;
    }

    if (isUploadField(tool, key)) {
      control = `<div class="upload-row">${control}<button type="button" class="btn" data-upload="${S.esc(key)}">${S.icon("image")}Upload</button></div>`;
    }
    if (key === "case" && S.state.cases?.length) {
      const list = S.state.cases.map((item) => `<option value="${S.esc(item.name)}"></option>`).join("");
      control = `${control}<datalist id="cases-dl">${list}</datalist>`;
      control = control.replace(`id="${id}"`, `id="${id}" list="cases-dl"`);
    }
    return `<div class="${classes}">${head}${control}${help}</div>`;
  }

  function formHtml(tool) {
    const schema = tool.inputSchema || {};
    const props = schema.properties || {};
    const required = new Set(schema.required || []);
    const keys = Object.keys(props);
    let fields = keys.map((key) => fieldHtml(tool, key, props[key], required.has(key))).join("");
    if (!keys.length) {
      fields = `<div class="field full"><div class="field-help">This tool takes no arguments.</div></div>`;
    }
    const timeouts = [30, 60, 120, 300, 600, 900];
    const options = timeouts.map((value) =>
      `<option value="${value}"${value === tool.defaultTimeout ? " selected" : ""}>${value}s</option>`).join("");
    return `
      <form id="toolForm" class="run-form" novalidate>
        <div class="form-grid">${fields}</div>
        <div class="run-bar">
          <label class="timeout">timeout
            <select name="timeout" aria-label="Run timeout">${options}</select>
          </label>
          <button class="btn btn-primary" type="submit" id="runBtn">${S.icon("play")}Run tool <kbd>⌘↵</kbd></button>
        </div>
      </form>
      <div id="runOutput" class="result" aria-live="polite"></div>`;
  }

  function callouts(tool) {
    const items = [];
    if (tool.mode === "active") {
      items.push(`<div class="drawer-callout danger">${S.icon("alert")}<span><strong>Active connection.</strong> This tool talks directly to the target. Only run it against systems you own or have written authorization to test.</span></div>`);
    }
    if (tool.mode === "browser") {
      items.push(`<div class="drawer-callout">${S.icon("globe")}<span><strong>Headless browser.</strong> Requires the browser extra and a Playwright Chromium build. Pages load live, so results reflect the current web.</span></div>`);
    }
    if (tool.requiresAuthorization) {
      items.push(`<div class="drawer-callout danger">${S.icon("shield")}<span><strong>Authorization gate.</strong> Personal or breach lookups must be run with <code>authorized</code> enabled only when you have a lawful basis. Metadata only — never raw credentials.</span></div>`);
    }
    if (tool.requiresKeys?.length) {
      items.push(`<div class="drawer-callout warn">${S.icon("key")}<span><strong>API key required.</strong> Configure ${tool.requiresKeys.map((key) => `<code>${S.esc(key)}</code>`).join(", ")} in <code>~/.config/osint-mcp/keys.json</code> or the matching environment variable before running this tool.</span></div>`);
    }
    if (tool.returnsImage) {
      items.push(`<div class="drawer-callout">${S.icon("image")}<span>Returns an image, rendered inline in the result panel.</span></div>`);
    }
    return items.join("");
  }

  S.openTool = async (name, initial = null, options = {}) => {
    const tool = S.state.toolMap.get(name);
    if (!tool) {
      S.toast(`Unknown tool: ${name}`, "err");
      return;
    }
    const meta = S.state.meta;
    S.state.activeJobId = null;
    S.state.currentJob = null;
    await S.loadCases();
    S.$("#drawerMode").className = `tool-mode badge ${tool.mode}`;
    S.$("#drawerMode").textContent = tool.mode;
    S.$("#drawerTitle").textContent = tool.title;
    S.$("#drawerTool").textContent = tool.name;
    drawerBody.innerHTML = `
      <div class="drawer-section">
        <p class="drawer-desc">${S.esc(tool.description || tool.brief)}</p>
        ${callouts(tool)}
        <div class="mini-chips" style="margin-top:12px">
          <span class="mini-chip">${S.esc(tool.category)}</span>
          <span class="mini-chip">default ${tool.defaultTimeout}s</span>
          ${tool.requiresAuthorization ? '<span class="mini-chip" style="color:var(--red)">authorized only</span>' : ""}
          ${tool.requiresKeys?.length ? `<span class="mini-chip" style="color:var(--amber)">key: ${S.esc(tool.requiresKeys.join(", "))}</span>` : ""}
        </div>
      </div>
      <div class="drawer-section">
        ${formHtml(tool)}
      </div>`;
    drawer.hidden = false;
    scrim.hidden = false;
    document.body.style.overflow = "hidden";
    S.$("#drawerClose").focus({ preventScroll: true });

    const form = S.$("#toolForm");
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      S.runToolForm(tool, form);
    });
    form.addEventListener("keydown", (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
        event.preventDefault();
        S.runToolForm(tool, form);
      }
    });
    S.$$("[data-upload]", form).forEach((btn) => {
      btn.addEventListener("click", () => S.uploadForField(tool, btn.dataset.upload));
    });
    if (initial) {
      Object.entries(initial).forEach(([key, value]) => {
        const field = S.$(`[data-key="${CSS.escape(key)}"]`, form);
        if (!field || value == null) return;
        if (field.dataset.type === "boolean") field.checked = Boolean(value);
        else field.value = Array.isArray(value) ? value.join(", ") : String(value);
      });
    }
    drawerBody.scrollTop = 0;
    if (options.autorun) setTimeout(() => S.runToolForm(tool, form), 120);
    if (meta?.authRequired) S.$("#runBtn")?.focus();
  };

  S.closeDrawer = () => {
    drawer.hidden = true;
    scrim.hidden = true;
    document.body.style.overflow = "";
    S.stopPolling();
  };

  S.uploadForField = (tool, key) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = "image/*";
    input.addEventListener("change", async () => {
      const file = input.files?.[0];
      if (!file) return;
      const target = S.$(`[data-key="${CSS.escape(key)}"]`);
      const label = target?.closest(".field")?.querySelector(".field-help");
      if (label) label.textContent = "Uploading…";
      try {
        const result = await S.api(`/api/upload?filename=${encodeURIComponent(file.name)}`, {
          method: "POST",
          headers: { "content-type": file.type || "application/octet-stream" },
          body: file,
        });
        if (target) target.value = result.path;
        if (label) label.textContent = `Uploaded ${result.name} (${Math.round(result.bytes / 1024)} KB)`;
        S.toast("Image uploaded locally", "ok");
      } catch (err) {
        if (label) label.textContent = "";
        S.toast(err.message, "err");
      }
    });
    input.click();
  };

  function readForm(tool, form) {
    const args = {};
    const errors = [];
    S.$$("[data-key]", form).forEach((el) => {
      const key = el.dataset.key;
      const type = el.dataset.type;
      if (type === "boolean") {
        if (el.checked) args[key] = true;
        return;
      }
      const raw = el.value.trim();
      if (!raw) return;
      if (type === "array" || type === "object") {
        const spec = tool.inputSchema.properties[key] || {};
        const items = spec.items || {};
        if (type === "array" && items.type !== "object" && items.type !== "array") {
          args[key] = raw.split(",").map((part) => part.trim()).filter(Boolean);
        } else {
          try {
            args[key] = JSON.parse(raw);
          } catch {
            errors.push(`${labelize(key)} is not valid JSON`);
          }
        }
      } else if (type === "integer") {
        args[key] = Number.parseInt(raw, 10);
      } else if (type === "number") {
        args[key] = Number.parseFloat(raw);
      } else {
        args[key] = raw;
      }
    });
    const required = tool.inputSchema.required || [];
    const missing = required.filter((key) => args[key] == null || args[key] === "" || (Array.isArray(args[key]) && !args[key].length));
    if (missing.length) errors.unshift(`Required: ${missing.map(labelize).join(", ")}`);
    return { args, errors };
  }

  S.runToolForm = async (tool, form) => {
    const { args, errors } = readForm(tool, form);
    const output = S.$("#runOutput");
    if (errors.length) {
      output.innerHTML = `<div class="result-banner bad">${S.icon("alert")}<span>${errors.map(S.esc).join("<br>")}</span></div>`;
      return;
    }
    const timeout = Number(form.querySelector('[name="timeout"]').value) || tool.defaultTimeout;
    const button = S.$("#runBtn");
    button.disabled = true;
    output.innerHTML = `
      <div class="run-status running"><div class="spinner"></div>
        <div class="run-status-main"><strong>Starting ${S.esc(tool.title)}…</strong><small>queued on the local engine</small></div>
        <span class="spacer"></span><span class="run-id">timeout ${timeout}s</span>
      </div>`;
    try {
      const response = await S.api(`/api/tools/${encodeURIComponent(tool.name)}/run`, {
        method: "POST",
        body: { arguments: args, timeout },
      });
      S.state.activeJobId = response.job.id;
      S.trackJob(response.job.id, output);
    } catch (err) {
      button.disabled = false;
      output.innerHTML = `<div class="result-banner bad">${S.icon("alert")}<span><strong>Could not start:</strong> ${S.esc(err.message)}</span></div>`;
    }
  };

  S.stopPolling = () => {
    if (S.state.pollTimer) clearTimeout(S.state.pollTimer);
    if (S.state.elapsedTimer) clearInterval(S.state.elapsedTimer);
    S.state.pollTimer = null;
    S.state.elapsedTimer = null;
  };

  /* Start a tool and resolve with the finished job (used by small forms). */
  S.runJob = async (toolName, args = {}, timeout = 120) => {
    const tool = S.state.toolMap.get(toolName);
    if (!tool) throw new Error(`Unknown tool: ${toolName}`);
    const response = await S.api(`/api/tools/${encodeURIComponent(toolName)}/run`, {
      method: "POST",
      body: { arguments: args, timeout },
    });
    const id = response.job.id;
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, 450));
      const job = await S.api(`/api/jobs/${id}`);
      if (["succeeded", "failed", "cancelled"].includes(job.status)) return job;
    }
  };

  S.trackJob = (jobId, output) => {
    S.stopPolling();
    const startedAt = Date.now();
    let lastJob = null;

    const paint = (job) => {
      lastJob = job;
      const elapsed = job.durationMs ?? Date.now() - startedAt;
      if (job.status === "queued") {
        output.innerHTML = `
          <div class="run-status running"><div class="spinner"></div>
            <div class="run-status-main"><strong>Queued…</strong><small>waiting for a free engine slot</small></div>
            <span class="spacer"></span><span class="run-id">${S.esc(job.id)}</span></div>`;
        return;
      }
      if (job.status === "running") {
        output.innerHTML = `
          <div class="run-status running"><div class="spinner"></div>
            <div class="run-status-main"><strong>Running ${S.esc(job.title)}…</strong><small id="elapsed">${S.fmtDuration(elapsed)} elapsed</small></div>
            <span class="spacer"></span>
            <button class="btn btn-sm btn-danger" id="cancelRun">${S.icon("stop")}Stop</button>
            <span class="run-id">${S.esc(job.id)}</span></div>`;
        S.$("#cancelRun")?.addEventListener("click", async () => {
          try {
            await S.api(`/api/jobs/${job.id}/cancel`, { method: "POST" });
            S.toast("Run cancelled", "info");
          } catch (err) {
            S.toast(err.message, "err");
          }
        });
        return;
      }
      S.stopPolling();
      S.renderJob(output, job, { live: true });
      if (job.status === "succeeded") {
        S.toast(`${job.title} finished in ${S.fmtDuration(job.durationMs)}`, "ok");
        if (job.tool.startsWith("case_") || job.tool === "person_dossier") S.state.cases = null;
      } else if (job.status === "failed") {
        S.toast(`${job.title} failed`, "err");
      }
    };

    const tick = async () => {
      try {
        const job = await S.api(`/api/jobs/${jobId}`);
        S.state.currentJob = job;
        paint(job);
        if (job.status === "queued" || job.status === "running") {
          S.state.pollTimer = setTimeout(tick, 700);
        }
      } catch (err) {
        output.innerHTML = `<div class="result-banner bad">${S.icon("alert")}<span>${S.esc(err.message)}</span></div>`;
      }
    };
    S.state.elapsedTimer = setInterval(() => {
      const el = S.$("#elapsed");
      if (el && lastJob?.status === "running") el.textContent = `${S.fmtDuration(Date.now() - startedAt)} elapsed`;
    }, 500);
    tick();
  };

  /* ---------------------------------------------------------------- */
  /* Result rendering                                                  */
  /* ---------------------------------------------------------------- */
  S.linkify = (text) => {
    const escaped = S.esc(text);
    return escaped.replace(/\b(https?:\/\/[^\s<]+)/g, (url) =>
      `<a class="j-url" href="${url}" target="_blank" rel="noreferrer noopener">${url}</a>`);
  };

  const scalar = (value) => value == null || ["string", "number", "boolean"].includes(typeof value);

  const cell = (value, key = "") => {
    if (value == null) return `<span class="dim">—</span>`;
    if (typeof value === "boolean") return `<span class="${value ? "green" : "dim"}">${value}</span>`;
    if (typeof value === "string") {
      if (/^https?:\/\//.test(value)) {
        return `<a class="j-url" href="${S.esc(value)}" target="_blank" rel="noreferrer noopener">${S.esc(S.truncate(value, 80))}</a>`;
      }
      if (key === "status") {
        const cls = value === "sourced" ? "ok" : value === "lead" ? "warn" : "";
        return `<span class="badge ${cls}">${S.esc(value)}</span>`;
      }
      return S.esc(value);
    }
    if (Array.isArray(value)) {
      if (!value.length) return `<span class="dim">[]</span>`;
      if (value.every(scalar)) {
        return `<div class="mini-chips">${value.slice(0, 8).map((item) => `<span class="mini-chip">${S.esc(String(item))}</span>`).join("")}${value.length > 8 ? `<span class="mini-chip">+${value.length - 8}</span>` : ""}</div>`;
      }
      return `<span class="mono">${S.esc(S.truncate(JSON.stringify(value), 100))}</span>`;
    }
    return `<span class="mono">${S.esc(S.truncate(JSON.stringify(value), 100))}</span>`;
  };

  const tableFor = (rows) => {
    const keys = [];
    rows.slice(0, 60).forEach((row) => {
      if (row && typeof row === "object" && !Array.isArray(row)) {
        Object.keys(row).forEach((key) => {
          if (!keys.includes(key) && keys.length < 9) keys.push(key);
        });
      }
    });
    const visible = rows.slice(0, 200);
    return `
      <div class="data-table-wrap"><table class="data-table">
        <thead><tr>${keys.map((key) => `<th>${S.esc(labelize(key))}</th>`).join("")}</tr></thead>
        <tbody>${visible.map((row) => `<tr>${keys.map((key) => `<td>${cell(row?.[key], key)}</td>`).join("")}</tr>`).join("")}</tbody>
      </table></div>
      ${rows.length > visible.length ? `<p class="dim" style="margin:8px 0 0;font-size:11px">Showing ${visible.length} of ${rows.length} rows. Use JSON view for everything.</p>` : ""}`;
  };

  const kvFor = (obj) => {
    const entries = Object.entries(obj);
    const scalars = entries.filter(([, value]) => scalar(value));
    const nested = entries.filter(([, value]) => !scalar(value));
    const grid = scalars.map(([key, value]) => `
      <div class="kv${typeof value === "string" && value.length > 90 ? " full" : ""}">
        <div class="kv-label">${S.esc(labelize(key))}</div>
        <div class="kv-value${typeof value === "number" || /url|path|id|hash/i.test(key) ? " mono" : ""}">${cell(value, key)}</div>
      </div>`).join("");
    const rest = nested.map(([key, value]) => `
      <div class="panel" style="grid-column:1/-1">
        <div class="panel-head"><h3>${S.esc(labelize(key))}</h3><span class="spacer"></span><span class="hint">${Array.isArray(value) ? `${value.length} items` : "object"}</span></div>
        <div class="panel-body tight">${Array.isArray(value) && value.length && value.every((item) => item && typeof item === "object") ? tableFor(value) : tree(value)}</div>
      </div>`).join("");
    return `<div class="kv-grid">${grid}${rest}</div>`;
  };

  const tree = (data) => {
    const render = (value, key, depth) => {
      if (value == null) return `<div class="j-leaf"><span class="j-key">${S.esc(key)}</span><span class="j-null">null</span></div>`;
      if (typeof value === "object") {
        const isArray = Array.isArray(value);
        const entries = isArray ? value.map((item, index) => [index, item]) : Object.entries(value);
        const summary = isArray ? `[${entries.length}]` : `{${entries.length}}`;
        if (!entries.length) {
          return `<div class="j-leaf"><span class="j-key">${S.esc(key)}</span><span class="dim">${summary}</span></div>`;
        }
        const open = depth < 1 ? " open" : "";
        return `<details${open}><summary><span class="j-key">${S.esc(key)}</span><span class="j-count">${summary}</span></summary>${entries.map(([childKey, child]) => render(child, childKey, depth + 1)).join("")}</details>`;
      }
      let display;
      if (typeof value === "string") {
        display = /^https?:\/\//.test(value)
          ? `<a class="j-url" href="${S.esc(value)}" target="_blank" rel="noreferrer noopener">${S.esc(value)}</a>`
          : `<span class="j-str">${S.esc(value)}</span>`;
      } else if (typeof value === "number") {
        display = `<span class="j-num">${S.esc(value)}</span>`;
      } else if (typeof value === "boolean") {
        display = `<span class="j-bool">${value}</span>`;
      } else {
        display = `<span>${S.esc(String(value))}</span>`;
      }
      return `<div class="j-leaf"><span class="j-key">${S.esc(key)}</span>${display}</div>`;
    };
    return `<div class="json-tree">${render(data, "result", 0)}</div>`;
  };

  const smart = (data) => {
    if (Array.isArray(data)) {
      if (!data.length) return `<div class="empty">${S.icon("filter")}<strong>Empty list</strong><p>The tool returned no rows.</p></div>`;
      if (data.every((item) => item && typeof item === "object" && !Array.isArray(item))) return tableFor(data);
      return `<div class="mini-chips">${data.map((item) => `<span class="mini-chip">${S.esc(typeof item === "object" ? JSON.stringify(item) : item)}</span>`).join("")}</div>`;
    }
    if (data && typeof data === "object") return kvFor(data);
    return `<pre class="raw">${S.esc(String(data))}</pre>`;
  };

  function banners(data) {
    const items = [];
    if (data && typeof data === "object" && !Array.isArray(data)) {
      if (data.ok === false) {
        items.push(`<div class="result-banner bad">${S.icon("alert")}<span><strong>Tool reported a problem.</strong> ${S.esc(data.error || data.detail || "See the JSON for details.")}</span></div>`);
      }
      if (data.note) {
        items.push(`<div class="result-banner">${S.icon("pulse")}<span>${S.esc(data.note)}</span></div>`);
      }
      if (data.warning) {
        items.push(`<div class="result-banner warn">${S.icon("alert")}<span>${S.esc(data.warning)}</span></div>`);
      }
      if (data.disclaimer) {
        items.push(`<div class="result-banner">${S.icon("shield")}<span>${S.esc(data.disclaimer)}</span></div>`);
      }
    }
    return items.join("");
  }

  S.renderJob = (output, job, { live = false, compact = false } = {}) => {
    if (job.status === "failed") {
      const message = job.error?.message || "The tool failed.";
      output.innerHTML = `
        <div class="run-status failed">${S.icon("alert")}<div class="run-status-main"><strong>Failed</strong><small>${S.esc(job.error?.type || "error")} · ${S.fmtDuration(job.durationMs)}</small></div><span class="spacer"></span><span class="run-id">${S.esc(job.id)}</span></div>
        <div class="result-banner bad" style="margin-top:12px">${S.icon("alert")}<span>${S.esc(message)}</span></div>`;
      return;
    }
    if (job.status === "cancelled") {
      output.innerHTML = `<div class="run-status cancelled">${S.icon("stop")}<div class="run-status-main"><strong>Cancelled</strong><small>no result was produced</small></div><span class="spacer"></span><span class="run-id">${S.esc(job.id)}</span></div>`;
      return;
    }
    if (job.status !== "succeeded") {
      output.innerHTML = `<div class="run-status running"><div class="spinner"></div><div class="run-status-main"><strong>${S.esc(job.status)}…</strong><small>${S.esc(job.title)}</small></div></div>`;
      return;
    }

    const blocks = job.result?.blocks || [];
    const jsonData = blocks.filter((block) => block.kind === "json").map((block) => block.data);
    const textBlocks = blocks.filter((block) => block.kind === "text");
    const imageBlocks = blocks.filter((block) => block.kind === "image");
    const primary = jsonData.length === 1 ? jsonData[0] : jsonData.length > 1 ? jsonData : null;
    const rawJson = jsonData.length ? JSON.stringify(primary, null, 2) : "";
    const statusLine = `
      <div class="run-status succeeded" style="margin-bottom:14px">
        ${S.icon("check")}
        <div class="run-status-main"><strong>${S.esc(job.title)}</strong><small>finished in ${S.fmtDuration(job.durationMs)} · ${S.esc(job.startedAt ? S.fmtTime(job.startedAt) : "")}</small></div>
        <span class="spacer"></span>
        <span class="run-id">${S.esc(job.id)}</span>
      </div>`;
    const toolbar = `
      <div class="result-head">
        <div class="tabs" data-tabs>
          <button class="active" data-view="smart">Smart</button>
          <button data-view="json">JSON</button>
          <button data-view="raw" data-label="Raw">Raw</button>
        </div>
        <span class="spacer"></span>
        ${rawJson ? `<button class="btn btn-sm btn-ghost" data-copy>${S.icon("copy")}Copy</button>` : ""}
        ${rawJson ? `<button class="btn btn-sm btn-ghost" data-download>${S.icon("download")}JSON</button>` : ""}
      </div>`;
    const body = `
      <div class="result-view" data-body="smart">
        ${blocks.length ? "" : `<div class="empty">${S.icon("filter")}<strong>No content</strong><p>The tool finished without returning data.</p></div>`}
        ${jsonData.map((data) => banners(data)).join("")}
        ${jsonData.map((data) => `<div class="panel" style="margin-bottom:12px"><div class="panel-body tight" style="padding:14px">${smart(data)}</div></div>`).join("")}
        ${textBlocks.map((block) => `<pre class="raw" style="margin-bottom:12px">${S.esc(block.text)}</pre>`).join("")}
        ${imageBlocks.map((block, index) => `
          <div class="image-result" style="margin-bottom:12px">
            <img src="data:${S.esc(block.mime)};base64,${block.data}" alt="Tool image result ${index + 1}" loading="lazy">
            <div class="image-meta"><span>${S.esc(block.mime)} · ${Math.round(block.data.length * 0.75 / 1024)} KB</span>
              <span><button class="btn btn-sm btn-ghost" data-img-download="${index}">${S.icon("download")}Save</button></span></div>
          </div>`).join("")}
      </div>
      <div class="result-view" data-body="json" hidden>${rawJson ? `<pre class="raw">${S.esc(rawJson)}</pre>` : `<div class="empty"><p>No JSON payload.</p></div>`}</div>
      <div class="result-view" data-body="raw" hidden><pre class="raw">${S.esc(blocks.map((block) => block.kind === "json" ? JSON.stringify(block.data, null, 2) : block.kind === "text" ? block.text : `[image ${block.mime}]`).join("\n\n"))}</pre></div>`;

    output.innerHTML = statusLine + (blocks.length ? toolbar + body : body);

    const tabs = S.$$("[data-tabs] button", output);
    tabs.forEach((tab) => tab.addEventListener("click", () => {
      tabs.forEach((other) => other.classList.toggle("active", other === tab));
      S.$$("[data-body]", output).forEach((section) => {
        section.hidden = section.dataset.body !== tab.dataset.view;
      });
    }));
    S.$("[data-copy]", output)?.addEventListener("click", () => {
      if (primary != null) S.copy(JSON.stringify(primary, null, 2), "Result copied as JSON");
    });
    S.$("[data-download]", output)?.addEventListener("click", () => {
      S.download(`signal-${job.tool}-${job.id}.json`, rawJson);
    });
    S.$$("[data-img-download]", output).forEach((btn) => btn.addEventListener("click", () => {
      const block = imageBlocks[Number(btn.dataset.imgDownload)];
      if (!block) return;
      const link = document.createElement("a");
      link.href = `data:${block.mime};base64,${block.data}`;
      link.download = `signal-${job.tool}-${job.id}.${block.mime.includes("jpeg") ? "jpg" : "png"}`;
      link.click();
    }));
    if (!live) output.scrollIntoView({ block: "nearest" });
    if (live && S.state.route === "runs") S.routes.runs?.();
  };

  S.openJob = async (jobId) => {
    try {
      const job = await S.api(`/api/jobs/${jobId}`);
      S.$("#drawerMode").className = "tool-mode badge local";
      S.$("#drawerMode").textContent = job.status;
      S.$("#drawerTitle").textContent = job.title;
      S.$("#drawerTool").textContent = job.tool;
      const tool = S.state.toolMap.get(job.tool);
      const args = job.arguments && Object.keys(job.arguments).length
        ? `<div class="panel"><div class="panel-head"><h3>Arguments</h3></div><div class="panel-body tight" style="padding:12px">${kvFor(job.arguments)}</div></div>`
        : "";
      drawerBody.innerHTML = `
        <div class="drawer-section">
          <div class="result" id="jobOutput"></div>
          ${tool ? `<button class="btn block" id="rerunTool" style="margin-top:12px">${S.icon("refresh")}Open in runner</button>` : ""}
        </div>
        <div class="drawer-section">${args}</div>`;
      drawer.hidden = false;
      scrim.hidden = false;
      document.body.style.overflow = "hidden";
      S.renderJob(S.$("#jobOutput"), job, { compact: true });
      S.$("#rerunTool")?.addEventListener("click", () => S.openTool(job.tool));
    } catch (err) {
      S.toast(err.message, "err");
    }
  };

  S.closeDrawer();
  S.$("#drawerClose").addEventListener("click", S.closeDrawer);
  scrim.addEventListener("click", S.closeDrawer);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !drawer.hidden && S.$("#paletteScrim").hidden) S.closeDrawer();
  });
})();
