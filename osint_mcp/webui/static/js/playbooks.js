/* SIGNAL — Playbooks. */
(() => {
  "use strict";
  const S = window.SIGNAL;

  S.playbooks = [
    {
      id: "domain-recon",
      tag: "first pass",
      title: "Domain recon",
      blurb: "Map the public footprint of a domain: DNS, registration, certificate history, subdomains and the live web surface.",
      steps: [
        { tool: "recon_domain", note: "one-shot overview" },
        { tool: "dns_lookup", note: "records + resolver behaviour" },
        { tool: "domain_whois", note: "registration & dates" },
        { tool: "ssl_certificate", note: "issuer, SANs, expiry" },
        { tool: "passive_subdomains", note: "CT + passive sources" },
      ],
    },
    {
      id: "web-surface",
      tag: "web app",
      title: "Web surface & hygiene",
      blurb: "Audit what a site actually serves — headers, stack, exposed paths, archives and the JavaScript that reveals its API.",
      steps: [
        { tool: "http_headers_audit", note: "score + missing headers" },
        { tool: "tech_fingerprint", note: "stack from headers & HTML" },
        { tool: "robots_txt", note: "declared paths" },
        { tool: "sitemap_urls", note: "indexed routes" },
        { tool: "wayback_urls", note: "historical URLs" },
        { tool: "js_recon", note: "bundled endpoints & secrets" },
      ],
    },
    {
      id: "api-surface",
      tag: "hidden surface",
      title: "API & hidden endpoints",
      blurb: "Find the machine interface behind the marketing site: OpenAPI docs, well-known metadata, JS routes and third-party crawl exposure.",
      steps: [
        { tool: "api_discovery", note: "common API docs & routes" },
        { tool: "well_known", note: "security.txt, change-password…" },
        { tool: "js_recon", note: "extract endpoints from bundles" },
        { tool: "urlscan_search", note: "historic scans & assets" },
      ],
    },
    {
      id: "threat-intel",
      tag: "reputation",
      title: "Threat intel triage",
      blurb: "Decide whether an indicator is worth attention: reputation, OTX pulses, VirusTotal, CVEs and blocklist presence.",
      steps: [
        { tool: "threat_reputation", note: "aggregate verdict" },
        { tool: "otx_domain", note: "community pulses" },
        { tool: "virustotal_report", note: "multi-engine verdict" },
        { tool: "cve_intel", note: "known vulnerabilities" },
        { tool: "dnsbl_check", note: "blocklist status" },
      ],
    },
    {
      id: "identity-deep",
      tag: "people",
      title: "Identity deep scrape",
      blurb: "Turn a handle or email into a public profile: names, bios, avatars, followers, websites and linked accounts — then widen with existence checks.",
      steps: [
        { tool: "identity_lookup", note: "auto email or handle" },
        { tool: "username_profile", note: "rich profiles across 14 platforms" },
        { tool: "email_profile", note: "Gravatar + GitHub linkage" },
        { tool: "username_search", note: "broad platform existence" },
        { tool: "email_intel", note: "mail-domain posture" },
      ],
    },
    {
      id: "identity-exposure",
      tag: "people & leaks",
      title: "Identity & exposure",
      blurb: "Profile a handle or email and check exposure across public breaches. Metadata only, authorization required for personal identifiers.",
      steps: [
        { tool: "identity_lookup", note: "rich profile + existence" },
        { tool: "email_profile", note: "Gravatar, GitHub, exposure" },
        { tool: "breach_check", note: "authorized lookups only" },
        { tool: "stealer_log_check", note: "metadata, never credentials" },
        { tool: "domain_breach_exposure", note: "domain-wide exposure" },
      ],
    },
    {
      id: "deep-browser",
      tag: "browser",
      title: "Deep browser OSINT",
      blurb: "When static HTTP is not enough: drive a real Chromium, search, crawl, cross-check claims and analyse images.",
      steps: [
        { tool: "deep_osint", note: "search + crawl + screenshots" },
        { tool: "browser_search", note: "real browser search" },
        { tool: "browser_crawl", note: "same-origin crawl" },
        { tool: "source_crosscheck", note: "claim vs source" },
        { tool: "image_analyze", note: "OCR, QR, reverse search" },
      ],
    },
    {
      id: "case-workflow",
      tag: "investigation",
      title: "Build a defensible case",
      blurb: "Turn findings into evidence: sources, entities and only what you can cite. Mentions stay co-occurrences, not proof.",
      steps: [
        { tool: "case_create", note: "name + scope" },
        { tool: "case_research", note: "research, auto-saves sources" },
        { tool: "case_graph", note: "entities + evidenced edges" },
        { tool: "case_add_fact", note: "sourced relationship" },
        { tool: "case_search", note: "full-text over the case" },
        { tool: "case_export", note: "portable JSON" },
      ],
    },
    {
      id: "takeover",
      tag: "exposure",
      title: "Subdomain takeover check",
      blurb: "Enumerate subdomains, then look for dangling CNAMEs and takeover fingerprints on the ones that no longer resolve to a live service.",
      steps: [
        { tool: "passive_subdomains", note: "collect candidates" },
        { tool: "dns_lookup", note: "CNAME chains" },
        { tool: "subdomain_takeover_check", note: "provider fingerprints" },
        { tool: "http_fetch", note: "confirm the dangling response" },
      ],
    },
  ];

  function stepHtml(step, index) {
    const tool = S.state.toolMap.get(step.tool);
    return `
      <div class="flow-step">
        <div class="flow-rail"><span class="flow-dot"></span><span class="flow-line"></span></div>
        <div class="flow-body">
          <button data-step-tool="${S.esc(step.tool)}" title="Open ${S.esc(tool?.title || step.tool)}">
            <span class="mono" style="color:var(--dim);margin-right:7px">${String(index + 1).padStart(2, "0")}</span>${S.esc(tool?.title || step.tool)}
          </button>
          <span class="flow-hint">${S.esc(step.note || tool?.brief || "")}</span>
        </div>
      </div>`;
  }

  S.routes.playbooks = async (view, params, meta) => {
    const highlight = params.get("playbook");
    view.innerHTML = `
      <div class="view-inner">
        ${S.pageHead({
          eyebrow: "playbooks",
          title: "Repeatable <span class=\"accent\">flows.</span>",
          sub: "The sequences an analyst actually runs. Click any step to open it prefilled with its schema — nothing runs until you press Run.",
          actions: `<button class="btn" onclick="SIGNAL.navigate('#/tools')">${S.icon("wrench")}Open toolbox</button>`,
        })}
        <div class="playbook-grid">
          ${S.playbooks.map((playbook) => `
            <article class="playbook-large" id="pb-${S.esc(playbook.id)}" style="${highlight === playbook.id ? "border-color:rgba(201,244,91,0.45);box-shadow:0 0 0 1px rgba(201,244,91,0.12)" : ""}">
              <div style="display:flex;align-items:center;gap:10px">
                <span class="playbook-tag">${S.esc(playbook.tag)}</span>
                <span style="flex:1;height:1px;background:var(--line-soft)"></span>
                <span class="mono" style="font-size:10px">${playbook.steps.length} steps</span>
              </div>
              <h3>${S.esc(playbook.title)}</h3>
              <p>${S.esc(playbook.blurb)}</p>
              <div class="playbook-flow">${playbook.steps.map(stepHtml).join("")}</div>
            </article>`).join("")}
        </div>
        <div style="margin-top:26px" class="panel briefing-card">
          <div class="panel-head">
            <h3>Operator briefing</h3>
            <span class="spacer"></span>
            <span class="hint">from the MCP server</span>
            <button class="btn btn-sm btn-ghost" id="copyBriefing">${S.icon("copy")}Copy</button>
          </div>
          <div class="panel-body" style="padding:0">
            <pre class="briefing-pre" id="briefingPre">${S.esc(meta.instructions || "No briefing available.")}</pre>
          </div>
        </div>
      </div>`;

    S.$$("[data-step-tool]").forEach((btn) => btn.addEventListener("click", () => S.openTool(btn.dataset.stepTool)));
    S.$("#copyBriefing")?.addEventListener("click", () => S.copy(meta.instructions || "", "Briefing copied"));
    if (highlight) {
      setTimeout(() => S.$(`#pb-${CSS.escape(highlight)}`)?.scrollIntoView({ behavior: "smooth", block: "center" }), 60);
    }
  };
})();
