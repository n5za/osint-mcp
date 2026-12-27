# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `threat_reputation` checks IPs, domains and URL hosts against the NetAPI lists of attacking IPs and phishing domains (keyless).

## [2.4.0] - 2026-12-25

### Added

- `--version` flag for the `osint-mcp` CLI.
- `scrape_page` tool for clean text/selector/link extraction (shared HTTP client + SSRF guard).
- Dependabot configuration for GitHub Actions and pip dependencies.
- Python 3.14 CI coverage and package classifier.

### Changed

- MCP compatibility widened to support both MCP 1.x (`FastMCP`) and MCP 2.x (`MCPServer`) APIs.
- Web console tool execution now accepts MCP 1.x tuple results and MCP 2.x `CallToolResult` objects.
- GitHub Actions updated to current majors (`checkout@v7`, `setup-python@v7`, `upload-artifact@v7`) and CI uses Python 3.13 / ruff 0.17.8.
- Docker base image updated to `python:3.13-slim`.
- Base dependency range updated to `mcp>=1.2.0,<3`; `requirements.txt` aligned with base runtime deps.

### Fixed

- Web console schema/image handling now supports both `inputSchema`/`input_schema` and `mimeType`/`mime_type` field names.
- JWT timestamp formatting made explicit/UTC-safe.
- Nano (`nano_` / `xrb_`) wallet address extraction added to page entity extraction.


## [2.3.0] - 2026-12-08

### Added

- **`email_accounts`** — read-only registration probes across 39 consumer services, returning per-source `found` / `not_found` / `blocked` / `error` status, profile links, sign-in methods, and public account metadata. A Cloudflare page or rate limit is never reported as absence, and no adapter creates an account or submits a usable password.
  - Services: Adobe, Amazon, Any.do, Buy Me a Coffee, Chess.com, Codecademy, Coursera, CrazyGames, Deezer, DevRant, Envato, Disney/ESPN, Freelancer, HackerEarth, HackerRank, Hack The Box, HubSpot, Hugging Face, JustWatch, Mail.ru, MeWe, Microsoft, Mixcloud, MyFitnessPal, NBA, Nextdoor, NYTimes, Pinterest, Plurk, Replit, Spotify, Stack Overflow, Tumblr, Vedantu, Wix, Wondershare, WordPress.com, X, and Zoho.
  - Results bounded by a per-source timeout and concurrency cap; `sources="adobe,spotify"` narrows a run.
- `email_profile` and `identity_lookup` now fold the account summary into their output, including account display names when a service returns them.
- **Identity HTTP API** under the existing web token gate: `GET /api/v1/identity/email`, `GET /api/v1/identity/accounts`, `GET /api/v1/identity/username`, and `POST /api/v1/identity/batch` (up to 10 identifiers).
- `tests/test_email_accounts.py` — offline coverage for status normalization, blocked/error handling, source filtering, registry coverage, and the `email_profile`/`identity_lookup` aggregation contract.

### Changed

- Version bumped to `2.3.0`; documented tool count is now **92**.
- README, CONTRIBUTING, CI count check, package metadata, the web console catalogue, and the generated tool catalog reflect the new count.
- The identity category in the web console now lists `email_accounts`.

### Attribution

- Several endpoint flows are adapted from the MIT-licensed [`lenovarH/user-scanner`](https://github.com/lenovarH/user-scanner) project (Copyright 2025 Kaif) and from the AllOSINT TFN email-check module. See [`NOTICE`](NOTICE).

## [2.2.0] - 2026-12-07

### Added

- **Identity scraping tools** — three tools that turn a handle or email into a public profile instead of a bare existence check.
  - `username_profile` — rich public profiles across 14 keyless sources (GitHub, GitLab, Codeberg, Dev.to, Docker Hub, Hacker News, Keybase, Gravatar, Hugging Face, Lichess, Mastodon, Reddit, Stack Exchange, Telegram): names, bios, avatars, locations, websites, public emails, companies, follower counts, and linked accounts. Per-source status distinguishes `found`, `not_found`, `blocked`, and `error`, so a Cloudflare 403 is never reported as absence.
  - `email_profile` — Gravatar profile and verified linked accounts, GitHub commit-author matches and account search, mail-domain posture (MX/SPF/DMARC/accepts-email), and optional breach metadata via XposedOrNot and HIBP; `authorized=True` is required for exposure lookups. EmailRep enrichment appears when a key is configured.
  - `identity_lookup` — one-stop entry point that auto-detects an email, `@handle`, bare handle, or profile URL, then runs the right combination of rich profile scraping and broad platform existence checks.
- Web console: handles and emails now route to `identity_lookup` from the Command Center, with a new **Identity deep scrape** playbook and the three tools registered in the identity category.
- `tests/test_identity_tools.py` — offline mocked coverage for profile normalization, Gravatar/GitHub linkage, breach gating, and email/URL auto-detection.

### Changed

- Version bumped to `2.2.0`; documented tool count is now **91**.
- README, CONTRIBUTING, CI count check, package metadata, the web console catalogue, and the generated tool catalog all reflect the new count.
- `username_search` and `email_intel` remain available for backward compatibility.

## [2.1.0] - 2026-12-07

### Added

- **Local web console (SIGNAL)** — an optional FastAPI + vanilla-JS interface over the same 88 MCP tools.
  - `osint-mcp web` and `osint-mcp-web` entry points, served on `127.0.0.1:8787` by default.
  - Schema-driven runner with per-tool timeouts, cancellation, live job polling, Smart/JSON/Raw views, and inline image results, including headless-browser screenshots.
  - Command Center with target auto-detection, including Instagram/X/GitHub/TikTok/Threads/Facebook/Reddit profile URLs opened in `browser_open`, plus a clickable tool-coverage index.
  - Playbooks, pinned tools, `⌘K` command palette, run history, diagnostics, and a force-directed case-graph canvas with facts, sources, observations, and search.
  - Uploads for image tools, stored beside the case database with restrictive permissions.
  - Optional `[web]` extra (`fastapi`, `uvicorn[standard]`) and `webui/` package data.
- Token gate (`OSINT_WEB_TOKEN`) for non-loopback binds, strict CSP, no CORS, and security headers on every response.
- `tests/test_webui.py` covering the catalogue, job lifecycle, validation, static assets, uploads, token gate, and case DB isolation.

### Changed

- Version bumped to `2.1.0`.
- Docker image installs the web extra and exposes port 8787; stdio remains the default entrypoint.
- Tool cards now mark key-gated tools, and the runner explains which provider key is missing before a run.
- `doctor` reports providers that are mandatory for a tool as `needs-key` instead of `keyless`.

### Fixed

- `web_search` now falls back to the headless browser when DuckDuckGo serves an HTTP 202 bot challenge, so search keeps working instead of returning `search_unavailable`.
- `urlhaus_lookup` reports a clear missing-key error instead of a generic accelerator failure.

## [2.0.0] - 2026-11-16

### Added

- **Reliability core**
  - Shared pooled `httpx.AsyncClient` (connection reuse, no TLS handshake per request).
  - Automatic retry with exponential backoff for GET requests on 429/5xx and transport errors, honouring `Retry-After`.
  - Per-host concurrency cap to stop bursts against fragile sources.
  - Bounded LRU response cache with TTL — no more unbounded memory growth.
  - Structured errors: `error_code` and `retryable` fields alongside the human message.
  - Structured stderr logging (`OSINT_LOG_LEVEL`) for client-side debugging.
- **Accuracy**
  - `web_search`: multi-engine fallback (DuckDuckGo HTML → DuckDuckGo Lite) with resilient parsing.
  - `ssl_certificate`: full chain details and expiry days-remaining alerts.
  - `port_scan`: TLS certificate grab on TLS ports (previously empty banners).
  - `subdomain_enum`: wordlist expanded from ~50 to 1000+ entries plus permutation mode.
  - `js_recon`: secret/API-key pattern scanning in fetched JavaScript.
  - `api_discovery`: parses OpenAPI/Swagger specs found on the target.
  - Case graph: SQLite WAL mode, schema migrations, FTS5 full-text search, and a new `case_export` tool for portable case backups.
- **Safety**
  - SSRF guard: outbound requests to private/loopback/link-local ranges are blocked by default; `OSINT_ALLOW_PRIVATE=1` restores old behaviour for authorized lab use (applied to HTTP tools and browser navigation).
- **Distribution**
  - Published to PyPI: `uvx osint-mcp` / `pipx install osint-mcp`.
  - Docker image with Chromium bundled.
  - `doctor` tool and `osint-mcp doctor` CLI: checks keys, browser, database, and dependencies.
  - Optional `[image]` extra: OpenCV/NumPy are no longer required for the base install.
- **Project health**
  - GitHub Actions CI: ruff + pytest across Python 3.10–3.13.
  - Public test suite (previously git-ignored) with mocked HTTP via respx.
  - `SECURITY.md`, `CONTRIBUTING.md`, and this changelog.
  - `keys.example.json` now includes `greynoise` (previously documented but missing).

### Changed

- `image_analyze` / QR decoding require the `[image]` extra (`pip install osint-mcp[image]`); a structured error is returned when OpenCV is missing.
- Error results keep `error` as a human-readable string for backwards compatibility; new consumers should also read `error_code` and `retryable`.

## [1.3.0] - 2025-10-27

### Added

- Image evidence in the case graph: `case_image_add`, `case_image_view`, `case_image_crop`, `case_image_similar`, `case_image_reverse`, and `person_dossier`.
- Copy-paste AI-agent install prompt in the README.

## [1.2.0] - 2025-10-25

### Added

- Persistent case evidence graph: `case_create`, `case_list`, `case_research`, `case_capture`, `case_note`, `case_add_fact`, `case_search`, `case_graph`.
- Passive DNS audit tools: `dnssec_status`, `dns_resolver_compare`.

## [1.0.0] - 2025-10-24

### Added

- Initial release: 70-tool OSINT recon MCP server (DNS, RDAP/TLS, IP, web, discovery, threat intel, breach metadata, email security, browser tools, deep research, image analysis, local utilities).

[2.0.0]: https://github.com/n5za/osint-mcp/compare/v1.3.0...v2.0.0
[1.3.0]: https://github.com/n5za/osint-mcp/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/n5za/osint-mcp/compare/v1.0.0...v1.2.0
[1.0.0]: https://github.com/n5za/osint-mcp/tag/v1.0.0
