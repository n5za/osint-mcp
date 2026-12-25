"""Local web console for the OSINT MCP toolbox.

A thin FastAPI layer on top of the same FastMCP instance that the stdio server
uses. Every MCP tool is exposed through a small job API so long-running recon
(browser, port scans, deep research) can report progress instead of blocking a
request. The UI is a dependency-free static app served from ``static/``.

Security posture:
- binds to 127.0.0.1 by default;
- optional shared token (``OSINT_WEB_TOKEN``) for non-loopback use;
- no CORS, no remote assets, strict CSP, and the existing SSRF guard still
  applies to every outbound request made by the tools.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import platform
import re
import sys
import time
import uuid
import webbrowser
from collections import OrderedDict
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..app import INSTRUCTIONS
from ..app import TOOLS as REGISTERED_TOOLS
from ..app import mcp as MCP
from ..common import allow_private, api_key

# uvloop (uvicorn's default loop) runs getaddrinfo on libuv's thread pool,
# which defaults to 4 threads. A 39-source identity sweep then serializes DNS
# lookups and turns fast probes into connect timeouts. Raise the pool before
# uvicorn imports uvloop.
os.environ.setdefault("UV_THREADPOOL_SIZE", "32")

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_HOST = os.environ.get("OSINT_WEB_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("OSINT_WEB_PORT", "8787"))
MAX_JOBS = 300
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
UPLOAD_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff", ".avif"}

# Tool metadata used by the UI. Every registered tool must appear here; a unit
# test keeps this catalogue honest when tools are added upstream.
CATEGORIES: list[dict[str, str]] = [
    {"id": "overview", "label": "Overview"},
    {"id": "dns", "label": "DNS & Infrastructure"},
    {"id": "domain", "label": "Domains & Web"},
    {"id": "ip", "label": "IP & Network"},
    {"id": "surface", "label": "Web Surface"},
    {"id": "intel", "label": "Threat Intel"},
    {"id": "identity", "label": "Identity & Exposure"},
    {"id": "email", "label": "Email Security"},
    {"id": "search", "label": "Search & Social"},
    {"id": "browser", "label": "Browser & Media"},
    {"id": "cases", "label": "Case Graph"},
    {"id": "utility", "label": "Utilities"},
]

CATEGORY_OF: dict[str, str] = {}
for _category, _tools in {
    "overview": "recon_domain recon_ip recon_deep",
    "dns": "dns_lookup dnssec_status dns_resolver_compare reverse_dns crtsh_subdomains subdomain_enum dns_zone_transfer passive_subdomains",
    "domain": "domain_whois ssl_certificate robots_txt security_txt sitemap_urls wayback_urls",
    "ip": "ip_intel asn_lookup reverse_ip port_scan ip_whois peeringdb_network",
    "surface": "http_fetch scrape_page http_headers_audit tech_fingerprint extract_links page_metadata js_recon api_discovery well_known commoncrawl_urls urlscan_search subdomain_takeover_check favicon_hash cloud_bucket_check",
    "intel": "otx_domain virustotal_report cve_intel threat_reputation dnsbl_check tor_exit_check greynoise_ip urlhaus_lookup openphish_check",
    "identity": "email_accounts username_profile email_profile identity_lookup username_search email_intel breach_check breach_catalog stealer_log_check domain_breach_exposure breach_providers",
    "email": "email_security",
    "search": "web_search google_dorks github_search hackernews_search grep_app_search bluesky_profile npm_search",
    "browser": "browser_open browser_extract browser_screenshot browser_eval deep_osint browser_search browser_crawl source_crosscheck image_analyze image_exif",
    "cases": "case_create case_list case_add_fact case_note case_capture case_research case_search case_graph case_export case_image_add case_image_similar case_image_view case_image_crop case_image_reverse person_dossier",
    "utility": "jwt_decode hash_text doctor",
}.items():
    for _tool in _tools.split():
        CATEGORY_OF[_tool] = _category

# Tools that actively connect to the target (not passive third-party lookups).
ACTIVE_TOOLS = {"port_scan", "subdomain_enum", "dns_zone_transfer", "api_discovery", "recon_ip", "browser_eval"}
BROWSER_TOOLS = {
    "recon_deep",
    "browser_open",
    "browser_extract",
    "browser_screenshot",
    "browser_eval",
    "deep_osint",
    "browser_search",
    "browser_crawl",
    "source_crosscheck",
    "case_research",
}
LOCAL_TOOLS = {
    "jwt_decode",
    "hash_text",
    "doctor",
    "case_create",
    "case_list",
    "case_add_fact",
    "case_note",
    "case_capture",
    "case_search",
    "case_graph",
    "case_export",
    "case_image_add",
    "case_image_similar",
    "case_image_view",
    "case_image_crop",
    "case_image_reverse",
    "person_dossier",
    "image_exif",
}
AUTHORIZED_TOOLS = {"breach_check", "stealer_log_check", "domain_breach_exposure"}
SLOW_TOOLS = {
    "recon_domain",
    "recon_deep",
    "deep_osint",
    "browser_crawl",
    "browser_search",
    "case_research",
    "port_scan",
    "subdomain_enum",
    "passive_subdomains",
    "source_crosscheck",
    "urlscan_search",
    "username_search",
    "username_profile",
    "email_profile",
    "email_accounts",
    "identity_lookup",
    "wayback_urls",
    "commoncrawl_urls",
}
IMAGE_TOOLS = {"browser_screenshot", "case_image_view", "case_image_crop"}
KEY_REQUIREMENTS = {
    "urlhaus_lookup": ["urlhaus"],
    "virustotal_report": ["virustotal"],
}

TOKEN = os.environ.get("OSINT_WEB_TOKEN", "").strip()
STARTED_AT = time.time()


# ---------------------------------------------------------------------------
# Catalog helpers
# ---------------------------------------------------------------------------
def _humanize(name: str) -> str:
    words = name.split("_")
    upper = {
        "dns": "DNS",
        "dnssec": "DNSSEC",
        "dnsbl": "DNSBL",
        "http": "HTTP",
        "https": "HTTPS",
        "ssl": "SSL",
        "tls": "TLS",
        "js": "JS",
        "jwt": "JWT",
        "api": "API",
        "url": "URL",
        "urls": "URLs",
        "ip": "IP",
        "asn": "ASN",
        "cve": "CVE",
        "npm": "npm",
        "otx": "OTX",
        "whois": "WHOIS",
        "osint": "OSINT",
        "crtsh": "crt.sh",
        "exif": "EXIF",
        "ocr": "OCR",
        "qr": "QR",
        "rdap": "RDAP",
        "axfr": "AXFR",
        "cname": "CNAME",
        "txt": "TXT",
        "bimi": "BIMI",
        "spf": "SPF",
        "dmarc": "DMARC",
        "dkim": "DKIM",
        "mta": "MTA",
        "tineye": "TinEye",
        "shodan": "Shodan",
        "hibp": "HIBP",
        "pdf": "PDF",
    }
    titled = [upper.get(word, word.capitalize()) for word in words]
    # "Recon DNS" reads better than "Recon Dns"; keep the first word plain.
    return " ".join(titled)


def _mode_for(name: str) -> str:
    if name in ACTIVE_TOOLS:
        return "active"
    if name in BROWSER_TOOLS:
        return "browser"
    if name in LOCAL_TOOLS:
        return "local"
    return "passive"


def _default_timeout(name: str) -> int:
    return 300 if name in SLOW_TOOLS else 120


def _tool_payload(tool: Any) -> dict[str, Any]:
    description = (tool.description or "").strip()
    first_line = description.partition("\n")[0]
    mode = _mode_for(tool.name)
    input_schema = getattr(tool, "inputSchema", None)
    if input_schema is None:
        input_schema = getattr(tool, "input_schema", None)
    if input_schema is None:
        input_schema = {"type": "object", "properties": {}}
    return {
        "name": tool.name,
        "title": _humanize(tool.name),
        "brief": first_line,
        "description": description,
        "category": CATEGORY_OF.get(tool.name, "utility"),
        "inputSchema": input_schema,
        "mode": mode,
        "active": mode == "active",
        "browser": mode == "browser",
        "local": mode == "local",
        "requiresAuthorization": tool.name in AUTHORIZED_TOOLS,
        "requiresKeys": KEY_REQUIREMENTS.get(tool.name, []),
        "returnsImage": tool.name in IMAGE_TOOLS,
        "defaultTimeout": _default_timeout(tool.name),
    }


async def _build_catalog() -> dict[str, dict[str, Any]]:
    tools = await MCP.list_tools()
    return {tool.name: _tool_payload(tool) for tool in tools}


# ---------------------------------------------------------------------------
# Job manager
# ---------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json_safe(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, default=str))
    except Exception:
        return str(value)


SCREENSHOT_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp"}


def _screenshot_block(value: Any) -> dict[str, Any] | None:
    """Inline a screenshot only when it lives inside the configured shots dir."""
    if not isinstance(value, str) or not value:
        return None
    try:
        from ..common import SHOTS_DIR

        path = Path(value).resolve()
        root = Path(SHOTS_DIR).resolve()
        if not path.is_relative_to(root) or path.suffix.lower() not in SCREENSHOT_SUFFIXES:
            return None
        if not path.is_file() or path.stat().st_size > 12 * 1024 * 1024:
            return None
        mime = "image/jpeg" if path.suffix.lower() in {".jpg", ".jpeg"} else "image/png"
        return {"kind": "image", "mime": mime, "data": base64.b64encode(path.read_bytes()).decode()}
    except (OSError, ValueError):
        return None


def _convert_content(items: Iterable[Any]) -> dict[str, Any]:
    """Turn MCP content blocks into JSON-friendly blocks for the browser."""
    from mcp.types import ImageContent, TextContent

    blocks: list[dict[str, Any]] = []
    for item in items:
        if isinstance(item, TextContent):
            text = item.text or ""
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError):
                blocks.append({"kind": "text", "text": text[:2_000_000]})
                continue
            safe = _json_safe(parsed)
            blocks.append({"kind": "json", "data": safe})
            if isinstance(safe, dict):
                shot = _screenshot_block(safe.get("screenshot"))
                if shot:
                    blocks.append(shot)
        elif isinstance(item, ImageContent):
            data = getattr(item, "data", "") or ""
            mime = getattr(item, "mimeType", None) or getattr(item, "mime_type", None) or "image/png"
            if len(data) > 12 * 1024 * 1024:
                blocks.append(
                    {"kind": "text", "text": f"[image omitted: {len(data)} base64 bytes exceeds the web console limit]"}
                )
            else:
                blocks.append({"kind": "image", "mime": mime, "data": data})
        else:  # EmbeddedResource and anything future-proof
            payload = getattr(item, "model_dump", lambda item=item: str(item))()
            blocks.append({"kind": "json", "data": _json_safe(payload)})
    return {"blocks": blocks}


class JobManager:
    """Bounded, in-memory job store with a small concurrency cap."""

    def __init__(self, max_jobs: int = MAX_JOBS, concurrency: int = 3) -> None:
        self.max_jobs = max_jobs
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._semaphore = asyncio.Semaphore(concurrency)
        self._closed = False

    # -- storage ---------------------------------------------------------
    def _trim(self) -> None:
        while len(self._jobs) > self.max_jobs:
            oldest = next(iter(self._jobs))
            job = self._jobs[oldest]
            if job["status"] in ("queued", "running"):
                break
            self._jobs.pop(oldest, None)
            self._tasks.pop(oldest, None)

    def get(self, job_id: str) -> dict[str, Any] | None:
        return self._jobs.get(job_id)

    def summary(self, job: dict[str, Any]) -> dict[str, Any]:
        args = job.get("arguments") or {}
        preview = ", ".join(f"{key}={_short(value)}" for key, value in list(args.items())[:3])
        return {
            "id": job["id"],
            "tool": job["tool"],
            "title": job["title"],
            "status": job["status"],
            "argumentsPreview": preview[:180],
            "createdAt": job["createdAt"],
            "startedAt": job.get("startedAt"),
            "finishedAt": job.get("finishedAt"),
            "durationMs": job.get("durationMs"),
            "error": (job.get("error") or {}).get("message", "")[:240] or None,
        }

    @property
    def total(self) -> int:
        return len(self._jobs)

    def list(self, limit: int = 50, status: str = "") -> list[dict[str, Any]]:
        jobs = list(reversed(self._jobs.values()))
        if status:
            wanted = {part.strip() for part in status.split(",") if part.strip()}
            jobs = [job for job in jobs if job["status"] in wanted]
        return [self.summary(job) for job in jobs[: max(1, min(limit, 300))]]

    # -- execution -------------------------------------------------------
    async def submit(self, tool: dict[str, Any], arguments: dict[str, Any], timeout: int) -> dict[str, Any]:
        if self._closed:
            raise HTTPException(503, "server is shutting down")
        job_id = uuid.uuid4().hex[:10]
        job = {
            "id": job_id,
            "tool": tool["name"],
            "title": tool["title"],
            "arguments": arguments,
            "timeout": timeout,
            "status": "queued",
            "createdAt": _now(),
            "startedAt": None,
            "finishedAt": None,
            "durationMs": None,
            "result": None,
            "error": None,
        }
        self._jobs[job_id] = job
        self._trim()
        self._tasks[job_id] = asyncio.create_task(self._run(job))
        return self.summary(job)

    async def _run(self, job: dict[str, Any]) -> None:
        await asyncio.sleep(0)  # let the HTTP response reach the client first
        try:
            async with self._semaphore:
                if job["status"] == "cancelled":
                    return
                job["status"] = "running"
                job["startedAt"] = _now()
                started = time.perf_counter()
                try:
                    raw = await asyncio.wait_for(
                        MCP.call_tool(job["tool"], job["arguments"]),
                        timeout=job["timeout"],
                    )
                    # mcp 1.x: (content, structured) tuple; mcp 2.x: CallToolResult
                    if isinstance(raw, tuple):
                        raw = raw[0]
                    elif hasattr(raw, "content"):
                        raw = raw.content
                    job["result"] = _convert_content(raw or [])
                    job["status"] = "succeeded"
                except TimeoutError:
                    job["status"] = "failed"
                    job["error"] = {
                        "message": f"Tool exceeded the {job['timeout']}s timeout. Increase the timeout or narrow the request.",
                        "type": "TimeoutError",
                        "error_code": "timeout",
                    }
                except asyncio.CancelledError:
                    job["status"] = "cancelled"
                    job["finishedAt"] = _now()
                    raise
                except Exception as exc:  # surfaced to the UI
                    job["status"] = "failed"
                    job["error"] = {
                        "message": str(exc) or exc.__class__.__name__,
                        "type": exc.__class__.__name__,
                        "error_code": "tool_error",
                    }
                finally:
                    job["finishedAt"] = _now()
                    if job.get("startedAt"):
                        job["durationMs"] = int((time.perf_counter() - started) * 1000)
        except asyncio.CancelledError:
            if job["status"] in ("queued", "running"):
                job["status"] = "cancelled"
            job["finishedAt"] = job.get("finishedAt") or _now()
            raise
        finally:
            self._tasks.pop(job["id"], None)

    async def cancel(self, job_id: str) -> dict[str, Any]:
        job = self._jobs.get(job_id)
        if not job:
            raise HTTPException(404, "job not found")
        task = self._tasks.get(job_id)
        if job["status"] in ("queued", "running") and task:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.gather(task, return_exceptions=True)
            job["status"] = "cancelled"
        return self.summary(job)

    def clear_finished(self) -> int:
        removed = 0
        for job_id, job in list(self._jobs.items()):
            if job["status"] in ("queued", "running"):
                continue
            self._jobs.pop(job_id, None)
            self._tasks.pop(job_id, None)
            removed += 1
        return removed

    async def shutdown(self) -> None:
        self._closed = True
        tasks = [task for task in self._tasks.values() if not task.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


def _short(value: Any) -> str:
    if isinstance(value, str):
        return value if len(value) <= 48 else value[:45] + "…"
    try:
        text = json.dumps(value, ensure_ascii=False)
    except Exception:
        text = str(value)
    return text if len(text) <= 48 else text[:45] + "…"


# ---------------------------------------------------------------------------
# Argument preparation
# ---------------------------------------------------------------------------
def _coerce(value: Any, spec: dict[str, Any]) -> Any:
    if spec.get("anyOf"):
        spec = next((item for item in spec["anyOf"] if item.get("type") != "null"), spec)
    kind = spec.get("type")
    if kind == "integer":
        if isinstance(value, str) and not value.strip():
            return None
        return int(float(value))
    if kind == "number":
        if isinstance(value, str) and not value.strip():
            return None
        return float(value)
    if kind == "boolean":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if kind == "array":
        if isinstance(value, str):
            items = [part.strip() for part in value.split(",") if part.strip()]
        elif isinstance(value, list):
            items = value
        else:
            items = [value]
        item_spec = spec.get("items") or {}
        return [_coerce(item, item_spec) for item in items]
    if kind == "object":
        if isinstance(value, str):
            parsed = json.loads(value)
            if not isinstance(parsed, dict):
                raise ValueError("expected a JSON object")
            return parsed
        return value
    return value


def prepare_arguments(tool: dict[str, Any], raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise HTTPException(422, "arguments must be a JSON object")
    schema = tool["inputSchema"]
    properties = schema.get("properties") or {}
    clean: dict[str, Any] = {}
    for key, value in raw.items():
        if key not in properties:
            continue  # ignore unknown keys instead of failing the whole run
        if value is None or value == "":
            continue
        try:
            coerced = _coerce(value, properties[key])
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(422, f"invalid value for '{key}': {exc}") from exc
        clean[key] = coerced
    missing = [
        key
        for key in schema.get("required", [])
        if key not in clean or clean[key] is None or clean[key] == "" or clean[key] == []
    ]
    if missing:
        raise HTTPException(422, "missing required field(s): " + ", ".join(missing))
    return clean


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------
def create_app() -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.catalog = await _build_catalog()
        app.state.jobs = JobManager()
        app.state.doctor_cache = None
        app.state.doctor_lock = asyncio.Lock()
        yield
        await app.state.jobs.shutdown()

    app = FastAPI(
        title="OSINT MCP — local console",
        version=__version__,
        description="Local web console for the OSINT MCP toolbox.",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if TOKEN and path.startswith("/api") and path != "/api/docs":
            supplied = request.headers.get("x-osint-token") or request.query_params.get("token")
            if supplied != TOKEN:
                return JSONResponse({"detail": "invalid or missing web token"}, status_code=401)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'",
        )
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # -- meta ------------------------------------------------------------
    @app.get("/api/meta")
    async def meta(request: Request) -> dict[str, Any]:
        catalog = request.app.state.catalog
        jobs = request.app.state.jobs
        counts = {category["id"]: 0 for category in CATEGORIES}
        for tool in catalog.values():
            counts[tool["category"]] = counts.get(tool["category"], 0) + 1
        running = sum(1 for job in jobs._jobs.values() if job["status"] in ("queued", "running"))
        db_path = _case_db_path()
        uploads_dir = db_path.parent / "uploads"
        return {
            "name": "OSINT MCP",
            "version": __version__,
            "tagline": "Local open-source intelligence console",
            "toolCount": len(catalog),
            "categories": [{**category, "count": counts.get(category["id"], 0)} for category in CATEGORIES],
            "instructions": INSTRUCTIONS,
            "startedAt": datetime.fromtimestamp(STARTED_AT, timezone.utc).isoformat(timespec="seconds"),
            "uptimeSeconds": int(time.time() - STARTED_AT),
            "runningJobs": running,
            "historyLimit": MAX_JOBS,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "allowPrivate": allow_private(),
            "caseDb": {"path": str(db_path), "exists": db_path.exists()},
            "uploadsDir": str(uploads_dir),
            "authRequired": bool(TOKEN),
            "keys": [
                {"name": label, "present": api_key(*names) is not None}
                for label, names in (
                    ("HIBP", ("hibp", "haveibeenpwned")),
                    ("VirusTotal", ("virustotal", "vt")),
                    ("AlienVault OTX", ("otx",)),
                    ("GreyNoise", ("greynoise",)),
                    ("URLhaus", ("urlhaus",)),
                    ("TinEye", ("tineye",)),
                    ("GitHub", ("github",)),
                )
            ],
            "disclaimer": "Use only on assets you own, authorized engagements, bug-bounty scopes, or labs.",
        }

    # -- tools -----------------------------------------------------------
    @app.get("/api/tools")
    async def tools(request: Request) -> dict[str, Any]:
        catalog = request.app.state.catalog
        return {"tools": list(catalog.values()), "count": len(catalog)}

    @app.get("/api/tools/{name}")
    async def tool_detail(request: Request, name: str) -> dict[str, Any]:
        tool = request.app.state.catalog.get(name)
        if not tool:
            raise HTTPException(404, "unknown tool")
        return tool

    @app.post("/api/tools/{name}/run", status_code=202)
    async def run_tool(request: Request, name: str) -> dict[str, Any]:
        catalog = request.app.state.catalog
        tool = catalog.get(name)
        if not tool:
            raise HTTPException(404, "unknown tool")
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(422, "body must be JSON") from exc
        raw_args = body.get("arguments") or {}
        arguments = prepare_arguments(tool, raw_args)
        timeout = body.get("timeout")
        try:
            timeout = int(timeout) if timeout not in (None, "") else tool["defaultTimeout"]
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, "timeout must be a number of seconds") from exc
        timeout = max(5, min(timeout, 900))
        job = await request.app.state.jobs.submit(tool, arguments, timeout)
        return {"job": job, "tool": tool["name"]}

    # -- identity API (v1) -----------------------------------------------
    @app.get("/api/v1/identity/email", tags=["identity"])
    async def identity_email(email: str, authorized: bool = False, timeout: float = 20.0) -> dict:
        """Full email identity profile: accounts, Gravatar, GitHub, domain, exposure."""
        from ..identity_tools import email_profile

        result = await email_profile(email, authorized=authorized, timeout=timeout)
        if isinstance(result, dict) and result.get("ok") is False:
            raise HTTPException(400, result.get("error", "lookup failed"))
        return result

    @app.get("/api/v1/identity/accounts", tags=["identity"])
    async def identity_accounts(
        email: str,
        sources: str = "",
        include_not_found: bool = True,
        timeout: float = 15.0,
    ) -> dict:
        """Account-registration checks across 39 consumer services."""
        from ..email_accounts import email_accounts

        result = await email_accounts(
            email,
            sources=sources,
            include_not_found=include_not_found,
            timeout=timeout,
        )
        if isinstance(result, dict) and result.get("ok") is False:
            raise HTTPException(400, result.get("error", "lookup failed"))
        return result

    @app.get("/api/v1/identity/username", tags=["identity"])
    async def identity_username(username: str, timeout: float = 20.0) -> dict:
        """Rich public profiles for a handle (GitHub, GitLab, Telegram, ...)."""
        from ..identity_tools import username_profile

        result = await username_profile(username, timeout=timeout)
        if isinstance(result, dict) and result.get("ok") is False:
            raise HTTPException(400, result.get("error", "lookup failed"))
        return result

    @app.post("/api/v1/identity/batch", tags=["identity"])
    async def identity_batch(request: Request) -> dict:
        """Run identity_lookup for up to 10 emails or handles in one request."""
        from ..identity_tools import identity_lookup

        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(422, "body must be JSON") from exc
        identifiers = body.get("identifiers") or []
        if not isinstance(identifiers, list) or not identifiers:
            raise HTTPException(422, "identifiers must be a non-empty list")
        if len(identifiers) > 10:
            raise HTTPException(422, "at most 10 identifiers per batch")
        authorized = bool(body.get("authorized", False))
        try:
            timeout = float(body.get("timeout", 20.0))
        except (TypeError, ValueError) as exc:
            raise HTTPException(422, "timeout must be a number of seconds") from exc
        timeout = max(5.0, min(timeout, 60.0))

        sem = asyncio.Semaphore(3)

        async def lookup(identifier: Any) -> dict:
            raw = str(identifier or "").strip()
            if not raw:
                return {"identifier": raw, "ok": False, "error": "empty identifier"}
            async with sem:
                return {"identifier": raw, "result": await identity_lookup(raw, authorized=authorized, timeout=timeout)}

        results = await asyncio.gather(*(lookup(item) for item in identifiers))
        return {"ok": True, "count": len(results), "results": results}

    # -- jobs ------------------------------------------------------------
    @app.get("/api/jobs")
    async def jobs(request: Request, limit: int = 50, status: str = "") -> dict[str, Any]:
        job_list = request.app.state.jobs.list(limit=limit, status=status)
        return {"jobs": job_list, "count": len(job_list), "total": request.app.state.jobs.total}

    @app.get("/api/jobs/{job_id}")
    async def job_detail(request: Request, job_id: str) -> dict[str, Any]:
        job = request.app.state.jobs.get(job_id)
        if not job:
            raise HTTPException(404, "job not found")
        return job

    @app.post("/api/jobs/{job_id}/cancel")
    async def job_cancel(request: Request, job_id: str) -> dict[str, Any]:
        return await request.app.state.jobs.cancel(job_id)

    @app.delete("/api/jobs")
    async def jobs_clear(request: Request) -> dict[str, Any]:
        removed = request.app.state.jobs.clear_finished()
        return {"removed": removed}

    # -- cases -----------------------------------------------------------
    @app.get("/api/cases")
    async def cases() -> dict[str, Any]:
        from ..case_tools import case_list

        try:
            return await case_list()
        except Exception as exc:
            raise HTTPException(500, f"case database error: {exc}") from exc

    @app.get("/api/cases/{case}/graph")
    async def case_graph(case: str, entity: str = "", limit: int = 300) -> dict[str, Any]:
        from ..case_tools import case_graph as graph

        try:
            result = await graph(case, entity, limit)
        except Exception as exc:
            raise HTTPException(400, str(exc)) from exc
        if isinstance(result, dict) and result.get("ok") is False:
            raise HTTPException(404, result.get("error", "case not found"))
        return result

    @app.get("/api/cases/{case}/search")
    async def case_search(case: str, q: str, limit: int = 40) -> dict[str, Any]:
        from ..case_tools import case_search as search

        if not q.strip():
            raise HTTPException(422, "q is required")
        try:
            result = await search(case, q, limit)
        except Exception as exc:
            raise HTTPException(400, str(exc)) from exc
        if isinstance(result, dict) and result.get("ok") is False:
            raise HTTPException(404, result.get("error", "case not found"))
        return result

    # -- diagnostics -----------------------------------------------------
    @app.get("/api/doctor")
    async def doctor(request: Request, refresh: bool = False) -> dict[str, Any]:
        from ..util_tools import doctor as run_doctor

        state = request.app.state
        if state.doctor_cache and not refresh and time.time() - state.doctor_cache[0] < 60:
            return state.doctor_cache[1]
        async with state.doctor_lock:
            if state.doctor_cache and not refresh and time.time() - state.doctor_cache[0] < 60:
                return state.doctor_cache[1]
            try:
                result = await asyncio.wait_for(run_doctor(), timeout=45)
            except Exception as exc:
                raise HTTPException(500, f"doctor failed: {exc}") from exc
            state.doctor_cache = (time.time(), result)
            return result

    # -- uploads ---------------------------------------------------------
    @app.post("/api/upload")
    async def upload(request: Request, filename: str = "upload.png") -> dict[str, Any]:
        raw = await request.body()
        if not raw:
            raise HTTPException(422, "empty upload")
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "image exceeds the 25 MB limit")
        suffix = Path(filename).suffix.lower()
        if suffix not in UPLOAD_SUFFIXES:
            raise HTTPException(415, "unsupported image extension")
        safe_stem = re.sub(r"[^A-Za-z0-9_-]+", "-", Path(filename).stem)[:60] or "upload"
        target_dir = _case_db_path().parent / "uploads"
        target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = target_dir / f"{safe_stem}-{uuid.uuid4().hex[:8]}{suffix}"
        target.write_bytes(raw)
        with contextlib.suppress(OSError):
            target.chmod(0o600)
        return {"path": str(target), "name": target.name, "bytes": len(raw)}

    # -- static ----------------------------------------------------------
    @app.get("/favicon.svg", include_in_schema=False)
    async def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    if STATIC_DIR.exists():
        app.mount("/assets", StaticFiles(directory=STATIC_DIR), name="assets")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> Response:
        return JSONResponse({"ok": True, "tools": len(app.state.catalog)})

    return app


def _case_db_path() -> Path:
    default = Path.home() / ".local" / "share" / "osint-mcp" / "cases.sqlite3"
    return Path(os.environ.get("OSINT_CASES_DB", str(default))).expanduser()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="osint-mcp-web", description="Local web console for OSINT MCP")
    parser.add_argument("--host", default=DEFAULT_HOST, help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="port (default: 8787)")
    parser.add_argument("--no-open", action="store_true", help="do not open the browser")
    parser.add_argument("--reload", action="store_true", help="development auto-reload")
    args = parser.parse_args(argv)

    try:
        import uvicorn
    except ImportError:
        print(
            "The web console needs FastAPI and uvicorn:\n"
            "  pip install 'osint-mcp[web]'\n"
            "  # or: pip install fastapi 'uvicorn[standard]'",
            file=sys.stderr,
        )
        return 1

    if args.host not in ("127.0.0.1", "localhost", "::1") and not TOKEN:
        print(
            "warning: binding to a non-loopback address without OSINT_WEB_TOKEN. "
            "Anyone who can reach this port can run reconnaissance tools. Set a token first.",
            file=sys.stderr,
        )

    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}"
    print(f"OSINT MCP console → {url}")
    print(f"  tools: {len(REGISTERED_TOOLS)} · case db: {_case_db_path()}")
    print("  Ctrl+C to stop. Use only on authorized targets.")

    if not args.no_open:
        import threading

        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    uvicorn.run(
        "osint_mcp.webui.server:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
