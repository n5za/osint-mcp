"""Identity tools: username profiling, email profiling, and existence checks."""

from __future__ import annotations

import asyncio
import hashlib
import html
import os
import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from bs4 import BeautifulSoup

from .common import USER_AGENT, api_key, clip, guarded, request, utcnow
from .dns_tools import dns_lookup
from .email_accounts import email_accounts_summary

SITES: dict[str, dict] = {
    "github": {"url": "https://github.com/{u}", "type": "status"},
    "gitlab": {"url": "https://gitlab.com/{u}", "type": "status"},
    "bitbucket": {"url": "https://bitbucket.org/{u}/", "type": "status"},
    "codeberg": {"url": "https://codeberg.org/{u}", "type": "status"},
    "pypi": {"url": "https://pypi.org/user/{u}/", "type": "status"},
    "npm": {"url": "https://www.npmjs.com/~{u}", "type": "status"},
    "dockerhub": {"url": "https://hub.docker.com/u/{u}", "type": "status"},
    "hackerone": {"url": "https://hackerone.com/{u}", "type": "status"},
    "bugcrowd": {"url": "https://bugcrowd.com/{u}", "type": "status"},
    "keybase": {"url": "https://keybase.io/{u}", "type": "status"},
    "reddit": {"url": "https://www.reddit.com/user/{u}/about.json", "type": "status"},
    "medium": {"url": "https://medium.com/@{u}", "type": "status"},
    "devto": {"url": "https://dev.to/{u}", "type": "status"},
    "kaggle": {"url": "https://www.kaggle.com/{u}", "type": "status"},
    "soundcloud": {"url": "https://soundcloud.com/{u}", "type": "status"},
    "behance": {"url": "https://www.behance.net/{u}", "type": "status"},
    "dribbble": {"url": "https://dribbble.com/{u}", "type": "status"},
    "letterboxd": {"url": "https://letterboxd.com/{u}/", "type": "status"},
    "aboutme": {"url": "https://about.me/{u}", "type": "status"},
    "linktree": {"url": "https://linktr.ee/{u}", "type": "status"},
    "pastebin": {"url": "https://pastebin.com/u/{u}", "type": "status"},
    "hackerrank": {"url": "https://www.hackerrank.com/{u}", "type": "status"},
    "tryhackme": {"url": "https://tryhackme.com/p/{u}", "type": "status"},
    "hackernews": {"url": "https://news.ycombinator.com/user?id={u}", "type": "absent", "marker": "No such user."},
    "telegram": {"url": "https://t.me/{u}", "type": "present", "marker": "tgme_page_title"},
    "steam": {
        "url": "https://steamcommunity.com/id/{u}",
        "type": "absent",
        "marker": "The specified profile could not be found",
    },
}


@guarded
async def username_search(username: str, sites: str = "", timeout: float = 12.0) -> dict:
    """Check whether a username exists on ~25 platforms (GitHub, GitLab, Reddit, Telegram...).

    `sites` optionally limits checks to comma-separated keys. Results distinguish
    found / not found / blocked, so Cloudflare 403s are not reported as absence.
    """
    handle = (username or "").strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", handle):
        return {"ok": False, "error": "invalid username (allowed: letters, digits, . _ -)"}

    selected = SITES
    if sites:
        keys = [item.strip().lower() for item in sites.split(",") if item.strip()]
        unknown = [key for key in keys if key not in SITES]
        if unknown:
            return {"ok": False, "error": f"unknown sites: {unknown}", "available": sorted(SITES)}
        selected = {key: SITES[key] for key in keys}

    sem = asyncio.Semaphore(12)
    found: list[dict] = []
    not_found: list[str] = []
    blocked: list[dict] = []

    async def check(name: str, config: dict) -> None:
        url = config["url"].format(u=handle)
        async with sem:
            try:
                response = await request(
                    url,
                    timeout=timeout,
                    headers={"Accept": "text/html,application/json;q=0.9,*/*;q=0.8"},
                    follow_redirects=True,
                )
            except Exception as exc:
                blocked.append({"site": name, "reason": f"{type(exc).__name__}"})
                return

        status = response.status_code
        body = response.text or ""
        if status in (403, 429, 503) or ("cloudflare" in body.lower()[:2000] and status != 200):
            blocked.append({"site": name, "status": status, "reason": "blocked/challenge"})
            return

        kind = config["type"]
        marker = config.get("marker", "")
        if kind == "status":
            if status == 200:
                found.append({"site": name, "url": url, "status": status})
            elif status == 404:
                not_found.append(name)
            else:
                blocked.append({"site": name, "status": status, "reason": "ambiguous"})
        elif kind == "absent":
            if status == 200 and marker.lower() not in body.lower():
                found.append({"site": name, "url": url, "status": status})
            elif status == 200 or status == 404:
                not_found.append(name)
            else:
                blocked.append({"site": name, "status": status, "reason": "ambiguous"})
        elif kind == "present":
            if status == 200 and marker.lower() in body.lower():
                found.append({"site": name, "url": url, "status": status})
            elif status == 200:
                not_found.append(name)
            else:
                blocked.append({"site": name, "status": status, "reason": "ambiguous"})

    await asyncio.gather(*(check(name, config) for name, config in selected.items()))
    found.sort(key=lambda item: item["site"])
    return {
        "ok": True,
        "username": handle,
        "checked": len(selected),
        "found_count": len(found),
        "found": found,
        "not_found": sorted(not_found),
        "blocked": blocked,
        "note": "A 200 does not always prove ownership; verify profile content.",
    }


DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "sharklasers.com",
    "trashmail.com",
    "dispostable.com",
    "maildrop.cc",
    "getnada.com",
    "mailnesia.com",
    "spamgourmet.com",
    "throwawaymail.com",
    "fakeinbox.com",
    "mytemp.email",
    "burnermail.io",
    "mohmal.com",
    "emailondeck.com",
    "mailcatch.com",
    "tempr.email",
    "discard.email",
    "spam4.me",
    "grr.la",
    "guerrillamailblock.com",
    "guerrillamail.net",
    "guerrillamail.org",
    "pokemail.net",
    "spam.la",
    "tempail.com",
}

ROLE_PREFIXES = {
    "admin",
    "administrator",
    "info",
    "support",
    "sales",
    "contact",
    "hello",
    "team",
    "billing",
    "security",
    "abuse",
    "postmaster",
    "webmaster",
    "noreply",
    "no-reply",
    "hr",
    "jobs",
    "careers",
    "marketing",
    "press",
    "legal",
    "privacy",
    "help",
}

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

NON_HANDLE_SEGMENTS = {
    "p",
    "reel",
    "reels",
    "explore",
    "hashtag",
    "stories",
    "accounts",
    "about",
    "login",
    "signup",
    "i",
    "home",
    "search",
    "watch",
}


# ---------------------------------------------------------------------------
# Small normalizers shared by the profile scrapers
# ---------------------------------------------------------------------------
_TAG_RE = re.compile(r"<[^>]+>")


def _text(value: Any) -> str | None:
    if value is None:
        return None
    cleaned = re.sub(r"\s+", " ", _TAG_RE.sub(" ", html.unescape(str(value)))).strip()
    return cleaned or None


def _compact(mapping: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in mapping.items() if value not in (None, "", [], {})}


def _unique(values: Any) -> list[str]:
    output: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if not text or text.lower() in seen:
            continue
        seen.add(text.lower())
        output.append(text)
    return output


def _iso_time(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        stamp = float(value)
        if stamp > 100_000_000_000:
            stamp /= 1000
        try:
            return datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value)


def _normalize_url(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith(("http://", "https://")):
        return text
    return f"https://{text.lstrip('/')}"


def _profile(site: str, url: str, handle: str | None = None, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {"site": site, "url": url}
    if handle:
        record["handle"] = handle
    for key, value in fields.items():
        if key == "bio" and value:
            value = clip(_text(value), 600)
        elif isinstance(value, str):
            value = value.strip()
        if value not in (None, "", [], {}):
            record[key] = value
    return record


def _result(
    site: str,
    status: str,
    *,
    profile: dict | None = None,
    reason: str | None = None,
    http_status: int | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {"site": site, "status": status}
    if profile is not None:
        item["profile"] = profile
    if reason:
        item["reason"] = reason
    if http_status:
        item["http_status"] = http_status
    return item


def _failure(site: str, response: Any) -> dict[str, Any]:
    status = response.status_code
    if status in (401, 403, 429, 503):
        return _result(site, "blocked", reason=f"HTTP {status} (challenge or rate limit)", http_status=status)
    return _result(site, "error", reason=f"HTTP {status}", http_status=status)


def _parse_json(response: Any) -> Any:
    try:
        return response.json()
    except Exception:
        return None


def _github_headers() -> dict[str, str]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or api_key("github")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _fetch_json(
    url: str,
    *,
    timeout: float,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    merged = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if headers:
        merged.update(headers)
    return await request(
        url,
        params=params,
        headers=merged,
        timeout=timeout,
        follow_redirects=True,
    )


# ---------------------------------------------------------------------------
# Username profile scrapers (rich data, not just status codes)
# ---------------------------------------------------------------------------
async def _source_github(handle: str, timeout: float) -> dict[str, Any]:
    site = "github"
    response = await _fetch_json(
        f"https://api.github.com/users/{quote(handle, safe='')}",
        timeout=timeout,
        headers=_github_headers(),
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    record = _profile(
        site,
        data.get("html_url") or f"https://github.com/{handle}",
        data.get("login") or handle,
        name=data.get("name"),
        bio=data.get("bio"),
        avatar=data.get("avatar_url"),
        location=data.get("location"),
        website=_normalize_url(data.get("blog")),
        email=data.get("email"),
        company=data.get("company"),
        created=_iso_time(data.get("created_at")),
        followers=data.get("followers"),
        following=data.get("following"),
        posts=data.get("public_repos"),
    )
    extra = _compact(
        {
            "twitter": data.get("twitter_username"),
            "type": data.get("type"),
            "hireable": data.get("hireable"),
            "public_gists": data.get("public_gists"),
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_gitlab(handle: str, timeout: float) -> dict[str, Any]:
    site = "gitlab"
    response = await _fetch_json(
        "https://gitlab.com/api/v4/users",
        timeout=timeout,
        params={"username": handle},
    )
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, list):
        return _result(site, "error", reason="invalid JSON")
    match = next(
        (item for item in data if isinstance(item, dict) and str(item.get("username", "")).lower() == handle.lower()),
        None,
    )
    if match is None:
        return _result(site, "not_found")
    record = _profile(
        site,
        match.get("web_url") or f"https://gitlab.com/{handle}",
        match.get("username") or handle,
        name=match.get("name"),
        bio=match.get("bio"),
        avatar=match.get("avatar_url"),
        location=match.get("location"),
        email=match.get("public_email"),
        created=_iso_time(match.get("created_at")),
        followers=match.get("followers"),
        following=match.get("following"),
        company=match.get("organization"),
    )
    extra = _compact({"job_title": match.get("job_title"), "state": match.get("state"), "locked": match.get("locked")})
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_codeberg(handle: str, timeout: float) -> dict[str, Any]:
    site = "codeberg"
    response = await _fetch_json(
        f"https://codeberg.org/api/v1/users/{quote(handle, safe='')}",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    record = _profile(
        site,
        data.get("html_url") or f"https://codeberg.org/{handle}",
        data.get("login") or handle,
        name=data.get("full_name"),
        bio=data.get("description"),
        avatar=data.get("avatar_url"),
        location=data.get("location"),
        website=_normalize_url(data.get("website")),
        email=data.get("email"),
        created=_iso_time(data.get("created")),
        followers=data.get("followers_count"),
        following=data.get("following_count"),
        posts=data.get("starred_repos_count"),
    )
    extra = _compact(
        {"language": data.get("language"), "active": data.get("active"), "restricted": data.get("restricted")}
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_devto(handle: str, timeout: float) -> dict[str, Any]:
    site = "devto"
    response = await _fetch_json(
        "https://dev.to/api/users/by_username",
        timeout=timeout,
        params={"url": handle},
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    record = _profile(
        site,
        f"https://dev.to/{data.get('username') or handle}",
        data.get("username") or handle,
        name=data.get("name"),
        bio=data.get("summary"),
        avatar=data.get("profile_image"),
        location=data.get("location"),
        website=_normalize_url(data.get("website_url")),
        created=_iso_time(data.get("joined_at")),
    )
    extra = _compact(
        {
            "twitter": data.get("twitter_username"),
            "github": data.get("github_username"),
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_dockerhub(handle: str, timeout: float) -> dict[str, Any]:
    site = "dockerhub"
    response = await _fetch_json(
        f"https://hub.docker.com/v2/users/{quote(handle, safe='')}/",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    record = _profile(
        site,
        f"https://hub.docker.com/u/{data.get('username') or handle}",
        data.get("username") or handle,
        name=data.get("full_name"),
        avatar=data.get("gravatar_url"),
        location=data.get("location"),
        company=data.get("company"),
        website=_normalize_url(data.get("profile_url")),
        created=_iso_time(data.get("date_joined")),
    )
    extra = _compact({"type": data.get("type")})
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_hackernews(handle: str, timeout: float) -> dict[str, Any]:
    site = "hackernews"
    response = await _fetch_json(
        f"https://hacker-news.firebaseio.com/v0/user/{quote(handle, safe='')}.json",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if data is None:
        return _result(site, "not_found")
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    submitted = data.get("submitted") or []
    record = _profile(
        site,
        f"https://news.ycombinator.com/user?id={data.get('id') or handle}",
        data.get("id") or handle,
        bio=data.get("about"),
        created=_iso_time(data.get("created")),
        posts=len(submitted) if isinstance(submitted, list) else None,
    )
    extra = _compact({"karma": data.get("karma")})
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_keybase(handle: str, timeout: float) -> dict[str, Any]:
    site = "keybase"
    response = await _fetch_json(
        "https://keybase.io/_/api/1.0/user/lookup.json",
        timeout=timeout,
        params={"username": handle},
    )
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    if (data.get("status") or {}).get("code") != 0:
        return _result(site, "not_found")
    them = data.get("them")
    if isinstance(them, list):
        them = them[0] if them else None
    if not isinstance(them, dict):
        return _result(site, "not_found")
    basics = them.get("basics") or {}
    profile = them.get("profile") or {}
    username = basics.get("username") or basics.get("username_cased") or handle
    proofs = []
    for proof in them.get("proofs") or []:
        if not isinstance(proof, dict):
            continue
        proofs.append(
            _compact(
                {
                    "platform": proof.get("proof_type"),
                    "handle": proof.get("nametag"),
                    "url": proof.get("service_url"),
                }
            )
        )
    record = _profile(
        site,
        f"https://keybase.io/{username}",
        username,
        name=profile.get("full_name"),
        bio=profile.get("bio"),
        avatar=f"https://keybase.io/{username}/picture",
        location=profile.get("location"),
        created=_iso_time(basics.get("ctime")),
    )
    extra = {"proofs": proofs[:20]}
    if proofs:
        record["extra"] = extra
    return _result(site, "found", profile=record)


def _gravatar_data(entry: dict) -> dict[str, Any]:
    accounts = []
    for account in entry.get("accounts") or []:
        if isinstance(account, dict):
            accounts.append(
                _compact(
                    {
                        "domain": account.get("domain"),
                        "username": account.get("username"),
                        "url": account.get("url"),
                        "verified": account.get("verified"),
                    }
                )
            )
    urls = []
    for item in entry.get("urls") or []:
        if isinstance(item, dict):
            urls.append(_compact({"title": item.get("title"), "url": item.get("value")}))
    photos = [item.get("value") for item in entry.get("photos") or [] if isinstance(item, dict)]
    name = entry.get("name") if isinstance(entry.get("name"), dict) else {}
    return _compact(
        {
            "profile_url": entry.get("profileUrl"),
            "username": entry.get("preferredUsername"),
            "display_name": entry.get("displayName"),
            "full_name": name.get("formatted"),
            "about": entry.get("aboutMe"),
            "location": entry.get("currentLocation"),
            "avatar": photos[0] if photos else entry.get("thumbnailUrl"),
            "accounts": accounts,
            "urls": urls,
        }
    )


async def _gravatar_profile(value: str, timeout: float) -> dict[str, Any] | None:
    response = await _fetch_json(f"https://gravatar.com/{quote(value, safe='')}.json", timeout=timeout)
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise RuntimeError(f"Gravatar HTTP {response.status_code}")
    data = _parse_json(response)
    entries = data.get("entry") if isinstance(data, dict) else None
    if not entries:
        return None
    return _gravatar_data(entries[0])


async def _source_gravatar(handle: str, timeout: float) -> dict[str, Any]:
    site = "gravatar"
    try:
        data = await _gravatar_profile(handle, timeout)
    except RuntimeError as exc:
        return _result(site, "error", reason=str(exc))
    if data is None:
        return _result(site, "not_found")
    record = _profile(
        site,
        data.get("profile_url") or f"https://gravatar.com/{handle}",
        data.get("username") or handle,
        name=data.get("display_name") or data.get("full_name"),
        bio=data.get("about"),
        avatar=data.get("avatar"),
        location=data.get("location"),
        website=next((item.get("url") for item in data.get("urls") or [] if item.get("url")), None),
    )
    extra = _compact({"accounts": data.get("accounts"), "urls": data.get("urls")})
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_huggingface(handle: str, timeout: float) -> dict[str, Any]:
    site = "huggingface"
    response = await _fetch_json(
        f"https://huggingface.co/api/users/{quote(handle, safe='')}/overview",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    orgs = [org.get("name") for org in data.get("orgs") or [] if isinstance(org, dict) and org.get("name")]
    record = _profile(
        site,
        f"https://huggingface.co/{data.get('user') or handle}",
        data.get("user") or handle,
        name=data.get("fullname"),
        bio=data.get("details"),
        avatar=data.get("avatarUrl"),
        followers=data.get("numFollowers"),
        following=data.get("numFollowing"),
        posts=data.get("numModels"),
    )
    extra = _compact(
        {
            "pro": data.get("isPro"),
            "models": data.get("numModels"),
            "datasets": data.get("numDatasets"),
            "spaces": data.get("numSpaces"),
            "likes": data.get("numLikes"),
            "papers": data.get("numPapers"),
            "orgs": orgs[:20],
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_lichess(handle: str, timeout: float) -> dict[str, Any]:
    site = "lichess"
    response = await _fetch_json(
        f"https://lichess.org/api/user/{quote(handle, safe='')}",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    profile = data.get("profile") or {}
    record = _profile(
        site,
        f"https://lichess.org/@/{data.get('username') or handle}",
        data.get("username") or handle,
        name=data.get("username"),
        bio=profile.get("bio"),
        location=profile.get("location"),
        created=_iso_time(data.get("createdAt")),
        followers=data.get("followers"),
        following=data.get("following"),
        posts=(data.get("count") or {}).get("all"),
    )
    extra = _compact(
        {
            "title": data.get("title") or profile.get("title"),
            "patron": data.get("patron"),
            "verified": data.get("verified"),
            "country": profile.get("country"),
            "fide_rating": profile.get("fideRating"),
            "links": profile.get("links"),
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_mastodon(handle: str, timeout: float) -> dict[str, Any]:
    site = "mastodon"
    response = await _fetch_json(
        "https://mastodon.social/api/v1/accounts/lookup",
        timeout=timeout,
        params={"acct": handle},
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    if not isinstance(data, dict):
        return _result(site, "error", reason="invalid JSON")
    fields = []
    for item in data.get("fields") or []:
        if isinstance(item, dict):
            fields.append(
                _compact(
                    {
                        "name": _text(item.get("name")),
                        "value": _text(item.get("value")),
                        "verified": item.get("verified_at") is not None,
                    }
                )
            )
    record = _profile(
        site,
        data.get("url") or f"https://mastodon.social/@{handle}",
        data.get("username") or handle,
        name=data.get("display_name"),
        bio=data.get("note"),
        avatar=data.get("avatar"),
        created=_iso_time(data.get("created_at")),
        followers=data.get("followers_count"),
        following=data.get("following_count"),
        posts=data.get("statuses_count"),
    )
    extra = _compact(
        {
            "instance": "mastodon.social",
            "acct": data.get("acct"),
            "locked": data.get("locked"),
            "bot": data.get("bot"),
            "discoverable": data.get("discoverable"),
            "fields": fields,
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_reddit(handle: str, timeout: float) -> dict[str, Any]:
    site = "reddit"
    response = await _fetch_json(
        f"https://www.reddit.com/user/{quote(handle, safe='')}/about.json",
        timeout=timeout,
    )
    if response.status_code == 404:
        return _result(site, "not_found", http_status=404)
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    account = data.get("data") if isinstance(data, dict) else None
    if not isinstance(account, dict):
        return _result(site, "not_found")
    record = _profile(
        site,
        f"https://www.reddit.com/user/{account.get('name') or handle}",
        account.get("name") or handle,
        bio=account.get("subreddit", {}).get("public_description")
        if isinstance(account.get("subreddit"), dict)
        else None,
        avatar=account.get("icon_img"),
        created=_iso_time(account.get("created_utc")),
        posts=account.get("total_karma"),
    )
    extra = _compact(
        {
            "link_karma": account.get("link_karma"),
            "comment_karma": account.get("comment_karma"),
            "verified": account.get("verified"),
            "is_gold": account.get("is_gold"),
            "is_mod": account.get("is_mod"),
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_stackexchange(handle: str, timeout: float) -> dict[str, Any]:
    site = "stackexchange"
    response = await _fetch_json(
        "https://api.stackexchange.com/2.3/users",
        timeout=timeout,
        params={"inname": handle, "site": "stackoverflow", "pagesize": 20},
    )
    if response.status_code != 200:
        return _failure(site, response)
    data = _parse_json(response)
    items = data.get("items") if isinstance(data, dict) else None
    if not items:
        return _result(site, "not_found")
    match = next(
        (
            item
            for item in items
            if isinstance(item, dict) and str(item.get("display_name", "")).lower() == handle.lower()
        ),
        None,
    )
    if match is None:
        return _result(site, "not_found", reason="no exact display-name match")
    badges = match.get("badge_counts") or {}
    record = _profile(
        site,
        match.get("link") or f"https://stackoverflow.com/users/{match.get('user_id')}",
        handle,
        name=match.get("display_name"),
        bio=match.get("about_me"),
        avatar=match.get("profile_image"),
        location=match.get("location"),
        website=_normalize_url(match.get("website_url")),
        created=_iso_time(match.get("creation_date")),
    )
    extra = _compact(
        {
            "reputation": match.get("reputation"),
            "badges": badges,
            "user_id": match.get("user_id"),
            "account_id": match.get("account_id"),
        }
    )
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


async def _source_telegram(handle: str, timeout: float) -> dict[str, Any]:
    site = "telegram"
    response = await request(
        f"https://t.me/{quote(handle, safe='')}",
        timeout=timeout,
        headers={"Accept": "text/html,application/xhtml+xml", "User-Agent": USER_AGENT},
        follow_redirects=True,
    )
    if response.status_code != 200:
        return _failure(site, response)
    soup = BeautifulSoup(response.text or "", "html.parser")
    title_tag = soup.select_one(".tgme_page_title")
    if title_tag is None:
        return _result(site, "not_found")
    name = title_tag.get_text(" ", strip=True)
    description_tag = soup.select_one(".tgme_page_description")
    extra_tag = soup.select_one(".tgme_page_extra")
    image_tag = soup.select_one("meta[property='og:image']")
    record = _profile(
        site,
        f"https://t.me/{handle}",
        handle,
        name=name,
        bio=description_tag.get_text(" ", strip=True) if description_tag else None,
        avatar=image_tag.get("content") if image_tag else None,
    )
    extra = _compact({"members": extra_tag.get_text(" ", strip=True) if extra_tag else None})
    if extra:
        record["extra"] = extra
    return _result(site, "found", profile=record)


PROFILE_SOURCES: dict[str, Callable[[str, float], Awaitable[dict[str, Any]]]] = {
    "github": _source_github,
    "gitlab": _source_gitlab,
    "codeberg": _source_codeberg,
    "devto": _source_devto,
    "dockerhub": _source_dockerhub,
    "hackernews": _source_hackernews,
    "keybase": _source_keybase,
    "gravatar": _source_gravatar,
    "huggingface": _source_huggingface,
    "lichess": _source_lichess,
    "mastodon": _source_mastodon,
    "reddit": _source_reddit,
    "stackexchange": _source_stackexchange,
    "telegram": _source_telegram,
}


@guarded
async def username_profile(username: str, sites: str = "", timeout: float = 15.0) -> dict:
    """Scrape rich public profile data for one handle across 14 platforms.

    Unlike username_search (which only checks existence), this normalizes names,
    bios, avatars, follower counts, locations, public emails, websites and linked
    accounts from GitHub, GitLab, Codeberg, Dev.to, Docker Hub, Hacker News,
    Keybase, Gravatar, Hugging Face, Lichess, Mastodon, Reddit, Stack Exchange
    and Telegram. `sites` optionally limits sources to comma-separated keys.

    A shared handle is a lead, not proof of identity: different people can use the
    same username. Verify with profile content or a second identifier.
    """
    handle = (username or "").strip().lstrip("@")
    if not HANDLE_RE.fullmatch(handle):
        return {"ok": False, "error": "invalid username (allowed: letters, digits, . _ -)"}
    timeout = max(5.0, min(float(timeout), 40.0))

    selected = PROFILE_SOURCES
    if sites:
        keys = [item.strip().lower() for item in sites.split(",") if item.strip()]
        unknown = [key for key in keys if key not in PROFILE_SOURCES]
        if unknown:
            return {"ok": False, "error": f"unknown sites: {unknown}", "available": sorted(PROFILE_SOURCES)}
        selected = {key: PROFILE_SOURCES[key] for key in keys}

    sem = asyncio.Semaphore(8)

    async def run(site: str, source: Callable[[str, float], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
        async with sem:
            try:
                return await source(handle, timeout)
            except Exception as exc:
                return _result(site, "error", reason=f"{type(exc).__name__}: {exc}")

    results = await asyncio.gather(*(run(site, source) for site, source in selected.items()))
    profiles = [item["profile"] for item in results if item.get("status") == "found" and item.get("profile")]
    not_found = sorted(item["site"] for item in results if item.get("status") == "not_found")
    blocked = [
        _compact(
            {
                "site": item.get("site"),
                "status": item.get("http_status"),
                "reason": item.get("reason"),
            }
        )
        for item in results
        if item.get("status") in ("blocked", "error")
    ]

    linked_accounts: list[dict[str, Any]] = []
    for profile in profiles:
        for account in (profile.get("extra") or {}).get("accounts") or []:
            if not isinstance(account, dict):
                continue
            linked_accounts.append(
                _compact(
                    {
                        "platform": account.get("domain"),
                        "handle": account.get("username"),
                        "url": account.get("url"),
                        "verified": account.get("verified"),
                        "source": profile.get("site"),
                    }
                )
            )

    names = _unique([profile.get("name") for profile in profiles])
    emails = _unique([profile.get("email") for profile in profiles])
    websites = _unique([profile.get("website") for profile in profiles])
    if len(profiles) >= 2 and (emails or websites):
        confidence = "medium"
    elif profiles:
        confidence = "low"
    else:
        confidence = "none"

    return {
        "ok": True,
        "username": handle,
        "checked": len(selected),
        "found_count": len(profiles),
        "profiles": profiles,
        "not_found": not_found,
        "blocked": blocked,
        "identity_signals": {
            "names": names,
            "emails": emails,
            "locations": _unique([profile.get("location") for profile in profiles]),
            "websites": websites,
            "companies": _unique([profile.get("company") for profile in profiles]),
            "avatars": _unique([profile.get("avatar") for profile in profiles]),
            "linked_accounts": linked_accounts,
        },
        "correlation": {
            "profile_count": len(profiles),
            "confidence": confidence,
            "warning": "A shared handle is a lead, not an identity. Confirm with profile content or a second identifier.",
        },
        "dorks": {
            "google": f"https://www.google.com/search?q=%22{handle}%22",
            "github": f"https://github.com/search?q={handle}&type=users",
            "linkedin": f"https://www.google.com/search?q=site%3Alinkedin.com+%22{handle}%22",
        },
        "next_steps": [
            "Review profile bios and links for a second identifier (email, website, real name).",
            "Run identity_lookup for a combined rich profile + 25-platform existence check.",
            "If you find an email, run email_profile for Gravatar and GitHub linkage.",
        ],
        "checked_at": utcnow().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Email profile scrapers
# ---------------------------------------------------------------------------
async def _domain_signals(domain: str) -> dict[str, Any]:
    mx, spf_records, dmarc_records = await asyncio.gather(
        dns_lookup(domain, "MX"),
        _txt(domain, "TXT"),
        _txt(f"_dmarc.{domain}", "TXT"),
    )
    mx_hosts = []
    for item in mx.get("records", {}).get("MX", []) if isinstance(mx, dict) else []:
        if isinstance(item, dict):
            mx_hosts.append(item.get("exchange"))
        elif isinstance(item, str):
            mx_hosts.append(item)
    spf = next((record for record in spf_records if record.lower().startswith("v=spf1")), None)
    dmarc = next((record for record in dmarc_records if record.lower().startswith("v=dmarc1")), None)
    return {
        "mx": mx_hosts,
        "null_mx": mx_hosts == ["."],
        "accepts_email": bool(mx_hosts) and mx_hosts != ["."],
        "spf": spf,
        "dmarc": dmarc,
    }


async def _txt(domain: str, record_type: str = "TXT") -> list[str]:
    result = await dns_lookup(domain, record_type)
    if not result.get("ok"):
        return []
    values = result.get("records", {}).get("TXT", [])
    return [value for value in values if isinstance(value, str)]


@guarded
async def email_intel(email: str) -> dict:
    """Profile an email: syntax, MX/SPF/DMARC, disposable check, Gravatar, breaches.

    Breach data appears only if an HIBP key is set in HIBP_API_KEY or the local key
    store as `hibp`. Gravatar existence is checked with the privacy-preserving 404
    endpoint. For a richer leaked-data exposure report use breach_check.
    """
    address = (email or "").strip().lower()
    if not EMAIL_RE.fullmatch(address):
        return {"ok": False, "error": "invalid email address"}

    local, domain = address.rsplit("@", 1)
    gravatar_hash = hashlib.md5(address.encode()).hexdigest()
    signals = await _domain_signals(domain)
    gravatar = False
    try:
        gravatar_response = await request(f"https://www.gravatar.com/avatar/{gravatar_hash}?d=404&s=1", timeout=15.0)
        gravatar = gravatar_response.status_code == 200
    except Exception:
        gravatar = False

    breaches = None
    hibp_key = api_key("hibp", "haveibeenpwned")
    if hibp_key:
        try:
            breach_response = await request(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{address}?truncateResponse=false",
                headers={"hibp-api-key": hibp_key, "User-Agent": "osint-mcp"},
                timeout=25.0,
            )
            if breach_response.status_code == 200:
                breaches = [
                    {
                        "name": item.get("Name"),
                        "title": item.get("Title"),
                        "date": item.get("BreachDate"),
                        "data_classes": item.get("DataClasses"),
                    }
                    for item in breach_response.json()
                ]
            elif breach_response.status_code == 404:
                breaches = []
        except Exception:
            breaches = None

    return {
        "ok": True,
        "email": address,
        "local_part": local,
        "domain": domain,
        "role_account": local.split("+")[0] in ROLE_PREFIXES,
        "plus_addressing": "+" in local,
        "disposable": domain in DISPOSABLE_DOMAINS,
        **signals,
        "gravatar": gravatar,
        "gravatar_hash": gravatar_hash,
        "breaches": breaches,
        "breach_check": "performed" if hibp_key else "skipped (no HIBP key configured)",
        "dork_google": f"https://www.google.com/search?q=%22{address}%22",
        "dork_github": f"https://github.com/search?q=%22{address}%22&type=code",
        "dork_linkedin": f"https://www.google.com/search?q=site%3Alinkedin.com+%22{address}%22",
    }


async def _github_email_commits(address: str, timeout: float) -> dict[str, Any]:
    response = await _fetch_json(
        "https://api.github.com/search/commits",
        timeout=timeout,
        headers=_github_headers(),
        params={"q": f"author-email:{address}", "per_page": 10},
    )
    if response.status_code in (401, 403, 429):
        return {"status": "blocked", "reason": f"HTTP {response.status_code} (rate limit or token required)"}
    if response.status_code != 200:
        return {"status": "error", "reason": f"HTTP {response.status_code}"}
    data = _parse_json(response)
    if not isinstance(data, dict):
        return {"status": "error", "reason": "invalid JSON"}

    authors: dict[str, dict[str, Any]] = {}
    repositories: dict[str, dict[str, Any]] = {}
    commits: list[dict[str, Any]] = []
    for item in (data.get("items") or [])[:10]:
        if not isinstance(item, dict):
            continue
        author = item.get("author") or {}
        login = author.get("login")
        if login:
            authors[login] = _compact(
                {
                    "login": login,
                    "url": author.get("html_url"),
                    "avatar": author.get("avatar_url"),
                }
            )
        repo = item.get("repository") or {}
        full_name = repo.get("full_name")
        if full_name:
            repositories[full_name] = _compact(
                {
                    "name": full_name,
                    "url": repo.get("html_url"),
                    "private": repo.get("private"),
                }
            )
        commit = item.get("commit") or {}
        commit_author = commit.get("author") or {}
        commits.append(
            _compact(
                {
                    "sha": str(item.get("sha") or "")[:12],
                    "url": item.get("html_url"),
                    "repository": full_name,
                    "author": login,
                    "message": (commit.get("message") or "").split("\n")[0][:200],
                    "date": commit_author.get("date"),
                }
            )
        )
    return {
        "status": "ok",
        "total_count": data.get("total_count"),
        "incomplete_results": data.get("incomplete_results"),
        "authors": list(authors.values()),
        "repositories": list(repositories.values())[:10],
        "recent_commits": commits,
    }


async def _github_email_users(address: str, timeout: float) -> dict[str, Any]:
    response = await _fetch_json(
        "https://api.github.com/search/users",
        timeout=timeout,
        headers=_github_headers(),
        params={"q": f"{address} in:email", "per_page": 10},
    )
    if response.status_code in (401, 403, 422, 429):
        return {"status": "blocked", "reason": f"HTTP {response.status_code} (unsupported or rate limited)"}
    if response.status_code != 200:
        return {"status": "error", "reason": f"HTTP {response.status_code}"}
    data = _parse_json(response)
    if not isinstance(data, dict):
        return {"status": "error", "reason": "invalid JSON"}
    accounts = [
        _compact(
            {
                "login": item.get("login"),
                "url": item.get("html_url"),
                "avatar": item.get("avatar_url"),
                "type": item.get("type"),
            }
        )
        for item in (data.get("items") or [])[:10]
        if isinstance(item, dict)
    ]
    return {"status": "ok", "total_count": data.get("total_count"), "accounts": accounts}


async def _xposed_email(address: str, timeout: float, authorized: bool) -> dict[str, Any]:
    if not authorized:
        return {
            "status": "skipped",
            "reason": "Pass authorized=True to check public breach exposure for this address.",
        }
    response = await _fetch_json(
        f"https://api.xposedornot.com/v1/check-email/{quote(address, safe='@')}",
        timeout=timeout,
    )
    if response.status_code != 200:
        return {"status": "error", "reason": f"HTTP {response.status_code}"}
    data = _parse_json(response)
    if not isinstance(data, dict):
        return {"status": "error", "reason": "invalid JSON"}
    if data.get("Error"):
        return {"status": "clean", "breaches": [], "count": 0}
    flat: list[str] = []
    for group in data.get("breaches") or []:
        if isinstance(group, list):
            flat.extend(str(item) for item in group if item)
        elif group:
            flat.append(str(group))
    names = sorted(set(flat))
    return {"status": "found" if names else "clean", "count": len(names), "breaches": names}


async def _hibp_email(address: str, timeout: float, authorized: bool) -> dict[str, Any]:
    if not authorized:
        return {"status": "skipped", "reason": "Pass authorized=True to check breach metadata."}
    key = api_key("hibp", "haveibeenpwned")
    if not key:
        return {"status": "skipped", "reason": "no HIBP key configured"}
    response = await request(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{address}?truncateResponse=false",
        headers={"hibp-api-key": key, "User-Agent": "osint-mcp"},
        timeout=timeout,
    )
    if response.status_code == 404:
        return {"status": "clean", "breaches": [], "count": 0}
    if response.status_code != 200:
        return {"status": "error", "reason": f"HTTP {response.status_code}"}
    data = _parse_json(response)
    if not isinstance(data, list):
        return {"status": "error", "reason": "invalid JSON"}
    breaches = [
        _compact(
            {
                "name": item.get("Name"),
                "title": item.get("Title"),
                "date": item.get("BreachDate"),
                "data_classes": item.get("DataClasses"),
            }
        )
        for item in data
        if isinstance(item, dict)
    ]
    return {"status": "found" if breaches else "clean", "count": len(breaches), "breaches": breaches}


async def _emailrep(address: str, timeout: float) -> dict[str, Any]:
    key = api_key("emailrep")
    if not key:
        return {"status": "skipped", "reason": "no EmailRep key configured"}
    response = await _fetch_json(
        f"https://emailrep.io/{quote(address, safe='@')}",
        timeout=timeout,
        headers={"Key": key},
    )
    if response.status_code != 200:
        return {"status": "error", "reason": f"HTTP {response.status_code}"}
    data = _parse_json(response)
    if not isinstance(data, dict):
        return {"status": "error", "reason": "invalid JSON"}
    details = data.get("details") or {}
    return {
        "status": "ok",
        "reputation": data.get("reputation"),
        "suspicious": data.get("suspicious"),
        "references": data.get("references"),
        "summary": clip(data.get("summary"), 500),
        "details": {
            key: details.get(key)
            for key in (
                "blacklisted",
                "malicious_activity",
                "credentials_leaked",
                "data_breach",
                "last_seen",
                "domain_exists",
                "new_domain",
                "days_since_domain_creation",
                "spf_strict",
                "dmarc_enforced",
                "profiles",
            )
            if details.get(key) not in (None, "", [], {})
        },
    }


@guarded
async def email_profile(email: str, authorized: bool = False, timeout: float = 20.0) -> dict:
    """Scrape public identity signals for an email: Gravatar, GitHub commits and exposure.

    Builds a richer public profile than email_intel: Gravatar profile data (linked
    accounts and websites), GitHub commit author emails and GitHub account matches,
    mail-domain authentication, and optional breach metadata. Breach checks run
    only with authorized=True; they return breach names/dates, never raw records.
    EmailRep enrichment appears only if an EmailRep key is configured.
    """
    address = (email or "").strip().lower()
    if not EMAIL_RE.fullmatch(address):
        return {"ok": False, "error": "invalid email address"}
    timeout = max(5.0, min(float(timeout), 45.0))

    local, domain = address.rsplit("@", 1)
    gravatar_hash = hashlib.md5(address.encode()).hexdigest()

    async def safe(coro: Awaitable[Any]) -> Any:
        try:
            return await coro
        except Exception as exc:
            return {"status": "error", "reason": f"{type(exc).__name__}: {exc}"}

    signals, gravatar, commits, users, xposed, hibp, emailrep, accounts = await asyncio.gather(
        safe(_domain_signals(domain)),
        safe(_gravatar_profile(gravatar_hash, timeout)),
        safe(_github_email_commits(address, timeout)),
        safe(_github_email_users(address, timeout)),
        safe(_xposed_email(address, timeout, authorized)),
        safe(_hibp_email(address, timeout, authorized)),
        safe(_emailrep(address, timeout)),
        safe(email_accounts_summary(address, timeout=min(timeout, 12.0))),
    )

    if not isinstance(signals, dict) or "mx" not in signals:
        signals = {"mx": [], "null_mx": False, "accepts_email": False, "spf": None, "dmarc": None}

    gravatar_data: dict[str, Any]
    if isinstance(gravatar, dict) and (
        "profile_url" in gravatar or "display_name" in gravatar or "username" in gravatar
    ):
        gravatar_data = {"exists": True, **gravatar}
    elif isinstance(gravatar, dict) and gravatar.get("status") == "error":
        gravatar_data = {"exists": False, "error": gravatar.get("reason")}
    else:
        gravatar_data = {"exists": False}

    github_accounts: list[dict[str, Any]] = []
    seen_logins: set[str] = set()
    if isinstance(commits, dict):
        for author in commits.get("authors") or []:
            login = author.get("login")
            if login and login.lower() not in seen_logins:
                seen_logins.add(login.lower())
                github_accounts.append({**author, "source": "commit-author"})
    if isinstance(users, dict):
        for account in users.get("accounts") or []:
            login = account.get("login")
            if login and login.lower() not in seen_logins:
                seen_logins.add(login.lower())
                github_accounts.append({**account, "source": "email-search"})

    if not authorized:
        breach_exposure = {
            "status": "skipped",
            "reason": "Pass authorized=True to query public breach metadata providers.",
            "providers": ["XposedOrNot", "HIBP (key required)"],
        }
    else:
        breach_names: set[str] = set()
        if isinstance(xposed, dict) and xposed.get("status") == "found":
            breach_names.update(xposed.get("breaches") or [])
        if isinstance(hibp, dict) and hibp.get("status") == "found":
            breach_names.update(
                str(item.get("name"))
                for item in hibp.get("breaches") or []
                if isinstance(item, dict) and item.get("name")
            )
        breach_exposure = {
            "status": "checked",
            "breach_count": len(breach_names),
            "breaches": sorted(breach_names),
            "xposed": xposed,
            "hibp": hibp,
            "note": "Breach metadata only; raw records and credentials are never returned.",
        }

    if not isinstance(accounts, dict) or "checked" not in accounts:
        accounts = {"status": "error", "reason": "account enumeration failed"}

    account_names: list[str] = []
    for account in accounts.get("accounts") or []:
        data = account.get("data") or {}
        for key in ("display_name", "real_name", "name", "nickname"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                account_names.append(value.strip())
        first, last = data.get("firstName"), data.get("lastName")
        if isinstance(first, str) and first.strip():
            account_names.append(
                " ".join(part.strip() for part in (first, last) if isinstance(part, str) and part.strip())
            )

    urls = gravatar_data.get("urls") or []
    names = _unique([gravatar_data.get("display_name"), gravatar_data.get("full_name"), *account_names])
    usernames = _unique(
        [
            gravatar_data.get("username"),
            *[account.get("login") for account in github_accounts if account.get("login")],
        ]
    )
    avatars = _unique(
        [
            gravatar_data.get("avatar"),
            *[account.get("avatar") for account in github_accounts if account.get("avatar")],
        ]
    )
    websites = _unique(item.get("url") for item in urls if isinstance(item, dict))

    return {
        "ok": True,
        "email": address,
        "local_part": local,
        "domain": domain,
        "role_account": local.split("+")[0] in ROLE_PREFIXES,
        "plus_addressing": "+" in local,
        "disposable": domain in DISPOSABLE_DOMAINS,
        **signals,
        "gravatar_hash": gravatar_hash,
        "gravatar": gravatar_data,
        "github": {
            "commits": commits,
            "user_search": users,
            "linked_accounts": github_accounts,
        },
        "breach_exposure": breach_exposure,
        "emailrep": emailrep,
        "accounts": accounts,
        "identity_signals": {
            "names": names,
            "usernames": usernames,
            "avatars": avatars,
            "websites": websites,
        },
        "authorized": bool(authorized),
        "dorks": {
            "google": f"https://www.google.com/search?q=%22{address}%22",
            "github": f"https://github.com/search?q=%22{address}%22&type=code",
            "linkedin": f"https://www.google.com/search?q=site%3Alinkedin.com+%22{address}%22",
        },
        "next_steps": [
            "Open the Gravatar profile and linked accounts to confirm ownership.",
            "Review GitHub commit matches; they can expose a public handle and repositories.",
            "Run breach_check with authorized=True for a policy-gated exposure report.",
        ],
        "checked_at": utcnow().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# One-stop identity lookup
# ---------------------------------------------------------------------------
def _extract_handle(value: str) -> str | None:
    raw = (value or "").strip()
    if not raw:
        return None
    if raw.startswith("@"):
        raw = raw[1:]
    if "://" in raw or raw.startswith("www."):
        target = raw if "://" in raw else f"https://{raw}"
        try:
            parts = urlsplit(target)
        except ValueError:
            return None
        host = (parts.hostname or "").lower().removeprefix("www.")
        segments = [unquote(segment) for segment in parts.path.split("/") if segment]
        if not segments:
            return None
        first = segments[0].lstrip("@")
        if host.endswith("reddit.com") and first in ("user", "u") and len(segments) > 1:
            first = segments[1].lstrip("@")
        if first.lower() in NON_HANDLE_SEGMENTS:
            return None
        return first if HANDLE_RE.fullmatch(first) else None
    return raw if HANDLE_RE.fullmatch(raw) else None


@guarded
async def identity_lookup(identifier: str, authorized: bool = False, timeout: float = 20.0) -> dict:
    """One-stop identity lookup: email or handle, rich profiles plus existence checks.

    Auto-detects an email address or a username/profile URL. Emails run
    email_profile (Gravatar, GitHub linkage, domain auth, optional breach metadata
    with authorized=True). Handles run username_profile in parallel with a
    username_search pass over the status-only sites, then merge both result sets.
    """
    raw = (identifier or "").strip()
    if not raw:
        return {"ok": False, "error": "identifier is required"}

    if EMAIL_RE.fullmatch(raw.lower()):
        profile = await email_profile(raw.lower(), authorized=authorized, timeout=timeout)
        return {"kind": "email", **profile}

    handle = _extract_handle(raw)
    if not handle:
        return {
            "ok": False,
            "error": "could not extract a username; pass an email, handle, or profile URL",
            "identifier": raw,
        }

    # The rich-profile sources already prove existence for their platforms, so the
    # broader existence check only needs the status-only sites. This avoids duplicate
    # requests (and duplicate DNS work) when both scrapers run in parallel.
    status_sites = ",".join(sorted(set(SITES) - set(PROFILE_SOURCES)))
    profile, search = await asyncio.gather(
        username_profile(handle, timeout=timeout),
        username_search(handle, sites=status_sites, timeout=min(float(timeout), 12.0)),
    )
    if not isinstance(profile, dict):
        profile = {"ok": False, "error": "profile scrape failed"}
    if not isinstance(search, dict):
        search = {"ok": False, "error": "existence check failed"}

    rich_profiles = profile.get("profiles") or []
    rich_sites = {item.get("site") for item in rich_profiles if isinstance(item, dict)}
    extra_sites = [
        item for item in search.get("found") or [] if isinstance(item, dict) and item.get("site") not in rich_sites
    ]
    total_found = len(rich_profiles) + len(extra_sites)

    return {
        "kind": "username",
        "identifier": handle,
        **profile,
        "ok": bool(profile.get("ok") or search.get("ok")),
        "found_count": total_found,
        "total_found": total_found,
        "platform_checks": {
            "checked": search.get("checked"),
            "found_count": search.get("found_count"),
            "not_found": search.get("not_found"),
            "blocked": search.get("blocked"),
        },
        "extra_sites": extra_sites,
        "checked_at": utcnow().isoformat(timespec="seconds"),
    }
