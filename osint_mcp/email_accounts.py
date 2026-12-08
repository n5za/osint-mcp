"""Public email-account enumeration across consumer services.

Each adapter performs a read-only registration or login probe against a public
"is this email in use?" endpoint. No adapter creates an account, changes state,
or submits a password that could authenticate. Results are normalized to
``found`` / ``not_found`` / ``blocked`` / ``error`` so that a WAF page or a rate
limit is never reported as "no account".

Several endpoint flows are adapted from the MIT-licensed
`lenovarH/user-scanner <https://github.com/lenovarH/user-scanner>`_ project
(Copyright 2025 Kaif) and from the AllOSINT TFN email-check module.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import secrets
import string
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urljoin

from bs4 import BeautifulSoup

from .common import clip, guarded, request, utcnow

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BLOCKED_STATUSES = frozenset({403, 429, 503})
DEFAULT_TIMEOUT = 15.0
MAX_CONCURRENCY = 20
MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Mobile Safari/537.36"
)


def _json(response: Any) -> Any:
    try:
        return response.json()
    except Exception:
        return None


def _text(response: Any) -> str:
    return (response.text or "").strip()


def _result(
    status: str,
    evidence: str,
    *,
    data: dict[str, Any] | None = None,
    login_methods: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "status": status,
        "evidence": clip(str(evidence), 220),
        "data": data or {},
        "login_methods": login_methods or [],
    }


def _http_error(status_code: int, body: str = "") -> dict[str, Any]:
    if status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {status_code} (WAF or rate limit)")
    return _result("error", f"HTTP {status_code} {clip(body, 120)}".strip())


def _post_json(url: str, payload: Any, headers: dict[str, str], timeout: float) -> Awaitable[Any]:
    return request(
        url,
        method="POST",
        content=json.dumps(payload),
        headers={"Content-Type": "application/json", **headers},
        timeout=timeout,
    )


async def _firebase(email: str, timeout: float, key: str, continue_uri: str) -> dict[str, Any]:
    """Google Identity Toolkit email-registration oracle used by Firebase apps."""
    response = await request(
        "https://identitytoolkit.googleapis.com/v1/accounts:createAuthUri",
        method="POST",
        params={"key": key},
        content=json.dumps({"identifier": email, "continueUri": continue_uri}),
        headers={"Content-Type": "application/json", "Origin": continue_uri.rstrip("/")},
        timeout=timeout,
    )
    data = _json(response)
    if isinstance(data, dict) and "registered" in data:
        methods = data.get("signinMethods") or []
        found = bool(data["registered"])
        return _result(
            "found" if found else "not_found",
            f"registered={found}",
            data={"signin_methods": methods} if found and methods else {},
            login_methods=[str(item) for item in methods] if found else [],
        )
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code}")
    if isinstance(data, dict) and data.get("error"):
        return _result("error", str(data["error"])[:160])
    return _result("error", f"HTTP {response.status_code}")


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------
async def _adobe(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://auth.services.adobe.com/signin/v2/users/accounts",
        {"username": email, "usernameType": "EMAIL"},
        {
            "x-ims-clientid": "BehanceWebSusi1",
            "Origin": "https://auth.services.adobe.com",
            "Referer": "https://www.behance.net/",
        },
        timeout,
    )
    data = _json(response)
    if isinstance(data, list):
        methods = [
            str(method.get("id"))
            for account in data
            if isinstance(account, dict)
            for method in (account.get("authenticationMethods") or [])
            if isinstance(method, dict) and method.get("id")
        ]
        if data:
            profile = data[0].get("accountType") if isinstance(data[0], dict) else None
            return _result(
                "found",
                f"accounts={len(data)}",
                data={"account_type": profile} if profile else {},
                login_methods=methods,
            )
        return _result("not_found", "accounts=0")
    return _http_error(response.status_code, _text(response))


async def _amazon(email: str, timeout: float) -> dict[str, Any]:
    signin_url = (
        "https://www.amazon.com/ap/signin?openid.pape.max_auth_age=0"
        "&openid.return_to=https%3A%2F%2Fwww.amazon.com%2F%3F_encoding%3DUTF8"
        "&openid.identity=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0%2Fidentifier_select"
        "&openid.assoc_handle=usflex&openid.mode=checkid_setup"
        "&openid.claimed_id=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0%2Fidentifier_select"
        "&openid.ns=http%3A%2F%2Fspecs.openid.net%2Fauth%2F2.0"
    )
    page = await request(signin_url, timeout=timeout)
    body = _text(page)
    if page.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {page.status_code}")
    if "captcha" in body.lower() or "robot check" in body.lower():
        return _result("blocked", "CAPTCHA challenge")
    form: dict[str, str] = {}
    action = ""
    for form_tag in BeautifulSoup(body, "html.parser").select("form"):
        candidate = str(form_tag.get("action") or "")
        name = str(form_tag.get("name") or "")
        if name == "signIn" or "/ap/signin" in candidate or "/ax/claim" in candidate:
            action = candidate
            break
    for tag in BeautifulSoup(body, "html.parser").select("form input"):
        if "name" in tag.attrs and "value" in tag.attrs:
            form[str(tag["name"])] = str(tag["value"])
    if not form:
        return _result("error", "sign-in form not found")
    form["email"] = email
    response = await request(
        urljoin("https://www.amazon.com", action or "/ap/signin/"),
        method="POST",
        data=form,
        timeout=timeout,
    )
    text = _text(response)
    if 'id="auth-password-missing-alert"' in text:
        return _result("found", "password prompt after email")
    if "captcha" in text.lower() or "robot check" in text.lower():
        return _result("blocked", "CAPTCHA challenge")
    if (
        "not find an account" in text
        or "cannot find" in text.lower()
        or "auth-error-message-box" in text
        or "no account found" in text.lower()
    ):
        return _result("not_found", "Amazon reports no account")
    if response.status_code in (200, 302):
        return _result("not_found", "email accepted for registration")
    return _http_error(response.status_code, text)


async def _buymeacoffee(email: str, timeout: float) -> dict[str, Any]:
    fingerprint = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    response = await _post_json(
        "https://app.buymeacoffee.com/api/v1/email/login",
        {"email": email, "client_response": "", "captcha_version": "v3"},
        {
            "User-Agent": "BuyMeaCoffee-Android-1.4.90",
            "x-device-fingerprint": fingerprint,
        },
        timeout,
    )
    data = _json(response)
    message = str(data.get("message", "")) if isinstance(data, dict) else ""
    if response.status_code == 200 and isinstance(data, dict) and data.get("otp_login") is True:
        return _result("found", "OTP login available")
    if response.status_code == 422 or "no account with the given" in message.lower():
        return _result("not_found", "no account with this email")
    if isinstance(data, dict):
        errors = data.get("errors") or {}
        if isinstance(errors, dict) and any("no account" in str(item).lower() for item in errors.get("email", [])):
            return _result("not_found", "no account with this email")
    return _http_error(response.status_code, message or _text(response))


async def _chess(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://www.chess.com/rpc/chesscom.authentication.v1.EmailValidationService/Validate",
        {"email": email},
        {
            "connect-protocol-version": "1",
            "Origin": "https://www.chess.com",
            "Referer": "https://www.chess.com/register",
        },
        timeout,
    )
    data = _json(response) or {}
    status = data.get("status") if isinstance(data, dict) else None
    login_type = data.get("loginType") if isinstance(data, dict) else None
    if status == "EMAIL_STATUS_TAKEN":
        methods = ["google"] if login_type == "LOGIN_TYPE_GOOGLE" else ([str(login_type)] if login_type else [])
        return _result("found", "EMAIL_STATUS_TAKEN", login_methods=methods)
    if status == "EMAIL_STATUS_AVAILABLE":
        return _result("not_found", "EMAIL_STATUS_AVAILABLE")
    if status == "EMAIL_STATUS_INVALID":
        return _result("error", "provider rejected the address as invalid")
    return _http_error(response.status_code, str(status))


async def _codecademy(email: str, timeout: float) -> dict[str, Any]:
    page = await request(
        "https://www.codecademy.com/register",
        headers={"Accept": "application/json", "Referer": "https://www.codecademy.com/register"},
        timeout=timeout,
    )
    match = re.search(r'name="csrf-token" content="([^"]+)"', _text(page))
    if not match:
        return _result("blocked", "CSRF token not found")
    response = await _post_json(
        "https://www.codecademy.com/register/validate",
        {"user": {"email": email}},
        {
            "X-CSRF-Token": match.group(1),
            "Origin": "https://www.codecademy.com",
            "Referer": "https://www.codecademy.com/register",
            "Accept": "application/json",
        },
        timeout,
    )
    text = _text(response)
    if response.status_code == 400 and "has already been taken" in text:
        return _result("found", "email already taken")
    if response.status_code == 200:
        return _result("not_found", "email available")
    return _http_error(response.status_code, text)


async def _coursera(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://www.coursera.org/api/userAccounts.v1",
        method="POST",
        params={"action": "getLoginMethods", "email": email},
        content="{}",
        headers={
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "X-Coursera-Application": "front-page",
            "Origin": "https://www.coursera.org",
        },
        timeout=timeout,
    )
    data = _json(response)
    if not isinstance(data, dict):
        return _http_error(response.status_code, _text(response))
    elements = data.get("elements")
    if isinstance(elements, list) and elements and isinstance(elements[0], dict):
        methods = elements[0].get("loginMethods")
    else:
        methods = data.get("loginMethods")
    if methods:
        return _result(
            "found",
            f"loginMethods={methods}",
            login_methods=[str(item) for item in methods],
        )
    if methods == []:
        return _result("not_found", "no login methods")
    return _result("error", f"unexpected response: {clip(str(data), 140)}")


async def _crazygames(email: str, timeout: float) -> dict[str, Any]:
    return await _firebase(
        email,
        timeout,
        "AIzaSyAkBGn9sKEUBSMQ9CTFyHHxXas0tdcpts8",
        "https://www.crazygames.com/",
    )


async def _freelancer(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://www.freelancer.com/api/users/0.1/users/check",
        {"user": {"email": email}},
        {"Origin": "https://www.freelancer.com"},
        timeout,
    )
    text = _text(response)
    if response.status_code == 409 or "email_taken" in text:
        return _result("found", "email_taken")
    if response.status_code == 200 and "success" in text.lower():
        return _result("not_found", "email available")
    return _http_error(response.status_code, text)


async def _hackthebox(email: str, timeout: float) -> dict[str, Any]:
    page = await request(
        "https://account.hackthebox.com/register",
        headers={"Accept": "text/html"},
        timeout=timeout,
    )
    token = page.cookies.get("XSRF-TOKEN")
    if not token:
        return _result("blocked", "XSRF-TOKEN cookie missing")
    response = await _post_json(
        "https://account.hackthebox.com/api/v1/user/email/verify",
        {"email": email},
        {
            "x-xsrf-token": unquote(token),
            "Origin": "https://account.hackthebox.com",
            "Referer": "https://account.hackthebox.com/register",
            "Accept": "application/json",
        },
        timeout,
    )
    text = _text(response)
    if response.status_code == 422 and "cannot use this email" in text:
        return _result("found", "email cannot be used")
    if response.status_code in (200, 204):
        return _result("not_found", f"HTTP {response.status_code}")
    return _http_error(response.status_code, text)


async def _huggingface(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://huggingface.co/api/check-user-email",
        {"email": email},
        {},
        timeout,
    )
    text = _text(response).lower()
    if "already exists" in text:
        return _result("found", "user with this email already exists")
    if "available" in text:
        return _result("not_found", "email available")
    return _http_error(response.status_code, _text(response))


async def _myfitnesspal(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://www.myfitnesspal.com/api/idm/user-exists",
        params={"email": email},
        headers={
            "Accept": "application/json",
            "Referer": "https://www.myfitnesspal.com/account/create",
        },
        timeout=timeout,
    )
    data = _json(response)
    if isinstance(data, dict) and "emailExists" in data:
        return _result("found" if data["emailExists"] else "not_found", f"emailExists={data['emailExists']}")
    return _http_error(response.status_code, _text(response))


async def _microsoft(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        f"https://outlook.office365.com/autodiscover/autodiscover.json/v1.0/{quote(email, safe='@')}"
        "?Protocol=Autodiscoverv1",
        headers={
            "User-Agent": "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.12026; Pro)",
            "Accept": "application/json",
        },
        timeout=timeout,
        follow_redirects=False,
    )
    if response.status_code in (301, 302, 307, 308):
        # The address is not bound to Microsoft; autodiscover points at the
        # domain's own mail provider (for example autodiscover.gmail.com).
        return _result("not_found", "not a Microsoft-hosted mailbox")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    if response.status_code != 200:
        return _http_error(response.status_code)

    # A 200 only proves the domain is Microsoft-hosted. Microsoft deliberately
    # hides per-mailbox existence for its own consumer and tenant domains, so
    # confirm with the login credential-type probe before calling it a match.
    probe = await _post_json(
        "https://login.microsoftonline.com/common/GetCredentialType?mkt=en-US",
        {
            "username": email,
            "isOtherIdpSupported": True,
            "checkPhones": False,
            "isRemoteNGCSupported": True,
            "isCookieBannerShown": False,
            "isFidoSupported": True,
            "originalRequest": "",
            "country": "US",
            "forceotclogin": False,
            "isExternalFederationDisallowed": False,
            "isRemoteConnectSupported": False,
            "federationFlags": 0,
            "isSignup": False,
            "isAccessPassSupported": True,
        },
        {
            "Accept": "application/json",
            "Origin": "https://login.microsoftonline.com",
            "Referer": "https://login.microsoftonline.com/",
        },
        timeout,
    )
    if probe.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {probe.status_code} (WAF or rate limit)")
    data = _json(probe)
    exists = data.get("IfExistsResult") if isinstance(data, dict) else None
    if exists in (0, 5, 6):
        return _result("found", f"IfExistsResult={exists}")
    if exists == 1:
        return _result(
            "blocked",
            "Microsoft-hosted domain does not disclose mailbox existence",
        )
    return _http_error(probe.status_code, _text(probe))


async def _pinterest(email: str, timeout: float) -> dict[str, Any]:
    data = json.dumps(
        {"options": {"url": "/v3/register/exists/", "data": {"email": email}}, "context": {}},
        separators=(",", ":"),
    )
    response = await request(
        "https://www.pinterest.com/resource/ApiResource/get/",
        params={"source_url": "/signup/step1/", "data": data, "_": str(int(time.time() * 1000))},
        headers={
            "Accept": "application/json",
            "x-pinterest-pws-handler": "www/signup/[step].js",
            "x-app-version": "2503cde",
            "x-requested-with": "XMLHttpRequest",
            "x-pinterest-source-url": "/signup/step1/",
            "x-pinterest-appstate": "active",
            "Origin": "https://www.pinterest.com",
            "Referer": "https://www.pinterest.com/",
        },
        timeout=timeout,
    )
    payload = _json(response) or {}
    exists = (payload.get("resource_response") or {}).get("data") if isinstance(payload, dict) else None
    if isinstance(exists, bool):
        return _result("found" if exists else "not_found", f"exists={exists}")
    return _http_error(response.status_code, str(payload))


async def _replit(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://replit.com/data/user/exists",
        {"email": email},
        {
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://replit.com",
            "Referer": "https://replit.com/",
        },
        timeout,
    )
    data = _json(response)
    if isinstance(data, dict) and isinstance(data.get("exists"), bool):
        return _result("found" if data["exists"] else "not_found", f"exists={data['exists']}")
    return _http_error(response.status_code, _text(response))


async def _spotify(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://spclient.wg.spotify.com/signup/public/v1/account",
        params={"validate": "1", "email": email},
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    data = _json(response) or {}
    status = data.get("status") if isinstance(data, dict) else None
    if status == 20:
        fields = {
            key: data[key]
            for key in ("display_name", "country", "is_country_launched")
            if data.get(key) not in (None, "")
        }
        return _result("found", "account registered", data=fields)
    if status == 1:
        return _result("not_found", "email available")
    return _http_error(response.status_code, f"status={status}")


async def _wix(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://users.wix.com/wix-users/v1/userAccountsByEmail",
        {"email": email},
        {
            "x-wix-client-artifact-id": "login-react-app",
            "Origin": "https://users.wix.com",
            "Referer": "https://users.wix.com/signin/signup",
        },
        timeout,
    )
    if response.status_code == 404:
        return _result("not_found", "no account")
    if response.status_code != 200:
        return _http_error(response.status_code, _text(response))
    data = _json(response) or {}
    accounts = data.get("accountsData") or []
    if accounts:
        first = accounts[0] if isinstance(accounts[0], dict) else {}
        fields = {
            key: first[key]
            for key in ("email", "firstName", "lastName", "nickname", "creationDate", "siteOwnerId")
            if first.get(key) not in (None, "")
        }
        providers = first.get("providers") or first.get("loginMethods")
        return _result(
            "found",
            f"accounts={len(accounts)}",
            data=fields,
            login_methods=[str(item) for item in providers] if isinstance(providers, list) else [],
        )
    return _result("error", "HTTP 200 with no accountsData")


async def _wondershare(email: str, timeout: float) -> dict[str, Any]:
    csrf = await request(
        "https://accounts.wondershare.com/api/v3/csrf-token",
        headers={"Accept": "application/json", "x-lang": "en-us"},
        timeout=timeout,
    )
    token = csrf.cookies.get("req_identity")
    if not token:
        return _result("blocked", "req_identity cookie missing")
    response = await request(
        "https://accounts.wondershare.com/api/v3/account/inspect",
        method="PUT",
        content=json.dumps({"email": email}),
        headers={
            "Content-Type": "application/json",
            "x-csrf-token": token,
            "x-lang": "en-us",
            "Origin": "https://accounts.wondershare.com",
            "Referer": "https://accounts.wondershare.com/m/register",
        },
        timeout=timeout,
    )
    data = _json(response) or {}
    status = (data.get("data") or {}).get("exist") if isinstance(data, dict) else None
    if status == 1:
        return _result("found", "exist=1")
    if status == 2:
        return _result("not_found", "exist=2")
    return _http_error(response.status_code, str(data))


async def _x(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://x.com/users/email_available",
        params={"email": email},
        headers={
            "Referer": "https://x.com/",
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json",
        },
        timeout=timeout,
    )
    data = _json(response)
    if isinstance(data, dict) and "taken" in data:
        return _result("found" if data["taken"] else "not_found", f"taken={data['taken']}")
    return _http_error(response.status_code, _text(response))


async def _deezer(email: str, timeout: float) -> dict[str, Any]:
    page = await request(
        "https://www.deezer.com/ajax/gw-light.php",
        params={"method": "deezer.getUserData", "input": "3", "api_version": "1.0", "api_token": ""},
        headers={"Accept": "application/json"},
        timeout=timeout,
    )
    data = _json(page)
    token = None
    if isinstance(data, dict):
        results = data.get("results")
        if isinstance(results, dict):
            token = results.get("checkForm")
    if not token:
        return _result("blocked", "Deezer API token missing")
    response = await request(
        "https://www.deezer.com/ajax/gw-light.php",
        method="POST",
        params={
            "method": "user_checkRegisterConstraints",
            "input": "3",
            "api_version": "1.0",
            "api_token": token,
        },
        content=json.dumps({"APP_NAME": "Deezer", "EMAIL": email}),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://www.deezer.com",
            "Referer": "https://www.deezer.com/",
        },
        timeout=timeout,
    )
    text = _text(response)
    if "email_already_used" in text:
        return _result("found", "email_already_used")
    if response.status_code == 200:
        return _result("not_found", "no email constraint error")
    return _http_error(response.status_code, text)


async def _envato(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://account.envato.com/api/public/validate_email",
        {"language_code": "en", "email": email},
        {
            "Accept": "application/json",
            "x-client-version": "3.6.0",
            "Origin": "https://elements.envato.com",
            "Referer": "https://elements.envato.com/",
        },
        timeout,
    )
    text = _text(response).lower()
    if response.status_code == 204:
        return _result("not_found", "HTTP 204")
    if "already in use" in text:
        return _result("found", "email already in use")
    if "is invalid" in text:
        return _result("error", "provider rejected the address as invalid")
    return _http_error(response.status_code, _text(response))


async def _espn(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://registerdisney.go.com/jgc/v8/client/ESPN-ONESITE.WEB-PROD/guest-flow",
        method="POST",
        params={"langPref": "en", "feature": "no-password-reuse"},
        content=json.dumps({"email": email}),
        headers={
            "Content-Type": "application/json",
            "Origin": "https://cdn.registerdisney.go.com",
            "Referer": "https://cdn.registerdisney.go.com/",
        },
        timeout=timeout,
    )
    body = _text(response)
    if "LOGIN_FLOW" in body or "RECOVERY_FLOW" in body:
        return _result("found", "login or recovery flow")
    if "REGISTRATION_FLOW" in body:
        return _result("not_found", "registration flow")
    if "ACTIONABLE_INPUT" in body or "INVALID_VALUE" in body:
        return _result("error", "provider rejected the address as invalid")
    return _http_error(response.status_code, body)


async def _tumblr(email: str, timeout: float) -> dict[str, Any]:
    page = await request(
        "https://www.tumblr.com/",
        headers={"Accept": "text/html"},
        timeout=timeout,
    )
    match = re.search(r'"API_TOKEN":"([^"]+)"', _text(page))
    if not match:
        return _result("blocked", "Tumblr API token not found")
    response = await _post_json(
        "https://www.tumblr.com/api/v2/register/account/validate",
        {"email": email, "password": "x", "tumblelog": "zxtester01abc"},
        {
            "Authorization": f"Bearer {match.group(1)}",
            "Origin": "https://www.tumblr.com",
            "Referer": "https://www.tumblr.com/",
        },
        timeout,
    )
    text = _text(response).lower()
    compact = text.replace(" ", "")
    if "user already exists" in text or '"code":2' in compact:
        return _result("found", "user already exists")
    if response.status_code in (200, 400):
        return _result("not_found", "no user-already-exists signal")
    return _http_error(response.status_code, text)


async def _vedantu(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://user.vedantu.com/user/preLoginVerification",
        {
            "email": email,
            "phoneCode": None,
            "phoneNumber": None,
            "version": 2,
            "ver": 1.033,
            "token": "",
            "sType": "",
            "sValue": "",
            "event": "NEW_FLOW",
        },
        {"Origin": "https://www.vedantu.com", "Referer": "https://www.vedantu.com/"},
        timeout,
    )
    data = _json(response)
    exists = None
    if isinstance(data, dict):
        exists = data.get("emailExists")
        if exists is None and isinstance(data.get("data"), dict):
            exists = data["data"].get("emailExists")
    if isinstance(exists, bool):
        return _result("found" if exists else "not_found", f"emailExists={exists}")
    return _http_error(response.status_code, _text(response))


async def _anydo(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://sm-prod2.any.do/check_email",
        {"email": email},
        {"Origin": "https://desktop.any.do", "Referer": "https://desktop.any.do/"},
        timeout,
    )
    data = _json(response)
    exists = data.get("user_exists") if isinstance(data, dict) else None
    if isinstance(exists, bool):
        return _result("found" if exists else "not_found", f"user_exists={exists}")
    return _http_error(response.status_code, _text(response))


async def _hackerrank(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://www.hackerrank.com/auth/valid_email",
        {"email": email},
        {
            "Accept": "application/json",
            "User-Agent": MOBILE_UA,
            "Origin": "https://www.hackerrank.com",
            "Referer": "https://www.hackerrank.com/",
            "sec-ch-ua-platform": '"Android"',
            "sec-ch-ua-mobile": "?1",
        },
        timeout,
    )
    data = _json(response)
    if isinstance(data, dict):
        status = data.get("status")
        code = str(data.get("internal_status_code") or "")
        errors = str(data.get("errors") or "").lower()
        if status is False or code == "already_registered" or "already registered" in errors:
            return _result("found", f"status={status} internal_status_code={code or 'none'}")
        if status is True:
            return _result("not_found", "status=True")
        return _result("error", f"unexpected payload: {clip(str(data), 120)}")
    return _http_error(response.status_code, _text(response))


async def _mewe(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://mewe.com/api/v2/auth/check/user/email",
        {"email": email},
        {
            "Accept": "application/json",
            "User-Agent": MOBILE_UA,
            "Origin": "https://mewe.com",
            "Referer": "https://mewe.com/register",
        },
        timeout,
    )
    data = _json(response)
    exists = data.get("exists") if isinstance(data, dict) else None
    if isinstance(exists, bool):
        return _result("found" if exists else "not_found", f"exists={exists}")
    return _http_error(response.status_code, _text(response))


async def _mixcloud(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://app.mixcloud.com/authentication/email-register/",
        method="POST",
        data={"email": email, "username": "osint_probe_user", "password": "", "ch": "y"},
        headers={
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "x-mixcloud-platform": "www",
            "Origin": "https://www.mixcloud.com",
            "Referer": "https://www.mixcloud.com/",
        },
        timeout=timeout,
    )
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    if response.status_code != 200:
        return _http_error(response.status_code, _text(response))
    data = _json(response)
    errors = ((data.get("data") or {}).get("$errors") or {}) if isinstance(data, dict) else {}
    email_errors = errors.get("email") or []
    if any("already in use" in str(item) for item in email_errors):
        return _result("found", "email already in use")
    return _result("not_found", "no email conflict")


async def _nba(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://identity.nba.com/api/v1/profile/registrationStatus",
        {"email": email},
        {
            "Accept": "application/json",
            "User-Agent": MOBILE_UA,
            "x-client-platform": "web",
            "Origin": "https://www.nba.com",
            "Referer": "https://www.nba.com/",
        },
        timeout,
    )
    data = _json(response)
    if (
        response.status_code == 200
        and isinstance(data, dict)
        and data.get("status") == "success"
        and (data.get("data") or {}).get("isFull") is True
    ):
        return _result("found", "registration profile isFull=true")
    if response.status_code == 400 and isinstance(data, dict):
        codes = data.get("errorCodes") or []
        message = str((data.get("data") or {}).get("message") or "")
        if "INVALID_PROFILE_STATUS" in codes or "Profile not found" in message:
            return _result("not_found", "profile not found")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _result("error", f"HTTP {response.status_code} {clip(str(data), 120)}")


async def _plurk(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://www.plurk.com/Users/isEmailFound",
        method="POST",
        data={"email": email},
        headers={
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://www.plurk.com",
            "Referer": "https://www.plurk.com/",
        },
        timeout=timeout,
    )
    text = _text(response)
    if text == "True":
        return _result("found", "isEmailFound=True")
    if text == "False":
        return _result("not_found", "isEmailFound=False")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, text)


async def _wordpress(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        f"https://public-api.wordpress.com/rest/v1.1/users/{quote(email, safe='@')}/auth-options",
        params={"http_envelope": "1"},
        headers={
            "Accept": "application/json",
            "Referer": "https://public-api.wordpress.com/wp-admin/rest-proxy/?v=2.0",
        },
        timeout=timeout,
    )
    data = _json(response)
    if isinstance(data, dict):
        code = data.get("code")
        body = data.get("body") or {}
        if code == 200:
            verified = body.get("email_verified")
            return _result(
                "found",
                f"email_verified={str(verified).lower() if isinstance(verified, bool) else 'unknown'}",
                data={"email_verified": verified} if isinstance(verified, bool) else {},
            )
        if code == 404 and body.get("error") == "unknown_user":
            return _result("not_found", "unknown_user")
        return _result("error", f"unexpected payload: {clip(str(data), 120)}")
    return _http_error(response.status_code, _text(response))


async def _devrant(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://devrant.com/api/users",
        method="POST",
        data={
            "app": "3",
            "type": "1",
            "email": email,
            "username": f"probe{secrets.token_hex(4)}",
            "password": "",
            "guid": "",
            "plat": "3",
            "sid": "",
            "seid": "",
        },
        headers={
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://devrant.com",
            "Referer": "https://devrant.com/feed/top/month?login=1",
        },
        timeout=timeout,
    )
    body = _text(response).lower()
    if "already registered" in body:
        return _result("found", "email already registered")
    if "password must be at least" in body:
        return _result("not_found", "email accepted, blank password rejected")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


async def _hackerearth(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://www.hackerearth.com/api/v1/sparta/auth/signup/",
        method="POST",
        params={"sxhr": "true", "next": "/community/dashboard/"},
        content=json.dumps(
            {
                "first_name": "Kira",
                "last_name": "Flux",
                "email": email,
                "password": "",
                "policy_accepted": True,
                "next": "/community/dashboard/",
            }
        ),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": MOBILE_UA,
            "Origin": "https://www.hackerearth.com",
            "Referer": "https://www.hackerearth.com",
        },
        timeout=timeout,
    )
    data = _json(response)
    if isinstance(data, dict):
        errors = data.get("errors") or {}
        email_error = str(errors.get("email") or "").lower()
        if "already registered" in email_error:
            return _result("found", "email already registered")
        if "password" in errors and not email_error:
            return _result("not_found", "email accepted, blank password rejected")
        return _result("error", f"unexpected payload: {clip(str(data), 120)}")
    return _http_error(response.status_code, _text(response))


async def _hubspot(email: str, timeout: float) -> dict[str, Any]:
    response = await _post_json(
        "https://api.hubspot.com/login-api/v1/login",
        {"email": email, "password": "", "rememberLogin": False},
        {"Origin": "https://app.hubspot.com", "Referer": "https://app.hubspot.com/"},
        timeout,
    )
    data = _json(response)
    status = data.get("status") if isinstance(data, dict) else None
    if status in ("PASSWORD_DEPRECATED", "IDLE_USER", "INVALID_PASSWORD"):
        return _result("found", f"status={status}")
    if status == "INVALID_USER":
        return _result("not_found", "status=INVALID_USER")
    if status == "LOGIN_IP_RATE_EXCEEDED" or response.status_code == 483:
        return _result("blocked", "HubSpot login rate limit")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


async def _justwatch(email: str, timeout: float) -> dict[str, Any]:
    return await _firebase(
        email,
        timeout,
        "AIzaSyDv6JIzdDvbTBS-JWdR4Kl22UvgWGAyuo8",
        "https://www.justwatch.com/",
    )


async def _mailru(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://account.mail.ru/api/v1/user/exists",
        method="POST",
        data={"email": email},
        timeout=timeout,
    )
    data = _json(response)
    body = data.get("body") if isinstance(data, dict) else None
    if isinstance(body, dict):
        exists = body.get("exists")
        if exists is True:
            return _result("found", "exists=True")
        if exists is False:
            return _result("not_found", "exists=False")
        email_field = body.get("email")
        if isinstance(email_field, dict) and email_field.get("error") == "invalid":
            return _result("not_found", "domain cannot be a Mail.ru login")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


async def _nextdoor(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://auth.nextdoor.com/v2/token",
        method="POST",
        data={
            "scope": "openid",
            "client_id": "NEXTDOOR-WEB",
            "login_type": "basic",
            "grant_type": "password",
            "username": email,
            "password": "not-a-real-password-9f3c",
        },
        headers={
            "Accept": "application/json",
            "Origin": "https://nextdoor.com",
            "Referer": "https://nextdoor.com/",
            "User-Agent": MOBILE_UA,
        },
        timeout=timeout,
    )
    data = _json(response)
    error = data.get("error") if isinstance(data, dict) else None
    if error == "invalid_grant":
        return _result("found", "invalid_grant (account exists)")
    if error == "not_found":
        return _result("not_found", "error=not_found")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


async def _nytimes(email: str, timeout: float) -> dict[str, Any]:
    login_url = (
        "https://myaccount.nytimes.com/auth/enter-email"
        "?response_type=cookie&client_id=vi"
        "&redirect_uri=https%3A%2F%2Fwww.nytimes.com"
    )
    page = await request(
        login_url,
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "User-Agent": MOBILE_UA,
        },
        timeout=timeout,
    )
    if page.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {page.status_code} (WAF or rate limit)")
    match = re.search(
        r'authToken(?:&quot;|"|\\")\s*:\s*(?:&quot;|"|\\")([^&"\\]+)',
        _text(page),
    )
    if not match:
        return _result("blocked", "NYT auth token not found (bot challenge)")
    auth_token = html.unescape(match.group(1))
    response = await _post_json(
        "https://myaccount.nytimes.com/svc/lire_ui/authorize-email/check",
        {
            "email": email,
            "abraTests": "{}",
            "auth_token": auth_token,
            "form_view": "enterEmail",
            "environment": "production",
        },
        {
            "Accept": "application/json",
            "req-details": "[[it:lui]]",
            "Origin": "https://myaccount.nytimes.com",
            "Referer": login_url,
            "User-Agent": MOBILE_UA,
        },
        timeout,
    )
    data = _json(response)
    action = None
    if isinstance(data, dict):
        action = (data.get("data") or {}).get("further_action")
    if action == "show-login":
        return _result("found", "further_action=show-login")
    if action == "show-register":
        return _result("not_found", "further_action=show-register")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


async def _stackoverflow(email: str, timeout: float) -> dict[str, Any]:
    response = await request(
        "https://stackoverflow.com/users/login",
        method="POST",
        data={
            "ssrc": "login",
            "email": email,
            "password": "not-a-real-password-9f3c",
            "oauth_version": "",
            "oauth_server": "",
        },
        headers={
            "Origin": "https://stackoverflow.com",
            "Referer": "https://stackoverflow.com/users/login",
        },
        timeout=timeout,
    )
    body = _text(response)
    if "No user found with matching email" in body:
        return _result("not_found", "no user found with matching email")
    if "The email or password is incorrect" in body:
        return _result("found", "email or password incorrect (account exists)")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    if "<html" in body.lower():
        return _result("blocked", "login form challenge returned")
    return _http_error(response.status_code, body)


async def _zoho(email: str, timeout: float) -> dict[str, Any]:
    page = await request(
        "https://accounts.zoho.com/signin",
        headers={"Accept": "*/*"},
        timeout=timeout,
    )
    csrf = page.cookies.get("iamcsr")
    if not csrf:
        return _result("blocked", "Zoho CSRF cookie not found")
    response = await request(
        f"https://accounts.zoho.com/signin/v2/lookup/{quote(email, safe='@')}",
        method="POST",
        data={
            "mode": "primary",
            "servicename": "ZohoCRM",
            "serviceurl": "https://crm.zoho.com/crm/ShowHomePage.do",
            "service_language": "en",
        },
        headers={
            "Accept": "*/*",
            "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
            "Origin": "https://accounts.zoho.com",
            "Referer": "https://accounts.zoho.com/",
            "X-ZCSRF-TOKEN": f"iamcsrcoo={csrf}",
        },
        timeout=timeout,
    )
    data = _json(response)
    status = data.get("status_code") if isinstance(data, dict) else None
    message = str(data.get("message") or "") if isinstance(data, dict) else ""
    if status == 201 or message == "User exists" or "User exists in another DC" in message:
        return _result("found", f"status_code={status} message={message}")
    if "not active" in message.lower():
        return _result("found", f"status_code={status} message={message}")
    if status == 400 or "does not exist" in message.lower():
        return _result("not_found", f"status_code={status} message={message}")
    if response.status_code in BLOCKED_STATUSES:
        return _result("blocked", f"HTTP {response.status_code} (WAF or rate limit)")
    return _http_error(response.status_code, _text(response))


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Source:
    name: str
    domain: str
    category: str
    homepage: str
    check: Callable[[str, float], Awaitable[dict[str, Any]]]


SOURCES: dict[str, Source] = {
    source.name: source
    for source in (
        Source("adobe", "adobe.com", "creative", "https://account.adobe.com/", _adobe),
        Source("amazon", "amazon.com", "shopping", "https://www.amazon.com/", _amazon),
        Source("anydo", "any.do", "productivity", "https://any.do/", _anydo),
        Source("buymeacoffee", "buymeacoffee.com", "creator", "https://www.buymeacoffee.com/", _buymeacoffee),
        Source("chess", "chess.com", "gaming", "https://www.chess.com/", _chess),
        Source("codecademy", "codecademy.com", "learning", "https://www.codecademy.com/", _codecademy),
        Source("coursera", "coursera.org", "learning", "https://www.coursera.org/", _coursera),
        Source("crazygames", "crazygames.com", "gaming", "https://www.crazygames.com/", _crazygames),
        Source("deezer", "deezer.com", "music", "https://www.deezer.com/", _deezer),
        Source("devrant", "devrant.com", "dev", "https://devrant.com/", _devrant),
        Source("envato", "envato.com", "creative", "https://elements.envato.com/", _envato),
        Source("espn", "espn.com", "streaming", "https://www.espn.com/", _espn),
        Source("freelancer", "freelancer.com", "work", "https://www.freelancer.com/", _freelancer),
        Source("hackerearth", "hackerearth.com", "dev", "https://www.hackerearth.com/", _hackerearth),
        Source("hackerrank", "hackerrank.com", "dev", "https://www.hackerrank.com/", _hackerrank),
        Source("hackthebox", "hackthebox.com", "security", "https://app.hackthebox.com/", _hackthebox),
        Source("hubspot", "hubspot.com", "work", "https://app.hubspot.com/", _hubspot),
        Source("huggingface", "huggingface.co", "ai", "https://huggingface.co/", _huggingface),
        Source("justwatch", "justwatch.com", "streaming", "https://www.justwatch.com/", _justwatch),
        Source("mailru", "mail.ru", "email", "https://mail.ru/", _mailru),
        Source("mewe", "mewe.com", "social", "https://mewe.com/", _mewe),
        Source("microsoft", "microsoft.com", "productivity", "https://account.microsoft.com/", _microsoft),
        Source("mixcloud", "mixcloud.com", "music", "https://www.mixcloud.com/", _mixcloud),
        Source("myfitnesspal", "myfitnesspal.com", "fitness", "https://www.myfitnesspal.com/", _myfitnesspal),
        Source("nba", "nba.com", "sports", "https://www.nba.com/", _nba),
        Source("nextdoor", "nextdoor.com", "social", "https://nextdoor.com/", _nextdoor),
        Source("nytimes", "nytimes.com", "news", "https://www.nytimes.com/", _nytimes),
        Source("pinterest", "pinterest.com", "social", "https://www.pinterest.com/", _pinterest),
        Source("plurk", "plurk.com", "social", "https://www.plurk.com/", _plurk),
        Source("replit", "replit.com", "dev", "https://replit.com/", _replit),
        Source("spotify", "spotify.com", "music", "https://open.spotify.com/", _spotify),
        Source("stackoverflow", "stackoverflow.com", "dev", "https://stackoverflow.com/", _stackoverflow),
        Source("tumblr", "tumblr.com", "social", "https://www.tumblr.com/", _tumblr),
        Source("vedantu", "vedantu.com", "learning", "https://www.vedantu.com/", _vedantu),
        Source("wix", "wix.com", "productivity", "https://users.wix.com/", _wix),
        Source("wondershare", "wondershare.com", "software", "https://accounts.wondershare.com/", _wondershare),
        Source("wordpress", "wordpress.com", "creator", "https://wordpress.com/", _wordpress),
        Source("x", "x.com", "social", "https://x.com/", _x),
        Source("zoho", "zoho.com", "work", "https://accounts.zoho.com/", _zoho),
    )
}

SOURCE_PROFILES = {
    "adobe": "https://account.adobe.com/",
    "amazon": "https://www.amazon.com/",
    "anydo": "https://any.do/",
    "buymeacoffee": "https://www.buymeacoffee.com/",
    "chess": "https://www.chess.com/home",
    "codecademy": "https://www.codecademy.com/",
    "coursera": "https://www.coursera.org/",
    "crazygames": "https://www.crazygames.com/",
    "deezer": "https://www.deezer.com/",
    "devrant": "https://devrant.com/",
    "envato": "https://elements.envato.com/",
    "espn": "https://www.espn.com/",
    "freelancer": "https://www.freelancer.com/",
    "hackerearth": "https://www.hackerearth.com/",
    "hackerrank": "https://www.hackerrank.com/",
    "hackthebox": "https://app.hackthebox.com/",
    "hubspot": "https://app.hubspot.com/",
    "huggingface": "https://huggingface.co/",
    "justwatch": "https://www.justwatch.com/",
    "mailru": "https://mail.ru/",
    "mewe": "https://mewe.com/",
    "microsoft": "https://account.microsoft.com/",
    "mixcloud": "https://www.mixcloud.com/",
    "myfitnesspal": "https://www.myfitnesspal.com/",
    "nba": "https://www.nba.com/",
    "nextdoor": "https://nextdoor.com/",
    "nytimes": "https://www.nytimes.com/",
    "pinterest": "https://www.pinterest.com/",
    "plurk": "https://www.plurk.com/",
    "replit": "https://replit.com/",
    "spotify": "https://open.spotify.com/",
    "stackoverflow": "https://stackoverflow.com/",
    "tumblr": "https://www.tumblr.com/",
    "vedantu": "https://www.vedantu.com/",
    "wix": "https://users.wix.com/",
    "wondershare": "https://accounts.wondershare.com/",
    "wordpress": "https://wordpress.com/",
    "x": "https://x.com/",
    "zoho": "https://accounts.zoho.com/",
}

CATEGORIES = {
    "ai": "AI & ML",
    "creative": "Creative",
    "creator": "Creator economy",
    "dev": "Developer",
    "email": "Email",
    "fitness": "Fitness",
    "gaming": "Gaming",
    "learning": "Learning",
    "music": "Music",
    "news": "News",
    "productivity": "Productivity",
    "security": "Security",
    "shopping": "Shopping",
    "social": "Social",
    "software": "Software",
    "sports": "Sports",
    "streaming": "Streaming",
    "work": "Work",
}


async def _run_source(source: Source, email: str, timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        outcome = await asyncio.wait_for(source.check(email, timeout), timeout=timeout + 2)
    except asyncio.TimeoutError:
        outcome = _result("error", "timeout")
    except Exception as exc:  # network / parser failure: never treat as absence
        outcome = _result("error", f"{type(exc).__name__}: {str(exc)[:120]}")
    elapsed = int((time.perf_counter() - started) * 1000)
    status = outcome.get("status")
    if status not in ("found", "not_found", "blocked", "error"):
        status = "error"
    row = {
        "source": source.name,
        "domain": source.domain,
        "category": source.category,
        "status": status,
        "profile_url": SOURCE_PROFILES.get(source.name, source.homepage),
        "evidence": outcome.get("evidence", ""),
        "elapsed_ms": elapsed,
    }
    if status == "found":
        if outcome.get("login_methods"):
            row["login_methods"] = outcome["login_methods"]
        if outcome.get("data"):
            row["data"] = outcome["data"]
    return row


@guarded
async def email_accounts(
    email: str,
    sources: str = "",
    include_not_found: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Check which consumer services have an account registered with an email.

    Runs read-only registration/login probes against 39 public services (Adobe,
    Amazon, Any.do, Chess.com, Coursera, HackerRank, HubSpot, Nextdoor, NYTimes,
    Stack Overflow, WordPress.com, X, Zoho, and more). Every result is
    normalized to found / not_found / blocked / error: a WAF or rate limit is
    never reported as "no account". Pass
    `sources="adobe,spotify"` to limit the run. No account is ever created and no
    password that could authenticate is submitted. A match proves the address is
    in use, not ownership.
    """
    address = (email or "").strip().lower()
    if not EMAIL_RE.fullmatch(address):
        return {"ok": False, "error": "invalid email address"}
    timeout = max(5.0, min(float(timeout), 30.0))

    selected = SOURCES
    if sources:
        keys = [item.strip().lower() for item in sources.split(",") if item.strip()]
        unknown = [key for key in keys if key not in SOURCES]
        if unknown:
            return {"ok": False, "error": f"unknown sources: {unknown}", "available": sorted(SOURCES)}
        selected = {key: SOURCES[key] for key in keys}

    sem = asyncio.Semaphore(MAX_CONCURRENCY)

    async def run(source: Source) -> dict[str, Any]:
        async with sem:
            return await _run_source(source, address, timeout)

    rows = list(await asyncio.gather(*(run(source) for source in selected.values())))
    rows.sort(key=lambda row: (row["status"] != "found", row["source"]))

    found = [row for row in rows if row["status"] == "found"]
    blocked = [row for row in rows if row["status"] == "blocked"]
    errors = [row for row in rows if row["status"] == "error"]
    missing = [row for row in rows if row["status"] == "not_found"]

    by_category: dict[str, dict[str, int]] = {}
    for row in rows:
        bucket = by_category.setdefault(row["category"], {"checked": 0, "found": 0})
        bucket["checked"] += 1
        bucket["found"] += row["status"] == "found"

    result: dict[str, Any] = {
        "ok": True,
        "email": address,
        "checked": len(rows),
        "found_count": len(found),
        "accounts": found,
        "blocked_count": len(blocked),
        "blocked": blocked,
        "error_count": len(errors),
        "errors": errors,
        "categories": by_category,
        "source_status": {row["source"]: row["status"] for row in rows},
        "note": (
            "Registration probes prove the address is in use on a service, not ownership. "
            "Blank results can mean the service changed its endpoint; blocked/error sources "
            "are not evidence of absence."
        ),
        "checked_at": utcnow().isoformat(timespec="seconds"),
    }
    if include_not_found:
        result["not_found"] = [row["source"] for row in missing]
    return result


async def email_accounts_summary(email: str, timeout: float = 12.0) -> dict[str, Any]:
    """Compact accounts block for email_profile / identity_lookup."""
    data = await email_accounts(email, include_not_found=False, timeout=timeout)
    if not data.get("ok"):
        return {"status": "error", "reason": data.get("error", "account check failed")}
    return {
        "status": "checked",
        "checked": data["checked"],
        "found_count": data["found_count"],
        "accounts": data["accounts"],
        "blocked": data["blocked"],
        "errors": data["errors"],
        "categories": data["categories"],
        "note": "Run email_accounts for per-source status and not-found details.",
    }
