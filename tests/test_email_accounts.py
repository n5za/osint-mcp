"""Offline tests for the email-account enumeration adapters."""

import json
import unittest
from unittest.mock import AsyncMock, patch

from osint_mcp import email_accounts, identity_tools


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=None, cookies=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload or {})
        self.cookies = cookies or {}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class EmailAccountsTests(unittest.IsolatedAsyncioTestCase):
    async def test_statuses_are_normalized_and_never_false_negatives(self):
        async def fake_request(url, **kwargs):
            if "adobe" in url:
                return FakeResponse(
                    200,
                    [{"authenticationMethods": [{"id": "google"}, {"id": "otp"}]}],
                )
            if "spotify" in url:
                return FakeResponse(200, {"status": 1})
            if "x.com" in url:
                return FakeResponse(403, text="blocked by WAF")
            if "chess.com" in url:
                raise RuntimeError("connection reset")
            raise AssertionError(f"unexpected URL: {url}")

        with patch.object(email_accounts, "request", fake_request):
            result = await email_accounts.email_accounts(
                "Person@Example.com",
                sources="adobe,spotify,x,chess",
                timeout=5,
            )

        self.assertTrue(result["ok"])
        self.assertEqual(result["email"], "person@example.com")
        self.assertEqual(result["checked"], 4)
        self.assertEqual(result["found_count"], 1)
        account = result["accounts"][0]
        self.assertEqual(account["source"], "adobe")
        self.assertEqual(account["login_methods"], ["google", "otp"])
        self.assertEqual(result["not_found"], ["spotify"])
        self.assertEqual(result["source_status"]["x"], "blocked")
        self.assertEqual(result["source_status"]["chess"], "error")
        # A blocked WAF page or a transport error must never be reported as absence.
        self.assertNotIn("x", result["not_found"])
        self.assertNotIn("chess", result["not_found"])

    async def test_source_filter_rejects_unknown_names(self):
        result = await email_accounts.email_accounts("person@example.com", sources="nope")
        self.assertFalse(result["ok"])
        self.assertIn("unknown sources", result["error"])
        self.assertIn("adobe", result["available"])

    async def test_invalid_email_is_rejected_before_any_request(self):
        async def fake_request(url, **kwargs):
            raise AssertionError("must not make a request")

        with patch.object(email_accounts, "request", fake_request):
            result = await email_accounts.email_accounts("not-an-email")
        self.assertFalse(result["ok"])
        self.assertIn("invalid email", result["error"])

    async def test_registry_covers_the_documented_services(self):
        expected = {
            "adobe",
            "amazon",
            "anydo",
            "buymeacoffee",
            "chess",
            "codecademy",
            "coursera",
            "crazygames",
            "deezer",
            "devrant",
            "envato",
            "espn",
            "freelancer",
            "hackerearth",
            "hackerrank",
            "hackthebox",
            "hubspot",
            "huggingface",
            "justwatch",
            "mailru",
            "mewe",
            "microsoft",
            "mixcloud",
            "myfitnesspal",
            "nba",
            "nextdoor",
            "nytimes",
            "pinterest",
            "plurk",
            "replit",
            "spotify",
            "stackoverflow",
            "tumblr",
            "vedantu",
            "wix",
            "wondershare",
            "wordpress",
            "x",
            "zoho",
        }
        self.assertEqual(set(email_accounts.SOURCES), expected)
        self.assertEqual(set(email_accounts.SOURCE_PROFILES), expected)
        for source in email_accounts.SOURCES.values():
            self.assertTrue(source.domain)
            self.assertIn(source.category, email_accounts.CATEGORIES)

    async def test_new_adapters_parse_positive_and_negative_responses(self):
        cases = [
            ("_anydo", 200, {"user_exists": True}, None, "found"),
            ("_anydo", 200, {"user_exists": False}, None, "not_found"),
            (
                "_hackerrank",
                200,
                {"status": False, "internal_status_code": "already_registered"},
                None,
                "found",
            ),
            ("_hackerrank", 200, {"status": True}, None, "not_found"),
            ("_mewe", 200, {"exists": True}, None, "found"),
            ("_mewe", 200, {"exists": False}, None, "not_found"),
            ("_wordpress", 200, {"code": 200, "body": {"email_verified": True}}, None, "found"),
            (
                "_wordpress",
                200,
                {"code": 404, "body": {"error": "unknown_user"}},
                None,
                "not_found",
            ),
            ("_plurk", 200, None, "True", "found"),
            ("_plurk", 200, None, "False", "not_found"),
            ("_nba", 200, {"status": "success", "data": {"isFull": True}}, None, "found"),
            ("_nba", 400, {"errorCodes": ["INVALID_PROFILE_STATUS"]}, None, "not_found"),
            (
                "_mixcloud",
                200,
                {"data": {"$errors": {"email": ["This email is already in use"]}}},
                None,
                "found",
            ),
            (
                "_mixcloud",
                200,
                {"data": {"$errors": {"password": ["This field is required"]}}},
                None,
                "not_found",
            ),
            (
                "_devrant",
                200,
                None,
                "The email specified is already registered to an account.",
                "found",
            ),
            (
                "_devrant",
                200,
                None,
                "Your password must be at least 6 characters.",
                "not_found",
            ),
            (
                "_hackerearth",
                200,
                {"errors": {"email": "This email is already registered"}},
                None,
                "found",
            ),
            (
                "_hackerearth",
                200,
                {"errors": {"password": ["This field is required"]}},
                None,
                "not_found",
            ),
            ("_hubspot", 403, {"status": "PASSWORD_DEPRECATED"}, None, "found"),
            ("_hubspot", 400, {"status": "INVALID_USER"}, None, "not_found"),
            ("_hubspot", 483, {"status": "LOGIN_IP_RATE_EXCEEDED"}, None, "blocked"),
            ("_mailru", 200, {"body": {"exists": True}}, None, "found"),
            ("_mailru", 200, {"body": {"exists": False}}, None, "not_found"),
            (
                "_mailru",
                200,
                {"body": {"email": {"error": "invalid"}}},
                None,
                "not_found",
            ),
            ("_nextdoor", 200, {"error": "invalid_grant"}, None, "found"),
            ("_nextdoor", 200, {"error": "not_found"}, None, "not_found"),
            (
                "_stackoverflow",
                200,
                None,
                "No user found with matching email",
                "not_found",
            ),
            (
                "_stackoverflow",
                200,
                None,
                "The email or password is incorrect",
                "found",
            ),
            (
                "_stackoverflow",
                200,
                None,
                "<html>challenge</html>",
                "blocked",
            ),
        ]

        for name, status_code, payload, text, expected in cases:
            with self.subTest(adapter=name, payload=payload, text=text):

                async def fake_request(
                    url,
                    _status=status_code,
                    _payload=payload,
                    _text=text,
                    **kwargs,
                ):
                    return FakeResponse(_status, payload=_payload, text=_text)

                with patch.object(email_accounts, "request", fake_request):
                    result = await getattr(email_accounts, name)("person@example.com", 5)
                self.assertEqual(result["status"], expected)

    async def test_microsoft_never_treats_hosting_as_mailbox_existence(self):
        async def redirect(url, **kwargs):
            return FakeResponse(302, text="")

        with patch.object(email_accounts, "request", redirect):
            result = await email_accounts._microsoft("person@example.com", 5)
        self.assertEqual(result["status"], "not_found")

        for if_exists, expected in ((0, "found"), (5, "found"), (6, "found"), (1, "blocked")):
            with self.subTest(if_exists=if_exists):

                async def hosted(url, **kwargs):
                    return FakeResponse(200, {})

                async def probe(url, payload, headers, timeout, _value=if_exists):
                    return FakeResponse(200, {"IfExistsResult": _value})

                with (
                    patch.object(email_accounts, "request", hosted),
                    patch.object(email_accounts, "_post_json", probe),
                ):
                    result = await email_accounts._microsoft("person@example.com", 5)
                self.assertEqual(result["status"], expected)

    async def test_zoho_uses_csrf_cookie_and_parses_lookup(self):
        responses = [
            FakeResponse(200, {}, cookies={"iamcsr": "csrf-token"}),
            FakeResponse(200, {"status_code": 201, "message": "User exists"}),
        ]
        calls = []

        async def fake_request(url, **kwargs):
            calls.append((url, kwargs))
            return responses[len(calls) - 1]

        with patch.object(email_accounts, "request", fake_request):
            result = await email_accounts._zoho("person@example.com", 5)

        self.assertEqual(result["status"], "found")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1]["headers"]["X-ZCSRF-TOKEN"], "iamcsrcoo=csrf-token")

    async def test_nytimes_parses_login_and_register_actions(self):
        for action, expected in (("show-login", "found"), ("show-register", "not_found")):
            with self.subTest(action=action):
                responses = [
                    FakeResponse(200, text='authToken": "token-123"'),
                    FakeResponse(200, {"data": {"further_action": action}}),
                ]
                calls = []

                async def fake_request(url, _responses=responses, _calls=calls, **kwargs):
                    _calls.append(url)
                    return _responses[len(_calls) - 1]

                with patch.object(email_accounts, "request", fake_request):
                    result = await email_accounts._nytimes("person@example.com", 5)
                self.assertEqual(result["status"], expected)


class EmailProfileAccountsTests(unittest.IsolatedAsyncioTestCase):
    async def test_email_profile_merges_account_summary_and_names(self):
        async def fake_accounts(email, timeout=12.0):
            return {
                "status": "checked",
                "checked": 39,
                "found_count": 2,
                "accounts": [
                    {"source": "spotify", "data": {"display_name": "Rayan R."}},
                    {"source": "wix", "data": {"firstName": "Rayan", "lastName": "Riyah"}},
                ],
                "blocked": [],
                "errors": [],
                "categories": {"music": {"checked": 1, "found": 1}},
            }

        async def neutral(*args, **kwargs):
            return {"status": "none"}

        with (
            patch.object(identity_tools, "email_accounts_summary", fake_accounts),
            patch.object(identity_tools, "_domain_signals", neutral),
            patch.object(identity_tools, "_gravatar_profile", neutral),
            patch.object(identity_tools, "_github_email_commits", neutral),
            patch.object(identity_tools, "_github_email_users", neutral),
            patch.object(identity_tools, "_xposed_email", neutral),
            patch.object(identity_tools, "_hibp_email", neutral),
            patch.object(identity_tools, "_emailrep", neutral),
        ):
            result = await identity_tools.email_profile("person@example.com")

        self.assertTrue(result["ok"])
        self.assertEqual(result["accounts"]["found_count"], 2)
        self.assertIn("Rayan R.", result["identity_signals"]["names"])
        self.assertIn("Rayan Riyah", result["identity_signals"]["names"])

    async def test_identity_lookup_email_includes_accounts(self):
        summary = {"status": "checked", "checked": 39, "found_count": 0, "accounts": []}
        with patch.object(
            identity_tools,
            "email_profile",
            AsyncMock(return_value={"ok": True, "accounts": summary}),
        ):
            result = await identity_tools.identity_lookup("person@example.com")
        self.assertEqual(result["kind"], "email")
        self.assertEqual(result["accounts"]["checked"], 39)


if __name__ == "__main__":
    unittest.main()
