"""Offline tests for identity profiling, email scraping and auto-detection."""

import hashlib
import json
import unittest
from unittest.mock import patch

from osint_mcp import identity_tools


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload or {})

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON")
        return self._payload


class UsernameProfileTests(unittest.IsolatedAsyncioTestCase):
    async def test_rich_profiles_and_signals(self):
        async def fake_request(url, **kwargs):
            if url == "https://api.github.com/users/octocat":
                return FakeResponse(
                    200,
                    {
                        "login": "octocat",
                        "html_url": "https://github.com/octocat",
                        "name": "The Octocat",
                        "bio": "Mascot",
                        "avatar_url": "https://example.com/octo.png",
                        "location": "San Francisco",
                        "blog": "octo.example",
                        "email": "octo@example.com",
                        "company": "GitHub",
                        "created_at": "2011-01-25T18:44:36Z",
                        "followers": 100,
                        "following": 9,
                        "public_repos": 8,
                        "twitter_username": "octocat",
                        "type": "User",
                    },
                )
            if url == "https://gitlab.com/api/v4/users":
                return FakeResponse(200, [])
            if url == "https://t.me/octocat":
                return FakeResponse(
                    200,
                    text=(
                        '<html><div class="tgme_page_title">Octo Cat</div>'
                        '<div class="tgme_page_description">Telegram bio</div>'
                        '<div class="tgme_page_extra">123 members</div></html>'
                    ),
                )
            raise AssertionError(f"unexpected URL: {url}")

        with patch.object(identity_tools, "request", fake_request):
            result = await identity_tools.username_profile("octocat", sites="github,gitlab,telegram")

        self.assertTrue(result["ok"])
        self.assertEqual(result["checked"], 3)
        self.assertEqual(result["found_count"], 2)
        self.assertIn("gitlab", result["not_found"])
        github = next(item for item in result["profiles"] if item["site"] == "github")
        self.assertEqual(github["name"], "The Octocat")
        self.assertEqual(github["website"], "https://octo.example")
        self.assertEqual(github["email"], "octo@example.com")
        self.assertIn("octo@example.com", result["identity_signals"]["emails"])
        self.assertEqual(result["correlation"]["confidence"], "medium")
        telegram = next(item for item in result["profiles"] if item["site"] == "telegram")
        self.assertEqual(telegram["extra"]["members"], "123 members")

    async def test_invalid_handle_and_unknown_site(self):
        result = await identity_tools.username_profile("not a handle")
        self.assertFalse(result["ok"])
        result = await identity_tools.username_profile("octocat", sites="nope")
        self.assertFalse(result["ok"])
        self.assertIn("nope", result["error"])


class EmailProfileTests(unittest.IsolatedAsyncioTestCase):
    email = "octo@example.com"
    digest = hashlib.md5(email.encode()).hexdigest()

    async def fake_dns(self, domain, record_type="A"):
        if record_type == "MX":
            return {"ok": True, "records": {"MX": [{"exchange": "mx.example.com"}]}}
        if domain.startswith("_dmarc."):
            return {"ok": True, "records": {"TXT": ["v=DMARC1; p=reject"]}}
        return {"ok": True, "records": {"TXT": ["v=spf1 -all"]}}

    def fake_key(self, *names):
        return None

    async def test_gravatar_and_github_linkage_without_breaches(self):
        calls = []

        async def fake_request(url, **kwargs):
            calls.append(url)
            if url == f"https://gravatar.com/{self.digest}.json":
                return FakeResponse(
                    200,
                    {
                        "entry": [
                            {
                                "profileUrl": "https://gravatar.com/octo",
                                "preferredUsername": "octo",
                                "displayName": "Octo Cat",
                                "aboutMe": "Hello",
                                "currentLocation": "Tunis",
                                "photos": [{"value": "https://example.com/avatar.png"}],
                                "accounts": [
                                    {
                                        "domain": "github.com",
                                        "username": "octocat",
                                        "url": "https://github.com/octocat",
                                        "verified": True,
                                    }
                                ],
                                "urls": [{"title": "blog", "value": "https://octo.example"}],
                            }
                        ]
                    },
                )
            if url == "https://api.github.com/search/commits":
                return FakeResponse(
                    200,
                    {
                        "total_count": 1,
                        "items": [
                            {
                                "sha": "abcdef1234567890",
                                "html_url": "https://github.com/octo/repo/commit/abcdef",
                                "author": {
                                    "login": "octocat",
                                    "html_url": "https://github.com/octocat",
                                    "avatar_url": "https://example.com/github.png",
                                },
                                "commit": {
                                    "message": "fix things\n\nbody",
                                    "author": {"date": "2024-01-01T00:00:00Z"},
                                },
                                "repository": {
                                    "full_name": "octo/repo",
                                    "html_url": "https://github.com/octo/repo",
                                },
                            }
                        ],
                    },
                )
            if url == "https://api.github.com/search/users":
                return FakeResponse(200, {"total_count": 0, "items": []})
            raise AssertionError(f"unexpected URL: {url}")

        with (
            patch.object(identity_tools, "request", fake_request),
            patch.object(identity_tools, "dns_lookup", self.fake_dns),
            patch.object(identity_tools, "api_key", self.fake_key),
        ):
            result = await identity_tools.email_profile(self.email)

        self.assertTrue(result["ok"])
        self.assertTrue(result["gravatar"]["exists"])
        self.assertEqual(result["gravatar"]["display_name"], "Octo Cat")
        self.assertEqual(result["identity_signals"]["names"], ["Octo Cat"])
        self.assertIn("octocat", result["identity_signals"]["usernames"])
        self.assertEqual(result["github"]["commits"]["total_count"], 1)
        self.assertEqual(result["github"]["commits"]["recent_commits"][0]["message"], "fix things")
        self.assertEqual(result["breach_exposure"]["status"], "skipped")
        self.assertFalse(any("xposedornot" in url for url in calls))
        self.assertEqual(result["mx"], ["mx.example.com"])
        self.assertTrue(result["dmarc"].startswith("v=DMARC1"))

    async def test_authorized_breach_metadata(self):
        async def fake_request(url, **kwargs):
            if url == f"https://gravatar.com/{self.digest}.json":
                return FakeResponse(404, text="not found")
            if url == "https://api.github.com/search/commits":
                return FakeResponse(200, {"total_count": 0, "items": []})
            if url == "https://api.github.com/search/users":
                return FakeResponse(200, {"total_count": 0, "items": []})
            if url.startswith("https://api.xposedornot.com/v1/check-email/"):
                return FakeResponse(
                    200,
                    {
                        "breaches": [["BreachA", "BreachB"]],
                        "email": self.email,
                        "status": "success",
                    },
                )
            raise AssertionError(f"unexpected URL: {url}")

        with (
            patch.object(identity_tools, "request", fake_request),
            patch.object(identity_tools, "dns_lookup", self.fake_dns),
            patch.object(identity_tools, "api_key", self.fake_key),
        ):
            result = await identity_tools.email_profile(self.email, authorized=True)

        self.assertEqual(result["breach_exposure"]["status"], "checked")
        self.assertEqual(result["breach_exposure"]["breach_count"], 2)
        self.assertEqual(result["breach_exposure"]["breaches"], ["BreachA", "BreachB"])
        self.assertEqual(result["breach_exposure"]["xposed"]["status"], "found")
        self.assertEqual(result["breach_exposure"]["hibp"]["status"], "skipped")


class IdentityLookupTests(unittest.IsolatedAsyncioTestCase):
    async def test_email_is_auto_detected(self):
        async def fake_email_profile(email, authorized=False, timeout=20.0):
            return {"ok": True, "email": email, "authorized": authorized}

        with patch.object(identity_tools, "email_profile", fake_email_profile):
            result = await identity_tools.identity_lookup("Foo@Example.com", authorized=True)

        self.assertEqual(result["kind"], "email")
        self.assertEqual(result["email"], "foo@example.com")
        self.assertTrue(result["authorized"])

    async def test_profile_url_runs_profile_and_existence_checks(self):
        async def fake_profile(username, sites="", timeout=15.0):
            return {
                "ok": True,
                "username": username,
                "profiles": [{"site": "github", "url": "https://github.com/octocat"}],
                "found_count": 1,
            }

        async def fake_search(username, sites="", timeout=12.0):
            return {
                "ok": True,
                "username": username,
                "checked": 2,
                "found_count": 2,
                "found": [
                    {"site": "github", "url": "https://github.com/octocat"},
                    {"site": "pypi", "url": "https://pypi.org/user/octocat/"},
                ],
                "not_found": [],
                "blocked": [],
            }

        with (
            patch.object(identity_tools, "username_profile", fake_profile),
            patch.object(identity_tools, "username_search", fake_search),
        ):
            result = await identity_tools.identity_lookup("https://www.instagram.com/octocat/")

        self.assertEqual(result["kind"], "username")
        self.assertEqual(result["identifier"], "octocat")
        self.assertEqual(result["total_found"], 2)
        self.assertEqual([item["site"] for item in result["extra_sites"]], ["pypi"])

    def test_handle_extraction(self):
        self.assertEqual(identity_tools._extract_handle("@octocat"), "octocat")
        self.assertEqual(identity_tools._extract_handle("https://x.com/octocat"), "octocat")
        self.assertEqual(identity_tools._extract_handle("https://reddit.com/user/octocat/"), "octocat")
        self.assertEqual(identity_tools._extract_handle("https://youtube.com/@octocat"), "octocat")
        self.assertIsNone(identity_tools._extract_handle("https://instagram.com/p/abc123/"))
        self.assertIsNone(identity_tools._extract_handle("not a handle"))


if __name__ == "__main__":
    unittest.main()
