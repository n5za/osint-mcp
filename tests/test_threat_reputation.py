"""threat_reputation: the NetAPI signal. Every other source is mocked, no test reaches the network."""

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from osint_mcp import intel_tools

LISTED = {
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "evil.example",
    "first_seen": "2026-12-01",
    "last_seen": "2026-12-26 21:24:38 UTC",
    "block_reason": "phishing",
}
CLEAR = {"listed_now": False, "listed_ever": False, "matched_value": None}
SILENT = {"ok": False, "error": "mocked"}


class NetapiSignalTests(unittest.TestCase):
    def run_check(self, target, status=200, body=None, error=None):
        self.request = AsyncMock(return_value=httpx.Response(status, json=body or {}), side_effect=error)
        mocks = {
            name: AsyncMock(return_value=SILENT)
            for name in ("virustotal_report", "otx_domain", "openphish_check", "greynoise_ip", "tor_exit_check")
        }
        mocks |= {"dnsbl_check": AsyncMock(return_value=SILENT), "_internetdb": AsyncMock(return_value=None)}
        with patch.multiple(intel_tools, request=self.request, **mocks):
            return asyncio.run(intel_tools.threat_reputation(target))

    def test_listed_now_is_high_risk(self):
        for target in ("evil.example", "192.0.2.10", "https://evil.example/login"):
            with self.subTest(target=target):
                result = self.run_check(target, body=LISTED)
                self.assertEqual(result["verdict"], "high_risk")
                self.assertEqual([item["source"] for item in result["signals"]], ["netapi"])

    def test_url_sends_only_the_host(self):
        self.run_check("https://evil.example/login?user=1", body=LISTED)
        self.assertEqual(self.request.call_args.kwargs["params"]["value"], "evil.example")

    def test_listed_earlier_is_suspicious(self):
        result = self.run_check("evil.example", body={**LISTED, "listed_now": False})
        self.assertEqual(result["verdict"], "suspicious")
        self.assertIn("2026-12-26", result["signals"][0]["detail"])

    def test_unknown_adds_no_signal(self):
        result = self.run_check("example.com", body=CLEAR)
        self.assertEqual(result["signals"], [])
        self.assertFalse(result["details"]["netapi"]["listed_now"])

    def test_failures_add_no_signal(self):
        for kwargs in ({"status": 429}, {"status": 503}, {"body": {"error": {}}}, {"error": httpx.ConnectError("x")}):
            with self.subTest(**{key: str(value) for key, value in kwargs.items()}):
                result = self.run_check("evil.example", **kwargs)
                self.assertTrue(result["ok"])
                self.assertEqual((result["signals"], result["details"]["netapi"]), ([], None))

    def test_hash_is_not_sent(self):
        self.run_check("a" * 64)
        self.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
