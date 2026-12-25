import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from osint_mcp import web_tools


class ScrapePageTests(unittest.TestCase):
    def test_scrape_page_extracts_text_and_links(self):
        html = """
        <html><head><title>Hello</title></head>
        <body>
          <script>bad()</script>
          <h1>Welcome</h1>
          <p>Contact admin@example.com</p>
          <a href="/about">About</a>
          <a href="https://example.com/docs">Docs</a>
        </body></html>
        """

        async def fake_request(url, **kwargs):
            req = httpx.Request("GET", url)
            return httpx.Response(200, request=req, text=html, headers={"content-type": "text/html"})

        with patch("osint_mcp.web_tools.request", new=AsyncMock(side_effect=fake_request)):
            result = asyncio.run(web_tools.scrape_page("https://example.com", include_links=True))

        self.assertTrue(result["ok"])
        self.assertEqual(result["title"], "Hello")
        self.assertIn("Welcome", result["text"])
        self.assertNotIn("bad()", result["text"])
        self.assertEqual(result["link_count"], 2)
        urls = {item["url"] for item in result["links"]}
        self.assertIn("https://example.com/about", urls)

    def test_scrape_page_selector(self):
        html = "<html><body><div id='a'>A</div><div class='b'>B</div></body></html>"

        async def fake_request(url, **kwargs):
            req = httpx.Request("GET", url)
            return httpx.Response(200, request=req, text=html, headers={"content-type": "text/html"})

        with patch("osint_mcp.web_tools.request", new=AsyncMock(side_effect=fake_request)):
            result = asyncio.run(web_tools.scrape_page("https://example.com", selector=".b"))

        self.assertTrue(result["ok"])
        self.assertEqual(result["text"], "B")


if __name__ == "__main__":
    unittest.main()
