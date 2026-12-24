"""Testes da pesquisa web controlada."""

import unittest
from unittest.mock import patch

from tools.web_research import (
    SEARCH_ENDPOINT,
    WebResearchError,
    _normalize_result_url,
    _validate_public_url,
    fetch_web_page,
    search_web,
)


class TestWebResearch(unittest.TestCase):
    def test_search_rejects_empty_or_oversized_query(self):
        with self.assertRaises(WebResearchError):
            search_web(" ")
        with self.assertRaises(WebResearchError):
            search_web("x" * 301)

    def test_search_parses_results_and_limits_count(self):
        html = b"""
        <div class='result'>
          <a class='result__a' href='https://example.org/docs'>Official docs</a>
          <a class='result__snippet'>Reference documentation</a>
        </div>
        <div class='result'>
          <a class='result__a' href='https://example.net/guide'>Guide</a>
          <div class='result__snippet'>Practical guide</div>
        </div>
        """
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = html
        with patch("tools.web_research._validate_public_url", return_value=SEARCH_ENDPOINT), \\
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            results = search_web("security tool docs", max_results=1)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["title"], "Official docs")
        self.assertEqual(results[0]["url"], "https://example.org/docs")
        self.assertEqual(results[0]["snippet"], "Reference documentation")

    def test_rejects_non_http_and_credentials(self):
        self.assertIsNone(_normalize_result_url("file:///etc/passwd"))
        self.assertIsNone(_normalize_result_url("https://user:pass@example.org"))

    def test_blocks_private_ip_targets(self):
        with self.assertRaises(WebResearchError):
            _validate_public_url("http://127.0.0.1/")
        with self.assertRaises(WebResearchError):
            _validate_public_url("http://169.254.169.254/latest/meta-data")

    def test_fetch_requires_public_address(self):
        with self.assertRaises(WebResearchError):
            fetch_web_page("http://10.0.0.1/")

    def test_fetch_extracts_text_and_omits_script_content(self):
        response = unittest.mock.MagicMock()
        response.headers.get_content_type.return_value = "text/html"
        response.headers.get_content_charset.return_value = "utf-8"
        response.geturl.return_value = "https://example.org/docs"
        response.__enter__.return_value = response
        response.read.return_value = b"<html><body><h1>Docs</h1><script>ignore me</script><p>Useful text</p></body></html>"
        with patch("tools.web_research._validate_public_url", return_value="https://example.org/docs"), \
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            result = fetch_web_page("https://example.org/docs")
        self.assertIn("Docs", result["content"])
        self.assertIn("Useful text", result["content"])
        self.assertNotIn("ignore me", result["content"])


if __name__ == "__main__":
    unittest.main()
