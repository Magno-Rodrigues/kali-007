"""Testes da pesquisa web controlada via Tavily."""

import json
import unittest
from urllib.error import HTTPError
from unittest.mock import patch

from tools.web_research import (
    TAVILY_SEARCH_ENDPOINT,
    WebResearchError,
    _normalize_result_url,
    _validate_public_url,
    fetch_web_page,
    search_web,
)


class TestWebResearch(unittest.TestCase):
    def test_search_rejects_empty_or_oversized_query(self):
        with self.assertRaises(WebResearchError):
            search_web(" ", api_key="tvly-test")
        with self.assertRaises(WebResearchError):
            search_web("x" * 2001, api_key="tvly-test")

    @patch("tools.web_research._search_duckduckgo_html", return_value=[
        {"title": "Official docs", "url": "https://example.org/docs", "snippet": "Reference"}
    ])
    def test_search_uses_html_provider_without_api_key(self, search):
        results = search_web("official documentation", max_results=3)

        self.assertEqual(results[0]["title"], "Official docs")
        search.assert_called_once_with("official documentation", 3)

    def test_searxng_parses_json_results_and_requests_json_format(self):
        payload = {
            "results": [{
                "title": "Nmap Reference Guide",
                "url": "https://nmap.org/book/",
                "content": "Official Nmap documentation.",
            }]
        }
        response = unittest.mock.MagicMock()
        response.getcode.return_value = 200
        response.headers.get_content_type.return_value = "application/json"
        response.__enter__.return_value = response
        response.read.return_value = json.dumps(payload).encode("utf-8")
        with patch("tools.web_research.build_opener") as opener:
            opener.return_value.open.return_value = response
            results = search_web(
                "official Nmap documentation",
                provider="searxng",
                searxng_url="http://127.0.0.1:8080",
            )
        self.assertEqual(results, [{
            "title": "Nmap Reference Guide",
            "url": "https://nmap.org/book/",
            "snippet": "Official Nmap documentation.",
        }])
        request = opener.return_value.open.call_args.args[0]
        self.assertIn("/search?", request.full_url)
        self.assertIn("format=json", request.full_url)
        self.assertIn("q=official", request.full_url)
        self.assertEqual(request.get_method(), "GET")

    def test_searxng_http_403_explains_json_format_configuration(self):
        with patch("tools.web_research.build_opener") as opener:
            opener.return_value.open.side_effect = HTTPError(
                "http://127.0.0.1:8080/search", 403, "Forbidden", {}, None
            )
            with self.assertRaisesRegex(WebResearchError, "formato JSON está habilitado"):
                search_web("documentation", provider="searxng",
                           searxng_url="http://127.0.0.1:8080")

    def test_searxng_rejects_invalid_json(self):
        response = unittest.mock.MagicMock()
        response.getcode.return_value = 200
        response.headers.get_content_type.return_value = "application/json"
        response.__enter__.return_value = response
        response.read.return_value = b"not-json"
        with patch("tools.web_research.build_opener") as opener:
            opener.return_value.open.return_value = response
            with self.assertRaisesRegex(WebResearchError, "JSON inválida"):
                search_web("documentation", provider="searxng",
                           searxng_url="http://127.0.0.1:8080")

    def test_searxng_rejects_empty_results(self):
        response = unittest.mock.MagicMock()
        response.getcode.return_value = 200
        response.headers.get_content_type.return_value = "application/json"
        response.__enter__.return_value = response
        response.read.return_value = b'{"results": []}'
        with patch("tools.web_research.build_opener") as opener:
            opener.return_value.open.return_value = response
            with self.assertRaisesRegex(WebResearchError, "não retornou resultados utilizáveis"):
                search_web("documentation", provider="searxng",
                           searxng_url="http://127.0.0.1:8080")

    def test_explicit_searxng_provider_does_not_fallback_to_duckduckgo(self):
        with patch("tools.web_research._search_searxng",
                   side_effect=WebResearchError("SearXNG indisponível")) as searxng:
            with patch("tools.web_research._search_duckduckgo_html") as duckduckgo:
                with self.assertRaisesRegex(WebResearchError, "SearXNG indisponível"):
                    search_web("documentation", provider="searxng",
                               searxng_url="http://127.0.0.1:8080")
        searxng.assert_called_once()
        duckduckgo.assert_not_called()

    def test_duckduckgo_challenge_returns_explicit_error(self):
        response = unittest.mock.MagicMock()
        response.headers.get_content_type.return_value = "text/html"
        response.getcode.return_value = 202
        response.__enter__.return_value = response
        response.read.return_value = b"<html><body>anomaly challenge</body></html>"
        with patch("tools.web_research._validate_public_url", return_value="https://html.duckduckgo.com/html/"), \
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            with self.assertRaisesRegex(WebResearchError, "HTTP 202"):
                search_web("Nmap official documentation")

    def test_duckduckgo_empty_unrecognized_html_returns_explicit_error(self):
        response = unittest.mock.MagicMock()
        response.headers.get_content_type.return_value = "text/html"
        response.getcode.return_value = 200
        response.__enter__.return_value = response
        response.read.return_value = b"<html><body>Unexpected markup</body></html>"
        with patch("tools.web_research._validate_public_url", return_value="https://html.duckduckgo.com/html/"), \
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            with self.assertRaisesRegex(WebResearchError, "sem resultados reconhecíveis"):
                search_web("Nmap official documentation")

    def test_duckduckgo_parser_extracts_result_metadata(self):
        from tools.web_research import _DuckDuckGoResultsParser

        html = (
            '<div class="result results_links"><div class="result__body">'
            '<h2><a class="result__a" href="https://example.org/docs">Official docs</a></h2>'
            '<div class="result__snippet">Reference documentation</div>'
            '</div></div>'
        )
        parser = _DuckDuckGoResultsParser()
        parser.feed(html)

        self.assertEqual(parser.results, [{
            "url": "https://example.org/docs",
            "title": "Official docs",
            "snippet": "Reference documentation",
        }])

    def test_search_parses_tavily_results_and_limits_count(self):
        payload = {
            "results": [
                {"title": "Official docs", "url": "https://example.org/docs",
                 "content": "Reference documentation", "score": 0.9},
                {"title": "Guide", "url": "https://example.net/guide",
                 "content": "Practical guide", "score": 0.8},
            ]
        }
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
        with patch("tools.web_research._validate_public_url", return_value=TAVILY_SEARCH_ENDPOINT), \
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            results = search_web("security tool docs", max_results=1, api_key="tvly-test")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["title"], "Official docs")
        self.assertEqual(results[0]["url"], "https://example.org/docs")
        self.assertEqual(results[0]["snippet"], "Reference documentation")
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, TAVILY_SEARCH_ENDPOINT)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer tvly-test")
        self.assertEqual(json.loads(request.data)["search_depth"], "basic")
        self.assertFalse(json.loads(request.data)["include_raw_content"])
        self.assertFalse(json.loads(request.data)["include_answer"])

    def test_search_rejects_invalid_json_response(self):
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"not-json"
        with patch("tools.web_research._validate_public_url", return_value=TAVILY_SEARCH_ENDPOINT), \
             patch("tools.web_research._opener") as opener:
            opener.return_value.open.return_value = response
            with self.assertRaisesRegex(WebResearchError, "JSON inválida"):
                search_web("documentation", api_key="tvly-test")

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
