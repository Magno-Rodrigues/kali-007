"""Testes da busca documental local e classificação de ferramentas."""
import tempfile
import unittest
from pathlib import Path

from tools.documentation import classify_tool_security_relevance, search_local_documentation


class TestLocalDocumentation(unittest.TestCase):
    def test_searches_documentation_without_executing_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            docs = Path(directory) / "share" / "doc" / "nmap"
            docs.mkdir(parents=True)
            (docs / "README.md").write_text(
                "Nmap is a network discovery and security auditing tool.\n",
                encoding="utf-8",
            )
            result = search_local_documentation("network discovery", roots=(str(Path(directory) / "share" / "doc"),))
        self.assertEqual(result["match_count"], 1)
        self.assertIn("Nmap", result["results"][0]["excerpts"][0])
        self.assertFalse(result["execution_performed"])
        self.assertTrue(result["untrusted_local_content"])

    def test_classifies_pentest_relevance_from_documented_evidence(self):
        result = classify_tool_security_relevance(
            "sqlmap",
            {
                "package": "sqlmap",
                "package_description": "automatic SQL injection and database takeover tool",
                "documented_description": "Tests web application SQL injection vulnerabilities",
            },
        )
        self.assertEqual(result["classification"], "pentest_relevante")
        self.assertIn("sqli", result["categories"])
        self.assertFalse(result["execution_performed"])

    def test_does_not_claim_pentest_relevance_without_evidence(self):
        result = classify_tool_security_relevance("date", {"package_description": "display system date"})
        self.assertEqual(result["classification"], "nao_classificado_como_pentest")
        self.assertEqual(result["confidence"], "low")


if __name__ == "__main__":
    unittest.main()
