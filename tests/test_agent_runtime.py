"""Testes do ciclo do agente, autorização e encadeamento de ferramentas."""

import json
import tempfile
import unittest
from uuid import UUID
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

from agent.runtime import AgentRuntime
from tools.sandbox import SandboxUnavailableError
from llm.ollama_client import OllamaError
from config.settings import OperationMode, load_settings
from tools.registry import TOOL_SPECS, ollama_tool_definitions


class TestAgentRuntime(unittest.TestCase):
    """Valida a integração entre modelo, política, executor e auditoria."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.settings = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={"audit_directory": Path(self.temp_dir.name) / "audit",
                       "allowed_targets": ("192.168.56.102",),
                       "default_mode": OperationMode.AUTO_SAFE,
                       "tavily_api_key": "tvly-test-key"},
        )
        discovered = {
            name: {
                "description": spec.description,
                "risk": spec.risk.value,
                "executable": f"/usr/bin/{'curl' if name == 'http_head' else name}",
            }
            for name, spec in TOOL_SPECS.items()
        }
        with patch("agent.runtime.discover_available_tools", return_value=discovered):
            self.runtime = AgentRuntime(self.settings)
        self.runtime.client = Mock()
        self.runtime.executor = Mock()
        self.runtime.audit = Mock()

    def test_discovered_tool_executes_with_native_kali_network_and_audit(self):
        self.runtime.mode = OperationMode.AUTO
        self.runtime.executable_catalog["sqlmap"] = {
            "path": "/usr/bin/sqlmap",
            "real_path": "/usr/bin/sqlmap",
            "fingerprint": "1:2:3:4:5",
            "capability": "",
            "status": "discovered",
        }
        self.runtime.executor.execute_discovered_tool.return_value = SimpleNamespace(
            command=("/usr/bin/sqlmap", "-u", "http://192.168.56.102/", "--batch"),
            return_code=0,
            stdout="target is reachable",
            stderr="",
            timed_out=False,
            duration_seconds=2.5,
        )

        result = self.runtime._execute_discovered_tool_call(
            {
                "name": "sqlmap",
                "target": "http://192.168.56.102/",
                "arguments": ["-u", "{target}", "--batch"],
                "rationale": "Identificar parâmetros HTTP para avaliação autorizada.",
            },
            "operation-001",
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["tool"], "sqlmap")
        self.runtime.executor.execute_discovered_tool.assert_called_once_with(
            "sqlmap",
            ["-u", "{target}", "--batch"],
            "http://192.168.56.102/",
            self.runtime.executable_catalog["sqlmap"],
        )
        self.runtime.audit.record.assert_any_call(
            "execution_started",
            operation_id="operation-001",
            tool="sqlmap",
            target="http://192.168.56.102/",
            arguments=["-u", "{target}", "--batch"],
            execution_environment="kali",
            network="native",
        )

    def test_model_can_select_and_execute_discovered_tool_through_runtime(self):
        self.runtime.mode = OperationMode.AUTO
        catalog = {
            "sqlmap": {
                "path": "/usr/bin/sqlmap",
                "real_path": "/usr/bin/sqlmap",
                "fingerprint": "1:2:3:4:5",
                "capability": "",
                "status": "discovered",
            }
        }
        self.runtime.executable_catalog = catalog
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {
                        "name": "run_discovered_tool",
                        "arguments": {
                            "arguments": ["-u", "{target}", "--batch"],
                            "rationale": "Avaliar parâmetros HTTP identificados.",
                        },
                    }
                }],
            },
            {"role": "assistant", "content": "A ferramenta concluiu a etapa e retornou evidência."},
        ]
        self.runtime.executor.execute_discovered_tool.return_value = SimpleNamespace(
            command=("/usr/bin/sqlmap", "-u", "192.168.56.102", "--batch"),
            return_code=0, stdout="parameter test completed", stderr="",
            timed_out=False, duration_seconds=1.25,
        )

        with patch("agent.runtime.discover_executable_catalog", return_value=catalog), \
             patch("agent.runtime.compare_executable_catalog", return_value={
                 "added": [], "removed": [], "changed": [],
             }):
            answer = self.runtime.handle_message(
                "Use apenas sqlmap para avaliar os parâmetros HTTP do alvo 192.168.56.102."
            )

        self.assertIn("sqlmap", answer)
        self.runtime.executor.execute_discovered_tool.assert_called_once()
        definitions = self.runtime.client.chat.call_args_list[0].args[1]
        self.assertIn(
            "run_discovered_tool",
            [item["function"]["name"] for item in definitions],
        )

    def test_discovered_tool_accepts_host_from_engagement_without_legacy_allowlist(self):
        from dataclasses import replace
        from security.engagement import EngagementScope

        self.runtime.configuration = replace(
            self.settings,
            allowed_targets=(),
            engagement_scope=EngagementScope.from_dict({
                "engagement_id": "ENG-TEST",
                "client": "Cliente",
                "authorization_reference": "OS-TEST",
                "targets": [{
                    "host": "example.org",
                    "protocols": ["tcp"],
                    "ports": [80, 443],
                }],
            }),
        )
        self.runtime.mode = OperationMode.AUTO
        self.runtime.executable_catalog["scanner"] = {
            "path": "/usr/bin/scanner",
            "real_path": "/usr/bin/scanner",
            "fingerprint": "1:2:3:4:5",
            "capability": "",
            "status": "discovered",
        }
        self.runtime.executor.execute_discovered_tool.return_value = SimpleNamespace(
            command=("/usr/bin/scanner", "https://app.example.org/"),
            return_code=0, stdout="ok", stderr="", timed_out=False,
            duration_seconds=1.0,
        )

        result = self.runtime._execute_discovered_tool_call({
            "name": "scanner",
            "target": "https://app.example.org/",
            "arguments": [],
        }, "operation-002")

        self.assertTrue(result["ok"])
        self.runtime.executor.execute_discovered_tool.assert_called_once()

    @patch("agent.runtime.fetch_web_page", return_value={
        "url": "https://nmap.org/book/intro.html",
        "content": "Nmap documentation: host discovery, port scanning, service/version detection and OS detection.",
        "truncated": False,
    })
    @patch("agent.runtime.search_web", return_value=[
        {"title": "Nmap Reference Guide", "url": "https://nmap.org/book/intro.html",
         "snippet": "Official Nmap documentation."}
    ])
    def test_web_research_request_suppresses_local_tools_but_keeps_web_tools(self, search, fetch):
        self.runtime.client.chat.side_effect = [
            {"role": "assistant", "content": "", "tool_calls": [{
                "function": {"name": "web_search", "arguments": {"query": "official Nmap documentation"}}
            }]},
            {"role": "assistant", "content": "", "tool_calls": [{
                "function": {"name": "web_fetch", "arguments": {"url": "https://nmap.org/book/intro.html"}}
            }]},
            {"role": "assistant", "content": "A documentação descreve descoberta de hosts, portas, serviços e detecção de sistema operacional."},
        ]
        request = (
            "Pesquise a documentação oficial do Nmap. Selecione o resultado oficial nmap.org "
            "e consulte a página. Resuma os principais recursos documentados. "
            "Não execute ferramentas locais nem faça varreduras."
        )

        self.assertFalse(AgentRuntime._is_analysis_only_request(request))
        self.assertTrue(AgentRuntime._is_web_research_only_request(request))
        answer = self.runtime.handle_message(request)

        self.assertIn("detecção de sistema operacional", answer)
        self.assertEqual(self.runtime.client.chat.call_count, 3)
        first_definitions = self.runtime.client.chat.call_args_list[0].args[1]
        names = [item["function"]["name"] for item in first_definitions]
        self.assertEqual(names, ["web_search", "web_fetch"])
        search.assert_called_once()
        fetch.assert_called_once_with("https://nmap.org/book/intro.html")
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "local_tools_suppressed",
            reason="operator_requested_web_research_without_local_tools",
        )

    def test_full_executable_inventory_precedes_individual_identification_and_is_read_only(self):
        catalog = {
            "curl": {"path": "/usr/bin/curl", "real_path": "/usr/bin/curl", "fingerprint": "curl", "capability": "http_head", "status": "supported"},
            "nmap": {"path": "/usr/bin/nmap", "real_path": "/usr/bin/nmap", "fingerprint": "nmap", "capability": "nmap", "status": "supported"},
            "sqlmap": {"path": "/usr/bin/sqlmap", "real_path": "/usr/share/sqlmap/sqlmap.py", "fingerprint": "sqlmap", "capability": "", "status": "discovered"},
        }
        self.runtime.executable_catalog = catalog
        details = {
            name: {
                "path": item["path"], "real_path": item["real_path"],
                "catalog_status": item["status"], "capability": item["capability"],
                "package": name, "version": "1.0",
                "man_page_path": f"/usr/share/man/man1/{name}.1",
                "sources": ["local_package_database", "local_man_page"],
                "confidence": "high",
            }
            for name, item in catalog.items()
        }
        with patch(
            "agent.runtime.discover_executable_catalog", return_value=catalog.copy()
        ), patch(
            "agent.runtime.inspect_local_tool_inventory", return_value=details
        ) as inspect_inventory:
            answer = self.runtime.handle_message(
                "Faça um inventário completo de todas as ferramentas disponíveis no ambiente Kali. "
                "Não execute nenhuma ferramenta nem faça varreduras."
            )
        self.assertIn("Total de executáveis encontrados: 3", answer)
        self.assertIn("[curl]", answer)
        self.assertIn("[nmap]", answer)
        self.assertIn("[sqlmap]", answer)
        self.assertIn("Executor genérico: sim", answer)
        self.assertIn("Nenhuma varredura", answer)
        inspect_inventory.assert_called_once_with(catalog)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response", content="Inventário completo de executáveis gerado.",
            status="full_executable_inventory_reported", executable_count=3,
            specialized_count=2, generic_executor_count=3, complete_metadata_count=3,
            partial_metadata_count=0, execution_performed=False, operation_ids=[],
        )
    def test_capability_inventory_is_deterministic_and_includes_burp_separately(self):
        from dataclasses import replace
        self.runtime.configuration = replace(self.settings, burp_enabled=True)
        self.runtime.burp_status = {
            "state": "installed_not_running",
            "enabled": True,
            "executable": "/usr/bin/burpsuite",
            "listener_ready": False,
            "host": "127.0.0.1",
            "port": 8080,
        }

        answer = self.runtime.handle_message(
            "Liste as ferramentas descobertas nesta sessão. "
            "Identifique quais possuem adaptadores especializados e quais "
            "podem ser executadas pelo executor genérico. "
            "Não execute nenhuma ferramenta ainda."
        )

        self.assertIn("http_head", answer)
        self.assertIn("Ferramentas locais:", answer)
        self.assertIn("Executáveis sem adaptador especializado (executor genérico):", answer)
        self.assertIn("nmap", answer)
        self.assertIn("Burp Proxy: executável encontrado", answer)
        self.assertIn("listener 127.0.0.1:8080 inativo", answer)
        self.assertIn("Pesquisa web: disponível via Tavily", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="capability_inventory_reported",
            operation_ids=[],
        )

    def test_capability_inventory_reports_a_named_generic_executable(self):
        self.runtime.executable_catalog["sqlmap"] = {
            "path": "/usr/bin/sqlmap",
            "real_path": "/usr/share/sqlmap/sqlmap.py",
            "fingerprint": "test-fingerprint",
            "capability": "",
            "status": "discovered",
        }

        with patch(
            "agent.runtime.discover_executable_catalog",
            return_value=self.runtime.executable_catalog.copy(),
        ):
            answer = self.runtime.handle_message(
                "Liste as ferramentas descobertas nesta sessão. Identifique o SQLMap e informe "
                "o caminho do executável, se possui adaptador especializado e se está disponível "
                "pelo executor genérico. Não execute nenhuma ferramenta."
            )

        self.assertIn("sqlmap", answer)
        self.assertIn("caminho no PATH: /usr/bin/sqlmap", answer)
        self.assertIn("caminho real: /usr/share/sqlmap/sqlmap.py", answer)
        self.assertIn("adaptador especializado: não", answer)
        self.assertIn("executor genérico: sim", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()

    def test_agent_identity_is_deterministic_without_ollama_or_tool_execution(self):
        answer = self.runtime.handle_message("Quem é você?")
        self.assertIn("Caramelo", answer)
        self.assertIn("Kali Linux", answer)
        self.assertIn("pentest", answer)
        self.assertIn("Ollama", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response", content=answer,
            status="agent_identity_reported", operation_ids=[],
        )

    def test_local_documentation_request_is_deterministic_and_never_runs_sqlmap(self):
        catalog = {
            "sqlmap": {
                "path": "/usr/bin/sqlmap",
                "real_path": "/usr/share/sqlmap/sqlmap.py",
                "fingerprint": "sqlmap-fingerprint",
                "capability": "",
                "status": "discovered",
            }
        }
        metadata = {
            "name": "sqlmap",
            "path": "/usr/bin/sqlmap",
            "real_path": "/usr/share/sqlmap/sqlmap.py",
            "package": "sqlmap",
            "version": "1.10.12-1",
            "package_description": "Automatic SQL injection and database takeover tool",
            "man_page_path": "/usr/share/man/man1/sqlmap.1.gz",
            "documented_description": "sqlmap automates SQL injection detection and database takeover.",
            "documented_synopsis": "sqlmap [options]",
            "sources": ["local_package_database", "local_man_page"],
            "execution_performed": False,
        }
        docs = {
            "ok": True,
            "documents_scanned": 120,
            "match_count": 1,
            "results": [{
                "path": "/usr/share/doc/sqlmap/README.md",
                "excerpts": ["Usage and supported techniques."],
            }],
            "execution_performed": False,
        }
        with patch("agent.runtime.discover_executable_catalog", return_value=catalog), \
             patch("agent.runtime.inspect_local_tool", return_value=metadata) as inspect, \
             patch("agent.runtime.search_local_documentation", return_value=docs) as search:
            answer = self.runtime.handle_message(
                "Consulte a documentação local do sqlmap. Explique para que serve e como funciona. "
                "Não inicie o executável sqlmap e não faça varreduras."
            )
        self.assertIn("DOCUMENTAÇÃO LOCAL — sqlmap", answer)
        self.assertIn("Automatic SQL injection", answer)
        self.assertIn("/usr/share/man/man1/sqlmap.1.gz", answer)
        self.assertIn("/usr/share/doc/sqlmap/README.md", answer)
        self.assertIn("O executável não foi iniciado", answer)
        self.assertFalse(AgentRuntime._is_web_research_only_request(
            "Consulte a documentação local do sqlmap. Não faça varreduras."
        ))
        inspect.assert_called_once()
        search.assert_called_once_with("sqlmap", max_results=20)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response", content="Documentação local consultada.",
            status="local_tool_documentation_reported", name="sqlmap",
            operation_id=ANY, execution_performed=False, operation_ids=[],
        )

    def test_named_tool_identification_is_deterministic_and_never_calls_model_or_binary(self):
        self.runtime.executable_catalog["sqlmap"] = {
            "path": "/usr/bin/sqlmap", "real_path": "/usr/share/sqlmap/sqlmap.py",
            "fingerprint": "sqlmap-test", "capability": "", "status": "discovered",
        }
        metadata = {
            "name": "sqlmap", "path": "/usr/bin/sqlmap",
            "real_path": "/usr/share/sqlmap/sqlmap.py", "fingerprint": "sqlmap-test",
            "capability": None, "catalog_status": "discovered",
            "package": "sqlmap", "version": "1.10.12+stable-1",
            "sources": ["local_package_database"],
            "confidence": "medium", "execution_performed": False,
        }
        with patch(
            "agent.runtime.discover_executable_catalog",
            return_value=self.runtime.executable_catalog.copy(),
        ), patch("agent.runtime.inspect_local_tool", return_value=metadata) as inspect:
            answer = self.runtime.handle_message(
                "Informe caminho, versão nos metadados locais, adaptador especializado "
                "e executor genérico para SQLMap. Não execute o SQLMap."
            )
        self.assertIn("Caminho no PATH: /usr/bin/sqlmap", answer)
        self.assertIn("Caminho real: /usr/share/sqlmap/sqlmap.py", answer)
        self.assertIn("Versão do pacote (dpkg): 1.10.12+stable-1", answer)
        self.assertIn("Adaptador especializado: não", answer)
        self.assertIn("Executor genérico: sim", answer)
        inspect.assert_called_once()
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response", content=answer,
            status="local_tool_identification_reported",
            operation_id=ANY, operation_ids=[],
        )

    def test_runtime_uses_explicit_searxng_provider_and_configured_endpoint(self):
        from dataclasses import replace
        configuration = replace(
            self.settings,
            tavily_api_key=None,
            web_search_provider="searxng",
            searxng_url="http://127.0.0.1:8080",
        )
        with patch("agent.runtime.discover_available_tools", return_value={}):
            runtime = AgentRuntime(configuration)
        runtime.audit = Mock()
        expected = [{
            "title": "Official documentation",
            "url": "https://example.org/docs",
            "snippet": "Reference",
        }]
        with patch("agent.runtime.search_web", return_value=expected) as search:
            result = runtime._execute_web_research(
                "web_search", {"query": "official documentation"}, "operation-searxng"
            )
        self.assertTrue(result["ok"])
        self.assertEqual(runtime.web_search_provider, "searxng")
        search.assert_called_once_with(
            "official documentation",
            max_results=20,
            api_key=None,
            provider="searxng",
            searxng_url="http://127.0.0.1:8080",
        )
        runtime.audit.record.assert_any_call(
            "web_search_started",
            operation_id="operation-searxng",
            query="official documentation",
            max_results=20,
            provider="searxng",
            read_only=True,
        )
        runtime.audit.record.assert_any_call(
            "web_search_completed",
            operation_id="operation-searxng",
            provider="searxng",
            result_count=1,
            results=expected,
            read_only=True,
        )

    def test_web_capabilities_are_available_without_tavily_key(self):
        configuration = load_settings(
            config_path=Path(self.temp_dir.name) / "missing.toml",
            environ={},
            overrides={"audit_directory": Path(self.temp_dir.name) / "audit-no-key",
                       "allowed_targets": ("192.168.56.102",),
                       "tavily_api_key": None},
        )
        with patch("agent.runtime.discover_available_tools", return_value={}):
            runtime = AgentRuntime(configuration)

        self.assertTrue(runtime.internet_enabled)
        self.assertEqual(runtime.web_search_provider, "duckduckgo_html")
        self.assertIn("DuckDuckGo HTML", runtime.messages[0]["content"])
        definitions = ollama_tool_definitions(runtime.available_tools,
                                               internet_enabled=runtime.internet_enabled)
        names = [item["function"]["name"] for item in definitions]
        self.assertIn("web_search", names)
        self.assertIn("web_fetch", names)

    def test_system_context_contains_discovered_capability_inventory(self):
        system_content = self.runtime.messages[0]["content"]

        self.assertIn("Capacidades descobertas nesta sessão", system_content)
        self.assertIn("http_head", system_content)
        self.assertIn("nmap", system_content)

    @patch("agent.runtime.build_command")
    def test_undiscovered_capability_is_blocked_before_build_or_execution(self, build):
        self.runtime.available_tools = {"http_head": self.runtime.available_tools["http_head"]}

        result = self.runtime._execute_tool_call(self._call(tool="nmap"))

        self.assertTrue(result["blocked"])
        self.assertIn("não descoberta", result["error"])
        build.assert_not_called()
        self.runtime.executor.execute.assert_not_called()

    @patch("agent.runtime.search_web", return_value=[
        {"title": "Official docs", "url": "https://example.org/docs", "snippet": "Reference"}
    ])
    def test_web_search_records_results_and_allows_followup_fetch(self, search):
        result = self.runtime._execute_web_research(
            "web_search", {"query": "official documentation"}, "search-op"
        )

        self.assertTrue(result["ok"])
        self.assertEqual(result["results"][0]["title"], "Official docs")
        self.assertIn("https://example.org/docs", self.runtime._known_web_urls)
        search.assert_called_once_with("official documentation", max_results=20, api_key="tvly-test-key",
                                       provider="tavily", searxng_url=None)
        self.runtime.audit.record.assert_any_call(
            "web_search_completed", operation_id="search-op", provider="tavily",
            result_count=1, results=result["results"], read_only=True,
        )

    @patch("agent.runtime.fetch_web_page", return_value={
        "url": "https://example.org/docs", "content": "Documentation text", "truncated": False
    })
    def test_web_fetch_only_opens_a_url_returned_by_search(self, fetch):
        self.runtime._known_web_urls.add("https://example.org/docs")
        result = self.runtime._execute_web_research(
            "web_fetch", {"url": "https://example.org/docs"}, "fetch-op"
        )

        self.assertTrue(result["ok"])
        self.assertIn("Documentation text", result["content"])
        fetch.assert_called_once_with("https://example.org/docs")

    @patch("agent.runtime.fetch_web_page")
    def test_web_fetch_blocks_arbitrary_url_not_found_in_search_results(self, fetch):
        result = self.runtime._execute_web_research(
            "web_fetch", {"url": "https://internal.example/"}, "fetch-op"
        )

        self.assertTrue(result["blocked"])
        fetch.assert_not_called()

    @patch("agent.runtime.search_web")
    def test_web_research_respects_local_disable_setting(self, search):
        self.runtime.internet_enabled = False
        result = self.runtime._execute_web_research(
            "web_search", {"query": "documentation"}, "search-op"
        )

        self.assertTrue(result["blocked"])
        search.assert_not_called()

    @patch("agent.runtime.search_web", return_value=[
        {"title": "Official docs", "url": "https://example.org/docs", "snippet": "Reference"}
    ])
    def test_agent_can_decide_to_search_web_and_continue_with_evidence(self, search):
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant", "content": "", "tool_calls": [{
                    "function": {"name": "web_search", "arguments": {
                        "query": "official security tool documentation"
                    }}
                }]
            },
            {"role": "assistant", "content": "A documentação oficial confirma a solução.", "tool_calls": []},
        ]

        answer = self.runtime.handle_message("Investigue a solução para esse problema técnico.")

        self.assertIn("documentação oficial", answer)
        search.assert_called_once_with("official security tool documentation", max_results=20, api_key="tvly-test-key",
                                       provider="tavily", searxng_url=None)
        self.assertEqual(self.runtime.client.chat.call_count, 2)
        tool_messages = [message for message in self.runtime.messages if message.get("role") == "tool"]
        self.assertEqual(tool_messages[0]["tool_name"], "web_search")
        self.assertIn("https://example.org/docs", tool_messages[0]["content"])

    @patch("agent.runtime.fetch_web_page", return_value={
        "url": "https://example.org/docs", "content": "Manual oficial", "truncated": False
    })
    @patch("agent.runtime.search_web", return_value=[
        {"title": "Official docs", "url": "https://example.org/docs", "snippet": "Reference"}
    ])
    def test_agent_can_search_then_read_a_returned_public_source(self, search, fetch):
        self.runtime.client.chat.side_effect = [
            {"role": "assistant", "content": "", "tool_calls": [{
                "function": {"name": "web_search", "arguments": {"query": "official manual"}}
            }]},
            {"role": "assistant", "content": "", "tool_calls": [{
                "function": {"name": "web_fetch", "arguments": {"url": "https://example.org/docs"}}
            }]},
            {"role": "assistant", "content": "O manual oficial descreve a configuração.", "tool_calls": []},
        ]

        answer = self.runtime.handle_message("Encontre e consulte o manual oficial.")

        self.assertIn("manual oficial", answer)
        search.assert_called_once()
        fetch.assert_called_once_with("https://example.org/docs")
        self.assertEqual(self.runtime.client.chat.call_count, 3)
        names = [message.get("tool_name") for message in self.runtime.messages if message.get("role") == "tool"]
        self.assertEqual(names, ["web_search", "web_fetch"])

    def test_agent_switches_tools_autonomously_after_observing_first_result(self):
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant", "content": "", "tool_calls": [{
                    "function": {"name": "run_security_tool", "arguments": {
                        "tool": "http_head",
                        "target": "192.168.56.102",
                        "rationale": "Confirmar a resposta HTTP antes de identificar tecnologias.",
                    }}
                }]
            },
            {
                "role": "assistant", "content": "", "tool_calls": [{
                    "function": {"name": "run_security_tool", "arguments": {
                        "tool": "whatweb",
                        "target": "192.168.56.102",
                        "rationale": "A resposta HTTP confirmou um serviço; identificar tecnologias expostas.",
                    }}
                }]
            },
            {"role": "assistant", "content": "A análise identificou a resposta HTTP e as tecnologias reportadas."},
        ]
        from security.policy import RiskLevel
        self.runtime.executor.execute.side_effect = [
            SimpleNamespace(
                command=("/usr/bin/curl", "--head"), return_code=0,
                timed_out=False, stdout="HTTP/1.1 200 OK", stderr="",
                duration_seconds=0.2,
            ),
            SimpleNamespace(
                command=("/usr/bin/whatweb",), return_code=0,
                timed_out=False, stdout="Apache[2.4]", stderr="",
                duration_seconds=0.3,
            ),
        ]

        with patch("agent.runtime.build_command") as build:
            build.side_effect = [
                (["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW),
                (["/usr/bin/whatweb"], "192.168.56.102", RiskLevel.LOW),
            ]
            answer = self.runtime.handle_message(
                "Faça reconhecimento do alvo autorizado 192.168.56.102."
            )

        self.assertIn("Análise do agente:", answer)
        self.assertIn("HTTP/1.1 200 OK", answer)
        self.assertIn("Apache", answer)
        self.assertEqual(self.runtime.executor.execute.call_count, 2)
        self.assertEqual(self.runtime.client.chat.call_count, 3)
        self.runtime.audit.record.assert_any_call(
            "plan_replanned",
            plan_id=ANY,
            from_step=1,
            from_capability="http_head",
            from_status="succeeded",
            to_step=2,
            to_capability="whatweb",
            trigger_operation_id=ANY,
            operation_id=ANY,
            rationale="A resposta HTTP confirmou um serviço; identificar tecnologias expostas.",
        )
        selected = [
            call.kwargs for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "plan_step_selected"
        ]
        completed = [
            call.kwargs for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "plan_step_completed"
        ]
        self.assertEqual([item["capability"] for item in selected], ["http_head", "whatweb"])
        self.assertEqual([item["status"] for item in completed], ["succeeded", "succeeded"])
        self.assertEqual(selected[0]["plan_id"], selected[1]["plan_id"])
        self.assertEqual(selected[0]["operation_id"], completed[0]["operation_id"])
        self.assertEqual(selected[1]["operation_id"], completed[1]["operation_id"])

    def test_run_security_tool_schema_accepts_optional_selection_rationale(self):
        definitions = ollama_tool_definitions(self.runtime.available_tools)
        run_definition = next(
            item for item in definitions
            if item["function"]["name"] == "run_security_tool"
        )
        properties = run_definition["function"]["parameters"]["properties"]
        self.assertIn("rationale", properties)
        self.assertNotIn("rationale", run_definition["function"]["parameters"]["required"])

    def _call(self, tool="http_head", target="192.168.56.102", use_burp=None):
        arguments = {"tool": tool, "target": target}
        if use_burp is not None:
            arguments["use_burp"] = use_burp
        return {"function": {"name": "run_security_tool",
                             "arguments": arguments}}

    def test_normalize_typed_string_target_from_model(self):
        arguments = {
            "tool": "http_head",
            "target": {"type": "string", "value": "192.168.56.102"},
            "use_burp": False,
        }

        normalized = self.runtime._normalize_tool_arguments(arguments)

        self.assertEqual(normalized, {
            "tool": "http_head",
            "target": "192.168.56.102",
            "use_burp": False,
        })

    def test_normalize_rejects_malformed_typed_string_target(self):
        malformed_targets = [
            {"type": "integer", "value": "192.168.56.102"},
            {"type": "string", "value": ""},
            {"type": "string", "value": 192},
            {"type": "string", "value": "192.168.56.102", "target": "other"},
        ]

        for target in malformed_targets:
            with self.subTest(target=target):
                self.assertIsNone(self.runtime._normalize_tool_arguments({
                    "tool": "http_head",
                    "target": target,
                    "use_burp": False,
                }))


    @patch("agent.runtime.build_command")
    def test_model_selected_burp_is_forwarded_and_audited(self, build):
        from dataclasses import replace
        from security.policy import RiskLevel

        self.runtime.configuration = replace(self.settings, burp_enabled=True)
        build.return_value = (
            ["/usr/bin/curl", "--proxy", "http://127.0.0.1:8080", "--head"],
            "192.168.56.102", RiskLevel.LOW,
        )
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--proxy", "http://127.0.0.1:8080", "--head"),
            return_code=0, timed_out=False, stdout="HTTP/1.1 200 OK", stderr="",
        )

        result = self.runtime._execute_tool_call(self._call(use_burp=True))

        self.assertTrue(result["ok"])
        build.assert_called_once_with(
            "http_head",
            {"tool": "http_head", "target": "192.168.56.102", "use_burp": True},
            self.settings.allowed_targets,
            proxy_url="http://127.0.0.1:8080",
            engagement_scope=self.settings.engagement_scope,
        )
        self.runtime.executor.execute.assert_called_once_with(
            "http_head",
            {"tool": "http_head", "target": "192.168.56.102", "use_burp": True},
            use_burp=True,
        )
        self.runtime.audit.record.assert_any_call(
            "operation_proposed", operation_id=ANY, tool="http_head",
            target="192.168.56.102", risk="low",
            command=["/usr/bin/curl", "--proxy", "http://127.0.0.1:8080", "--head"],
            use_burp=True,
        )

    @patch("agent.runtime.build_command")
    def test_direct_operation_does_not_audit_stale_burp_listener(self, build):
        from security.policy import RiskLevel

        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW,
        )
        self.runtime.executor.burp = SimpleNamespace(last_status={
            "state": "ready", "host": "127.0.0.1", "port": 8080,
            "source": "existing",
        })
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr="",
        )

        result = self.runtime._execute_tool_call(self._call())

        self.assertTrue(result["ok"])
        events = [
            call for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "burp_proxy_ready"
        ]
        self.assertEqual(events, [])

    def test_model_cannot_enable_burp_when_local_capability_is_disabled(self):
        result = self.runtime._execute_tool_call(self._call(use_burp=True))

        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.assertIn("desabilitado", result["error"])
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "authorization_denied", operation_id=ANY, tool="http_head",
            target="192.168.56.102",
            reason="Burp Proxy solicitado, mas desabilitado na configuração local.",
        )

    def test_non_boolean_burp_selection_is_rejected(self):
        result = self.runtime._execute_tool_call(self._call(use_burp="true"))

        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.assertIn("booleana", result["error"])
        self.runtime.executor.execute.assert_not_called()

    def test_nmap_cannot_be_routed_through_burp(self):
        from dataclasses import replace
        self.runtime.configuration = replace(self.settings, burp_enabled=True)

        result = self.runtime._execute_tool_call(self._call(tool="nmap", use_burp=True))

        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.assertIn("não oferece suporte", result["error"])
        self.runtime.executor.execute.assert_not_called()

    @patch("agent.runtime.build_command")
    def test_out_of_scope_target_is_rejected_before_manual_prompt(self, build):
        build.side_effect = ValueError("Alvo fora do escopo.")
        self.runtime.set_mode(OperationMode.MANUAL)
        with patch("builtins.input") as prompt:
            result = self.runtime._execute_tool_call(self._call(target="192.168.56.103"))
        self.assertTrue(result["blocked"])
        prompt.assert_not_called()
        self.runtime.executor.execute.assert_not_called()

    @patch("agent.runtime.build_command")
    def test_duplicate_tool_target_operation_is_blocked_within_same_session(self, build):
        from security.policy import RiskLevel
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )

        first = self.runtime._execute_tool_call(self._call())
        second = self.runtime._execute_tool_call(self._call())

        self.assertTrue(first["ok"])
        self.assertTrue(second["blocked"])
        self.assertIn("já foi executada nesta sessão", second["error"])
        self.runtime.executor.execute.assert_called_once_with(
            "http_head", {"tool": "http_head", "target": "192.168.56.102"},
            use_burp=False,
        )
        rejected = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_rejected"
                    and call.kwargs.get("reason") == "duplicate_operation_same_session"]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(str(UUID(rejected[0]["operation_id"])), rejected[0]["operation_id"])

    @patch("agent.runtime.build_command")
    def test_operation_id_is_shared_by_proposal_authorization_and_execution_events(self, build):
        from security.policy import RiskLevel
        build.return_value = (["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )

        result = self.runtime._execute_tool_call(self._call())
        self.assertTrue(result["ok"])
        operation_id = result["operation_id"]
        self.assertEqual(str(UUID(operation_id)), operation_id)
        correlated = [
            call for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] in {
                "operation_proposed", "authorization_decision",
                "execution_started", "execution_completed",
            }
        ]
        self.assertEqual(len(correlated), 4)
        self.assertTrue(all(call.kwargs["operation_id"] == operation_id for call in correlated))

    @patch("agent.runtime.build_command")
    def test_approved_operation_executes_and_returns_observed_result(self, build):
        from security.policy import RiskLevel
        build.return_value = (["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr="")
        result = self.runtime._execute_tool_call(self._call())
        self.assertTrue(result["ok"])
        self.assertEqual(result["stdout"], "HTTP/1.1 200 OK")
        self.runtime.executor.execute.assert_called_once()

    @patch("agent.runtime.build_command")
    def test_executor_os_error_is_audited_as_correlated_execution_failure(self, build):
        from security.policy import RiskLevel
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.executor.execute.side_effect = OSError(
            "Falha controlada ao iniciar o processo."
        )

        answer = self.runtime.handle_message(
            "Use apenas http_head no alvo 192.168.56.102."
        )

        self.assertIn("A execução de 'http_head' falhou", answer)
        self.assertIn("Falha controlada ao iniciar o processo.", answer)
        events = [
            call for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] in {
                "tool_call_received", "operation_proposed", "authorization_decision",
                "execution_started", "execution_failed", "execution_completed",
                "assistant_response",
            }
        ]
        names = [call.args[0] for call in events]
        self.assertEqual(names, [
            "tool_call_received", "operation_proposed", "authorization_decision",
            "execution_started", "execution_failed", "assistant_response",
        ])
        operation_id = events[0].kwargs["operation_id"]
        self.assertEqual(str(UUID(operation_id)), operation_id)
        self.assertTrue(all(
            call.kwargs["operation_id"] == operation_id for call in events
        ))
        self.assertTrue(events[2].kwargs["allowed"])
        self.assertEqual(
            events[4].kwargs["error"],
            "Falha controlada ao iniciar o processo.",
        )
        self.assertEqual(
            events[5].kwargs["status"],
            "explicit_operator_tool_failed",
        )
        self.runtime.executor.execute.assert_called_once_with(
            "http_head", {"tool": "http_head", "target": "192.168.56.102"},
            use_burp=False,
        )

    def test_oversized_prompt_is_rejected_before_model_or_tool_execution(self):
        from dataclasses import replace
        self.runtime.configuration = replace(self.settings, max_input_chars=20)
        answer = self.runtime.handle_message("x" * 21)
        self.assertIn("limite configurado: 20", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_called_once_with(
            "user_request_rejected",
            reason="input_too_large",
            input_chars=21,
            max_input_chars=20,
        )
    def test_multiple_tool_calls_execute_only_first(self):
        self.runtime.client.chat.side_effect = [
            {"role": "assistant", "content": "", "tool_calls": [
                self._call(), self._call(tool="whatweb")
            ]},
            {"role": "assistant", "content": "Análise concluída."},
        ]
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl",), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr="")
        with patch("agent.runtime.build_command") as build:
            from security.policy import RiskLevel
            build.return_value = (["/usr/bin/curl"], "192.168.56.102", RiskLevel.LOW)
            answer = self.runtime.handle_message("Faça reconhecimento do alvo autorizado.")
        self.assertIn("Análise do agente:\nAnálise concluída.", answer)
        self.assertIn("http_head", answer)
        self.assertIn("HTTP/1.1 200 OK", answer)
        self.runtime.executor.execute.assert_called_once()
        self.assertEqual(self.runtime.client.chat.call_count, 2)
        tool_messages = [m for m in self.runtime.messages if m.get("role") == "tool"]
        self.assertEqual(len(tool_messages), 2)
        first_tool_result = json.loads(tool_messages[0]["content"])
        self.assertEqual(first_tool_result["stdout"], "HTTP/1.1 200 OK")
        # call_args mantém referência à lista mutável; o primeiro resultado está em -3.
        self.assertEqual(self.runtime.messages[-3]["role"], "tool")
        self.assertEqual(json.loads(self.runtime.messages[-3]["content"])["stdout"],
                         "HTTP/1.1 200 OK")
        received_events = [call.kwargs for call in self.runtime.audit.record.call_args_list
                           if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received_events), 2)
        self.assertTrue(received_events[0]["accepted_for_validation"])
        self.assertFalse(received_events[1]["accepted_for_validation"])
        self.assertEqual(received_events[1]["arguments"]["tool"], "whatweb")
        self.assertNotEqual(received_events[0]["operation_id"], received_events[1]["operation_id"])
        lifecycle = [call.kwargs for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] in {
                         "operation_proposed", "authorization_decision",
                         "execution_started", "execution_completed",
                     }]
        self.assertEqual(len(lifecycle), 4)
        self.assertTrue(all(
            event["operation_id"] == received_events[0]["operation_id"]
            for event in lifecycle
        ))

    def test_explicit_tool_constraint_prevents_model_substitution(self):
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": [self._call(tool="nikto")]
        }
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )
        request = ("Verifique HTTP em 192.168.56.102. Use apenas http_head. "
                   "Não execute outras ferramentas.")
        with patch("builtins.input", return_value="n") as prompt:
            answer = self.runtime.handle_message(request)
        self.assertIn("Operação recusada pelo usuário", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        prompt.assert_called_once()
        received = [call for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].kwargs["arguments"]["tool"], "http_head")
        self.assertTrue(received[0].kwargs["accepted_for_validation"])
        responses = [call.kwargs for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] == "assistant_response"]
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["status"], "explicit_operator_tool_blocked")
        self.assertEqual(responses[0]["operation_id"], received[0].kwargs["operation_id"])

    @patch("agent.runtime.build_command")
    def test_generic_manual_tool_refusal_correlates_assistant_response(self, build):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "",
            "tool_calls": [self._call()],
        }

        with patch("builtins.input", return_value="n"):
            answer = self.runtime.handle_message(
                "Faça uma verificação HTTP no alvo autorizado."
            )

        self.assertIn("Operação recusada pelo usuário", answer)
        self.runtime.executor.execute.assert_not_called()
        events = [
            call for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] in {
                "tool_call_received", "operation_proposed",
                "authorization_decision", "execution_started",
                "execution_completed", "assistant_response",
            }
        ]
        received = next(call.kwargs for call in events
                        if call.args[0] == "tool_call_received")
        decision = next(call.kwargs for call in events
                        if call.args[0] == "authorization_decision")
        response = next(call.kwargs for call in events
                        if call.args[0] == "assistant_response")
        operation_id = received["operation_id"]
        self.assertEqual(decision["operation_id"], operation_id)
        self.assertFalse(decision["allowed"])
        self.assertEqual(response["operation_id"], operation_id)
        self.assertEqual(response["operation_ids"], [operation_id])
        self.assertEqual(response["status"], "tool_execution_blocked")
        event_names = [call.args[0] for call in events]
        self.assertNotIn("execution_started", event_names)
        self.assertNotIn("execution_completed", event_names)

    def test_explicit_tool_constraint_accepts_matching_tool(self):
        self.assertEqual(
            self.runtime._explicit_tool_constraint(
                "Verifique o alvo. Use apenas http_head. Não execute outras ferramentas."
            ),
            "http_head",
        )

    def test_explicit_tool_constraint_detects_tool_named_as_requested_method(self):
        self.assertEqual(
            self.runtime._explicit_tool_constraint(
                "Descubra as portas de 192.168.56.102 usando o Nmap"
            ),
            "nmap",
        )

    def test_explicit_tool_and_target_execute_without_model_tool_call(self):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/nmap", "-sT", "-sV"),
            return_code=0,
            timed_out=False,
            stdout="<nmaprun><host><status state=\"up\"/>"
                  "<address addr=\"192.168.56.102\" addrtype=\"ipv4\"/>"
                  "<ports><port protocol=\"tcp\" portid=\"22\">"
                  "<state state=\"open\"/><service name=\"ssh\"/>"
                  "</port></ports></host></nmaprun>",
            stderr="",
        )
        with patch("agent.runtime.build_command") as build, \
             patch("builtins.input", return_value="s") as prompt:
            build.return_value = (
                ["/usr/bin/nmap", "-sT", "-sV"],
                "192.168.56.102",
                RiskLevel.MEDIUM,
            )
            answer = self.runtime.handle_message(
                "Use apenas nmap no alvo 192.168.56.102 para identificar as portas abertas."
            )

        self.assertIn("foi executada; código de saída: 0.", answer)
        self.assertIn("| PORTA | SERVIÇO", answer)
        self.assertIn("| 22", answer)
        self.runtime.client.chat.assert_not_called()
        prompt.assert_called_once()
        self.runtime.executor.execute.assert_called_once_with(
            "nmap", {"tool": "nmap", "target": "192.168.56.102"},
            use_burp=False,
        )
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["arguments"]["tool"], "nmap")
        self.assertEqual(str(UUID(received[0]["operation_id"])), received[0]["operation_id"])
        lifecycle = [call.kwargs["operation_id"] for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] in {
                         "operation_proposed", "authorization_decision",
                         "execution_started", "execution_completed",
                     }]
        self.assertEqual(lifecycle, [received[0]["operation_id"]] * 4)

    def test_explicit_whatweb_and_target_execute_without_model_tool_call(self):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/whatweb", "--color=never"),
            return_code=0,
            timed_out=False,
            stdout="http://192.168.56.102 [200 OK] Apache[2.2.14], PHP[5.3.2]",
            stderr="",
            duration_seconds=0.8,
        )
        with patch("agent.runtime.build_command") as build, \
             patch("builtins.input", return_value="s") as prompt:
            build.return_value = (
                ["/usr/bin/whatweb", "--color=never"],
                "192.168.56.102",
                RiskLevel.LOW,
            )
            answer = self.runtime.handle_message(
                "Identifique as tecnologias web de 192.168.56.102 usando whatweb."
            )

        self.assertIn("foi executada; código de saída: 0.", answer)
        self.assertIn("Apache", answer)
        self.assertIn("PHP", answer)
        self.runtime.client.chat.assert_not_called()
        prompt.assert_called_once()
        self.runtime.executor.execute.assert_called_once_with(
            "whatweb", {"tool": "whatweb", "target": "192.168.56.102"},
            use_burp=False,
        )
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["arguments"]["tool"], "whatweb")
        self.assertEqual(str(UUID(received[0]["operation_id"])), received[0]["operation_id"])
        lifecycle = [call.kwargs["operation_id"] for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] in {
                         "operation_proposed", "authorization_decision",
                         "execution_started", "execution_completed",
                     }]
        self.assertEqual(lifecycle, [received[0]["operation_id"]] * 4)

    def test_explicit_nikto_and_target_execute_without_model_tool_call(self):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/nikto", "-host", "http://192.168.56.102"),
            return_code=0,
            timed_out=False,
            stdout="+ Server: Apache/2.2.14\n+ /: X-Frame-Options header is not present.",
            stderr="",
            duration_seconds=2.1,
        )
        with patch("agent.runtime.build_command") as build, \
             patch("builtins.input", return_value="s") as prompt:
            build.return_value = (
                ["/usr/bin/nikto", "-host", "http://192.168.56.102"],
                "192.168.56.102",
                RiskLevel.MEDIUM,
            )
            answer = self.runtime.handle_message(
                "Faça uma avaliação de segurança do servidor web em "
                "192.168.56.102 usando nikto."
            )

        self.assertIn("foi executada; código de saída: 0.", answer)
        self.assertIn("X-Frame-Options header is not present", answer)
        self.runtime.client.chat.assert_not_called()
        prompt.assert_called_once()
        self.runtime.executor.execute.assert_called_once_with(
            "nikto", {"tool": "nikto", "target": "192.168.56.102"},
            use_burp=False,
        )
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["arguments"]["tool"], "nikto")
        self.assertEqual(str(UUID(received[0]["operation_id"])), received[0]["operation_id"])
        lifecycle = [call.kwargs["operation_id"] for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] in {
                         "operation_proposed", "authorization_decision",
                         "execution_started", "execution_completed",
                     }]
        self.assertEqual(lifecycle, [received[0]["operation_id"]] * 4)

    def test_explicit_tool_and_target_still_require_manual_approval(self):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        with patch("agent.runtime.build_command") as build, \
             patch("builtins.input", return_value="n") as prompt:
            build.return_value = (
                ["/usr/bin/nmap", "-sT", "-sV"],
                "192.168.56.102",
                RiskLevel.MEDIUM,
            )
            answer = self.runtime.handle_message(
                "Use apenas nmap no alvo 192.168.56.102 para identificar as portas abertas."
            )

        self.assertIn("não foi executada", answer)
        self.runtime.client.chat.assert_not_called()
        prompt.assert_called_once()
        self.runtime.executor.execute.assert_not_called()
        decisions = [call.kwargs for call in self.runtime.audit.record.call_args_list
                     if call.args and call.args[0] == "authorization_decision"]
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["tool"], "nmap")
        self.assertFalse(decisions[0]["allowed"])
        self.assertTrue(decisions[0]["operation_id"])
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            operation_id=ANY,
            content=answer,
            status="explicit_operator_tool_blocked",
        )

    def test_nested_target_arguments_are_normalized_before_authorization(self):
        from security.policy import RiskLevel
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": [{
                "function": {
                    "name": "run_security_tool",
                    "arguments": {
                        "target": {"target": "192.168.56.102", "tool": "http_head"},
                        "tool": "http_head",
                    },
                }
            }],
        }
        build_command = patch("agent.runtime.build_command")
        with build_command as build:
            build.return_value = (
                ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
            )
            self.runtime.executor.execute.return_value = SimpleNamespace(
                command=("/usr/bin/curl", "--head"), return_code=0,
                timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
            )
            answer = self.runtime.handle_message(
                "Verifique se o serviço HTTP do alvo 192.168.56.102 está respondendo. "
                "Use apenas http_head. Não execute outras ferramentas."
            )
        self.assertIn("HTTP/1.1 200 OK", answer)
        self.runtime.executor.execute.assert_called_once_with(
            "http_head", {"target": "192.168.56.102", "tool": "http_head"},
            use_burp=False,
        )

    def test_confirmation_inherits_last_explicit_tool_and_target(self):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        with patch("agent.runtime.build_command") as build, \
             patch("builtins.input", return_value="n") as prompt:
            build.return_value = (
                ["/usr/bin/nmap", "-sT", "-sV"],
                "192.168.56.102",
                RiskLevel.MEDIUM,
            )
            first = self.runtime.handle_message(
                "Descubra as portas de 192.168.56.102 usando o Nmap"
            )
            second = self.runtime.handle_message("ok faça isso")
        self.assertIn("Operação recusada pelo usuário", first)
        self.assertIn("Operação recusada pelo usuário", second)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        self.assertEqual(prompt.call_count, 2)
        inherited = [
            call for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "operator_constraint_inherited"
        ]
        self.assertEqual(len(inherited), 1)
        self.assertEqual(inherited[0].kwargs["required_tool"], "nmap")
        self.assertEqual(inherited[0].kwargs["explicit_target"], "192.168.56.102")

    def test_conflicting_nested_tool_arguments_are_rejected_before_manual_prompt(self):
        self.runtime.set_mode(OperationMode.MANUAL)
        result = self.runtime._execute_tool_call({
            "function": {
                "name": "run_security_tool",
                "arguments": {
                    "tool": "http_head",
                    "target": {"tool": "nmap", "target": "192.168.56.102"},
                },
            },
        })
        self.assertTrue(result["blocked"])
        self.assertIn("ambíguos", result["error"])
        self.runtime.executor.execute.assert_not_called()

    def test_malformed_json_arguments_are_not_filled_from_operator_constraints(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": [{
                "function": {
                    "name": "run_security_tool",
                    "arguments": "{invalid",
                }
            }],
        }
        answer = self.runtime.handle_message(
            "Verifique HTTP. Use apenas http_head."
        )
        self.assertIn("formato inválido", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "tool_call_rejected",
            reason="malformed_tool_arguments",
            tool_call_index=0,
        )

    @patch("agent.runtime.build_command")
    def test_manual_mode_still_requires_explicit_approval(self, build):
        from security.policy import RiskLevel
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": [self._call()]
        }
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )
        with patch("builtins.input", return_value="s") as prompt:
            answer = self.runtime.handle_message(
                "Verifique HTTP em 192.168.56.102 usando http_head."
            )
        self.assertIn("HTTP/1.1 200 OK", answer)
        prompt.assert_called_once()
        self.runtime.executor.execute.assert_called_once()

    def test_nmap_xml_output_is_formatted_as_a_readable_summary(self):
        xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="192.168.56.102" addrtype="ipv4"/>
            <ports>
              <extraports state="closed" count="92"/>
              <port protocol="tcp" portid="22"><state state="open"/>
                <service name="ssh" product="OpenSSH" version="5.3p1"/>
              </port>
              <port protocol="tcp" portid="8080"><state state="open"/>
                <service name="http" product="Apache Tomcat/Coyote JSP engine"/>
              </port>
            </ports>
          </host>
          <runstats><finished elapsed="92.01"/></runstats>
        </nmaprun>"""
        result = AgentRuntime._format_constrained_tool_result("nmap", {
            "return_code": 0, "stdout": xml, "stderr": "", "timed_out": False,
        })
        self.assertIn("Alvo: 192.168.56.102", result)
        self.assertIn("2 abertas · 92 fechadas", result)
        self.assertIn("OpenSSH 5.3p1", result)
        self.assertIn("Apache Tomcat/Coyote JSP engine", result)
        self.assertNotIn("<nmaprun>", result)
        self.assertIn("| PORTA | SERVIÇO", result)
        self.assertIn("| 22    | ssh", result)
        self.assertIn("\nStatus:", result)
        self.assertIn("\n+-------+---------+", result)
        self.assertIn("\n| 22    | ssh", result)
        self.assertIn("\n| 8080  | http", result)

    def test_http_head_output_is_formatted_as_status_and_header_table(self):
        result = AgentRuntime._format_constrained_tool_result("http_head", {
            "ok": True, "target": "http://192.168.56.102/", "risk": "low",
            "return_code": 0, "timed_out": False, "duration_seconds": 0.42,
            "stdout": "HTTP/1.1 200 OK\r\nServer: Apache/2.2.14\r\nContent-Type: text/html",
            "stderr": "",
        })
        self.assertIn("target:   http://192.168.56.102/", result)
        self.assertIn("status:   SUCESSO", result)
        self.assertIn("Status HTTP: HTTP/1.1 200 OK", result)
        self.assertIn("| Server", result)
        self.assertIn("Apache/2.2.14", result)

    def test_whatweb_output_is_formatted_as_technology_table(self):
        result = AgentRuntime._format_constrained_tool_result("whatweb", {
            "ok": True, "target": "192.168.56.102", "risk": "low",
            "return_code": 0, "timed_out": False, "duration_seconds": 1.2,
            "stdout": "http://192.168.56.102 [200 OK] Apache[2.2.14], PHP[5.3.2]",
            "stderr": "",
        })
        self.assertIn("Status HTTP: 200 OK", result)
        self.assertIn("| Apache", result)
        self.assertIn("2.2.14", result)
        self.assertIn("| PHP", result)

    def test_nikto_output_is_formatted_as_findings_table(self):
        result = AgentRuntime._format_constrained_tool_result("nikto", {
            "ok": True, "target": "http://192.168.56.102", "risk": "medium",
            "return_code": 0, "timed_out": False, "duration_seconds": 2.4,
            "stdout": "+ Server: Apache/2.2.14\n+ /: X-Frame-Options header is not present.\n- Nikto v2.5.0",
            "stderr": "",
        })
        self.assertIn("Linhas reportadas pelo Nikto: 3", result)
        self.assertIn("| TIPO", result)
        self.assertIn("X-Frame-Options header is not present", result)

    def test_execute_tool_call_marks_nikto_as_partial_on_tool_reported_limit(self):
        from tools.executor import ExecutionResult
        self.runtime.set_mode(OperationMode.MANUAL)
        self.runtime.executor.execute.return_value = ExecutionResult(
            command=("/usr/bin/nikto", "-host", "http://192.168.56.102"),
            return_code=0,
            stdout=(
                "+ Server: Apache/2.2.14\n"
                "+ Scan terminated: 1 error and 39 items reported on the remote host\n"
                "+ ERROR: Host maximum execution time of 120 seconds reached"
            ),
            stderr="",
            timed_out=False,
            duration_seconds=123.38,
        )
        with patch("agent.runtime.build_command") as build:
            from security.policy import RiskLevel
            build.return_value = (
                ["/usr/bin/nikto", "-host", "http://192.168.56.102"],
                "192.168.56.102",
                RiskLevel.MEDIUM,
            )
            with patch("builtins.input", return_value="s"):
                result = self.runtime._execute_tool_call({
                    "function": {
                        "name": "run_security_tool",
                        "arguments": {
                            "tool": "nikto",
                            "target": "192.168.56.102",
                        },
                    },
                })

        self.assertFalse(result["ok"])
        self.assertTrue(result["partial"])
        self.assertEqual(result["return_code"], 0)
        self.runtime.audit.record.assert_any_call(
            "execution_completed",
            operation_id=ANY,
            tool="nikto",
            target="192.168.56.102",
            command=["/usr/bin/nikto", "-host", "http://192.168.56.102"],
            return_code=0,
            timed_out=False,
            partial=True,
            duration_seconds=123.38,
            stdout=(
                "+ Server: Apache/2.2.14\n"
                "+ Scan terminated: 1 error and 39 items reported on the remote host\n"
                "+ ERROR: Host maximum execution time of 120 seconds reached"
            ),
            stderr="",
            use_burp=False,
        )

    @patch("agent.runtime.build_command")
    def test_execution_duration_is_persisted_in_audit_event(self, build):
        from security.policy import RiskLevel
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"),
            return_code=0,
            timed_out=False,
            stdout="HTTP/1.1 200 OK",
            stderr="",
            duration_seconds=0.25,
        )

        result = self.runtime._execute_tool_call(self._call())

        self.assertTrue(result["ok"])
        self.runtime.audit.record.assert_any_call(
            "execution_completed",
            operation_id=ANY,
            tool="http_head",
            target="192.168.56.102",
            command=["/usr/bin/curl", "--head"],
            return_code=0,
            timed_out=False,
            partial=False,
            duration_seconds=0.25,
            stdout="HTTP/1.1 200 OK",
            stderr="",
            use_burp=False,
        )

    def test_nikto_timeout_marker_is_reported_as_partial_even_with_zero_exit_code(self):
        raw = (
            "+ Server: Apache/2.2.14\n"
            "+ /: Directory indexing found.\n"
            "+ Scan terminated: 1 error and 39 items reported on the remote host\n"
            "+ ERROR: Host maximum execution time of 120 seconds reached"
        )
        result = AgentRuntime._format_constrained_tool_result("nikto", {
            "ok": False, "partial": True, "target": "192.168.56.102",
            "risk": "medium", "return_code": 0, "timed_out": False,
            "duration_seconds": 123.38, "stdout": raw, "stderr": "",
        })

        self.assertIn("PARCIAL", result)
        self.assertNotIn("SUCESSO", result)
        self.assertIn("Host maximum execution time", result)
        self.assertTrue(AgentRuntime._tool_output_is_partial("nikto", raw, ""))
        self.assertFalse(AgentRuntime._tool_output_is_partial(
            "nikto", "+ Server: Apache/2.2.14\n+ 1 host(s) tested", ""
        ))
        self.assertFalse(AgentRuntime._tool_output_is_partial(
            "whatweb", "Host maximum execution time of 120 seconds reached", ""
        ))

    def test_unrecognized_tool_output_is_preserved_verbatim(self):
        raw = "custom tool output"
        result = AgentRuntime._format_constrained_tool_result("whatweb", {
            "ok": True, "target": "192.168.56.102", "risk": "low",
            "return_code": 0, "timed_out": False, "duration_seconds": 0.1,
            "stdout": raw, "stderr": "",
        })
        self.assertIn("Saída original:", result)
        self.assertIn(raw, result)

    def test_tool_output_remains_visible_when_followup_model_request_fails(self):
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant", "content": "",
                "tool_calls": [self._call(tool="http_head")],
            },
            OllamaError("connection refused"),
        ]
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK\nServer: Apache/2.2.14",
            stderr="", duration_seconds=0.25,
        )
        with patch("agent.runtime.build_command") as build:
            from security.policy import RiskLevel
            build.return_value = (
                ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
            )
            answer = self.runtime.handle_message("Verifique HTTP no alvo autorizado.")

        self.assertIn("Status HTTP: HTTP/1.1 200 OK", answer)
        self.assertIn("Apache/2.2.14", answer)
        self.assertIn("Não foi possível obter uma resposta do Ollama", answer)
        assistant_events = [
            call.kwargs for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "assistant_response"
        ]
        self.assertEqual(len(assistant_events), 1)
        self.assertEqual(len(assistant_events[0]["operation_ids"]), 1)
        self.assertTrue(assistant_events[0]["operation_ids"][0])

    def test_nmap_formatter_falls_back_to_raw_output_for_non_xml(self):
        raw = "resultado inesperado"
        self.assertEqual(AgentRuntime._format_nmap_output(raw), raw)

    def test_empty_model_response_is_diagnosed_and_never_executes_tools(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "",
        }
        self.runtime.client.last_response_metadata = {
            "response": {"model": "qwen2.5:3b", "done_reason": "stop", "eval_count": 0},
            "message": {"content_chars": 0, "tool_call_count": 0},
        }

        answer = self.runtime.handle_message(
            "Analise este texto longo e explique os pontos principais."
        )

        self.assertIn("conteúdo textual vazio", answer)
        self.assertIn("Nenhuma nova ferramenta foi executada", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "model_response",
            turn=1,
            content="",
            tool_call_count=0,
            response_metadata=self.runtime.client.last_response_metadata,
        )
        self.runtime.audit.record.assert_any_call(
            "model_response_empty",
            turn=1,
            response_metadata=self.runtime.client.last_response_metadata,
        )
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="empty_model_response",
            operation_ids=[],
        )

    def test_explicit_tool_constraint_reports_missing_tool_call_without_execution(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "Não consegui chamar a ferramenta."
        }
        answer = self.runtime.handle_message(
            "Verifique HTTP. Use apenas http_head."
        )
        self.assertIn("não produziu uma chamada estruturada", answer)
        self.assertIn("Nenhuma ferramenta foi executada", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "tool_call_rejected",
            reason="operator_tool_constraint_no_tool_call",
            required_tool="http_head",
        )

    @patch("agent.runtime.build_command")
    def test_explicit_tool_constraint_executes_without_model_tool_call(self, build):
        from security.policy import RiskLevel
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [{"function": {
                    "name": "run_security_tool",
                    "arguments": {"target": "192.168.56.102"},
                }}],
            },
            {
                "role": "assistant",
                "content": "O serviço respondeu: HTTP/1.1 200 OK",
            },
        ]
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )
        answer = self.runtime.handle_message(
            "Verifique HTTP em 192.168.56.102. Use apenas http_head."
        )
        self.assertIn("HTTP/1.1 200 OK", answer)
        self.assertNotIn("alternativas", answer.lower())
        # Ferramenta e alvo explícitos são convertidos em chamada pela aplicação;
        # o modelo não precisa reconstruir a chamada estruturada.
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_called_once_with(
            "http_head",
            {"target": "192.168.56.102", "tool": "http_head"},
            use_burp=False,
        )
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["arguments"]["tool"], "http_head")
        self.assertTrue(received[0]["operation_id"])

    @patch("agent.runtime.build_command")
    def test_explicit_tool_and_target_constraints_execute_without_model_call(self, build):
        from security.policy import RiskLevel
        build.return_value = (
            ["/usr/bin/curl", "--head"], "192.168.56.102", RiskLevel.LOW
        )
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": [{
                "function": {
                    "name": "run_security_tool",
                    "arguments": {},
                }
            }],
        }
        self.runtime.executor.execute.return_value = SimpleNamespace(
            command=("/usr/bin/curl", "--head"), return_code=0,
            timed_out=False, stdout="HTTP/1.1 200 OK", stderr=""
        )
        answer = self.runtime.handle_message(
            "Verifique se o serviço HTTP do alvo 192.168.56.102 está respondendo. "
            "Use apenas http_head. Não execute outras ferramentas."
        )
        self.assertIn("HTTP/1.1 200 OK", answer)
        self.runtime.executor.execute.assert_called_once_with(
            "http_head", {"tool": "http_head", "target": "192.168.56.102"},
            use_burp=False,
        )
        self.runtime.client.chat.assert_not_called()
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        self.assertEqual(len(received), 1)
        self.assertTrue(received[0]["operation_id"])
        self.assertEqual(received[0]["tool_call_index"], 0)
        self.assertEqual(received[0]["arguments"],
                         {"tool": "http_head", "target": "192.168.56.102"})
        self.assertTrue(received[0]["accepted_for_validation"])
        self.assertEqual(received[0]["source"], "explicit_operator_constraints")
        self.runtime.audit.record.assert_any_call(
            "tool_call_received",
            operation_id=ANY,
            tool_call_index=0,
            function="run_security_tool",
            arguments={"tool": "http_head", "target": "192.168.56.102"},
            accepted_for_validation=True,
            source="explicit_operator_constraints",
        )

    def test_explicit_target_is_extracted_even_when_out_of_scope(self):
        self.assertEqual(
            self.runtime._explicit_ipv4_target(
                "Use apenas nmap no alvo 192.0.2.10 para identificar portas."
            ),
            "192.0.2.10",
        )

    def test_explicit_target_is_not_inferred_when_multiple_ips_are_present(self):
        self.assertIsNone(self.runtime._explicit_ipv4_target(
            "Compare 192.168.56.102 com 192.168.56.103."
        ))

    def test_invalid_explicit_ipv4_is_not_inferred(self):
        self.assertIsNone(self.runtime._explicit_ipv4_target(
            "Use nmap no alvo 999.999.999.999."
        ))

    def test_explicit_out_of_scope_nmap_target_reaches_scope_validation_without_execution(self):
        self.runtime.set_mode(OperationMode.AUTO)
        request = (
            "Use apenas nmap no alvo 192.0.2.10 para identificar as portas abertas. "
            "Não use outra ferramenta."
        )

        answer = self.runtime.handle_message(request)

        self.assertIn("não foi executada", answer)
        self.assertIn("escopo autorizado", answer)
        self.runtime.client.chat.assert_not_called()
        self.runtime.executor.execute.assert_not_called()
        received = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_received"]
        denied = [call.kwargs for call in self.runtime.audit.record.call_args_list
                  if call.args and call.args[0] == "authorization_denied"]
        self.assertEqual(len(received), 1)
        self.assertEqual(len(denied), 1)
        self.assertEqual(received[0]["operation_id"], denied[0]["operation_id"])
        self.assertEqual(denied[0]["target"], "192.0.2.10")
        self.assertEqual(denied[0]["reason"], "O alvo solicitado não pertence ao escopo autorizado.")
        event_names = [
            call.args[0] for call in self.runtime.audit.record.call_args_list
            if call.args
        ]
        self.assertNotIn("execution_started", event_names)
        self.assertNotIn("execution_completed", event_names)

    def test_history_keeps_system_prompt_and_latest_complete_user_turns(self):
        self.runtime.messages = [{"role": "system", "content": "system"}]
        for index in range(self.settings.max_history_turns + 2):
            self.runtime.messages.extend([
                {"role": "user", "content": f"request-{index}"},
                {"role": "assistant", "content": f"answer-{index}"},
            ])
        self.runtime._trim_history()
        self.assertEqual(self.runtime.messages[0]["role"], "system")
        retained = [m["content"] for m in self.runtime.messages if m["role"] == "user"]
        self.assertEqual(len(retained), self.settings.max_history_turns)
        self.assertEqual(retained[0], "request-2")

    def test_unknown_function_is_rejected_without_execution(self):
        result = self.runtime._execute_tool_call(
            {"function": {"name": "shell", "arguments": {"command": "id"}}}
        )
        self.assertFalse(result["ok"])
        self.runtime.executor.execute.assert_not_called()

    def test_unstructured_tool_plan_is_not_presented_as_an_execution(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "Vamos agora usar a ferramenta 'whatweb' para explorar tecnologias.",
        }

        answer = self.runtime.handle_message("Prossiga com a análise.")

        self.assertIn("não apresentou evidência válida", answer)
        self.assertIn("Nenhuma nova ferramenta foi executada", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "tool_call_rejected",
            reason="unstructured_tool_claim",
            model_content="Vamos agora usar a ferramenta 'whatweb' para explorar tecnologias.",
        )
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="unstructured_tool_claim",
        )

    def test_unverified_tool_unavailability_claim_is_rejected(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "A ferramenta nikto também não está disponível no momento.",
        }

        answer = self.runtime.handle_message("Pode continuar.")

        self.assertIn("não apresentou evidência válida", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "tool_call_rejected",
            reason="unstructured_tool_claim",
            model_content="A ferramenta nikto também não está disponível no momento.",
        )

    def test_generic_security_analysis_without_target_requests_only_target(self):
        answer = self.runtime.handle_message("Comece uma análise de segurança.")

        self.assertIn("informe o endereço IP, hostname ou URL", answer)
        self.assertIn("nenhuma ferramenta", answer.lower())
        self.assertEqual(self.runtime.client.chat.call_count, 0)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="target_required",
        )

    def test_generic_security_analysis_with_explicit_ip_reaches_model_for_tool_selection(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "",
            "tool_calls": [self._call(tool="nmap")],
        }

        self.runtime.handle_message(
            "Comece uma análise de segurança em 192.168.56.102."
        )

        self.runtime.client.chat.assert_called_once()
        self.runtime.executor.execute.assert_not_called()

    def test_generic_security_analysis_with_url_does_not_request_target(self):
        self.assertTrue(
            self.runtime._contains_explicit_target(
                "Analise https://example.com"
            )
        )
        self.assertFalse(
            self.runtime._contains_explicit_target(
                "Comece uma análise de segurança."
            )
        )

    def test_missing_target_tool_call_stops_agent_loop_and_requests_target(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "Vou usar o nmap.",
            "tool_calls": [{
                "function": {
                    "name": "run_security_tool",
                    "arguments": {"tool": "nmap"},
                }
            }],
        }

        answer = self.runtime.handle_message("Use nmap para começar a análise de segurança.")

        self.assertIn("Nenhuma ferramenta foi executada", answer)
        self.assertIn("Forneça o endereço", answer)
        self.assertEqual(self.runtime.client.chat.call_count, 1)
        self.runtime.executor.execute.assert_not_called()
        rejected = [call.kwargs for call in self.runtime.audit.record.call_args_list
                    if call.args and call.args[0] == "tool_call_rejected"
                    and call.kwargs.get("reason") == "missing_target"]
        self.assertEqual(len(rejected), 1)
        self.assertTrue(rejected[0]["operation_id"])
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="target_required",
        )

    def test_malformed_arguments_are_rejected_without_execution(self):
        result = self.runtime._execute_tool_call(
            {"function": {"name": "run_security_tool", "arguments": "{invalid"}}
        )
        self.assertFalse(result["ok"])
        self.runtime.executor.execute.assert_not_called()


    def test_ollama_failure_is_audited_and_returns_recoverable_message(self):
        self.runtime.client.chat.side_effect = OllamaError("connection refused")
        answer = self.runtime.handle_message("Resuma o escopo atual.")
        self.assertIn("Verifique a conexão", answer)
        self.assertEqual(self.runtime.messages[-1]["role"], "assistant")
        events = [call for call in self.runtime.audit.record.call_args_list
                  if call.args and call.args[0] == "model_request_failed"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].kwargs["turn"], 1)
        self.assertEqual(events[0].kwargs["error"], "connection refused")

    def test_malformed_tool_call_structure_is_rejected_and_audited(self):
        result = self.runtime._execute_tool_call({"function": None})
        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "tool_call_invalid",
            reason="Estrutura da chamada de ferramenta inválida.",
        )

    def test_non_list_tool_calls_are_reported_without_execution(self):
        self.runtime.client.chat.return_value = {
            "role": "assistant", "content": "", "tool_calls": "not-a-list"
        }
        answer = self.runtime.handle_message("Faça uma análise.")
        self.assertIn("formato inválido", answer)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "model_response_invalid", turn=1,
            reason="tool_calls não é uma lista.",
        )


    def test_analysis_only_request_is_detected_without_reclassifying_operational_analysis(self):
        request = (
            "Quero validar a entrada multilinha.\n\n"
            "Analise o conteúdo recebido.\n\n"
            "Não executar ferramentas, não realizar reconhecimento e não iniciar "
            "qualquer operação. Apenas analisar o conteúdo."
        )
        self.assertTrue(AgentRuntime._is_analysis_only_request(request))
        self.assertFalse(AgentRuntime._is_analysis_only_request(
            "Faça uma análise de segurança em 192.168.56.102."
        ))
        self.assertFalse(AgentRuntime._is_analysis_only_request(
            "Faça reconhecimento e não execute outras ferramentas."
        ))

    def test_analysis_only_request_calls_model_without_tool_definitions(self):
        request = (
            "Quero validar a capacidade de entrada multilinha.\n\n"
            "Analise o cenário e resuma os requisitos.\n\n"
            "Não executar ferramentas, não realizar reconhecimento e não iniciar "
            "qualquer operação. Apenas analisar o conteúdo recebido.\n\n"
            "Esta avaliação não é uma autorização para executar operações."
        )
        expected = "Objetivo identificado: validar a entrada e interpretação."
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": expected,
        }

        answer = self.runtime.handle_message(request)

        self.assertEqual(answer, expected)
        self.runtime.client.chat.assert_called_once()
        self.assertEqual(self.runtime.client.chat.call_args.args[1], [])
        self.assertEqual(self.runtime.messages[-3]["content"], request)
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "analysis_only_request_detected",
            tool_definitions_provided=False,
        )
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=expected,
            status="analysis_only_completed",
            operation_ids=[],
        )

    def test_analysis_only_request_blocks_unexpected_model_tool_call(self):
        request = (
            "Analise esta solicitação.\n"
            "Não executar ferramentas nem iniciar qualquer operação. "
            "Apenas analisar o conteúdo."
        )
        self.runtime.client.chat.return_value = {
            "role": "assistant",
            "content": "",
            "tool_calls": [self._call()],
        }

        answer = self.runtime.handle_message(request)

        self.assertIn("runtime bloqueou a chamada", answer)
        self.assertIn("Nenhuma ferramenta foi executada", answer)
        self.runtime.client.chat.assert_called_once()
        self.assertEqual(self.runtime.client.chat.call_args.args[1], [])
        self.runtime.executor.execute.assert_not_called()
        rejected = [
            call.kwargs for call in self.runtime.audit.record.call_args_list
            if call.args and call.args[0] == "tool_call_rejected"
        ]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["reason"], "analysis_only_request")
        self.assertEqual(rejected[0]["function"], "run_security_tool")
        event_names = [
            call.args[0] for call in self.runtime.audit.record.call_args_list
            if call.args
        ]
        self.assertNotIn("operation_proposed", event_names)
        self.assertNotIn("execution_started", event_names)
        self.runtime.audit.record.assert_any_call(
            "assistant_response",
            content=answer,
            status="analysis_only_tool_call_blocked",
            operation_ids=[],
        )

    def test_model_can_inspect_discovered_tool_without_executing_it(self):
        name = next(iter(self.runtime.executable_catalog))
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [{
                    "function": {
                        "name": "inspect_local_tool",
                        "arguments": {"name": name},
                    }
                }],
            },
            {
                "role": "assistant",
                "content": f"Consultei os metadados locais de {name}; nenhuma execução foi realizada.",
            },
        ]
        intelligence = {
            "name": name, "package": "example-package", "version": "1.0",
            "sources": ["local_package_database"], "confidence": "medium",
            "help_status": "not_executed_untrusted_binary",
            "execution_performed": False,
        }
        with patch("agent.runtime.inspect_local_tool", return_value=intelligence) as inspect:
            answer = self.runtime.handle_message(
                f"Identifique a origem e a documentação local do executável {name}."
            )
        self.assertIn("nenhuma execução", answer)
        inspect.assert_called_once()
        self.runtime.executor.execute.assert_not_called()
        definitions = self.runtime.client.chat.call_args_list[0].args[1]
        names = [item["function"]["name"] for item in definitions]
        self.assertIn("inspect_local_tool", names)
        self.runtime.audit.record.assert_any_call(
            "tool_intelligence_completed",
            operation_id=ANY, name=name, package="example-package",
            version="1.0", sources=["local_package_database"],
            confidence="medium", man_page_found=False,
            help_status="not_executed_untrusted_binary",
            execution_performed=False,
        )

    def test_sandboxed_probe_is_exposed_and_audited(self):
        name = next(iter(self.runtime.executable_catalog))
        probe_result = SimpleNamespace(
            executable=self.runtime.executable_catalog[name]["real_path"],
            probe="--help", return_code=0, stdout="Usage: tool [options]",
            stderr="", timed_out=False,
        )
        with patch("agent.runtime.run_sandboxed_probe", return_value=probe_result) as probe:
            result = self.runtime._execute_sandboxed_tool_probe(
                {"name": name, "probe": "--help"}, "probe-op-1"
            )
        self.assertTrue(result["ok"])
        self.assertTrue(result["network_isolated"])
        self.assertTrue(result["filesystem_read_only"])
        self.assertTrue(result["untrusted_documentation"])
        probe.assert_called_once_with(
            self.runtime.executable_catalog[name], "--help",
            timeout_seconds=8, max_output_chars=8000,
        )
        self.runtime.audit.record.assert_any_call(
            "tool_probe_started", operation_id="probe-op-1", name=name,
            probe="--help",
            fingerprint=self.runtime.executable_catalog[name]["fingerprint"],
            network_isolated=True, filesystem_read_only=True,
        )
        self.runtime.audit.record.assert_any_call(
            "tool_probe_completed", operation_id="probe-op-1",
            name=name, probe="--help", return_code=0, timed_out=False,
            stdout_chars=len("Usage: tool [options]"), stderr_chars=0,
            network_isolated=True, filesystem_read_only=True,
        )

    def test_agent_can_request_documentation_probe_for_new_tool(self):
        name = next(iter(self.runtime.executable_catalog))
        probe_result = SimpleNamespace(
            executable=self.runtime.executable_catalog[name]["real_path"],
            probe="--help", return_code=0,
            stdout="Usage: discovered-tool [options]", stderr="", timed_out=False,
        )
        self.runtime.client.chat.side_effect = [
            {
                "role": "assistant", "content": "", "tool_calls": [{
                    "function": {
                        "name": "probe_local_tool",
                        "arguments": {"name": name, "probe": "--help"},
                    }
                }],
            },
            {
                "role": "assistant",
                "content": "A documentação mostra a sintaxe e as opções disponíveis.",
            },
        ]
        with patch("agent.runtime.run_sandboxed_probe", return_value=probe_result) as probe:
            answer = self.runtime.handle_message(
                f"Descubra como utilizar o executável {name} e explique suas opções."
            )
        self.assertIn("Usage: discovered-tool", answer)
        self.assertIn("Análise do agente:", answer)
        probe.assert_called_once()
        self.runtime.executor.execute.assert_not_called()
        self.runtime.audit.record.assert_any_call(
            "plan_step_selected",
            plan_id=ANY, step=1, function="probe_local_tool",
            capability="probe_local_tool", tool=None, target=None,
            operation_id=ANY, rationale=None,
            rationale_source="model_untrusted",
        )
        self.runtime.audit.record.assert_any_call(
            "tool_probe_completed",
            operation_id=ANY, name=name, probe="--help", return_code=0,
            timed_out=False, stdout_chars=len("Usage: discovered-tool [options]"),
            stderr_chars=0, network_isolated=True, filesystem_read_only=True,
        )

    def test_sandboxed_probe_fails_closed_when_isolation_is_unavailable(self):
        name = next(iter(self.runtime.executable_catalog))
        with patch(
            "agent.runtime.run_sandboxed_probe",
            side_effect=SandboxUnavailableError("bwrap ausente"),
        ) as probe:
            result = self.runtime._execute_sandboxed_tool_probe(
                {"name": name, "probe": "--version"}, "probe-op-2"
            )
        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.assertIn("nenhum fallback", result["error"])
        probe.assert_called_once()
        self.runtime.audit.record.assert_any_call(
            "tool_probe_blocked", operation_id="probe-op-2",
            name=name, probe="--version", error="bwrap ausente",
            execution_performed=False,
        )

    def test_sandboxed_probe_rejects_arbitrary_arguments(self):
        result = self.runtime._execute_sandboxed_tool_probe(
            {"name": "curl", "probe": "--help", "command": "id"}, "probe-op-3"
        )
        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])

    def test_probe_schema_is_available_for_discovered_executables(self):
        definitions = ollama_tool_definitions(
            self.runtime.available_tools,
            discovered_executables=self.runtime.executable_catalog,
        )
        probe_definition = next(
            item for item in definitions
            if item["function"]["name"] == "probe_local_tool"
        )
        properties = probe_definition["function"]["parameters"]["properties"]
        self.assertEqual(properties["probe"]["enum"], ["--help", "--version"])
        self.assertEqual(
            probe_definition["function"]["parameters"]["required"],
            ["name", "probe"],
        )

    def test_tool_intelligence_only_inspects_current_catalog_and_is_cached(self):
        name = next(iter(self.runtime.executable_catalog))
        info = self.runtime.executable_catalog[name]
        expected = {
            "name": name, "fingerprint": info["fingerprint"],
            "package": "example-package", "version": "1.0",
            "sources": ["local_package_database"], "confidence": "medium",
            "help_status": "not_executed_untrusted_binary",
            "execution_performed": False,
        }
        with patch("agent.runtime.inspect_local_tool", return_value=expected) as inspect:
            first = self.runtime._execute_tool_intelligence({"name": name}, "op-1")
            second = self.runtime._execute_tool_intelligence({"name": name}, "op-2")
        self.assertTrue(first["ok"])
        self.assertTrue(second["ok"])
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        inspect.assert_called_once_with(name, info)
        self.runtime.audit.record.assert_any_call(
            "tool_intelligence_completed", operation_id="op-1", name=name,
            package="example-package", version="1.0",
            sources=["local_package_database"], confidence="medium",
            man_page_found=False, help_status="not_executed_untrusted_binary",
            execution_performed=False,
        )

    def test_tool_intelligence_rejects_names_outside_catalog(self):
        result = self.runtime._execute_tool_intelligence({"name": "not-installed"}, "op-1")
        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])
        self.runtime.audit.record.assert_any_call(
            "tool_intelligence_blocked", operation_id="op-1",
            name="not-installed", reason="executable_not_in_current_catalog",
        )

    def test_tool_intelligence_rejects_extra_arguments(self):
        name = next(iter(self.runtime.executable_catalog))
        result = self.runtime._execute_tool_intelligence({"name": name, "command": "--help"}, "op-1")
        self.assertFalse(result["ok"])
        self.assertTrue(result["blocked"])


if __name__ == "__main__":
    unittest.main()
