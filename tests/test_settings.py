"""Testes da configuração centralizada, limites e precedência."""
import tempfile
import unittest
from pathlib import Path

from config.settings import ConfigurationError, OperationMode, load_settings, settings


class TestSettings(unittest.TestCase):
    """Verifica valores padrão e imutabilidade."""
    def test_default_values_are_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(Path(directory) / "missing.toml", environ={})
        self.assertEqual(result.default_mode, OperationMode.MANUAL)
        self.assertEqual(result.ollama_model, "qwen2.5:3b")
        self.assertEqual(result.ollama_timeout_seconds, 300)
        self.assertFalse(result.ollama_think)
        self.assertEqual(result.allowed_targets, ("192.168.56.102",))
        self.assertEqual(result.max_history_turns, 6)
        self.assertEqual(result.max_turns, 32)
        self.assertEqual(result.max_input_chars, 100000)
        self.assertIsNone(result.tavily_api_key)
        self.assertIsNone(result.engagement_scope)

    def test_internet_research_is_enabled_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(Path(directory) / "missing.toml", environ={})
        self.assertTrue(result.internet_enabled)

    def test_tavily_api_key_is_loaded_from_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(
                Path(directory) / "missing.toml",
                environ={"TAVILY_API_KEY": "  tvly-test-key  "},
            )
        self.assertEqual(result.tavily_api_key, "tvly-test-key")
        self.assertNotIn("tvly-test-key", repr(result))

    def test_web_search_provider_defaults_to_auto(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(Path(directory) / "missing.toml", environ={})
        self.assertEqual(result.web_search_provider, "auto")
        self.assertIsNone(result.searxng_url)

    def test_searxng_provider_and_url_are_loaded_from_environment(self):
        result = load_settings(environ={
            "KALI_WEB_SEARCH_PROVIDER": "searxng",
            "SEARXNG_URL": "http://127.0.0.1:8081/",
        })
        self.assertEqual(result.web_search_provider, "searxng")
        self.assertEqual(result.searxng_url, "http://127.0.0.1:8081")

    def test_searxng_provider_requires_endpoint(self):
        with self.assertRaisesRegex(ConfigurationError, "SEARXNG_URL"):
            load_settings(environ={}, overrides={"web_search_provider": "searxng"})

    def test_tavily_provider_requires_api_key_when_explicit(self):
        with self.assertRaisesRegex(ConfigurationError, "TAVILY_API_KEY"):
            load_settings(environ={}, overrides={"web_search_provider": "tavily"})

    def test_invalid_web_search_provider_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(environ={}, overrides={"web_search_provider": "unknown"})

    def test_searxng_url_rejects_credentials_paths_and_query(self):
        for url in (
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080/admin",
            "http://127.0.0.1:8080?token=secret",
            "file:///tmp/searxng",
        ):
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                load_settings(environ={}, overrides={
                    "web_search_provider": "searxng", "searxng_url": url
                })

    def test_empty_tavily_api_key_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(environ={"TAVILY_API_KEY": "   "})

    def test_environment_can_disable_internet_research(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(
                Path(directory) / "missing.toml",
                environ={"KALI_INTERNET_ENABLED": "false"},
            )
        self.assertFalse(result.internet_enabled)

    def test_settings_are_immutable(self):
        with self.assertRaises(AttributeError):
            settings.ollama_model = "changed"

    def test_all_operation_modes_exist(self):
        self.assertEqual({mode.value for mode in OperationMode},
                         {"manual", "auto_safe", "auto", "max_autonomy"})

    def test_burp_proxy_defaults_are_disabled_and_loopback_only(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(Path(directory) / "missing.toml", environ={})
        self.assertFalse(result.burp_enabled)
        self.assertEqual(result.burp_host, "127.0.0.1")
        self.assertEqual(result.burp_port, 8080)
        self.assertEqual(result.burp_startup_timeout_seconds, 60)

    def test_burp_proxy_environment_values_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            result = load_settings(
                Path(directory) / "missing.toml",
                environ={"KALI_BURP_ENABLED": "true", "KALI_BURP_PORT": "8081"},
            )
        self.assertTrue(result.burp_enabled)
        self.assertEqual(result.burp_port, 8081)

    def test_burp_proxy_cannot_bind_to_non_loopback_address(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "loopback"):
                load_settings(
                    Path(directory) / "missing.toml", environ={},
                    overrides={"burp_host": "0.0.0.0"},
                )


class TestTomlConfiguration(unittest.TestCase):
    """Valida o carregamento do TOML."""
    def test_toml_values_are_loaded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text('[ollama]\nmodel="qwen3:8b"\nthink=true\ntimeout_seconds=240\n[agent]\nmax_turns=4\nmax_input_chars=120000\n[scope]\nallowed_targets=["192.168.56.0/24"]\n[burp]\nenabled=true\nport=8081\n[internet]\nprovider="searxng"\nsearxng_url="http://127.0.0.1:8080"\n', encoding="utf-8")
            result = load_settings(path, environ={})
        self.assertEqual(result.ollama_model, "qwen3:8b")
        self.assertTrue(result.ollama_think)
        self.assertEqual(result.ollama_timeout_seconds, 240)
        self.assertEqual(result.max_turns, 4)
        self.assertEqual(result.max_input_chars, 120000)
        self.assertEqual(result.max_history_turns, 6)
        self.assertEqual(result.allowed_targets, ("192.168.56.0/24",))
        self.assertTrue(result.burp_enabled)
        self.assertEqual(result.burp_port, 8081)
        self.assertEqual(result.web_search_provider, "searxng")
        self.assertEqual(result.searxng_url, "http://127.0.0.1:8080")

    def test_invalid_toml_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.toml"
            path.write_text("[ollama\nmodel=", encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                load_settings(path, environ={})

    def test_unknown_toml_parameter_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text('[ollama]\nmodle="qwen3:8b"\n', encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                load_settings(path, environ={})


class TestConfigurationPrecedence(unittest.TestCase):
    """Confere precedência entre fontes."""
    def test_environment_overrides_toml(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text('[ollama]\nmodel="qwen2.5:3b"\n', encoding="utf-8")
            result = load_settings(path, environ={"KALI_OLLAMA_MODEL": "qwen3:8b"})
        self.assertEqual(result.ollama_model, "qwen3:8b")

    def test_environment_configures_maximum_prompt_size(self):
        self.assertEqual(load_settings(environ={"KALI_MAX_INPUT_CHARS": "80000"}).max_input_chars, 80000)

    def test_environment_can_enable_thinking(self):
        result = load_settings(environ={"KALI_OLLAMA_THINK": "true"})
        self.assertTrue(result.ollama_think)

    def test_explicit_override_has_highest_precedence(self):
        result = load_settings(environ={"KALI_OLLAMA_MODEL": "qwen3:8b"},
                               overrides={"ollama_model": "gpt-oss:20b"})
        self.assertEqual(result.ollama_model, "gpt-oss:20b")

    def test_internet_research_is_enabled_by_default(self):
        settings = load_settings(environ={})
        self.assertTrue(settings.internet_enabled)

    def test_environment_can_disable_internet_research(self):
        settings = load_settings(environ={"KALI_INTERNET_ENABLED": "false"})
        self.assertFalse(settings.internet_enabled)

    def test_environment_changes_mode(self):
        self.assertEqual(load_settings(environ={"KALI_AGENT_DEFAULT_MODE": "auto_safe"}).default_mode,
                         OperationMode.AUTO_SAFE)

    def test_unknown_override_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"unknown": "value"})


class TestConfigurationValidation(unittest.TestCase):
    """Rejeita parâmetros inválidos ou inconsistentes."""
    def test_invalid_mode_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(environ={"KALI_AGENT_DEFAULT_MODE": "unrestricted"})

    def test_invalid_integer_environment_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(environ={"KALI_MAX_PLAN_STEPS": "abc"})

    def test_invalid_thinking_environment_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(environ={"KALI_OLLAMA_THINK": "sometimes"})

    def test_non_boolean_thinking_override_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"ollama_think": "false"})

    def test_zero_timeout_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"ollama_timeout_seconds": 0})

    def test_invalid_url_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"ollama_base_url": "not-a-url"})

    def test_url_credentials_are_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"ollama_base_url": "http://user:pass@127.0.0.1:11434"})

    def test_url_query_or_fragment_is_rejected(self):
        for value in ("http://127.0.0.1:11434?token=x", "http://127.0.0.1:11434#frag"):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                load_settings(overrides={"ollama_base_url": value})

    def test_empty_audit_directory_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"audit_directory": ""})

    def test_empty_scope_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"allowed_targets": []})

    def test_zero_input_limit_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_input_chars": 0})

    def test_boolean_input_limit_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_input_chars": True})

    def test_zero_history_limit_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_history_turns": 0})

    def test_negative_history_limit_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_history_turns": -1})

    def test_boolean_history_limit_is_rejected(self):
        with self.subTest(value=True), self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_history_turns": True})

    def test_boolean_is_not_an_integer(self):
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"max_plan_steps": True})




class TestEngagementConfiguration(unittest.TestCase):
    """Valida o carregamento do perfil de engagement no TOML."""

    def test_complete_engagement_profile_is_loaded_as_immutable_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text(
                '[scope]\\nallowed_targets = []\\n'
                '[engagement]\\n'
                'engagement_id = "ENG-CLIENT-001"\\n'
                'client = "Cliente Exemplo"\\n'
                'authorization_reference = "OS-2026-001"\\n'
                'targets = ['
                '{ host = "198.51.100.10", protocols = ["tcp"], ports = [80, 443] },'
                '{ host = "apps.example.test", protocols = ["tcp"], ports = ["8080-8090"] }'
                ']\\n',
                encoding="utf-8",
            )
            result = load_settings(path, environ={})
        scope = result.engagement_scope
        self.assertEqual(scope.engagement_id, "ENG-CLIENT-001")
        self.assertEqual(scope.client, "Cliente Exemplo")
        self.assertEqual(scope.authorization_reference, "OS-2026-001")
        self.assertTrue(scope.allows_endpoint("198.51.100.10", "tcp", 443))
        self.assertTrue(scope.allows_endpoint("portal.apps.example.test", "tcp", 8085))
        self.assertFalse(scope.allows_endpoint("198.51.100.10", "tcp", 22))

    def test_partial_engagement_profile_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text(
                '[engagement]\\nengagement_id = "ENG-001"\\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ConfigurationError, "incompleto"):
                load_settings(path, environ={})

    def test_invalid_engagement_profile_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text(
                '[engagement]\\n'
                'engagement_id = "ENG-001"\\n'
                'client = "Cliente"\\n'
                'authorization_reference = "OS-001"\\n'
                'targets = [{ host = "example.test", protocols = ["icmp"], ports = [443] }]\\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ConfigurationError, "Perfil de engagement inválido"):
                load_settings(path, environ={})

    def test_engagement_section_rejects_unknown_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text('[engagement]\\nengagement_id = "ENG-001"\\nunknown = true\\n',
                            encoding="utf-8")
            with self.assertRaisesRegex(ConfigurationError, "Parâmetros desconhecidos"):
                load_settings(path, environ={})




    def test_empty_legacy_scope_is_allowed_only_with_complete_engagement(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.toml"
            path.write_text('[scope]\\nallowed_targets = []\\n', encoding="utf-8")
            with self.assertRaisesRegex(ConfigurationError, "perfil completo"):
                load_settings(path, environ={})


if __name__ == "__main__":
    unittest.main()
