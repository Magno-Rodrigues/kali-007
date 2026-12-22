"""
Testes automatizados do sistema centralizado de configurações.

Valida os valores padrão, o carregamento TOML, a precedência das
fontes de configuração, a validação de parâmetros e a imutabilidade.
"""

import tempfile
import unittest

from pathlib import Path

from config.settings import (
    ConfigurationError,
    OperationMode,
    Settings,
    load_settings,
    settings,
)


class TestOperationMode(unittest.TestCase):
    """Valida os modos operacionais disponíveis."""

    def test_all_operation_modes_are_defined(self):
        """Garante a disponibilidade dos quatro níveis de autonomia."""
        self.assertEqual(len(OperationMode), 4)

    def test_default_mode_is_manual(self):
        """Garante que o modo padrão seja o mais conservador."""
        self.assertEqual(settings.default_mode, OperationMode.MANUAL)


class TestSettingsDefaults(unittest.TestCase):
    """Verifica os valores padrão quando não existe configuração externa."""

    def test_default_values_are_loaded(self):
        """Confere os valores padrão da aplicação."""
        with tempfile.TemporaryDirectory() as temp_dir:
            missing_file = Path(temp_dir) / "inexistente.toml"

            result = load_settings(
                config_path=missing_file,
                environ={},
            )

        self.assertEqual(result.ollama_model, "qwen2.5:3b")
        self.assertEqual(result.default_mode, OperationMode.MANUAL)
        self.assertEqual(result.max_plan_steps, 20)

    def test_settings_are_immutable(self):
        """Impede alterações acidentais após a criação da configuração."""
        with self.assertRaises(AttributeError):
            settings.ollama_model = "outro-modelo"


class TestTomlConfiguration(unittest.TestCase):
    """Verifica o carregamento do arquivo TOML."""

    def test_toml_values_are_loaded(self):
        """Confere se os valores externos substituem os padrões."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "settings.toml"

            config_file.write_text(
                """
[ollama]
model = "qwen3:8b"
timeout_seconds = 90

[agent]
default_mode = "manual"

[execution]
max_plan_steps = 15
""",
                encoding="utf-8",
            )

            result = load_settings(
                config_path=config_file,
                environ={},
            )

        self.assertEqual(result.ollama_model, "qwen3:8b")
        self.assertEqual(result.ollama_timeout_seconds, 90)
        self.assertEqual(result.max_plan_steps, 15)

    def test_invalid_toml_is_rejected(self):
        """Impede a inicialização com sintaxe TOML inválida."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "settings.toml"
            config_file.write_text("[ollama\nmodel =", encoding="utf-8")

            with self.assertRaises(ConfigurationError):
                load_settings(config_path=config_file, environ={})

    def test_unknown_toml_parameter_is_rejected(self):
        """Detecta erros de digitação nos nomes dos parâmetros."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "settings.toml"
            config_file.write_text(
                '[ollama]\nmodle = "qwen3:8b"\n',
                encoding="utf-8",
            )

            with self.assertRaises(ConfigurationError):
                load_settings(config_path=config_file, environ={})


class TestConfigurationPrecedence(unittest.TestCase):
    """Valida a precedência definida na ADR 0001."""

    def test_environment_overrides_toml(self):
        """Variáveis de ambiente devem prevalecer sobre o arquivo TOML."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "settings.toml"
            config_file.write_text(
                '[ollama]\nmodel = "qwen2.5:3b"\n',
                encoding="utf-8",
            )

            result = load_settings(
                config_path=config_file,
                environ={"KALI_OLLAMA_MODEL": "qwen3:8b"},
            )

        self.assertEqual(result.ollama_model, "qwen3:8b")

    def test_explicit_overrides_have_highest_precedence(self):
        """Sobrescritas explícitas devem prevalecer sobre todas as fontes."""
        with tempfile.TemporaryDirectory() as temp_dir:
            config_file = Path(temp_dir) / "settings.toml"
            config_file.write_text(
                '[ollama]\nmodel = "qwen2.5:3b"\n',
                encoding="utf-8",
            )

            result = load_settings(
                config_path=config_file,
                environ={"KALI_OLLAMA_MODEL": "qwen3:8b"},
                overrides={"ollama_model": "gpt-oss:20b"},
            )

        self.assertEqual(result.ollama_model, "gpt-oss:20b")

    def test_environment_can_change_operation_mode(self):
        """Permite selecionar o modo operacional por variável de ambiente."""
        result = load_settings(
            environ={"KALI_AGENT_DEFAULT_MODE": "auto_safe"},
        )

        self.assertEqual(result.default_mode, OperationMode.AUTO_SAFE)

    def test_unknown_override_is_rejected(self):
        """Impede sobrescritas de parâmetros inexistentes."""
        with self.assertRaises(ConfigurationError):
            load_settings(overrides={"unknown_parameter": "value"})


class TestConfigurationValidation(unittest.TestCase):
    """Verifica a rejeição de configurações inválidas."""

    def test_invalid_operation_mode_is_rejected(self):
        """Impede a utilização de modos operacionais desconhecidos."""
        with self.assertRaises(ConfigurationError):
            load_settings(
                environ={"KALI_AGENT_DEFAULT_MODE": "unrestricted"},
            )

    def test_invalid_integer_environment_value_is_rejected(self):
        """Rejeita valores não numéricos em parâmetros inteiros."""
        with self.assertRaises(ConfigurationError):
            load_settings(
                environ={"KALI_MAX_PLAN_STEPS": "abc"},
            )

    def test_zero_timeout_is_rejected(self):
        """Impede tempos limite iguais ou inferiores a zero."""
        with self.assertRaises(ConfigurationError):
            load_settings(
                overrides={"ollama_timeout_seconds": 0},
            )

    def test_invalid_ollama_url_is_rejected(self):
        """Impede endereços inválidos para o serviço Ollama."""
        with self.assertRaises(ConfigurationError):
            load_settings(
                overrides={"ollama_base_url": "endereco-invalido"},
            )


if __name__ == "__main__":
    unittest.main()
