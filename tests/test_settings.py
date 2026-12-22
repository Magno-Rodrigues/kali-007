"""
Testes das configurações centrais do kali-007.

Verifica os valores padrão, os modos operacionais e a integridade
das configurações utilizadas pelos demais módulos.
"""

import unittest

from config.settings import OperationMode, Settings, settings


class TestOperationMode(unittest.TestCase):
    """Valida os modos de operação disponíveis no agente."""

    def test_all_operation_modes_are_defined(self):
        """Garante que os quatro níveis de autonomia estejam disponíveis."""
        self.assertEqual(len(OperationMode), 4)

    def test_default_mode_is_manual(self):
        """Garante que o agente não execute operações automaticamente por padrão."""
        self.assertEqual(settings.default_mode, OperationMode.MANUAL)


class TestSettings(unittest.TestCase):
    """Valida os parâmetros centrais da aplicação."""

    def test_ollama_configuration(self):
        """Confere o endereço e o modelo local configurados."""
        self.assertEqual(
            settings.ollama_base_url,
            "http://192.168.56.1:11435",
        )
        self.assertEqual(settings.ollama_model, "qwen2.5:3b")

    def test_execution_limits(self):
        """Garante que os limites operacionais tenham valores positivos."""
        self.assertGreater(settings.ollama_timeout_seconds, 0)
        self.assertGreater(settings.max_command_timeout_seconds, 0)
        self.assertGreater(settings.max_plan_steps, 0)

    def test_audit_directory_is_inside_project(self):
        """Confere se o diretório de auditoria pertence ao projeto."""
        self.assertEqual(
            settings.audit_directory.name,
            "logs",
        )

    def test_settings_are_immutable(self):
        """Impede alterações acidentais na configuração em tempo de execução."""
        with self.assertRaises(AttributeError):
            settings.ollama_model = "outro-modelo"


if __name__ == "__main__":
    unittest.main()
