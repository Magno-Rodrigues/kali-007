"""Gerencia o processo local do Burp Proxy sem shell ou encerramento implícito.

A integração usa somente o listener loopback do Burp Community. O módulo
não controla o Scanner, não altera configurações da interface gráfica e
não encerra processos iniciados pelo operador.
"""

import shutil
import socket
import subprocess
import threading
import time


class BurpProxyError(OSError):
    """Falha ao iniciar ou verificar o listener local do Burp."""


class BurpProxyManager:
    """Inicia o Burp quando necessário e aguarda o listener configurado."""

    def __init__(self, host="127.0.0.1", port=8080, startup_timeout=60,
                 enabled=False):
        self.host = host
        self.port = port
        self.startup_timeout = startup_timeout
        self.enabled = enabled
        self._process = None
        self._lock = threading.Lock()
        self.last_status = {"state": "disabled", "host": host, "port": port}

    def _listener_is_ready(self):
        """Verifica a conexão TCP sem enviar tráfego ao alvo."""
        try:
            with socket.create_connection((self.host, self.port), timeout=0.5):
                return True
        except OSError:
            return False

    def discover_status(self):
        """Inspeciona instalação e listener sem iniciar o Burp nem gerar tráfego externo."""
        executable = shutil.which("burpsuite")
        listener_ready = self._listener_is_ready()
        if listener_ready:
            state = "listener_ready"
        elif executable:
            state = "installed_not_running"
        else:
            state = "not_found"
        return {
            "state": state,
            "enabled": self.enabled,
            "executable": executable,
            "listener_ready": listener_ready,
            "host": self.host,
            "port": self.port,
        }

    def ensure_running(self):
        """Garante que o listener esteja acessível ou retorna erro explícito.

        O processo é iniciado sem shell e em uma nova sessão. O gerenciador
        não mata o processo ao encerrar o agente, pois ele pode ser
        compartilhado com uma sessão interativa do operador.
        """
        if not self.enabled:
            self.last_status = {
                "state": "disabled", "host": self.host, "port": self.port
            }
            return dict(self.last_status)

        with self._lock:
            if self._listener_is_ready():
                self.last_status = {
                    "state": "ready", "source": "existing",
                    "host": self.host, "port": self.port,
                }
                return dict(self.last_status)

            executable = shutil.which("burpsuite")
            if executable is None:
                raise BurpProxyError(
                    "Burp Suite não foi encontrado no PATH; o tráfego web "
                    "não será enviado diretamente sem o proxy configurado."
                )

            if self._process is None or self._process.poll() is not None:
                try:
                    self._process = subprocess.Popen(
                        [executable],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        shell=False,
                        close_fds=True,
                        start_new_session=True,
                    )
                except OSError as exc:
                    raise BurpProxyError(
                        f"Não foi possível iniciar o Burp Suite: {exc}"
                    ) from exc

            deadline = time.monotonic() + self.startup_timeout
            while time.monotonic() < deadline:
                if self._listener_is_ready():
                    self.last_status = {
                        "state": "ready", "source": "started_by_agent",
                        "pid": self._process.pid,
                        "host": self.host, "port": self.port,
                    }
                    return dict(self.last_status)
                return_code = self._process.poll()
                if return_code is not None:
                    raise BurpProxyError(
                        "O processo do Burp encerrou antes de disponibilizar "
                        f"o listener (código {return_code})."
                    )
                time.sleep(0.25)

            raise BurpProxyError(
                f"O Burp foi iniciado, mas o listener {self.host}:{self.port} "
                "não ficou disponível dentro do tempo limite. Se esta for a "
                "primeira inicialização, conclua a configuração inicial na "
                "interface do Burp e tente novamente."
            )
