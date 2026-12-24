# Ollama no Ubuntu Host

Este procedimento documenta o Ollama usado pelo kali-007 na Kali Guest. O serviço roda no Ubuntu Host, em um container Docker separado do agente.

## Topologia esperada

- Ubuntu Host na interface host-only: `192.168.56.1`.
- API publicada no host: `192.168.56.1:11435`.
- Porta interna do container: `11434/tcp`.
- Container: `ethical-hacking-ollama`.
- Imagem: `ollama/ollama:latest`.
- Volume persistente: `ethical-hacking-ollama-data`.
- Diretório de modelos no container: `/root/.ollama`.
- URL usada por padrão pelo agente: `http://192.168.56.1:11435`.

A publicação deve permanecer limitada ao IP host-only. Não substitua por `-p 11435:11434`, pois isso normalmente publica em todas as interfaces do host.

## Verificação sem alterações

No Ubuntu Host:

```bash
docker ps --filter name=ethical-hacking-ollama
docker port ethical-hacking-ollama
docker inspect ethical-hacking-ollama --format '{{json .Mounts}}'
docker exec ethical-hacking-ollama ollama list
curl -fsS http://192.168.56.1:11435/api/tags
```

Resultado esperado para a porta:

```text
11434/tcp -> 192.168.56.1:11435
```

A resposta de `/api/tags` deve listar os modelos instalados. Um container em execução, ou uma porta declarada apenas em `HostConfig.PortBindings`, não é suficiente para comprovar que a API está acessível.

Na Kali Guest, valide também a conectividade:

```bash
curl -fsS http://192.168.56.1:11435/api/tags
```

## Criação inicial ou recuperação do container

Antes de substituir o container, confirme que o volume existe e que a porta está livre:

```bash
docker volume inspect ethical-hacking-ollama-data
sudo ss -lntp | grep ':11435'
```

Se o container atual precisar ser substituído, preserve o volume. A remoção abaixo afeta somente o container, não o volume nomeado:

```bash
docker rm -f ethical-hacking-ollama
```

Crie o container usando exatamente o volume existente e a publicação restrita:

```bash
docker run -d \
  --name ethical-hacking-ollama \
  --restart no \
  -p 192.168.56.1:11435:11434 \
  -v ethical-hacking-ollama-data:/root/.ollama \
  ollama/ollama:latest
```

Em seguida, repita todas as verificações da seção anterior. Não execute `docker volume rm`, `docker system prune --volumes` ou qualquer limpeza de volumes como tentativa de correção.

> **Importante:** se o volume não existir, pare. Não crie um volume vazio com esse nome nem prossiga com uma recuperação que possa ocultar os dados originais. Investigue primeiro o armazenamento Docker.

## Inicialização automática após reboot

Neste ambiente, o container não usa a política Docker `unless-stopped`. A política efetiva é `no`, e uma unidade systemd coordena o ciclo de vida para evitar que o Docker tente publicar a porta antes de a interface host-only do VirtualBox estar pronta.

Arquivos instalados no Ubuntu Host:

- Script: `/usr/local/sbin/start-ethical-hacking-ollama`.
- Unidade: `/etc/systemd/system/ethical-hacking-ollama.service`.

O script:
1. Aguarda `vboxnet0) apresentar o endereço `192.168.56.1/24`.
2. Aguarda o daemon Docker responder.
3. Confirma a existência do container `ethical-hacking-ollama`.
4. Inicia o container e aguarda a API em `http://192.168.56.1:11435/api/tags).
5. Monitora o estado do container para que uma parada inesperada seja sinalizada ao systemd.

A unidade declara dependência e ordenação após `virtualbox.service` e `docker.service`, usa `Restart=on-failure) e habilitação no alvo `multi-user.target`.

Verifique no Ubuntu Host:

```bash
systemctl is-enabled ethical-hacking-ollama.service
systemctl is-active virtualbox.service
systemctl is-active docker.service
systemctl is-active ethical-hacking-ollama.service
docker inspect ethical-hacking-ollama --format '{{.HostConfig.RestartPolicy.Name}}'
docker port ethical-hacking-ollama
curl -fsS --max-time 10 http://192.168.56.1:11435/api/tags
```

O resultado esperado para a política Docker é `no`; a unidade systemd deve estar `enabled` e `active`. A publicação deve continuar restrita a `192.168.56.1:11435).

Para inspecionar o serviço:

```bash
systemctl status ethical-hacking-ollama.service --no-pager
journalctl -u ethical-hacking-ollama.service -b --no-pager
```

Para iniciar, parar ou reiniciar o serviço, use systemd em vez de controlar o container diretamente:

```bash
sudo systemctl start ethical-hacking-ollama.service
sudo systemctl stop ethical-hacking-ollama.service
sudo systemctl restart ethical-hacking-ollama.service
```

Após alterações no script ou na unidade, valide a sintaxe e recarregue o systemd:

```bash
sudo bash -n /usr/local/sbin/start-ethical-hacking-ollama
sudo systemd-analyze verify /etc/systemd/system/ethical-hacking-ollama.service
sudo systemctl daemon-reload
sudo systemctl restart ethical-hacking-ollama.service
```

A validação após reboot continua obrigatória. Um serviço `active` isoladamente não comprova disponibilidade da API: confirme também a publicação com `docker port`, a resposta de `/api/tags` e uma chamada de inferência a partir da Kali Guest.

**Atenção:** se o script ou a unidade systemd não existirem, não presuma que a inicialização automática está configurada. Consulte o checkpoint de 2026-12-24 e restaure a configuração validada antes de reiniciar o host. Não volte a habilitar `unless-stopped` sem revisar a ordem de inicialização e testar a rede após reboot.

## Configuração do cliente kali-007

O endpoint padrão está em `config/settings.toml`:

```toml
[ollama]
base_url = "http://192.168.56.1:11435"
model = "qwen2.5:3b"
```

Para sobrescrever sem editar o arquivo:

```bash
export KALI_OLLAMA_BASE_URL="http://192.168.56.1:11435"
```

Consulte [Referência de configuração](configuration.md) e [ADR 0003](adr/0003-ollama-no-ubuntu-host.md).

## Diagnóstico de falhas

1. `docker ps`: confirme que o container está em execução.
2. `docker port ethical-hacking-ollama`: confirme a publicação efetiva.
3. `docker inspect ethical-hacking-ollama --format '{{json .NetworkSettings.Networks}}'`: confirme que há uma rede/endereço associado.
4. `docker logs --tail 100 ethical-hacking-ollama`: procure falhas de inicialização.
5. `docker exec ethical-hacking-ollama ollama list`: confirme que os modelos estão presentes.
6. `curl -v --connect-timeout 3 http://192.168.56.1:11435/api/tags`: diferencie recusa de conexão de falha HTTP.

Não remova o container nem altere a rede até identificar em qual camada está a falha. Se a substituição for necessária, siga o procedimento de recuperação e reutilize o volume existente.
