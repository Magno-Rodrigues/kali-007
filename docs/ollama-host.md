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
  --restart unless-stopped \
  -p 192.168.56.1:11435:11434 \
  -v ethical-hacking-ollama-data:/root/.ollama \
  ollama/ollama:latest
```

Em seguida, repita todas as verificações da seção anterior. Não execute `docker volume rm`, `docker system prune --volumes` ou qualquer limpeza de volumes como tentativa de correção.

> **Importante:** se o volume não existir, pare. Não crie um volume vazio com esse nome nem prossiga com uma recuperação que possa ocultar os dados originais. Investigue primeiro o armazenamento Docker.

## Reinicialização automática

A opção `--restart unless-stopped` mantém o container elegível para reinício automático após reinicialização do Docker/host, exceto quando tiver sido explicitamente parado. Isso não substitui a validação da rede e da API após uma manutenção.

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
