# ADR 0003 — Ollama no Ubuntu Host com volume e publicação restrita

- **Status:** Aceita
- **Data:** 2026-12-23

## Contexto

O kali-007 executa na Kali Guest e consome a API de um Ollama hospedado no Ubuntu Host. A configuração padrão do agente aponta para `http://192.168.56.1:11435`, endereço do host na rede host-only do VirtualBox.

A instância Ollama do host é executada em container Docker. Uma falha no estado de rede de um container anterior deixou a porta declarada em `HostConfig.PortBindings`, mas sem endpoint efetivo em `NetworkSettings`; a API não respondia apesar de o processo Ollama e os modelos locais estarem disponíveis.

A recuperação foi realizada recriando somente o container e reutilizando o volume nomeado `ethical-hacking-ollama-data`. A publicação da porta e a API foram validadas, e os quatro modelos existentes permaneceram disponíveis.

## Decisão

1. O Ollama permanece um serviço do Ubuntu Host, externo ao runtime da Kali Guest e ao ciclo de vida do agente.
2. A API será publicada exclusivamente no endereço host-only `192.168.56.1:11435`, encaminhado para `11434/tcp` no container. Não publicar em `0.0.0.0` sem uma decisão de segurança específica.
3. Os modelos serão mantidos no volume Docker nomeado `ethical-hacking-ollama-data`, montado em `/root/.ollama`.
4. **Decisão original, posteriormente substituída:** o container usaria a política Docker `unless-stopped`. A atualização operacional registrada em 2026-12-24 substituiu essa estratégia por uma unidade systemd no Ubuntu Host, que controla a inicialização após garantir a disponibilidade da interface host-only e do Docker. O estado efetivo do container passa a usar `--restart no`.
5. O repositório documentará o comando de criação e os procedimentos de verificação/recuperação. Não será introduzido Docker Compose neste repositório: o projeto não contém uma stack Compose e o Ollama é uma dependência externa do agente.
6. A URL consumida pelo agente continuará centralizada em `config/settings.toml` e poderá ser substituída por `KALI_OLLAMA_BASE_URL`.

## Consequências

### Positivas

- A Kali Guest mantém uma URL estável para o serviço no host.
- A superfície de rede fica limitada à interface host-only configurada.
- Os modelos sobrevivem à substituição do container.
- O ciclo de vida do Ollama não fica acoplado ao agente CLI.

### Restrições e riscos

- O endereço `192.168.56.1` depende da configuração host-only do ambiente VirtualBox.
- A política Docker `unless-stopped`, considerada inicialmente, não corrigia automaticamente uma rede Docker inconsistente nem garantia a disponibilidade da API. Ela foi substituída pela coordenação explícita via systemd, que também precisa ser monitorada e validada após mudanças no host.
- A remoção do volume nomeado apagaria os modelos e é proibida como etapa de recuperação rotineira.
- O procedimento deve validar a publicação real com `docker port` e a API HTTP; a presença de uma entrada em `HostConfig.PortBindings` isoladamente não comprova conectividade.

## Validação

A recuperação registrada em 2026-12-23 confirmou:

- container em execução;
- publicação `192.168.56.1:11435 -> 11434/tcp`;
- resposta de `GET /api/tags`;
- quatro modelos locais listados pela API e por `ollama list`.

Consulte [Ollama no Ubuntu Host](../ollama-host.md) para o procedimento operacional.

## Atualização operacional — 2026-12-24

### Contexto

Após reboot do Ubuntu Host, a interface host-only `vboxnet0` ainda não estava pronta quando o Docker tentou publicar a porta do container. O container permaneceu sem endpoint de rede efetivo e a API não respondeu, embora a configuração de publicação estivesse declarada.

### Decisão atualizada

A estratégia Docker `unless-stopped` foi substituída, neste ambiente, por inicialização coordenada via systemd:

- Script: `/usr/local/sbin/start-ethical-hacking-ollama`.
- Unidade: `/etc/systemd/system/ethical-hacking-ollama.service`.
- Dependências: `virtualbox.service` e `docker.service`.
- O script aguarda `vboxnet0) com `192.168.56.1/24`, aguarda o Docker, inicia o container e verifica a API em `192.168.56.1:11435/api/tags`.
- A política Docker do container é `no`; o systemd controla seu ciclo de vida.

A alteração é específica à implantação documentada e não muda a topologia, o volume persistente, a URL do cliente nem a publicação restrita à interface host-only.

### Validação adicional

Em 2026-12-24, após reboot real do Ubuntu Host, foram observados:
- `virtualbox.service`, `docker.service) e `ethical-hacking-ollama.service` ativos;
- container em execução e publicação `192.168.56.1:11435 -> 11434/tcp);
- API `/api/tags) respondendo com os quatro modelos instalados;
- inferência bem-sucedida a partir da Kali Guest usando `qwen2.5:3b`.

O resultado comprova a inicialização e conectividade nesse ambiente e nessa reinicialização. Não constitui garantia universal contra futuras alterações no VirtualBox, Docker ou rede do host.

Essa atualização preserva o histórico da decisão original e registra explicitamente a estratégia operacional vigente em 2026-12-24.
