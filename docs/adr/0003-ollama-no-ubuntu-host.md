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
4. O container usará a política Docker `unless-stopped` para reinicialização após reinício do daemon/host, respeitando uma parada explícita do operador.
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
- A política `unless-stopped` reinicia o container, mas não corrige automaticamente uma rede Docker inconsistente nem garante disponibilidade da API.
- A remoção do volume nomeado apagaria os modelos e é proibida como etapa de recuperação rotineira.
- O procedimento deve validar a publicação real com `docker port` e a API HTTP; a presença de uma entrada em `HostConfig.PortBindings` isoladamente não comprova conectividade.

## Validação

A recuperação registrada em 2026-12-23 confirmou:

- container em execução;
- publicação `192.168.56.1:11435 -> 11434/tcp`;
- resposta de `GET /api/tags`;
- quatro modelos locais listados pela API e por `ollama list`.

Consulte [Ollama no Ubuntu Host](../ollama-host.md) para o procedimento operacional.
