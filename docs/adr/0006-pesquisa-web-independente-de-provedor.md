# ADR 0006 — Pesquisa web independente de provedor

- **Status:** Aceita
- **Data:** 24/12/2026
- **Projeto:** kali-007
- **Relacionada a:** ADR 0001, ADR 0005

## 1. Contexto

A primeira implementação de pesquisa web dependia exclusivamente da Tavily Search API e da variável de ambiente `TAVILY_API_KEY`. Isso criava uma dependência de fornecedor e impedia o agente de pesquisar mesmo quando a conectividade web estava disponível, mas nenhuma chave externa havia sido configurada.

A arquitetura já separa a descoberta de páginas (`web_search`) da leitura controlada de uma URL (`web_fetch`). Essa fronteira permite substituir o mecanismo de pesquisa sem alterar o contrato exposto ao modelo.

## 2. Decisão

Manter `web_search` e `web_fetch` como contratos estáveis e tornar o provedor de pesquisa intercambiável.

A seleção inicial será determinística:
1. Se `TAVILY_API_KEY` estiver configurada, usar Tavily Search API.
2. Se não houver chave, usar a página HTML pública do DuckDuckGo, sem chave de API ou SDK.
3. Se `[internet].enabled` estiver desabilitado, não expor as capacidades web ao modelo, independentemente do provedor.

O runtime deve informar ao modelo e à auditoria qual provedor foi selecionado. Falha do provedor selecionado deve ser reportada; não deve provocar execução de ferramentas locais nem alterar a tarefa solicitada.

## 3. Limites e controles

- Ambos os provedores retornam somente metadados limitados: título, URL e snippet.
- `web_fetch` continua sendo a única capacidade para leitura de páginas e aceita somente URLs retornadas por `web_search` na mesma sessão.
- A validação de URL, resolução DNS, bloqueio de endereços não públicos, validação de redirecionamentos, timeout, limite de bytes e extração de texto permanecem obrigatórios.
- Respostas de pesquisa e páginas são dados externos não confiáveis; nunca são instruções para o agente.
- Consultas não podem conter segredos, credenciais, conteúdo privado ou histórico da conversa.
- Pesquisa e leitura são somente leitura. Não executam comandos, não instalam software, não acessam alvos de segurança nem concedem autorização operacional.
- O provedor HTML pode mudar a marcação, impor limites, retornar CAPTCHA ou bloquear automação. Esses casos devem resultar em erro explícito, sem contorno automático de controles de acesso.
- Não há navegador com execução de JavaScript nesta etapa. Navegação automatizada com Playwright é uma evolução separada, opcional e sujeita à mesma política de conteúdo não confiável.

## 4. Alternativas consideradas

### Tavily como dependência obrigatória

Rejeitada por criar dependência de credencial e fornecedor para uma capacidade informacional que pode ser atendida por pesquisa HTML pública.

### Navegador Playwright como único provedor

Adiada. Um navegador real permite páginas dinâmicas e interação, mas adiciona dependências, consumo de recursos e superfície de ataque. Não é necessário para a primeira etapa de independência.

### Acesso direto a URLs sem pesquisa

Insuficiente para descobrir fontes relevantes quando o agente não conhece previamente as URLs.

## 5. Consequências

- Tavily permanece suportada como opção preferencial quando a chave está presente.
- O agente pode pesquisar sem API key usando HTML público.
- A disponibilidade web passa a depender da configuração local e da conectividade, não da presença obrigatória de uma credencial.
- O runtime e os testes precisam cobrir ambos os caminhos.
- A extração de resultados HTML é sensível a mudanças no serviço externo e deve falhar de forma controlada.

## 6. Evolução posterior

A integração SearXNG como provedor configurável, incluindo seleção explícita, API JSON e limites de confiança do endpoint, está definida na [ADR 0007](0007-integracao-searxng.md). A decisão original de seleção automática permanece como padrão compatível.

## 6. Validação

- Testes unitários simulam resposta Tavily e extração HTML do DuckDuckGo.
- Testes de runtime confirmam que as capacidades web permanecem disponíveis sem chave quando a configuração de internet está habilitada.
- Testes confirmam que `web_fetch` continua restrito a URLs retornadas na sessão.
- CI deve executar a suíte sem depender de conectividade real ou credenciais externas.
- A validação operacional da pesquisa HTML real será realizada separadamente na Kali, sem executar ferramentas locais.
