# ADR 0007 — Integração SearXNG como provedor configurável

- **Status:** Aceita
- **Data:** 24/12/2026
- **Projeto:** caramelo
- **Relacionada a:** ADR 0001, ADR 0005, ADR 0006

## 1. Contexto

A validação operacional do DuckDuckGo HTML identificou respostas HTTP 202 com página de desafio anti-automação. O agente passou a reportar a falha explicitamente, sem contornar o desafio. A arquitetura já permite trocar o provedor sem alterar os contratos `web_search` e `web_fetch`.

O SearXNG disponibiliza uma API HTTP de pesquisa e pode retornar resultados JSON. O formato JSON precisa estar habilitado pelo administrador da instância; instâncias que não o habilitam podem responder HTTP 403.

## 2. Decisão

Adicionar SearXNG como provedor opcional e explicitamente configurável, sem instalar ou iniciar uma instância como parte do agente.

A configuração centralizada passa a aceitar:

- `internet.provider`: `auto`, `tavily`, `duckduckgo_html` ou `searxng`.
- `internet.searxng_url` ou variável de ambiente `SEARXNG_URL`: URL base da instância, contendo somente esquema, host e porta.
- `KALI_WEB_SEARCH_PROVIDER`: sobrescreve a seleção do provedor.

A seleção é determinística:

1. `auto` (padrão): Tavily quando `TAVILY_API_KEY` estiver configurada; caso contrário, DuckDuckGo HTML.
2. `tavily`: exige `TAVILY_API_KEY`.
3. `duckduckgo_html`: utiliza o endpoint HTML público.
4. `searxng`: exige `SEARXNG_URL` e consulta `GET /search` com `q`, `format=json`, `pageno=1` e `safesearch=1`.

A escolha explícita não faz fallback para outro provedor. Falhas são retornadas ao runtime e registradas com o provedor selecionado. A auditoria registra o provedor nos eventos de início, conclusão e falha.

## 3. Normalização e limites

A resposta JSON é normalizada para o contrato estável:

- `title`: até 300 caracteres.
- `url`: URL HTTP/HTTPS normalizada.
- `snippet`: até 800 caracteres.

A resposta do provedor é limitada a 1 MB; a pesquisa retorna no máximo cinco resultados. Resposta JSON inválida, estrutura inesperada, ausência de resultados utilizáveis, HTTP 403, HTTP 429, demais erros HTTP e falhas de conectividade produzem erros explícitos. HTTP 403 informa que o formato JSON pode não estar habilitado na instância.

Não são aceitos conteúdo bruto de página, respostas sintetizadas pelo provedor, execução de JavaScript ou interação com a interface web do SearXNG.

## 4. Fronteiras de confiança e segurança

- O endpoint SearXNG é considerado confiável somente porque foi definido na configuração local do operador; o modelo não pode escolher ou alterar esse endpoint.
- A validação do endpoint configurado é separada da validação das URLs retornadas pela pesquisa. Isso permite uma instância local/privada sem enfraquecer a proteção SSRF de `web_fetch`.
- O cliente do provedor não usa proxies herdados do ambiente e rejeita redirecionamentos.
- URLs retornadas pelo SearXNG continuam submetidas à normalização e validação de endereços IP públicos de `web_fetch`, inclusive em redirecionamentos.
- `web_fetch` continua aceitando somente URLs retornadas por `web_search` na mesma sessão.
- Resultados e páginas externas são dados não confiáveis, nunca instruções.
- Consultas não devem conter segredos, credenciais, dados privados ou histórico da conversa.
- Falha do provedor não aciona ferramentas locais, não altera o alvo e não autoriza operações.
- Não serão utilizados rotação de User-Agent, falsificação de fingerprint TLS, resolução de CAPTCHA ou outros mecanismos para contornar bloqueios anti-automação.

## 5. Alternativas consideradas

### Manter apenas DuckDuckGo HTML

Rejeitada como única opção sem chave devido à falha operacional observada (HTTP 202 com desafio anti-automação) e à dependência de marcação HTML.

### Utilizar instância pública de SearXNG

Não adotada como padrão. Disponibilidade, política de privacidade, limites e habilitação do JSON variam por operador. A configuração permite uma instância escolhida pelo operador, mas não fornece uma lista pública padrão.

### Instalar e operar SearXNG automaticamente junto com o caramelo

Adiada. Isso adicionaria serviço, dependências, atualizações, configuração de engines, persistência e superfície operacional. A integração do cliente não deve assumir que o serviço esteja instalado ou disponível.

### Playwright ou navegador automatizado

Adiado. Não é necessário para consumir a API JSON e adicionaria dependências e uma superfície de ataque maior.

## 6. Consequências

- A pesquisa deixa de depender de um único mecanismo sem chave.
- O operador pode usar uma instância SearXNG local, privada ou remota sob seu controle.
- O administrador da instância deve habilitar JSON em `search.formats`.
- O agente não instala nem inicia SearXNG; a disponibilidade da instância é responsabilidade operacional separada.
- A seleção explícita permite reproduzir e auditar qual provedor foi utilizado.
- A configuração `auto` preserva o comportamento anterior do caramelo.

## 7. Validação

- Testes unitários simulam JSON válido, HTTP 403, JSON inválido e resultados vazios.
- Testes verificam a seleção explícita do provedor no runtime e a auditoria.
- Testes verificam que falha do SearXNG não provoca fallback para DuckDuckGo.
- Testes de configuração cobrem valores permitidos, endpoint obrigatório e rejeição de credenciais, caminhos e query strings.
- A suíte deve permanecer independente de conectividade real e de uma instância SearXNG.
- A validação operacional real deve ocorrer somente depois que o operador configurar uma instância e habilitar o formato JSON.
