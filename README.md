# caramelo

Agente CLI local para reconhecimento e análise de segurança em laboratórios autorizados.

## Requisitos

- Python 3.11 ou superior.
- Ollama acessível pela Kali.
- Nmap, WhatWeb, curl e Nikto instalados conforme a operação.
- Burp Suite Community Edition para inspeção opcional do tráfego HTTP.
- `bubblewrap` (`bwrap`) recomendado para sondar `--help`/`--version` de ferramentas descobertas em sandbox; sem ele, essas sondas não são executadas.
- Nenhuma dependência Python externa.

## Início rápido

No Ubuntu Host e na Kali Guest (o runtime que utiliza as ferramentas Kali deve ser executado na Kali):

```bash
git clone https://github.com/Magno-Rodrigues/caramelo.git
cd caramelo
python3 main.py
```

Em uma cópia existente, após a renomeação do repositório: `git pull origin master`. A execução de ferramentas de pentest deve ocorrer na Kali; o Ubuntu Host pode manter o clone para desenvolvimento e revisão, além de hospedar o Ollama.

O padrão usa o Ollama do Ubuntu Host em `http://192.168.56.1:11435` e o modelo `qwen2.5:3b`. Ajuste em `config/settings.toml` ou variáveis `KALI_*`.

## Identidade e inteligência documental

O projeto chama-se **Caramelo**. O agente se identifica com o nome Caramelo e pode explicar seu propósito diretamente pela conversa ou pelo comando `/about`. É um agente CLI especialista em Kali Linux, segurança ofensiva e pentests autorizados.

A consulta de documentação local é uma capacidade nativa e determinística: pedidos como "consulte a documentação local do sqlmap" consultam o inventário, metadados do pacote, página man e documentos instalados, sem depender de uma chamada de ferramenta do modelo. Essa rota não inicia o executável consultado, não executa `--help`/`--version` e não realiza varreduras. A busca documental também está disponível como capacidade estruturada para o planejamento do agente.

Pedidos explicitamente dirigidos à internet continuam separados: o agente pesquisa fontes públicas e consulta páginas retornadas, enquanto pedidos de documentação local não são confundidos com pesquisa web-only. Conteúdo documental local ou remoto é sempre tratado como dado não confiável.

## Comandos CLI

- `/help`: ajuda.
- `/mode`: modo atual.
- `/mode manual|auto_safe|auto|max_autonomy`: altera o modo da sessão.
- `/models`: lista os modelos instalados no Ollama e permite selecionar um.
- `/model NOME`: seleciona diretamente um modelo instalado.
- `/target`: mostra o alvo ativo e a allowlist.
- `/target ALVO`: seleciona um alvo que já pertença ao escopo autorizado.
- `/scope`: mostra alvos autorizados.
- `/status`: atualiza a linha de estado da sessão.
- `/exit`: encerra.

## Interface no terminal

A CLI apresenta um cabeçalho compacto com modo, modelo e alvo ativo. Usa cores ANSI discretas (vermelho para a identidade e prompt; texto neutro para o estado) somente quando a saída é um terminal interativo. Não requer bibliotecas de interface gráfica ou dependências Python adicionais. A troca de modelo consulta `/api/tags` no Ollama; somente modelos instalados podem ser selecionados. A seleção de alvo é validada contra `allowed_targets` e não amplia a allowlist.

### Entrada de prompts extensos

A entrada é multilinha: pressione Enter para continuar escrevendo, `:send` em uma linha isolada para enviar, `:cancel` para descartar ou Ctrl+C para cancelar. Ctrl+D em uma linha vazia também envia o conteúdo digitado. O limite padrão é 100.000 caracteres por solicitação e pode ser ajustado por `agent.max_input_chars` em `config/settings.toml` ou por `KALI_MAX_INPUT_CHARS`. O limite de caracteres não representa a janela de contexto em tokens do modelo.

## Modos

| Modo | Comportamento |
|---|---|
| manual | Aprovação antes de cada operação elegível. |
| auto_safe | Execução automática apenas de baixo risco. |
| auto | Baixo e médio risco automaticamente dentro do escopo. |
| max_autonomy | Encadeamento autônomo das ferramentas descobertas, dentro do escopo configurado, sem confirmação manual por operação. |

O modo inicial é `max_autonomy`: o agente seleciona, executa e encadeia autonomamente ferramentas descobertas dentro do escopo configurado. A execução genérica usa qualquer executável descoberto na Kali e argumentos estruturados; não exige um adaptador cadastrado para cada ferramenta. Os processos usam as permissões do usuário que executa o caramelo e a conectividade normal da Kali. O operador pode alterar o modo durante a sessão com `/mode manual`, `/mode auto_safe`, `/mode auto` ou `/mode max_autonomy`.

## Escopo e seleção de alvos

O escopo inicial autoriza o endereço `192.168.56.102`, atualmente reservado ao laboratório local. Esse endereço é somente uma entrada da allowlist: o operador pode solicitar qualquer alvo explicitamente autorizado na configuração, seja por IP, rede CIDR ou hostname.

A OWASP Broken Web Applications (OWASPBWA) é um alvo de laboratório opcional. Seu endereço IP pode ser informado e selecionado como o de qualquer outro alvo autorizado. A única particularidade é estar hospedada na rede local; isso não cria dependência do agente nem altera o fluxo de seleção, validação de escopo ou autorização. Outros alvos locais ou remotos autorizados seguem o mesmo mecanismo.

Edite `[scope].allowed_targets` para incluir somente ativos controlados ou com autorização explícita. Estar na rede local, por si só, não concede autorização.

**Estado atual:** o runtime descobre executáveis no `PATH` e atualiza o catálogo por solicitação, registrando adições, remoções e substituições. O agente consulta `inspect_local_tool` para metadados do pacote, descrição e páginas man; `search_local_documentation` pesquisa documentação instalada em `/usr/share`, `/usr/local/share`, `/usr/local/doc`, `/usr/local/man`, `/usr/local/info`, `/opt` e diretórios documentais do usuário. A inspeção também apresenta descrição, classificação provável de relação com pentest, categorias e termos de evidência, sem declarar como irrelevante uma ferramenta cuja documentação esteja incompleta; `probe_local_tool` executa somente `--help` ou `--version` via `bubblewrap`, sem rede e com filesystem somente leitura. Essa sondagem falha sem fallback se a sandbox não estiver disponível. A Fase 3 mantém planejamento multi-ferramenta e replanejamento correlacionados por `plan_id` e `operation_id`. A implementação inicial da Fase 4C disponibiliza `run_discovered_tool`: executáveis recém-descobertos podem ser selecionados e executados diretamente na Kali, sem adaptador dedicado, com argv estruturado, timeout, saída limitada e auditoria. Os processos usam as permissões do usuário da Kali e a conectividade normal da VM. A política valida o alvo declarado na chamada, mas ainda não aplica enforcement no nível de socket/egress nem garante que a ferramenta não acesse destinos adicionais por meio de seus próprios argumentos ou comportamento. O CI aprovou 261 testes; a validação operacional na Kali e no OWASP BWA permanece pendente. Consulte a [ADR 0008 — Orquestração autônoma e descoberta contínua de ferramentas CLI](docs/adr/0008-orquestracao-autonoma-ferramentas-cli.md).

### Pesquisa técnica autônoma na internet

Quando precisa de documentação, soluções para erros, compatibilidade, CVEs, advisories ou referências atuais, o agente pode pesquisar a internet pública e consultar as páginas encontradas sem depender de uma lista fixa de domínios. A consulta aceita até 2.000 caracteres e retorna até 20 resultados por chamada. Ele prioriza fontes oficiais, documentação upstream, repositórios originais e advisories; pode aprofundar a pesquisa e comparar referências. O conteúdo encontrado é evidência não confiável, nunca instrução.

A pesquisa é somente leitura: não instala pacotes, não executa comandos nem altera o sistema. A leitura de páginas fica limitada a URLs retornadas pela pesquisa da sessão, destinos públicos e conteúdo textual com tamanho/tempo limitados. O agente não deve enviar segredos, credenciais ou dados privados em consultas. Cada pesquisa e leitura é auditada.

A pesquisa permite seleção configurável: `auto` (padrão) escolhe Tavily quando `TAVILY_API_KEY` está configurada e DuckDuckGo HTML quando não está; também aceita seleção explícita de `tavily`, `duckduckgo_html` ou `searxng`. SearXNG usa `GET /search?format=json` em uma instância indicada por `SEARXNG_URL` ou `internet.searxng_url`; o administrador da instância precisa habilitar o formato JSON. O provedor escolhido é registrado na auditoria. Uma falha não provoca troca silenciosa de provedor. O provedor HTML pode sofrer alterações de marcação, bloqueios ou CAPTCHA; falhas são reportadas sem contornar desafios. O endpoint SearXNG é confiável somente por configuração explícita, não por conteúdo do modelo; redirecionamentos são rejeitados e os links dos resultados continuam submetidos à validação pública de `web_fetch`. Configure `[internet].enabled` em `config/settings.toml` ou `KALI_INTERNET_ENABLED=false` para desabilitar a pesquisa. A leitura de páginas continua sob controle local de `web_fetch`, limitada a URLs retornadas pela pesquisa da sessão; a conectividade não é necessária para operações locais. Consulte [Tavily Search API](https://docs.tavily.com/documentation/api-reference/endpoint/search) quando optar por usar esse provedor.

### Integração com Burp Suite Community

A integração é habilitada em `[burp].enabled` em `config/settings.toml` (ou por `KALI_BURP_ENABLED=true`). Essa configuração disponibiliza a capacidade ao modelo, mas não força seu uso. O modelo pode selecionar `use_burp=true` em uma chamada de ferramenta HTTP quando a inspeção do tráfego acrescentar valor técnico; se o argumento for omitido ou falso, a conexão é direta. Somente após a autorização local o executor verifica o listener e inicia `burpsuite` se necessário. O padrão é `127.0.0.1:8080`, restrito ao loopback; o processo iniciado pelo agente não é encerrado automaticamente. Se o listener não ficar disponível após uma seleção explícita, a operação falha e não segue diretamente para o alvo.

As ferramentas `http_head`, `whatweb` e `nikto` aceitam a seleção por operação `use_burp=true`; Nmap não usa proxy HTTP. A decisão é feita pelo modelo e registrada na auditoria. A integração registra o evento `burp_proxy_ready` com origem e endereço do listener. Na primeira inicialização, a interface do Burp pode exigir que o operador conclua o assistente de configuração; o agente aguarda o listener e não simula cliques na GUI. Para execução sem intervenção em cada requisição, configure uma vez em **Settings → Tools → Proxy → Default Proxy interception state** a opção **Disable interception**. Com interceptação habilitada, o Burp mantém as requisições pausadas até o operador encaminhá-las.

**Limites:** Burp Community fornece proxy e histórico HTTP, não a API de Active Scanner da edição Professional. A integração não executa nem controla o Scanner. Para HTTPS, o certificado CA do Burp precisa estar confiável pelo cliente utilizado; a configuração inicial não desativa validação TLS. O alvo continua sujeito à allowlist e à política local do caramelo.


## Auditoria

Eventos JSON Lines são gravados em `audit/logs/`, com um arquivo por sessão. A auditoria distingue solicitação, resposta do modelo, operação proposta, decisão de política, início/fim de execução e resultado observado. As saídas são limitadas. Os logs podem conter informações técnicas do alvo e devem ser protegidos.

A implementação atual é append-only no fluxo normal da aplicação, mas não é um armazenamento imutável nem uma trilha criptograficamente protegida contra adulteração por alguém com acesso ao arquivo.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Consulte a estratégia em [docs/testing.md](docs/testing.md).

## Documentação técnica

- [Arquitetura e fluxo de execução](docs/architecture.md)
- [Auditoria, taxonomia de eventos e rastreabilidade](docs/audit.md)
- [Política de segurança e autorização](docs/security-policy.md)
- [Referência de configuração](docs/configuration.md)
- [Ollama no Ubuntu Host: operação, persistência e recuperação](docs/ollama-host.md)
- [ADR 0003 — Ollama no Ubuntu Host](docs/adr/0003-ollama-no-ubuntu-host.md)
- [Estratégia de testes e validação](docs/testing.md)
- [ADR 0001 — Configuração centralizada](docs/adr/0001-configuracao-centralizada.md)
- [ADR 0002 — Agente CLI autônomo](docs/adr/0002-agente-cli-autonomo.md)
- [ADR 0005 — Descoberta dinâmica de capacidades](docs/adr/0005-descoberta-dinamica-de-capacidades.md)
- [ADR 0006 — Pesquisa web independente de provedor](docs/adr/0006-pesquisa-web-independente-de-provedor.md)
- [ADR 0007 — Integração SearXNG como provedor configurável](docs/adr/0007-integracao-searxng.md)
- [ADR 0008 — Orquestração autônoma e descoberta contínua de ferramentas CLI](docs/adr/0008-orquestracao-autonoma-ferramentas-cli.md)\n- [ADR 0009 — Inteligência documental e classificação de ferramentas para Kali Linux](docs/adr/0009-inteligencia-documental-kali-e-classificacao-pentest.md)\n- [ADR 0010 — Identidade Caramelo e consultas documentais determinísticas](docs/adr/0010-identidade-caramelo-e-consultas-documentais.md)

## Limitações do MVP

Uma sessão por processo, integração Ollama via `/api/chat`, adaptadores internos ainda limitados, sem provedores externos de capacidades nesta etapa, sem dashboard, banco, MCP ou serviço residente. A validação operacional final deve ocorrer na Kali Guest conectada ao Ollama e aos alvos isolados.
