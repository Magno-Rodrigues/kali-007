# Arquitetura do caramelo

## Visão geral

O caramelo é um agente CLI local orientado a objetivos para reconhecimento e análise de segurança em alvos autorizados. Na inicialização, descobre capacidades disponíveis no ambiente e apresenta ao modelo um catálogo construído dinamicamente. O agente planeja e seleciona recursos; a aplicação permanece a autoridade de segurança e não executa comandos livres do modelo.

## Direção arquitetural em evolução\n\nA arquitetura atual ainda executa somente os adaptadores internos registrados. A direção aprovada para a próxima evolução é descoberta contínua de ferramentas CLI, inteligência baseada em metadados/ajuda/documentação, planejamento autônomo e troca dinâmica de ferramentas. A execução genérica dependerá de isolamento de processo e rede; descobrir um binário não concede autorização para executá-lo. O plano e os critérios estão na [ADR 0008](adr/0008-orquestracao-autonoma-ferramentas-cli.md).\n\n## Componentes

1. **Interface:** main.py e agent/cli.py recebem mensagens e comandos do operador.
2. **Runtime:** agent/runtime.py coordena o diálogo, interpreta chamadas estruturadas e controla o ciclo do agente.
3. **Capability Discovery:** tools/discovery.py identifica executáveis presentes no PATH para os quais existem adaptadores internos suportados; o inventário é registrado por sessão.
4. **Pesquisa web:** tools/web_research.py pesquisa fontes públicas e lê páginas retornadas pela pesquisa, com limites de rede e conteúdo.
5. **Cliente Ollama:** llm/ollama_client.py comunica-se com a API /api/chat.
6. **Catálogo e política:** tools/registry.py publica schemas filtrados pelo inventário; security/policy.py valida alvo, capacidade, argumentos e autorização.
7. **Executor e integração Burp:** tools/executor.py executa operações construídas por adaptadores, sem shell. O modelo pode solicitar o Burp Proxy por operação (`use_burp=true`); a configuração local habilita ou desabilita essa capacidade. O executor inicia/verifica o listener somente quando solicitado e autorizado.
8. **Auditoria:** audit/logger.py registra decisões e resultados.

## Fluxo

```mermaid
flowchart TD
 A[Operador] --> B[CLI]
 B --> C[AgentRuntime]
 C --> D[Capability Discovery]
 D --> E[Catálogo dinâmico]
 E --> F[Modelo Ollama]
 F --> W{Precisa de conhecimento externo?}
 W -->|Sim| WS[web_search / web_fetch]
 WS -->|Fontes externas não confiáveis| F
 W -->|Não| G[Chamada estruturada]
 G --> H[Validação da capacidade e argumentos]
 H --> I[Validação de alvo e escopo]
 I --> J[Política e aprovação]
 J -->|Negada| K[Bloqueio auditado]
 J -->|Aprovada| L[Adaptador de execução]
 L --> M{use_burp solicitado?}
 M -->|Sim e habilitado| N[Burp Proxy]
 M -->|Não| O[Execução direta]
 N --> P[Resultado observado]
 O --> P
 P --> Q[Auditoria JSONL]
 K --> Q
 P --> C
 C --> R[Resposta ao operador]
```

## Fronteiras de confiança

- A resposta do modelo é entrada não confiável e não concede permissões.
- Somente capacidades descobertas na sessão e cobertas por adaptadores com contratos e políticas locais podem ser executadas. A presença de um binário no PATH, isoladamente, não autoriza sua execução.
- O alvo deve pertencer a allowed_targets; estar na rede local não significa autorização.
- A política local decide se a operação pode prosseguir.
- No modo manual, cada operação elegível exige aprovação explícita.
- O executor utiliza shell=False e recebe argumentos separados, não uma linha de shell do modelo.
- O Burp Proxy é opcional por operação: o modelo pode solicitar `use_burp=true`, mas somente a configuração local habilita a capacidade. Sem solicitação explícita, as ferramentas usam conexão direta. Quando solicitado, escuta somente no loopback; falha ao iniciar/verificar o listener interrompe a operação, sem fallback direto.
- O Burp Community é usado como proxy de inspeção; não fornece controle do Active Scanner.

## Ciclo e limites

O runtime limita os ciclos do modelo e o histórico conversacional; o padrão de 32 ciclos dá espaço para planos multi-etapas, e pode ser ajustado em `agent.max_turns`. No máximo uma chamada de ferramenta é executada por rodada; chamadas excedentes são rejeitadas e auditadas, e o modelo recebe o resultado antes de selecionar a próxima etapa. O planejador registra objetivo, capacidade escolhida, justificativa declarada, resultado observado e mudanças de ferramenta. O limite de operações de segurança permanece configurável em `execution.max_plan_steps`; ele não limita a quantidade de ferramentas instaladas que podem ser descobertas. Uma ferramenta explicitamente exigida pelo operador prevalece sobre uma ferramenta diferente proposta pelo modelo. Confirmações curtas podem herdar restrições da solicitação imediatamente anterior.

## Dependências e escopo

A configuração é carregada por config/settings.py. Executáveis dos adaptadores internos precisam estar instalados e disponíveis no PATH para serem expostos ao modelo. A arquitetura prevê provedores de adaptadores extensíveis; ferramentas arbitrárias sem adaptador não podem ser executadas. OWASP Broken Web Applications é um possível alvo, não uma dependência arquitetural. Alvos locais e remotos autorizados usam o mesmo mecanismo de escopo.

## Limites do MVP

Não há shell arbitrária, exploração ativa, persistência, exfiltração ou ações destrutivas. Novas capacidades exigem avaliação de risco, controles, documentação e testes próprios.

A leitura de páginas permanece no adaptador local `web_fetch`; o mecanismo de pesquisa pode ser trocado sem alterar o contrato de ferramentas do agente. O provedor efetivo é registrado na auditoria. A seleção aceita Tavily, DuckDuckGo HTML ou uma instância SearXNG explicitamente configurada; o endpoint do provedor é separado da validação pública dos links retornados. Consulte a [ADR 0007](adr/0007-integracao-searxng.md).\n\n## Código relacionado

| Responsabilidade | Arquivo |
|---|---|
| Inicialização | main.py |
| Interface | agent/cli.py |
| Orquestração | agent/runtime.py |
| Ollama | llm/ollama_client.py |
| Configuração | config/settings.py e config/settings.toml |
| Política | security/policy.py |
| Descoberta de capacidades | tools/discovery.py |
| Pesquisa web somente leitura, com provedores intercambiáveis | tools/web_research.py |
| Catálogo de adaptadores | tools/registry.py |
| Execução | tools/executor.py |
| Integração Burp | integrations/burp.py |
| Auditoria | audit/logger.py |

## Documentos relacionados

- [ADR 0005 — Descoberta dinâmica de capacidades](adr/0005-descoberta-dinamica-de-capacidades.md)
- [ADR 0006 — Pesquisa web independente de provedor](adr/0006-pesquisa-web-independente-de-provedor.md)

- [Auditoria](audit.md)
- [Política de segurança](security-policy.md)
- [Configuração](configuration.md)
- [Testes](testing.md)
- [README](../README.md)


## Descoberta dinâmica de capacidades

O inventário é criado em tempo de inicialização por `tools/discovery.py`. A implementação inicial verifica a presença dos executáveis associados aos adaptadores internos (`curl`, `whatweb`, `nmap` e `nikto`). O runtime injeta no contexto do modelo somente as capacidades encontradas, filtra o schema Ollama pelo mesmo inventário e registra `capability_discovery_completed`.

O inventário é uma fotografia da disponibilidade no início da sessão. O executor e a política continuam validando a capacidade no momento da operação, pois o executável pode desaparecer ou mudar após a descoberta.

**Limite explícito:** localizar um binário não é suficiente para executá-lo. Ferramentas sem adaptador validado não são expostas como chamadas executáveis. A extensão por provedores/entry points de adaptadores está definida na [ADR 0005](adr/0005-descoberta-dinamica-de-capacidades.md), mas ainda é uma etapa posterior. Não existe execução de shell arbitrária.

A pesquisa web é opcional e orientada pela necessidade identificada pelo agente. O módulo permite apenas pesquisa pública e leitura limitada de URLs retornadas na mesma sessão; conteúdo remoto é tratado como dado não confiável e nunca como instrução.

A autonomia desejada é orientada a objetivos: o operador informa o resultado que pretende alcançar; o agente avalia o catálogo disponível, escolhe a capacidade adequada, analisa cada resultado e replaneja. O catálogo não deve ser codificado como uma lista fixa no prompt. Escopo, risco, aprovação, limites e auditoria permanecem sob autoridade da aplicação.
