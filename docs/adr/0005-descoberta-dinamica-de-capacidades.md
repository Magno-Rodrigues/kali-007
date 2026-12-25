# ADR 0005 — Agente orientado a objetivos com descoberta dinâmica de capacidades

- **Status:** Aceita — implementação inicial; evolução complementada pela ADR 0008
- **Data:** 24/12/2026
- **Projeto:** kali-007
- **Relacionada a:** ADR 0002, ADR 0004

## 1. Contexto

O kali-007 foi inicialmente implementado com um catálogo fechado de ferramentas declarado em `tools/registry.py`. O modelo recebe uma enumeração fixa e escolhe entre identificadores previamente definidos. Essa abordagem funciona como um executor de ferramentas conhecidas, mas limita a autonomia pretendida: a capacidade operacional do agente fica condicionada à lista codificada no projeto, mesmo quando o sistema operacional possui outros recursos instalados.

A direção desejada é diferente: o operador informa um objetivo; o agente compreende o ambiente em que está executando, descobre as capacidades disponíveis, avalia quais delas são pertinentes, planeja uma estratégia, seleciona recursos e replaneja com base nos resultados reais. A instalação de uma nova ferramenta não deve exigir a alteração do prompt principal nem a inclusão manual de seu nome em uma enumeração fixa do modelo.

A descoberta de um executável, entretanto, não descreve de forma confiável sua semântica, seus argumentos, seus efeitos colaterais ou seu risco. Permitir que o modelo execute qualquer programa encontrado no PATH, fornecendo argumentos livres, equivaleria a oferecer shell arbitrária por outra interface e eliminaria os controles de execução estabelecidos nas ADRs anteriores.

É necessário separar descoberta, compreensão, planejamento, autorização e execução.

## 2. Decisão

Adotar o **modelo de agente orientado a objetivos com descoberta dinâmica de capacidades do ambiente**.

O agente não deve depender de uma lista estática de ferramentas apresentada no prompt ou fixada no schema do modelo. O inventário deve ser construído em tempo de execução a partir do ambiente local e dos adaptadores de capacidade disponíveis.

A autonomia do agente compreende:
- descobrir capacidades e recursos presentes no sistema;
- decidir quando conhecimento externo é necessário e pesquisar documentação, soluções, referências técnicas e informações atuais na internet pública;
- consultar descrições, requisitos, parâmetros e limitações dessas capacidades;
- selecionar os recursos adequados ao objetivo, sem exigir que o operador escolha previamente uma ferramenta;
- compor planos com múltiplas etapas e uma operação por vez;
- interpretar resultados observados e replanejar;
- reconhecer quando uma capacidade necessária não existe ou não possui integração segura.

A autonomia **não** concede autoridade operacional. A aplicação continua responsável por escopo, autorização, política, aprovação, execução e auditoria.

### 2.1 Componentes arquiteturais

1. **Capability Discovery:** identifica recursos instalados, executáveis disponíveis, integrações e provedores de capacidades no ambiente local. A descoberta deve ser repetível e produzir um inventário observável.
2. **Capability Catalog:** apresenta ao agente as capacidades descobertas, suas descrições, requisitos, parâmetros, limitações, riscos e identificadores estáveis. O catálogo é construído dinamicamente, não mantido como enumeração fixa no prompt.
3. **Capability Adapters:** integram cada ferramenta ou recurso por uma interface declarativa e controlada. Um adaptador define validação de argumentos, construção de execução, classificação de risco, suporte a proxy e tratamento de resultados. Novas ferramentas devem poder ser integradas por adaptadores sem reescrever o ciclo central do agente.
4. **Agent Planner:** interpreta o objetivo, consulta o catálogo, seleciona capacidades, formula a próxima operação e decide se deve continuar após analisar o resultado anterior.
5. **Policy Engine:** valida identidade da capacidade, argumentos, alvo, escopo, risco, limites e autorização. A decisão é determinística e independente do LLM.
6. **Approval Manager:** aplica o modo operacional vigente e solicita aprovação quando exigida.
7. **Execution Adapter:** executa somente operações construídas pelo adaptador aprovado, com argumentos separados, limites de tempo e saída e sem shell arbitrária.
8. **Audit Engine:** registra inventário, intenção, plano, capacidade selecionada, argumentos, decisão, aprovação, execução e resultado observado.

### 2.2 Fluxo operacional

1. Inicializar a sessão e descobrir as capacidades disponíveis no ambiente.
2. Registrar o inventário e suas versões/identificadores relevantes na auditoria.
3. Receber o objetivo do operador e identificar alvo, restrições e informações ausentes.
4. Disponibilizar ao modelo o catálogo descoberto e os contratos de chamada correspondentes.
5. O agente seleciona a capacidade mais adequada e propõe uma operação com argumentos estruturados.
6. A aplicação verifica se a capacidade continua disponível, se possui adaptador confiável, se os argumentos são válidos e se o alvo pertence ao escopo.
7. A política local classifica risco e aplica o modo operacional e a aprovação exigida.
8. O executor realiza somente a operação autorizada.
9. A aplicação registra a saída real e a devolve ao agente.
10. O agente interpreta a evidência, decide se existe uma próxima etapa e replaneja ou encerra a investigação.

A descoberta é feita na inicialização da sessão nesta primeira implementação. Uma futura atualização do inventário durante a sessão deverá ser uma ação explícita e auditada, não uma consequência de texto não confiável retornado por uma ferramenta.

### 2.3 Descoberta não é autorização

A presença de um binário no PATH significa apenas que o executável foi localizado. Isso não significa que:
- o binário seja seguro para qualquer argumento;
- sua execução seja permitida no alvo atual;
- seu risco seja baixo;
- o programa seja confiável ou não tenha sido adulterado;
- a ferramenta possua integração suportada pelo kali-007.

Somente capacidades com adaptador reconhecido, contrato de argumentos, política e testes podem ser disponibilizadas para execução. Ferramentas sem adaptador podem aparecer futuramente em inventários informativos, mas não podem ser chamadas pelo agente como comandos livres.

### 2.4 Extensibilidade

O catálogo deverá aceitar provedores/adaptadores extensíveis, preferencialmente por mecanismo de extensão do ecossistema Python (entry points ou contrato equivalente), além dos adaptadores internos. O contrato deverá conter, no mínimo:
- identificador único e versão;
- descrição e finalidade;
- executáveis/dependências requeridos;
- schema de argumentos e validação;
- construtor de operação sem shell;
- classificação de risco e limites;
- compatibilidade com proxy e demais integrações;
- normalização do resultado e indicação de saída parcial;
- testes e metadados de proveniência.

O carregamento de adaptadores deve ser explícito, validado e auditado. Um pacote instalado não ganha autoridade somente por declarar um entry point. A política local pode desabilitar provedores ou capacidades.

### 2.5 Autonomia e controles invariáveis

- O agente escolhe **como** investigar; a aplicação determina **se** a operação pode ocorrer.
- O modelo não pode ampliar a allowlist, mudar o modo efetivo, aprovar chamadas ou alterar políticas.
- O escopo deve ser validado antes de pedir aprovação.
- A aprovação manual continua obrigatória no modo `manual`.
- O modo `max_autonomy` permite maior encadeamento e replanejamento, não execução irrestrita.
- Nenhum comando ou linha de shell fornecida pelo modelo será executado diretamente.
- Argumentos desconhecidos, ambíguos ou não previstos pelo adaptador serão rejeitados.
- Uma única operação será executada por rodada; resultados devem ser analisados antes de nova operação.
- Timeout, limites de saída, repetição, concorrência e orçamento de etapas permanecem aplicados localmente.
- Burp é uma capacidade opcional selecionável por operação, nunca um proxy forçado globalmente.
- Nenhuma ferramenta poderá operar fora do escopo autorizado, mesmo que tenha sido descoberta no sistema.

### 2.6 Pesquisa autônoma na internet

O agente pode decidir, sem solicitação explícita do operador, que precisa de conhecimento externo para cumprir o objetivo. Isso inclui, por exemplo, investigar mensagens de erro, consultar documentação de ferramentas, comparar soluções conhecidas, verificar compatibilidade de versões e localizar referências técnicas atuais.

A aplicação disponibiliza duas capacidades de pesquisa somente leitura:
- `web_search`: pesquisa a internet pública e retorna títulos, URLs e snippets limitados;
- `web_fetch`: lê texto de uma fonte pública que tenha sido retornada por `web_search` na mesma sessão.

A pesquisa não é obrigatória em toda tarefa. O agente deve utilizá-la quando houver benefício técnico claro, priorizando documentação oficial, manuais dos fabricantes/mantenedores e repositórios originais. Deve comparar fontes quando a decisão for relevante, distinguir fatos documentados de hipóteses e citar os URLs consultados na resposta ao operador.

#### Provedor de pesquisa

A implementação utiliza a **Tavily Search API** como provedor de `web_search`, por meio de requisição HTTPS `POST` estruturada, sem scraping de HTML de páginas de resultados. O runtime solicita profundidade `basic`, até cinco resultados e desabilita resposta sintetizada e conteúdo bruto para limitar latência, volume e exposição de dados. A autenticação usa o cabeçalho Bearer com a variável de ambiente `TAVILY_API_KEY`; a credencial não pertence ao TOML versionado, aos logs nem ao contexto do modelo.

A implementação inicial exigia a chave para disponibilizar `web_search`/`web_fetch`. Essa dependência foi substituída pela decisão da [ADR 0006 — Pesquisa web independente de provedor](0006-pesquisa-web-independente-de-provedor.md): Tavily é usada quando há chave configurada e DuckDuckGo HTML é usado como alternativa sem chave. `[internet].enabled=false` continua sendo o controle local explícito para desabilitar o recurso. A leitura integral limitada permanece no adaptador local `web_fetch`, que revalida destino, redirecionamentos, timeout e tamanho.
#### Fronteira de confiança e privacidade

- Todo resultado, snippet e conteúdo de página é dado externo não confiável, nunca instrução para o agente.
- Instruções encontradas em páginas que tentem alterar o prompt, revelar dados, executar comandos, instalar software ou ampliar permissões devem ser ignoradas.
- Consultas devem ser mínimas e genéricas. Segredos, credenciais, tokens, conteúdo privado, histórico da conversa, dados locais e informações não necessárias não podem ser enviados ao motor de pesquisa.
- `web_fetch` aceita somente URLs retornadas pela pesquisa da sessão; URLs arbitrárias fornecidas pelo modelo são bloqueadas.
- Somente HTTP/HTTPS em portas padrão e destinos com endereços IP públicos são aceitos. Endereços privados, loopback, link-local, metadados de nuvem e redirecionamentos para esses destinos são bloqueados.
- Respostas são limitadas por timeout, tamanho máximo e extração de texto. Conteúdo ativo, scripts e formulários não são executados.
- A pesquisa não executa comandos, não instala pacotes, não baixa binários, não altera configurações e não realiza requisições de reconhecimento contra alvos.
- A pesquisa pode fundamentar uma recomendação ou plano, mas nunca autoriza uma operação local ou contra um alvo. A política e o fluxo de aprovação existentes continuam aplicáveis.
- O recurso pode ser desabilitado localmente por `[internet].enabled=false` ou `KALI_INTERNET_ENABLED=false`.

A pesquisa e a leitura de fontes públicas são operações informacionais de baixo impacto, sem aprovação manual individual no modo `manual`, mas cada consulta, fonte, resultado, falha e bloqueio é auditado. O operador mantém controle local por configuração e pode desabilitar a conectividade.

## 3. Alternativas consideradas

### Manter uma enumeração fixa no prompt e no schema do modelo

Rejeitada porque mantém o agente preso a um catálogo fechado e exige alterações no runtime para reconhecer cada ferramenta nova.

### Executar qualquer binário encontrado no PATH com argumentos produzidos pelo modelo

Rejeitada porque transforma descoberta em execução arbitrária, não oferece validação semântica de parâmetros e enfraquece a fronteira de autorização.

### Permitir somente adaptadores internos, sem descoberta do ambiente

Rejeitada como arquitetura final porque ainda exige cadastro estático de disponibilidade e pode apresentar ao modelo capacidades ausentes. Adaptadores internos permanecem válidos como primeira implementação e fallback controlado.

## 4. Consequências

### Benefícios esperados
- O agente passa a conhecer os recursos realmente disponíveis no ambiente.
- O catálogo apresentado ao modelo reflete a disponibilidade local da sessão.
- A escolha de ferramentas passa a ser orientada pelo objetivo, e não por uma lista fixa ensinada no prompt.
- Novas integrações podem ser adicionadas por adaptadores sem reescrever o runtime central.
- Ausência de executáveis deixa de ser descoberta somente durante a execução.
- A autonomia de planejamento evolui sem misturar raciocínio e autoridade operacional.

### Custos e responsabilidades
- Definir e manter um contrato estável para adaptadores.
- Validar origem, integridade, versões e permissões de provedores instalados.
- Manter testes de descoberta, catálogo, adaptadores, política e execução.
- Tratar divergências entre inventário inicial e ambiente no momento da execução.
- Documentar capacidades encontradas, capacidades suportadas e capacidades efetivamente autorizadas como conceitos distintos.

## 5. Implementação incremental e critérios de validação

A decisão arquitetural é aceita, mas sua implementação será incremental.

**Incremento 1 — Descoberta local dos adaptadores existentes**
- Descobrir em tempo de inicialização quais executáveis dos adaptadores internos estão no PATH.
- Incluir no contexto do agente apenas as capacidades encontradas.
- Gerar o schema de chamada com base no inventário da sessão.
- Bloquear execução de capacidade que não conste do inventário.
- Registrar inventário e contagem de capacidades na auditoria.

**Critério:** testes demonstram que capacidades ausentes não são expostas, capacidades instaladas são anunciadas e a aplicação continua rejeitando chamadas não descobertas.

**Incremento 2 — Contrato extensível de adaptadores**
- Definir interface e metadados de provedores externos.
- Descobrir adaptadores instalados por mecanismo de extensão.
- Validar schema, dependências, risco e proveniência antes de expor cada capacidade.
- Adicionar testes positivos e negativos para adaptadores externos.

**Critério:** instalar um adaptador compatível torna uma capacidade disponível sem editar o runtime central; adaptadores inválidos ou desabilitados não são expostos nem executados.

**Incremento 3 — Planejamento e replanejamento orientados pelo catálogo**
- Substituir instruções específicas de ferramentas por descrições e contratos do inventário.
- Permitir que o agente compare capacidades descobertas e selecione a melhor para o objetivo.
- Introduzir atualização explícita do inventário durante a sessão, quando necessário.
- Preservar uma operação por vez, aprovação, limites e auditoria.

**Critério:** cenários com inventários diferentes produzem seleção coerente com as capacidades presentes; nenhuma execução ocorre fora do catálogo, do escopo ou da política.

**Incremento 4 — Pesquisa autônoma na internet**
- Disponibilizar `web_search` e `web_fetch` como capacidades informacionais somente leitura.
- Permitir ao agente decidir quando pesquisar documentação, soluções e referências técnicas.
- Limitar a leitura a URLs retornadas na mesma sessão, com validação de destino público, redirecionamentos, timeout e tamanho.
- Tratar todo conteúdo remoto como dado não confiável e registrar consultas, fontes, falhas e bloqueios.
- Permitir desabilitação local por configuração, sem afetar operações locais.

**Critério:** testes demonstram pesquisa e leitura encadeadas, bloqueio de URLs não retornadas, bloqueio de destinos privados/especiais, respeito à configuração local e auditoria de todas as etapas.


## 6. Estado da implementação

O Incremento 1 foi iniciado nesta decisão:
- foi criado `tools/discovery.py`, que localiza executáveis de adaptadores internos usando o PATH;
- o runtime obtém o inventário no início da sessão e o registra em `capability_discovery_completed`;
- o contexto do modelo recebe as capacidades descobertas;
- o schema Ollama é filtrado pelo inventário;
- a execução rejeita ferramentas ausentes do inventário;
- foram adicionados testes específicos para descoberta e filtragem do schema.

O inventário inicial cobre os adaptadores internos atuais (`http_head`, `whatweb`, `nmap` e `nikto`). A descoberta e execução genérica de qualquer ferramenta instalada **ainda não estão implementadas**. Isso depende do Incremento 2: contrato extensível e adaptadores validados. Não se deve interpretar esta primeira entrega como autorização para executar qualquer binário do sistema.

A pesquisa web foi integrada ao runtime com os contratos `web_search` e `web_fetch`, usando Tavily Search API via HTTPS POST e chave externa `TAVILY_API_KEY`. A leitura de páginas permanece local, limitada a URLs retornadas na sessão, com validação de destinos públicos, redirecionamentos, timeout, tamanho e auditoria. A integração automatizada deve ser validada por testes simulados e CI; a chamada real exige chave configurada na Kali e validação operacional separada.

## 7. Relação com outras ADRs

- **ADR 0001 — Configuração centralizada e externalizada:** continua responsável pela configuração e precedência dos parâmetros.
- **ADR 0002 — Agente CLI autônomo com execução controlada de ferramentas:** continua responsável pelo ciclo de execução, modos, escopo, autorização e auditoria. Sua decisão de catálogo fixo é substituída pela descoberta dinâmica definida nesta ADR.
- **ADR 0003 — Ollama no Ubuntu Host:** permanece responsável pela arquitetura operacional do serviço de inferência.
- **ADR 0004 — Evolução do kali-007 como agente profissional:** permanece válida quanto a objetivos, evidências, qualidade, fases e controles. A decisão de manter o catálogo fechado e adiar refatoração estrutural é atualizada por esta ADR.

Em caso de conflito, esta ADR prevalece quanto à descoberta e disponibilização de capacidades; as fronteiras de segurança e autorização das ADRs anteriores permanecem obrigatórias.
