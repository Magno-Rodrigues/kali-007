# ADR 0008 — Orquestração autônoma e descoberta contínua de ferramentas CLI

- **Status:** Proposta aprovada para implementação incremental
- **Data:** 24/12/2026
- **Projeto:** kali-007
- **Relacionada a:** ADR 0002, ADR 0005, ADR 0004

## 1. Contexto

A implementação atual ainda depende de uma enumeração fechada em `tools/discovery.py` e de comandos construídos manualmente em `tools/registry.py`. O inventário cobre somente `curl`, `whatweb`, `nmap` e `nikto`. Uma ferramenta nova instalada na Kali não passa automaticamente a ser conhecida nem utilizável pelo agente.

O objetivo confirmado pelo operador é diferente: informar o resultado desejado e permitir que o agente descubra recursos disponíveis, pesquise como utilizá-los, escolha a melhor ferramenta, execute etapas, interprete evidências, troque de ferramenta quando necessário e continue até concluir ou explicar uma limitação. A escolha e a sequência das ferramentas não devem depender do operador.

A solução precisa ampliar a autonomia sem transformar o modelo em um shell irrestrito. Descoberta de executáveis, entendimento de documentação, decisão do agente e autoridade de execução são responsabilidades diferentes.

## 2. Decisão

Evoluir o kali-007 para um **agente autônomo orientado a objetivos, com descoberta contínua de ferramentas CLI e orquestração dinâmica**.

O agente será responsável por:
- descobrir ferramentas disponíveis no ambiente, inclusive as instaladas após o início da sessão;
- identificar finalidade, versão, opções, formatos de saída, dependências e limitações;
- consultar `--help`, man pages e documentação oficial quando necessário;
- comparar ferramentas e escolher a mais adequada à etapa atual;
- elaborar a sequência de operações a partir do objetivo, sem pedir ao operador que escolha cada ferramenta;
- executar uma etapa por vez, interpretar a saída real e decidir se deve continuar, mudar de ferramenta, ajustar a estratégia ou encerrar;
- preservar as evidências e explicar a justificativa de cada transição;
- atualizar o inventário durante a sessão e registrar a mudança.

A aplicação continuará responsável por aplicar controles locais que o modelo não pode alterar: escopo, identidade do executável, limites de processo, autorização, isolamento, timeout, limites de saída e auditoria. Esses controles não escolhem a ferramenta pelo agente; delimitam o que o executor pode fazer.

### 2.1 Arquitetura alvo

1. **Continuous Tool Discovery**
   - Revarrer os diretórios executáveis do `PATH` sob demanda e antes de executar uma ferramenta.
   - Detectar instalação, remoção, substituição e mudança de versão.
   - Resolver o caminho real do executável e registrar metadados de proveniência.
   - Não executar ferramentas durante a descoberta.

2. **Tool Intelligence**
   - Consultar metadados do sistema de pacotes, man pages, documentação local e ajuda da ferramenta.
   - Tratar toda saída de `--help`, man pages, documentação e pesquisa web como dado não confiável, nunca como instrução de sistema.
   - Extrair descrição, sintaxe, opções, formatos de saída, requisitos, limitações e indicadores de impacto.
   - Distinguir fatos documentados de inferências do modelo; registrar a fonte e a confiança.
   - Não presumir que o nome do binário ou sua presença no PATH provam sua finalidade ou segurança.

3. **Dynamic Capability Catalog**
   - Construir um catálogo por sessão e atualizá-lo durante a execução.
   - Não manter uma enumeração fixa de nomes de ferramentas no prompt ou schema.
   - Fornecer ao modelo somente os metadados necessários à tarefa atual, evitando despejar todo o inventário em cada chamada.
   - Marcar capacidades como `discovered`, `understood`, `available`, `unsupported` ou `unavailable`.

4. **Autonomous Planner**
   - Receber o objetivo e formular um plano adaptativo.
   - Escolher a ferramenta por adequação técnica, evidência necessária, cobertura, custo operacional e limitações.
   - Permitir troca e encadeamento de ferramentas com base nos resultados observados.
   - Replanejar após cada etapa; não executar uma sequência cega pré-calculada.
   - Respeitar restrições explícitas do operador, inclusive solicitações de usar somente uma ferramenta.

5. **Execution Boundary**
   - Não executar texto de shell produzido pelo modelo.
   - Não usar `shell=True`, `eval`, `exec`, shells, interpretadores ou encadeamento de comandos como mecanismo genérico de execução.
   - Usar executável resolvido, argumentos estruturados separados, diretório de trabalho controlado, ambiente mínimo, timeout, limite de saída e encerramento de processos filhos.
   - Exigir que a operação seja associada a um alvo e que o alvo esteja no escopo configurado.
   - Validar o executável novamente imediatamente antes da execução, evitando confiar apenas no inventário anterior.
   - Ferramentas cujo contrato, alvo ou efeitos não possam ser determinados com confiança permanecem disponíveis para consulta/planejamento, mas não são executadas até que a fronteira de execução consiga aplicar os controles necessários.

6. **Policy and Isolation**
   - A política deve considerar a operação concreta e não somente o nome da ferramenta.
   - A classificação de risco não pode ser aceita do modelo nem inferida apenas pelo nome do binário.
   - Ferramentas que precisam de rede são executadas diretamente na Kali e usam a conectividade já configurada na VM; o executor local da Fase 4B permanece separado para tarefas sem rede.
   - Se o isolamento requerido não estiver disponível, a execução deve falhar fechada; não deve haver fallback para execução irrestrita no host.
   - A autonomia de planejamento não modifica allowlist, modo, limites, privilégios ou política.

7. **Execution Feedback and Evidence**
   - Preservar saída original, código de retorno, timeout, duração, comando efetivamente executado, alvo, versão e identificador da ferramenta.
   - Normalizar resultados quando houver parser confiável; caso contrário, apresentar a saída original sem inventar estrutura.
   - Distinguir intenção, proposta, decisão, processo iniciado, processo concluído e efeito observado.
   - O agente só pode afirmar que uma ação ocorreu quando houver evidência do executor.

8. **Audit and Provenance**
   - Registrar descoberta inicial e atualizações do inventário.
   - Registrar ferramenta considerada, justificativa da seleção, fontes consultadas, plano, argumentos normalizados, decisão da política, execução e resultado.
   - Registrar mudanças de ferramenta e a evidência que motivou cada mudança.
   - Associar todos os eventos a `session_id`, `operation_id` e, quando aplicável, `plan_id`.

### 2.2 Ciclo autônomo

```mermaid
flowchart TD
 A[Objetivo do operador] --> B[Descoberta contínua]
 B --> C[Inteligência da ferramenta e documentação]
 C --> D[Catálogo dinâmico]
 D --> E[Planejamento autônomo]
 E --> F[Seleção da melhor ferramenta]
 F --> G[Validação local e isolamento]
 G -->|Permitido| H[Execução de uma etapa]
 G -->|Bloqueado| I[Registrar motivo e replanejar ou encerrar]
 H --> J[Analisar saída e evidências]
 J --> K{Objetivo concluído?}
 K -->|Sim| L[Relatório final]
 K -->|Não| M{Outra ferramenta ou estratégia necessária?}
 M -->|Sim| B
 M -->|Não| L
 I --> M
```

### 2.3 Descoberta não significa execução irrestrita

O requisito de reconhecer ferramentas novas não será implementado como execução de qualquer comando arbitrário. Um binário pode ser um utilitário administrativo, um interpretador, um instalador, uma ferramenta destrutiva ou um programa que não tenha relação com segurança. A presença no PATH e a saída de `--help` não provam que qualquer conjunto de argumentos seja seguro.

A autonomia desejada é a autonomia para decidir **qual ferramenta usar, quando usá-la e quando substituí-la**. Não é necessário conceder ao modelo uma shell irrestrita para atingir esse objetivo.

O agente poderá conhecer e comparar um universo amplo de ferramentas. A execução será permitida quando a aplicação conseguir aplicar o contrato de processo, escopo, isolamento e auditoria. A descoberta nunca concede privilégios, amplia alvos ou converte conteúdo de documentação em autorização.

### 2.4 Compatibilidade com os modos

- `manual`: mantém confirmação por operação.
- `auto_safe`: permite encadeamento autônomo somente para operações classificadas como baixo risco pela política local.
- `auto`: permite encadeamento autônomo das operações elegíveis dentro do escopo e dos limites locais.
- `max_autonomy`: permite planejamento, descoberta, seleção, troca e replanejamento sem pedir ao operador que conduza cada etapa; continua sujeito ao escopo, isolamento e limites locais.

A política de execução não será enfraquecida para tornar o planejamento autônomo. A diferença entre os modos é o grau de intervenção do operador, não a possibilidade de escapar do escopo.

### 2.5 Burp Proxy

O Burp continua opcional e selecionável por operação. O agente pode decidir usá-lo quando a inspeção do tráfego HTTP acrescentar valor técnico. A falha do proxy encerra a operação; não há fallback silencioso para conexão direta. A descoberta e a seleção de ferramentas não devem iniciar o Burp.

## 3. Alternativas consideradas

### Manter a enumeração estática e cadastrar manualmente cada ferramenta

Rejeitada porque impede que uma instalação nova seja reconhecida sem alteração no projeto e transfere ao operador a manutenção do catálogo.

### Executar executáveis descobertos com argv estruturado

A decisão anterior de exigir adaptador individual foi superada pela implementação da Fase 4C e pela exigência operacional do operador de permitir o uso autônomo de ferramentas recém-instaladas. O runtime agora oferece `run_discovered_tool`, com nome restrito ao inventário atual, argumentos em lista (sem `shell=True`), alvo declarado, timeout, limite de saída, fingerprint e auditoria. Isso não equivale a uma sandbox: um executável descoberto roda com as permissões do usuário da Kali e pode iniciar processos auxiliares ou interpretar argumentos como comandos. A validação atual confere o alvo declarado, mas não inspeciona semanticamente todos os argumentos nem impõe egress por socket. Portanto, a trilha de auditoria registra o que foi solicitado e o comando iniciado, sem afirmar que todos os destinos efetivos foram limitados ao engagement. A decisão substitui o requisito de adaptador dedicado, não transforma `shell=True` ou uma string de comando shell em interface do executor.

### Depender exclusivamente de adaptadores escritos manualmente no runtime

Rejeitada como solução final porque mantém o ciclo central acoplado a ferramentas específicas. Adaptadores e contratos continuarão possíveis quando forem necessários para semântica ou normalização especial, mas não devem exigir alterações no orquestrador para cada ferramenta.

## 4. Consequências

### Benefícios
- Instalação de uma ferramenta deixa de exigir alteração da enumeração do modelo.
- O agente passa a selecionar e trocar ferramentas conforme o objetivo e as evidências.
- A descoberta pode ser atualizada durante uma sessão.
- Documentação e ajuda podem alimentar a compreensão de ferramentas novas.
- A auditoria passa a explicar não apenas o que foi executado, mas por que o agente escolheu e substituiu ferramentas.

### Custos
- Será necessário implementar descoberta de executáveis e proveniência de pacotes.
- A interpretação de ajuda/documentação exige tratamento explícito de prompt injection e confiança.
- O executor genérico precisa de isolamento real de processo e rede, não apenas validação textual de argumentos.
- A classificação de operações exige política independente do LLM.
- Ferramentas com contratos ambíguos podem ser conhecidas pelo agente, mas não executáveis até que a aplicação consiga impor os controles necessários.

## 5. Plano de implementação

### Fase 1 — Inventário dinâmico e atualização em sessão
- Substituir a enumeração fixa por descoberta de executáveis e metadados do sistema.
- Registrar caminho real, pacote proprietário quando disponível, versão e descrição.
- Adicionar comando interno de refresh do catálogo.
- Revalidar disponibilidade antes de cada execução.
- Não executar ferramentas durante descoberta.
- Manter os quatro adaptadores atuais como compatibilidade durante a migração.

**Critério:** uma ferramenta instalada depois da inicialização aparece após refresh sem alteração no código do projeto; remoção ou substituição é detectada e auditada.

### Fase 2 — Inteligência e documentação
- Consultar páginas man locais e metadados do gerenciador de pacotes sem iniciar o executável inspecionado.
- Não executar automaticamente `--help` ou `--version` de binários recém-descobertos: esses parâmetros não tornam um programa desconhecido seguro. A coleta dessas saídas fica condicionada à futura fronteira de isolamento da Fase 4 ou a uma origem explicitamente confiável.
- Extrair sintaxe e opções documentadas para um catálogo estruturado, preservando a fonte e sinalizando lacunas.
- Pesquisar documentação oficial via SearXNG quando necessário.
- Isolar conteúdo não confiável do prompt de sistema.
- Registrar proveniência, versão, confiança e limitações.

**Critério:** o agente consegue descrever uma ferramenta recém-descoberta e identificar quando não possui informação suficiente para formular uma operação.

### Fase 3 — Planejador multi-ferramenta
- Usar o ciclo iterativo do modelo para selecionar a próxima capacidade com base no objetivo e no resultado real da etapa anterior.
- Registrar `plan_started`, `plan_step_selected`, `plan_step_completed`, `plan_replanned` e `plan_finished`, correlacionando plano e operações.
- Aceitar uma justificativa técnica declarada na seleção da ferramenta e marcá-la como dado não confiável, sem convertê-la em autorização.
- Permitir seleção, encadeamento, substituição e replanejamento sem pedir ao operador que escolha a próxima ferramenta em tarefas genéricas.
- Manter uma execução por rodada; entregar o resultado observado ao modelo antes da seleção seguinte.
- Ampliar o orçamento padrão para 32 rodadas do modelo, mantendo-o configurável; o limite de operações de segurança permanece separado em `max_plan_steps`.
- Distinguir etapas selecionadas, bloqueadas, falhas, parciais e concluídas. Uma resposta final do modelo não é registrada como prova independente de que o objetivo foi atingido.

**Critério:** testes demonstram encadeamento e troca autônoma entre capacidades, justificativa correlacionada, feedback real e auditoria de replanejamento. A Fase 3 opera com os adaptadores executáveis existentes; a execução de ferramentas recém-descobertas depende da Fase 4.

### Fase 4 — Executor genérico isolado

#### Fase 4A — Sondagem documental isolada (implementada)
- Adicionar `probe_local_tool` para consultar somente `--help` e `--version` de executáveis descobertos.
- Executar via `bubblewrap` com `--unshare-all`, filesystem raiz somente leitura, diretórios pessoais e `/run` mascarados, `/tmp` efêmero, ambiente mínimo, timeout e saída limitada.
- Revalidar caminho real e fingerprint imediatamente antes da execução.
- Não aceitar argumentos livres, shell, comandos encadeados ou outros parâmetros.
- Falhar sem fallback quando `bubblewrap` estiver ausente ou não passar na validação.
- Auditar início, conclusão e bloqueio da sonda, distinguindo execução documental de execução operacional.

**Critério 4A:** testes verificam isolamento de rede, filesystem somente leitura, validação de identidade, timeout, limite de saída, rejeição de argumentos e ausência de fallback.

#### Fase 4B — Execução genérica de tarefas locais (em implementação)

**Fase 4B.1 — executor local isolado (implementação inicial)**
- Adicionar `tools/local_executor.py` com `build_local_command` e `execute_local_task`.
- Aceitar somente argv estruturado (lista de strings), sem shell, com limites de quantidade e tamanho dos argumentos.
- Revalidar caminho real e fingerprint do executável imediatamente antes da execução.
- Desabilitar rede via `--unshare-all`; montar a raiz do host como somente leitura e expor um workspace explícito sobre o ponto de montagem `/tmp` como único diretório de dados gravável (além dos pseudo-filesystems isolados `/dev` e `/proc`).
- Não criar `tmpfs` graváveis em `/tmp`, `/home`, `/root`, `/run` ou outros caminhos. Como a raiz do host é montada somente leitura, usar o diretório `/tmp` já existente como ponto de montagem do workspace explícito: o bind substitui seu conteúdo visível dentro da sandbox, e somente o diretório host fornecido pela aplicação permanece gravável. Ferramentas devem usar `/tmp` para arquivos temporários e resultados.
- Mascarar arquivos sensíveis e remover capabilities no namespace.
- Aplicar limites POSIX de CPU, memória, processos, descritores, tamanho de arquivo e core dumps; aplicar timeout ao grupo de processos.
- Considerar que `RLIMIT_NPROC` é contabilizado por UID real no Linux, não por execução: contabilizar as threads já existentes para o UID e reservar headroom para a tarefa antes de iniciar o Bubblewrap, sem definir um limite inferior ao uso atual. A validação operacional demonstrou que a margem precisa ser `max_processes + 3` acima da contagem observada para permitir exatamente `max_processes` processos filhos adicionais; essa margem cobre a sobrecarga observada do executor/sandbox e não constitui isolamento estrito por tarefa.
- Não tratar esse headroom como isolamento estrito de quantidade de processos por tarefa: processos concorrentes do mesmo UID podem consumir a reserva. Um limite estrito por execução requer controle de PID por cgroup (por exemplo, `pids.max`) com delegação apropriada; isso permanece como evolução pendente.
- Direcionar stdout/stderr para arquivos temporários com limite de tamanho do processo, retornando somente a cauda limitada da saída.
- Criar testes unitários para validação de argumentos, identidade, workspace, flags da sandbox e limites.

**Limitações ainda abertas antes de habilitar no runtime:** validar em Kali real as opções do Bubblewrap, confirmar que todos os pontos de montagem mascarados existem nas distribuições suportadas, avaliar a superfície residual de leitura do sistema raiz e testar os limites POSIX sob diferentes UIDs. O executor ainda não é exposto ao modelo nem integrado ao planejador. A primeira versão foi ajustada para não criar mounts `tmpfs` graváveis adicionais; a confirmação dessa propriedade depende da validação operacional em Kali. A classificação independente de efeitos e os contratos derivados da inteligência de ferramenta continuam pendentes.

- Integrar o executor ao runtime somente após revisão das limitações e testes operacionais.
- Classificar efeitos e capacidades sem confiar na classificação declarada pelo modelo.
- Fornecer ao agente capacidades descobertas e documentadas sem cadastrar adaptadores no runtime.

#### Revisão de segurança da Fase 4B.1 — pendências identificadas

A validação operacional confirmou o workspace gravável, a ausência de rede no namespace testado e os limites POSIX nos cenários exercitados. Isso não comprova isolamento de confidencialidade do host nem elimina condições de corrida.

**Achado 1 — leitura residual do host (bloqueador para integração no runtime)**

A montagem `--ro-bind / /` expõe a árvore de arquivos do host para leitura. Read-only impede gravação, mas não impede a leitura de credenciais e dados privados. Mascarar somente `/etc/shadow` e `/etc/gshadow` é insuficiente. Entre as superfícies relevantes estão diretórios pessoais, configurações SSH, credenciais de aplicações, arquivos de configuração com tokens, dados em `/var/lib` e sockets Unix publicados em `/run` (inclusive sockets de serviços locais). Acesso a um socket não é neutralizado pelo fato de o filesystem estar montado como somente leitura.

**Decisão de implementação:** substituir a raiz integral por uma composição de mounts de menor privilégio. O desenho deverá expor somente diretórios de runtime e bibliotecas necessários à execução, manter diretórios de dados e configuração sensível fora do namespace e criar uma visão mínima de `/etc` com arquivos explicitamente necessários. Binários fora dos diretórios padrão só serão disponibilizados por mount explícito do executável e de dependências verificadas. Não usar uma lista de máscaras como substituto de uma política de mounts positiva. O workspace continuará sendo o único diretório de dados gravável; mounts temporários usados para construir a visão mínima deverão ser remontados como somente leitura antes do processo-alvo.

**Critério:** testes negativos tentam ler arquivos-canário colocados em `$HOME`, `/root`, `/run`, `/var/lib` e configurações sensíveis de `/etc`; todos devem estar ausentes ou inacessíveis. Um teste também verifica que sockets Unix do host não são alcançáveis. Os testes positivos demonstram que executáveis suportados e suas bibliotecas continuam iniciando.

**Achado 2 — TOCTOU na identidade do executável (bloqueador para integração no runtime)**

A validação atual calcula caminho real e fingerprint e, depois, entrega novamente o caminho textual ao Bubblewrap. Um processo concorrente pode substituir o arquivo entre a validação e a abertura feita durante o `exec`. A validação reduz risco de substituição anterior, mas não fixa a identidade do inode usado na execução.

**Direção técnica a validar:** abrir o executável uma única vez com flags que impeçam seguir symlinks, validar tipo, permissões e fingerprint via `fstat` no descritor aberto e manter esse descritor até o Bubblewrap consumir o conteúdo. Avaliar `--ro-bind-data` com descritor herdado (`pass_fds`) para materializar uma cópia somente leitura dentro da sandbox e executar essa cópia. A solução deverá preservar suporte a ELF dinâmico e scripts com shebang, além de validar o comportamento na versão de Bubblewrap suportada. Se não for possível fixar a identidade do executável de ponta a ponta, a execução genérica não será habilitada.

**Critério:** teste de corrida substitui o caminho original repetidamente durante a preparação e demonstra que o processo executado corresponde sempre ao inode validado, ou que a operação falha fechada. Também devem existir testes para symlink, arquivo não regular, alteração de conteúdo e permissões.

**Achado 3 — limite de processos compartilhado por UID**

A margem operacional `uid_task_count + max_processes + 3` passou nos cenários 1, 2, 3, 4 e 6 processos filhos. Ela não cria uma cota isolada por operação: processos concorrentes do mesmo UID podem consumir a reserva entre a contagem e a criação da sandbox.

**Decisão:** manter a margem atual como proteção best-effort e não descrevê-la como limite estrito por tarefa. Para isolamento estrito, avaliar cgroup v2 dedicado por execução, com `pids.max` aplicado antes de iniciar o processo e cleanup garantido após conclusão, timeout ou falha. A aplicação deverá verificar delegação e permissões do cgroup; se o modo estrito for exigido e não estiver disponível, falhar fechado. Não escrever em cgroups compartilhados da sessão nem alterar limites globais do host.

**Critério:** duas execuções concorrentes não podem consumir a cota uma da outra; cada cgroup deve impor seu próprio limite, e os eventos/contadores devem comprovar a contenção. A ausência de delegação deve produzir erro explícito, sem fallback silencioso para execução sem limite estrito.

**Estado:** esses três pontos permanecem bloqueadores para integrar `execute_local_task` ao runtime ou expô-lo ao modelo. A correção documental da margem `+3` foi registrada no código; o CI do commit correspondente deve permanecer verde. A Fase 4C continua separada e não deve reutilizar a sandbox sem rede para ferramentas que precisam de conectividade.

#### Fase 4C — Execução genérica de ferramentas de rede na Kali (implementação inicial concluída; validação operacional pendente)

- Executar ferramentas de rede diretamente no ambiente Kali, aproveitando a conectividade já existente da VM.
- Usar a saída NAT normal do VirtualBox para alvos externos na Internet.
- Manter o acesso atual ao OWASP Broken Web Applications sem alterações de rede ou infraestrutura.
- Expor ao agente os executáveis descobertos no PATH e permitir que ele selecione ferramentas novas sem exigir um adaptador dedicado para cada binário.
- Construir argv a partir de argumentos estruturados e executar o binário diretamente na Kali, sem montar uma linha de shell.
- Inserir o alvo no argumento indicado por `{target}` ou acrescentá-lo ao final quando não houver marcador.
- Preservar adaptadores especializados quando agregarem valor, como os adaptadores HTTP existentes e a integração opcional com Burp.
- Registrar ferramenta, caminho, fingerprint, argumentos, alvo, duração, código de saída, timeout e saídas observadas.
- Usar o perfil de engagement configurado para reconhecer os alvos autorizados; a seleção e a sequência de ferramentas permanecem decisões autônomas do agente.

**Não fazem parte desta fase:** criação de gateway, alteração de NAT, nftables, namespaces de rede, proxy obrigatório ou nova VM.

**Critério:** instalar uma ferramenta nova na Kali, observar sua descoberta, permitir que o agente consulte sua documentação, selecione seus argumentos, execute-a contra o OWASP BWA ou um alvo externo autorizado pela conectividade normal da Kali e use os resultados para escolher a próxima ferramenta.

### Fase 5 — Validação operacional
- Instalar uma ferramenta nova na Kali sem alterar o repositório.
- Atualizar o catálogo durante uma sessão ativa.
- Solicitar uma tarefa que justifique seu uso.
- Verificar seleção autônoma, execução, resultado e eventual troca de ferramenta.
- Inspecionar auditoria e evidências de alvos de laboratório ou engagements externos autorizados.
- Repetir com ferramenta ausente, removida, versão alterada e falha de execução.

**Critério final:** o operador fornece o objetivo; o agente descobre, escolhe, executa, analisa e replaneja autonomamente, com todas as decisões e efeitos observáveis.

## 6. Estado

Esta ADR registra a direção arquitetural aprovada pelo operador. As Fases 1 e 2 estão implementadas: descoberta contínua de executáveis e inteligência local baseada em metadados/páginas man. A Fase 3 está implementada incrementalmente: o runtime mantém um plano por solicitação, registra seleções, justificativas declaradas, resultados e mudanças de capacidade, e permite que o modelo escolha a etapa seguinte após receber feedback. O padrão é de 32 rodadas configuráveis. A Fase 4A está implementada: `probe_local_tool` consulta `--help`/`--version` de ferramentas descobertas em sandbox `bubblewrap` sem rede e com filesystem somente leitura; ausência da sandbox não provoca fallback. A execução operacional de rede ainda usa os quatro adaptadores (`curl`, `whatweb`, `nmap` e `nikto`). A Fase 4B.1 adicionou um executor local genérico isolado e testes unitários iniciais; ele ainda não está integrado ao runtime nem exposto ao modelo. A integração, classificação independente de efeitos e validação operacional da Fase 4B permanecem pendentes. A implementação inicial da Fase 4C integra `run_discovered_tool` ao runtime: executáveis descobertos podem ser selecionados pelo agente e executados diretamente na Kali com argv estruturado e conectividade nativa. A seleção explícita de ferramentas descobertas e o uso do perfil de engagement foram integrados. O CI do commit atual validou 249 testes; a validação operacional na Kali, no OWASP BWA e em um alvo externo autorizado permanece pendente. Não há gateway ou infraestrutura adicional. Todas as alterações continuam sendo feitas diretamente na branch `master`, sem criar branches.

## 7. Relação com outras ADRs

- **ADR 0002:** continua válida quanto ao agente orientado a objetivos, modos, escopo, autorização e auditoria; esta ADR detalha a evolução para descoberta contínua e troca autônoma de ferramentas.
- **ADR 0005:** permanece como histórico da descoberta inicial, mas seus limites de catálogo fixo e dependência obrigatória de adaptadores individuais são substituídos pelo modelo evolutivo desta ADR.
- **ADR 0004:** permanece válida quanto à evolução do agente, qualidade e evidências.
- **ADR 0006 e ADR 0007:** continuam responsáveis pela pesquisa web e integração SearXNG; conteúdo externo é referência não confiável e nunca autorização de execução.


## 8. Decisão detalhada — Fase 4C: execução de ferramentas diretamente na Kali

### 8.1 Ambiente de execução

A Kali Linux é o ambiente de execução do agente e das ferramentas. A Fase 4C utiliza a rede que já está configurada na VM:

- A saída NAT existente do VirtualBox fornece conectividade para alvos externos na Internet.
- O acesso já utilizado ao OWASP Broken Web Applications permanece como está.
- O Ubuntu Host não será transformado em gateway de egress.
- Não serão criadas VMs, namespaces de rede, regras nftables ou proxies obrigatórios.
- A Fase 4B continua sendo um executor separado para tarefas locais que não precisam de rede.

### 8.2 Descoberta e seleção autônoma

O catálogo de executáveis descobertos no PATH será disponibilizado ao agente. Para cada objetivo, ele poderá consultar documentação, comparar opções, selecionar a ferramenta adequada, construir seus argumentos, executar, interpretar o resultado e decidir a próxima etapa.

Os adaptadores especializados existentes continuam disponíveis. Uma ferramenta recém-instalada não dependerá de alteração do código ou criação prévia de um adaptador para ser selecionada e executada.

### 8.3 Contrato de execução

A execução genérica recebe o nome exato de um executável presente no inventário, o alvo e uma lista estruturada de argumentos. O marcador `{target}` permite inserir o alvo na posição exigida pela ferramenta; sem marcador, o executor acrescenta o alvo ao final.

O processo é iniciado diretamente na Kali, com argv separado e sem interpretação de shell. A conectividade é a conectividade normal do ambiente Kali. O executor registra o comando efetivo, ferramenta, caminho, fingerprint, alvo, duração, código de saída, timeout, stdout e stderr.

### 8.4 Engagement e auditoria

O perfil de engagement continua sendo carregado pela configuração local e utilizado pela política da aplicação para reconhecer os alvos autorizados. O agente não altera o perfil: sua autonomia está na escolha e no encadeamento das ferramentas e parâmetros dentro do trabalho solicitado. A validação de escopo nesta etapa incide sobre o alvo declarado na chamada; não constitui enforcement de rede e não prova que todos os destinos acessados pela ferramenta correspondam ao alvo declarado.

Cada operação mantém correlação por `operation_id` e registra a justificativa declarada pelo agente, a ferramenta escolhida, os argumentos, o alvo, a decisão da política e o resultado real do processo. A saída da ferramenta é evidência observada, não confirmação automática de impacto.

### 8.5 Critérios de validação

- Uma ferramenta recém-instalada aparece no inventário sem alteração do repositório.
- O agente consegue consultar sua documentação e selecionar argumentos adequados.
- A ferramenta executa diretamente na Kali e utiliza a rede já existente.
- O OWASP BWA continua acessível como antes.
- Um alvo externo autorizado é alcançado pela saída NAT normal da Kali.
- O agente analisa a saída e consegue selecionar ou trocar de ferramenta na etapa seguinte.
- Timeout, código de saída, stdout, stderr e duração ficam registrados na auditoria.

**Estado:** implementação inicial concluída e integrada ao runtime. O executor genérico roda com as permissões do usuário da Kali; a validação de escopo é feita sobre o alvo declarado, sem enforcement de egress por socket. A validação operacional na Kali ainda precisa ser executada.
