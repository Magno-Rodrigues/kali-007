# ADR 0004 — Evolução do caramelo como agente profissional de operações de segurança

- **Status:** Aceita
- **Data:** 23/12/2026
- **Projeto:** caramelo

## 1. Contexto

O objetivo estratégico do caramelo é evoluir de uma CLI conversacional que seleciona e executa ferramentas de reconhecimento para um agente de operações de segurança capaz de conduzir investigações técnicas de forma metódica, contextual e orientada por evidências.

A ambição é atingir um padrão de competência comparável ao de um profissional experiente de segurança ofensiva e avaliação de segurança, atuando exclusivamente em ambientes e ativos para os quais exista autorização. O valor do agente não será medido pela quantidade de comandos executados ou pelo grau de autonomia aparente, mas pela qualidade do raciocínio, precisão das conclusões, confiabilidade operacional e rastreabilidade.

A evolução exige preservar uma distinção arquitetural já estabelecida na ADR 0002: o modelo pode interpretar solicitações, formular hipóteses, planejar e propor operações; a aplicação continua sendo a autoridade determinística para escopo, autorização, política, execução e auditoria.

O projeto está em fase de validação da fundação. O runtime, a seleção de ferramentas, o tratamento de alvos ausentes, os modos operacionais, a integração com Ollama e os mecanismos de auditoria ainda precisam ser validados operacionalmente antes de receberem novas camadas de complexidade.

## 2. Decisão

Adotar como direção estratégica a evolução incremental do caramelo para um **Security Operations Agent** especializado em investigação e avaliação de segurança autorizadas.

O agente deverá combinar raciocínio técnico, planejamento, execução controlada, interpretação de resultados, correlação de evidências e comunicação profissional. A evolução será guiada pelos princípios e fases descritos nesta ADR.

### 2.1 Princípios fundamentais

1. **Evidência antes de conclusão:** nenhuma vulnerabilidade, exposição, execução ou impacto poderá ser declarado sem evidência observável suficiente. Hipóteses, inferências e fatos confirmados deverão ser claramente diferenciados.
2. **Autonomia sem autoridade implícita:** o modelo poderá recomendar e propor operações, mas não poderá conceder permissões a si próprio, ampliar o escopo, alterar a política efetiva ou contornar aprovações.
3. **Autorização independente:** validação de alvo, allowlist, classificação de risco, aprovação e execução permanecerão sob controle da aplicação, independentemente da resposta do LLM.
4. **Investigação orientada por objetivo:** o agente deverá selecionar etapas e ferramentas em função da solicitação, do contexto e das evidências já obtidas, sem executar ferramentas por hábito ou apenas para demonstrar atividade.
5. **Uma operação por vez:** cada resultado real deverá ser analisado antes de uma nova operação ser proposta, respeitando o fluxo sequencial estabelecido na ADR 0002.
6. **Rastreabilidade integral:** solicitações, planos ou intenções relevantes, chamadas propostas, decisões de política, aprovações, execuções, resultados, bloqueios e conclusões deverão permanecer distinguíveis e auditáveis.
7. **Incerteza explícita:** resultados inconclusivos, limitações de cobertura, falhas, timeouts e ausência de evidência não poderão ser apresentados como confirmação.
8. **Segurança por padrão:** nenhuma nova capacidade de risco será habilitada apenas porque o modelo consegue solicitá-la. Cada capacidade deverá ter escopo, política, controles e testes próprios.
9. **Evolução validada:** novas camadas serão introduzidas somente depois que a etapa anterior atingir seus critérios de aceitação.
10. **Identidade própria:** a CLI manterá identidade visual e experiência próprias. Referências a outros agentes podem orientar qualidade de interação, mas não justificam copiar marcas, logotipos ou identidade visual de terceiros.

### 2.2 Competências-alvo

O agente deverá evoluir progressivamente nas seguintes competências:

- **Reconhecimento e superfície de ataque:** identificação contextual de hosts, serviços, tecnologias e exposições.
- **Segurança de aplicações web:** análise de tecnologias, configurações, comportamento e possíveis vulnerabilidades.
- **Avaliação de vulnerabilidades:** formulação e validação de hipóteses, classificação de severidade e distinção entre achados confirmados e potenciais.
- **Segurança de sistemas e redes:** interpretação de serviços, configurações e relações entre componentes.
- **Identidade e ambientes corporativos:** análise de controles de identidade e ambientes como Active Directory, quando houver ferramentas, laboratório e autorização específicos.
- **Cloud Security:** avaliação de configurações, permissões e superfícies de exposição em ambientes de nuvem autorizados.
- **Threat Intelligence e contexto adversário:** contextualização de achados com taxonomias e referências como MITRE ATT&CK, sem inferir técnicas que não sejam sustentadas pelas evidências.
- **Relatórios técnicos:** produção de resultados reproduzíveis, com evidências, impacto, limitações e recomendações priorizadas.

A inclusão de um domínio nesta lista define uma competência-alvo, não uma capacidade já implementada ou autorizada.

### 2.3 Ciclo de investigação esperado

O fluxo de investigação deverá evoluir para:

1. **Entendimento:** interpretar o objetivo, identificar informações ausentes e confirmar o escopo autorizado.
2. **Planejamento:** formular uma estratégia proporcional ao objetivo e aos limites operacionais.
3. **Seleção:** escolher uma ferramenta registrada e adequada à etapa.
4. **Autorização:** validar alvo, argumentos, risco e aprovação pela política local.
5. **Execução:** realizar uma única operação controlada e registrar seu resultado real.
6. **Interpretação:** analisar a saída, suas limitações e a qualidade da evidência.
7. **Replanejamento:** decidir se há justificativa técnica para outra etapa ou se a investigação deve terminar.
8. **Correlação:** relacionar achados confirmados, hipóteses, ativos, riscos e referências técnicas.
9. **Comunicação:** apresentar conclusões, evidências, incertezas e recomendações.

O agente deverá saber interromper a investigação quando o objetivo estiver atendido, quando não houver justificativa para avançar ou quando a política impedir a operação.

### 2.4 Autonomia e limites de segurança

Os modos operacionais existentes — `manual`, `auto_safe`, `auto` e `max_autonomy` — continuarão subordinados à política local.

A evolução da autonomia não altera os seguintes limites:

- O escopo autorizado é obrigatório em todos os modos.
- O modelo não pode editar allowlists, aprovar suas próprias chamadas ou mudar o modo efetivo.
- Capacidades devem ser descobertas no ambiente e expostas somente quando houver adaptador validado e habilitação pela aplicação, conforme a ADR 0005.
- A execução deve utilizar interfaces controladas, sem shell arbitrária.
- Operações destrutivas, persistência, exfiltração e exploração ativa não passam a ser permitidas por esta ADR.
- Capacidades de maior risco exigem decisões arquiteturais específicas, autorização explícita, controles técnicos e testes próprios antes de qualquer implementação ou habilitação.
- A aprovação manual não pode ser usada para contornar uma restrição explícita do operador sobre ferramenta, alvo ou escopo.

### 2.5 Evolução por fases e critérios de passagem

A implementação será incremental e seguirá estas fases:

**Fase 1 — Fundação confiável**
- Consolidar a estabilidade da CLI, runtime e integração com Ollama.
- Validar seleção de ferramentas, detecção de alvo, allowlist e política.
- Eliminar loops, chamadas sem argumentos obrigatórios e alegações de execução sem resultado real.
- Validar os modos operacionais e a auditoria ponta a ponta.
- Preservar a arquitetura existente durante essa validação.

**Critério de passagem:** testes automatizados relevantes aprovados e validações operacionais reproduzíveis na Kali, incluindo evidência de bloqueios, aprovações, execuções e resultados.

**Fase 2 — Reconhecimento inteligente**
- Desenvolver planejamento contextual de reconhecimento.
- Melhorar seleção justificada de ferramentas.
- Interpretar resultados reais e decidir próximos passos sem repetição desnecessária.
- Manter execução sequencial e limites locais.

**Critério de passagem:** cenários representativos demonstram seleção apropriada, interpretação fiel, ausência de execução fora do escopo e trilha de auditoria completa.

**Fase 3 — Motor de análise**
- Estruturar achados, evidências, hipóteses e relações entre ativos.
- Classificar severidade, impacto, confiança e limitações.
- Correlacionar resultados sem transformar hipótese em fato.
- Introduzir referências técnicas de forma rastreável.

**Critério de passagem:** achados e classificações podem ser reproduzidos a partir das evidências registradas e avaliados por testes.

**Fase 4 — Especialização técnica**
- Ampliar gradualmente os domínios de segurança suportados.
- Incorporar conhecimento técnico estruturado e referências como MITRE ATT&CK.
- Adicionar ferramentas somente quando houver necessidade demonstrada, integração controlada e validação de segurança.

**Critério de passagem:** cada domínio possui escopo definido, ferramentas e controles próprios, testes positivos e negativos e documentação.

**Fase 5 — Autonomia profissional supervisionada**
- Aprimorar investigações com múltiplas etapas.
- Permitir replanejamento baseado em evidências e limites de orçamento, tempo e risco.
- Tornar decisões e justificativas transparentes ao operador.
- Preservar interrupção, supervisão e autoridade independente da aplicação.

**Critério de passagem:** cenários complexos demonstram eficiência, precisão, respeito aos limites e possibilidade de reconstruir as decisões tomadas.

**Fase 6 — Relatórios profissionais**
- Produzir relatórios técnicos com escopo, metodologia, evidências, achados, severidade, impacto, confiança, limitações e recomendações.
- Preservar referências entre cada conclusão e os registros que a sustentam.
- Suportar formatos adequados a diferentes públicos sem alterar os fatos técnicos.

**Critério de passagem:** relatórios são rastreáveis, consistentes, reproduzíveis e não contêm achados ou resultados inventados.

As fases são uma ordem de evolução e validação, não uma autorização automática para implementar todas as capacidades listadas.

### 2.6 Métricas de qualidade

A qualidade do agente deverá ser avaliada por métricas observáveis, incluindo:

- Precisão dos achados e taxa de falsos positivos.
- Capacidade de distinguir fatos, hipóteses e inferências.
- Adequação da seleção de ferramentas ao objetivo.
- Taxa de operações bloqueadas corretamente fora do escopo.
- Ausência de execução sem autorização ou sem argumentos obrigatórios.
- Ausência de alegações de execução sem confirmação do executor.
- Qualidade e completude da trilha de auditoria.
- Eficiência: operações úteis, tempo e recursos consumidos.
- Reprodutibilidade das conclusões e relatórios.
- Qualidade das recomendações e clareza das limitações.

Metas numéricas deverão ser definidas após a criação de uma linha de base com cenários de teste representativos. Não serão atribuídos índices de qualidade sem medição.

## 3. Alternativas consideradas

### Permanecer como simples interface para ferramentas

Rejeitada como direção estratégica, pois não atende ao objetivo de investigação contextual, interpretação e correlação de evidências.

### Conceder autonomia irrestrita ao LLM

Rejeitada por misturar raciocínio probabilístico com autoridade operacional, comprometer o controle de escopo e tornar decisões difíceis de auditar.

### Adicionar muitos domínios e ferramentas de uma só vez

Rejeitada por aumentar a complexidade antes de validar a fundação, dificultar a atribuição de falhas e reduzir a confiabilidade.

### Refatorar imediatamente a arquitetura atual

A preservação da arquitetura continua sendo a regra durante validações operacionais. A decisão de substituir o catálogo fixo por descoberta dinâmica, entretanto, foi explicitamente atualizada pela ADR 0005 após a identificação de que o catálogo fechado limita o objetivo estratégico do agente. Outras refatorações continuam condicionadas a evidência técnica e decisão arquitetural.

## 4. Consequências

### Benefícios esperados

- Direção estratégica explícita para o desenvolvimento.
- Evolução orientada por competência e qualidade, não pela quantidade de ferramentas.
- Separação consistente entre raciocínio do modelo e autoridade da aplicação.
- Investigações mais metódicas, explicáveis e reproduzíveis.
- Base para correlação técnica e relatórios sustentados por evidências.
- Menor risco de ampliar a superfície de ataque ou a complexidade prematuramente.

### Custos e responsabilidades

- Criar cenários de avaliação e uma linha de base de qualidade.
- Evoluir progressivamente o modelo de dados de achados e evidências.
- Manter testes de regressão para runtime, política, execução e auditoria.
- Documentar novos domínios, ferramentas, riscos e critérios de habilitação.
- Evitar que a evolução das capacidades ultrapasse a maturidade dos controles.

## 5. Critérios gerais de validação

A direção definida nesta ADR será considerada respeitada quando:

1. O agente demonstrar raciocínio e planejamento sem assumir autoridade de execução.
2. Toda operação permanecer sujeita a escopo e política independentes do LLM.
3. Resultados e conclusões forem sustentados por evidências registradas.
4. Hipóteses e incertezas forem explicitamente identificadas.
5. A investigação respeitar o fluxo sequencial e analisar cada resultado antes de prosseguir.
6. Os eventos permitirem reconstruir solicitação, decisão, execução e resultado.
7. Novas capacidades forem introduzidas somente após cumprir critérios específicos de segurança e qualidade.
8. As métricas forem calculadas a partir de cenários reproduzíveis, sem indicadores inventados.
9. A arquitetura atual permanecer preservada até a conclusão da validação da Fase 1.
10. A CLI mantiver identidade visual própria e experiência operacional consistente.

## 6. Relação com outras ADRs

- **ADR 0001 — Configuração centralizada e externalizada:** permanece responsável pela configuração e precedência dos parâmetros.
- **ADR 0002 — Agente CLI autônomo com execução controlada de ferramentas:** permanece responsável pelo ciclo de execução, modos operacionais, escopo, autorização e auditoria.
- **ADR 0003 — Ollama no Ubuntu Host com volume e publicação restrita:** permanece responsável pela arquitetura operacional do serviço de inferência.\n- **ADR 0005 — Agente orientado a objetivos com descoberta dinâmica de capacidades:** atualiza a origem do catálogo de ferramentas e define o modelo de adaptadores extensíveis.

Esta ADR complementa essas decisões e não as substitui. Em caso de conflito, os controles de segurança e execução definidos na ADR 0002 permanecem obrigatórios até que uma nova ADR aprovada estabeleça alteração explícita.

## 7. Escopo e estado atual

Esta ADR registra a direção estratégica e os critérios de evolução. A ADR 0005 atualiza especificamente a decisão sobre catálogo fixo e descoberta de capacidades; as demais fases futuras continuam condicionadas a implementação e validação. Esta ADR não habilita exploração, persistência, exfiltração ou ações destrutivas.

No momento da decisão, o projeto permanece na **Fase 1 — Fundação confiável**. A prioridade imediata é concluir a validação do fluxo de seleção de ferramenta, identificação de alvo, política, execução real e auditoria na Kali Guest.

Nenhuma refatoração estrutural ou expansão de capacidades deverá preceder essa validação sem justificativa técnica específica e decisão explícita.
