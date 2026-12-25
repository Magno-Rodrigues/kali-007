# ADR 0010 — Identidade Caramelo e consultas documentais determinísticas

- **Status:** Aceita
- **Data:** 25/12/2026
- **Projeto:** Caramelo
- **Substitui a identidade anterior:** kali-007
- **Relacionada a:** ADR 0005, ADR 0006, ADR 0008 e ADR 0009

## 1. Contexto

O agente precisa explicar sua própria identidade e especialidade sem depender da qualidade de geração do modelo. Também foi observada uma falha em pedidos como "consulte a documentação local do sqlmap": a classificação genérica de pesquisa web-only confundia a expressão documentação com pesquisa externa e suprimia as capacidades locais. O modelo podia então concluir com texto vazio e sem chamada de ferramenta.

## 2. Decisões

### 2.1 Identidade

O nome do projeto e do agente passa a ser **Caramelo**. O agente é apresentado como um especialista em Kali Linux, segurança ofensiva e pentests autorizados.

A resposta de identidade é determinística e explica:
- propósito e especialidade;
- descoberta e classificação de ferramentas;
- leitura de documentação local e pesquisa pública;
- seleção, encadeamento e execução de ferramentas;
- papel do Ollama e do runtime;
- escopo, autorização, auditoria e distinção entre intenção e efeito observado.

A CLI oferece `/about`; perguntas naturais como "Quem é você?" também são respondidas sem depender do Ollama.

### 2.2 Documentação local

Pedidos explícitos de documentação local de um executável presente no inventário são resolvidos pelo runtime, sem depender de tool calling do modelo. A aplicação consulta metadados do pacote, página man e documentação instalada, apresenta caminhos e fontes e registra auditoria.

Essa rota:
- não inicia o executável consultado;
- não executa `--help` ou `--version`;
- não faz varreduras nem acessa alvos;
- não transforma instruções encontradas nos documentos em permissões operacionais.

A função `search_local_documentation` também fica exposta como capacidade estruturada para o planejamento geral do agente.

### 2.3 Separação entre pesquisa local e web

A classificação de pesquisa web-only exige indicação explícita de fonte externa (por exemplo, internet, web, documentação oficial ou site oficial). A simples menção a documentação e a proibição de varredura não devem suprimir a busca local.

Quando o operador pede explicitamente pesquisa apenas na internet e proíbe ferramentas locais, o runtime continua suprimindo as capacidades locais, mantendo a separação intencional.

### 2.4 Nome do repositório

O nome pretendido do repositório GitHub é `Magno-Rodrigues/caramelo`. A alteração de conteúdo, identidade, referências e instruções de clone é preparada na branch `master`. A mudança do slug do repositório é uma operação administrativa do GitHub e deve ser concluída nas configurações do repositório antes do clone com a URL nova.

## 3. Consequências

- Perguntas de identidade não consomem inferência Ollama nem dependem de tool calling.
- Consultas documentais locais são previsíveis, auditáveis e não executam o binário consultado.
- Pedidos web-only continuam explícitos e isolados.
- O nome Caramelo passa a ser usado em CLI, configuração, documentação e User-Agent.
- O repositório precisa ter seu slug alterado para `caramelo` nas configurações do GitHub antes de utilizar a nova URL de clone.

## 4. Critérios de validação

- "Quem é você?" retorna a identidade Caramelo sem chamar Ollama.
- `/about` apresenta a mesma identidade.
- "Consulte a documentação local do sqlmap" usa metadados e documentação local sem tool call do modelo.
- O executável SQLMap não é iniciado; `--help`, `--version` e varreduras não são executados.
- Pesquisa explicitamente web-only continua sem schemas de ferramentas locais.
- Testes unitários e CI cobrem os fluxos.
