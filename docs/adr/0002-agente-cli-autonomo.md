# ADR 0002 — Agente CLI autônomo com execução controlada de ferramentas

- **Status:** Aceita
- **Data:** 22/12/2026
- **Projeto:** caramelo

## 1. Contexto

O caramelo deve oferecer uma experiência de agente conversacional diretamente no terminal, semelhante à interação de agentes CLI como Goose, mas especializado em operações de segurança em laboratórios autorizados. Não deve se limitar a sugerir comandos: deve planejar tarefas, selecionar ferramentas, executar operações reais, interpretar resultados e replanejar.

A autonomia do modelo não pode se confundir com autoridade para executar. A aplicação mantém o controle de escopo, autorização, execução e auditoria fora do modelo.

Os alvos são ativos externos ao agente. Podem estar na rede local ou em redes remotas, desde que tenham sido explicitamente autorizados e incluídos no escopo. A OWASP Broken Web Applications (OWASPBWA) é apenas um possível alvo de laboratório; não é componente, dependência nem destino fixo do caramelo.

## 2. Decisão

Adotar uma CLI conversacional local, com ciclo de agente baseado em chamadas estruturadas de ferramentas pela API nativa do Ollama.

O fluxo de cada rodada é:
1. Receber a solicitação em linguagem natural.
2. Enviar contexto e ferramentas permitidas ao modelo.
3. Interpretar a chamada estruturada retornada.
4. Validar ferramenta, argumentos e alvo no registro local.
5. Aplicar política de autorização independente do modelo.
6. Executar o processo com argumentos separados, sem shell arbitrária.
7. Registrar proposta, decisão, execução e resultado real.
8. Devolver o resultado ao modelo para análise e eventual próxima etapa.

O agente executa no máximo uma ferramenta por rodada. O modelo deve analisar o resultado antes de solicitar outra operação. Chamadas múltiplas na mesma resposta não podem resultar em execuções paralelas ou sequenciais implícitas: somente a primeira é processada e as excedentes recebem resposta de rejeição auditada.

### 2.1 Modelo de alvos

O agente não incorpora alvos específicos. O operador informa/seleciona o alvo da solicitação, e a aplicação verifica se ele pertence à allowlist configurada. A allowlist pode conter IPs, redes CIDR e hostnames autorizados.

Um alvo local, como uma instância da OWASPBWA, utiliza exatamente o mesmo fluxo de seleção, validação, autorização, execução e auditoria de qualquer alvo remoto. A diferença de localização é exclusivamente de conectividade e roteamento de rede; não cria uma regra especial nem uma dependência arquitetural.

A configuração inicial pode conter um endereço IP de laboratório conhecido para facilitar os testes, mas esse valor é somente uma entrada de escopo configurável. Não deve ser tratado como destino obrigatório, nem como identificação permanente de um produto ou aplicação vulnerável.

## 3. Modos operacionais

A aplicação disponibiliza quatro modos desde a primeira versão:
- **manual:** exige aprovação explícita para cada operação;
- **auto_safe:** permite automaticamente somente operações classificadas como baixo risco;
- **auto:** permite operações de baixo e médio risco dentro do escopo configurado;
- **max_autonomy:** permite encadeamento autônomo das ferramentas habilitadas, dentro do escopo e dos limites locais.

Nenhum modo permite ultrapassar o escopo autorizado ou habilitar ferramentas que não estejam no registro local. A autonomia máxima não equivale a shell irrestrita.

## 4. Limites do MVP

O MVP oferece reconhecimento e verificações delimitadas por ferramentas registradas. Não oferece shell arbitrária, exploração ativa, persistência, exfiltração ou ações destrutivas. Novas capacidades exigem avaliação de risco, autorização explícita, implementação de controles e testes próprios antes de serem habilitadas.

## 5. Segurança e auditoria

A política local é a autoridade final. O modelo não pode alterar allowlists, aprovar operações, mudar o modo efetivo nem construir comandos de shell.

O registro de auditoria deve distinguir:
- solicitação do usuário;
- resposta/intenção do modelo e chamadas propostas;
- validação e decisão da política;
- início e término da execução;
- código de retorno, timeout e saídas observadas;
- bloqueios, falhas e limites atingidos.

A validação do escopo deve ocorrer antes de solicitar aprovação manual, evitando prompts para operações inelegíveis.

## 6. Interface e identidade

A interface principal é uma CLI interativa, leve e executada no terminal. A entrada de solicitações deve aceitar texto multilinha, preservar parágrafos e permitir conclusão ou cancelamento explícitos, para que instruções extensas não fiquem comprimidas em uma única linha. O limite de caracteres de entrada é configurável e validado pelo runtime antes de consultar o modelo. Comandos de sessão devem permitir consultar ajuda, modo e escopo, alterar o modo permitido e encerrar a sessão.

A identidade visual poderá utilizar o ícone do chapéu Fedora preto com faixa branca definido pelo projeto. A identidade visual não altera o desenho arquitetural nem os controles de segurança.

## 7. Critérios de validação

A implementação estará conforme quando:
1. A CLI mantiver uma conversa com o modelo local configurado.
2. Chamadas estruturadas forem interpretadas sem executar texto arbitrário.
3. Ferramentas e argumentos forem validados localmente.
4. O escopo for verificado antes de qualquer aprovação ou execução.
5. Cada rodada executar no máximo uma ferramenta.
6. Resultados reais retornarem ao modelo para replanejamento.
7. Os quatro modos respeitarem a política independente.
8. Eventos de intenção, autorização, execução e resultado forem auditáveis.
9. Testes automatizados cobrirem o ciclo do runtime, bloqueios e limites.
10. Alvos locais e remotos autorizados utilizarem o mesmo mecanismo de escopo e autorização.
11. A validação operacional ocorrer na Kali Guest e em alvos de laboratório autorizados, sem exigir a disponibilidade de um alvo específico.

## 8. Consequências

A arquitetura separa planejamento probabilístico de autoridade operacional determinística. Isso permite autonomia conversacional sem delegar ao modelo o controle de permissões, escopo ou execução. A CLI permanece leve e utiliza o Ollama já disponível, sem exigir MCP, dashboard ou serviços adicionais.

A disponibilidade de um alvo específico não condiciona o funcionamento do agente. A OWASPBWA pode ser utilizada como alvo local quando estiver acessível, mas sua ausência não impede o desenvolvimento, os testes do runtime ou a validação dos controles independentes de alvo.
