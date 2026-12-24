# Auditoria e rastreabilidade

## Objetivo

A auditoria registra a sequência observável de uma sessão: entrada do operador, respostas do modelo, chamadas propostas, decisões da aplicação, execução de ferramentas e resultados. Intenção, autorização e efeito operacional são fatos distintos.

## Arquivos e sessão

AuditLogger cria um UUID por sessão e grava em audit/logs/session-<session_id>.jsonl. Cada linha é um objeto JSON independente. O arquivo é aberto para acréscimo e criado com permissão solicitada 0600 em sistemas POSIX. A permissão efetiva depende também do sistema operacional e do sistema de arquivos.

## Envelope

Todos os eventos contêm timestamp (UTC em ISO 8601), session_id (UUID), event_type e campos específicos do evento. Cada chamada estruturada recebida recebe um operation_id (UUID), propagado pelos eventos de recebimento, proposta, decisão de autorização e execução. Valores não serializáveis são convertidos para texto pelo serializador.

## Taxonomia implementada

| Evento | Significado |
|---|---|
| session_started | Sessão de auditoria iniciada |
| capability_discovery_completed | Inventário de capacidades locais descobertas no PATH, adaptadores e disponibilidade de pesquisa web |
| web_search_started / web_search_completed / web_search_failed | Consulta enviada, resultados públicos retornados ou falha da pesquisa, correlacionados por operation_id |
| web_page_fetch_started / web_page_fetch_completed / web_page_fetch_failed | Leitura de URL previamente retornada, tamanho/truncamento ou falha |
| web_fetch_blocked | URL não retornada na sessão ou violação das restrições de leitura |
| web_research_blocked | Pesquisa desabilitada pela configuração local ou chamada não permitida |
| runtime_initialized | Runtime inicializado, com modo, modelo, escopo e identificadores de capacidades disponíveis |
| mode_changed | Modo operacional alterado |
| user_request | Solicitação recebida e restrições identificadas |
| operator_constraint_inherited | Restrição anterior herdada por confirmação curta |
| model_response | Resposta do modelo e quantidade de chamadas propostas |
| model_request_failed | Falha de comunicação com o modelo |
| model_response_invalid | Resposta do modelo em formato inválido |
| tool_call_received | Chamada estruturada recebida, com operation_id |
| tool_call_invalid | Estrutura da chamada inválida |
| tool_call_rejected | Chamada rejeitada por restrição ou formato |
| operator_tool_constraint_applied | Ferramenta exigida pelo operador completada na chamada |
| operator_target_constraint_applied | Alvo explícito completado na chamada |
| authorization_denied | Validação ou autorização negou a operação |
| operation_proposed | Operação validada e proposta antes da decisão final; contém operation_id |
| authorization_decision | Decisão da política, com modo, risco e motivo; contém operation_id |
| execution_started | Processo externo autorizado começou; contém operation_id |
| execution_failed | Falha ao iniciar ou executar o processo; contém operation_id |
| execution_completed | Processo terminou ou atingiu timeout; resultado observado registrado com operation_id |
| burp_proxy_ready | Listener Burp verificado para a operação HTTP, com endereço e origem do processo |
| assistant_response | Resposta apresentada ao operador |
| agent_limit_reached | Limite de ciclos atingido |

## Reconstrução de uma operação

Uma execução aprovada normalmente apresenta user_request, model_response, tool_call_received, operation_proposed, authorization_decision com allowed=true, execution_started, execution_completed e assistant_response. Os eventos tool_call_received, operation_proposed, authorization_decision, execution_started e execution_completed da mesma chamada compartilham o mesmo operation_id. O campo operation_id identifica uma tentativa de operação, inclusive quando ela é bloqueada após a chamada ser recebida; session_id continua identificando a sessão inteira. Fluxos bloqueados ou com falha não apresentam necessariamente todos esses eventos. A ausência de execution_started e execution_completed ajuda a distinguir proposta de execução.

## Campos de execução

execution_completed pode conter tool, target, command, return_code, timed_out, stdout e stderr. Código de retorno zero significa que o processo não reportou erro; não prova que o objetivo foi alcançado nem confirma vulnerabilidade. Saídas são evidências observadas e exigem interpretação técnica.

## Correlação

Para reconstruir uma sessão, selecione o arquivo pelo session_id, leia as linhas em ordem e agrupe os eventos por operation_id. Use session_id para o contexto da sessão e operation_id para relacionar a chamada recebida, a proposta, a decisão de autorização e o resultado da execução. Chamadas excedentes ou bloqueadas antes da execução também recebem operation_id quando já foram reconhecidas como chamadas estruturadas. Eventos anteriores à criação de uma chamada estruturada, como user_request e model_response, permanecem no escopo da sessão. O identificador melhora a correlação, mas não constitui, por si só, uma garantia de integridade ou imutabilidade.

## Integridade e limitações

O logger implementa acréscimo ao arquivo e sincronização entre threads do mesmo processo. Isso não equivale a armazenamento imutável, proteção contra adulteração por quem tem acesso ao arquivo, encadeamento criptográfico, fsync forçado ou envio remoto. Os logs podem conter alvos, comandos e saídas técnicas; proteja-os e remova segredos antes de compartilhar.

## Testes

Os testes devem verificar criação do arquivo, envelope, múltiplos eventos JSONL, serialização e permissões quando suportadas. Os testes do runtime devem validar eventos em fluxos de aprovação, recusa, bloqueio e falha. Consulte testing.md.
