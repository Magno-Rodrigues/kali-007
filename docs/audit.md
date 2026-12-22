# Auditoria e rastreabilidade

## Objetivo

A auditoria registra a sequência observável de uma sessão: entrada do operador, respostas do modelo, chamadas propostas, decisões da aplicação, execução de ferramentas e resultados. Intenção, autorização e efeito operacional são fatos distintos.

## Arquivos e sessão

AuditLogger cria um UUID por sessão e grava em audit/logs/session-<session_id>.jsonl. Cada linha é um objeto JSON independente. O arquivo é aberto para acréscimo e criado com permissão solicitada 0600 em sistemas POSIX. A permissão efetiva depende também do sistema operacional e do sistema de arquivos.

## Envelope

Todos os eventos contêm timestamp (UTC em ISO 8601), session_id (UUID), event_type e campos específicos do evento. Valores não serializáveis são convertidos para texto pelo serializador.

## Taxonomia implementada

| Evento | Significado |
|---|---|
| session_started | Sessão de auditoria iniciada |
| runtime_initialized | Runtime inicializado, com modo, modelo e escopo |
| mode_changed | Modo operacional alterado |
| user_request | Solicitação recebida e restrições identificadas |
| operator_constraint_inherited | Restrição anterior herdada por confirmação curta |
| model_response | Resposta do modelo e quantidade de chamadas propostas |
| model_request_failed | Falha de comunicação com o modelo |
| model_response_invalid | Resposta do modelo em formato inválido |
| tool_call_received | Chamada estruturada recebida |
| tool_call_invalid | Estrutura da chamada inválida |
| tool_call_rejected | Chamada rejeitada por restrição ou formato |
| operator_tool_constraint_applied | Ferramenta exigida pelo operador completada na chamada |
| operator_target_constraint_applied | Alvo explícito completado na chamada |
| authorization_denied | Validação ou autorização negou a operação |
| operation_proposed | Operação validada e proposta antes da decisão final |
| authorization_decision | Decisão da política, com modo, risco e motivo |
| execution_started | Processo externo autorizado começou |
| execution_failed | Falha ao iniciar ou executar o processo |
| execution_completed | Processo terminou ou atingiu timeout; resultado observado registrado |
| assistant_response | Resposta apresentada ao operador |
| agent_limit_reached | Limite de ciclos atingido |

## Reconstrução de uma operação

Uma execução aprovada normalmente apresenta user_request, model_response, tool_call_received, operation_proposed, authorization_decision com allowed=true, execution_started, execution_completed e assistant_response. Fluxos bloqueados ou com falha não apresentam necessariamente todos esses eventos. A ausência de execution_started e execution_completed ajuda a distinguir proposta de execução.

## Campos de execução

execution_completed pode conter tool, target, command, return_code, timed_out, stdout e stderr. Código de retorno zero significa que o processo não reportou erro; não prova que o objetivo foi alcançado nem confirma vulnerabilidade. Saídas são evidências observadas e exigem interpretação técnica.

## Correlação

Para reconstruir uma sessão, selecione o arquivo pelo UUID, leia as linhas em ordem, agrupe pelo session_id e correlacione ferramenta, alvo, modo, comando, decisão e resultado. A implementação atual não define identificador único por operação além da sessão e da ordem dos eventos. Se houver execução concorrente no futuro, deverá ser introduzido um identificador de operação explícito.

## Integridade e limitações

O logger implementa acréscimo ao arquivo e sincronização entre threads do mesmo processo. Isso não equivale a armazenamento imutável, proteção contra adulteração por quem tem acesso ao arquivo, encadeamento criptográfico, fsync forçado ou envio remoto. Os logs podem conter alvos, comandos e saídas técnicas; proteja-os e remova segredos antes de compartilhar.

## Testes

Os testes devem verificar criação do arquivo, envelope, múltiplos eventos JSONL, serialização e permissões quando suportadas. Os testes do runtime devem validar eventos em fluxos de aprovação, recusa, bloqueio e falha. Consulte testing.md.
