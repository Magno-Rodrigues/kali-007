# Estratégia de testes e validação

## Objetivo

Testes automatizados verificam a lógica determinística; validações operacionais verificam integração com Ollama, ferramentas e alvos autorizados. Os resultados devem ser reportados separadamente.

## Testes automatizados

Execute:

```bash
python3 -m unittest discover -s tests -v
```

| Área | Verificações |
|---|---|
| Configuração | Defaults, precedência, tipos, limite de entrada e rejeição de valores inválidos |
| Política | Allowlist, CIDR, domínios, modos e aprovação/recusa manual |
| Registro | Ferramentas permitidas, argumentos e construção segura de argv |
| Executor | Execução sem shell, timeout, retorno e limite de saída |
| Ollama | Respostas válidas, falhas HTTP, conexão e JSON inválido |
| Runtime | Chamadas estruturadas, restrições, bloqueios, limites de entrada e replanejamento |
| Auditoria | Arquivo JSONL, envelope, serialização, persistência, permissões POSIX e correlação por operation_id entre recebimento, proposta, autorização e execução |

## Apresentação dos resultados das ferramentas

Os resultados executados devem ser apresentados pela aplicação em blocos estruturados, sem depender da capacidade de formatação do modelo:

- Cabeçalho comum com ferramenta, alvo, risco, status e duração real do processo.
- Nmap: resumo do host, contagem de portas e tabela de portas, serviços e produtos/versões.
- HTTP HEAD: status HTTP e tabela de cabeçalhos e valores.
- WhatWeb: status HTTP e tabela de tecnologias e detalhes reportados.
- Nikto: tabela das linhas reportadas pela ferramenta, sem reinterpretar ou elevar automaticamente uma observação a vulnerabilidade confirmada. Marcadores explícitos como `Scan terminated: N error` ou `Host maximum execution time ... reached` classificam o relatório como parcial, mesmo quando o processo retorna código zero.
- Saídas não reconhecidas devem ser preservadas como texto original; erros, timeouts e resultados parciais devem permanecer distintos de uma execução bem-sucedida.

Em solicitações genéricas, o resultado estruturado deve continuar visível mesmo quando a análise posterior do modelo falhar. A interpretação do agente deve aparecer separada dos dados observados.


## Entrada de prompts na CLI

A CLI aceita prompts multilinha. Pressione Enter para adicionar linhas, `:send` em uma linha isolada para enviar, `:cancel` para descartar ou Ctrl+C para cancelar. Ctrl+D conclui o prompt quando já existe conteúdo; Ctrl+D sem conteúdo encerra a entrada interativa.

O limite padrão é de 100.000 caracteres por solicitação, configurado por `agent.max_input_chars` em `config/settings.toml` ou pela variável `KALI_MAX_INPUT_CHARS`. O runtime aplica a mesma validação, rejeitando entradas acima do limite antes de consultar o modelo ou executar ferramentas. O limite é medido em caracteres Unicode, não em tokens. Ele não garante que todo o histórico caiba na janela de contexto do modelo.

Esse limite é independente de `execution.max_output_chars`, que controla a saída das ferramentas. Não há truncamento silencioso de prompts: entradas acima do limite são rejeitadas integralmente.

## Validação operacional no modo manual

1. Operação de baixo risco aprovada.
2. Operação de risco médio aprovada.
3. Operação elegível recusada pelo operador.
4. Alvo fora do escopo bloqueado antes da aprovação.
5. Ferramenta diferente da explicitamente solicitada rejeitada.
6. Argumentos inválidos ou ambíguos rejeitados sem execução.
7. Chamadas múltiplas na mesma rodada tratadas conforme o limite de uma execução.

Em sistemas POSIX, o diretório de logs é restringido a 0700 e os arquivos de sessão são criados com 0600. A inicialização é recusada quando o diretório pai imediato permite escrita por grupo ou outros, pois isso permitiria remover ou substituir a pasta de logs. Em testes com diretórios temporários, crie o diretório de auditoria como subdiretório do diretório temporário privado (por exemplo, `tmp/audit`); não use diretamente `/tmp` como diretório pai da auditoria. O proprietário e processos com os mesmos privilégios ainda podem alterar os registros; essas permissões não constituem armazenamento imutável.

A recusa deve gerar decisão auditada e não deve gerar início ou conclusão de execução para aquela operação. O evento `tool_call_received` usa `accepted_for_validation` para indicar que a chamada foi recebida para validação, sem antecipar autorização. O evento `execution_completed` registra também `duration_seconds`; `assistant_response.status` distingue execução, bloqueio, falha e resultado parcial.

## CI

.github/workflows/tests.yml executa unittest em Python 3.12 em pushes e pull requests direcionados à master. Um resultado local não substitui o workflow remoto: a etapa só é aprovada quando o GitHub Actions conclui com sucesso para o commit correspondente.

## Critério de conclusão

Uma alteração é validada quando testes relevantes passam, o diff é revisado e, quando aplicável, o workflow remoto conclui com sucesso. Testes operacionais devem ser relatados separadamente.
