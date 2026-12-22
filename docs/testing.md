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
| Configuração | Defaults, precedência, tipos e rejeição de valores inválidos |
| Política | Allowlist, CIDR, domínios, modos e aprovação/recusa manual |
| Registro | Ferramentas permitidas, argumentos e construção segura de argv |
| Executor | Execução sem shell, timeout, retorno e limite de saída |
| Ollama | Respostas válidas, falhas HTTP, conexão e JSON inválido |
| Runtime | Chamadas estruturadas, restrições, bloqueios, limites e replanejamento |
| Auditoria | Arquivo JSONL, envelope, serialização e persistência |

## Validação operacional no modo manual

1. Operação de baixo risco aprovada.
2. Operação de risco médio aprovada.
3. Operação elegível recusada pelo operador.
4. Alvo fora do escopo bloqueado antes da aprovação.
5. Ferramenta diferente da explicitamente solicitada rejeitada.
6. Argumentos inválidos ou ambíguos rejeitados sem execução.
7. Chamadas múltiplas na mesma rodada tratadas conforme o limite de uma execução.

A recusa deve gerar decisão auditada e não deve gerar início ou conclusão de execução para aquela operação.

## CI

.github/workflows/tests.yml executa unittest em Python 3.12 em pushes e pull requests direcionados à master. Um resultado local não substitui o workflow remoto: a etapa só é aprovada quando o GitHub Actions conclui com sucesso para o commit correspondente.

## Critério de conclusão

Uma alteração é validada quando testes relevantes passam, o diff é revisado e, quando aplicável, o workflow remoto conclui com sucesso. Testes operacionais devem ser relatados separadamente.
