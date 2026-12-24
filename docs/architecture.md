# Arquitetura do kali-007

## Visão geral

O kali-007 é um agente CLI local para reconhecimento e análise de segurança em alvos autorizados. O modelo auxilia no planejamento e na interpretação; não é a autoridade de segurança nem executa comandos diretamente.

## Componentes

1. **Interface:** main.py e agent/cli.py recebem mensagens e comandos do operador.
2. **Runtime:** agent/runtime.py coordena o diálogo, interpreta chamadas estruturadas e controla o ciclo do agente.
3. **Cliente Ollama:** llm/ollama_client.py comunica-se com a API /api/chat.
4. **Política e registro:** security/policy.py e tools/registry.py validam alvo, ferramenta, argumentos e autorização; constroem argumentos permitidos.
5. **Executor e integração Burp:** tools/executor.py executa processos sem shell e integra integrations/burp.py para iniciar/verificar o proxy local antes de ferramentas HTTP.\n6. **Auditoria:** audit/logger.py registra decisões e resultados.

## Fluxo

```mermaid
flowchart TD
 A[Operador] --> B[CLI]
 B --> C[AgentRuntime]
 C --> D[Cliente Ollama]
 D --> E[Modelo local]
 E --> C
 C --> F[Validar chamada estruturada]
 F --> G[Registro de ferramentas]
 G --> H[Validar alvo e construir argv]
 H --> I[Política local]
 I -->|Negada| J[Resposta de bloqueio]
 I -->|Aprovada| K[Executor]
 K --> P[BurpProxyManager: iniciar/verificar listener]\n P --> L[Processo HTTP via proxy / Nmap direto]
 L --> M[Resultado observado]
 M --> N[Auditoria JSONL]
 J --> N
 M --> C
 C --> O[Resposta ao operador]
```

## Fronteiras de confiança

- A resposta do modelo é entrada não confiável e não concede permissões.
- Somente ferramentas registradas em tools/registry.py podem ser executadas.
- O alvo deve pertencer a allowed_targets; estar na rede local não significa autorização.
- A política local decide se a operação pode prosseguir.
- No modo manual, cada operação elegível exige aprovação explícita.
- O executor utiliza shell=False e recebe argumentos separados, não uma linha de shell do modelo.\n- O Burp Proxy, quando habilitado, escuta somente no loopback; falha ao iniciar ou verificar o listener interrompe a operação HTTP, sem fallback direto.\n- O Burp Community é usado como proxy de inspeção; não fornece controle do Active Scanner.

## Ciclo e limites

O runtime limita os ciclos do modelo e o histórico conversacional. No máximo uma chamada de ferramenta é executada por rodada; chamadas excedentes são rejeitadas e auditadas. Uma ferramenta explicitamente exigida pelo operador prevalece sobre uma ferramenta diferente proposta pelo modelo. Confirmações curtas podem herdar restrições da solicitação imediatamente anterior.

## Dependências e escopo

A configuração é carregada por config/settings.py. Ferramentas externas precisam estar instaladas e disponíveis no PATH. OWASP Broken Web Applications é um possível alvo, não uma dependência arquitetural. Alvos locais e remotos autorizados usam o mesmo mecanismo de escopo.

## Limites do MVP

Não há shell arbitrária, exploração ativa, persistência, exfiltração ou ações destrutivas. Novas capacidades exigem avaliação de risco, controles, documentação e testes próprios.

## Código relacionado

| Responsabilidade | Arquivo |
|---|---|
| Inicialização | main.py |
| Interface | agent/cli.py |
| Orquestração | agent/runtime.py |
| Ollama | llm/ollama_client.py |
| Configuração | config/settings.py e config/settings.toml |
| Política | security/policy.py |
| Ferramentas | tools/registry.py |
| Execução | tools/executor.py |\n| Integração Burp | integrations/burp.py |
| Auditoria | audit/logger.py |

## Documentos relacionados

- [Auditoria](audit.md)
- [Política de segurança](security-policy.md)
- [Configuração](configuration.md)
- [Testes](testing.md)
- [README](../README.md)
