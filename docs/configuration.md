# Referência de configuração

## Arquivo e precedência

A configuração padrão está em config/settings.toml e é carregada por config/settings.py. Precedência: (1) valores padrão do código; (2) arquivo TOML; (3) variáveis KALI_*; (4) sobrescritas explícitas fornecidas ao carregador. O resultado é uma instância imutável Settings. Valores inválidos geram ConfigurationError.

## Parâmetros TOML

| Parâmetro | Finalidade | Padrão atual |
|---|---|---|
| ollama.base_url | URL base do Ollama | http://192.168.56.1:11435 |
| ollama.model | Modelo local | qwen2.5:3b |
| ollama.timeout_seconds | Timeout de comunicação | 300 |
| ollama.think | Habilita o thinking do modelo quando suportado | false |
| agent.default_mode | Modo inicial | manual |
| agent.max_turns | Ciclos do modelo por solicitação | 8 |
| agent.max_history_turns | Solicitações anteriores mantidas | 6 |
| execution.max_command_timeout_seconds | Duração máxima de uma ferramenta | 300 |
| execution.max_plan_steps | Etapas máximas por solicitação | 20 |
| execution.max_output_chars | Limite de caracteres por fluxo de saída | 20000 |
| audit.directory | Diretório de logs JSONL | audit/logs |
| scope.allowed_targets | IPs, CIDR ou hostnames autorizados | 192.168.56.102 |
| internet.enabled | Habilita pesquisa web somente leitura; usa Tavily com chave ou DuckDuckGo HTML sem chave | true |
| burp.enabled | Disponibiliza ao modelo a capacidade de solicitar o proxy por operação (`use_burp=true`); não força seu uso | false no código; true no arquivo do projeto |
| burp.host | Endereço loopback do listener | 127.0.0.1 |
| burp.port | Porta do listener | 8080 |
| burp.startup_timeout_seconds | Espera máxima pelo listener | 60 |

Os padrões são conveniências do ambiente de desenvolvimento. Revise endpoint, modelo, limites e escopo antes de operar em outro ambiente.

## Variáveis de ambiente

| Variável | Parâmetro |
|---|---|
| KALI_OLLAMA_BASE_URL | ollama.base_url |
| KALI_OLLAMA_MODEL | ollama.model |
| KALI_OLLAMA_TIMEOUT_SECONDS | ollama.timeout_seconds |
| KALI_OLLAMA_THINK | ollama.think (true/false) |
| KALI_AGENT_DEFAULT_MODE | agent.default_mode |
| KALI_AUDIT_DIRECTORY | audit.directory |
| KALI_MAX_COMMAND_TIMEOUT_SECONDS | execution.max_command_timeout_seconds |
| KALI_MAX_PLAN_STEPS | execution.max_plan_steps |
| KALI_MAX_OUTPUT_CHARS | execution.max_output_chars |
| KALI_AGENT_MAX_TURNS | agent.max_turns |
| KALI_AGENT_MAX_HISTORY_TURNS | agent.max_history_turns |
| KALI_BURP_ENABLED | burp.enabled (true/false) |
| KALI_BURP_HOST | burp.host |
| KALI_BURP_PORT | burp.port |
| KALI_BURP_STARTUP_TIMEOUT_SECONDS | burp.startup_timeout_seconds |

allowed_targets é definido no TOML ou por sobrescrita explícita do carregador; não há variável de ambiente dedicada implementada para esse campo.

## Validações

A URL do Ollama deve usar HTTP ou HTTPS e conter host válido; o modelo deve ser não vazio; o modo deve pertencer a OperationMode; limites numéricos devem ser inteiros positivos; diretório de auditoria não pode ser vazio; a lista de alvos deve conter ao menos uma entrada, sem duplicatas ou espaços internos. O listener Burp aceita somente endereços de loopback e porta entre 1 e 65535. A política também valida o alvo no momento da operação.

## Segurança

Mantenha a allowlist restrita a ativos controlados ou explicitamente autorizados. Não armazene segredos em arquivos versionados. Proteja os logs, que podem conter informações técnicas sobre os alvos. Consulte security-policy.md.

## Serviço Ollama no Ubuntu Host

O agente consome o Ollama hospedado no Ubuntu Host pela rede host-only. Por padrão, o thinking fica desativado para modelos compatíveis, reduzindo latência; habilite-o explicitamente quando necessário por `ollama.think = true` ou `KALI_OLLAMA_THINK=true`. O timeout padrão de 300 segundos acomoda a avaliação inicial do contexto em hardware local. Consulte [Ollama no Ubuntu Host](ollama-host.md) para publicação restrita da porta, persistência do volume, reinicialização automática e recuperação operacional. A decisão arquitetural está registrada na [ADR 0003](adr/0003-ollama-no-ubuntu-host.md).


## Pesquisa na internet

`[internet].enabled` habilita ou desabilita a pesquisa técnica somente leitura do agente. O padrão é `true`. Com `TAVILY_API_KEY`, a pesquisa usa Tavily Search API (`basic`, até cinco resultados, sem resposta gerada nem conteúdo bruto). Sem chave, usa a página HTML pública do DuckDuckGo, sem credencial ou SDK. A chave Tavily é opcional e nunca deve ser armazenada em `settings.toml`, `.env` versionado ou no código. `web_search` e `web_fetch` ficam disponíveis enquanto `[internet].enabled` estiver ativo e a conectividade existir. A opção `KALI_INTERNET_ENABLED=false` desabilita o recurso. A leitura das páginas continua sendo feita pelo `web_fetch` local, limitado a URLs retornadas na sessão e submetido à validação de destino público. O provedor HTML pode sofrer mudanças de marcação, bloqueios ou CAPTCHA; falhas são reportadas sem fallback para ferramentas locais.
