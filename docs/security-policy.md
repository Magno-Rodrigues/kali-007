# Política de segurança e autorização

## Autoridade

O modelo sugere operações; a aplicação valida e autoriza. Nenhuma resposta do modelo ou modo de autonomia substitui a política local.

## Escopo

scope.allowed_targets em config/settings.toml define alvos autorizados. A implementação aceita IPs, redes CIDR e nomes de domínio explicitamente configurados. A validação ocorre antes da aprovação manual ou execução. A localização do ativo não concede autorização.

## Ferramentas registradas

Somente ferramentas declaradas em tools/registry.py são reconhecidas. Argumentos são validados localmente e convertidos em argv. O executor usa shell=False.

| Ferramenta | Finalidade | Risco configurado |
|---|---|---|
| http_head | Consultar cabeçalhos HTTP | baixo |
| whatweb | Identificar tecnologias web | baixo |
| nmap | Descoberta TCP e identificação de serviços nos 100 principais ports | médio |
| nikto | Verificações web comuns | médio |

A classificação é uma decisão operacional do MVP, não uma avaliação universal do impacto.

## Integração Burp Proxy

Quando `burp.enabled=true`, o modelo pode solicitar o listener local em uma operação específica usando `use_burp=true` na chamada estruturada. O padrão é não utilizar o proxy (`use_burp=false` ou argumento omitido); habilitar a capacidade não força seu uso. O runtime rejeita a solicitação se a configuração local estiver desabilitada ou se a ferramenta não oferecer suporte. O listener usa `burp.host` e `burp.port`; o host aceito é restrito a `127.0.0.1` e o padrão é `127.0.0.1:8080`. O agente pode iniciar o executável `burpsuite`, sem shell, e aguarda o listener. Se o processo ou listener falhar, a operação é interrompida; não há fallback silencioso para conexão direta.

Somente `http_head`, `whatweb` e `nikto` aceitam a opção `use_burp=true`; Nmap permanece direto. A escolha do modelo é registrada na proposta, na decisão de autorização e nos eventos de execução. A integração não desativa validação TLS e não amplia a allowlist. A seleção `use_burp` é registrada em `operation_proposed`, `authorization_decision`, `execution_started` e `execution_completed`; o evento `burp_proxy_ready` registra a origem do processo e o endereço do listener. O processo iniciado pelo agente não é encerrado automaticamente.


## Modos

| Modo | Regra implementada |
|---|---|
| manual | Exige aprovação explícita para cada operação elegível |
| auto_safe | Autoriza risco baixo; bloqueia risco médio |
| auto | Autoriza risco baixo e médio dentro do escopo |
| max_autonomy | Atualmente aplica a mesma regra de autorização de auto; autonomia continua sujeita aos limites locais |

Nenhum modo ultrapassa a allowlist ou habilita ferramentas fora do registro. max_autonomy não significa acesso irrestrito.

## Restrições do operador

Quando o operador especifica uma ferramenta, o runtime verifica se a chamada corresponde à ferramenta exigida. Uma ferramenta diferente é rejeitada. A restrição pode ser herdada por uma confirmação curta imediatamente posterior. O reconhecimento de linguagem tem limites; solicitações ambíguas devem ser esclarecidas, não tratadas como autorização inferida.

## Controles de execução

- Ferramenta precisa estar registrada.
- Argumentos precisam ser válidos e não ambíguos.
- Alvo precisa estar no escopo.
- Limites de etapas, timeout e saída são aplicados localmente.
- Execução ocorre sem shell arbitrária.
- No máximo uma chamada é executada por rodada; excedentes são rejeitadas.

## Limites do MVP

Não estão habilitados shell arbitrária, exploração ativa, persistência, exfiltração ou ações destrutivas. Nova ferramenta exige análise de risco, revisão dos argumentos, política, documentação e testes.

## Evidências

Auditoria distingue intenção, proposta, decisão e execução. Uma proposta não deve ser relatada como executada. Uma execução concluída não deve ser descrita como vulnerabilidade confirmada sem evidência adicional. Consulte audit.md.
