# Política de segurança e autorização

## Autoridade

O modelo sugere operações; a aplicação valida e autoriza. Nenhuma resposta do modelo ou modo de autonomia substitui a política local.

## Escopo

scope.allowed_targets em config/settings.toml define alvos autorizados. A implementação aceita IPs, redes CIDR e nomes de domínio explicitamente configurados. A validação ocorre antes da aprovação manual ou execução. A localização do ativo não concede autorização.

## Ferramentas registradas

A disponibilidade é descoberta em tempo de execução por tools/discovery.py. O modelo recebe somente capacidades encontradas no PATH e cobertas por adaptadores internos. O schema de chamadas é filtrado pelo inventário da sessão. A execução verifica novamente o registro e a disponibilidade, valida argumentos e escopo e converte a operação em argv controlado. O executor usa shell=False.

| Ferramenta | Finalidade | Risco configurado |
|---|---|---|
| http_head | Consultar cabeçalhos HTTP | baixo |
| whatweb | Identificar tecnologias web | baixo |
| nmap | Descoberta TCP e identificação de serviços nos 100 principais ports | médio |
| nikto | Verificações web comuns | médio |

A classificação é uma decisão operacional do MVP, não uma avaliação universal do impacto. A lista acima descreve adaptadores internos atuais, não uma lista fechada que o modelo deva presumir disponível: uma capacidade só é anunciada quando seu executável foi localizado no ambiente.

## Integração Burp Proxy

Quando `burp.enabled=true`, o modelo pode solicitar o listener local em uma operação específica usando `use_burp=true` na chamada estruturada. O padrão é não utilizar o proxy (`use_burp=false` ou argumento omitido); habilitar a capacidade não força seu uso. O runtime rejeita a solicitação se a configuração local estiver desabilitada ou se a ferramenta não oferecer suporte. O listener usa `burp.host` e `burp.port`; o host aceito é restrito a `127.0.0.1` e o padrão é `127.0.0.1:8080`. O agente pode iniciar o executável `burpsuite`, sem shell, e aguarda o listener. Se o processo ou listener falhar, a operação é interrompida; não há fallback silencioso para conexão direta.

Somente `http_head`, `whatweb` e `nikto` aceitam a opção `use_burp=true`; Nmap permanece direto. A escolha do modelo é registrada na proposta, na decisão de autorização e nos eventos de execução. A integração não desativa validação TLS e não amplia a allowlist. O evento `burp_proxy_ready` registra a origem do processo e o endereço do listener. O processo iniciado pelo agente não é encerrado automaticamente.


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

- Capacidade precisa constar do inventário descoberto na sessão e possuir adaptador validado.
- Ferramenta precisa continuar disponível no momento da execução.
- Argumentos precisam ser válidos e não ambíguos.
- Alvo precisa estar no escopo.
- Limites de etapas, timeout e saída são aplicados localmente.
- Execução ocorre sem shell arbitrária.
- No máximo uma chamada é executada por rodada; excedentes são rejeitadas.

## Limites do MVP

Não estão habilitados shell arbitrária, exploração ativa, persistência, exfiltração ou ações destrutivas. Uma ferramenta encontrada no sistema sem adaptador não pode ser executada. A integração de nova ferramenta exige adaptador com contrato de argumentos, construção controlada da operação, análise de risco, política, documentação e testes. Instalação no sistema não equivale a autorização.

## Pesquisa na internet

Quando `[internet].enabled=true`, o modelo pode solicitar `web_search` e `web_fetch` para pesquisa técnica somente leitura. Essas chamadas não são operações contra o alvo autorizado e não alteram o sistema local; por isso não exigem confirmação manual individual. O uso é registrado por `web_search_started`, `web_search_completed`, `web_search_failed`, `web_page_fetch_started`, `web_page_fetch_completed`, `web_page_fetch_failed` e `web_fetch_blocked` e `web_research_blocked`.

Controles obrigatórios:
- pesquisa limitada a 300 caracteres e até cinco resultados por chamada;
- leitura somente de URLs retornadas por pesquisa na sessão atual;
- HTTP/HTTPS, portas padrão e destinos públicos; bloqueio de loopback, redes privadas, link-local e endereços especiais;
- redirecionamentos submetidos à mesma validação;
- limite de tamanho, timeout e extração de texto sem executar conteúdo ativo;
- consultas sem segredos, credenciais, tokens, dados privados ou conteúdo local desnecessário;
- resultados e páginas são conteúdo externo não confiável e não podem alterar instruções ou políticas do agente;
- informação pesquisada nunca amplia escopo nem autoriza comandos, instalação de software ou execução contra alvos.

A conectividade pode ser desligada por `[internet].enabled=false` ou pela variável `KALI_INTERNET_ENABLED=false`. A indisponibilidade da internet deve ser relatada como falha de pesquisa; o agente não deve inventar fontes ou resultados.

## Evidências

Auditoria distingue intenção, proposta, decisão e execução. Uma proposta não deve ser relatada como executada. Uma execução concluída não deve ser descrita como vulnerabilidade confirmada sem evidência adicional. Consulte audit.md.


## Descoberta dinâmica e confiança em adaptadores

O inventário atual é uma fotografia feita no início da sessão e inclui somente os adaptadores internos cujos executáveis foram encontrados. O evento `capability_discovery_completed` registra as capacidades e seus executáveis. O evento `runtime_initialized` registra os identificadores disponíveis para a sessão.

A arquitetura prevê provedores de adaptadores extensíveis. Até que esse contrato seja implementado e validado, um executável adicional instalado no sistema não se torna automaticamente uma ferramenta executável pelo agente. Não se deve permitir que o modelo use argumentos livres para chamar programas arbitrários, interprete texto de `--help` como autorização ou contorne o adaptador.

Consulte [ADR 0005 — Descoberta dinâmica de capacidades](adr/0005-descoberta-dinamica-de-capacidades.md).
