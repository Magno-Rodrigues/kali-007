# kali-007

Agente CLI local para reconhecimento e análise de segurança em laboratórios autorizados.

## Requisitos
- Python 3.11 ou superior.
- Ollama acessível pela Kali.
- Nmap, WhatWeb, curl e Nikto instalados conforme a operação.
- Nenhuma dependência Python externa.

## Início rápido
Na Kali Guest:
```bash
git clone https://github.com/Magno-Rodrigues/kali-007.git
cd kali-007
python3 main.py
```
Em uma cópia existente: `git pull origin master` e `python3 main.py`.

O padrão usa o Ollama do Ubuntu Host em `http://192.168.56.1:11435` e o modelo `qwen2.5:3b`. Ajuste em `config/settings.toml` ou variáveis `KALI_*`.

## Comandos CLI
- `/help`: ajuda.
- `/mode`: modo atual.
- `/mode manual|auto_safe|auto|max_autonomy`: altera o modo da sessão.
- `/scope`: mostra alvos autorizados.
- `/exit`: encerra.

## Modos
| Modo | Comportamento |
|---|---|
| manual | Aprovação antes de cada operação. |
| auto_safe | Execução automática apenas de baixo risco. |
| auto | Baixo e médio risco automaticamente dentro do escopo. |
| max_autonomy | Encadeamento autônomo de todas as ferramentas habilitadas no MVP, dentro do escopo e limites locais. |

A autonomia não remove escopo, validação, timeout ou auditoria. O MVP não disponibiliza shell arbitrária, exploração, persistência, exfiltração ou ações destrutivas.

## Escopo e seleção de alvos
O escopo inicial autoriza o endereço `192.168.56.102`, atualmente reservado ao laboratório local. Esse endereço é somente uma entrada da allowlist: o operador pode solicitar ao agente qualquer alvo que esteja explicitamente autorizado na configuração, seja por IP, rede CIDR ou hostname.

A OWASP Broken Web Applications (OWASPBWA) é um alvo de laboratório opcional. Seu endereço IP pode ser informado e selecionado como o de qualquer outro alvo autorizado. A única particularidade é estar hospedada na rede local; isso não cria dependência do agente nem altera o fluxo de seleção, validação de escopo ou autorização. Outros alvos locais ou remotos autorizados seguem o mesmo mecanismo.

Edite `[scope].allowed_targets` para incluir somente ativos controlados ou com autorização explícita. Estar na rede local, por si só, não concede autorização.

Ferramentas: `curl` (HTTP HEAD), `whatweb` (identificação web), `nmap` (TCP e serviços nos 100 principais ports) e `nikto` (verificações web de risco médio). Os comandos são construídos localmente como argumentos separados; o modelo nunca fornece uma linha de shell.

## Auditoria
Eventos JSON Lines em `audit/logs/`, distinguindo solicitação, resposta do modelo, operação proposta, decisão de política, execução e resultado real. Saídas são limitadas. Proteja os logs, pois podem conter informações técnicas do alvo.

## Testes
```bash
python3 -m unittest discover -s tests -v
```

## Limitações do MVP
Uma sessão por processo, integração Ollama via `/api/chat`, ferramentas deliberadamente limitadas, sem dashboard, banco, MCP ou serviço residente. A validação operacional final deve ocorrer na Kali Guest conectada ao Ollama e aos alvos isolados.
