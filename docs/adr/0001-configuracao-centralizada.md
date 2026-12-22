# ADR 0001 — Configuração centralizada e externalizada

- **Status:** Aceita
- **Data:** 21/12/2026
- **Projeto:** kali-007

## 1. Contexto

O kali-007 precisa permitir alterações de configuração sem exigir
modificações recorrentes no código-fonte ou em diversos módulos.

Entre os parâmetros que poderão mudar estão:

- Endereço e porta do servidor Ollama.
- Modelo de linguagem utilizado.
- Tempos limite de conexão e execução.
- Modo operacional padrão.
- Limites de planejamento e execução.
- Diretórios de auditoria.
- Parâmetros de segurança e autorização.

A distribuição dessas configurações pelo código aumentaria o
acoplamento entre componentes, dificultaria a manutenção e
elevaria o risco de inconsistências.

## 2. Decisão

Adotar uma arquitetura de configuração centralizada e externalizada.

O formato TOML será utilizado para o arquivo principal de configuração,
aproveitando o suporte nativo do Python por meio do módulo tomllib.

As configurações deverão ser carregadas e validadas por um componente
central, sendo disponibilizadas aos demais módulos por uma interface
única.

### 2.1 Precedência das configurações

A resolução dos valores deverá respeitar a seguinte ordem:

1. Valores padrão definidos pela aplicação.
2. Valores definidos no arquivo TOML.
3. Valores fornecidos por variáveis de ambiente.
4. Parâmetros explícitos de execução, quando aplicáveis.

Uma configuração de maior precedência substituirá a de menor
precedência, sem modificar os valores originais do arquivo.

### 2.2 Validação

O carregamento deverá validar:

- Tipos de dados.
- Valores permitidos.
- Intervalos e limites operacionais.
- Parâmetros obrigatórios.
- Consistência entre configurações relacionadas.

Configurações inválidas deverão produzir erros claros e impedir
a inicialização insegura do componente correspondente.

### 2.3 Segurança

- Segredos não deverão ser armazenados em arquivos versionados.
- Arquivos locais contendo informações sensíveis deverão ser ignorados
  pelo Git.
- Configurações de autorização não poderão ser flexibilizadas
  exclusivamente por decisão do modelo de linguagem.
- Alterações de configuração que afetem segurança deverão ser
  identificáveis e auditáveis.

### 2.4 Manutenibilidade

Cada parâmetro deverá possuir documentação em português brasileiro,
explicando sua finalidade, valores aceitos e impacto operacional.

Os módulos consumidores não deverão manter cópias independentes
dos mesmos parâmetros.

## 3. Alternativas consideradas

### Configurações espalhadas pelo código

Rejeitada por aumentar o acoplamento e dificultar a manutenção.

### Exclusivamente variáveis de ambiente

Rejeitada como solução única por dificultar a visualização e
organização de um conjunto crescente de parâmetros.

### Arquivo JSON

Não adotado como formato principal por oferecer menos conveniência
para comentários e documentação das configurações.

### Arquivo TOML

Adotado por sua legibilidade, suporte a seções e compatibilidade
com a biblioteca padrão do Python.

## 4. Consequências

### Benefícios

- Alterações de parâmetros sem modificar a implementação.
- Facilidade para alternar modelos Ollama.
- Separação entre configuração e lógica de negócio.
- Maior previsibilidade e consistência.
- Facilidade de testes em diferentes ambientes.
- Melhor manutenção e evolução do projeto.

### Custos e responsabilidades

- Implementar um carregador central de configurações.
- Implementar validação e tratamento de erros.
- Documentar os parâmetros disponíveis.
- Testar precedência e comportamento das fontes de configuração.

## 5. Critérios de validação

A implementação será considerada conforme esta ADR quando:

1. Os parâmetros forem carregados de um arquivo TOML externo.
2. Os valores padrão forem utilizados quando não houver configuração.
3. Variáveis de ambiente puderem sobrescrever os valores do TOML.
4. Parâmetros explícitos de execução tiverem a maior precedência.
5. Configurações inválidas forem rejeitadas com mensagens claras.
6. Os módulos consumirem a configuração centralizada.
7. Os testes cobrirem precedência, validação e valores padrão.
8. Segredos não forem expostos no repositório.

## 6. Escopo

Esta decisão estabelece o padrão de configuração do kali-007.

A implementação deverá ocorrer gradualmente, preservando os
controles de segurança, a arquitetura modular e a rastreabilidade
das alterações.
