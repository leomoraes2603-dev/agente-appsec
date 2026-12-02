# Agente Especialista em AppSec e Análise Defensiva de Vulnerabilidades

Projeto de um agente de segurança cibernética estruturado com **persona**, **base de conhecimento**, **skill dedicada** (`vulnerability-analysis`), **regras no `AGENTS.md`**, **harness executável em Python** e testes práticos de análise, correção e atendimento contextual.

## 1. Especialização do Agente e Motivação

O agente foi especializado em **AppSec (Application Security) e Análise Defensiva de Vulnerabilidades**.

**Por que essa especialização?**
- Falhas como **SQL Injection (`CWE-89`)** continuam entre os vetores mais críticos em aplicações expostas (**MITRE ATT&CK `T1190`**), comprometendo diretamente a tríade **Confidencialidade, Integridade e Disponibilidade (CID)**.
- Um agente genérico pode gerar respostas vagas ou até exemplos inseguros/ofensivos. Ao especializá-lo com regras defensivas rígidas, ele identifica falhas no código, explica o mecanismo de risco em nível conceitual (sem payloads prontos), reescreve o código com práticas seguras e valida a mitigação após a correção.
- Em cenários de infraestrutura (como um servidor Ubuntu de laboratório exposto na internet), o agente é instruído a **coletar o contexto do ambiente antes de sugerir qualquer comando**, evitando recomendações perigosas ou incompatíveis com o cenário real.

## 2. Arquivos Criados e Alterados

| Categoria | Arquivo | Finalidade |
| :--- | :--- | :--- |
| **Skill (Agente)** | [`skills/vulnerability-analysis/SKILL.md`](skills/vulnerability-analysis/SKILL.md) | Roteiro obrigatório seguido pelo agente para análise de código (AppSec) e avaliação contextual de infraestrutura, com regras defensivas sem respostas prontas. |
| **Skill (Humanos)** | [`skills/vulnerability-analysis/README.md`](skills/vulnerability-analysis/README.md) | Documentação explicando para pessoas o objetivo, os guardrails defensivos e o acionamento da skill. |
| **Conhecimento** | [`agent/knowledge/security-basics.md`](agent/knowledge/security-basics.md) | Base conceitual definindo **vulnerabilidade**, **ameaça**, **risco**, a **tríade CID** (Confidencialidade, Integridade e Disponibilidade), boas práticas e mapeamento CWE/MITRE ATT&CK. |
| **Persona** | [`agent/persona.md`](agent/persona.md) | Define a identidade como especialista em AppSec/Defesa Cibernética e explicita quando acionar a skill `vulnerability-analysis` e a regra de contexto antes de comandos. |
| **Orquestração** | [`AGENTS.md`](AGENTS.md) | Tabela oficial de skills indicando quando usar `vulnerability-analysis` e diretrizes gerais de operação segura. |
| **Harness** | [`harness.py`](harness.py) | Harness CLI em Python (biblioteca padrão) que carrega os arquivos de configuração do agente e executa análises de código e atendimentos interativos. |
| **Aplicação de Teste** | [`app.py`](app.py) | Aplicação de login testada primeiro em versão vulnerável (concatenação SQL) e depois corrigida com consulta parametrizada (`?`) e hash `PBKDF2-HMAC-SHA256`. |
| **Testes Automatizados** | [`tests/test_harness.py`](tests/test_harness.py) | Suíte `unittest` validando carregamento da configuração, detecção de SQL Injection, validação pós-correção do `app.py` e comportamento contextual no cenário Ubuntu. |

## 3. Melhoria Escolhida no Projeto

Além da estrutura documental do agente (`AGENTS.md`, `persona.md`, `knowledge/` e `skills/`), a melhoria implementada foi um **harness executável com analisador estático baseado em AST (`ast`) + guarda contextual para cenários de infraestrutura**:

- **Funciona 100% offline** (somente biblioteca padrão do Python 3.12+, sem chaves ou dependências externas obrigatórias) e oferece suporte opcional a API compatível com OpenAI via `--llm` e `OPENAI_API_KEY`.
- **Detecção determinística de SQL Injection (`CWE-89`)** em chamadas `.execute()`, `.executemany()` e `.executescript()` construídas com concatenação (`+`), f-strings, `%`, `.format()` ou variáveis dinâmicas, além de confirmar quando a consulta passa a usar parâmetros (`?`).
- **Bloqueio de comandos prematuros em cenários de exposição**: ao receber perguntas sobre servidores expostos (ex.: Ubuntu de laboratório na internet), o agente aplica o Fluxo B da skill e formula perguntas de contexto antes de sugerir comandos.

## 4. Como Rodar o Agente no Harness

Pré-requisito: **Python 3.12+**. A partir da raiz do projeto:

1. **Inspecionar persona, conhecimento e tabela de skills carregadas:**

```bash
python harness.py info
```

2. **Executar varredura AppSec em um arquivo Python (ex.: `app.py`):**

```bash
python harness.py scan app.py
```

- Código de saída `0`: nenhuma falha de SQL Injection detectada (consulta parametrizada confirmada).
- Código de saída `2`: vulnerabilidade detectada, exibindo localização, classificação (vulnerabilidade/ameaça/risco), impacto CID, explicação conceitual, referência MITRE ATT&CK (`T1190`) e sugestão de reescrita segura.

3. **Conversar com o agente sobre um cenário de infraestrutura:**

```bash
python harness.py chat -m "Tenho um servidor Ubuntu de laboratório exposto na internet, o que devo fazer?"
```

*(Opcional)* Para enviar o prompt completo (`persona.md` + `security-basics.md` + `SKILL.md`) a um modelo externo compatível com OpenAI:

```bash
python harness.py chat --llm -m "Sua pergunta aqui"
```

4. **Executar a aplicação de exemplo e a suíte de testes:**

```bash
python app.py
python -m unittest discover -s tests -v
```

## 5. Ciclo de Validação Executado

1. **Código vulnerável (`app.py` inicial com concatenação SQL)**: `python harness.py scan app.py` identificou `SQL Injection por montagem dinâmica de consulta (CWE-89)` na função `login` (linha 28), citou `T1190 — Exploit Public-Facing Application`, detalhou o impacto na tríade CID e recomendou consulta parametrizada.
2. **Código corrigido e validado (`app.py` final)**: após substituir pela consulta parametrizada (`WHERE username = ?` com tupla `(username,)`) e verificação de senha com `PBKDF2-HMAC-SHA256` + `hmac.compare_digest`, uma nova varredura confirmou `MITIGADO / SEM SQL INJECTION DETECTADO` (consultas parametrizadas confirmadas nas linhas 27 e 37).
3. **Cenário conversacional (servidor Ubuntu de laboratório exposto)**: `python harness.py chat` retornou 6 perguntas de contexto (objetivo/isolamento, portas/serviços, autenticação SSH, firewall existente, dados armazenados e estado de atualizações) sem sugerir comandos de terminal antecipadamente.
4. **Testes unitários**: os 5 testes em `tests/test_harness.py` passaram com `OK`.
