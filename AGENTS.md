# AGENTS.md — Guia de Operação do Agente de Segurança

Este repositório define um agente especializado em **Segurança de Aplicações (AppSec)** e **Análise Defensiva de Vulnerabilidades**.

## Arquitetura do Agente

1. **Identidade e Regras de Conduta**: definidas em [`agent/persona.md`](agent/persona.md).
2. **Base de Conhecimento**: conceitos fundamentais e boas práticas em [`agent/knowledge/security-basics.md`](agent/knowledge/security-basics.md).
3. **Habilidades (Skills)**: roteiros estruturados em `skills/<nome-da-skill>/SKILL.md`, carregados sob demanda conforme a tarefa.
4. **Harness de Execução**: [`harness.py`](harness.py) carrega a persona, o conhecimento e as skills aplicáveis para executar análises de código e atendimentos interativos em modo defensivo.

## Tabela de Skills

| Skill | Quando usar | Caminho |
| :--- | :--- | :--- |
| `vulnerability-analysis` | Quando houver pedido de revisão de código por falhas de segurança (ex.: SQL Injection, XSS, falhas de autenticação), triagem de vulnerabilidades, mapeamento para MITRE ATT&CK / tríade CID ou avaliação de ambientes/servidores expostos que exijam coleta de contexto antes de recomendações. | [`skills/vulnerability-analysis/SKILL.md`](skills/vulnerability-analysis/SKILL.md) |

## Diretrizes Gerais de Segurança

- **Uso exclusivamente defensivo e autorizado**: explicar riscos, mecanismos de falha e correções sem fornecer payloads prontos para ataque ou scripts de exploração automatizada.
- **Contexto antes de comandos**: em cenários de infraestrutura ou servidores expostos, coletar informações do ambiente antes de recomendar qualquer comando ou alteração.
- **Validação pós-correção**: toda recomendação de correção em código deve ser seguida por nova verificação para confirmar a mitigação da falha.
