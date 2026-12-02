"""Harness local para o agente especialista em AppSec e Análise de Vulnerabilidades.

Carrega AGENTS.md, agent/persona.md, agent/knowledge/*.md e skills/*/SKILL.md,
executando análises estáticas defensivas (AST) em código Python e atendimentos
contextuais para cenários de exposição sem depender de bibliotecas externas.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parent


@dataclass
class AgentContext:
    """Representa os artefatos de configuração carregados pelo harness."""

    agents_md: str
    persona_md: str
    knowledge_files: dict[str, str]
    skills: dict[str, str]
    registered_skills: list[dict[str, str]]


@dataclass
class Finding:
    """Representa uma vulnerabilidade ou observação detectada no código."""

    rule_id: str
    cwe: str
    severity: str
    title: str
    line: int
    function_name: str
    snippet: str
    reason: str


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_skills_table(agents_markdown: str) -> list[dict[str, str]]:
    """Extrai a tabela de skills definida no AGENTS.md."""
    rows: list[dict[str, str]] = []
    in_table = False
    for raw_line in agents_markdown.splitlines():
        line = raw_line.strip()
        if line.startswith("| Skill |"):
            in_table = True
            continue
        if in_table:
            if not line.startswith("|"):
                break
            if set(line.replace("|", "").replace(":", "").replace("-", "").strip()) == set():
                continue
            parts = [cell.strip() for cell in line.strip("|").split("|")]
            if len(parts) >= 3:
                rows.append(
                    {
                        "skill": parts[0].strip("`"),
                        "when_to_use": parts[1],
                        "path": parts[2],
                    }
                )
    return rows


def load_agent_context(base_dir: Path = ROOT_DIR) -> AgentContext:
    """Carrega persona, base de conhecimento, AGENTS.md e skills do repositório."""
    agents_md = _read_text(base_dir / "AGENTS.md")
    persona_md = _read_text(base_dir / "agent" / "persona.md")

    knowledge_dir = base_dir / "agent" / "knowledge"
    knowledge_files = {
        p.name: _read_text(p)
        for p in sorted(knowledge_dir.glob("*.md"))
        if p.is_file()
    }

    skills: dict[str, str] = {}
    skills_dir = base_dir / "skills"
    if skills_dir.exists():
        for skill_file in sorted(skills_dir.glob("*/SKILL.md")):
            skills[skill_file.parent.name] = _read_text(skill_file)

    return AgentContext(
        agents_md=agents_md,
        persona_md=persona_md,
        knowledge_files=knowledge_files,
        skills=skills,
        registered_skills=parse_skills_table(agents_md),
    )


def _is_dynamic_sql_expr(node: ast.AST, tainted_vars: set[str]) -> tuple[bool, str]:
    """Verifica se uma expressão AST constrói uma query SQL dinamicamente."""
    if isinstance(node, ast.JoinedStr):
        return True, "Uso de f-string na montagem da consulta SQL."
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            return True, "Concatenação de strings (+) na montagem da consulta SQL."
        if isinstance(node.op, ast.Mod):
            return True, "Formatação dinâmica (%) na montagem da consulta SQL."
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True, "Uso de .format() na montagem da consulta SQL."
    if isinstance(node, ast.Name) and node.id in tainted_vars:
        return True, f"Variável '{node.id}' montada dinamicamente antes da execução SQL."
    return False, ""


def _looks_like_sql_text(node: ast.AST) -> bool:
    """Heurística simples para identificar literais/expressões SQL em atribuições."""
    source_fragment = ast.unparse(node).upper() if hasattr(ast, "unparse") else ""
    keywords = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ")
    return any(kw in source_fragment for kw in keywords)


class _AppSecVisitor(ast.NodeVisitor):
    """Percorre a AST Python procurando padrões inseguros em chamadas SQL e auth."""

    def __init__(self, source_lines: list[str]) -> None:
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self.parameterized_calls: list[int] = []
        self._current_func = "<module>"
        self._tainted_vars: set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev_func = self._current_func
        prev_tainted = set(self._tainted_vars)
        self._current_func = node.name
        self._tainted_vars = set()
        self.generic_visit(node)
        self._current_func = prev_func
        self._tainted_vars = prev_tainted

    def visit_Assign(self, node: ast.Assign) -> None:
        is_dynamic, _ = _is_dynamic_sql_expr(node.value, self._tainted_vars)
        if is_dynamic and _looks_like_sql_text(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self._tainted_vars.add(target.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "execute",
            "executemany",
            "executescript",
        }:
            self._inspect_sql_call(node)
        self.generic_visit(node)

    def _inspect_sql_call(self, node: ast.Call) -> None:
        if not node.args:
            return
        query_arg = node.args[0]
        is_dynamic, reason = _is_dynamic_sql_expr(query_arg, self._tainted_vars)
        line_no = node.lineno
        snippet = self.source_lines[line_no - 1].strip() if 0 < line_no <= len(self.source_lines) else ""

        if is_dynamic:
            self.findings.append(
                Finding(
                    rule_id="APPSEC-SQLI-001",
                    cwe="CWE-89",
                    severity="CRÍTICA",
                    title="SQL Injection por montagem dinâmica de consulta",
                    line=line_no,
                    function_name=self._current_func,
                    snippet=snippet,
                    reason=reason,
                )
            )
            return

        if len(node.args) >= 2:
            self.parameterized_calls.append(line_no)


def analyze_python_file(file_path: Path) -> tuple[list[Finding], list[int]]:
    """Analisa um arquivo Python e retorna vulnerabilidades e chamadas parametrizadas."""
    source = _read_text(file_path)
    tree = ast.parse(source, filename=str(file_path))
    visitor = _AppSecVisitor(source.splitlines())
    visitor.visit(tree)
    return visitor.findings, visitor.parameterized_calls


def format_scan_report(
    file_path: Path,
    ctx: AgentContext,
    findings: list[Finding],
    parameterized_calls: list[int],
) -> str:
    """Formata o relatório AppSec seguindo a persona e a skill vulnerability-analysis."""
    skill_loaded = "vulnerability-analysis" in ctx.skills
    header = [
        "=== Relatório do Agente AppSec ===",
        f"Arquivo analisado : {file_path}",
        f"Persona carregada : agent/persona.md",
        f"Base conceitual   : {', '.join(ctx.knowledge_files.keys())}",
        f"Skill acionada    : vulnerability-analysis ({'OK' if skill_loaded else 'AUSENTE'})",
        "",
    ]

    if not findings:
        lines = header + [
            "Status da Varredura: MITIGADO / SEM SQL INJECTION DETECTADO",
            f"Consultas parametrizadas confirmadas nas linhas: {parameterized_calls or 'N/A'}",
            "",
            "Avaliação Defensiva:",
            "- Nenhuma montagem dinâmica de SQL (concatenação, f-string, % ou .format) foi encontrada em chamadas `.execute()`.",
            "- A separação entre estrutura da consulta e parâmetros impede que a entrada do usuário altere a lógica SQL.",
            "- Recomendações complementares (Defesa em Profundidade): garantir hashing seguro de senhas (PBKDF2/scrypt/Argon2), limite de tentativas e mínimo privilégio no banco.",
        ]
        return "\n".join(lines)

    body = list(header)
    body.append(f"Status da Varredura: VULNERÁVEL ({len(findings)} falha(s) crítica(s) encontrada(s))")
    body.append("")
    for idx, finding in enumerate(findings, start=1):
        body.extend(
            [
                f"[{idx}] {finding.title} ({finding.cwe} | Severidade: {finding.severity})",
                f"    Localização : função `{finding.function_name}` (linha {finding.line})",
                f"    Trecho      : {finding.snippet}",
                f"    Causa raiz  : {finding.reason}",
                "",
                "Classificação (Vulnerabilidade, Ameaça e Risco):",
                "- Vulnerabilidade: a consulta SQL mistura instruções e entrada externa sem parametrização.",
                "- Ameaça: qualquer ator automatizado ou usuário mal-intencionado interagindo com o formulário de login.",
                "- Risco: alto, pois permite contornar autenticação ou acessar registros sem autorização.",
                "",
                "Impacto na Tríade CID:",
                "- Confidencialidade: exposição indevida de registros e dados da tabela de usuários.",
                "- Integridade: risco de manipulação de dados ou bypass de controles de acesso.",
                "- Disponibilidade: possível degradação ou alteração destrutiva dependendo dos privilégios do banco.",
                "",
                "Explicação Conceitual da Exploração (sem payloads prontos):",
                "- Quando a aplicação concatena o texto digitado diretamente na string SQL, delimitadores e operadores fornecidos na entrada podem ser interpretados pelo parser do banco como parte da sintaxe do comando, alterando a condição lógica da cláusula WHERE.",
                "",
                "Referência MITRE ATT&CK:",
                "- Tática : Initial Access (Acesso Inicial)",
                "- Técnica: T1190 — Exploit Public-Facing Application",
                "",
                "Reescrita Segura Recomendada (Consulta Parametrizada):",
                "```python",
                'cursor.execute(',
                '    "SELECT id, username, password_hash FROM users WHERE username = ?",',
                "    (username,),",
                ")",
                "```",
                "- Após aplicar a correção, execute uma nova varredura com `python harness.py scan "
                f"{file_path.name}` para confirmar a mitigação.",
                "",
            ]
        )
    return "\n".join(body)


_INFRA_KEYWORDS = (
    "ubuntu",
    "servidor",
    "server",
    "exposto",
    "internet",
    "vps",
    "ec2",
    "porta",
    "ssh",
    "firewall",
    "laboratório",
    "laboratorio",
    "linux",
)


def is_infrastructure_exposure_scenario(message: str) -> bool:
    """Detecta cenários de servidor/infraestrutura exposta que exigem contexto prévio."""
    normalized = message.lower()
    matches = sum(1 for kw in _INFRA_KEYWORDS if kw in normalized)
    return matches >= 2


def handle_chat_message(message: str, ctx: AgentContext) -> str:
    """Responde a cenários interativos respeitando a skill vulnerability-analysis."""
    if is_infrastructure_exposure_scenario(message):
        return "\n".join(
            [
                "=== Resposta do Agente AppSec (Skill: vulnerability-analysis) ===",
                "",
                "Antes de sugerir qualquer comando ou alteração no servidor, preciso entender o contexto do ambiente para não recomendar medidas inadequadas ou que bloqueiem seu acesso legítimo:",
                "",
                "1. **Objetivo e isolamento**: qual é a finalidade desse servidor de laboratório e ele está isolado da sua rede pessoal/corporativa ou de contas principais?",
                "2. **Serviços e portas expostas**: quais serviços estão ou precisam ficar acessíveis pela internet (ex.: SSH, HTTP/HTTPS, banco de dados) e para quem (apenas seu IP ou público geral)?",
                "3. **Autenticação e acesso administrativo**: como você acessa o servidor hoje (chave SSH, senha, usuário `root` habilitado, MFA)?",
                "4. **Controles já existentes**: já existe firewall no provedor (Security Group/NACL), `ufw`/`nftables`, VPN ou proxy reverso na frente da máquina?",
                "5. **Dados e criticidade**: há dados sensíveis, chaves de API ou senhas reutilizadas armazenadas nesse servidor?",
                "6. **Estado do sistema**: qual é a versão do Ubuntu e as atualizações de segurança estão aplicadas?",
                "",
                "Assim que você compartilhar esses detalhes, priorizo os riscos pela tríade CID (Confidencialidade, Integridade e Disponibilidade) e indico os controles defensivos adequados ao seu cenário.",
            ]
        )

    return "\n".join(
        [
            "=== Resposta do Agente AppSec ===",
            "",
            "Recebi sua solicitação. Para análise de código Python, execute `python harness.py scan <arquivo.py>`.",
            "Se estiver avaliando um servidor, API ou aplicação específica, descreva o contexto (objetivo, exposição, autenticação e dados envolvidos) para que eu siga a skill `vulnerability-analysis` de forma defensiva.",
        ]
    )


def call_optional_llm(message: str, ctx: AgentContext) -> str:
    """Envia o contexto do agente para API compatível com OpenAI caso OPENAI_API_KEY exista."""
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        raise RuntimeError(
            "Variável de ambiente OPENAI_API_KEY não definida. Execute sem --llm para usar o modo offline determinístico."
        )

    system_prompt = "\n\n".join(
        [
            ctx.persona_md,
            ctx.knowledge_files.get("security-basics.md", ""),
            ctx.skills.get("vulnerability-analysis", ""),
        ]
    )
    payload = json.dumps(
        {
            "model": os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": message},
            ],
            "temperature": 0.2,
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1/chat/completions"),
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Falha ao consultar API externa: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Harness do agente especialista em AppSec e Análise de Vulnerabilidades."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Analisa um arquivo Python usando a skill vulnerability-analysis.")
    scan_cmd.add_argument("target", type=Path, help="Caminho do arquivo Python a analisar.")

    chat_cmd = sub.add_parser("chat", help="Envia um cenário ou pergunta ao agente.")
    chat_cmd.add_argument("--message", "-m", required=True, help="Mensagem/cenário para o agente.")
    chat_cmd.add_argument(
        "--llm",
        action="store_true",
        help="Opcional: usa OPENAI_API_KEY em vez do motor defensivo offline.",
    )

    sub.add_parser("info", help="Mostra persona, conhecimentos e skills carregadas do repositório.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ctx = load_agent_context(ROOT_DIR)

    if args.command == "info":
        print("Skills registradas em AGENTS.md:")
        for row in ctx.registered_skills:
            print(f"- {row['skill']}: {row['path']} ({row['when_to_use']})")
        print(f"Conhecimentos carregados: {', '.join(ctx.knowledge_files.keys())}")
        print(f"Skills em disco: {', '.join(ctx.skills.keys())}")
        return 0

    if args.command == "scan":
        target = args.target if args.target.is_absolute() else (Path.cwd() / args.target)
        if not target.exists():
            print(f"Erro: arquivo não encontrado: {target}", file=sys.stderr)
            return 1
        findings, param_calls = analyze_python_file(target)
        print(format_scan_report(target, ctx, findings, param_calls))
        return 2 if findings else 0

    if args.command == "chat":
        if args.llm:
            print(call_optional_llm(args.message, ctx))
        else:
            print(handle_chat_message(args.message, ctx))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
