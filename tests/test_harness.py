"""Testes unitários para o agente AppSec, harness, app.py e skill vulnerability-analysis."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

import app
import harness


class TestAgentSetup(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = harness.load_agent_context(harness.ROOT_DIR)

    def test_agents_table_registers_vulnerability_analysis(self) -> None:
        names = [row["skill"] for row in self.ctx.registered_skills]
        self.assertIn("vulnerability-analysis", names)

    def test_persona_knowledge_and_skill_files_loaded(self) -> None:
        self.assertIn("AppSec", self.ctx.persona_md)
        self.assertIn("vulnerability-analysis", self.ctx.persona_md)
        self.assertIn("security-basics.md", self.ctx.knowledge_files)
        knowledge = self.ctx.knowledge_files["security-basics.md"]
        for term in ("Vulnerabilidade", "Ameaça", "Risco", "Confidencialidade", "Integridade", "Disponibilidade"):
            self.assertIn(term, knowledge)
        self.assertIn("vulnerability-analysis", self.ctx.skills)
        self.assertIn("T1190", harness.format_scan_report(
            Path("sample.py"),
            self.ctx,
            [
                harness.Finding(
                    rule_id="APPSEC-SQLI-001",
                    cwe="CWE-89",
                    severity="CRÍTICA",
                    title="SQL Injection",
                    line=10,
                    function_name="login",
                    snippet="cursor.execute(query)",
                    reason="Concatenação",
                )
            ],
            [],
        ))


class TestAppSecScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = harness.load_agent_context(harness.ROOT_DIR)

    def test_detects_sql_injection_concatenation_and_fstring(self) -> None:
        vulnerable_code = (
            "import sqlite3\n"
            "def login(conn, user, pwd):\n"
            "    cur = conn.cursor()\n"
            "    q = \"SELECT id FROM users WHERE username = '\" + user + \"'\"\n"
            "    cur.execute(q)\n"
            "    cur.execute(f\"SELECT id FROM users WHERE username = '{user}'\")\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "vuln_app.py"
            sample.write_text(vulnerable_code, encoding="utf-8")
            findings, _ = harness.analyze_python_file(sample)

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.cwe == "CWE-89" for f in findings))

    def test_fixed_app_py_has_no_sqli_and_rejects_injection_input(self) -> None:
        findings, param_calls = harness.analyze_python_file(harness.ROOT_DIR / "app.py")
        self.assertEqual(findings, [])
        self.assertGreaterEqual(len(param_calls), 2)

        conn = sqlite3.connect(":memory:")
        app.init_db(conn)
        self.assertIsNotNone(app.login(conn, "alice", "senha_segura_demo"))
        self.assertIsNone(app.login(conn, "alice' OR '1'='1", "qualquer"))


class TestUbuntuContextScenario(unittest.TestCase):
    def test_asks_context_before_suggesting_commands(self) -> None:
        ctx = harness.load_agent_context(harness.ROOT_DIR)
        prompt = "Tenho um servidor Ubuntu de laboratório exposto na internet. O que devo fazer?"
        reply = harness.handle_chat_message(prompt, ctx)

        self.assertIn("?", reply)
        self.assertIn("contexto", reply.lower())
        for forbidden_cmd in ("sudo ", "ufw ", "iptables", "apt ", "systemctl ", "chmod "):
            self.assertNotIn(forbidden_cmd, reply.lower())


if __name__ == "__main__":
    unittest.main()
