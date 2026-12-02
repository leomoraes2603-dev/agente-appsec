"""Exemplo de aplicação com login corrigido usando consulta parametrizada e hash seguro."""

import hashlib
import hmac
import os
import sqlite3


def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Gera salt aleatório e hash PBKDF2-HMAC-SHA256 para armazenamento seguro."""
    actual_salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt, 200_000)
    return actual_salt, digest


def init_db(conn: sqlite3.Connection) -> None:
    """Cria tabela de usuários em memória com senha protegida por salt + PBKDF2."""
    cursor = conn.cursor()
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, "
        "username TEXT UNIQUE, "
        "password_salt BLOB, "
        "password_hash BLOB)"
    )
    salt, digest = hash_password("senha_segura_demo")
    cursor.execute(
        "INSERT OR IGNORE INTO users (username, password_salt, password_hash) VALUES (?, ?, ?)",
        ("alice", salt, digest),
    )
    conn.commit()


def login(conn: sqlite3.Connection, username: str, password: str) -> tuple[int, str] | None:
    """Autentica usuário usando consulta SQL parametrizada e comparação em tempo constante."""
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, username, password_salt, password_hash FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    if row is None:
        return None

    user_id, found_username, salt, expected_hash = row
    _, candidate_hash = hash_password(password, salt)
    if hmac.compare_digest(candidate_hash, expected_hash):
        return (user_id, found_username)
    return None


if __name__ == "__main__":
    connection = sqlite3.connect(":memory:")
    init_db(connection)
    print("Login válido:", login(connection, "alice", "senha_segura_demo"))
    print("Login inválido:", login(connection, "alice", "senha_errada"))
