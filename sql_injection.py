"""Intentionally vulnerable fixture for CodeGuard AI SQL injection review tests."""

import sqlite3


connection = sqlite3.connect(":memory:")
cursor = connection.cursor()
cursor.execute(
    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)"
)
cursor.execute(
    "INSERT INTO users (username) VALUES (?)",
    ("sample_user",),
)
connection.commit()


def find_user(username: str) -> list[tuple[int, str]]:
    """Find a user; unsafe SQL interpolation is intentional for this test."""
    # Intentionally vulnerable: do not use this pattern with untrusted input.
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()
