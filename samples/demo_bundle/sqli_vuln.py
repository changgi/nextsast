#!/usr/bin/env python
# SQL Injection 취약점 샘플
import sqlite3

# [취약] SQL 문자열 연결 — ULTRA-SQLI-001
def get_user(conn, user_id):
    conn.execute("SELECT * FROM users WHERE id = " + user_id)

def search_users(conn, name):
    query = f"SELECT * FROM users WHERE name = '{name}'"
    conn.execute(query)

# [취약] 로그인 SQL Injection
def login(conn, username, password):
    query = "SELECT * FROM users WHERE username='" + username + "' AND password='" + password + "'"
    result = conn.execute(query).fetchone()
    return result is not None
