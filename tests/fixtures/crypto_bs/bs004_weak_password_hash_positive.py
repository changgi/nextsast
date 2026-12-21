# CRYPTO-BS-004 양성 — 비밀번호를 MD5 한 번으로 저장
import hashlib


def store_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()
