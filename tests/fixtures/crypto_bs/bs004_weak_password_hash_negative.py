# CRYPTO-BS-004 음성 — 비밀번호가 아닌 체크섬용 md5 (기존 약한 해시 룰의 LOW 문맥)
import hashlib


def cache_key(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
