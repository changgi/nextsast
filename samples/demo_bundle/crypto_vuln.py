#!/usr/bin/env python
# 암호화 취약점 샘플
import hashlib
import random
from Crypto.Cipher import AES

# [취약] MD5 사용 — ULTRA-CRYPTO-001
def hash_data(data):
    return hashlib.md5(data.encode()).hexdigest()

# [취약] SHA1 사용
def sign_data(data):
    return hashlib.sha1(data.encode()).hexdigest()

# [취약] 하드코딩 AES 키 — ULTRA-CRYPTO-003
AES_KEY = b"0123456789abcdef"
def encrypt(plaintext):
    cipher = AES.new(AES_KEY, AES.MODE_ECB)
    return cipher.encrypt(plaintext)

# [취약] 예측 가능한 난수 — ULTRA-CRYPTO-006
random.seed(12345)
def generate_token():
    return str(random.randint(100000, 999999))

# [취약] TLS 검증 비활성화 — ULTRA-TLS-001
import requests
def fetch(url):
    return requests.get(url, verify=False)
