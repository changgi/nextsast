#!/usr/bin/env python
# 인증 취약점 샘플

import hashlib
import jwt
import subprocess
import pickle
import yaml

# [취약] 하드코딩 비밀번호 — ULTRA-AUTH-001
SECRET_KEY = "myHardcodedSecret123"
DATABASE_PASSWORD = "admin123"
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"

# [취약] MD5 해시 사용 — ULTRA-CRYPTO-001
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

# [취약] JWT none 알고리즘 — ULTRA-AUTH-002
def decode_token(token):
    return jwt.decode(token, algorithms=['none'], verify=False)

# [취약] subprocess shell=True — ULTRA-CMD-001
def run_command(user_input):
    result = subprocess.Popen(user_input, shell=True)
    return result

# [취약] pickle 역직렬화 — ULTRA-DESER-001
def load_data(data):
    return pickle.loads(data)

# [취약] yaml.load 안전하지 않은 사용 — ULTRA-DESER-003
def parse_config(data):
    return yaml.load(data)
