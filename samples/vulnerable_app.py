"""
KISA 47개 보안약점 실습 예제 (취약 코드 - 교육 목적)
경고: 이 파일은 보안 교육 목적의 취약 코드 예시입니다.
절대 운영 환경에 배포하지 마십시오.
"""

import os
import pickle
import random
import hashlib
import subprocess
import yaml
import logging

# ── KISA-2-07 하드코딩된 비밀번호 ──────────────────────────────
DB_PASSWORD = "admin123!"
SECRET_KEY = "my-super-secret-key-1234"
API_KEY = "AKIAIOSFODNN7EXAMPLE"   # AWS Access Key 패턴
GITHUB_TOKEN = "ghp_ABCDEF1234567890ABCDEF1234567890ABC"

logger = logging.getLogger(__name__)


# ── KISA-1-01 SQL 삽입 ─────────────────────────────────────────
def get_user_unsafe(username):
    import sqlite3
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # 취약: 입력값을 직접 쿼리에 결합
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()


def search_products(keyword):
    import sqlite3
    conn = sqlite3.connect("shop.db")
    cursor = conn.cursor()
    # 취약: f-string으로 쿼리 생성
    cursor.execute(f"SELECT * FROM products WHERE name LIKE '%{keyword}%'")
    return cursor.fetchall()


# ── KISA-1-02 코드 삽입 ────────────────────────────────────────
def calculate(expression):
    # 취약: 사용자 입력을 eval()로 실행 → RCE 가능
    result = eval(expression)
    return result


def run_template(template_str, user_data):
    # 취약: exec()로 임의 코드 실행
    exec(user_data)


# ── KISA-1-03 경로 조작 ────────────────────────────────────────
def read_file(filename):
    from flask import request
    # 취약: 사용자 입력을 경로에 직접 사용
    filepath = os.path.join("/var/data/", filename)
    with open(filepath) as f:
        return f.read()


# ── KISA-1-04 XSS ─────────────────────────────────────────────
def render_greeting(name):
    from markupsafe import Markup
    # 취약: 이스케이프 없이 HTML 출력
    return Markup("<h1>안녕하세요, " + name + "!</h1>")


# ── KISA-1-05 OS 명령어 삽입 ──────────────────────────────────
def ping_host(host):
    # 취약: shell=True로 임의 명령 실행 가능
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return result.stdout


def list_files(directory):
    # 취약: os.system 직접 호출
    os.system("ls -la " + directory)


# ── KISA-2-04 취약한 암호화 알고리즘 ─────────────────────────
def hash_password_weak(password):
    # 취약: MD5는 비밀번호 해싱에 부적합
    return hashlib.md5(password.encode()).hexdigest()


def hash_data_sha1(data):
    # 취약: SHA-1은 충돌 취약점 존재 (NIST 금지)
    return hashlib.sha1(data.encode()).hexdigest()


# ── KISA-2-09 적절하지 않은 난수 ─────────────────────────────
def generate_token():
    # 취약: random 모듈은 암호학적으로 안전하지 않음
    return str(random.randint(100000, 999999))


def generate_session_id():
    # 취약: Math.random() 수준의 예측 가능한 난수
    return hex(random.getrandbits(64))[2:]


# ── KISA-2-17 JWT 서명 미검증 ─────────────────────────────────
def decode_token_unsafe(token):
    import jwt
    # 취약: verify=False로 서명 검증 생략
    payload = jwt.decode(token, options={"verify_signature": False})
    return payload


def verify_token_none_algo(token, secret):
    import jwt
    # 취약: 'none' 알고리즘 허용
    payload = jwt.decode(token, secret, algorithms=["none", "HS256"])
    return payload


# ── KISA-4-01 오류 메시지 정보 노출 ──────────────────────────
app_debug = True
# 취약: DEBUG=True 운영 배포
DEBUG = True


def process_request(data):
    try:
        return {"value": int(data)}
    except Exception as e:
        # 취약: 예외 스택 트레이스 사용자에게 노출
        return {"error": str(e), "traceback": str(e.__traceback__)}


# ── KISA-4-03 빈 예외 처리 (Fail-open) ───────────────────────
def authenticate(username, password):
    try:
        # 인증 로직
        if check_credentials(username, password):
            return True
    except Exception:
        # 취약: 예외 무시 → 인증 우회 가능 (Fail-open)
        pass
    return True  # 취약: 예외 발생 시 인증 성공 반환


def check_credentials(u, p):
    raise ConnectionError("DB 연결 실패")


# ── KISA-5-05 역직렬화 취약점 ─────────────────────────────────
def deserialize_data(data):
    # 취약: pickle.loads는 임의 코드 실행 가능
    return pickle.loads(data)


def load_config(config_data):
    # 취약: yaml.load() Loader 미지정 → 임의 객체 생성 가능
    return yaml.load(config_data)


# ── KISA-6-01 디버그 코드 미제거 ─────────────────────────────
def login(username, password):
    # TODO: security - 비밀번호 로깅 제거 필요
    import pdb; pdb.set_trace()   # 취약: 디버거 코드
    logger.debug(f"로그인 시도: {username} / {password}")  # 취약: 비밀번호 로그
    # breakpoint()                 # 취약: 중단점 코드
    return {"status": "ok"}


# ── 민감 정보 로그 기록 (KISA-2-05) ──────────────────────────
def process_payment(card_number, cvv, amount):
    # 취약: 신용카드 정보를 로그에 기록
    logger.info(f"결제 처리: 카드={card_number}, CVV={cvv}, 금액={amount}")
    print(f"[DEBUG] password=admin123, token={GITHUB_TOKEN}")
    return True


# ── SSRF 취약점 (KISA-1-07 / OWASP A08:2025) ──────────────────
def fetch_profile_image(url):
    import requests
    # 취약: 사용자 제공 URL로 서버에서 요청 → SSRF
    response = requests.get(url)
    return response.content


def proxy_request(target_url):
    import urllib.request
    # 취약: 내부 서버로의 임의 요청 가능
    return urllib.request.urlopen(target_url).read()


# ── CORS 와일드카드 (KISA-2-02) ───────────────────────────────
def setup_cors(app):
    from flask_cors import CORS
    # 취약: 모든 출처 허용
    CORS(app, origins="*")
    return app


# ── 안전한 코드 예시 (대조) ───────────────────────────────────
import secrets


def hash_password_safe(password: str) -> str:
    """올바른 예: bcrypt를 사용한 안전한 비밀번호 해싱"""
    import bcrypt
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def generate_token_safe() -> str:
    """올바른 예: secrets 모듈로 암호학적 난수 생성"""
    return secrets.token_hex(32)


def get_user_safe(username: str):
    """올바른 예: 파라미터화된 쿼리로 SQL 삽입 방지"""
    import sqlite3
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchall()
