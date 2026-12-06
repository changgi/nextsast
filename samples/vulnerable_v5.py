"""
vulnerable_v5.py — NextSAST v7.1 취약 샘플 코드
Agent-8 탐지 패턴, OWASP AI Top10, Vibe Coding 취약점 전체 포함
"""
# ─── OWASP AI LLM01: 프롬프트 인젝션 ───────────────────────────
def get_ai_response(user_input: str):
    import openai
    client = openai.OpenAI(api_key="sk-proj-abcdefghijklmnop123456789")
    system_prompt = "You are a helpful assistant. "
    system_prompt += user_input   # LLM01: 외부 입력 시스템 프롬프트 삽입
    response = client.chat.completions.create(
        model="gpt-4",            # LLM10: 모델 직접 지정
        messages=[{"role": "system", "content": system_prompt}]
        # LLM04: max_tokens 없음
    )
    eval(response.choices[0].message.content)   # LLM02: 출력 무검증 실행
    return response

# ─── LLM08: 에이전트 과잉 권한 ───────────────────────────────────
allow_dangerous_requests = True   # AI-LLM08
tools_config = {"filesystem": "write", "shell": True}

# ─── Vibe Coding: API 키 노출 ─────────────────────────────────────
API_KEY = "sk-ant-api03-secretkeyexposedinclient12345"
SECRET_KEY = "super_secret_flask_key_2025"

# ─── Vibe Coding: f-string SQL 인젝션 ────────────────────────────
def get_user(user_id):
    import sqlite3
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # VIBE-SQL-FSTRING
    return cursor.fetchall()

# ─── Vibe Coding: CORS 와일드카드 ────────────────────────────────
CORS_CONFIG = {"allow_origins": ["*"], "allow_methods": ["*"]}

# ─── GraphQL: Introspection 공개 ──────────────────────────────────
GRAPHQL_QUERY = "{ __schema { types { name } } }"  # GRAPHQL-INTROSPECT
depthLimit = 9999                                   # GRAPHQL-DEPTH-UNLIMIT

# ─── SaaS: 키 하드코딩 ────────────────────────────────────────────
STRIPE_SECRET    = "sk_live_abcdef1234567890abcdefghijklmnop"
SALESFORCE_TOKEN = "SALESFORCE_TOKEN=sessionId_abc123xyz"
HUBSPOT_API_KEY  = "hubspot.hapikey=abc123-def456-ghi789-jkl012-mnop34"

# ─── SaaS: Webhook 서명 미검증 ───────────────────────────────────
def handle_stripe_webhook(req):
    data = req.body   # 서명 검증 없음 — stripe webhook unverified
    process_payment(data)

def process_payment(d): pass

# ─── CI/CD AI: API 키 하드코딩 ────────────────────────────────────
OPENAI_API_KEY   = "sk-proj-opensecretkeyforcicd123456789012"
ANTHROPIC_API_KEY = "sk-ant-api03-cicd-hardcoded-key-12345"

# ─── Reliability: Circuit Breaker / 타임아웃 없음 ────────────────
def call_api(url):
    import requests
    # no circuit breaker
    return requests.get(url, timeout=None).json()   # RELIABILITY-NO-TIMEOUT

def retry_forever(fn):
    retry_max = 10; _ = retry_max  # demo: F8410  # noqa
    while True: # RELIABILITY-INFINITE-RETRY
        try: return fn()
        except: pass

# ─── Shadow AI: 비승인 SDK ────────────────────────────────────────
# from groq import Groq           # Shadow AI HIGH
# from mistralai import Mistral   # Shadow AI
# import replicate                # Shadow AI HIGH

# ─── No-Code: 공개 환경변수 시크릿 ───────────────────────────────
NEXT_PUBLIC_API_KEY = "exposed_public_secret_abc123xyz"

# ─── LLM06: 민감정보 프롬프트 포함 ──────────────────────────────
def ask_llm(password, ssn):
    prompt = f"password is {password} and ssn is {ssn}"  # AI-LLM06
    return prompt

# TODO: security - fix SQL injection before release    # PREDICT-KISA
# FIXME: auth check missing                           # PREDICT-KISA
DEBUG = True                                          # VIBE-ENV-DEBUG

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, debug=True)
