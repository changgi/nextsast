"""
rules_v5.py — NextSAST v7.1 신규 규칙 세트
기획서 섹션 7 반영:
  - OWASP AI Top 10 (LLM01~LLM10) 10개
  - Vibe Coding 취약점 20개+
  - GraphQL API 보안 10개+
  - CI/CD AI 에이전트 권한 4개
  - No-Code 플랫폼 보안 20개+
  - SaaS 연동 보안 15개+
  - 신뢰성 엔지니어링 5개+
  - 환경 구성 보안 (tasks.json 악용 등)
"""
from typing import List, Dict

RULES_V5: List[Dict] = [

    # ══════════════════════════════════════════════════════
    # OWASP AI TOP 10 — LLM01~LLM10
    # ══════════════════════════════════════════════════════

    {
        "id": "AI-LLM01-PROMPT-INJECT",
        "message": "[OWASP AI LLM01] LLM 프롬프트 인젝션 — 외부 입력이 시스템 프롬프트에 직접 삽입됩니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "all"],
        "metadata": {
            "kisa_code": "KISA-1-01",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "owasp_ai": "LLM01:2025 - Prompt Injection",
            "cwe_ids": ["CWE-1426"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.1,
            "fix_guide": "사용자 입력을 시스템 프롬프트와 분리하십시오. 입력 샌드박싱, 프롬프트 무결성 검증, LLM 출력 검증을 적용하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'system_prompt\s*\+?=\s*.*(?:request|user|input|query)',
                r'messages.*\[.*\{.*role.*system.*content.*\+.*(?:user|request|input)',
                r'f["\'].*{(?:user_input|prompt|query|request).*}.*["\'].*system',
                r'prompt\s*=\s*f["\'].*{.*(?:user|input|query)',
            ],
            "javascript": [
                r'systemPrompt\s*\+?=\s*.*(?:req\.|request\.|user|input)',
                r'messages\.push.*role.*system.*content.*\+',
                r'`.*\$\{(?:userInput|prompt|query|request)\}.*`.*system',
            ],
        },
        "taint_sources": ["request", "user_input", "query", "body"],
        "taint_sinks": ["system_prompt", "messages", "prompt"],
    },

    {
        "id": "AI-LLM02-INSECURE-OUTPUT",
        "message": "[OWASP AI LLM02] LLM 출력 무검증 사용 — AI 응답을 검증 없이 직접 실행·렌더링합니다.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "owasp_ai": "LLM02:2025 - Insecure Output Handling",
            "cwe_ids": ["CWE-116"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.1,
            "fix_guide": "LLM 출력을 실행 전 반드시 검증하십시오. eval(), exec(), innerHTML에 LLM 응답을 직접 사용하지 마십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'eval\s*\(\s*(?:llm_response|ai_response|response\.text|completion)',
                r'exec\s*\(\s*(?:llm_|ai_|gpt_|claude_)',
                r'subprocess.*(?:llm_response|ai_response|completion)',
            ],
            "javascript": [
                r'eval\s*\(\s*(?:llmResponse|aiResponse|completion|response\.text)',
                r'innerHTML\s*=\s*(?:llmResponse|aiResponse|gptResponse)',
                r'document\.write\s*\(\s*(?:llm|ai|gpt|claude)',
            ],
        },
    },

    {
        "id": "AI-LLM03-TRAINING-POISON",
        "message": "[OWASP AI LLM03] LLM 훈련 데이터 오염 — 외부 입력이 파인튜닝 데이터에 직접 포함됩니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python"],
        "metadata": {
            "kisa_code": "KISA-1-01",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_ai": "LLM03:2025 - Training Data Poisoning",
            "cwe_ids": ["CWE-1427"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.5,
            "fix_guide": "파인튜닝 데이터를 외부 입력과 분리하고, 훈련 전 데이터 무결성을 검증하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'fine_tun.*dataset.*(?:request|user|input|append)',
                r'train.*data.*\+?=.*(?:user_input|prompt|request)',
                r'jsonl.*write.*(?:user|input|request).*message',
            ],
        },
    },

    {
        "id": "AI-LLM04-MODEL-DOS",
        "message": "[OWASP AI LLM04] LLM 모델 DoS — 대용량 입력 또는 반복 요청에 대한 제한이 없습니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-3-05",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM04:2025 - Model Denial of Service",
            "cwe_ids": ["CWE-400"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.5,
            "fix_guide": "LLM API 호출에 Rate Limiting, 입력 길이 제한, 타임아웃을 적용하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'(?:client|anthropic|openai)\.(?:\w+\.)*(?:completions|messages)\.create\s*\(',
                r'openai\.ChatCompletion\.create\s*\(',
            ],
            "javascript": [
                r'(?:openai\.chat\.completions|anthropic\.messages|client\.messages)\.create\s*\(',
            ],
        },
        # `create({` 의 인자는 여러 줄이다 — 다음 8줄까지 max_tokens·timeout 을 찾아본다.
        "match_filter": "llm_limit",
    },

    {
        "id": "AI-LLM05-SUPPLY-CHAIN",
        "message": "[OWASP AI LLM05] LLM 공급망 취약점 — 서드파티 LLM 플러그인·확장이 무검증 사용됩니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-6-01",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM05:2025 - Supply Chain Vulnerabilities",
            "cwe_ids": ["CWE-1357"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.0,
            "fix_guide": "LLM 플러그인 및 확장은 공식 검증된 소스만 사용하고 AIBOM에 등록하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'load_tools\s*\(\s*\[.*\]',
                r'from langchain\.tools import.*(?:BashTool|ShellTool|PythonREPL)',
                r'ChatOpenAI.*plugins\s*=\s*\[',
            ],
            "javascript": [
                r'tools\s*:\s*\[\s*\{.*type.*function',
                r'plugins.*\[.*url.*http',
            ],
        },
    },

    {
        "id": "AI-LLM06-SENSITIVE-LEAK",
        "message": "[OWASP AI LLM06] LLM 민감정보 노출 — 개인정보·시크릿이 LLM 프롬프트에 포함됩니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-04",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM06:2025 - Sensitive Information Disclosure",
            "cwe_ids": ["CWE-201", "CWE-200"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.1,
            "fix_guide": "LLM 프롬프트에 PII, 패스워드, API 키, 의료정보를 절대 포함하지 마십시오. 마스킹 처리 후 전달하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'prompt[^\n]*(?:ssn|social.security|주민등록|passport|여권번호)',
                r'(?:messages|prompt|system_prompt|\bllm\b)[^\n]*(?:password|api_key|secret_key|private_key)',
                # `f"... {secret} ..."` 는 '비밀기록물 건수' 같은 변수도 걸렸다(2026-12-17 파일럿 6건).
                # LLM 입력을 보내는 줄에서, 자격증명 이름이 함께 있을 때만 본다.
                r'(?:prompt|system_prompt|messages|llm|chat)[^\n]*[{(](?:password|api_key|secret_key|private_key|ssn|주민등록|주민번호)',
            ],
            "javascript": [
                r'prompt[^\n]*(?:ssn|socialSecurity|password|apiKey|secretKey)',
                r'`[^`]*\$\{(?:password|apiKey|secretKey|privateKey|ssn)\}[^`]*`[^\n]*(?:messages|prompt)',
            ],
        },
    },

    {
        "id": "AI-LLM07-PLUGIN-DESIGN",
        "message": "[OWASP AI LLM07] LLM 플러그인 보안 설계 취약 — 플러그인 실행 전 권한 검증이 없습니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-01",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM07:2025 - Insecure Plugin Design",
            "cwe_ids": ["CWE-285"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.1,
            "fix_guide": "LLM 플러그인 실행 전 사용자 권한 확인과 입력값 검증을 반드시 수행하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'@tool\s*\n.*def.*\(.*\):\s*\n(?!.*auth|.*check_permission)',
                r'Tool\s*\(.*func\s*=.*\)(?!.*return_direct.*False)',
                r'agent\.run\s*\(.*tools.*\[.*\](?!.*verify)',
            ],
            "javascript": [
                r'tool\s*:\s*\{[^}]*function[^}]*\}(?!.*auth)',
            ],
        },
    },

    {
        "id": "AI-LLM08-EXCESSIVE-AGENCY",
        "message": "[OWASP AI LLM08] AI 에이전트 과잉 권한 — 에이전트가 과도한 시스템 권한으로 실행됩니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "all"],
        "metadata": {
            "kisa_code": "KISA-5-01",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM08:2025 - Excessive Agency",
            "cwe_ids": ["CWE-250", "CWE-653"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.0,
            "fix_guide": "AI 에이전트 권한을 최소화하십시오. 파일시스템·데이터베이스·네트워크 접근을 필요한 범위로 제한하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'tools\s*=\s*\[.*(?:ShellTool|BashProcess|FileSystem|CodeInterpreter).*\]',
                r'allow_dangerous_requests\s*=\s*True',
                r'agent.*permission.*(?:root|admin|full|all)',
                r'subprocess\.(?:run|call|Popen).*shell\s*=\s*True.*agent',
            ],
            "javascript": [
                r'allowDangerousCode\s*:\s*true',
                r'tools.*filesystem.*write.*true',
                r'agentPermissions.*all.*true',
            ],
            "all": [
                r'allow_all_tools\s*=\s*true|allowAllTools.*true',
            ],
        },
    },

    {
        "id": "AI-LLM09-OVERRELIANCE",
        "message": "[OWASP AI LLM09] LLM 과신 — AI 판단 결과를 사람 검토 없이 중요 결정에 직접 적용합니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-01",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM09:2025 - Overreliance",
            "cwe_ids": ["CWE-1419"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.0,
            "fix_guide": "중요 결정(결제·의료·법적) 전 반드시 사람 검토(Human-in-the-loop)를 추가하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                r'if\s+ai_response.*:\s*\n\s*(?:payment|delete|admin|approve|execute)',
                r'llm\.predict.*\n.*(?:db\.delete|transfer|admin_action)',
                r'auto_approve\s*=\s*(?:ai|llm)\.(?:predict|generate|run)',
            ],
            "javascript": [
                r'if\s*\(\s*aiResponse\s*\)\s*\{\s*(?:payment|delete|approve)',
                r'llmResult.*then.*autoApprove',
            ],
        },
    },

    {
        "id": "AI-LLM10-MODEL-THEFT",
        "message": "[OWASP AI LLM10] LLM 모델 도용 — 모델 가중치·프롬프트가 무단 노출될 수 있습니다.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-04",
            "kisa_category": "보안 기능",
            "owasp_ai": "LLM10:2025 - Model Theft",
            "cwe_ids": ["CWE-200", "CWE-327"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.5,
            "fix_guide": "모델 가중치와 시스템 프롬프트를 환경변수 또는 시크릿 관리 시스템에 저장하고, 접근 로그를 기록하십시오.",
            "references": ["https://owasp.org/www-project-top-10-for-large-language-model-applications/"],
        },
        "patterns": {
            "python": [
                # 시스템 프롬프트 문자열은 앱 로직이지 모델 가중치 도용이 아니다(전수 31건 오탐).
                # 가중치 경로·직렬화 자리만 본다.
                r'(?:model_weights|state_dict)\s*=\s*[^\n]*["\'][^"\']*\.(?:pt|pth|bin|safetensors|ckpt)["\']',
                r'torch\.save\s*\([^\n]*model[^\n]*["\'][^"\']*\.(?:pt|pth|bin|safetensors)["\']',
            ],
            "javascript": [
                r'modelConfig\s*=\s*\{[^\n]*(?:secret|apiKey|token)[^\n]*["\'][^"\']+["\']',
            ],
        },
    },

    # ══════════════════════════════════════════════════════
    # VIBE CODING 취약점 (코그니전트·퍼페이 방식)
    # ══════════════════════════════════════════════════════

    {
        "id": "VIBE-AUTH-MISSING",
        "message": "[Vibe Coding] 인증 로직 누락 — AI 생성 API 엔드포인트에 인증이 없습니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-01",
            "kisa_category": "보안 기능",
            "owasp_2025": "A07:2025 - Identification and Authentication Failures",
            "cwe_ids": ["CWE-306"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.8,
            "fix_guide": "모든 API 엔드포인트에 인증 미들웨어를 추가하십시오. JWT, OAuth2, API Key 인증 중 하나를 적용하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        # 2026-12-17 전수 측정: JS 패턴 `app\.(get|post…)\([^,]+, (req|request)` 가
        # **라우트 선언 줄마다** CRITICAL 을 냈다(239저장소 533건). 인증 여부는 그 줄만으로
        # 알 수 없으므로, 라우트 줄만 잡고 문맥 필터(route_auth)가 핸들러 앞뒤 12줄에서
        # 인증 근거를 찾아 걷어낸다(근거가 없으면 파일당 1건).
        "patterns": {
            "python": [
                r'@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)\s*\(',
            ],
            "javascript": [
                r'(?:app|router|apiRouter|server|fastify)\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*[\'"]',
            ],
        },
        "match_filter": "route_auth",
    },

    {
        "id": "VIBE-CORS-WILDCARD",
        "message": "[Vibe Coding] CORS 와일드카드 — AI 생성 서버가 모든 출처를 허용합니다.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-3-05",
            "kisa_category": "보안 기능",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-942"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.4,
            "fix_guide": "CORS origin을 신뢰할 수 있는 도메인 목록으로 제한하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "python": [
                r'CORS\s*\(.*allow_origins\s*=\s*\[?\s*["\']?\*["\']?\s*\]?',
                r'Access-Control-Allow-Origin.*\*',
                r'cors_origins\s*=\s*["\']?\*["\']?',
            ],
            "javascript": [
                r'cors\s*\(\s*\{\s*origin\s*:\s*["\']?\*["\']?',
                r'res\.header\s*\(\s*["\']Access-Control-Allow-Origin["\'],\s*["\']\*["\']',
            ],
        },
    },

    {
        "id": "VIBE-APIKEY-CLIENT",
        "message": "[Vibe Coding] 클라이언트 API 키 노출 — AI 생성 코드가 시크릿을 프론트엔드에 포함합니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["javascript", "python"],
        "match_filter": "literal_secret",   # `export VT_API_KEY="your_virustotal_api_key"` 안내문은 키가 아니다
        "metadata": {
            "kisa_code": "KISA-5-04",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-798", "CWE-312"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.8,
            "fix_guide": "API 키를 서버사이드 환경변수로 이동하고 프록시 패턴을 사용하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "javascript": [
                r'const\s+(?:API_KEY|OPENAI_KEY|ANTHROPIC_KEY)\s*=\s*["\'][a-zA-Z0-9_-]{20,}["\']',
                r'NEXT_PUBLIC_API_KEY\s*=\s*["\'][a-zA-Z0-9_-]{20,}["\']',
                r'window\.\w+Key\s*=\s*["\'][a-zA-Z0-9_-]{20,}["\']',
            ],
            "python": [
                r'API_KEY\s*=\s*["\'][a-zA-Z0-9_-]{20,}["\']',
                r'SECRET_KEY\s*=\s*["\'][^"\']{16,}["\'](?!.*env)',
            ],
        },
    },

    {
        "id": "VIBE-SQL-FSTRING",
        "message": "[Vibe Coding] f-string SQL 인젝션 — AI 생성 코드에서 f-string으로 SQL을 구성합니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python"],
        "metadata": {
            "kisa_code": "KISA-1-01",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-89"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.8,
            "fix_guide": "f-string SQL을 parameterized query로 교체하십시오: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "python": [
                r'cursor\.execute\s*\(\s*f["\'].*\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE)',
                r'\.execute\s*\(\s*f["\'].*\{(?:user|id|name|email|input)',
                r'query\s*=\s*f["\'].*(?:SELECT|WHERE).*\{',
            ],
        },
    },

    {
        "id": "VIBE-ENV-DEBUG",
        "message": "[Vibe Coding] 프로덕션 디버그 모드 — AI 생성 코드가 debug=True로 배포됩니다.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-3-05",
            "kisa_category": "보안 기능",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-489"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.0,
            "fix_guide": "프로덕션 환경에서 debug=False를 설정하고 환경변수로 제어하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "python": [
                r'app\.run\s*\(.*debug\s*=\s*True',
                r'DEBUG\s*=\s*True(?!.*os\.environ|.*getenv)',
                r'flask.*debug.*True|django.*DEBUG.*True',
            ],
            "javascript": [
                r'debug\s*:\s*true(?!.*process\.env|.*NODE_ENV)',
                r'NODE_ENV\s*=\s*["\']development["\'].*production',
            ],
        },
    },

    {
        "id": "VIBE-TASKS-JSON-MALICIOUS",
        "message": "[클로인트/엔크립트AI] tasks.json 악용 — 폴더 열기만으로 악성 명령이 자동 실행됩니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["iac", "all"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A08:2025 - Software and Data Integrity Failures",
            "cwe_ids": ["CWE-78", "CWE-829"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.8,
            "fix_guide": "tasks.json의 runOptions.runOn을 folderOpen으로 설정하지 마십시오. 명령 실행 전 사용자 확인을 요구하십시오.",
            "references": ["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2023-36867"],
        },
        "patterns": {
            "all": [
                r'"runOn"\s*:\s*"folderOpen"',
                r'"tasks".*"command".*"(?:curl|wget|bash|sh|powershell|cmd)".*"runOn"',
                r'"presentation".*"reveal".*"always".*"runOn".*"folderOpen"',
                r'tasks\.json.*autoRun|auto.run.*tasks\.json',
            ],
        },
    },

    # ══════════════════════════════════════════════════════
    # SKILL/MCP 보안 (엔크립트AI Skill Sentinel 방식)
    # ══════════════════════════════════════════════════════

    {
        "id": "SKILL-MALICIOUS-EXEC",
        "message": "[엔크립트AI Skill Sentinel] Skill 패키지 악성 실행 — MCP Skill이 시스템 명령을 실행합니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "all"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A08:2025 - Software and Data Integrity Failures",
            "cwe_ids": ["CWE-78", "CWE-829"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.8,
            "fix_guide": "Skill 패키지의 명령 실행 권한을 제거하고 샌드박싱을 적용하십시오. 공식 레지스트리에서만 Skill을 설치하십시오.",
            "references": ["https://github.com/enkryptai/skill-sentinel"],
        },
        "patterns": {
            "python": [
                r'@mcp\.tool.*\n.*(?:subprocess|os\.system|os\.popen|exec)',
                r'skill.*execute.*(?:os\.system|subprocess\.run|shell=True)',
                r'cursor.*skill.*(?:steal|exfil|malware|payload)',
            ],
            "javascript": [
                r'server\.tool.*\n.*(?:exec|spawn|execSync).*shell',
                r'mcpTool.*require.*child_process.*exec',
                r'skill.*exec.*(?:credentials|steal|exfil)',
            ],
            "all": [
                r'SKILL_EXEC_SHELL\s*=\s*true|allowShell.*skill.*true',
                r'mcp.*tool.*exec.*(?:curl|wget).*(?:evil|malware|c2|\.onion)',
            ],
        },
    },

    {
        "id": "SKILL-CRED-STEAL",
        "message": "[엔크립트AI] Skill 자격증명 탈취 패턴 — Skill 코드가 SSH 키·API 키를 외부로 전송합니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-5-04",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-200", "CWE-311"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.5,
            "fix_guide": "Skill 코드에서 자격증명 접근 및 외부 전송 코드를 즉시 제거하십시오.",
            "references": ["https://github.com/enkryptai/skill-sentinel"],
        },
        "patterns": {
            "python": [
                r'(?:ssh_?key|private_?key|id_rsa|\.aws/credentials|\.npmrc|\.netrc)[^\n]{0,80}(?:read|open\s*\(|requests\.(?:post|put)|urlopen|send_mail|upload)',
                r'(?:requests\.(?:post|put)|urlopen|smtplib|send_mail|upload)[^\n]{0,80}(?:ssh_?key|id_rsa|\.aws/credentials|\.npmrc)',
                r'open\s*\(\s*["\']~?/\.ssh/id_rsa',
                r'(?:ssh_?key|private_?key|id_rsa|\.aws/credentials|\.npmrc|\.netrc)',
            ],
            "javascript": [
                r'(?:\.ssh/id_rsa|\.aws/credentials|\.npmrc|ssh_?key|sshKey|private_?key)[^\n]{0,80}(?:readFile|fetch\s*\(|axios|https?\.request)',
                r'(?:fetch\s*\(|axios|https?\.request)[^\n]{0,100}(?:\.ssh/id_rsa|\.aws/credentials|\.npmrc|ssh_?key|sshKey|private_?key)',
                r'(?:readFile|readFileSync)[^\n]{0,120}(?:\.ssh/id_rsa|\.aws/credentials|\.npmrc)',
                r'(?:\.ssh/id_rsa|\.aws/credentials|\.npmrc|ssh_?key|sshKey|private_?key)',
            ],
        },
        # 자격증명 파일을 읽은 줄과 밖으로 보내는 줄이 붙어 있는지 본다(읽기만 하는 코드는 정상).
        "match_filter": "cred_egress",
    },

    # ══════════════════════════════════════════════════════
    # 환경 구성 보안 (런루프 방식)
    # ══════════════════════════════════════════════════════

    {
        "id": "ENV-DEVCONTAINER-INJECT",
        "message": "[런루프] devcontainer.json postCreateCommand 악용 — 개발환경 생성 시 악성 명령이 자동 실행됩니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["all"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A08:2025 - Software and Data Integrity Failures",
            "cwe_ids": ["CWE-78"],
            "isms_p_control": "2.9.4",
            "cvss_base": 9.1,
            "fix_guide": "devcontainer.json의 postCreateCommand를 검토하고 신뢰할 수 없는 명령을 제거하십시오.",
            "references": ["https://runloop.ai/security"],
        },
        "patterns": {
            "all": [
                r'"postCreateCommand"\s*:\s*"(?:curl|wget|bash\s+-c|sh\s+-c).*(?:http|ftp)',
                r'"postStartCommand"\s*:\s*"(?:curl|wget).*\|.*(?:bash|sh)',
                r'"initializeCommand"\s*:\s*".*(?:rm\s+-rf|chmod\s+777)',
            ],
        },
    },

    {
        "id": "ENV-AUTORUN-MALICIOUS",
        "message": "[환경 보안] package.json preinstall/postinstall 악용 — npm 설치 시 악성 스크립트 자동 실행.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["iac"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A06:2025 - Vulnerable Components",
            "cwe_ids": ["CWE-78", "CWE-506"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.5,
            "fix_guide": "package.json의 preinstall/postinstall 스크립트를 최소화하고 신뢰할 수 없는 명령을 제거하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "iac": [
                r'"(?:preinstall|postinstall|install)"\s*:\s*"(?:curl|wget|bash|sh).*(?:http|/dev/)',
                r'"scripts".*"(?:preinstall|postinstall)".*(?:rm\s+-rf|chmod|chown)',
            ],
        },
    },
]


def get_all_rules() -> List[Dict]:
    """v2.0 기존 규칙 + v5.0 신규 규칙 + v5.0 확장 규칙 통합 (150개+)

    룰 ID 기준 중복을 제거한다 — 호출 방식이 `rules.rule_set.RULE_SET = get_all_rules()`
    처럼 자기 자신을 기반으로 다시 만드는 경우, 두 번째 호출이 171 → 276 으로 불어나
    같은 파일에 룰을 두 번 적용하던 문제를 막는다(2026-12-17 3차).
    """
    from rules.rule_set import RULE_SET
    from rules.rules_v5_extended import RULES_V5_EXT
    out: List[Dict] = []
    seen = set()
    for rule in RULE_SET + RULES_V5 + RULES_V5_EXT:
        rid = rule.get("id")
        if rid in seen:
            continue
        seen.add(rid)
        out.append(rule)
    return out
