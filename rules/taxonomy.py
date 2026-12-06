"""
taxonomy.py ─ 다차원 컴플라이언스 분류 체계 (Taxonomy)

참조 기준:
  [KISA]    행정안전부/KISA 소프트웨어 개발보안 가이드 2022 (47개 보안약점)
  [OWASP]   OWASP Top 10 2025 (근본원인 Root-Cause 기반 재편)
  [CWE]     MITRE CWE Top 25 Most Dangerous Weaknesses (2025년판)
  [ISMS-P]  정보보호 및 개인정보보호 관리체계 통제 항목 2.9.4

OWASP 2025 주요 변경사항:
  A01 Broken Access Control                  (유지, 1위)
  A02 Cryptographic Failures                 (유지, 2위)
  A03 Software Supply Chain Failures         (신설 - 공급망 실패)
  A04 Injection                              (하락, 4위)
  A05 Security Misconfiguration              (상승, 5위 → 2위에서 재편)
  A06 Vulnerable and Outdated Components     (유지)
  A07 Identification & Authentication Failures (유지)
  A08 Server-Side Request Forgery (SSRF)     (상승)
  A09 Software and Data Integrity Failures   (유지)
  A10 Mishandling of Exceptional Conditions  (신설)
"""

# ──────────────────────────────────────────────────────────────────
# KISA 47개 보안약점 7대 분류 체계
# ──────────────────────────────────────────────────────────────────
KISA_CATEGORIES = {
    "CAT1": "입력데이터 검증 및 표현",
    "CAT2": "보안 기능",
    "CAT3": "시간 및 상태",
    "CAT4": "에러 처리",
    "CAT5": "코드 오류",
    "CAT6": "캡슐화",
    "CAT7": "API 오용",
}

KISA_47 = {
    # ─ 1. 입력데이터 검증 및 표현 (14개) ─
    "KISA-1-01": {"name": "SQL 삽입", "category": "CAT1", "cwe": "CWE-89"},
    "KISA-1-02": {"name": "코드 삽입", "category": "CAT1", "cwe": "CWE-94"},
    "KISA-1-03": {"name": "경로 조작 및 자원 삽입", "category": "CAT1", "cwe": "CWE-22"},
    "KISA-1-04": {"name": "크로스사이트 스크립트(XSS)", "category": "CAT1", "cwe": "CWE-79"},
    "KISA-1-05": {"name": "운영체제 명령어 삽입", "category": "CAT1", "cwe": "CWE-78"},
    "KISA-1-06": {"name": "위험한 형식 파일 업로드", "category": "CAT1", "cwe": "CWE-434"},
    "KISA-1-07": {"name": "신뢰되지 않는 URL 주소로 자동접속 연결", "category": "CAT1", "cwe": "CWE-601"},
    "KISA-1-08": {"name": "크로스사이트 요청 위조(CSRF)", "category": "CAT1", "cwe": "CWE-352"},
    "KISA-1-09": {"name": "HTTP 응답 분할", "category": "CAT1", "cwe": "CWE-113"},
    "KISA-1-10": {"name": "정수형 오버플로우", "category": "CAT1", "cwe": "CWE-190"},
    "KISA-1-11": {"name": "보안 기능 결정에 사용되는 부적절한 입력값", "category": "CAT1", "cwe": "CWE-807"},
    "KISA-1-12": {"name": "메모리 버퍼 오버플로우", "category": "CAT1", "cwe": "CWE-120"},
    "KISA-1-13": {"name": "포맷 스트링 삽입", "category": "CAT1", "cwe": "CWE-134"},
    "KISA-1-14": {"name": "LDAP 삽입", "category": "CAT1", "cwe": "CWE-90"},
    # ─ 2. 보안 기능 (17개) ─
    "KISA-2-01": {"name": "적절한 인증 없는 중요기능 허용", "category": "CAT2", "cwe": "CWE-306"},
    "KISA-2-02": {"name": "부적절한 인가", "category": "CAT2", "cwe": "CWE-285"},
    "KISA-2-03": {"name": "중요한 자원에 대한 잘못된 권한 설정", "category": "CAT2", "cwe": "CWE-732"},
    "KISA-2-04": {"name": "취약한 암호화 알고리즘 사용", "category": "CAT2", "cwe": "CWE-327"},
    "KISA-2-05": {"name": "중요 정보 평문 저장", "category": "CAT2", "cwe": "CWE-312"},
    "KISA-2-06": {"name": "중요 정보 평문 전송", "category": "CAT2", "cwe": "CWE-319"},
    "KISA-2-07": {"name": "하드코딩된 비밀번호", "category": "CAT2", "cwe": "CWE-259"},
    "KISA-2-08": {"name": "충분하지 않은 키 길이 사용", "category": "CAT2", "cwe": "CWE-326"},
    "KISA-2-09": {"name": "적절하지 않은 난수값 사용", "category": "CAT2", "cwe": "CWE-338"},
    "KISA-2-10": {"name": "하드코딩된 암호화 키", "category": "CAT2", "cwe": "CWE-321"},
    "KISA-2-11": {"name": "취약한 비밀번호 허용", "category": "CAT2", "cwe": "CWE-521"},
    "KISA-2-12": {"name": "사용자 하드코딩된 계정 관리", "category": "CAT2", "cwe": "CWE-798"},
    "KISA-2-13": {"name": "반복된 인증시도 제한 기능 부재", "category": "CAT2", "cwe": "CWE-307"},
    "KISA-2-14": {"name": "암호화되지 않은 중요정보", "category": "CAT2", "cwe": "CWE-311"},
    "KISA-2-15": {"name": "불충분한 세션 만료", "category": "CAT2", "cwe": "CWE-613"},
    "KISA-2-16": {"name": "잘못된 세션에 의한 데이터 정보 노출", "category": "CAT2", "cwe": "CWE-488"},
    "KISA-2-17": {"name": "부적절한 전자서명 확인", "category": "CAT2", "cwe": "CWE-347"},
    # ─ 3. 시간 및 상태 (2개) ─
    "KISA-3-01": {"name": "검사 시점과 사용 시점(TOCTOU)", "category": "CAT3", "cwe": "CWE-362"},
    "KISA-3-02": {"name": "종료되지 않는 반복문 또는 재귀 함수", "category": "CAT3", "cwe": "CWE-835"},
    # ─ 4. 에러 처리 (3개) ─
    "KISA-4-01": {"name": "오류 메시지를 통한 정보 노출", "category": "CAT4", "cwe": "CWE-209"},
    "KISA-4-02": {"name": "오류 상황 대응 부재", "category": "CAT4", "cwe": "CWE-390"},
    "KISA-4-03": {"name": "적절하지 않은 예외 처리", "category": "CAT4", "cwe": "CWE-755"},
    # ─ 5. 코드 오류 (7개) ─
    "KISA-5-01": {"name": "Null 포인터 역참조", "category": "CAT5", "cwe": "CWE-476"},
    "KISA-5-02": {"name": "부적절한 자원 해제", "category": "CAT5", "cwe": "CWE-772"},
    "KISA-5-03": {"name": "해제된 자원 사용", "category": "CAT5", "cwe": "CWE-416"},
    "KISA-5-04": {"name": "초기화되지 않은 변수 사용", "category": "CAT5", "cwe": "CWE-457"},
    "KISA-5-05": {"name": "신뢰할 수 없는 데이터의 역직렬화", "category": "CAT5", "cwe": "CWE-502"},
    "KISA-5-06": {"name": "잘못된 형변환", "category": "CAT5", "cwe": "CWE-704"},
    "KISA-5-07": {"name": "반복된 문자열 데이터 처리", "category": "CAT5", "cwe": "CWE-400"},
    # ─ 6. 캡슐화 (4개) ─
    "KISA-6-01": {"name": "제거되지 않은 디버그 코드", "category": "CAT6", "cwe": "CWE-489"},
    "KISA-6-02": {"name": "시스템 데이터 정보 노출", "category": "CAT6", "cwe": "CWE-497"},
    "KISA-6-03": {"name": "Public 메소드로부터 반환된 Private 배열", "category": "CAT6", "cwe": "CWE-495"},
    "KISA-6-04": {"name": "Private 배열에 Public 데이터 할당", "category": "CAT6", "cwe": "CWE-496"},
    # ─ 7. API 오용 (6개) ─
    "KISA-7-01": {"name": "DNS lookup에 의존한 보안 결정", "category": "CAT7", "cwe": "CWE-350"},
    "KISA-7-02": {"name": "취약한 API 사용", "category": "CAT7", "cwe": "CWE-676"},
    "KISA-7-03": {"name": "Null 매개변수 미검사", "category": "CAT7", "cwe": "CWE-252"},
    "KISA-7-04": {"name": "디렉터리 목록 정보 노출", "category": "CAT7", "cwe": "CWE-548"},
    "KISA-7-05": {"name": "위험한 함수 사용", "category": "CAT7", "cwe": "CWE-120"},
    "KISA-7-06": {"name": "부적절한 자원 소멸 시점 불일치", "category": "CAT7", "cwe": "CWE-404"},
}

# ──────────────────────────────────────────────────────────────────
# OWASP Top 10 2025 (근본원인 Root-Cause 기반 재편)
# ──────────────────────────────────────────────────────────────────
OWASP_2025 = {
    "A01:2025": {
        "name": "Broken Access Control",
        "desc": "접근 통제 실패 - 권한 없는 기능/데이터 접근",
        "risk": "CRITICAL",
    },
    "A02:2025": {
        "name": "Cryptographic Failures",
        "desc": "암호화 실패 - 데이터 노출 및 암호 시스템 취약",
        "risk": "HIGH",
    },
    "A03:2025": {
        "name": "Software Supply Chain Failures",
        "desc": "소프트웨어 공급망 실패 (신설) - 취약한 서드파티, IaC 설정 오류",
        "risk": "HIGH",
    },
    "A04:2025": {
        "name": "Injection",
        "desc": "인젝션 - SQL/OS/LDAP/XSS 등 코드 삽입",
        "risk": "CRITICAL",
    },
    "A05:2025": {
        "name": "Security Misconfiguration",
        "desc": "보안 설정 오류 (상승) - 기본 설정, 불필요한 기능 활성화",
        "risk": "HIGH",
    },
    "A06:2025": {
        "name": "Vulnerable and Outdated Components",
        "desc": "취약하고 오래된 구성요소 - 라이브러리/프레임워크 취약점",
        "risk": "MEDIUM",
    },
    "A07:2025": {
        "name": "Identification and Authentication Failures",
        "desc": "인증/식별 실패 - 세션, 자격증명, MFA 취약",
        "risk": "HIGH",
    },
    "A08:2025": {
        "name": "Server-Side Request Forgery (SSRF)",
        "desc": "서버사이드 요청 위조 (상승) - 내부 네트워크 접근",
        "risk": "HIGH",
    },
    "A09:2025": {
        "name": "Software and Data Integrity Failures",
        "desc": "소프트웨어/데이터 무결성 실패 - 역직렬화, CI/CD 무결성",
        "risk": "HIGH",
    },
    "A10:2025": {
        "name": "Mishandling of Exceptional Conditions",
        "desc": "예외 조건 처리 미흡 (신설) - Fail-open, 예외 무시",
        "risk": "MEDIUM",
    },
}

# ──────────────────────────────────────────────────────────────────
# CWE Top 25 2025 (CISA + MITRE 공동 발표)
# ──────────────────────────────────────────────────────────────────
CWE_TOP25_2025 = {
    "CWE-787": {"rank": 1,  "name": "Out-of-bounds Write",           "score": 63.72},
    "CWE-79":  {"rank": 2,  "name": "Cross-site Scripting (XSS)",    "score": 45.54},
    "CWE-89":  {"rank": 3,  "name": "SQL Injection",                 "score": 35.88},
    "CWE-416": {"rank": 4,  "name": "Use After Free",                "score": 17.94},
    "CWE-78":  {"rank": 5,  "name": "OS Command Injection",          "score": 17.45},
    "CWE-20":  {"rank": 6,  "name": "Improper Input Validation",     "score": 16.33},
    "CWE-125": {"rank": 7,  "name": "Out-of-bounds Read",            "score": 14.57},
    "CWE-22":  {"rank": 8,  "name": "Path Traversal",                "score": 13.97},
    "CWE-352": {"rank": 9,  "name": "Cross-Site Request Forgery",    "score": 12.21},
    "CWE-434": {"rank": 10, "name": "Unrestricted File Upload",      "score": 10.41},
    "CWE-862": {"rank": 11, "name": "Missing Authorization",         "score": 9.91},
    "CWE-476": {"rank": 12, "name": "NULL Pointer Dereference",      "score": 9.74},
    "CWE-287": {"rank": 13, "name": "Improper Authentication",       "score": 9.38},
    "CWE-190": {"rank": 14, "name": "Integer Overflow",              "score": 9.15},
    "CWE-502": {"rank": 15, "name": "Deserialization of Untrusted Data", "score": 7.56},
    "CWE-77":  {"rank": 16, "name": "Command Injection",             "score": 7.11},
    "CWE-119": {"rank": 17, "name": "Buffer Errors",                 "score": 6.44},
    "CWE-798": {"rank": 18, "name": "Use of Hard-coded Credentials", "score": 5.97},
    "CWE-918": {"rank": 19, "name": "Server-Side Request Forgery",   "score": 5.66},
    "CWE-306": {"rank": 20, "name": "Missing Auth for Critical Function", "score": 5.52},
    "CWE-362": {"rank": 21, "name": "Race Condition (TOCTOU)",       "score": 4.87},
    "CWE-269": {"rank": 22, "name": "Improper Privilege Management", "score": 4.70},
    "CWE-94":  {"rank": 23, "name": "Code Injection",                "score": 4.63},
    "CWE-863": {"rank": 24, "name": "Incorrect Authorization",       "score": 4.59},
    "CWE-276": {"rank": 25, "name": "Incorrect Default Permissions",  "score": 4.31},
    # On-the-Cusp (26~40위)
    "CWE-400": {"rank": 26, "name": "Uncontrolled Resource Consumption", "score": 4.20, "on_cusp": True},
    "CWE-327": {"rank": 27, "name": "Broken or Risky Crypto Algorithm",  "score": 4.11, "on_cusp": True},
    "CWE-532": {"rank": 28, "name": "Sensitive Info in Log Files",        "score": 3.99, "on_cusp": True},
    "CWE-338": {"rank": 29, "name": "Weak PRNG for Security",             "score": 3.88, "on_cusp": True},
    "CWE-347": {"rank": 30, "name": "Improper Verification of Signature", "score": 3.77, "on_cusp": True},
}

# ──────────────────────────────────────────────────────────────────
# ISMS-P 통제 항목 매핑
# ──────────────────────────────────────────────────────────────────
ISMS_P_CONTROLS = {
    "2.9.4": "소프트웨어 개발 보안 - 소스코드 보안약점 점검 및 제거",
    "2.9.1": "소프트웨어 개발 보안 - 개발 환경 접근통제",
    "2.9.2": "소프트웨어 개발 보안 - 개발·테스트·운영환경 분리",
    "2.9.3": "소프트웨어 개발 보안 - 시험 데이터 보안",
    "2.10.1": "시스템 및 서비스 보안관리 - 보안 요구사항 반영",
    "2.6.1": "접근통제 - 접근권한 관리",
    "2.7.1": "암호화 적용 - 암호 정책 수립",
    "2.12.1": "로그·모니터링 - 로그 정책 수립",
}
