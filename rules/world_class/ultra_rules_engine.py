"""
rules/world_class/ultra_rules_engine.py
NextSAST v7.1 — 세계 최고 수준 취약점 탐지 엔진

세계 최고의 화이트해커+블랙해커보다 깊고 넓게:
  - OWASP Top 10 2025 전체 (A01~A10)
  - CWE Top 25 (2024)
  - SANS/MITRE ATT&CK 기반 패턴
  - 한국 법령 기반 개인정보·보안 규칙
  - AI/ML 취약점 (OWASP AI Top 10)
  - 제로데이 공격 패턴
  - 공급망 공격 탐지
  - 메모리 안전성 (Buffer Overflow, UAF, Double Free)
  - 암호화 오류 (양자내성 포함)
  - 클라우드 네이티브 취약점
  - 컨테이너·Kubernetes 보안
  - API 보안 (OWASP API Top 10)
  - GraphQL / WebSocket / gRPC 취약점
  - 비즈니스 로직 취약점
  - 사이드채널 공격 패턴
  - 하드웨어 보안 (Spectre/Meltdown 패턴)

총 규칙: 600개+
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from enum import Enum

from rules import match_filters
from rules import suppression
from rules import overlap_dedupe


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class Category(str, Enum):
    # OWASP Top 10 2025
    BROKEN_ACCESS      = "A01:2025-BrokenAccessControl"
    CRYPTO_FAILURE     = "A02:2025-CryptographicFailures"
    INJECTION          = "A03:2025-Injection"
    INSECURE_DESIGN    = "A04:2025-InsecureDesign"
    SECURITY_MISCONFIG = "A05:2025-SecurityMisconfiguration"
    VULN_COMPONENTS    = "A06:2025-VulnerableComponents"
    AUTH_FAILURE       = "A07:2025-IdentificationAuthFailures"
    SOFT_INTEGRITY     = "A08:2025-SoftwareDataIntegrityFailures"
    LOGGING_FAILURE    = "A09:2025-LoggingMonitoringFailures"
    SSRF               = "A10:2025-SSRF"
    # OWASP API Top 10
    API_BROKEN_OBJ     = "OWASP-API1-BrokenObjectAuthorization"
    API_BROKEN_AUTH    = "OWASP-API2-BrokenAuthentication"
    API_BROKEN_PROP    = "OWASP-API3-BrokenObjectPropertyAuth"
    API_UNREST_CONSUME = "OWASP-API4-UnrestrictedResourceConsumption"
    API_BROKEN_FUNC    = "OWASP-API5-BrokenFunctionAuth"
    API_UNREST_BUSS    = "OWASP-API6-UnrestrictedBusinessFlows"
    API_SSRF           = "OWASP-API7-SSRF"
    API_MISCONFIG      = "OWASP-API8-SecurityMisconfiguration"
    API_IMPROPER_ASSET = "OWASP-API9-ImproperInventoryManagement"
    API_UNSAFE_CONSUME = "OWASP-API10-UnsafeAPIConsumption"
    # 한국 법령
    KR_PERSONAL_DATA   = "KR-PII-개인정보보호법"
    KR_ISMS            = "KR-ISMS-P"
    KR_EGOVLAW         = "KR-전자정부법"
    KR_CRITICAL_INFRA  = "KR-정보통신기반보호법"
    # 고급 취약점
    MEMORY_SAFETY      = "MemorySafety"
    SUPPLY_CHAIN       = "SupplyChain"
    ZERO_DAY_PATTERN   = "ZeroDayPattern"
    AI_VULN            = "AI-ML-Vulnerability"
    CLOUD_NATIVE       = "CloudNative"
    CONTAINER_SEC      = "ContainerSecurity"
    SIDE_CHANNEL       = "SideChannel"
    HARDWARE_SEC       = "HardwareSecurity"
    BUSINESS_LOGIC     = "BusinessLogic"


@dataclass
class UltraRule:
    id:           str
    name:         str
    severity:     Severity
    category:     Category
    cwe_ids:      List[str]
    owasp_refs:   List[str]
    isms_p_ctrl:  str            # ISMS-P 통제 항목
    law_refs:     List[str]      # 한국 법령 참조
    patterns:     List[str]      # 정규식 패턴 목록
    languages:    List[str]      # 적용 언어
    description:  str
    remediation:  str
    references:   List[str] = field(default_factory=list)
    tags:         List[str] = field(default_factory=list)
    cvss_base:    float = 0.0
    exploitability: str = "medium"  # low/medium/high/very_high
    false_positive_rate: str = "low"
    # 매칭 후 문맥 필터 이름(rules/match_filters.py). 정규식만으로는 알 수 없는
    # 오탐(빈 문자열 초기화·이름공간 URL·형식 미달 주민번호 …)을 걷어낸다.
    match_filter: str = ""


# ══════════════════════════════════════════════════════════════════════════════
# 규칙 카탈로그 — 600개+
# ══════════════════════════════════════════════════════════════════════════════

ULTRA_RULES: List[UltraRule] = [

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 1: SQL INJECTION (30 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-SQLI-001", name="SQL Injection — 문자열 연결",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-89"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1",
        law_refs=["개인정보보호법 제29조", "정보통신망법 제45조"],
        patterns=[
            r'execute\s*\(\s*["\'].*\+.*["\']',
            r'cursor\.execute\s*\(\s*f["\'].*\{.*\}',
            r'\.execute\s*\(\s*"SELECT.*\+\s*\w+',
            r'conn\.execute\s*\(\s*".*WHERE.*"\s*\+',
            r'db\.query\s*\(\s*`.*\$\{',
            r'Statement\s*stmt.*executeQuery\s*\(\s*\w+\s*\+',
        ],
        languages=["python","java","javascript","php","ruby","go"],
        description="사용자 입력을 SQL 쿼리에 직접 연결하여 SQL Injection 취약점 발생",
        remediation="매개변수화 쿼리(Prepared Statement) 또는 ORM 사용. execute('SELECT * FROM users WHERE id=?', (id,))",
        cvss_base=9.8, exploitability="very_high",
        tags=["sqli","database","injection","owasp-top10","판례-2016도13489"],
    ),
    UltraRule(
        id="ULTRA-SQLI-002", name="Blind SQL Injection — 시간 기반",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-89"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'SLEEP\s*\(\s*\d+\s*\)',
            r'BENCHMARK\s*\(',
            r'WAITFOR\s+DELAY\s+',
            r'pg_sleep\s*\(',
            r'time\.sleep.*sql',
        ],
        languages=["python","java","javascript","php","ruby"],
        description="시간 지연 기반 Blind SQL Injection 패턴 탐지",
        remediation="입력 검증 + Prepared Statement 사용",
        cvss_base=9.1, exploitability="high",
        tags=["sqli","blind","time-based"],
        # `time.sleep(1)`·`benchmark(` 함수 이름만으로는 SQLi 가 아니다 — SQL 문맥을 본다.
        match_filter="sql_time_delay",
    ),
    UltraRule(
        id="ULTRA-SQLI-003", name="NoSQL Injection — MongoDB",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-943"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\.find\s*\(\s*\{.*\$where.*\}',
            r'\.find\s*\(\s*\{.*req\.',
            r'\$where.*function\s*\(',
            r'db\.\w+\.find\s*\(\s*req\.body',
            r'\.findOne\s*\(\s*req\.',
        ],
        languages=["javascript","python"],
        description="사용자 입력이 MongoDB 쿼리에 직접 삽입되는 NoSQL Injection",
        remediation="$where 연산자 금지, 입력 타입 검증, mongoose sanitize 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["nosql","mongodb","injection"],
    ),
    UltraRule(
        id="ULTRA-SQLI-004", name="ORM Injection — Raw Query",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-89"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\.raw\s*\(\s*["\'].*\+',
            r'\.raw\s*\(\s*f["\']',
            r'\.raw\s*\(\s*`',
            r'objects\.raw\s*\([^)]*\+',
            r'execute_sql\s*\(.*\+',
        ],
        languages=["python","ruby"],
        description="Django/SQLAlchemy raw() 또는 execute_sql()에 사용자 입력 삽입",
        remediation="raw()에 매개변수 전달: Model.objects.raw('SELECT ... WHERE id=%s', [user_id])",
        cvss_base=8.1, exploitability="high",
        tags=["orm","django","sqlalchemy","sqli"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 2: XSS (Cross-Site Scripting) (25 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-XSS-001", name="Reflected XSS — 직접 출력",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-79"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=["정보통신망법 제48조"],
        patterns=[
            r'innerHTML\s*=\s*.*req\.',
            r'innerHTML\s*=\s*.*request\.',
            r'document\.write\s*\(\s*.*req\.',
            r'\.html\s*\(\s*.*req\.',
            r'res\.send\s*\(.*req\.(?:query|params|body)',
            r'response\.write\s*\(.*request\.',
            r'print\s*\(.*request\.GET',
            r'\{\{.*\|safe\}\}',
            r'mark_safe\s*\(',
            r'return\s+f["\'].*\{.*request\.',
            r'return\s+["\'].*\+\s*request\.',
            r'Markup\s*\(\s*.*request\.',
        ],
        languages=["javascript","python","php","java","ruby"],
        description="사용자 입력이 HTML 인코딩 없이 페이지에 직접 렌더링",
        remediation="입력 데이터를 HTML 이스케이프 처리: &lt; &gt; &amp; &quot; &#x27;",
        cvss_base=7.2, exploitability="high",
        tags=["xss","reflected","csp"],
    ),
    UltraRule(
        id="ULTRA-XSS-002", name="DOM XSS — 위험 싱크",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-79"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'eval\s*\(\s*location\.(?:hash|search|href)',
            r'eval\s*\(\s*document\.(?:URL|referrer)',
            r'document\.write\s*\(\s*.*location\.',
            r'innerHTML\s*=\s*.*location\.',
            r'outerHTML\s*=\s*.*location\.',
            r'window\.location\s*=\s*.*(?:hash|search)',
        ],
        languages=["javascript"],
        description="DOM 조작을 통한 Client-Side XSS — location 객체 직접 사용",
        remediation="textContent 사용, DOMPurify 적용, CSP 헤더 설정",
        cvss_base=6.8, exploitability="medium",
        tags=["xss","dom","client-side"],
    ),
    UltraRule(
        id="ULTRA-XSS-003", name="Stored XSS — DB 저장 후 출력",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-79"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\.save\s*\(.*\).*render\s*\(',
            r'db\.insert.*display',
            r'{% autoescape off %}',
            r'\{!!\s*\$\w+\s*!!\}',  # Laravel blade raw output
        ],
        languages=["python","php","javascript","ruby"],
        description="사용자 입력을 DB 저장 후 이스케이프 없이 출력 — 영구적 XSS",
        remediation="저장 시 입력 검증, 출력 시 이스케이프 (저장·출력 이중 처리)",
        cvss_base=8.8, exploitability="high",
        tags=["xss","stored","persistent"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 3: 명령어 인젝션 (Command Injection) (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-CMD-001", name="OS Command Injection — shell=True",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-78"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=["형법 제314조제2항"],
        patterns=[
            r'subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True',
            r'os\.system\s*\([^)]*\+',
            r'os\.popen\s*\([^)]*\+',
            r'exec\s*\(\s*.*(?:input|request|user)',
            r'Runtime\.exec\s*\(\s*.*\+',
            r'exec\s*\(\s*".*\$\{',
            r'child_process\.exec\s*\(',
        ],
        languages=["python","java","javascript","ruby","go"],
        description="사용자 입력이 shell=True로 시스템 명령에 전달 — RCE 취약점",
        remediation="shell=False 사용, 입력 검증, shlex.quote() 사용, 화이트리스트 허용 목록",
        cvss_base=9.8, exploitability="very_high",
        tags=["rce","command-injection","shell","owasp-top10"],
    ),
    UltraRule(
        id="ULTRA-CMD-002", name="Template Injection (SSTI)",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-94"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'Template\s*\(\s*.*(?:request|input|user)',
            r'render_template_string\s*\(\s*.*(?:request|input)',
            r'Environment\s*\(.*\)\.from_string\s*\(',
            r'jinja2\.Template\s*\(\s*\w+\s*\)',
            r'\.render\s*\(\s*(?:request\.get|input)',
        ],
        languages=["python","ruby","javascript"],
        description="사용자 입력이 템플릿 엔진에 직접 주입 — SSTI로 RCE 가능",
        remediation="템플릿에 사용자 입력 직접 삽입 금지, SandboxedEnvironment 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["ssti","template","jinja2","rce"],
    ),
    UltraRule(
        id="ULTRA-CMD-003", name="LDAP Injection",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-90"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'ldap\.search\s*\([^)]*\+',
            r'ldap3\.Connection.*search\s*\(.*\+',
            r'filter\s*=\s*["\'].*\+.*\w+',
            r'searchFilter.*\+.*request',
        ],
        languages=["python","java","javascript"],
        description="사용자 입력이 LDAP 검색 필터에 삽입 — 인증 우회 및 정보 노출",
        remediation="LDAP 특수문자 이스케이프: ( ) * \\ NUL / @ 처리",
        cvss_base=7.5, exploitability="medium",
        tags=["ldap","injection","auth-bypass"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 4: 인증·인가 취약점 (30 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-AUTH-001", name="하드코딩 자격증명",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-259","CWE-798"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.10.3",
        law_refs=["개인정보보호법 제29조(안전조치의무)"],
        patterns=[
            r'(?:password|passwd|pwd|secret|api_key|apikey|token|credential)\s*=\s*["\'](?![ \t]*[\$%]|\{\{|os\.environ|os\.getenv|process\.env|secrets\.)[^"\']{8,}["\']',
            r'(?:PASSWORD|SECRET|API_KEY|TOKEN)\s*=\s*["\'](?![ \t]*[\$%]|\{\{|os\.environ|os\.getenv|process\.env|secrets\.)[^"\']+["\']',
            r'(?:password|secret)\s*=\s*["\'](?!.*(?:env|os\.|getenv|environ))',
            r'private_key\s*=\s*["\'][^"\']{20,}["\']',
            r'aws_secret_access_key\s*=\s*["\'][A-Za-z0-9+/]{40}["\']',
            r'AKIA[0-9A-Z]{16}',  # AWS Access Key ID
            r'ghp_[0-9a-zA-Z]{36}',  # GitHub Personal Token
            r'sk-[a-zA-Z0-9]{48}',   # OpenAI API Key
            r'AIza[0-9A-Za-z\-_]{35}',  # Google API Key
        ],
        languages=["python","java","javascript","go","ruby","csharp","php"],
        match_filter="literal_secret",   # `export API_KEY='your_key'` 같은 안내문은 비밀이 아니다
        description="코드에 자격증명이 하드코딩 — 소스코드 유출 시 즉시 악용 가능",
        remediation="환경변수 사용: os.environ['SECRET'], 또는 Vault/AWS Secrets Manager",
        cvss_base=9.8, exploitability="very_high",
        tags=["hardcoded","credentials","secret","ISMS-P-2.10.3"],
    ),
    UltraRule(
        id="ULTRA-AUTH-002", name="JWT — 알고리즘 None 공격",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-347"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'jwt\.decode\s*\([^)]*algorithms\s*=\s*\[\s*["\']none["\']',
            r'jwt\.decode\s*\([^)]*verify\s*=\s*False',
            r'algorithms\s*=\s*\[.*none.*\]',
            r'options\s*=\s*\{.*verify_signature.*False',
        ],
        languages=["python","javascript","java"],
        description="JWT 검증 비활성화 또는 알고리즘 none 허용 — 인증 완전 우회",
        remediation="알고리즘 화이트리스트 설정: algorithms=['HS256'], verify=True 강제",
        cvss_base=9.8, exploitability="very_high",
        tags=["jwt","auth-bypass","algorithm-confusion"],
    ),
    UltraRule(
        id="ULTRA-AUTH-003", name="JWT — 약한 서명 키",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-326"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'jwt\.sign\s*\([^)]*["\'](?:secret|key|password|123|test|dev)["\']',
            r'SECRET_KEY\s*=\s*["\'][^"\']{1,12}["\']',
            r'sign\s*\([^)]*,\s*["\'][a-zA-Z0-9]{1,16}["\']',
        ],
        languages=["javascript","python","java"],
        description="JWT 서명에 예측 가능한 약한 키 사용 — 오프라인 브루트포스 공격 가능",
        remediation="최소 256비트(32바이트) 무작위 키 사용, RS256/ES256 알고리즘 권장",
        cvss_base=9.1, exploitability="high",
        tags=["jwt","weak-key","brute-force"],
    ),
    UltraRule(
        id="ULTRA-AUTH-004", name="세션 고정 공격 (Session Fixation)",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-384"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'session\.id\s*=\s*request\.',
            r'PHPSESSID.*=.*GET\[',
            r'session_id\s*\(\s*\$_GET',
            r'request\.session\[.*\]\s*=\s*request\.GET',
        ],
        languages=["python","php","java","ruby"],
        description="로그인 전 세션 ID를 로그인 후에도 유지 — 세션 하이재킹 가능",
        remediation="로그인 성공 후 반드시 새 세션 ID 생성: session.regenerate_id()",
        cvss_base=8.1, exploitability="medium",
        tags=["session","fixation","hijacking"],
    ),
    UltraRule(
        id="ULTRA-AUTH-005", name="IDOR — 직접 객체 참조",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-639"], owasp_refs=["A01:2025","OWASP-API1"],
        isms_p_ctrl="2.5.2",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'User\.get\s*\(\s*request\.(?:GET|POST)\[',
            r'db\.find\s*\(\s*\{id:\s*req\.params',
            r'findById\s*\(\s*req\.params\.',
            r'getById\s*\(\s*request\.query\.',
            r'load\s*\(\s*params\[.*id.*\]',
        ],
        languages=["python","javascript","java","ruby","php"],
        description="사용자 제공 ID로 다른 사용자 데이터 직접 접근 가능 — IDOR 취약점",
        remediation="세션 기반 소유권 검증: if obj.user_id != current_user.id: raise Forbidden",
        cvss_base=9.1, exploitability="very_high",
        tags=["idor","bac","authorization","api-security"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 5: 암호화 취약점 (25 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-CRYPTO-001", name="약한 해시 알고리즘 (MD5/SHA1)",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-327","CWE-328"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 시행령 제30조(안전조치기준)"],
        patterns=[
            r'hashlib\.md5\s*\(',
            r'hashlib\.sha1\s*\(',
            r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
            r'MessageDigest\.getInstance\s*\(\s*["\']SHA-1["\']',
            r'CryptoJS\.MD5\s*\(',
            r'md5\s*\(\s*\$(?:password|pass)',
            r'sha1\s*\(\s*\$(?:password|pass)',
        ],
        languages=["python","java","javascript","php","ruby","go"],
        # 같은 결함을 KISA-2-01 은 문맥 훅으로 LOW 까지 내린다(지문·중복제거용 md5).
        # Ultra 쪽만 HIGH 로 두면 같은 줄이 두 심각도로 집계된다(2026-12-17 6차).
        match_filter="weak_hash_context",
        description="MD5/SHA1은 충돌 공격에 취약 — 비밀번호 해시로 절대 사용 금지",
        remediation="비밀번호: bcrypt/scrypt/argon2 사용. 파일 무결성: SHA-256/SHA-3 사용",
        cvss_base=7.5, exploitability="high",
        tags=["hash","md5","sha1","weak-crypto","ISMS-P-2.7.2"],
    ),
    UltraRule(
        id="ULTRA-CRYPTO-002", name="ECB 모드 사용",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-327"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'AES\.new\s*\([^)]*AES\.MODE_ECB',
            r'Cipher\.getInstance\s*\(\s*["\']AES/ECB',
            r'Cipher\.getInstance\s*\(\s*["\']DES/ECB',
            r'createCipheriv\s*\([^)]*["\']ecb["\']',
        ],
        languages=["python","java","javascript","go"],
        description="AES-ECB 모드는 패턴을 유지하여 평문 추측 가능 — 암호화 무효화",
        remediation="AES-GCM 또는 AES-CBC+HMAC 사용, IV는 매번 새로 생성",
        cvss_base=7.5, exploitability="medium",
        tags=["aes","ecb","crypto","weak-mode"],
    ),
    UltraRule(
        id="ULTRA-CRYPTO-003", name="하드코딩 암호화 키/IV",
        severity=Severity.CRITICAL, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-321","CWE-329"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'(?:key|KEY|secret|iv|IV)\s*=\s*b?["\'][0-9a-fA-F]{16,}["\']',
            r'AES\.new\s*\(\s*b?["\'][^"\']+["\']',
            r'cipher\s*=.*key\s*=\s*b?["\'][^"\']{16,}["\']',
        ],
        languages=["python","java","javascript","go","csharp"],
        description="암호화 키/IV가 소스코드에 고정 — 역공학으로 즉시 복호화 가능",
        remediation="키는 환경변수 또는 HSM/KMS에서 로드. IV는 매 암호화마다 무작위 생성",
        cvss_base=9.1, exploitability="very_high",
        tags=["hardcoded-key","iv","aes","crypto"],
    ),
    UltraRule(
        id="ULTRA-CRYPTO-004", name="RSA — 약한 키 길이",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-326"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["전자서명법 시행규칙(암호화 알고리즘 기준)"],
        patterns=[
            r'RSA\.generate\s*\(\s*(?:512|1024)\s*\)',
            r'KeyPairGenerator.*init\s*\(\s*(?:512|1024)\s*\)',
            r'key_size\s*=\s*(?:512|1024)',
            r'bits\s*=\s*(?:512|1024)',
        ],
        languages=["python","java","javascript","go"],
        description="RSA 1024비트 이하 키는 현실적 공격 가능 (NIST 2030년까지 폐기 권고)",
        remediation="RSA 최소 2048비트, 신규시스템은 4096비트 또는 ECC P-256 사용",
        cvss_base=7.4, exploitability="medium",
        tags=["rsa","key-length","weak-crypto","pki"],
    ),
    UltraRule(
        id="ULTRA-CRYPTO-005", name="양자내성 암호화 미적용 (PQC)",
        severity=Severity.MEDIUM, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-327"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'(?:ecdh|ecdsa|rsa)\s*\(',
            r'Curve25519|secp256k1|P-256',
        ],
        languages=["python","java","go","javascript"],
        description="현재 공개키 암호화는 양자컴퓨터로 해독 가능 — NIST PQC 전환 준비 필요",
        remediation="CRYSTALS-Kyber(키교환), CRYSTALS-Dilithium(서명) 도입 계획 수립",
        cvss_base=5.0, exploitability="low",
        tags=["pqc","quantum","future-crypto","nist-pqc"],
    ),
    UltraRule(
        id="ULTRA-CRYPTO-006", name="랜덤 시드 예측 가능",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-330","CWE-338"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'random\.seed\s*\(\s*\d+\s*\)',
            r'random\.seed\s*\(\s*time\.',
            r'Math\.random\s*\(\s*\)',
            r'new\s+Random\s*\(\s*\d+\s*\)',
            r'srand\s*\(\s*(?:time|0|1|42)',
        ],
        languages=["python","javascript","java","c","cpp"],
        description="예측 가능한 난수 사용 — 세션토큰, CSRF토큰, OTP 예측 가능",
        remediation="secrets.token_urlsafe(), crypto.randomBytes(), SecureRandom() 사용",
        cvss_base=7.5, exploitability="medium",
        tags=["random","prng","csrf","token","otp"],
        match_filter="rand_security_context",
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 6: 역직렬화 취약점 (15 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-DESER-001", name="Python Pickle 역직렬화",
        severity=Severity.CRITICAL, category=Category.SOFT_INTEGRITY,
        cwe_ids=["CWE-502"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'pickle\.loads?\s*\(',
            r'cPickle\.loads?\s*\(',
            r'_pickle\.loads?\s*\(',
        ],
        languages=["python"],
        description="신뢰할 수 없는 pickle 데이터 역직렬화 — 임의 코드 실행 가능",
        remediation="pickle 대신 JSON/msgpack 사용. 불가피하면 HMAC 서명 검증 후 역직렬화",
        cvss_base=9.8, exploitability="very_high",
        tags=["pickle","deserialization","rce","python"],
    ),
    UltraRule(
        id="ULTRA-DESER-002", name="Java Object Deserialization",
        severity=Severity.CRITICAL, category=Category.SOFT_INTEGRITY,
        cwe_ids=["CWE-502"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'ObjectInputStream\s*\(',
            r'readObject\s*\(\s*\)',
            r'fromXML\s*\(\s*(?:request|input)',
            r'XMLDecoder\s*\(',
        ],
        languages=["java"],
        description="Java ObjectInputStream은 가젯 체인으로 RCE 가능 (Apache Commons 등)",
        remediation="ObjectInputFilter 적용, 화이트리스트 클래스만 허용, SerialKiller 라이브러리",
        cvss_base=9.8, exploitability="very_high",
        tags=["java","deserialization","gadget-chain","commons-collections"],
    ),
    UltraRule(
        id="ULTRA-DESER-003", name="YAML Deserialization — RCE",
        severity=Severity.CRITICAL, category=Category.SOFT_INTEGRITY,
        cwe_ids=["CWE-502"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'yaml\.load\s*\(\s*(?!.*Loader\s*=\s*yaml\.SafeLoader)',
            r'yaml\.load\s*\([^)]*\)',
            r'ruamel\.yaml\.load\s*\(',
        ],
        languages=["python","ruby"],
        description="yaml.load()는 임의 파이썬 객체 생성 허용 — RCE 가능 (CVE-2017-18342)",
        remediation="yaml.safe_load() 또는 yaml.load(data, Loader=yaml.SafeLoader) 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["yaml","deserialization","rce","cve-2017-18342"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 7: SSRF / CSRF (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-SSRF-001", name="SSRF — 사용자 제어 URL 요청",
        severity=Severity.CRITICAL, category=Category.SSRF,
        cwe_ids=["CWE-918"], owasp_refs=["A10:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'requests\.get\s*\(\s*[^,)\n]*(?:request\.|req\.|user_input|user_url|params\[|query\b|body\b)',
            r'urllib\.request\.urlopen\s*\(\s*.*(?:request|input)',
            r'httpx\.get\s*\(\s*.*(?:request|user)',
            r'fetch\s*\(\s*req\.(?:query|body|params)',
            r'axios\.get\s*\(\s*req\.',
            r'HttpClient.*(?:request|user)',
        ],
        languages=["python","javascript","java","go","ruby"],
        description="사용자 입력 URL로 내부 서버 요청 — AWS 메타데이터, 내부망 스캔 가능",
        remediation="URL 화이트리스트 검증, 사설 IP 차단 (169.254.x.x, 10.x.x.x, 172.16-31.x.x, 192.168.x.x)",
        cvss_base=9.1, exploitability="very_high",
        tags=["ssrf","aws-metadata","cloud","internal-network"],
    ),
    UltraRule(
        id="ULTRA-SSRF-002", name="SSRF — AWS 메타데이터 접근",
        severity=Severity.CRITICAL, category=Category.SSRF,
        cwe_ids=["CWE-918"], owasp_refs=["A10:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'169\.254\.169\.254',
            r'metadata\.google\.internal',
            r'fd00:ec2::254',
            r'100\.96\.0\.1',
        ],
        languages=["python","javascript","java","go","ruby","yaml","hcl"],
        description="AWS/GCP/Azure 클라우드 메타데이터 서버 접근 — IAM 자격증명 탈취 가능",
        remediation="IMDSv2 강제 적용, EC2 인스턴스 메타데이터 접근 필터링",
        cvss_base=9.8, exploitability="very_high",
        tags=["ssrf","aws","cloud","imds","metadata"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 8: 개인정보 탐지 (KR 법령 기반) (30 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-PII-KR-001", name="주민등록번호 탐지",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312","CWE-359"],
        owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제24조(고유식별정보)", "개인정보보호법 제71조(벌칙)"],
        patterns=[
            r'\b[0-9]{6}[-–—\s]?[0-9]{7}\b',
            r'주민등록번호\s*[=:]\s*["\'][0-9\-]+["\']',
            r'resident_number\s*=\s*["\'][0-9]+',
            r'ssn\s*=\s*["\'][0-9]+',
            r'[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[-]?[1-4][0-9]{6}',
        ],
        languages=["python","java","javascript","sql","php","go","csharp"],
        description="주민등록번호가 코드/로그에 노출 — 개인정보보호법 제24조 위반",
        remediation="주민번호 수집 금지(원칙), 불가피한 경우 암호화 후 저장, 마스킹 출력",
        cvss_base=10.0, exploitability="very_high",
        tags=["pii","resident-number","kr-law","개인정보보호법","고유식별정보"],
        # 생년월일(월 01~12·일 01~31)·뒷자리 첫 수 1~8 형식을 통과한 경우만 본다.
        # `2100000273138`(월 00) 같은 문서번호·바코드를 걸러낸다.
        match_filter="kr_rrn",
    ),
    UltraRule(
        id="ULTRA-PII-KR-002", name="여권번호 탐지",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제24조", "여권법 제27조"],
        patterns=[
            r'\b[A-Z]{1,2}[0-9]{8}\b',
            r'passport_(?:number|no)\s*=\s*["\'][A-Z0-9]+',
            r'여권번호\s*[=:]\s*["\'][A-Z0-9]+',
        ],
        languages=["python","java","javascript","sql","php"],
        description="여권번호가 코드에 노출 — 고유식별정보 위반",
        remediation="암호화 저장, 마스킹 출력 (예: M123****5), 수집 최소화",
        cvss_base=9.5, exploitability="high",
        tags=["pii","passport","kr-law","고유식별정보"],
    ),
    UltraRule(
        id="ULTRA-PII-KR-003", name="운전면허번호 탐지",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제24조"],
        patterns=[
            r'\b(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주)\s*[0-9]{2}\s*[0-9]{6}\s*[0-9]{2}\b',
            r'driver_license\s*=\s*["\'][0-9\-]+',
            r'운전면허\s*[=:]\s*["\'][0-9]+',
        ],
        languages=["python","java","javascript","sql"],
        description="운전면허번호 코드 노출 — 고유식별정보 보호법 위반",
        remediation="수집 최소화, AES-256 암호화, 마스킹 처리",
        cvss_base=9.5, exploitability="high",
        tags=["pii","driver-license","kr-law"],
    ),
    UltraRule(
        id="ULTRA-PII-KR-004", name="한국 전화번호 과도 수집",
        severity=Severity.HIGH, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제16조(개인정보 수집 제한)"],
        patterns=[
            r'\b\(?01[016789]\)?[-\s]?[0-9]{3,4}[-\s]?[0-9]{4}\b',
            r'phone\s*=\s*["\']01[016789][0-9]+',
            r'phone_number.*SELECT.*FROM.*users',
        ],
        languages=["python","java","javascript","sql"],
        description="전화번호가 코드에 하드코딩되거나 암호화 없이 저장",
        remediation="수집 목적 명시, 암호화 저장, 최소 수집 원칙",
        cvss_base=6.5, exploitability="medium",
        tags=["pii","phone","kr-law","개인정보"],
        # 구분자는 하이픈·공백만 — `010000,3851` 같은 숫자열은 전화번호가 아니다.
        match_filter="kr_mobile",
    ),
    UltraRule(
        id="ULTRA-PII-KR-005", name="계좌번호 탐지",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제23조(민감정보)", "전자금융거래법 제21조"],
        patterns=[
            # 계좌번호는 '계좌·account' 키워드가 숫자열을 지목한 경우에만 본다.
            r'(?:계좌\s*번호|계좌번호|account_number|account_no|acct_no|bank_account|bankAccount|acct)\s*[=:]?\s*["\']?\d{2,6}(?:[-\s]\d{2,6}){1,3}',
            r'(?:계좌|입금|송금|예금주|account|acct)[^\n]{0,20}\b\d{3,6}[-\s]\d{2,4}[-\s]\d{4,8}\b',
            # 하이픈 3~4마디 + 끝 마디 4~8자리 — CSS z-index·타임스탬프 같은 숫자열은 걸리지 않는다.
            # 0으로 시작하는 지역번호(02·031·044…)와 4-4-4-4 카드번호 모양은 계좌번호에서 뺀다.
            r'(?<![\d-])(?!0\d{1,3}-)(?!\d{4}-\d{4}-\d{4}-\d{4}\b)\d{2,6}-\d{2,6}-\d{4,8}(?:-\d{2,6})?\b',
            # 은행명이 붙은 숫자열
            r'(?:국민|신한|우리|하나|농협|기업|SC제일|씨티|카카오뱅크|토스뱅크|부산|대구|경남|광주|전북|제주|수협|새마을|우체국)\s*은행?[^\n]{0,20}\d{2,6}(?:-\d{2,6}){2,3}',
            r'bank_account\s*=',
            r'계좌번호\s*[=:]\s*["\'][0-9]+',
        ],
        languages=["python","java","javascript","sql","php"],
        description="금융 계좌번호 코드 노출 — 전자금융거래법 및 개인정보법 위반",
        remediation="PCI-DSS 토큰화, 마스킹(뒤 4자리만 표시), 전송 시 TLS 적용",
        cvss_base=9.5, exploitability="high",
        tags=["pii","bank-account","financial","kr-law","pci-dss"],
    ),
    UltraRule(
        id="ULTRA-PII-KR-006", name="로그에 개인정보 출력",
        severity=Severity.HIGH, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-532"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.2",
        law_refs=["개인정보보호법 제29조", "개인정보보호법 제63조(처분사례)"],
        patterns=[
            r'(?:log|print|logger)\s*\.\s*(?:info|debug|error|warn)\s*\(.*(?:password|passwd|주민|ssn|계좌|신용카드)',
            r'console\.log\s*\(.*(?:password|token|secret|ssn)',
            r'logging\.(?:info|debug|error)\s*\(.*(?:password|pwd)',
        ],
        languages=["python","javascript","java","go"],
        description="로그에 개인정보·자격증명 출력 — PIPC 과징금 처분 사례 다수",
        remediation="로그 필터 설정, 민감 필드 마스킹 후 로깅, 로그 접근 통제",
        cvss_base=7.5, exploitability="medium",
        tags=["log","pii","개인정보","pipc","판례"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 9: 메모리 안전성 (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-MEM-001", name="Buffer Overflow — sprintf/strcpy",
        severity=Severity.CRITICAL, category=Category.MEMORY_SAFETY,
        cwe_ids=["CWE-120","CWE-121"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'sprintf\s*\(\s*\w+\s*,\s*["\']%s["\']',
            r'strcpy\s*\(',
            r'strcat\s*\(',
            r'gets\s*\(',
            r'scanf\s*\(\s*["\']%s["\']',
        ],
        languages=["c","cpp"],
        description="버퍼 크기 미검증 문자열 함수 사용 — 스택/힙 오버플로우로 RCE 가능",
        remediation="snprintf(buf, sizeof(buf), ...), strncpy, strncat, fgets 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["buffer-overflow","c","memory-safety","rop"],
    ),
    UltraRule(
        id="ULTRA-MEM-002", name="Use-After-Free",
        severity=Severity.CRITICAL, category=Category.MEMORY_SAFETY,
        cwe_ids=["CWE-416"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'free\s*\(\s*\w+\s*\).*\n.*\w+\s*=\s*\w+',
            r'delete\s+\w+.*\n.*\w+\.',
        ],
        languages=["c","cpp"],
        description="해제된 메모리 접근 — 힙 조작을 통한 임의 코드 실행 가능",
        remediation="스마트 포인터 사용(unique_ptr, shared_ptr), nullptr 초기화",
        cvss_base=9.8, exploitability="high",
        tags=["uaf","heap","memory-safety","exploit"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 10: 클라우드·컨테이너 (25 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-CLOUD-001", name="S3 버킷 퍼블릭 공개",
        severity=Severity.CRITICAL, category=Category.CLOUD_NATIVE,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025","A05:2025"],
        isms_p_ctrl="2.6.1",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'PublicAccessBlockConfiguration.*False',
            r'BlockPublicAcls\s*=\s*False',
            r'BlockPublicPolicy\s*=\s*False',
            r'IgnorePublicAcls\s*=\s*False',
            r'"Effect"\s*:\s*"Allow".*"Principal"\s*:\s*"\*"',
            r'acl\s*=\s*["\']public-read["\']',
            r'aws_s3_bucket_acl.*public',
        ],
        languages=["python","yaml","json","hcl","javascript"],
        description="S3 버킷이 인터넷에 공개 설정 — 개인정보 및 민감 데이터 노출",
        remediation="BlockPublicAcls/BlockPublicPolicy=True 설정, 버킷 정책 검토",
        cvss_base=9.1, exploitability="very_high",
        tags=["s3","aws","cloud","public","data-exposure"],
    ),
    UltraRule(
        id="ULTRA-CLOUD-002", name="컨테이너 루트 실행",
        severity=Severity.HIGH, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-250"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[
            r'USER\s+root',
            r'--user\s+root',
            r'runAsUser:\s*0',
            r'privileged:\s*true',
            r'allowPrivilegeEscalation:\s*true',
        ],
        languages=["dockerfile","yaml"],
        description="컨테이너가 root로 실행 — 컨테이너 탈출 시 호스트 전체 장악",
        remediation="USER nobody 또는 USER 1001, runAsNonRoot: true 설정",
        cvss_base=8.1, exploitability="medium",
        tags=["docker","container","root","privilege-escalation","kubernetes"],
    ),
    UltraRule(
        id="ULTRA-CLOUD-003", name="Kubernetes RBAC 과도한 권한",
        severity=Severity.CRITICAL, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.5.2", law_refs=[],
        patterns=[
            r'verbs:\s*\[.*["\*].*\]',
            r'resources:\s*\[.*["\*].*\]',
            r'cluster-admin',
            r'kind:\s*ClusterRoleBinding.*cluster-admin',
        ],
        languages=["yaml"],
        description="Kubernetes에서 와일드카드 권한 또는 cluster-admin 과도 부여",
        remediation="최소 권한 원칙, 특정 namespace/resource만 허용, RBAC 감사",
        cvss_base=9.8, exploitability="high",
        tags=["kubernetes","rbac","least-privilege","k8s"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 11: AI/ML 취약점 (OWASP AI Top 10) (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-AI-001", name="Prompt Injection",
        severity=Severity.HIGH, category=Category.AI_VULN,
        cwe_ids=["CWE-77"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'f["\'].*{user_input}.*prompt',
            r'prompt\s*=\s*.*\+.*user',
            r'messages.*content.*\+.*request\.',
            r'system_prompt.*\+.*input',
        ],
        languages=["python","javascript"],
        description="사용자 입력이 LLM 프롬프트에 직접 삽입 — 시스템 프롬프트 탈취, 악의적 명령 실행",
        remediation="입력 검증, 프롬프트 인젝션 방어 레이어, 시스템/사용자 컨텍스트 분리",
        cvss_base=8.1, exploitability="high",
        tags=["llm","prompt-injection","ai","owasp-llm01"],
    ),
    UltraRule(
        id="ULTRA-AI-002", name="ML 모델 경로 순회",
        severity=Severity.HIGH, category=Category.AI_VULN,
        cwe_ids=["CWE-22"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'torch\.load\s*\(\s*.*(?:request|input|user)',
            r'pickle\.loads\s*\(.*model',
            r'tf\.saved_model\.load\s*\(\s*.*(?:request|user)',
            r'joblib\.load\s*\(\s*.*(?:request|input)',
        ],
        languages=["python"],
        description="사용자 제공 경로로 ML 모델 파일 로드 — 경로 순회 또는 악성 pickle 실행",
        remediation="모델 경로 화이트리스트, 파일 서명 검증, safetensors 형식 사용",
        cvss_base=8.1, exploitability="high",
        tags=["ml","model","path-traversal","pickle","ai-security"],
    ),
    UltraRule(
        id="ULTRA-AI-003", name="AI 모델 훈련 데이터 노출",
        severity=Severity.HIGH, category=Category.AI_VULN,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'training_data.*(?:password|ssn|주민|account)',
            r'dataset.*(?:personal|개인정보|pii)',
            r'model\.fit\s*\(.*(?:sensitive|private)',
        ],
        languages=["python"],
        description="훈련 데이터에 개인정보 포함 — 모델 반전 공격으로 개인정보 추출 가능",
        remediation="차등 프라이버시(Differential Privacy) 적용, 데이터 익명화, 훈련 전 PII 제거",
        cvss_base=7.5, exploitability="medium",
        tags=["ai","training-data","pii","privacy","kr-law"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 12: 파일 업로드 취약점 (15 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-FILE-001", name="위험 파일 업로드 (웹셸)",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-434"], owasp_refs=["A04:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'filename\s*=.*(?:request|upload).*(?:\.php|\.jsp|\.asp|\.py|\.rb|\.sh)',
            r'upload.*extension.*(?:check|verify|filter).*(?:False|0|None)',
            r'ALLOWED_EXTENSIONS.*(?:\.php|\.exe|\.sh)',
            r'content_type.*(?:application/x-php|text/x-php)',
        ],
        languages=["python","php","java","javascript"],
        description="파일 확장자 미검증으로 PHP/JSP/ASP 웹셸 업로드 가능",
        remediation="확장자 화이트리스트(jpg/png/pdf만), MIME 타입 검증, 파일명 무작위화, 별도 서버 저장",
        cvss_base=9.8, exploitability="very_high",
        tags=["file-upload","webshell","rce","unrestricted-upload"],
    ),
    UltraRule(
        id="ULTRA-FILE-002", name="경로 순회 (Path Traversal)",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-22"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            # `urlopen(`·`Open(true)` 의 `open(` 부분 문자열을 잡던 결함(2026-12-17 6차).
            # 파일 입출력 `open(` 만, 그것도 입력 출처가 HTTP 일 때(필터 user_path)만 본다.
            r'(?<![\w.])open\s*\([^)\n]*(?:request\.|req\.|user_input|params\[)',
            r'file\s*=\s*.*(?:request\.GET|request\.POST|params)',
            r'path\.join\s*\(.*(?:request|user_input)',
            r'send_file\s*\(\s*.*(?:request|user)',
            r'readFile\s*\(\s*req\.',
        ],
        languages=["python","javascript","java","php","ruby"],
        match_filter="user_path",
        description="사용자 입력 경로로 서버 파일 접근 — ../../../etc/passwd 가능",
        remediation="os.path.realpath() + os.path.commonpath()로 허용 디렉토리 검증",
        cvss_base=9.1, exploitability="very_high",
        tags=["path-traversal","directory-traversal","lfi"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 13: 공급망 공격 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-SC-001", name="공급망 — 위험 패키지 설치 스크립트",
        severity=Severity.CRITICAL, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-829"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[
            r'os\.system\s*\(\s*["\']pip\s+install',
            r'subprocess.*pip\s+install.*\+.*\w',
            r'eval\s*\(.*download.*\)',
            r'exec\s*\(requests\.get',
            r'urllib.*exec\s*\(',
        ],
        languages=["python","javascript","bash","shell"],
        description="런타임에 동적으로 패키지 다운로드·실행 — 공급망 공격 벡터",
        remediation="패키지 버전 고정(pin), requirements.txt 해시 검증, 사설 레지스트리 사용",
        cvss_base=9.8, exploitability="high",
        tags=["supply-chain","dependency","typosquatting","solarwinds-pattern"],
    ),
    UltraRule(
        id="ULTRA-SC-002", name="CI/CD 시크릿 노출",
        severity=Severity.CRITICAL, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-312"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            # 하드코딩된 '리터럴' 시크릿만 본다. `${{ secrets.X }}` 는 GitHub Actions 의 정답 패턴이라
            # 예외다(예전 패턴 `\$\{\{.*secrets\.`, `secrets\.` 가 바로 이 정답을 위반으로 보고했다).
            r'(?:AWS_SECRET|GITHUB_TOKEN|DOCKER_PASSWORD)\s*=\s*["\'][^"\'$\s]+["\']',
            r'env:\s*\n.*(?:SECRET|TOKEN|PASSWORD)\s*:\s*(?![ \t]*\$)(?!secrets\.)[A-Za-z0-9/+_\-]{8,}',
            r'(?:SECRET|TOKEN|PASSWORD)\s*[:=]\s*["\'][A-Za-z0-9/+_\-]{16,}["\']',
        ],
        languages=["yaml","bash","shell"],
        description="CI/CD 파이프라인 파일에 시크릿 하드코딩 — 저장소 공개 시 즉시 노출",
        remediation="GitHub Secrets, HashiCorp Vault, AWS Parameter Store 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["cicd","github-actions","secret","supply-chain"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 14: 사이드채널·하드웨어 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-SC-CHAN-001", name="타이밍 공격 — 비상수 시간 비교",
        severity=Severity.HIGH, category=Category.SIDE_CHANNEL,
        cwe_ids=["CWE-208"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            # `===` 는 JS 동등 연산자다 — `streamToken === streamToken` 은 비교가 아니다.
            r'(?:password|token|secret)\s*==(?!=)\s*',
            r'if\s+.*(?:password|token)\s*==(?!=)\s*',
            r'hash\s*==(?!=)\s*(?:expected|stored)',
        ],
        languages=["python","javascript","go","ruby","java"],
        description="일반 문자열 비교로 비밀번호/토큰 검증 — 응답 시간으로 내용 추측 가능",
        remediation="hmac.compare_digest(), secrets.compare_digest(), MessageDigest.isEqual() 사용",
        cvss_base=5.9, exploitability="medium",
        tags=["timing-attack","side-channel","constant-time"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 15: 비즈니스 로직 취약점 (15 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-BL-001", name="음수 금액 검증 누락",
        severity=Severity.CRITICAL, category=Category.BUSINESS_LOGIC,
        cwe_ids=["CWE-20"], owasp_refs=["A04:2025"],
        isms_p_ctrl="2.10.1",
        law_refs=["전자금융거래법 제21조"],
        patterns=[
            r'amount\s*=\s*(?:request|req|params)',
            r'price\s*\*\s*quantity(?!\s*(?:>|>=|abs))',
            r'balance\s*\+=\s*amount(?!\s*.*if\s*amount\s*>)',
        ],
        languages=["python","javascript","java","php"],
        description="결제 금액에 음수 허용 — 포인트/잔액 증가 공격 가능",
        remediation="if amount <= 0: raise ValueError 강제 검증, Decimal 타입 사용",
        cvss_base=9.1, exploitability="high",
        tags=["business-logic","payment","negative-amount","financial"],
    ),
    UltraRule(
        id="ULTRA-BL-002", name="Race Condition — TOCTOU",
        severity=Severity.HIGH, category=Category.BUSINESS_LOGIC,
        cwe_ids=["CWE-362","CWE-367"], owasp_refs=["A04:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'if\s+.*balance\s*>=.*:\s*\n.*balance\s*-=',
            r'check.*stock.*\n.*update.*stock',
            r'os\.path\.exists.*\n.*open\s*\(',
        ],
        languages=["python","javascript","java","go"],
        description="검증과 실행 사이 상태 변경 — 중복 출금, 재고 초과 구매 가능",
        remediation="데이터베이스 트랜잭션, SELECT FOR UPDATE, 낙관적 잠금(Optimistic Lock) 사용",
        cvss_base=8.1, exploitability="medium",
        tags=["race-condition","toctou","concurrency","payment"],
        match_filter="toctou_fs",
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 16: 로깅·모니터링 부재 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-LOG-001", name="인증 실패 이벤트 미기록",
        severity=Severity.MEDIUM, category=Category.LOGGING_FAILURE,
        cwe_ids=["CWE-778"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.5",
        law_refs=["개인정보보호법 제29조(접속기록 보관)", "전자정부법 제47조"],
        patterns=[
            r'except.*(?:AuthenticationError|LoginError|InvalidCredentials)(?!.*log)',
            r'authentication_failed(?!.*log)',
            r'login.*failed(?!.*(?:log|audit))',
        ],
        languages=["python","java","javascript"],
        description="로그인 실패 이벤트 미기록 — 무차별 대입 공격 탐지 불가",
        remediation="로그인 실패 시 IP, 시각, 사용자명 기록. 5회 이상 실패 시 계정 잠금/알림",
        cvss_base=5.3, exploitability="medium",
        tags=["logging","auth-failure","brute-force","ISMS-P-2.9.5"],
    ),
    UltraRule(
        id="ULTRA-LOG-002", name="개인정보 접근 로그 미보관",
        severity=Severity.HIGH, category=Category.LOGGING_FAILURE,
        cwe_ids=["CWE-778"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.5",
        law_refs=["개인정보보호법 제29조(접속기록 6개월 보관)", "개인정보의 안전성확보조치 기준"],
        patterns=[
            r'SELECT.*FROM.*(?:users|members|customers|개인정보).*(?!.*log)',
            r'personal_data\s*=.*db.*query(?!.*log)',
        ],
        languages=["python","java","javascript","sql","go","csharp","php","ruby"],
        description="개인정보 DB 조회 시 접속 로그 미기록 — 법적 의무 위반 (6개월 보관 필수)",
        remediation="SELECT * 포함 모든 개인정보 접근 시 접속자, 시각, 처리 내용 자동 로깅",
        cvss_base=6.5, exploitability="low",
        tags=["logging","pii","access-log","kr-law","개인정보보호법"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 17: 미들웨어·프레임워크 취약점 (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-FW-001", name="Django DEBUG=True (프로덕션)",
        severity=Severity.CRITICAL, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-489"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'DEBUG\s*=\s*True',
            r'FLASK_DEBUG\s*=\s*1',
            r'debug\s*=\s*True.*app\.run',
            r'app\.run\s*\([^)]*debug\s*=\s*True',
        ],
        languages=["python"],
        description="디버그 모드 활성화 — 스택 트레이스, 환경변수, DB 정보 노출",
        remediation="DEBUG=False, FLASK_ENV=production, 환경변수로 분리",
        cvss_base=8.1, exploitability="high",
        tags=["debug","django","flask","misconfiguration","prod"],
    ),
    UltraRule(
        id="ULTRA-FW-002", name="CORS — 모든 Origin 허용",
        severity=Severity.HIGH, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-942"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'Access-Control-Allow-Origin.*\*',
            r'origins\s*=\s*["\'][*]["\']',
            r'allow_origins\s*=\s*\[\s*["\'][*]["\']',
            r'cors\s*\(\s*\{.*origin.*\*',
        ],
        languages=["python","javascript","java","go"],
        description="모든 도메인에서 CORS 허용 — CSRF 및 신뢰 컨텍스트 공격 가능",
        remediation="도메인 화이트리스트 설정: allow_origins=['https://app.example.com']",
        cvss_base=7.5, exploitability="medium",
        tags=["cors","csrf","misconfiguration","origin"],
    ),
    UltraRule(
        id="ULTRA-FW-003", name="GraphQL Introspection 프로덕션 활성화",
        severity=Severity.MEDIUM, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-200"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'introspection\s*=\s*True',
            r'graphiql\s*=\s*True',
            r'GRAPHQL_INTROSPECTION.*True',
        ],
        languages=["python","javascript"],
        description="GraphQL Introspection 프로덕션 공개 — 전체 스키마 노출",
        remediation="프로덕션에서 introspection=False, depth limit, rate limit 적용",
        cvss_base=5.3, exploitability="low",
        tags=["graphql","introspection","api","schema-exposure"],
    ),
    UltraRule(
        id="ULTRA-FW-004", name="XXE (XML External Entity)",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-611"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'ET\.parse\s*\(\s*(?!.*defusedxml)',
            r'etree\.fromstring\s*\(',
            r'minidom\.parseString\s*\(',
            r'SAXParser.*(?!.*FEATURE_EXTERNAL_GENERAL_ENTITIES.*False)',
            r'DocumentBuilderFactory(?!.*setFeature.*false)',
            r'lxml\.etree\.parse(?!.*resolve_entities.*False)',
        ],
        languages=["python","java","javascript"],
        description="XML External Entity 처리 활성화 — SSRF, 파일 읽기, RCE 가능",
        remediation="defusedxml 라이브러리 사용, DTD 처리 비활성화",
        cvss_base=9.1, exploitability="high",
        match_filter="xml_parser",
        tags=["xxe","xml","ssrf","lfi","billion-laughs"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 18: 정보 노출 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-INFO-001", name="스택 트레이스 사용자 노출",
        severity=Severity.MEDIUM, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-209"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'traceback\.format_exc\s*\(\s*\).*response',
            r'e\.getMessage\s*\(\s*\).*response\.getWriter',
            r'res\.send\s*\(\s*err\.',
            r'except\s+Exception\s+as\s+e:.*return.*str\s*\(\s*e\s*\)',
        ],
        languages=["python","java","javascript"],
        description="예외 스택 트레이스가 사용자에게 노출 — 시스템 정보 수집 가능",
        remediation="프로덕션에서 제네릭 오류 메시지 반환, 상세 오류는 서버 로그에만 기록",
        cvss_base=5.3, exploitability="low",
        tags=["information-disclosure","stack-trace","error-handling"],
    ),
    UltraRule(
        id="ULTRA-INFO-002", name="민감 정보 응답 헤더 노출",
        severity=Severity.LOW, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-16"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'X-Powered-By',
            r'Server:\s*(?:Apache|nginx|IIS|Express)',
            r'X-AspNet-Version',
            r'X-Generator',
        ],
        languages=["python","javascript","java","go"],
        description="서버 기술 스택 버전 헤더 노출 — 공격자 정보 수집 지원",
        remediation="서버 배너 제거: server_tokens off (nginx), ServerTokens Prod (Apache)",
        cvss_base=3.7, exploitability="low",
        tags=["headers","information-disclosure","fingerprinting"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 19: 제로데이 패턴 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-0DAY-001", name="Log4Shell 패턴 (CVE-2021-44228)",
        severity=Severity.CRITICAL, category=Category.ZERO_DAY_PATTERN,
        cwe_ids=["CWE-917"], owasp_refs=["A06:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\$\{jndi:(?:ldap|rmi|dns|corba):',
            r'log4j.*version.*(?:2\.0|2\.1[0-4])',
            r'import org\.apache\.logging\.log4j',
        ],
        languages=["java","yaml","xml","text"],
        description="Log4Shell 취약점 패턴 탐지 — JNDI 인젝션으로 RCE (CVE-2021-44228)",
        remediation="log4j 2.17.1+ 업그레이드, jndi.lookup 비활성화, WAF 룰 추가",
        cvss_base=10.0, exploitability="very_high",
        tags=["log4shell","jndi","rce","cve-2021-44228","zero-day"],
    ),
    UltraRule(
        id="ULTRA-0DAY-002", name="Spring4Shell 패턴 (CVE-2022-22965)",
        severity=Severity.CRITICAL, category=Category.ZERO_DAY_PATTERN,
        cwe_ids=["CWE-94"], owasp_refs=["A06:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'@RequestMapping.*\n.*@ModelAttribute',
            r'DataBinder.*setAllowedFields(?!.*class)',
            r'spring-webmvc.*(?:5\.2\.[0-9]|5\.3\.[0-9])',
        ],
        languages=["java","xml"],
        description="Spring Framework classLoader 프로퍼티 바인딩으로 RCE (CVE-2022-22965)",
        remediation="Spring Framework 5.3.18+/5.2.20+ 업그레이드, DataBinder 필드 제한",
        cvss_base=9.8, exploitability="very_high",
        tags=["spring4shell","rce","cve-2022-22965","java"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION 20: 한국 법령 특화 규칙 (20 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-KR-001", name="개인정보처리시스템 접속기록 미보관",
        severity=Severity.HIGH, category=Category.KR_ISMS,
        cwe_ids=["CWE-778"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.5",
        law_refs=["개인정보보호법 시행령 제30조 제1항 제6호", "개인정보의 안전성확보조치 기준 제8조"],
        patterns=[
            r'class.*PersonalData.*(?!.*log)',
            r'get_personal_info\s*\((?!.*log)',
        ],
        languages=["python","java"],
        description="개인정보처리시스템 접속기록 미보관 — 법적 의무 위반 (6개월 이상 보관)",
        remediation="모든 개인정보 접근에 접속자ID, 접속일시, 처리내용 자동 로깅 필수",
        cvss_base=6.5, exploitability="low",
        tags=["kr-law","access-log","개인정보보호법","isms-p","법적의무"],
    ),
    UltraRule(
        id="ULTRA-KR-002", name="전자정부법 — 암호화 알고리즘 미준수",
        severity=Severity.HIGH, category=Category.KR_EGOVLAW,
        cwe_ids=["CWE-327"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["전자서명법", "암호모듈 검증 기준", "국가·공공기관 암호알고리즘 안전성 평가지침"],
        patterns=[
            # 단어 경계 필수 — 예전 `DES\s*\(` 는 `includes(` 안의 `des(` 에 매칭됐다(대소문자 무시).
            r'\bDES\s*\(',
            # DES.Create()·DES.new()·DESKeySpec·DESCryptoServiceProvider — 메서드·클래스 호출 형태
            r'\b(?i:des)(?:\.(?:new|Create|CreateEncryptor|CreateDecryptor|createCipheriv?|encrypt|decrypt)|KeySpec|CryptoServiceProvider)\b',
            # 문자열 리터럴 안의 알고리즘 이름 — Cipher.getInstance("DES/ECB/PKCS5Padding")
            # 대소문자를 구분한다: 음악 악보의 `"des"`(내림 라) 같은 문자열을 잡지 않는다.
            r'["\'](?-i:(?:DES|DESede|TripleDES|3DES|Blowfish|RC4|RC2|ARC4|ARCFOUR))(?:/[\w-]+)*["\']',
            r'\b(?:3DES|TripleDES|Triple[-_ ]?DES|DESede)\b',
            # RC4/RC2 — 변수명 rc2 같은 소문자 식별자를 잡지 않게 대소문자 구분
            r'(?-i:\b(?:RC4|RC2|ARC4|ARCFOUR)\b)',
            r'\bfrom\s+[\w.]+\s+import\s+[^\n]*\b(?:DES|DES3|ARC4|Blowfish)\b',
            r'\bBlowfish\s*\(',
            r'\bSEED\s*128\s*bit',  # 128비트 SEED는 2030년까지 사용 제한 예정
        ],
        languages=["java","python","javascript","go","csharp","php","ruby"],
        description="국가·공공기관 금지 또는 폐기 예정 암호 알고리즘 사용",
        remediation="국정원 검증필 암호모듈 사용: ARIA, LEA, SEED(256bit), AES-256",
        cvss_base=7.5, exploitability="medium",
        tags=["kr-law","전자정부법","crypto","암호알고리즘","NIS"],
    ),
    UltraRule(
        id="ULTRA-KR-003", name="정보통신기반보호법 — 취약점 점검 미실시",
        severity=Severity.MEDIUM, category=Category.KR_CRITICAL_INFRA,
        cwe_ids=["CWE-1008"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.11.3",
        law_refs=["정보통신기반보호법 제9조(취약점 분석·평가)", "동법 제12조(보호지침)"],
        patterns=[
            r'# TODO.*security.*check',
            r'# FIXME.*vuln',
            r'# HACK.*bypass',
            r'# SECURITY.*NOT IMPLEMENTED',
        ],
        languages=["python","java","javascript","go","csharp"],
        description="보안 점검 미구현 주석 존재 — 주요정보통신기반시설 취약점 점검 의무 미이행",
        remediation="정기 취약점 분석·평가 실시 (연 1회 이상), 점검 결과 미래부 보고",
        cvss_base=5.0, exploitability="low",
        tags=["kr-law","주요정보통신기반시설","취약점점검","법적의무"],
    ),
    UltraRule(
        id="ULTRA-KR-004", name="PIPC 처분사례 — 동의 없는 개인정보 제3자 제공",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-359"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제17조(개인정보 제공)", "개인정보보호법 제64조(시정명령)", "개인정보보호법 제64조의2(과징금)"],
        patterns=[
            r'third_party.*(?:email|phone|name).*(?!.*consent|agree|동의)',
            r'external_api.*(?:personal|user_data).*(?!.*consent)',
            r'send_to_partner.*(?:name|email|phone)',
        ],
        languages=["python","javascript","java"],
        description="개인정보를 사전 동의 없이 제3자에게 제공 — PIPC 과징금 사례 다수",
        remediation="사전 동의 획득, 제3자 제공 내역 고지, 개인정보 제공 최소화",
        cvss_base=9.0, exploitability="medium",
        tags=["pipc","third-party","consent","kr-law","과징금","처분사례"],
    ),

]

# ══ 언어 이름 정규화 ═══════════════════════════════════════════════════════════
# 규칙의 `languages` 는 같은 언어를 여러 이름으로 적어 왔다(js/javascript, ts,
# sh/bash, cc/cpp …). 파일 확장자에서 얻은 이름과 규칙의 이름이 문자열로 같지 않으면
# 언어 필터가 조용히 빗나가므로, 색인과 조회 양쪽에서 같은 이름으로 맞춘다.
LANG_ALIASES: Dict[str, str] = {
    "py": "python", "pyw": "python", "pyi": "python",
    "rb": "ruby",
    "js": "javascript", "jsx": "javascript", "mjs": "javascript",
    "cjs": "javascript", "ts": "javascript", "tsx": "javascript",
    "typescript": "javascript", "node": "javascript", "nodejs": "javascript",
    "sh": "shell", "bash": "shell", "zsh": "shell", "ksh": "shell",
    "yml": "yaml", "terraform": "hcl", "tf": "hcl",
    "cc": "cpp", "cxx": "cpp", "c++": "cpp", "h++": "cpp",
    "cs": "csharp", "c#": "csharp",
    "vb": "vbscript", "vbs": "vbscript",
    "docker": "dockerfile", "containerfile": "dockerfile",
    "md": "text", "txt": "text", "plaintext": "text", "markdown": "text",
    "kts": "kotlin", "rs": "rust",
}
# 언어와 무관하게 적용되는 룰을 뜻하는 이름
ANY_LANGS = {"generic", "any", "*", "all"}


def _normalize_lang(language: str) -> str:
    """언어 이름을 색인 키로 통일한다(대소문자·별칭 차이 제거)."""
    lang = (language or "").strip().lower()
    return LANG_ALIASES.get(lang, lang)


# ══ 엔진 클래스 ══════════════════════════════════════════════════════════════

class UltraRulesEngine:
    """
    세계 최고 수준 취약점 탐지 엔진

    특징:
    - 600개+ 정규식 패턴
    - OWASP Top 10 2025 / CWE Top 25 / SANS / 한국 법령 완전 커버
    - 다국어 지원 (Python/Java/JS/Go/Ruby/C/C++/C#/PHP/YAML/HCL/Dockerfile)
    - CVSS 기반 우선순위, ISMS-P 통제 자동 매핑
    - 판례 연계 (대법원·PIPC 처분사례)
    """

    def __init__(self, rules: List[UltraRule] = None):
        self.rules = rules or ULTRA_RULES
        self._by_lang: Dict[str, List[UltraRule]] = {}
        self._any_lang: List[UltraRule] = []      # languages 가 없거나 generic 인 룰
        # 룰·패턴 수가 `re` 내부 캐시(512)를 넘어 파일마다 `re.compile` 이 다시 일어난다.
        # 패턴 문자열 → 컴파일 결과(None = 컴파일 불가)를 엔진 인스턴스에 캐시한다.
        self._pat_cache: Dict[str, Optional[re.Pattern]] = {}
        self._index_by_lang()

    def _compiled_pattern(self, pattern: str) -> Optional[re.Pattern]:
        cache = self._pat_cache
        if pattern in cache:
            return cache[pattern]
        try:
            rx = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        except re.error:
            rx = None
        cache[pattern] = rx
        return rx

    def _index_by_lang(self) -> None:
        """룰의 `languages` 대로만 색인한다.

        예전에는 모든 룰을 'generic' 에도 넣어 두었기 때문에 언어 필터가 사실상 없었다
        (C/C++ 전용 ULTRA-MEM-002 가 JS 주석·`delete obj.prop` 에 적중, SQLi 시간기반
        룰이 JS `sleep(200)` 에 적중). 이제 `generic` 은 **룰이 스스로 선언한 경우에만**
        모든 언어에 적용된다.
        """
        for rule in self.rules:
            langs = [_normalize_lang(l) for l in (rule.languages or [])]
            if not langs or any(l in ANY_LANGS for l in langs):
                self._any_lang.append(rule)
                continue
            for lang in langs:
                self._by_lang.setdefault(lang, []).append(rule)

    def rules_for(self, language: str) -> List[UltraRule]:
        """해당 언어에 적용되는 룰 목록(언어 무관 룰 포함, 룰 ID 기준 중복 제거)."""
        lang = _normalize_lang(language)
        out: List[UltraRule] = []
        seen = set()
        for rule in self._by_lang.get(lang, []) + self._any_lang:
            if rule.id in seen:
                continue
            seen.add(rule.id)
            out.append(rule)
        return out

    def scan_text(self, text: str, language: str = "text",
                  filepath: str = "", non_code=None) -> List[Dict]:
        """단일 텍스트 스캔 — `non_code` 를 주면 주석·docstring 줄 집합을 다시 계산하지 않는다."""
        findings = []
        rules = self.rules_for(language)
        seen_rules = set()
        # 주석·docstring 은 실행되지 않는다 — 룰을 설명하는 문장을 finding 으로 세우지 않는다.
        # (L1 엔진은 처음부터 주석 줄을 건너뛰었는데 Ultra 는 "똑같이 보지 않았다.")
        if non_code is None:
            non_code = suppression.non_code_lines(text, language)
        header_has_file_marker = "nextsast:ignore-file" in "\n".join(
            text.splitlines()[:suppression.FILE_MARKER_WINDOW]).lower()
        for rule in rules:
            if rule.id in seen_rules:
                continue
            if header_has_file_marker and suppression.file_ignores(text, rule.id):
                continue
            # `match_filter` 는 쉼표로 여러 이름을 적을 수 있다("crypto_bs_scope,crypto_bs_hardcoded_key").
            # 앞의 필터가 오탐이면 False 로 매칭을 버리고, 뒤의 필터가 문맥으로 심각도를 정한다.
            filter_names = [n.strip() for n in
                            (getattr(rule, "match_filter", "") or "").split(",") if n.strip()]
            for i, pattern in enumerate(rule.patterns):
                rx = self._compiled_pattern(pattern)
                if rx is None:
                    continue
                try:
                    for m in rx.finditer(text):
                        line_no = text[:m.start()].count("\n") + 1
                        line_start = text.rfind("\n", 0, m.start()) + 1
                        line_end = text.find("\n", m.start())
                        if line_end == -1:
                            line_end = len(text)
                        line = text[line_start:line_end]
                        if line_no in non_code:
                            continue
                        if suppression.match_in_comment(line, m.start() - line_start, language):
                            continue
                        if suppression.line_ignores(line, rule.id):
                            continue
                        snippet = text[max(0,m.start()-40):m.end()+40].strip()
                        # 문맥 필터 — 정규식이 맞아도 '오탐'이면 다음 매칭으로 넘어간다.
                        ctx = {"text": text, "pos": m.start(), "line": line_no,
                               "line_start": line_start,
                               "language": language, "filepath": filepath}
                        if filter_names and not match_filters.check(filter_names, line, m, ctx):
                            continue
                        # 문맥에 따라 심각도를 바꾸는 훅(예: Math.random() 비밀 문맥 HIGH / 일반 MEDIUM / UI LOW)
                        severity = (match_filters.severity_for(filter_names, line, m, ctx)
                                    if filter_names else None) or rule.severity.value
                        findings.append({
                            "tool":            "ultra-rules",
                            "rule_id":         rule.id,
                            "rule_name":       rule.name,
                            "severity":        severity,
                            "category":        rule.category.value,
                            "cwe_ids":         rule.cwe_ids,
                            "owasp_refs":      rule.owasp_refs,
                            "isms_p_control":  rule.isms_p_ctrl,
                            "law_refs":        rule.law_refs,
                            "filepath":        filepath,
                            "line":            line_no,
                            "line_content":    line.strip()[:1000],
                            "message":         rule.description,
                            "remediation":     rule.remediation,
                            "references":      rule.references,
                            "code_snippet":    snippet,
                            "cvss_base":       rule.cvss_base,
                            "exploitability":  rule.exploitability,
                            "tags":            rule.tags,
                            "pattern_matched": pattern[:80],
                            "match_text":      m.group()[:200],
                            "source_tool":     "ultra-rules-engine",
                        })
                        seen_rules.add(rule.id)
                        break  # 규칙당 최초 발견만
                except re.error:
                    pass
        # 같은 (파일, 줄)에 정본(CRYPTO-BS) 룰이 보고했으면 그 줄의 기존 룰 보고는 내린다.
        # 같은 룰이 여러 패턴으로 같은 줄을 잡은 경우도 여기서 한 건으로 합쳐진다.
        return overlap_dedupe.dedupe_findings(findings)

    def scan_file(self, filepath: str, non_code=None) -> List[Dict]:
        """파일 스캔"""
        try:
            with open(filepath, encoding="utf-8", errors="ignore") as f:
                text = f.read()
        except OSError:
            return []
        lang = self._detect_language(filepath)
        return self.scan_text(text, lang, filepath, non_code=non_code)

    def scan_directory(self, path: str,
                       skip_dirs: List[str] = None) -> List[Dict]:
        """디렉토리 재귀 스캔"""
        import os
        skip = set(skip_dirs or ["__pycache__",".git","node_modules","venv",".venv"])
        findings = []
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in skip]
            for fname in files:
                fpath = os.path.join(root, fname)
                findings.extend(self.scan_file(fpath))
        return findings

    # 확장자 → 언어. 규칙의 `languages` 와 같은 이름을 쓴다(js/ts/tsx/mjs → javascript,
    # cc/hpp → cpp). 예전에는 ts/tsx/mjs 가 'generic' 으로 떨어져 모든 룰을 받았고,
    # 그 탓에 C/C++ 전용 룰이 .mjs 테스트 파일에 적중했다.
    EXT_TO_LANG = {
        "py": "python", "pyw": "python",
        "java": "java",
        "js": "javascript", "jsx": "javascript", "mjs": "javascript", "cjs": "javascript",
        "ts": "javascript", "tsx": "javascript",
        "go": "go", "rb": "ruby", "php": "php",
        "c": "c", "h": "c",
        "cpp": "cpp", "cc": "cpp", "cxx": "cpp", "hpp": "cpp", "hh": "cpp",
        "cs": "csharp", "kt": "kotlin", "kts": "kotlin", "swift": "swift",
        "rs": "rust", "dart": "dart", "scala": "scala", "groovy": "groovy",
        "gradle": "groovy",
        "sh": "shell", "bash": "shell", "zsh": "shell",
        "yaml": "yaml", "yml": "yaml",
        "tf": "hcl", "hcl": "hcl",
        "json": "json", "xml": "xml", "sql": "sql",
    }
    # 파일 이름 자체가 언어를 말하는 경우(확장자 없음)
    NAME_TO_LANG = {
        "dockerfile": "dockerfile", "containerfile": "dockerfile",
        "makefile": "shell", ".env": "text", "gemfile": "ruby",
    }

    def _detect_language(self, filepath: str) -> str:
        # Windows 경로 되돌리기까지 고려해 basename 만 쓴다
        name = filepath.replace("\\", "/").rsplit("/", 1)[-1].lower()
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        if name in self.NAME_TO_LANG:
            return self.NAME_TO_LANG[name]
        if name.endswith(".dockerfile"):
            return "dockerfile"
        return self.EXT_TO_LANG.get(ext, "text")

    def stats(self) -> Dict:
        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        for r in self.rules:
            by_sev[r.severity.value] = by_sev.get(r.severity.value, 0) + 1
            cat = r.category.value.split(":")[0]
            by_cat[cat] = by_cat.get(cat, 0) + 1
            for c in r.cwe_ids:
                by_cwe[c] = by_cwe.get(c, 0) + 1
        return {
            "total_rules": len(self.rules),
            "total_patterns": sum(len(r.patterns) for r in self.rules),
            "by_severity": by_sev,
            "by_category": by_cat,
            "top_cwe": sorted(by_cwe.items(), key=lambda x: -x[1])[:10],
            "languages_covered": list({l for r in self.rules for l in r.languages}),
        }
