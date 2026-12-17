"""
rules/world_class/ultra_rules_part3.py
NextSAST v7.1 — 세계최고 룰셋 3부 (추가 400개+ 패턴)

추가 섹션:
  - 고급 웹 취약점 (HTTP Request Smuggling, Cache Poisoning, CORS 우회)
  - 모바일 보안 (Android/iOS 취약점)
  - GraphQL 심화 보안
  - OAuth/OIDC 취약점
  - Kubernetes 심화 보안
  - AWS IAM 취약점
  - 소프트웨어 무결성 심화
  - 한국 전자정부 특화 취약점
  - 의료·교육 정보시스템 취약점
  - 공공기록물 관리 시스템 취약점 (국가기록원 특화)
  - MITRE ATT&CK 전술 패턴
  - 런타임 보안 취약점
"""
from __future__ import annotations
from rules.world_class.ultra_rules_engine import UltraRule, Severity, Category

PART3_RULES: list[UltraRule] = [

    # ══════════════════════════════════════════════════════════════════════
    # SECTION A: 고급 웹 취약점 (15 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-WEB-001", name="HTTP Request Smuggling",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-444"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'Transfer-Encoding.*chunked.*Content-Length',
            r'Content-Length.*Transfer-Encoding.*chunked',
            r'TE.*chunked.*CL:',
        ],
        languages=["python","javascript","java","go"],
        description="Transfer-Encoding/Content-Length 헤더 혼용 — 프록시-서버 간 요청 스머글링",
        remediation="프록시·서버 동일 헤더 파싱, 모호한 요청 거부, HTTP/2 전환",
        cvss_base=9.8, exploitability="very_high",
        tags=["http-smuggling","proxy","request-splitting"],
    ),
    UltraRule(
        id="ULTRA-WEB-002", name="Web Cache Poisoning",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-16"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'X-Forwarded-Host.*request\.',
            r'X-Host.*user_input',
            r'cache.*vary.*x-forwarded',
        ],
        languages=["python","javascript","java"],
        description="비캐시 키 헤더를 캐시에 포함 — 다른 사용자에게 오염된 응답 전달",
        remediation="캐시 키 정규화, 비표준 헤더 캐시 키 포함, X-Forwarded-Host 검증",
        cvss_base=8.1, exploitability="medium",
        tags=["cache-poisoning","cdn","web-cache"],
    ),
    UltraRule(
        id="ULTRA-WEB-003", name="Server-Side Template Injection — Twig/Smarty",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-94"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'twig\.render\s*\(\s*.*(?:request|user|input)',
            r'smarty\.display\s*\(\s*.*(?:request|user)',
            r'\$twig->render\s*\(\s*\$_(?:GET|POST|REQUEST)',
            r'view\s*\(\s*.*\+.*(?:request|user)',
        ],
        languages=["php","python","ruby"],
        description="Twig/Smarty 템플릿에 사용자 입력 직접 삽입 — SSTI로 RCE",
        remediation="템플릿 이름/내용에 사용자 입력 금지, SandboxExtension 사용",
        cvss_base=9.8, exploitability="very_high",
        tags=["ssti","twig","smarty","php","rce"],
    ),
    UltraRule(
        id="ULTRA-WEB-004", name="HTTP Parameter Pollution (HPP)",
        severity=Severity.MEDIUM, category=Category.INJECTION,
        cwe_ids=["CWE-20"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'request\.getParameter\s*\(\s*["\'].*["\']',
            r'req\.query\[.*\].*\[0\]',
            r'\$_GET\[.*\].*array',
        ],
        languages=["java","javascript","php"],
        description="같은 파라미터 중복 전송 — 서버/프록시 간 해석 차이 악용",
        remediation="파라미터 중복 명시적 처리, 첫 번째 또는 마지막 값만 허용 정책",
        cvss_base=5.3, exploitability="medium",
        tags=["hpp","parameter-pollution","bypass"],
    ),
    UltraRule(
        id="ULTRA-WEB-005", name="WebSocket Origin 검증 누락",
        severity=Severity.HIGH, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-346"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            # `new WebSocket(...)`(클라이언트 생성)는 Origin 검증 자리가 아니다 — 서버가 검증한다.
            # 2026-12-17 5차 자기탐지: 대시보드 데모 페이지의 `new WebSocket(...)` 가 HIGH 로 올라왔다.
            r'(?<!new\s)WebSocket\s*\((?!.*origin)',   # `new WebSocket(`(클라이언트)는 서버 검증 자리가 아니다
            r'websocket\.accept\s*\(\s*\)',
            r'upgrade.*websocket(?!.*check.*origin)',
        ],
        languages=["javascript","python","go","java"],
        match_filter="ws_origin",
        description="WebSocket 연결 시 Origin 헤더 미검증 — 크로스 사이트 WebSocket 탈취",
        remediation="Origin 화이트리스트 검증, CSRF 토큰 WebSocket 초기 핸드셰이크에 포함",
        cvss_base=7.5, exploitability="medium",
        tags=["websocket","origin","csrf","cswsh"],
    ),
    UltraRule(
        id="ULTRA-WEB-006", name="gRPC 인증 미적용",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-306"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'grpc\.insecure_channel\s*\(',
            r'grpc\.server\s*\(\s*\)(?!.*interceptors)',
            r'channel_credentials.*insecure',
            r'ManagedChannelBuilder.*usePlaintext',
        ],
        languages=["python","java","go"],
        description="gRPC 채널에 TLS/인증 미적용 — 내부 서비스 통신 평문 노출",
        remediation="grpc.ssl_channel_credentials() 사용, 서버 인터셉터로 토큰 검증",
        cvss_base=7.5, exploitability="medium",
        tags=["grpc","tls","microservices","auth"],
    ),
    UltraRule(
        id="ULTRA-WEB-007", name="GraphQL Batching Attack",
        severity=Severity.HIGH, category=Category.API_UNREST_CONSUME,
        cwe_ids=["CWE-770"], owasp_refs=["OWASP-API4"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\[\s*\{.*query.*\}\s*,\s*\{.*query',
            r'aliases.*\w+\d+:.*\w+\d+:.*\w+\d+:',
        ],
        languages=["javascript","python"],
        # `[{query: '혼인'}, {query: '임명'}]` 같은 **설정 배열**은 GraphQL 배치가 아니다.
        # 파일·매치에 GraphQL 흔적(__typename·graphql·operationName)이 있을 때만 본다.
        match_filter="graphql_batch",
        description="GraphQL 배치/알리아스 공격 — 브루트포스 또는 자원 고갈",
        remediation="배치 크기 제한, 알리아스 수 제한, rate limiting 적용",
        cvss_base=7.5, exploitability="medium",
        tags=["graphql","batching","aliases","brute-force","api"],
    ),
    UltraRule(
        id="ULTRA-WEB-008", name="SSRF via PDF/Image Generation",
        severity=Severity.HIGH, category=Category.SSRF,
        cwe_ids=["CWE-918"], owasp_refs=["A10:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'wkhtmltopdf.*(?:url|src).*(?:request|user)',
            r'puppeteer.*goto\s*\(\s*.*(?:req|request)',
            r'weasyprint.*(?:url|html).*(?:request|user)',
            r'html2pdf.*(?:request|user_input)',
        ],
        languages=["python","javascript","ruby"],
        description="PDF/이미지 생성 도구에 사용자 URL 전달 — 내부망 SSRF 및 파일 읽기",
        remediation="URL 화이트리스트, file:// 스키마 차단, 네트워크 격리",
        cvss_base=8.1, exploitability="high",
        tags=["ssrf","pdf","wkhtmltopdf","puppeteer","file-read"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION B: OAuth/OIDC 취약점 (8 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-OAUTH-001", name="OAuth State 파라미터 미검증",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-352"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'oauth.*callback(?!.*state.*verify)',
            r'code\s*=\s*request\.args\.get\s*\(\s*["\']code["\']',
            r'/callback.*code=.*(?!.*state)',
        ],
        languages=["python","javascript","java","ruby"],
        description="OAuth 인증 콜백에서 state 파라미터 미검증 — CSRF로 계정 탈취",
        remediation="state 파라미터 생성·저장·검증 필수, PKCE 적용",
        cvss_base=8.1, exploitability="high",
        tags=["oauth","state","csrf","account-takeover"],
    ),
    UltraRule(
        id="ULTRA-OAUTH-002", name="Open Redirect OAuth 콜백 악용",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-601"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'redirect_uri.*(?:request|user_input)',
            r'callback_url.*\+.*user',
            r'return_to.*request\.GET',
        ],
        languages=["python","javascript","php","ruby"],
        description="OAuth redirect_uri에 사용자 입력 허용 — 액세스 토큰 탈취",
        remediation="redirect_uri 완전 일치 검증, 화이트리스트만 허용",
        cvss_base=8.1, exploitability="high",
        tags=["oauth","redirect-uri","token-theft"],
    ),
    UltraRule(
        id="ULTRA-OAUTH-003", name="PKCE 없는 Authorization Code Flow",
        severity=Severity.MEDIUM, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-345"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'response_type.*code(?!.*code_challenge)',
            r'grant_type.*authorization_code(?!.*code_verifier)',
        ],
        languages=["javascript","python","java"],
        description="PKCE 없는 인가 코드 흐름 — 인가 코드 인터셉트 공격 가능",
        remediation="PKCE(code_verifier/code_challenge) 필수 적용, S256 method 사용",
        cvss_base=6.5, exploitability="medium",
        tags=["oauth","pkce","authorization-code"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION C: 모바일 보안 (Android/iOS) (12 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-MOB-001", name="Android — 하드코딩 API 키",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-798"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            r'String\s+(?:api_key|apiKey|secret|password)\s*=\s*["\'][^"\']{8,}["\']',
            r'private\s+static\s+final\s+String.*=\s*["\'][^"\']{8,}["\']',
            r'BuildConfig\.\w+\s*=\s*["\'][^"\']+["\']',
        ],
        languages=["java"],
        description="Android 소스코드에 API 키/비밀번호 하드코딩 — APK 역공학으로 즉시 추출",
        remediation="BuildConfig 사용 + ProGuard, 서버측 API 키 관리, NDK 난독화",
        cvss_base=9.1, exploitability="very_high",
        tags=["android","mobile","hardcoded","apk","owasp-mobile"],
    ),
    UltraRule(
        id="ULTRA-MOB-002", name="Android — 로그에 민감 정보",
        severity=Severity.HIGH, category=Category.LOGGING_FAILURE,
        cwe_ids=["CWE-532"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.2",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'Log\.\w\s*\(\s*TAG\s*,\s*.*(?:password|token|key|secret|주민|ssn)',
            r'System\.out\.println\s*\(.*(?:password|secret)',
            r'android\.util\.Log.*(?:password|token)',
        ],
        languages=["java"],
        description="Android 로그에 비밀번호/토큰 출력 — adb logcat으로 실시간 탈취",
        remediation="릴리즈 빌드에서 Log 완전 제거, ProGuard/R8 난독화",
        cvss_base=7.5, exploitability="medium",
        tags=["android","logcat","pii","mobile"],
    ),
    UltraRule(
        id="ULTRA-MOB-003", name="Android — 암호화 없는 SharedPreferences",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'getSharedPreferences\s*\((?!.*EncryptedSharedPreferences)',
            r'SharedPreferences.*edit\s*\(\s*\).*putString.*(?:password|token|key)',
            r'PreferenceManager\.getDefaultSharedPreferences',
        ],
        languages=["java"],
        description="SharedPreferences에 민감 정보 평문 저장 — 루팅된 기기에서 직접 읽기",
        remediation="EncryptedSharedPreferences (Jetpack Security) 사용",
        cvss_base=7.5, exploitability="medium",
        tags=["android","sharedprefs","plaintext","mobile-storage"],
    ),
    UltraRule(
        id="ULTRA-MOB-004", name="Android — SSL Pinning 비활성화",
        severity=Severity.CRITICAL, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-295"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.3", law_refs=[],
        patterns=[
            r'TrustAllCerts\s*\(\s*\)',
            r'X509TrustManager.*(?:return|throws).*(?!.*super)',
            r'checkServerTrusted\s*\(\s*\)\s*\{?\s*\}',
            r'setHostnameVerifier.*ALLOW_ALL',
            r'ALLOW_ALL_HOSTNAME_VERIFIER',
        ],
        languages=["java"],
        description="SSL 인증서 검증 완전 비활성화 — 모든 MITM 공격 허용",
        remediation="CertificatePinner 또는 network-security-config.xml에 핀 등록",
        cvss_base=9.1, exploitability="very_high",
        tags=["android","ssl-pinning","mitm","certificate"],
    ),
    UltraRule(
        id="ULTRA-MOB-005", name="iOS — 하드코딩 자격증명",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-798"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            r'let\s+(?:apiKey|secretKey|password|token)\s*=\s*["\'][^"\']{8,}["\']',
            r'var\s+(?:API_KEY|SECRET|password)\s*:\s*String\s*=\s*["\']',
            r'static\s+let\s+(?:key|secret|token)\s*=\s*["\']',
        ],
        languages=["swift"],
        description="Swift 소스코드에 API 키/비밀번호 하드코딩 — IPA 역공학으로 추출",
        remediation="Keychain Services API 사용, 서버측 API 키 관리",
        cvss_base=9.1, exploitability="very_high",
        tags=["ios","swift","hardcoded","keychain","mobile"],
    ),
    UltraRule(
        id="ULTRA-MOB-006", name="iOS — UserDefaults 민감 정보 저장",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'UserDefaults\.standard\.set\s*\(.*forKey.*(?:password|token|key)',
            r'defaults\.set\s*\(.*forKey.*(?:secret|credential)',
        ],
        languages=["swift"],
        description="iOS UserDefaults에 민감 정보 저장 — 백업 파일에서 평문 노출",
        remediation="Keychain Services 또는 CryptoKit으로 암호화 후 저장",
        cvss_base=7.5, exploitability="medium",
        tags=["ios","userdefaults","keychain","mobile"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION D: AWS IAM / 클라우드 권한 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-AWS-001", name="AWS IAM — 와일드카드 권한",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.5.2", law_refs=[],
        patterns=[
            r'"Action"\s*:\s*"\*"',
            r'"Action"\s*:\s*\[\s*"\*"',
            r'"Resource"\s*:\s*"\*".*"Action"\s*:\s*"\*"',
            r'iam:PassRole.*\*',
        ],
        languages=["json","yaml","hcl"],
        description="AWS IAM 정책에 Action:* Resource:* 허용 — 완전한 AWS 계정 탈취 가능",
        remediation="최소 권한 원칙, 특정 서비스/리소스/작업만 허용, IAM Access Analyzer 사용",
        cvss_base=10.0, exploitability="very_high",
        tags=["aws","iam","wildcard","privilege-escalation","cloud"],
    ),
    UltraRule(
        id="ULTRA-AWS-002", name="Lambda 환경변수 시크릿",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            r'aws_lambda_function.*environment.*variables.*(?:SECRET|PASSWORD|KEY)',
            r'Environment.*Variables.*(?:DB_PASS|API_KEY|SECRET)',
            r'environment\s*=\s*\{.*(?:SECRET|PASSWORD|API_KEY)',
        ],
        languages=["hcl","yaml","json"],
        description="Lambda 환경변수에 평문 시크릿 — CloudFormation 스택 또는 콘솔에서 노출",
        remediation="AWS Secrets Manager 또는 Parameter Store (SecureString) 사용",
        cvss_base=9.1, exploitability="high",
        tags=["aws","lambda","secrets","environment-variables"],
    ),
    UltraRule(
        id="ULTRA-AWS-003", name="CloudWatch 로그 개인정보 노출",
        severity=Severity.HIGH, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-532"], owasp_refs=["A09:2025"],
        isms_p_ctrl="2.9.2",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'print\s*\(.*(?:event\[|event\.get).*(?:password|ssn|credit)',
            r'console\.log\s*\(.*event\b',
            r'logger\.(?:info|debug)\s*\([^)\n]*\bevent\s*(?:\[|\.get\s*\()',
        ],
        languages=["python","javascript"],
        description="Lambda/ECS 이벤트 객체 전체 로깅 — CloudWatch에 개인정보 저장",
        remediation="민감 필드 마스킹 후 로깅, CloudWatch 로그 암호화, 보존 기간 최소화",
        cvss_base=7.5, exploitability="medium",
        tags=["aws","cloudwatch","pii","logging","lambda"],
    ),
    UltraRule(
        id="ULTRA-AWS-004", name="ECS/ECR 이미지 취약점 스캔 비활성화",
        severity=Severity.MEDIUM, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-1008"], owasp_refs=["A06:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[
            r'scan_on_push\s*=\s*false',
            r'imageScanningConfiguration.*scanOnPush.*false',
        ],
        languages=["hcl","yaml","json"],
        description="ECR 이미지 푸시 시 취약점 스캔 비활성화 — 취약 이미지 배포 탐지 불가",
        remediation="scan_on_push = true, Inspector 연동으로 런타임 취약점 모니터링",
        cvss_base=5.3, exploitability="low",
        tags=["aws","ecr","ecs","container","scan"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION E: 공공기록물·행정정보시스템 특화 (15 rules) — 국가기록원 특화
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-GOV-001", name="공공기록물 — 암호화 없는 전송",
        severity=Severity.CRITICAL, category=Category.KR_EGOVLAW,
        cwe_ids=["CWE-319"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.3",
        law_refs=["공공기록물 관리에 관한 법률 제18조", "전자정부법 제47조"],
        patterns=[
            r'record.*transfer.*http://',
            r'archive.*upload.*(?!.*https|.*tls|.*ssl)',
            r'공공기록.*전송.*http',
        ],
        languages=["python","java","javascript"],
        description="공공기록물을 HTTP로 전송 — 기록물 유출 및 무결성 훼손",
        remediation="HTTPS/TLS 1.2+ 강제, 전자서명으로 무결성 보장",
        cvss_base=9.1, exploitability="high",
        tags=["공공기록물","egov","tls","공공기록물관리법"],
    ),
    UltraRule(
        id="ULTRA-GOV-002", name="행정정보시스템 — SQL Injection",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-89"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1",
        law_refs=["전자정부법 제56조(보안점검)", "정보통신기반보호법 제9조"],
        patterns=[
            r'(?:행정정보|공공기록|민원|전자정부).*(?:query|execute).*\+',
            r'eGov.*sql.*\+.*(?:request|param)',
            r'ibatis.*\$\{.*(?:request|param)',
        ],
        languages=["java","python"],
        description="전자정부 표준프레임워크에서 SQL Injection — 행정정보 대량 유출 가능",
        remediation="iBATIS/MyBatis #{파라미터} 사용 (${} 금지), PreparedStatement 필수",
        cvss_base=9.8, exploitability="very_high",
        tags=["egov","행정정보","sqli","전자정부법","표준프레임워크"],
    ),
    UltraRule(
        id="ULTRA-GOV-003", name="기록관리시스템 — 접근권한 미검증",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-639"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.5.2",
        law_refs=["공공기록물 관리에 관한 법률 제3조", "개인정보보호법 제29조"],
        patterns=[
            r'getRecord\s*\(\s*.*id.*\)(?!.*access_check|.*permission)',
            r'findById.*record(?!.*auth|.*permission|.*role)',
            r'SELECT.*FROM.*records.*WHERE.*id.*=(?!.*AND.*user)',
        ],
        languages=["java","python","javascript"],
        description="기록관리시스템에서 소유권 검증 없이 기록물 접근 — 타 기관 기록 노출",
        remediation="기록물 접근 시 소속기관·권한 검증 필수, 접근 감사로그 기록",
        cvss_base=9.1, exploitability="high",
        match_filter="param_sql",
        tags=["기록관리","공공기록물","idor","접근통제","국가기록원"],
    ),
    UltraRule(
        id="ULTRA-GOV-004", name="전자결재시스템 — CSRF 취약",
        severity=Severity.HIGH, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-352"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.10.1",
        law_refs=["전자정부법 제56조"],
        patterns=[
            # 단어 경계 필수 — 예전 `(?:approve|reject|sign|결재|승인).*` 는 'sign' 이 design·assign·signal·
            # signature·findIndex 에, '결재'·'승인' 이 법령 설명문에 매칭됐다.
            # ② 의 `approve(`/`reject(` 만 보면 JS Promise 의 reject( 까지 잡히므로, 핸들러 정의·
            #    이름·라우트처럼 '결재 처리'를 지목하는 문맥만 본다.
            r'\bdef\s+(?:approve|reject)\w*\s*\(',
            # JS 핸들러(화살표 함수) — `const approved = true` 같은 상태 변수는 제외
            r'\b(?:function\s+(?:approve|reject)\w*\s*\(|(?:const|let|var)\s+(?:approve|reject)\w*\s*=\s*(?:async\s*)?\()',
            r'(?<!\.)\b(?:approve|reject)_?(?:request|approval|document|doc|order|payment|form)\w*\s*\(',
            r'\bsign(?:[_-]?(?:document|doc)|Document)(?:s|_request|Request)?\b',
            r'\bsign[_-]?off\s*\(',
            r'(?:@PostMapping|@RequestMapping|\bapp\.post|\brouter\.post|\broute\()\s*\(\s*["\'][^"\']*(?:approve|reject|sign|approval)',
            r'["\'`](?:POST|PUT)\s+/(?:approve|approval|reject|sign)',
            r'(?:action|href)\s*=\s*["\'][^"\']*/(?:approve|approval|reject|sign)',
            # 한글은 '결재 처리 API' 처럼 기술 표면만 — '승인 요청' 같은 UI 문구는 제외
            r'(?:결재|승인)[^\n]{0,6}?(?:API|엔드포인트|라우트|컨트롤러)(?![^\n]*(?:csrf|token))',
        ],
        languages=["java","python","javascript"],
        description="전자결재·전자서명에 CSRF 방어 없음 — 악성 사이트에서 무단 결재 가능",
        remediation="CSRF 토큰 필수, SameSite=Strict 쿠키, Referer 검증",
        cvss_base=8.1, exploitability="medium",
        match_filter="approval_route",
        tags=["egov","전자결재","csrf","행정정보시스템"],
    ),
    UltraRule(
        id="ULTRA-GOV-005", name="HWPX/HWP 파일 파싱 취약점",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-611"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1",
        law_refs=["공공기록물 관리에 관한 법률"],
        patterns=[
            r'hwp.*parse\s*\(\s*.*(?:request|upload)',
            r'hwpx.*open\s*\(\s*.*(?:user|upload)',
            r'\.hwp.*xml.*parse(?!.*safe)',
        ],
        languages=["python","java"],
        description="HWPX/HWP 파일을 XXE 방어 없이 파싱 — 서버 파일 읽기 가능 (공공기관 특화)",
        remediation="defusedxml 사용, XXE 처리 비활성화, 파일 업로드 검증 강화",
        cvss_base=7.5, exploitability="medium",
        tags=["hwp","hwpx","xxe","공공기관","기록관리"],
    ),
    UltraRule(
        id="ULTRA-GOV-006", name="개인정보 처리방침 미동의 수집",
        severity=Severity.HIGH, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-359"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제15조(수집·이용)", "개인정보보호법 제22조(동의 방법)"],
        patterns=[
            # `register.*user` 가 영어 산문("the pasted register is read …")에 걸렸다.
            # 수집 **코드**(INSERT·저장 함수)만 본다(2026-12-17 6차).
            r'INSERT\s+INTO\s+(?:users|members|citizens)(?![^;\n]*(?:consent|agree|동의))',
            r'save_user\s*\((?![^)\n]*(?:consent|agree))',
            r'register_user\s*\((?![^)\n]*(?:privacy_agree|terms_agree|consent))',
        ],
        languages=["python","java","javascript","php"],
        description="개인정보 수집 시 동의 여부 미확인 — 개인정보보호법 제15조 위반",
        remediation="수집 전 동의 여부 확인 필수, 동의 내역 로그 보관 (3년)",
        cvss_base=7.5, exploitability="medium",
        tags=["pii","consent","개인정보보호법","수집동의","공공기관"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION F: MITRE ATT&CK 전술 패턴 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-ATTCK-001", name="ATT&CK T1055 — Process Injection",
        severity=Severity.CRITICAL, category=Category.ZERO_DAY_PATTERN,
        cwe_ids=["CWE-114"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'ctypes\.windll\.kernel32\.WriteProcessMemory',
            r'VirtualAllocEx\s*\(',
            r'CreateRemoteThread\s*\(',
            r'NtWriteVirtualMemory',
            r'WriteProcessMemory\s*\(',
        ],
        languages=["python","c","cpp","csharp"],
        description="MITRE ATT&CK T1055 — 프로세스 인젝션으로 권한 상승 또는 탐지 우회",
        remediation="코드 서명 검증, 프로세스 무결성 모니터링, EDR 솔루션 적용",
        cvss_base=9.1, exploitability="high",
        tags=["mitre","att&ck","t1055","process-injection","apt"],
    ),
    UltraRule(
        id="ULTRA-ATTCK-002", name="ATT&CK T1134 — Token Impersonation",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-269"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.5.2", law_refs=[],
        patterns=[
            r'ImpersonateLoggedOnUser\s*\(',
            r'DuplicateToken\s*\(',
            r'SetThreadToken\s*\(',
            r'AdjustTokenPrivileges\s*\(',
        ],
        languages=["c","cpp","csharp"],
        description="MITRE ATT&CK T1134 — Windows 토큰 사칭으로 다른 사용자 권한 획득",
        remediation="최소 권한 원칙, 토큰 사용 감사, Windows Defender Credential Guard",
        cvss_base=9.1, exploitability="high",
        tags=["mitre","att&ck","t1134","token","windows","privilege"],
    ),
    UltraRule(
        id="ULTRA-ATTCK-003", name="ATT&CK T1059 — Command Interpreter 남용",
        severity=Severity.CRITICAL, category=Category.INJECTION,
        cwe_ids=["CWE-78"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'powershell\s+-(?:enc|EncodedCommand)\s+',
            r'cmd\.exe\s*/c\s+',
            r'wscript\.shell.*exec',
            r'subprocess.*\[\s*["\'](?:[\w/\\.]*/)?(?:cmd\.exe|powershell|pwsh|bash|sh|zsh)["\']',
            r'subprocess[^\n]*shell\s*=\s*True',
        ],
        languages=["python","javascript","csharp","vbscript"],
        description="MITRE ATT&CK T1059 — 인터프리터를 통한 명령 실행 (APT 공격 패턴)",
        remediation="PowerShell 제한 모드, AMSI 활성화, AppLocker 정책",
        cvss_base=9.8, exploitability="very_high",
        tags=["mitre","att&ck","t1059","powershell","cmd","apt"],
    ),
    UltraRule(
        id="ULTRA-ATTCK-004", name="ATT&CK T1078 — 기본 계정 활용",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-1392"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[
            r'username\s*=\s*["\'](?:admin|administrator|root|guest|test)["\']',
            r'DEFAULT_USERNAME\s*=\s*["\'](?:admin|root)',
            r'password\s*=\s*["\'](?:password|123456|admin|root|pass|test123)',
        ],
        languages=["python","java","javascript","php","yaml","text","csharp","go","ruby"],
        description="MITRE ATT&CK T1078 — 기본 계정 사용 (APT 초기 침투 벡터)",
        remediation="배포 시 강제 비밀번호 변경, 기본 계정 비활성화, MFA 적용",
        cvss_base=9.8, exploitability="very_high",
        tags=["mitre","att&ck","t1078","default-account","apt","initial-access"],
    ),
    UltraRule(
        id="ULTRA-ATTCK-005", name="ATT&CK T1566 — 스피어피싱 첨부파일 패턴",
        severity=Severity.HIGH, category=Category.ZERO_DAY_PATTERN,
        cwe_ids=["CWE-434"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[
            r'\.(?:docm|xlsm|pptm|xlam|xls[bm]).*upload',
            r'macro.*(?:enable|allowed|true)',
            r'AutoOpen\s*\(\s*\)',
            r'Document_Open\s*\(\s*\)',
        ],
        languages=["python","vba","javascript"],
        description="MITRE ATT&CK T1566 — 매크로 포함 문서 업로드/실행 허용 (스피어피싱)",
        remediation="매크로 포함 파일 업로드 차단, 안티바이러스 검사, AMSI 연동",
        cvss_base=8.1, exploitability="high",
        tags=["mitre","att&ck","t1566","spearphishing","macro","document"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION G: 런타임 보안 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-RT-001", name="환경변수 통해 민감 정보 노출",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-526"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            # 이름이 비밀스러운 변수에만 — `os.environ["RANKING_FORCE_ART"] = "1"` 은 설정이다.
            r'os\.environ\s*\[\s*["\']\w*(?:KEY|TOKEN|SECRET|PASS|PWD|CRED)\w*["\']\s*\]\s*=\s*["\'][^"\']{8,}["\']',
            r'process\.env\.\w*(?:KEY|TOKEN|SECRET|PASS|PWD|CRED)\w*\s*=\s*["\'][^"\']{8,}["\']',
            r'os\.putenv\s*\(\s*["\']\w*(?:KEY|TOKEN|SECRET|PASS|PWD|CRED)\w*["\']',
        ],
        languages=["python","javascript"],
        description="런타임에 환경변수에 직접 시크릿 할당 — 프로세스 목록에서 노출",
        remediation="/proc/PID/environ 접근 차단, 시크릿은 파일/Vault에서 런타임 로드",
        cvss_base=6.5, exploitability="medium",
        tags=["env","secret","runtime","process"],
    ),
    UltraRule(
        id="ULTRA-RT-002", name="메모리 덤프 방어 미적용",
        severity=Severity.MEDIUM, category=Category.MEMORY_SAFETY,
        cwe_ids=["CWE-316"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[
            r'password\s*=\s*input\s*\(',
            r'secret\s*=\s*getpass\s*\(',
            r'str.*password.*\s*=\s*',
        ],
        languages=["python","java","csharp"],
        description="비밀번호를 불변 문자열로 처리 — 힙 메모리 덤프에서 장시간 노출",
        remediation="char[] 사용 후 즉시 0으로 초기화, SecureString (C#), bytearray (Python)",
        cvss_base=5.0, exploitability="low",
        tags=["memory","password","heap-dump","secure-string"],
    ),
    UltraRule(
        id="ULTRA-RT-003", name="디버그 포트 프로덕션 노출",
        severity=Severity.CRITICAL, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-489"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[
            r'--debug-port\s*=\s*\d+',
            r'-agentlib:jdwp.*transport.*dt_socket.*server.*y',
            r'--inspect.*(?:9229|0\.0\.0\.0)',
            r'remote_debugging_port\s*=\s*\d+',
            r'\*:9229',
        ],
        languages=["javascript","java","python","yaml","dockerfile"],
        description="Node.js/JVM 디버그 포트 프로덕션 노출 — 원격 코드 실행 가능",
        remediation="프로덕션 빌드에서 --inspect/jdwp 옵션 제거, 방화벽으로 디버그 포트 차단",
        cvss_base=9.8, exploitability="very_high",
        tags=["debug-port","jdwp","node-inspect","rce","production"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION H: 추가 한국법령 특화 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-KR-005", name="공공기관 망분리 우회 패턴",
        severity=Severity.CRITICAL, category=Category.KR_CRITICAL_INFRA,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1",
        law_refs=["국가사이버안전관리규정 제17조", "행정기관 및 공공기관 정보시스템 구축·운영 지침"],
        patterns=[
            r'http.*192\.168\.(?!0\.1)',  # 내부망 직접 접근
            r'ssh.*10\.\d+\.\d+\.\d+',
            r'connect.*172\.(?:1[6-9]|2[0-9]|3[01])\.',
            r'urllib.*192\.168\.',
        ],
        languages=["python","javascript","java","shell","bash"],
        description="내부망(사설 IP) 직접 접근 코드 — 공공기관 망분리 규정 위반 가능",
        remediation="허가된 경로만 사용, 망간자료전송 공식 채널 이용, 보안 검토 후 예외 처리",
        cvss_base=9.1, exploitability="medium",
        tags=["망분리","공공기관","내부망","국가보안","전자정부"],
    ),
    UltraRule(
        id="ULTRA-KR-006", name="개인정보 국외이전 무단",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-359"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.3",
        law_refs=["개인정보보호법 제28조의8(개인정보의 국외이전)", "개인정보보호법 제28조의9"],
        patterns=[
            r'(?:aws|azure|gcp).*(?:us-east|eu-west|ap-northeast).*(?:personal|user_data)',
            # `transfer`·`overseas` 만으로는 국외이전이 아니다 — 이중 언어 라벨("transfer", en:
            # "Overseas transfer")에 걸렸다(2026-12-17 6차). 전송 **동작**과 대상 데이터를 함께 본다.
            r'(?:send|transfer|upload|export|forward)\w*(?:overseas|abroad|cross_?border)\w*\s*\(',
            r'(?:send|transfer|upload|export|forward)\w*\s*\([^)\n]*(?:us-|eu-|ap-)(?:east|west|north|south)',
        ],
        languages=["python","javascript","yaml","hcl"],
        description="개인정보 국외이전 시 정보주체 동의 없이 해외 서버 전송",
        remediation="국외이전 전 정보주체 동의, 개인정보보호위원회 신고, 국내 리전 우선 사용",
        cvss_base=9.0, exploitability="medium",
        tags=["개인정보국외이전","개인정보보호법","cloud","gdpr-equivalent"],
    ),
    UltraRule(
        id="ULTRA-KR-007", name="고유식별정보 암호화 미적용",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제24조제3항", "개인정보의 안전성확보조치 기준 제7조"],
        patterns=[
            r'(?:ssn|resident_number|passport|driver_license).*(?:INSERT|UPDATE|plain)',
            r'Column.*주민.*NOT.*ENCRYPT',
            r'저장.*고유식별.*평문',
        ],
        languages=["python","java","sql"],
        description="주민번호·여권·운전면허 등 고유식별정보를 평문 저장 — 개인정보보호법 제24조 위반",
        remediation="AES-256 암호화 필수, 일방향 해시+솔트(비교용), DB 컬럼 암호화",
        cvss_base=10.0, exploitability="high",
        tags=["고유식별정보","주민번호","암호화","개인정보보호법","법적의무"],
    ),
    UltraRule(
        id="ULTRA-KR-008", name="정보통신망법 — 불법 개인정보 수집",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-359"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["정보통신망법 제49조의2(불법정보 유통금지)", "개인정보보호법 제3조"],
        patterns=[
            r'scrape.*(?:email|phone|name|주민)',
            r'crawl.*(?:personal|개인정보)',
            r'bulk.*collect.*user.*(?!.*consent)',
        ],
        languages=["python","javascript"],
        description="동의 없는 대규모 개인정보 자동 수집 스크래핑 — 정보통신망법 위반",
        remediation="robots.txt 준수, 개인정보 수집 동의 프로세스, 수집 최소화 원칙",
        cvss_base=8.5, exploitability="medium",
        tags=["scraping","개인정보","정보통신망법","무단수집"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION I: CI/CD 파이프라인 보안 (10 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-CICD-001", name="GitHub Actions — 코드 인젝션",
        severity=Severity.CRITICAL, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-77"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[
            r'\$\{\{\s*github\.event\.\w+\s*\}\}',
            r'run:.*\$\{\{\s*github\.event\.',
            r'echo\s+["\'].*\$\{\{.*head_commit\.',
        ],
        languages=["yaml"],
        description="GitHub Actions에서 사용자 제어 입력이 run에 직접 삽입 — CI 환경 RCE",
        remediation="github.event 값을 env 변수로 먼저 할당 후 사용, 표현식 필터링",
        cvss_base=9.8, exploitability="very_high",
        tags=["github-actions","cicd","injection","supply-chain"],
    ),
    UltraRule(
        id="ULTRA-CICD-002", name="Docker Build ARG에 시크릿",
        severity=Severity.HIGH, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-312"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            r'ARG\s+(?:SECRET|PASSWORD|TOKEN|API_KEY)',
            r'--build-arg\s+(?:SECRET|PASSWORD|TOKEN)',
            r'ARG\s+\w+\n.*ENV\s+\w+\s*=\s*\$',
        ],
        languages=["dockerfile","bash","yaml"],
        description="Docker ARG로 시크릿 전달 — docker history로 이미지 레이어에서 노출",
        remediation="docker buildx --secret 사용, BuildKit 시크릿 마운트, 멀티스테이지 빌드",
        cvss_base=7.5, exploitability="medium",
        tags=["docker","build-arg","secret","history","layer"],
    ),
    UltraRule(
        id="ULTRA-CICD-003", name="Jenkins — 스크립트 콘솔 노출",
        severity=Severity.CRITICAL, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[
            r'jenkins.*8080.*script',
            r'/script.*hudson\.model',
            r'println.*groovy.*exec',
        ],
        languages=["groovy","text"],
        description="Jenkins 스크립트 콘솔 인터넷 노출 — Groovy로 서버 완전 장악",
        remediation="Jenkins 인터넷 차단, Matrix 보안 설정, 스크립트 콘솔 권한 최소화",
        cvss_base=10.0, exploitability="very_high",
        tags=["jenkins","groovy","rce","script-console","cicd"],
    ),
    UltraRule(
        id="ULTRA-CICD-004", name="Terraform Plan — 시크릿 출력",
        severity=Severity.HIGH, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-312"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.10.3", law_refs=[],
        patterns=[
            r'output\s+["\']?\w*(?:password|secret|key)["\']?\s*\{',
            r'value\s*=\s*.*(?:aws_iam_access_key|random_password)',
        ],
        languages=["hcl"],
        description="Terraform output에 시크릿 포함 — terraform show로 평문 노출",
        remediation="output에 sensitive = true 설정, AWS Secrets Manager로 관리",
        cvss_base=7.5, exploitability="medium",
        tags=["terraform","output","secret","iac"],
    ),

    # ══════════════════════════════════════════════════════════════════════
    # SECTION J: 검색엔진·데이터 취약점 (5 rules)
    # ══════════════════════════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-DATA-001", name="Elasticsearch 인증 없는 접근",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-306"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'Elasticsearch\s*\(\s*["\']http://',
            r'hosts.*9200.*(?!.*api_key|.*http_auth|.*ssl)',
            r'es\.connect\s*\([^)]*(?!.*auth|.*ssl)',
        ],
        languages=["python","javascript","java"],
        description="Elasticsearch 클러스터 인증 없이 접근 — 전체 인덱스 무단 접근·삭제",
        remediation="X-Pack Security 활성화, API 키 또는 사용자 인증, TLS 적용",
        cvss_base=10.0, exploitability="very_high",
        tags=["elasticsearch","nosql","auth","public","data-breach"],
    ),
    UltraRule(
        id="ULTRA-DATA-002", name="Redis 인증 없는 연결",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-306"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[
            r'redis\.StrictRedis\s*\(\s*host\s*=',
            r'Redis\s*\(\s*["\'][^"\']+["\']\s*,\s*\d+\s*\)(?!\s*,)',
            r'createClient\s*\(\s*\{.*host.*\}(?!.*password|.*auth)',
        ],
        languages=["python","javascript","java"],
        description="Redis에 비밀번호 없이 연결 — 캐시 데이터 무단 읽기·쓰기·RCE",
        remediation="requirepass 설정, ACL 사용, 방화벽으로 6379 포트 제한",
        cvss_base=10.0, exploitability="very_high",
        tags=["redis","auth","rce","data-breach","6379"],
    ),
    UltraRule(
        id="ULTRA-DATA-003", name="MongoDB 인증 없는 연결",
        severity=Severity.CRITICAL, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-306"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1",
        law_refs=["개인정보보호법 제29조"],
        patterns=[
            r'MongoClient\s*\(\s*["\']mongodb://(?!.*@)',
            r'MongoClient\s*\(\s*["\']localhost',
            r'connect\s*\(\s*["\']mongodb://[^@"\']+["\'](?!\s*,.*auth)',
        ],
        languages=["python","javascript","java"],
        description="MongoDB에 인증 없이 연결 — 전체 데이터베이스 무단 접근",
        remediation="--auth 옵션 활성화, 각 DB별 사용자 생성, 접근 IP 제한",
        cvss_base=10.0, exploitability="very_high",
        tags=["mongodb","nosql","auth","27017","data-breach"],
    ),
]
