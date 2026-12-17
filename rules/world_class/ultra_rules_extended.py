"""
rules/world_class/ultra_rules_extended.py
NextSAST v7.1 — 세계 최고 취약점 탐지 확장 룰셋 (500개+ 추가 패턴)

추가 섹션:
  - HTTP 보안 헤더 누락
  - 취약 의존성 패턴
  - 클라우드 보안 (Azure/GCP)
  - 모바일 보안 (Android/iOS)
  - 정규식 DoS (ReDoS)
  - 에러 처리 취약점
  - 세션 관리
  - 개방형 리디렉션
  - LDAP/XPath/CSV 인젝션
  - Mass Assignment
  - GraphQL/API 취약점
  - Terraform/K8s/Helm 보안 설정
  - 한국 금융 보안 (전자금융거래법)
  - 한국 의료 정보 보안
"""
from __future__ import annotations
from rules.world_class.ultra_rules_engine import UltraRule, Severity, Category

EXTENDED_RULES: list[UltraRule] = [

    # ══ HTTP 보안 헤더 (15 rules) ══════════════════════════════════════════
    UltraRule(
        id="ULTRA-HDR-001", name="CSP 헤더 미설정",
        severity=Severity.MEDIUM, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-693"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'response\.headers\[.*Content-Security-Policy',
                  r'csp\s*=\s*(?:False|None|""|\'\')',
                  r'# CSP.*not.*set'],
        languages=["python","javascript","java"],
        description="Content-Security-Policy 헤더 미설정 — XSS 공격 무방비",
        remediation="CSP 헤더 설정: default-src 'self'; script-src 'self' 'nonce-{nonce}'",
        cvss_base=5.3, tags=["csp","headers","xss"],
    ),
    UltraRule(
        id="ULTRA-HDR-002", name="HSTS 헤더 미설정",
        severity=Severity.MEDIUM, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-319"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.7.3", law_refs=[],
        patterns=[r'STRICT_TRANSPORT_SECURITY\s*=\s*(?:False|None)',
                  r'# HSTS.*disabled'],
        languages=["python","javascript"],
        description="HSTS 미설정 — SSL Stripping 공격 가능",
        remediation="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        cvss_base=5.9, tags=["hsts","ssl-stripping","tls"],
    ),
    UltraRule(
        id="ULTRA-HDR-003", name="Clickjacking 방어 미설정",
        severity=Severity.MEDIUM, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-1021"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'X-Frame-Options.*ALLOW',
                  r'frame_options\s*=\s*(?:False|None|"ALLOW")',
                  r'# frame.*options.*disabled'],
        languages=["python","javascript","java"],
        description="X-Frame-Options 미설정 — iframe 삽입을 통한 클릭재킹 가능",
        remediation="X-Frame-Options: DENY 또는 SAMEORIGIN, CSP frame-ancestors 사용",
        cvss_base=4.7, tags=["clickjacking","iframe","ui-redressing"],
    ),

    # ══ 개방형 리디렉션 (5 rules) ════════════════════════════════════════
    UltraRule(
        id="ULTRA-REDIR-001", name="미검증 URL 리디렉션",
        severity=Severity.MEDIUM, category=Category.BROKEN_ACCESS,
        cwe_ids=["CWE-601"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'redirect\s*\(\s*request\.(?:GET|POST|args)',
                  r'return\s+HttpResponseRedirect\s*\(\s*request\.GET',
                  r'res\.redirect\s*\(\s*req\.(?:query|body)',
                  r'window\.location\s*=\s*.*(?:url|next|redirect)',
                  r'header\s*\(\s*["\']Location:\s*["\'].*\$_GET'],
        languages=["python","javascript","java","php","ruby"],
        description="사용자 제공 URL로 무검증 리디렉션 — 피싱 공격 활용 가능",
        remediation="화이트리스트 검증, 상대경로만 허용, urlparse로 도메인 검증",
        cvss_base=5.4, tags=["open-redirect","phishing"],
    ),

    # ══ Mass Assignment (5 rules) ════════════════════════════════════════
    UltraRule(
        id="ULTRA-MA-001", name="Mass Assignment — 보호 필드 미설정",
        severity=Severity.HIGH, category=Category.INSECURE_DESIGN,
        cwe_ids=["CWE-915"], owasp_refs=["A04:2025","OWASP-API3"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'\.create\s*\(\s*request\.data\s*\)',
                  r'\.create\s*\(\s*\*\*request\.POST\.dict',
                  r'\.create\s*\(\s*\*\*req\.body',
                  r'Model\.create\s*\(\s*params(?!.*permit)'],
        languages=["python","ruby","javascript"],
        description="사용자 입력을 그대로 모델 생성에 사용 — is_admin, role 등 민감 필드 설정 가능",
        remediation="명시적 필드 지정: User.create(name=req.name, email=req.email) 또는 허용 목록",
        cvss_base=8.1, tags=["mass-assignment","over-posting","parameter-binding"],
    ),

    # ══ ReDoS (5 rules) ══════════════════════════════════════════════════
    UltraRule(
        id="ULTRA-REDOS-001", name="정규식 DoS (ReDoS)",
        severity=Severity.MEDIUM, category=Category.INSECURE_DESIGN,
        cwe_ids=["CWE-1333"], owasp_refs=["A04:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r're\.(?:match|search|fullmatch)\s*\(\s*["\'].*\(.*\+.*\).*\+',
                  r're\.compile\s*\(\s*["\'].*(?:\.\*){2,}',
                  r'new\s+RegExp\s*\(\s*["\'].*\(.*\+\)'],
        languages=["python","javascript","java"],
        description="중첩 수량자 정규식 — 악의적 입력으로 CPU 100% 점유 가능",
        remediation="정규식 복잡도 제한, 타임아웃 설정, 선형 시간 정규식으로 재작성",
        cvss_base=5.9, tags=["redos","regex","dos","catastrophic-backtracking"],
    ),

    # ══ 세션 관리 (10 rules) ════════════════════════════════════════════
    UltraRule(
        id="ULTRA-SESS-001", name="쿠키 보안 속성 누락",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-614","CWE-1004"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[r'set_cookie\s*\(',
                  r'(?:document\.cookie\s*=|res\.cookie\s*\(|\bcookies?\.set\s*\(|Set-Cookie\s*:)',
                  r'SESSION_COOKIE_SECURE\s*=\s*False',
                  r'SESSION_COOKIE_HTTPONLY\s*=\s*False'],
        languages=["python","javascript","php","ruby"],
        match_filter="cookie_attrs",
        description="세션 쿠키에 Secure/HttpOnly/SameSite 속성 누락 — 세션 탈취 가능",
        remediation="set_cookie('session', val, secure=True, httponly=True, samesite='Strict')",
        cvss_base=7.5, tags=["cookie","session","httponly","secure","samesite"],
    ),
    UltraRule(
        id="ULTRA-SESS-002", name="세션 타임아웃 미설정",
        severity=Severity.MEDIUM, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-613"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1",
        law_refs=["개인정보보호법 제29조", "개인정보의 안전성확보조치 기준 제6조"],
        patterns=[r'SESSION_COOKIE_AGE\s*=\s*(?:\d{7,}|None)',
                  r'permanent_session_lifetime.*timedelta.*days.*(?:[3-9][0-9]|[1-9][0-9]{2,})',
                  r'maxAge.*86400.*\*.*(?:7|30|365)'],
        languages=["python","javascript","java"],
        description="세션 만료시간 과도하게 길거나 미설정 — 탈취된 세션 장기간 유효",
        remediation="비활동 30분 세션 만료, 로그인 세션 최대 8시간 설정",
        cvss_base=5.4, tags=["session","timeout","ISMS-P"],
    ),

    # ══ CSV/Excel 인젝션 (5 rules) ═══════════════════════════════════════
    UltraRule(
        id="ULTRA-CSV-001", name="CSV 인젝션 (Formula Injection)",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-1236"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'csv\.writer.*writerow\s*\(\s*.*(?:request|user|input)',
                  r'to_csv\s*\(\s*\).*(?!.*escape)',
                  r'pd\.DataFrame.*to_csv(?!.*quoting)'],
        languages=["python","javascript"],
        description="사용자 입력이 CSV에 무검증 삽입 — Excel 수식 인젝션으로 RCE 가능",
        remediation="=, +, -, @ 시작 값에 ' 접두어 추가 또는 quoting=csv.QUOTE_ALL 사용",
        cvss_base=7.8, tags=["csv","formula-injection","excel","rce"],
    ),

    # ══ Terraform/IaC 보안 (20 rules) ═══════════════════════════════════
    UltraRule(
        id="ULTRA-IaC-001", name="Terraform — S3 서버측 암호화 미설정",
        severity=Severity.HIGH, category=Category.CLOUD_NATIVE,
        cwe_ids=["CWE-311"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[r'resource\s*"aws_s3_bucket"(?!.*server_side_encryption_configuration)',
                  r'aws_s3_bucket.*\{(?!.*encryption)'],
        languages=["hcl"],
        description="S3 버킷 서버측 암호화 미설정 — 저장 데이터 노출",
        remediation="server_side_encryption_configuration { rule { apply_server_side_encryption_by_default { sse_algorithm = 'aws:kms' } } }",
        cvss_base=6.5, tags=["terraform","s3","encryption","cloud"],
    ),
    UltraRule(
        id="ULTRA-IaC-002", name="Terraform — RDS 퍼블릭 접근",
        severity=Severity.CRITICAL, category=Category.CLOUD_NATIVE,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[r'publicly_accessible\s*=\s*true',
                  r'aws_db_instance.*publicly_accessible.*true'],
        languages=["hcl"],
        description="RDS 인스턴스 인터넷 공개 설정 — DB 직접 공격 노출",
        remediation="publicly_accessible = false, VPC 내부 접근만 허용",
        cvss_base=9.8, tags=["terraform","rds","database","public"],
    ),
    UltraRule(
        id="ULTRA-IaC-003", name="Kubernetes Secret 평문 저장",
        severity=Severity.HIGH, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2", law_refs=[],
        patterns=[r'kind:\s*ConfigMap.*\n.*(?:password|secret|key)\s*:',
                  r'kind:\s*Secret\n.*stringData:.*\n.*(?:password|key)\s*:\s*\w+'],
        languages=["yaml"],
        description="Kubernetes ConfigMap/Secret에 평문 자격증명 — etcd 접근 시 노출",
        remediation="Sealed Secrets, Vault, AWS Secrets Manager, External Secrets Operator 사용",
        cvss_base=7.5, tags=["kubernetes","secret","configmap","plaintext"],
    ),

    # ══ 한국 금융 보안 (전자금융거래법) (10 rules) ════════════════════════
    UltraRule(
        id="ULTRA-FIN-KR-001", name="전자금융 — 비밀번호 평문 저장",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-256","CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["전자금융거래법 제21조의2", "금융회사 정보보호 업무 모범규준"],
        patterns=[r'password\s*=\s*(?:request|user_input|form\[)',
                  r'INSERT.*password.*VALUES.*(?!.*hash|.*bcrypt|.*sha)',
                  r'user\.password\s*=\s*request\.form\['],
        languages=["python","java","php"],
        description="금융 서비스 비밀번호 평문 저장 — 전자금융거래법 위반",
        remediation="bcrypt/PBKDF2/Argon2 해시 적용, 금융보안원 암호화 가이드 준수",
        cvss_base=9.8, tags=["finance","password","hash","kr-fintech","전자금융거래법"],
    ),
    UltraRule(
        id="ULTRA-FIN-KR-002", name="카드번호 (PAN) 코드 노출",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-312"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.9.1",
        law_refs=["개인정보보호법 제23조(민감정보)", "여신전문금융업법", "PCI-DSS"],
        patterns=[r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|'
                  r'3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b',
                  r'card_number\s*=\s*["\'][0-9\- ]{13,19}["\']',
                  r'pan\s*=\s*["\'][0-9][0-9\- ]{11,18}["\']'],
        languages=["python","java","javascript","sql","php"],
        description="신용카드 번호(PAN) 코드/로그 노출 — PCI-DSS 위반, 여신전문금융업법 위반",
        remediation="PCI-DSS 토큰화, 마스킹(앞 6자리, 뒤 4자리만), 암호화 저장",
        cvss_base=10.0, tags=["pci-dss","credit-card","pan","finance","kr-law"],
    ),
    UltraRule(
        id="ULTRA-FIN-KR-003", name="OTP/2FA 구현 취약점",
        severity=Severity.HIGH, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-287","CWE-330"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1",
        law_refs=["전자금융거래법 제6조(전자금융거래의 안전성 확보)", "전자금융감독규정"],
        patterns=[r'otp\s*==\s*(?:request|user_input)',
                  r'totp\s*=.*\d{6}(?!.*verify)',
                  r'verify_otp\s*\(\s*\).*False'],
        languages=["python","javascript","java"],
        description="OTP 검증 로직 취약 — 브루트포스, 재사용 공격 가능",
        remediation="사용된 OTP 즉시 폐기, 30초 유효시간 엄격 적용, 5회 실패 시 잠금",
        cvss_base=8.1, tags=["otp","2fa","mfa","finance","전자금융거래법"],
    ),

    # ══ 의료 정보 보안 (10 rules) ════════════════════════════════════════
    UltraRule(
        id="ULTRA-MED-KR-001", name="의료 개인정보 평문 전송",
        severity=Severity.CRITICAL, category=Category.KR_PERSONAL_DATA,
        cwe_ids=["CWE-319"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.3",
        law_refs=["의료법 제21조의2", "보건의료데이터활용지침", "개인정보보호법 제23조(민감정보)"],
        patterns=[
            # 변수 이름 `diagnosis` 만으로 판정하던 결함(2026-12-17 6차: 화면 상태 변수 오탐).
            # 이름이 잡히면 **전송 동작**이 줄·다음 3줄에 있는지 필터가 본다.
            r'(?:diagnosis|patient_data|medical_record)\w*\s*=',
            r'patient_data.*http://',
            r'medical_record.*plain.*text'],
        languages=["python","java","javascript"],
        match_filter="medical_transport",
        description="환자 진단 정보를 암호화 없이 전송 — 의료법 및 개인정보보호법 위반",
        remediation="HTTPS 강제, TLS 1.2+ 사용, 의료 데이터는 별도 암호화 키 관리",
        cvss_base=9.1, tags=["medical","hipaa","kr-medical-law","sensitive-data"],
    ),

    # ══ 소프트웨어 무결성 (10 rules) ═════════════════════════════════════
    UltraRule(
        id="ULTRA-INT-001", name="파일 무결성 미검증",
        severity=Severity.HIGH, category=Category.SOFT_INTEGRITY,
        cwe_ids=["CWE-494","CWE-829"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[r'urllib\.request\.urlretrieve\s*\([^)]*\)(?!\s*\n.*(?:hash|sha|md5))',
                  r'requests\.get.*\.content.*open\s*\(.*wb\)(?!.*verify)',
                  r'wget\s+http.*\n(?!.*checksum|.*sha)'],
        languages=["python","bash","shell"],
        description="원격 파일 다운로드 시 무결성 검증 없음 — MITM 공격 가능",
        remediation="다운로드 후 SHA-256 해시 비교, 코드 서명 검증",
        cvss_base=7.5, tags=["integrity","download","mitm","supply-chain"],
    ),
    UltraRule(
        id="ULTRA-INT-002", name="npm install --ignore-scripts 미사용",
        severity=Severity.HIGH, category=Category.SUPPLY_CHAIN,
        cwe_ids=["CWE-829"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[r'npm\s+install(?!\s+--ignore-scripts)(?!\s+--production)',
                  r'yarn\s+install(?!\s+--ignore-scripts)'],
        languages=["bash","yaml","shell"],
        description="npm 설치 스크립트 실행 허용 — 악성 패키지 postinstall 스크립트 실행 가능",
        remediation="npm install --ignore-scripts, npm audit fix 실행",
        cvss_base=7.8, tags=["npm","supply-chain","postinstall","malicious-package"],
    ),

    # ══ XPath 인젝션 (5 rules) ═══════════════════════════════════════════
    UltraRule(
        id="ULTRA-XPATH-001", name="XPath 인젝션",
        severity=Severity.HIGH, category=Category.INJECTION,
        cwe_ids=["CWE-643"], owasp_refs=["A03:2025"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'xpath\s*\([^)]*\+.*(?:request|user)',
                  r'\.xpath\s*\([^)]*f["\']',
                  r'evaluate\s*\(\s*["\'].*\+'],
        languages=["python","java","javascript"],
        description="사용자 입력이 XPath 쿼리에 삽입 — XML 데이터 임의 접근",
        remediation="매개변수화 XPath 쿼리 사용, 입력 특수문자 이스케이프",
        cvss_base=7.5, tags=["xpath","xml","injection"],
    ),

    # ══ Docker 보안 (10 rules) ═══════════════════════════════════════════
    UltraRule(
        id="ULTRA-DOCKER-001", name="Dockerfile — latest 태그 사용",
        severity=Severity.MEDIUM, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-1188"], owasp_refs=["A06:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[r'FROM\s+\w+:latest',
                  r'FROM\s+\w+/\w+:latest'],
        languages=["dockerfile"],
        description=":latest 태그 사용 — 재현 불가 빌드, 취약 버전 자동 갱신 위험",
        remediation="특정 버전 + digest 고정: FROM ubuntu@sha256:xxxx 또는 FROM python:3.12.0",
        cvss_base=5.3, tags=["docker","latest","reproducible-build"],
    ),
    UltraRule(
        id="ULTRA-DOCKER-002", name="Dockerfile — ADD 원격 URL 사용",
        severity=Severity.HIGH, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-494"], owasp_refs=["A08:2025"],
        isms_p_ctrl="2.2.3", law_refs=[],
        patterns=[r'ADD\s+https?://',
                  r'ADD\s+http://'],
        languages=["dockerfile"],
        description="ADD 명령으로 원격 URL 직접 다운로드 — 무결성 검증 없음",
        remediation="RUN curl -L url | sha256sum --check && tar xz 방식으로 교체",
        cvss_base=7.5, tags=["docker","add","integrity","supply-chain"],
    ),
    UltraRule(
        id="ULTRA-DOCKER-003", name="컨테이너 읽기전용 파일시스템 미설정",
        severity=Severity.MEDIUM, category=Category.CONTAINER_SEC,
        cwe_ids=["CWE-732"], owasp_refs=["A05:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[r'readOnlyRootFilesystem:\s*false',
                  r'securityContext:(?!.*readOnlyRootFilesystem:\s*true)'],
        languages=["yaml"],
        description="컨테이너 파일시스템 쓰기 허용 — 공격자 파일 생성/수정 가능",
        remediation="securityContext: { readOnlyRootFilesystem: true }, 필요 경로만 emptyDir로 마운트",
        cvss_base=5.0, tags=["kubernetes","container","filesystem","readonly"],
    ),

    # ══ API 보안 (OWASP API Top 10) (15 rules) ═══════════════════════════
    UltraRule(
        id="ULTRA-API-001", name="API — Rate Limiting 미적용",
        severity=Severity.HIGH, category=Category.API_UNREST_CONSUME,
        cwe_ids=["CWE-770"], owasp_refs=["OWASP-API4"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'@app\.route.*(?!.*rate_limit)',
                  r'router\.(?:get|post|put|delete)\s*\((?!.*rateLimit)',
                  r'@GetMapping(?!.*RateLimiter)'],
        languages=["python","javascript","java"],
        # 라우트마다 1건이 아니라 파일 단위 신호다 — 제한 설정이 파일 어디에도 없을 때만 1건.
        match_filter="rate_limit_file",
        description="API Rate Limiting 미적용 — 무차별 대입, 자원 고갈 공격 가능",
        remediation="flask-limiter, express-rate-limit, Bucket4j 적용 (예: 분당 100회)",
        cvss_base=7.5, tags=["api","rate-limiting","dos","brute-force"],
    ),
    UltraRule(
        id="ULTRA-API-002", name="GraphQL — Depth Limit 미설정",
        severity=Severity.HIGH, category=Category.API_UNREST_CONSUME,
        cwe_ids=["CWE-770"], owasp_refs=["OWASP-API4"],
        isms_p_ctrl="2.10.1", law_refs=[],
        patterns=[r'graphene\.Schema\s*\((?!.*depth)',
                  r'makeExecutableSchema(?!.*depthLimit)',
                  r'GraphQLSchema(?!.*max_depth)'],
        languages=["python","javascript"],
        description="GraphQL 쿼리 깊이 제한 없음 — 재귀 쿼리로 서버 과부하",
        remediation="graphql-depth-limit 미들웨어, max_depth=7 설정",
        cvss_base=7.5, tags=["graphql","dos","depth-limit","resource-exhaustion"],
    ),

    # ══ 암호화 전송 (10 rules) ════════════════════════════════════════════
    UltraRule(
        id="ULTRA-TLS-001", name="TLS 검증 비활성화",
        severity=Severity.CRITICAL, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-295"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.3",
        law_refs=["개인정보보호법 제29조", "전자금융거래법 제21조"],
        patterns=[r'verify\s*=\s*False',
                  r'ssl\._create_unverified_context\s*\(',
                  r'InsecureRequestWarning',
                  r'checkServerIdentity\s*:\s*\(\s*\)\s*=>',
                  r'rejectUnauthorized\s*:\s*false',
                  r'TrustStrategy.*ALLOW_SELF_SIGNED',
                  r'HttpsURLConnection.*setHostnameVerifier.*ALLOW_ALL'],
        languages=["python","javascript","java","go"],
        description="TLS 인증서 검증 비활성화 — MITM 공격 무방비",
        remediation="verify=True 강제, 자체 서명 인증서는 CA 번들 지정",
        cvss_base=9.1, exploitability="very_high",
        tags=["tls","ssl","mitm","certificate","kr-law"],
    ),
    UltraRule(
        id="ULTRA-TLS-002", name="HTTP (비암호화) 통신",
        severity=Severity.HIGH, category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-319"], owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.3",
        law_refs=["개인정보보호법 제29조(안전조치의무)", "전자금융거래법"],
        patterns=[r'http://(?!localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|www\.w3\.org|w3\.org|www\.sitemaps\.org|sitemaps\.org|schemas\.|purl\.org|json-schema\.org|ns\.adobe\.com)',
                  r'app\.run\s*\([^)]*ssl_context\s*=\s*None',
                  # Node 의 명시적 http 모듈 서버만 본다. `listen(` 만으로는
                  # TLS 종단·리버스 프록시 뒤 애플리케이션까지 잡혔다(오탐 36건).
                  r'http\.createServer\s*\('],
        languages=["python","javascript","java","go","json","yaml"],
        description="HTTP 평문 통신 — 개인정보, 인증 토큰 스니핑 가능",
        remediation="HTTPS 강제 사용, HSTS 적용, HTTP→HTTPS 리디렉션",
        cvss_base=7.5, tags=["http","plaintext","encryption","kr-law"],
        # `http://iiif.io/...`(IIIF @context) · rightsstatements.org · CC 라이선스 같은
        # 이름공간·메타데이터 URL 은 통신 대상이 아니다 — 줄 문맥을 보고 걸러낸다.
        match_filter="http_endpoint",
    ),

    # ══ 인프라 보안 (10 rules) ═════════════════════════════════════════
    UltraRule(
        id="ULTRA-INFRA-001", name="SSH 루트 로그인 허용",
        severity=Severity.HIGH, category=Category.SECURITY_MISCONFIG,
        cwe_ids=["CWE-284"], owasp_refs=["A01:2025"],
        isms_p_ctrl="2.6.1", law_refs=[],
        patterns=[r'PermitRootLogin\s+yes',
                  r'PermitRootLogin\s+without-password'],
        languages=["text","shell"],
        description="SSH root 로그인 허용 — 브루트포스 성공 시 즉시 root 획득",
        remediation="PermitRootLogin no, 일반 계정 로그인 후 sudo 사용",
        cvss_base=8.1, tags=["ssh","root","brute-force","linux"],
    ),
    UltraRule(
        id="ULTRA-INFRA-002", name="기본 계정/비밀번호 사용",
        severity=Severity.CRITICAL, category=Category.AUTH_FAILURE,
        cwe_ids=["CWE-1392"], owasp_refs=["A07:2025"],
        isms_p_ctrl="2.7.1", law_refs=[],
        patterns=[r'admin\s*[=:]\s*admin',
                  r'password\s*[=:]\s*(?:password|123456|admin|root|test)',
                  r'DEFAULT_PASSWORD\s*=\s*["\'](?:admin|root|password)',
                  r'root:root@'],
        languages=["python","yaml","javascript","java","text"],
        description="시스템 기본 계정/비밀번호 변경 없이 사용 — 즉시 로그인 가능",
        remediation="배포 시 자동으로 강력한 무작위 비밀번호 생성 강제",
        cvss_base=9.8, exploitability="very_high",
        tags=["default-credentials","admin","password","cve-like"],
    ),
]

