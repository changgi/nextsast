"""
rule_set.py ─ KISA 47개 보안약점 기반 탐지 규칙 세트
기획서 섹션 4.2의 YAML 메타데이터 구조를 Python dict로 구현

규칙 구조 (기획서 YAML 예시 구현):
  id, message, severity, confidence, languages
  metadata:
    kisa_code, kisa_category, owasp_2025, cwe_ids, isms_p_control
    cc_evaluation_target, fix_guide, references
  patterns: {lang: [regex, ...]}
  taint_sources / taint_sinks  (L2 엔진용)
"""

from typing import List, Dict

RULE_SET: List[Dict] = [

    # ═══════════════════════════════════════════════════════════════
    # CAT1 입력데이터 검증 및 표현
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-1-01-SQL-001",
        "message": "[법적 규제 위반] 외부 입력값이 SQL 쿼리에 직접 결합됩니다. KISA 개발보안 가이드에 따라 PreparedStatement/파라미터화 쿼리를 사용하십시오.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "java", "javascript", "php"],
        "metadata": {
            "kisa_code": "KISA-1-01",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-89"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.8,
            "fix_guide": "PreparedStatement 또는 ORM(JPA, SQLAlchemy, Hibernate)을 사용하십시오. 입력값을 화이트리스트 방식으로 검증하십시오.",
            "references": [
                "https://owasp.org/Top10/2025/",
                "https://cwe.mitre.org/data/definitions/89.html",
                "https://www.kisa.or.kr/2060204/form?postSeq=4",
            ],
        },
        "patterns": {
            "python": [
                r'\.execute\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE).*["\'][^,)]*\+',
                r'\.execute\s*\(\s*f["\'].*(?:SELECT|INSERT|UPDATE|DELETE)',
                r'\.execute\s*\(\s*["\'].*%s.*["\'\)]\s*%\s*\(',
                r'cursor\.execute\s*\(\s*"[^"]*"\s*%\s*',
            ],
            "java": [
                r'"(?:SELECT|INSERT|UPDATE|DELETE)\s+.*"\s*\+\s*\w+',
                r'Statement\s*\.\s*(?:executeQuery|executeUpdate|execute)\s*\(',
                r'createStatement\(\).*\n.*execute',
            ],
            "javascript": [
                r'\.query\s*\(\s*`.*\$\{.*(?:SELECT|INSERT|UPDATE|DELETE)',
                r'\.query\s*\(\s*["\'].*(?:SELECT|INSERT|UPDATE|DELETE).*["\'][^,)]*\+',
                r'mysql\.query\s*\(\s*["\']',
            ],
            "php": [
                r'mysql_query\s*\(',
                r'mysqli_query\s*\(\s*\$\w+\s*,\s*["\'][^"\']*\.\s*\$',
                r'\$_(?:GET|POST|REQUEST)\[.*\].*(?:SELECT|INSERT|UPDATE|DELETE)',
            ],
        },
        "taint_sources": ["request", "input", "query", "body", "params", "GET", "POST"],
        "taint_sinks": ["execute", "executeQuery", "executeUpdate", "query", "prepare"],
    },

    {
        "id": "KR-GOV-KISA-1-02-CODE-001",
        "message": "[CRITICAL] 사용자 입력이 eval()/exec()에 전달됩니다. 임의 코드 실행(RCE)이 가능합니다. KISA-1-02 코드 삽입 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "php"],
        "metadata": {
            "kisa_code": "KISA-1-02",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-94", "CWE-95"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.8,
            "fix_guide": "eval()/exec() 사용을 금지하십시오. Python은 ast.literal_eval(), JS는 JSON.parse()로 대체하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/94.html"],
        },
        "patterns": {
            "python":     [r'\beval\s*\(', r'\bexec\s*\(\s*(?:request|input|user|data|param)'],
            "javascript": [r'\beval\s*\(', r'new\s+Function\s*\(', r'setTimeout\s*\(\s*["\']'],
            "php":        [r'\beval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)'],
        },
        "taint_sources": ["request", "user_input", "body", "query"],
        "taint_sinks":   ["eval", "exec", "Function"],
    },

    {
        "id": "KR-GOV-KISA-1-03-PATH-001",
        "message": "[HIGH] 사용자 입력이 파일 경로에 포함됩니다. '../' 경로 탐색 공격으로 임의 파일에 접근할 수 있습니다. KISA-1-03 경로 조작 취약점.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java", "php"],
        "metadata": {
            "kisa_code": "KISA-1-03",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A01:2025 - Broken Access Control",
            "cwe_ids": ["CWE-22", "CWE-23"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 7.5,
            "fix_guide": "os.path.basename()으로 파일명만 추출하고, realpath()로 정규화 후 허용 디렉토리 내에 있는지 검증하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/22.html"],
        },
        "patterns": {
            "python": [
                r'open\s*\(\s*(?:os\.path\.join\s*\(|).*(?:request\.|params\.|args\.|form\.)',
                r'send_file\s*\(\s*\w*(?:path|file|name|filename)',
                r'os\.path\.join\s*\(.*request\.',
            ],            "javascript": [
                r'fs\.(?:readFile|writeFile|readFileSync|writeFileSync)\s*\(\s*(?:req\.|path\.join.*req\.)',
                r'path\.join\s*\(.*req\.(?:body|query|params)',
                r'res\.sendFile\s*\(\s*req\.',
            ],
            "java": [
                r'new\s+File\s*\(\s*\w*(?:param|input|request|req)',
                r'Files\.(?:read|write).*Paths\.get\s*\(\s*\w*(?:param|input|request)',
            ],
            "php": [
                r'(?:include|require)(?:_once)?\s*\(\s*\$_(?:GET|POST|REQUEST)',
                r'file_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST)',
                r'fopen\s*\(\s*\$_(?:GET|POST|REQUEST)',
            ],
        },
        # `open(args.json)` 같은 CLI 인수·설정 파일 경로는 경로 조작이 아니다.
        # HTTP 입력(request.args·req.query·$_GET …)이 경로에 닿을 때만 잡는다.
        "match_filter": "user_path",
        "taint_sources": ["request", "query", "params", "body", "GET", "POST"],
        "taint_sinks":   ["open", "File", "readFile", "include", "require", "fopen"],
    },

    {
        "id": "KR-GOV-KISA-1-04-XSS-001",
        "message": "[HIGH] 사용자 입력이 HTML 이스케이프 없이 출력됩니다. XSS 공격으로 악성 스크립트가 실행됩니다. KISA-1-04 크로스사이트 스크립트 취약점.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "php", "java"],
        "metadata": {
            "kisa_code": "KISA-1-04",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-79"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 7.4,
            "fix_guide": "출력 시 HTML 이스케이프(bleach, DOMPurify, ESAPI)를 적용하고 CSP 헤더를 설정하십시오.",
            "references": [
                "https://owasp.org/Top10/2025/",
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            ],
        },
        "patterns": {
            "python":     [r'mark_safe\s*\(', r'Markup\s*\(', r'\.format\s*\(.*(?:request\.|user_input)'],
            "javascript": [r'\.innerHTML\s*=', r'document\.write\s*\(', r'\.outerHTML\s*=', r'insertAdjacentHTML\s*\('],
            "php":        [r'echo\s+\$_(?:GET|POST|REQUEST|COOKIE)', r'print\s+\$_(?:GET|POST|REQUEST)'],
            "java":       [r'response\.getWriter\(\)\.print(?:ln)?\s*\(\s*request\.', r'out\.print(?:ln)?\s*\(\s*request\.'],
        },
        # 빈 문자열 초기화(`innerHTML = ""`)·정적 상수 리터럴은 XSS 가 아니다.
        # 변수·표현식·템플릿 보간·문자열 결합은 그대로 잡는다.
        "match_filter": "html_output",
        "taint_sources": ["request", "query", "GET", "POST", "user_input"],
        "taint_sinks":   ["innerHTML", "write", "print", "echo", "Markup", "mark_safe"],
    },

    {
        "id": "KR-GOV-KISA-1-05-CMD-001",
        "message": "[CRITICAL] 사용자 입력이 OS 명령어에 포함됩니다. 임의 시스템 명령 실행이 가능합니다. KISA-1-05 운영체제 명령어 삽입 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "php", "javascript"],
        "metadata": {
            "kisa_code": "KISA-1-05",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-78"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.8,
            "fix_guide": "subprocess(shell=False)로 인수를 리스트로 전달하십시오. os.system() 사용을 금지하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/78.html"],
        },
        "patterns": {
            "python": [
                r'os\.system\s*\(',
                r'subprocess\.(?:call|run|Popen|check_output)\s*\(.*shell\s*=\s*True',
                r'commands\.(?:getoutput|getstatusoutput)\s*\(',
            ],
            "php":        [r'\b(?:exec|shell_exec|system|passthru|popen)\s*\(\s*\$_(?:GET|POST|REQUEST)', r'`.*\$_(?:GET|POST|REQUEST)'],
            "javascript": [r'child_process\.exec\s*\(\s*\w*(?:req\.|input|user)', r'execSync\s*\(\s*\w*(?:req\.|input|user)'],
        },
        "taint_sources": ["request", "GET", "POST", "argv", "stdin"],
        "taint_sinks":   ["os.system", "subprocess", "exec", "shell_exec", "system"],
    },

    {
        "id": "KR-GOV-KISA-1-06-UPLOAD-001",
        "message": "[HIGH] 파일 업로드 시 확장자/MIME 타입 검증이 없습니다. 웹쉘 업로드를 통한 서버 장악이 가능합니다. KISA-1-06 위험한 형식 파일 업로드 취약점.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "php", "java"],
        "metadata": {
            "kisa_code": "KISA-1-06",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-434"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.8,
            "fix_guide": "파일 확장자와 MIME 타입을 화이트리스트로 검증하고, 업로드 디렉토리에 실행 권한을 부여하지 마십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/434.html"],
        },
        "patterns": {
            "python": [r'request\.files\[', r'\.save\s*\(.*request\.files'],
            "php":    [r'move_uploaded_file\s*\(', r'\$_FILES\['],
            "java":   [r'MultipartFile', r'\.transferTo\s*\('],
        },
    },

    {
        "id": "KR-GOV-KISA-1-08-CSRF-001",
        "message": "[HIGH] CSRF 토큰 없이 상태 변경 작업이 수행됩니다. KISA-1-08 크로스사이트 요청 위조 취약점.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-1-08",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A01:2025 - Broken Access Control",
            "cwe_ids": ["CWE-352"],
            "isms_p_control": "2.9.4",
            "cvss_base": 6.5,
            "fix_guide": "SameSite 쿠키 속성과 CSRF 토큰을 모든 상태 변경 요청에 적용하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/352.html"],
        },
        "patterns": {
            "python":     [r'csrf_exempt\s*\(', r'@csrf_exempt'],
            "javascript": [r'csrf.*false', r'csrfProtection\s*:\s*false'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT2 보안 기능
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-2-04-CRYPTO-001",
        "message": "[HIGH] MD5/SHA-1 등 취약한 해시 알고리즘이 사용됩니다. KISA-2-04 취약한 암호화 알고리즘 사용 취약점. NIST SP 800-131A Rev.2에서 금지.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "java", "javascript", "php"],
        "metadata": {
            "kisa_code": "KISA-2-04",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-327", "CWE-328"],
            "isms_p_control": "2.7.1",
            "cc_evaluation_target": True,
            "cvss_base": 7.5,
            "fix_guide": "비밀번호 해싱: bcrypt/scrypt/argon2id. 데이터 무결성: SHA-256 이상. (NIST SP 800-131A Rev.2, FIPS 180-4 준수)",
            "references": [
                "https://csrc.nist.gov/publications/detail/sp/800-131a/rev-2/final",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        },
        "patterns": {
            "python":     [r'hashlib\.(?:md5|sha1)\s*\(', r'import\s+md5\b'],
            "java":       [r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-1)["\']', r'DESKeySpec\s*\('],
            "javascript": [r'createHash\s*\(\s*["\'](?:md5|sha1)["\']'],
            "php":        [r'\bmd5\s*\(', r'\bsha1\s*\('],
        },
    },

    {
        "id": "KR-GOV-KISA-2-05-PLAINTEXT-001",
        "message": "[CRITICAL] 중요 정보(비밀번호/키/토큰)가 소스코드에 하드코딩되어 있습니다. KISA-2-07 하드코딩된 비밀번호 / KISA-2-10 하드코딩된 암호화 키 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["all"],
        "metadata": {
            "kisa_code": "KISA-2-07",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-259", "CWE-321", "CWE-798"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.1,
            "fix_guide": "비밀정보는 환경변수(os.environ), AWS Secrets Manager, HashiCorp Vault로 관리하십시오. 소스코드에 절대 하드코딩하지 마십시오.",
            "references": [
                "https://cwe.mitre.org/data/definitions/798.html",
                "https://owasp.org/Top10/2025/",
            ],
        },
        "patterns": {
            "all": [
                r'(?i)(?:password|passwd|pwd|secret_?key|api_?key|auth_?token|private_?key)\s*=\s*["\'][^"\']{6,}["\']',
                r'(?i)(?:SECRET|API_KEY|TOKEN|PASSWORD|PASSWD)\s*=\s*["\'][A-Za-z0-9+/=_\-!@#$%^&*]{8,}["\']',
                r'AKIA[0-9A-Z]{16}',                  # AWS Access Key
                r'(?i)sk-[A-Za-z0-9]{20,}',           # OpenAI API Key
                r'ghp_[A-Za-z0-9]{36}',               # GitHub PAT
                r'(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}=',  # Bearer token
            ],
        },
        # 값이 `$VERCEL_TOKEN`·`os.environ[...]`·`${{ secrets.X }}` 참조면 하드코딩이 아니다.
        "match_filter": "literal_secret",
    },

    {
        "id": "KR-GOV-KISA-2-09-RAND-001",
        "message": "[HIGH] 보안 목적에 암호학적으로 취약한 난수 생성기가 사용됩니다. KISA-2-09 적절하지 않은 난수값 사용 취약점.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java"],
        "metadata": {
            "kisa_code": "KISA-2-09",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-338"],
            "isms_p_control": "2.7.1",
            "cvss_base": 7.4,
            "fix_guide": "Python: secrets 모듈, Node.js: crypto.randomBytes(), Java: SecureRandom 사용 (NIST SP 800-90A 준수).",
            "references": ["https://cwe.mitre.org/data/definitions/338.html"],
        },
        "patterns": {
            "python":     [r'\brandom\.(?:randint|choice|random|uniform|shuffle)\s*\('],
            "javascript": [r'Math\.random\s*\(\s*\)'],
            "java":       [r'new\s+Random\s*\(\s*\)', r'Math\.random\s*\(\s*\)'],
        },
        # 난수 사용 자리로 심각도를 가른다 — 예약코드·토큰·인증은 HIGH, 애니메이션·
        # 시드·섞기용은 LOW (2026-12-17 3차: 208건 중 대부분이 비보안 용도).
        "match_filter": "rand_security_context",
    },

    {
        "id": "KR-GOV-KISA-2-15-SESSION-001",
        "message": "[HIGH] 세션 만료 시간이 설정되지 않았습니다. KISA-2-15 불충분한 세션 만료 취약점.",
        "severity": "HIGH",
        "confidence": "LOW",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java", "php"],
        "metadata": {
            "kisa_code": "KISA-2-15",
            "kisa_category": "보안 기능",
            "owasp_2025": "A07:2025 - Identification and Authentication Failures",
            "cwe_ids": ["CWE-613"],
            "isms_p_control": "2.9.4",
            "cvss_base": 6.5,
            "fix_guide": "세션 만료 시간을 15~30분으로 설정하고, 로그아웃 시 서버 측 세션을 무효화하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/613.html"],
        },
        "patterns": {
            "python":     [r'SESSION_COOKIE_AGE\s*=\s*\d{6,}', r'permanent_session_lifetime.*timedelta.*days\s*=\s*(?:[3-9]\d|\d{3,})'],
            "javascript": [r'maxAge\s*:\s*\d{7,}', r'cookie.*expires.*new Date.*\+\s*(?:86400000\s*\*\s*[3-9]|\d{10,})'],
            "php":        [r'session\.gc_maxlifetime\s*=\s*\d{5,}', r'setcookie\s*\(.*\d{7,}'],
        },
    },

    {
        "id": "KR-GOV-KISA-2-17-JWT-001",
        "message": "[CRITICAL] JWT 서명 알고리즘 검증이 미흡합니다. 'none' 알고리즘 허용 또는 서명 미검증으로 토큰 위조가 가능합니다. KISA-2-17 부적절한 전자서명 확인 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript"],
        "metadata": {
            "kisa_code": "KISA-2-17",
            "kisa_category": "보안 기능",
            "owasp_2025": "A07:2025 - Identification and Authentication Failures",
            "cwe_ids": ["CWE-347"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.1,
            "fix_guide": "algorithms=['RS256'] 등 명시적 알고리즘을 지정하고 'none'을 금지하십시오. verify=True를 항상 유지하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/347.html"],
        },
        "patterns": {
            "python":     [r'algorithms\s*=\s*\[.*["\']none["\']', r'verify\s*=\s*False', r'options\s*=\s*\{.*verify.*False'],
            "javascript": [r'algorithms\s*:\s*\[.*["\']none["\']', r'\.verify\s*\(\s*\w+\s*,\s*\w+\s*\)(?!\s*\{)', r'ignoreExpiration\s*:\s*true'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT3 시간 및 상태
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-3-01-TOCTOU-001",
        "message": "[HIGH] 파일 존재 여부 검사(os.path.exists)와 파일 사용 사이에 경쟁 조건이 존재합니다. KISA-3-01 검사 시점과 사용 시점(TOCTOU) 취약점.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L2",
        "languages": ["python", "c", "cpp"],
        "metadata": {
            "kisa_code": "KISA-3-01",
            "kisa_category": "시간 및 상태",
            "owasp_2025": "A01:2025 - Broken Access Control",
            "cwe_ids": ["CWE-362"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.0,
            "fix_guide": "파일 접근 시 try/except로 직접 접근하고 LBYL(Look Before You Leap) 대신 EAFP(Easier to Ask Forgiveness) 패턴을 사용하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/362.html"],
        },
        "patterns": {
            "python": [r'os\.path\.exists\s*\(', r'os\.access\s*\('],
            "c":      [r'\baccess\s*\(', r'\bstat\s*\(.*\bopen\s*\('],
            "cpp":    [r'\bstd::filesystem::exists\s*\('],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT4 에러 처리
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-4-01-ERRINFO-001",
        "message": "[MEDIUM] 예외/오류 메시지가 사용자에게 그대로 노출됩니다. 스택 트레이스, 경로, DB 오류 등 내부 정보가 공격자에게 제공됩니다. KISA-4-01.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "java", "javascript"],
        "metadata": {
            "kisa_code": "KISA-4-01",
            "kisa_category": "에러 처리",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-209"],
            "isms_p_control": "2.9.4",
            "cvss_base": 5.3,
            "fix_guide": "운영환경에서 DEBUG=False, 예외는 로그에만 기록하고 사용자에게는 일반화된 오류 메시지만 반환하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/209.html"],
        },
        "patterns": {
            "python":     [r'DEBUG\s*=\s*True', r'app\.run\s*\(.*debug\s*=\s*True'],
            "java":       [r'e\.printStackTrace\s*\(\s*\)', r'System\.err\.print'],
            "javascript": [r'res\.json\s*\(\s*\{\s*error\s*:\s*e(?:rr)?\b', r'res\.send\s*\(\s*err\b'],
        },
    },

    {
        "id": "KR-GOV-KISA-4-03-EXCEPT-001",
        "message": "[INFO] 빈 catch 블록이 예외를 무시합니다. 의도적으로 오류를 삼키는 자리(선택 기능·정리 단계)가 대부분이라 정보성으로 본다 — 원인 은폐를 막으려면 로그를 남기십시오. KISA-4-03 예외 처리 미흡.",
        "severity": "INFO",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "java", "javascript"],
        "metadata": {
            "kisa_code": "KISA-4-03",
            "kisa_category": "에러 처리",
            "owasp_2025": "A10:2025 - Mishandling of Exceptional Conditions",
            "cwe_ids": ["CWE-755", "CWE-390"],
            "isms_p_control": "2.9.4",
            "cvss_base": 5.9,
            "fix_guide": "예외를 반드시 처리하거나 상위로 전파하십시오. 빈 except/catch 블록을 금지하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/755.html"],
        },
        "patterns": {
            "python":     [r'except\s*(?:Exception|[\w,\s]*):\s*\n\s*pass', r'except:\s*\n\s*pass'],
            "java":       [r'catch\s*\(\s*\w+\s+\w+\s*\)\s*\{\s*\}', r'catch\s*\(\s*Exception\s+\w+\s*\)\s*\{\s*//'],
            "javascript": [r'catch\s*\(\s*\w+\s*\)\s*\{\s*\}', r'\.catch\s*\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT5 코드 오류
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-5-05-DESER-001",
        "message": "[CRITICAL] 신뢰할 수 없는 데이터를 역직렬화합니다. RCE(원격 코드 실행) 취약점으로 이어질 수 있습니다. KISA-5-05 역직렬화 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "java"],
        "metadata": {
            "kisa_code": "KISA-5-05",
            "kisa_category": "코드 오류",
            "owasp_2025": "A09:2025 - Software and Data Integrity Failures",
            "cwe_ids": ["CWE-502"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.8,
            "fix_guide": "pickle/marshal 대신 JSON을 사용하십시오. yaml.safe_load()를 사용하십시오. Java: ObjectInputFilter로 역직렬화 필터링하십시오.",
            "references": [
                "https://owasp.org/Top10/2025/",
                "https://cwe.mitre.org/data/definitions/502.html",
            ],
        },
        "patterns": {
            "python": [r'pickle\.loads?\s*\(', r'marshal\.loads?\s*\(', r'yaml\.load\s*\([^)]*\)(?!\s*Loader\s*=\s*yaml\.SafeLoader)'],
            "java":   [r'ObjectInputStream\s*\(', r'\.readObject\s*\(\s*\)', r'XMLDecoder\s*\('],
        },
        "taint_sources": ["request", "body", "socket", "file", "network"],
        "taint_sinks":   ["pickle.loads", "marshal.loads", "yaml.load", "readObject", "XMLDecoder"],
    },

    {
        "id": "KR-GOV-KISA-5-01-NULLPTR-001",
        "message": "[MEDIUM] NULL 포인터 역참조 가능성이 있습니다. 반환값 검사 없이 메서드를 호출합니다. KISA-5-01.",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["java", "c", "cpp"],
        "metadata": {
            "kisa_code": "KISA-5-01",
            "kisa_category": "코드 오류",
            "owasp_2025": "A10:2025 - Mishandling of Exceptional Conditions",
            "cwe_ids": ["CWE-476"],
            "isms_p_control": "2.9.4",
            "cvss_base": 5.9,
            "fix_guide": "메서드 반환값에 대해 null 검사를 수행한 후 사용하십시오. Optional 패턴을 사용하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/476.html"],
        },
        "patterns": {
            "java": [r'\.get\s*\(\s*\d+\s*\)\.\w+', r'\.findFirst\(\)\.get\(\)', r'getenv\s*\(.*\)\.\w+'],
            "c":   [r'(?:malloc|calloc|realloc)\s*\([^)]+\)\s*;(?!\s*if)', r'NULL\s*\);\s*\w+\s*=\s*\*'],
            "cpp": [r'dynamic_cast<\w+\*>\s*\([^)]+\)\s*->', r'\.get\(\)->'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT6 캡슐화
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-6-01-DEBUG-001",
        "message": "[MEDIUM] 디버그 코드가 제거되지 않았습니다. 운영환경에서 내부 정보가 노출될 수 있습니다. KISA-6-01 제거되지 않은 디버그 코드.",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java", "php"],
        "metadata": {
            "kisa_code": "KISA-6-01",
            "kisa_category": "캡슐화",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-489"],
            "isms_p_control": "2.9.4",
            "cvss_base": 5.3,
            "fix_guide": "운영 배포 전 모든 디버그 코드를 제거하고, 로깅 레벨을 환경 변수로 제어하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/489.html"],
        },
        "patterns": {
            "python":     [r'#\s*TODO.*(?:security|password|key|token)', r'\bpdb\.set_trace\s*\(\s*\)', r'breakpoint\s*\(\s*\)'],
            "javascript": [r'console\.(?:log|debug|warn|error)\s*\(.*(?:password|token|secret|\bkey\b)', r'debugger\s*;'],
            "java":       [r'System\.out\.print(?:ln)?\s*\(.*(?:password|token|secret)', r'//\s*TODO.*security'],
            "php":        [r'var_dump\s*\(\s*\$_(?:GET|POST|SESSION|SERVER)', r'phpinfo\s*\(\s*\)'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # CAT7 API 오용 + SSRF + 공급망
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-SSRF-001",
        "message": "[HIGH] 사용자 제어 URL로 서버가 내부 요청을 전송합니다. SSRF 공격으로 내부 네트워크 침해가 가능합니다. OWASP A08:2025.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L2",
        "languages": ["python", "javascript", "java"],
        "metadata": {
            "kisa_code": "KISA-1-07",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A08:2025 - Server-Side Request Forgery (SSRF)",
            "cwe_ids": ["CWE-918"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 8.6,
            "fix_guide": "URL 화이트리스트를 적용하고, 내부 IP(169.254.x.x, 10.x, 172.16.x, 192.168.x)로의 접근을 차단하십시오.",
            "references": ["https://owasp.org/Top10/2025/", "https://cwe.mitre.org/data/definitions/918.html"],
        },
        "patterns": {
            "python":     [r'requests\.(?:get|post|put|delete)\s*\(\s*\w*(?:url|URL|uri|target|input|param)', r'urllib\.request\.urlopen\s*\(\s*\w*(?:url|input|param)'],
            "javascript": [r'(?:axios|fetch|http\.get|https\.get)\s*\(\s*req\.(?:body|query|params)', r'request\s*\(\s*\{\s*url\s*:\s*req\.'],
            "java":       [r'new\s+URL\s*\(\s*(?:request\.getParameter|req\.getParam)', r'HttpURLConnection.*openConnection'],
        },
        "taint_sources": ["request", "body", "query", "params", "GET", "POST"],
        "taint_sinks":   ["requests.get", "requests.post", "fetch", "axios", "URL", "openConnection"],
    },

    {
        "id": "KR-GOV-KISA-SUPPLYCHAIN-001",
        "message": "[HIGH] 알려진 취약점이 있는 종속성이 사용됩니다. OWASP A03:2025 소프트웨어 공급망 실패.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["iac"],
        "metadata": {
            "kisa_code": "KISA-7-02",
            "kisa_category": "API 오용",
            "owasp_2025": "A03:2025 - Software Supply Chain Failures",
            "cwe_ids": ["CWE-1104"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.5,
            "fix_guide": "종속성 버전을 정기적으로 업데이트하고 SCA(Software Composition Analysis) 도구를 CI/CD에 통합하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "iac": [
                r'"version"\s*:\s*"(\*|latest|>=?\s*0\.0\.0)',
                r'<version>\s*LATEST\s*</version>',
                r'compile\s+["\'].*:\*["\']',
            ],
        },
    },

    {
        "id": "KR-GOV-KISA-IAC-DOCKER-001",
        "message": "[HIGH] Dockerfile에서 root 사용자로 실행됩니다. 컨테이너 탈출 시 호스트 시스템 전체가 위협받습니다. OWASP A05:2025.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["iac"],
        "metadata": {
            "kisa_code": "KISA-2-03",
            "kisa_category": "보안 기능",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-250", "CWE-269"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.1,
            "fix_guide": "USER 지시문으로 비루트 사용자를 설정하십시오 (예: USER appuser). 최소 권한 원칙을 적용하십시오.",
            "references": ["https://owasp.org/Top10/2025/"],
        },
        "patterns": {
            "iac": [
                r'USER\s+root',
                r'RUN\s+.*sudo\s+',
                r'--privileged',
                r'RUN\s+chmod\s+777\s+',
            ],
        },
    },

    {
        "id": "KR-GOV-KISA-IAC-GITHUB-001",
        "message": "[CRITICAL] GitHub Actions에서 pull_request_target 이벤트와 외부 코드 체크아웃이 결합됩니다. 공급망 공격으로 비밀정보 탈취가 가능합니다.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["iac"],
        "metadata": {
            "kisa_code": "KISA-2-12",
            "kisa_category": "보안 기능",
            "owasp_2025": "A03:2025 - Software Supply Chain Failures",
            "cwe_ids": ["CWE-829"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.3,
            "fix_guide": "pull_request_target에서 외부 코드를 체크아웃하지 마십시오. GITHUB_TOKEN 권한을 최소화하십시오.",
            "references": ["https://semgrep.dev/blog/2021/protect-your-github-actions-with-semgrep/"],
        },
        "patterns": {
            "iac": [
                r'on:\s*\n.*pull_request_target',
                r'pull_request_target.*\n.*actions/checkout@',
                r'ACTIONS_RUNNER_DEBUG\s*:\s*true',
            ],
        },
    },

    {
        "id": "KR-GOV-KISA-CORS-001",
        "message": "[HIGH] CORS 정책이 모든 출처(*)를 허용합니다. 악성 사이트에서 인증된 요청을 전송할 수 있습니다. OWASP A05:2025.",
        "severity": "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java"],
        "metadata": {
            "kisa_code": "KISA-2-02",
            "kisa_category": "보안 기능",
            "owasp_2025": "A05:2025 - Security Misconfiguration",
            "cwe_ids": ["CWE-942"],
            "isms_p_control": "2.9.4",
            "cvss_base": 7.4,
            "fix_guide": "명시적인 허용 출처 목록을 설정하고 credentials 사용 시 와일드카드(*) 를 절대 사용하지 마십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/942.html"],
        },
        "patterns": {
            "python":     [r'CORS\s*\(.*origins\s*=\s*["\']?\*', r"'Access-Control-Allow-Origin'\s*:\s*'\*'"],
            "javascript": [r'cors\s*\(\s*\)', r"origin\s*:\s*['\"]?\*['\"]?"],
            "java":       [r'@CrossOrigin\s*\(\s*\)', r'Access-Control-Allow-Origin.*\*'],
        },
    },

    {
        "id": "KR-GOV-KISA-LOG-PII-001",
        "message": "[HIGH] 비밀번호/토큰/개인정보가 로그에 기록됩니다. 개인정보보호법 제29조 위반 가능. KISA-2-05 중요 정보 평문 저장.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["python", "javascript", "java"],
        "metadata": {
            "kisa_code": "KISA-2-05",
            "kisa_category": "보안 기능",
            "owasp_2025": "A02:2025 - Cryptographic Failures",
            "cwe_ids": ["CWE-532", "CWE-359"],
            "isms_p_control": "2.12.1",
            "cvss_base": 6.5,
            "fix_guide": "로그에 민감정보를 마스킹(예: ***로 치환)하고, MDC(Mapped Diagnostic Context) 필터를 활용하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/532.html"],
        },
        "match_filter": "log_pii",     # `'있음' if api_key else '없음'` 같은 상태 신고는 값 노출이 아니다
        "patterns": {
            # `\bkey\b` 는 피드 키·딕셔너리 키를 로그로 남기는 줄까지 잡았다(2026-12-17 5차 자기탐지 7건).
            # 비밀 이름이 **값처럼** 로그에 들어가는 형태만 본다.
            "python":     [r'(?:logging|logger|log)\.(?:info|debug|warning|error|critical)\s*\(.*(?:password|passwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key)', r'print\s*\(.*(?:password|token|secret)'],
            "javascript": [r'console\.(?:log|debug|info|warn)\s*\(.*(?:password|token|secret|apiKey|api_key)', r'logger\.(?:info|debug)\s*\(.*(?:password|token)'],
            "java":       [r'(?:log(?:ger)?|System\.out)\.(?:info|debug|error|println)\s*\(.*(?:password|passwd|token|secret)'],
        },
    },

    # ═══════════════════════════════════════════════════════════════
    # C/C++ 메모리 안전성 (KISA-1-12, KISA-7-05)
    # ═══════════════════════════════════════════════════════════════

    {
        "id": "KR-GOV-KISA-MEM-001",
        "message": "[CRITICAL] 버퍼 오버플로우 위험 함수(strcpy/gets/sprintf)가 사용됩니다. KISA-1-12 메모리 버퍼 오버플로우 / KISA-7-05 위험한 함수 취약점.",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": ["c", "cpp"],
        "metadata": {
            "kisa_code": "KISA-1-12",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-120", "CWE-121", "CWE-787"],
            "isms_p_control": "2.9.4",
            "cc_evaluation_target": True,
            "cvss_base": 9.8,
            "fix_guide": "strcpy→strncpy, gets→fgets, sprintf→snprintf, scanf→sscanf+길이제한 으로 대체하십시오. (SEI CERT C Coding Standard)",
            "references": [
                "https://cwe.mitre.org/data/definitions/120.html",
                "https://wiki.sei.cmu.edu/confluence/display/c/SEI+CERT+C+Coding+Standard",
            ],
        },
        "patterns": {
            "c":   [r'\b(?:strcpy|strcat|gets|sprintf|scanf|vsprintf|strtok|wcscpy)\s*\('],
            "cpp": [r'\b(?:strcpy|strcat|gets|sprintf|scanf|vsprintf|strtok|wcscpy)\s*\('],
        },
    },

    {
        "id": "KR-GOV-KISA-INT-OVERFLOW-001",
        "message": "[HIGH] malloc(n*sizeof) 패턴에서 정수 오버플로우가 발생할 수 있습니다. KISA-1-10 정수형 오버플로우.",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages": ["c", "cpp"],
        "metadata": {
            "kisa_code": "KISA-1-10",
            "kisa_category": "입력데이터 검증 및 표현",
            "owasp_2025": "A04:2025 - Injection",
            "cwe_ids": ["CWE-190"],
            "isms_p_control": "2.9.4",
            "cvss_base": 8.1,
            "fix_guide": "곱셈 전 오버플로우 검사를 수행하거나 calloc()을 사용하십시오. C11: _Imaginary_I 기반 안전한 정수 연산을 고려하십시오.",
            "references": ["https://cwe.mitre.org/data/definitions/190.html"],
        },
        "patterns": {
            "c":   [r'malloc\s*\(\s*\w+\s*\*\s*sizeof', r'alloca\s*\('],
            "cpp": [r'new\s+\w+\s*\[\s*\w+\s*\*\s*\w+\s*\]', r'operator\s+new\s*\[\s*\w+\s*\*\s*\w+'],
        },
    },
]


def get_rules_by_engine(tier: str) -> list:
    return [r for r in RULE_SET if r.get("engine_tier") == tier]

def get_rules_by_lang(language: str) -> list:
    result = []
    for r in RULE_SET:
        if language in r.get("languages", []) or "all" in r.get("languages", []):
            result.append(r)
    return result

def get_rules_by_kisa(kisa_code: str) -> list:
    return [r for r in RULE_SET if r.get("metadata", {}).get("kisa_code") == kisa_code]

def get_rules_by_owasp(owasp_code: str) -> list:
    return [r for r in RULE_SET if owasp_code in r.get("metadata", {}).get("owasp_2025", "")]



# ── v7.1 확장 언어 룰 통합 (Go / C# / Ruby) ──────────────────────────────────
try:
    from rules.rules_go_csharp import MULTI_LANG_RULES as _MULTI_LANG
    RULE_SET.extend(_MULTI_LANG)
except ImportError:
    pass
def get_all_rules() -> list:
    return RULE_SET
