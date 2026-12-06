"""
rules/rules_go_csharp.py — NextSAST v7.1 Go / C# / Ruby 전용 보안 룰
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
총 40개 룰:
  Go     : 15개 (GO-SEC-001 ~ 015)
  C#     : 15개 (CS-SEC-001 ~ 015)
  Ruby   : 10개 (RB-SEC-001 ~ 010)
"""

# ── Go 보안 룰 ───────────────────────────────────────────────────────────────
GO_RULES = [
    # GO-SEC-001: SQL Injection
    {
        "id":         "GO-SEC-001",
        "message":    "Go SQL Injection: 사용자 입력이 SQL 쿼리에 직접 삽입됩니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'db\.(Query|Exec|QueryRow)\s*\(\s*"[^"]*"\s*\+',
                r'db\.(Query|Exec|QueryRow)\s*\(\s*fmt\.Sprintf\(',
                r'Sprintf\s*\([^)]*SELECT[^)]*\+',
                r'Sprintf\s*\([^)]*INSERT[^)]*\+',
                r'Sprintf\s*\([^)]*UPDATE[^)]*\+',
                r'Sprintf\s*\([^)]*DELETE[^)]*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-89",
            "kisa_category": "SQL 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-89"],
            "isms_p_control": "2.10.1",
            "cvss_base":     9.8,
            "fix_guide":     "db.Query()에 ? 플레이스홀더와 파라미터를 사용하세요",
            "references":    ["https://pkg.go.dev/database/sql"],
        },
    },
    # GO-SEC-002: OS Command Injection
    {
        "id":         "GO-SEC-002",
        "message":    "Go Command Injection: exec.Command에 사용자 입력이 포함됩니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'exec\.Command\s*\(\s*"sh"\s*,\s*"-c"',
                r'exec\.Command\s*\(\s*"bash"\s*,\s*"-c"',
                r'exec\.Command\s*\(\s*"cmd(?:\.exe)?"\s*,\s*"/c"',
                r'exec\.CommandContext\s*\([^,]+,\s*"sh"\s*,\s*"-c"',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-78",
            "kisa_category": "운영체제 명령어 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-78"],
            "isms_p_control": "2.10.2",
            "cvss_base":     9.8,
            "fix_guide":     "셸(-c) 없이 개별 인자로 exec.Command를 호출하세요",
            "references":    ["https://pkg.go.dev/os/exec"],
        },
    },
    # GO-SEC-003: Hardcoded Credentials
    {
        "id":         "GO-SEC-003",
        "message":    "Go 하드코딩 자격증명: 소스코드에 비밀번호/API키가 노출됩니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'(?i)password\s*:?=\s*"[A-Za-z0-9!@#$%^&*]{6,}"',
                r'(?i)secret\s*:?=\s*"[A-Za-z0-9!@#$%^&*]{8,}"',
                r'(?i)apiKey\s*:?=\s*"[A-Za-z0-9_\-]{16,}"',
                r'(?i)token\s*:?=\s*"[A-Za-z0-9_\-\.]{20,}"',
                r'"sk-[A-Za-z0-9]{20,}"',
                r'"ghp_[A-Za-z0-9]{36}"',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-798",
            "kisa_category": "하드코딩된 암호화 키",
            "owasp_2025":    "A07",
            "cwe_ids":       ["CWE-798"],
            "isms_p_control": "2.7.1",
            "cvss_base":     7.5,
            "fix_guide":     "os.Getenv() 또는 시크릿 관리 서비스를 사용하세요",
            "references":    ["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"],
        },
    },
    # GO-SEC-004: Weak Cryptography
    {
        "id":         "GO-SEC-004",
        "message":    "Go 취약 해시 알고리즘: MD5/SHA1 사용은 보안 취약점입니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'"crypto/md5"',
                r'"crypto/sha1"',
                r'md5\.New\s*\(',
                r'sha1\.New\s*\(',
                r'md5\.Sum\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-326",
            "kisa_category": "부적절한 암호화 강도",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-326", "CWE-327"],
            "isms_p_control": "2.7.3",
            "cvss_base":     7.4,
            "fix_guide":     "crypto/sha256 또는 bcrypt를 사용하세요",
            "references":    ["https://pkg.go.dev/crypto/sha256"],
        },
    },
    # GO-SEC-005: Path Traversal
    {
        "id":         "GO-SEC-005",
        "message":    "Go Path Traversal: 검증 없는 파일 경로로 임의 파일 접근 가능",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'os\.(Open|ReadFile|Create|Remove)\s*\([^)]*r\.(URL|Form|FormValue)',
                r'filepath\.Join\s*\([^)]*r\.(URL|Form|FormValue)',
                r'http\.ServeFile\s*\(w\s*,\s*r\s*,\s*[^)]*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-22",
            "kisa_category": "경로 조작 및 자원 삽입",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-22"],
            "isms_p_control": "2.10.1",
            "cvss_base":     7.5,
            "fix_guide":     "filepath.Clean()과 strings.HasPrefix()로 경로 검증 후 사용하세요",
            "references":    ["https://pkg.go.dev/path/filepath#Clean"],
        },
    },
    # GO-SEC-006: TLS InsecureSkipVerify
    {
        "id":         "GO-SEC-006",
        "message":    "Go TLS 검증 비활성화: InsecureSkipVerify=true는 MitM 공격에 취약합니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'InsecureSkipVerify\s*:\s*true',
                r'tls\.Config\s*\{[^}]*InsecureSkipVerify\s*:\s*true',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-295",
            "kisa_category": "부적절한 인증서 검증",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-295"],
            "isms_p_control": "2.7.3",
            "cvss_base":     7.4,
            "fix_guide":     "운영 환경에서 InsecureSkipVerify를 제거하고 올바른 인증서를 사용하세요",
            "references":    ["https://pkg.go.dev/crypto/tls"],
        },
    },
    # GO-SEC-007: SSRF
    {
        "id":         "GO-SEC-007",
        "message":    "Go SSRF: 사용자 제어 URL로 내부 서버에 접근 가능합니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'http\.(Get|Post|Do)\s*\([^)]*r\.(URL|Form|FormValue|Query)',
                r'http\.NewRequest\s*\([^,]+,\s*[^,]*r\.(URL|FormValue)',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-918",
            "kisa_category": "서버 측 요청 위조",
            "owasp_2025":    "A10",
            "cwe_ids":       ["CWE-918"],
            "isms_p_control": "2.10.1",
            "cvss_base":     8.6,
            "fix_guide":     "허용된 호스트 화이트리스트로 URL을 검증하세요",
            "references":    ["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/"],
        },
    },
    # GO-SEC-008: Hardcoded HTTP bind 0.0.0.0
    {
        "id":         "GO-SEC-008",
        "message":    "Go HTTP ListenAndServe: 포트 0.0.0.0 바인딩은 모든 인터페이스에 노출됩니다",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'ListenAndServe\s*\(\s*"0\.0\.0\.0:',
                r'ListenAndServeTLS\s*\(\s*"0\.0\.0\.0:',
                r'net\.Listen\s*\(\s*"tcp"\s*,\s*"0\.0\.0\.0:',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-605",
            "kisa_category": "서비스 포트 노출",
            "owasp_2025":    "A05",
            "cwe_ids":       ["CWE-605"],
            "isms_p_control": "2.9.4",
            "cvss_base":     5.3,
            "fix_guide":     "내부 서비스는 127.0.0.1:port로 바인딩하세요",
            "references":    [],
        },
    },
    # GO-SEC-009: Goroutine Leak / context 미사용
    {
        "id":         "GO-SEC-009",
        "message":    "Go Goroutine Leak 위험: 무한 goroutine이 메모리 누수를 일으킬 수 있습니다",
        "severity":   "MEDIUM",
        "confidence": "LOW",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'go\s+func\s*\(\s*\)\s*\{[^}]*for\s*\{',
                r'go\s+func\s*\(\s*\)\s*\{[^}]*select\s*\{',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-401",
            "kisa_category": "메모리 누수",
            "owasp_2025":    "A05",
            "cwe_ids":       ["CWE-401"],
            "isms_p_control": "2.9.4",
            "cvss_base":     5.3,
            "fix_guide":     "context.Done() 채널로 goroutine 종료를 보장하세요",
            "references":    ["https://pkg.go.dev/context"],
        },
    },
    # GO-SEC-010: Race Condition
    {
        "id":         "GO-SEC-010",
        "message":    "Go Race Condition: 뮤텍스 없이 전역 변수를 goroutine에서 수정합니다",
        "severity":   "MEDIUM",
        "confidence": "LOW",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'var\s+\w+\s+(?:int|string|bool|map)\s*\n.*go\s+func',
                r'go\s+func[^}]+\}\s*\(\s*\)[^;]*\n[^/]*\w+\s*[+\-]?=',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-362",
            "kisa_category": "경쟁 조건",
            "owasp_2025":    "A04",
            "cwe_ids":       ["CWE-362"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.8,
            "fix_guide":     "sync.Mutex 또는 sync/atomic을 사용하세요",
            "references":    ["https://pkg.go.dev/sync"],
        },
    },
    # GO-SEC-011: JWT None Algorithm
    {
        "id":         "GO-SEC-011",
        "message":    "Go JWT none 알고리즘: 서명 검증을 우회할 수 있습니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'jwt\.Parse\s*\([^)]*\)\s*\{[^}]*return\s+nil',
                r'SigningMethodNone',
                r'jwt\.UnsafeAllowNoneSignatureType',
                r'alg.*=.*"none"',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-347",
            "kisa_category": "부적절한 암호서명 검증",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-347"],
            "isms_p_control": "2.7.3",
            "cvss_base":     9.1,
            "fix_guide":     "jwt.ParseWithClaims에 명시적 알고리즘 검증 함수를 전달하세요",
            "references":    ["https://pkg.go.dev/github.com/golang-jwt/jwt"],
        },
    },
    # GO-SEC-012: Open Redirect
    {
        "id":         "GO-SEC-012",
        "message":    "Go Open Redirect: 검증 없는 외부 URL 리다이렉트",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'http\.Redirect\s*\(w\s*,\s*r\s*,[^,)]*r\.(URL|FormValue|Query)',
                r'http\.Redirect\s*\(w\s*,\s*r\s*,[^,)]*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-601",
            "kisa_category": "URL 리다이렉션 취약점",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-601"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.1,
            "fix_guide":     "리다이렉트 URL이 화이트리스트에 포함되는지 검증하세요",
            "references":    [],
        },
    },
    # GO-SEC-013: Panic in HTTP Handler
    {
        "id":         "GO-SEC-013",
        "message":    "Go panic() in HTTP Handler: 복구 불가능한 패닉으로 서비스 장애 발생 가능",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'func\s+\w+Handler[^{]*\{[^}]*panic\s*\(',
                r'func\s+\w+\s*\(w\s+http\.ResponseWriter[^{]*\{[^}]*panic\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-248",
            "kisa_category": "잡히지 않은 예외",
            "owasp_2025":    "A05",
            "cwe_ids":       ["CWE-248"],
            "isms_p_control": "2.10.3",
            "cvss_base":     5.9,
            "fix_guide":     "recover()를 defer로 등록하고 에러를 반환하세요",
            "references":    [],
        },
    },
    # GO-SEC-014: Insecure Random
    {
        "id":         "GO-SEC-014",
        "message":    "Go 취약한 난수: math/rand는 암호학적으로 안전하지 않습니다",
        "severity":   "MEDIUM",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'"math/rand"',
                r'rand\.Intn\s*\(',
                r'rand\.New\s*\(rand\.NewSource\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-338",
            "kisa_category": "암호학적으로 취약한 의사 난수 생성기 사용",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-338"],
            "isms_p_control": "2.7.3",
            "cvss_base":     5.9,
            "fix_guide":     "보안이 필요한 경우 crypto/rand를 사용하세요",
            "references":    ["https://pkg.go.dev/crypto/rand"],
        },
    },
    # GO-SEC-015: fmt.Sprintf format injection
    {
        "id":         "GO-SEC-015",
        "message":    "Go Format Injection: fmt.Fprintf에 사용자 입력이 포맷 문자열로 전달됩니다",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["go"],
        "patterns": {
            "go": [
                r'fmt\.Fprintf\s*\(w\s*,\s*r\.(URL|FormValue)',
                r'fmt\.Fprintf\s*\(w\s*,[^"]*\+[^"]*\)',
                r'w\.Write\s*\(\s*\[\s*\]byte\s*\([^)]*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-134",
            "kisa_category": "포맷 문자열 취약점",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-134"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.5,
            "fix_guide":     "fmt.Fprintf(w, \"%s\", userInput) 형식으로 포맷 문자열을 명시하세요",
            "references":    [],
        },
    },
]


# ── C# 보안 룰 ────────────────────────────────────────────────────────────────
CSHARP_RULES = [
    # CS-SEC-001: SQL Injection
    {
        "id":         "CS-SEC-001",
        "message":    "C# SQL Injection: SqlCommand에 문자열 연결로 쿼리를 구성합니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'new\s+SqlCommand\s*\([^)]*\+',
                r'ExecuteReader\s*\(\s*"[^"]*"\s*\+',
                r'ExecuteNonQuery\s*\(\s*"[^"]*"\s*\+',
                r'"SELECT[^"]*"\s*\+',
                r'"INSERT[^"]*"\s*\+',
                r'"UPDATE[^"]*"\s*\+',
                r'"DELETE[^"]*"\s*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-89",
            "kisa_category": "SQL 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-89"],
            "isms_p_control": "2.10.1",
            "cvss_base":     9.8,
            "fix_guide":     "SqlParameter를 사용하여 파라미터화된 쿼리를 작성하세요",
            "references":    ["https://learn.microsoft.com/ko-kr/dotnet/api/system.data.sqlclient.sqlparameter"],
        },
    },
    # CS-SEC-002: Weak Cryptography
    {
        "id":         "CS-SEC-002",
        "message":    "C# 취약 암호화: MD5/SHA1/DES는 보안 취약점입니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'MD5\.Create\s*\(',
                r'SHA1\.Create\s*\(',
                r'DES\.Create\s*\(',
                r'RC2\.Create\s*\(',
                r'TripleDES\.Create\s*\(',
                r'new\s+MD5CryptoServiceProvider\s*\(',
                r'new\s+SHA1Managed\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-326",
            "kisa_category": "부적절한 암호화 강도",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-326", "CWE-327"],
            "isms_p_control": "2.7.3",
            "cvss_base":     7.4,
            "fix_guide":     "SHA256 또는 Argon2/BCrypt를 사용하세요",
            "references":    ["https://learn.microsoft.com/ko-kr/dotnet/api/system.security.cryptography.sha256"],
        },
    },
    # CS-SEC-003: Hardcoded Credentials
    {
        "id":         "CS-SEC-003",
        "message":    "C# 하드코딩 자격증명: 소스코드에 비밀번호/API키가 포함됩니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'(?i)(?:const|readonly)\s+string\s+\w*(?:password|pwd|secret|apikey|token)\w*\s*=\s*"[^"]{6,}"',
                r'(?i)Password\s*=\s*"[A-Za-z0-9!@#$%^&*]{6,}"',
                r'"sk-[A-Za-z0-9]{20,}"',
                r'"ghp_[A-Za-z0-9]{36}"',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-798",
            "kisa_category": "하드코딩된 암호화 키",
            "owasp_2025":    "A07",
            "cwe_ids":       ["CWE-798"],
            "isms_p_control": "2.7.1",
            "cvss_base":     7.5,
            "fix_guide":     "Environment.GetEnvironmentVariable() 또는 Azure Key Vault를 사용하세요",
            "references":    [],
        },
    },
    # CS-SEC-004: Command Injection
    {
        "id":         "CS-SEC-004",
        "message":    "C# Command Injection: ProcessStartInfo에 사용자 입력이 포함됩니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'ProcessStartInfo\s*\([^)]*\+',
                r'Process\.Start\s*\([^)]*\+',
                r'StartInfo\.Arguments\s*=\s*[^";]*\+',
                r'cmd\.exe.*\/c.*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-78",
            "kisa_category": "운영체제 명령어 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-78"],
            "isms_p_control": "2.10.2",
            "cvss_base":     9.8,
            "fix_guide":     "ProcessStartInfo.UseShellExecute=false로 설정하고 인자를 개별 속성으로 전달하세요",
            "references":    [],
        },
    },
    # CS-SEC-005: XSS
    {
        "id":         "CS-SEC-005",
        "message":    "C# XSS: 사용자 입력이 HTML로 직접 출력됩니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'Response\.Write\s*\([^)]*Request\.',
                r'return\s+Content\s*\(\s*[^,)]*Request\.',
                r'Html\.Raw\s*\(\s*[^)]*Request\.',
                r'@\{\s*Html\.Raw\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-79",
            "kisa_category": "크로스사이트 스크립팅",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-79"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.1,
            "fix_guide":     "HttpUtility.HtmlEncode() 또는 Razor @변수로 자동 인코딩하세요",
            "references":    [],
        },
    },
    # CS-SEC-006: Unsafe Deserialization
    {
        "id":         "CS-SEC-006",
        "message":    "C# 안전하지 않은 역직렬화: BinaryFormatter는 RCE 취약점이 있습니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'BinaryFormatter\s*\(\s*\)',
                r'new\s+BinaryFormatter',
                r'\.Deserialize\s*\([^)]*Stream',
                r'JavaScriptSerializer\s*\(\s*\)',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-502",
            "kisa_category": "신뢰할 수 없는 데이터의 역직렬화",
            "owasp_2025":    "A08",
            "cwe_ids":       ["CWE-502"],
            "isms_p_control": "2.10.3",
            "cvss_base":     9.8,
            "fix_guide":     "System.Text.Json 또는 Newtonsoft.Json을 안전하게 사용하세요",
            "references":    ["https://learn.microsoft.com/ko-kr/dotnet/standard/serialization/binaryformatter-security-guide"],
        },
    },
    # CS-SEC-007: Path Traversal
    {
        "id":         "CS-SEC-007",
        "message":    "C# Path Traversal: 사용자 입력으로 파일 경로를 구성합니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'File\.(ReadAllText|ReadAllBytes|Open|Create)\s*\([^)]*Request\.',
                r'Path\.Combine\s*\([^)]*Request\.',
                r'new\s+FileInfo\s*\([^)]*Request\.',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-22",
            "kisa_category": "경로 조작 및 자원 삽입",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-22"],
            "isms_p_control": "2.10.1",
            "cvss_base":     7.5,
            "fix_guide":     "Path.GetFullPath()로 경로를 정규화하고 허용 디렉토리 내에 있는지 검증하세요",
            "references":    [],
        },
    },
    # CS-SEC-008: LDAP Injection
    {
        "id":         "CS-SEC-008",
        "message":    "C# LDAP Injection: LDAP 쿼리에 사용자 입력이 삽입됩니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'DirectorySearcher\s*\([^)]*\+',
                r'DirectoryEntry\s*\([^)]*\+',
                r'Filter\s*=\s*"[^"]*"\s*\+',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-90",
            "kisa_category": "LDAP 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-90"],
            "isms_p_control": "2.10.1",
            "cvss_base":     7.5,
            "fix_guide":     "LDAP 입력에 특수문자를 이스케이프하세요",
            "references":    [],
        },
    },
    # CS-SEC-009: Open Redirect
    {
        "id":         "CS-SEC-009",
        "message":    "C# Open Redirect: 검증 없는 외부 URL 리다이렉트",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'Redirect\s*\(\s*Request\.',
                r'RedirectPermanent\s*\(\s*Request\.',
                r'Response\.Redirect\s*\(\s*[^)]*Request\.',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-601",
            "kisa_category": "URL 리다이렉션 취약점",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-601"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.1,
            "fix_guide":     "Url.IsLocalUrl() 또는 화이트리스트로 URL을 검증하세요",
            "references":    [],
        },
    },
    # CS-SEC-010: Insecure Cookie
    {
        "id":         "CS-SEC-010",
        "message":    "C# 안전하지 않은 쿠키: HttpOnly 또는 Secure 플래그가 없습니다",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'new\s+HttpCookie\s*\(\s*"[^"]*"\s*\)',
                r'Response\.Cookies\.Add\s*\(new\s+HttpCookie',
                r'CookieOptions\s*\{[^}]*\}(?!.*HttpOnly)',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-614",
            "kisa_category": "HTTPS 페이지에서 Secure 속성 없는 쿠키",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-614"],
            "isms_p_control": "2.10.1",
            "cvss_base":     5.4,
            "fix_guide":     "cookie.HttpOnly = true; cookie.Secure = true;를 설정하세요",
            "references":    [],
        },
    },
    # CS-SEC-011: SSRF via HttpClient/WebClient
    {
        "id":         "CS-SEC-011",
        "message":    "C# SSRF: HttpClient에 사용자 제어 URL이 전달됩니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'client\.GetAsync\s*\(\s*[^)]*Request\.',
                r'new\s+WebClient\s*\(\s*\)[^;]*\.DownloadString\s*\([^)]*Request\.',
                r'HttpClient\s*\(\s*\)[^;]*\.GetStringAsync\s*\([^)]*Request\.',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-918",
            "kisa_category": "서버 측 요청 위조",
            "owasp_2025":    "A10",
            "cwe_ids":       ["CWE-918"],
            "isms_p_control": "2.10.1",
            "cvss_base":     8.6,
            "fix_guide":     "URL을 화이트리스트로 검증하세요",
            "references":    [],
        },
    },
    # CS-SEC-012: Insecure Random
    {
        "id":         "CS-SEC-012",
        "message":    "C# 취약한 난수: System.Random은 암호학적으로 안전하지 않습니다",
        "severity":   "MEDIUM",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'new\s+Random\s*\(\s*\)',
                r'new\s+System\.Random\s*\(',
                r'Random\s*\(\s*\)\.Next\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-338",
            "kisa_category": "암호학적으로 취약한 의사 난수 생성기 사용",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-338"],
            "isms_p_control": "2.7.3",
            "cvss_base":     5.9,
            "fix_guide":     "보안 목적에는 System.Security.Cryptography.RandomNumberGenerator를 사용하세요",
            "references":    [],
        },
    },
    # CS-SEC-013: XXE (XML External Entity)
    {
        "id":         "CS-SEC-013",
        "message":    "C# XXE: XmlDocument에 외부 엔티티가 활성화되어 있습니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'new\s+XmlDocument\s*\(\s*\)',
                r'XmlReaderSettings\s*\{[^}]*(?!ProhibitDtd)',
                r'DtdProcessing\s*=\s*DtdProcessing\.Parse',
                r'new\s+XPathDocument\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-611",
            "kisa_category": "XML 외부 엔티티 주입",
            "owasp_2025":    "A05",
            "cwe_ids":       ["CWE-611"],
            "isms_p_control": "2.10.1",
            "cvss_base":     7.5,
            "fix_guide":     "XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit를 설정하세요",
            "references":    ["https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"],
        },
    },
    # CS-SEC-014: JWT 검증 없음
    {
        "id":         "CS-SEC-014",
        "message":    "C# JWT 검증 미흡: 토큰 서명 또는 만료 검증이 비활성화됩니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'ValidateSignature\s*=\s*false',
                r'ValidateLifetime\s*=\s*false',
                r'ValidateIssuer\s*=\s*false',
                r'ValidateAudience\s*=\s*false',
                r'RequireExpirationTime\s*=\s*false',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-347",
            "kisa_category": "부적절한 암호서명 검증",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-347"],
            "isms_p_control": "2.7.3",
            "cvss_base":     8.1,
            "fix_guide":     "TokenValidationParameters의 모든 검증 옵션을 활성화하세요",
            "references":    [],
        },
    },
    # CS-SEC-015: CORS AllowAll
    {
        "id":         "CS-SEC-015",
        "message":    "C# CORS 전체 허용: 모든 출처를 허용하면 CSRF/XSS 위험이 증가합니다",
        "severity":   "MEDIUM",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["csharp"],
        "patterns": {
            "csharp": [
                r'AllowAnyOrigin\s*\(\s*\)',
                r'WithOrigins\s*\(\s*"\*"\s*\)',
                r'AllowCredentials\s*\(\s*\)[^;]*AllowAnyOrigin',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-942",
            "kisa_category": "CORS 설정 취약점",
            "owasp_2025":    "A05",
            "cwe_ids":       ["CWE-942"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.5,
            "fix_guide":     "WithOrigins()에 허용할 도메인을 명시적으로 지정하세요",
            "references":    [],
        },
    },
]


# ── Ruby 보안 룰 ─────────────────────────────────────────────────────────────
RUBY_RULES = [
    # RB-SEC-001: SQL Injection
    {
        "id":         "RB-SEC-001",
        "message":    "Ruby SQL Injection: 문자열 보간으로 SQL 쿼리를 구성합니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'\.where\s*\(\s*"[^"]*#\{',
                r'\.find_by_sql\s*\(\s*"[^"]*#\{',
                r'\.execute\s*\(\s*"[^"]*#\{',
                r'ActiveRecord::Base\.connection\.execute\s*\(\s*"[^"]*#\{',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-89",
            "kisa_category": "SQL 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-89"],
            "isms_p_control": "2.10.1",
            "cvss_base":     9.8,
            "fix_guide":     ".where(\"field = ?\", value) 또는 해시 조건을 사용하세요",
            "references":    ["https://guides.rubyonrails.org/security.html#sql-injection"],
        },
    },
    # RB-SEC-002: Command Injection
    {
        "id":         "RB-SEC-002",
        "message":    "Ruby Command Injection: 셸 명령어에 사용자 입력이 삽입됩니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'`[^`]*#\{',
                r'system\s*\([^)]*#\{',
                r'exec\s*\([^)]*#\{',
                r'IO\.popen\s*\([^)]*#\{',
                r'Kernel\.system\s*\([^)]*#\{',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-78",
            "kisa_category": "운영체제 명령어 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-78"],
            "isms_p_control": "2.10.2",
            "cvss_base":     9.8,
            "fix_guide":     "Open3.capture3()를 배열 인자로 사용하세요",
            "references":    ["https://guides.rubyonrails.org/security.html#command-line-injection"],
        },
    },
    # RB-SEC-003: Hardcoded Secrets
    {
        "id":         "RB-SEC-003",
        "message":    "Ruby 하드코딩 자격증명: 소스코드에 비밀번호가 포함됩니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'(?i)password\s*=\s*["\'][A-Za-z0-9!@#$%^&*]{6,}["\']',
                r'(?i)secret\s*=\s*["\'][A-Za-z0-9!@#$%^&*]{8,}["\']',
                r'(?i)api_key\s*=\s*["\'][A-Za-z0-9_\-]{16,}["\']',
                r'"sk-[A-Za-z0-9]{20,}"',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-798",
            "kisa_category": "하드코딩된 암호화 키",
            "owasp_2025":    "A07",
            "cwe_ids":       ["CWE-798"],
            "isms_p_control": "2.7.1",
            "cvss_base":     7.5,
            "fix_guide":     "ENV['SECRET_KEY'] 또는 Rails credentials를 사용하세요",
            "references":    [],
        },
    },
    # RB-SEC-004: Mass Assignment
    {
        "id":         "RB-SEC-004",
        "message":    "Ruby Mass Assignment: attr_accessible 없이 모든 속성이 할당 가능합니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'\.create!\?\s*\(params\b',
                r'\.update_attributes!\?\s*\(params\b',
                r'\.new\s*\(params\b',
                r'permit!\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-915",
            "kisa_category": "권한 없는 변수 수정",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-915"],
            "isms_p_control": "2.10.1",
            "cvss_base":     8.1,
            "fix_guide":     "params.require().permit(:field1, :field2)로 허용 필드를 명시하세요",
            "references":    ["https://guides.rubyonrails.org/security.html#mass-assignment"],
        },
    },
    # RB-SEC-005: eval() 사용
    {
        "id":         "RB-SEC-005",
        "message":    "Ruby eval(): 사용자 입력을 Ruby 코드로 실행합니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'\beval\s*\([^)]*params\b',
                r'\beval\s*\([^)]*request\b',
                r'\binstance_eval\s*\([^)]*params\b',
                r'\bclass_eval\s*\([^)]*params\b',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-95",
            "kisa_category": "동적 코드 삽입",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-95"],
            "isms_p_control": "2.10.2",
            "cvss_base":     9.8,
            "fix_guide":     "eval() 사용을 피하고 구조화된 데이터를 사용하세요",
            "references":    [],
        },
    },
    # RB-SEC-006~010: 추가 Ruby 룰
    {
        "id":         "RB-SEC-006",
        "message":    "Ruby 취약한 YAML: YAML.load에 신뢰할 수 없는 데이터를 파싱합니다",
        "severity":   "CRITICAL",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'YAML\.load\s*\(',
                r'Psych\.load\s*\(',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-502",
            "kisa_category": "신뢰할 수 없는 데이터의 역직렬화",
            "owasp_2025":    "A08",
            "cwe_ids":       ["CWE-502"],
            "isms_p_control": "2.10.3",
            "cvss_base":     9.8,
            "fix_guide":     "YAML.safe_load() 또는 Psych.safe_load()를 사용하세요",
            "references":    [],
        },
    },
    {
        "id":         "RB-SEC-007",
        "message":    "Ruby XSS: html_safe 또는 raw 사용으로 자동 이스케이프가 비활성화됩니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'html_safe\s*$',
                r'\.html_safe',
                r'raw\s*\(\s*[^)]*params\b',
                r'raw\s*\(\s*[^)]*request\b',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-79",
            "kisa_category": "크로스사이트 스크립팅",
            "owasp_2025":    "A03",
            "cwe_ids":       ["CWE-79"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.1,
            "fix_guide":     "html_safe/raw 대신 ERB 자동 이스케이프를 사용하세요",
            "references":    [],
        },
    },
    {
        "id":         "RB-SEC-008",
        "message":    "Ruby 취약한 해시: MD5/SHA1 사용은 보안 취약점입니다",
        "severity":   "HIGH",
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'Digest::MD5\.',
                r'Digest::SHA1\.',
                r'OpenSSL::Digest::MD5',
                r'OpenSSL::Digest::SHA1',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-326",
            "kisa_category": "부적절한 암호화 강도",
            "owasp_2025":    "A02",
            "cwe_ids":       ["CWE-326"],
            "isms_p_control": "2.7.3",
            "cvss_base":     7.4,
            "fix_guide":     "BCrypt::Password 또는 Digest::SHA256을 사용하세요",
            "references":    [],
        },
    },
    {
        "id":         "RB-SEC-009",
        "message":    "Ruby Open Redirect: 검증 없는 외부 URL 리다이렉트",
        "severity":   "MEDIUM",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'redirect_to\s+params\[',
                r'redirect_to\s+[^,)]*params\.',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-601",
            "kisa_category": "URL 리다이렉션 취약점",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-601"],
            "isms_p_control": "2.10.1",
            "cvss_base":     6.1,
            "fix_guide":     "redirect_to root_path 등 내부 경로를 사용하거나 URL 검증 로직을 추가하세요",
            "references":    [],
        },
    },
    {
        "id":         "RB-SEC-010",
        "message":    "Ruby 경로 탐색: 사용자 입력으로 파일 경로를 구성합니다",
        "severity":   "HIGH",
        "confidence": "MEDIUM",
        "engine_tier": "L1",
        "languages":  ["ruby"],
        "patterns": {
            "ruby": [
                r'File\.read\s*\([^)]*params\[',
                r'File\.open\s*\([^)]*params\[',
                r'send_file\s+params\[',
                r'send_data\s+File\.read\s*\(\s*params\[',
            ]
        },
        "metadata": {
            "kisa_code":     "CWE-22",
            "kisa_category": "경로 조작 및 자원 삽입",
            "owasp_2025":    "A01",
            "cwe_ids":       ["CWE-22"],
            "isms_p_control": "2.10.1",
            "cvss_base":     7.5,
            "fix_guide":     "File.expand_path()로 경로를 정규화하고 허용 디렉토리를 검증하세요",
            "references":    [],
        },
    },
]


# ── 전체 합산 ─────────────────────────────────────────────────────────────────
MULTI_LANG_RULES: list = GO_RULES + CSHARP_RULES + RUBY_RULES

__all__ = ["GO_RULES", "CSHARP_RULES", "RUBY_RULES", "MULTI_LANG_RULES"]
