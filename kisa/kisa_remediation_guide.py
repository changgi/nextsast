"""
kisa/kisa_remediation_guide.py
NextSAST v7.1 — KISA 한국인터넷진흥원 보안취약점 조치방법 가이드

출처: 한국인터넷진흥원(KISA) 소프트웨어 보안약점 가이드
https://www.kisa.or.kr/2060305/form?postSeq=14&lang_type=KO

[가이드 목록]
  - SW 보안약점 진단 가이드 (Java·C·Python·PHP·Android)
  - 모바일 앱 보안취약점 조치방법 가이드
  - 클라우드 보안 취약점 조치방법
  - 개인정보 처리 보안취약점 가이드
  - 전자정부 프레임워크 보안취약점 조치방법
"""
from __future__ import annotations
from typing import Dict, List, Optional

# KISA 공식 보안약점 가이드 — 43개 취약 유형 (SW 보안약점 진단 가이드 기준)
KISA_VULN_GUIDE: Dict[str, Dict] = {

    # ── 입력 데이터 검증 및 표현 ──────────────────────────────────────────────
    "SV-1": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "SQL 삽입",
        "english":     "SQL Injection",
        "cwe":         "CWE-89",
        "risk":        "높음",
        "description": "외부 입력값이 SQL 쿼리문 구성에 사용되어 DB 조작 가능",
        "cause":       "사용자 입력을 검증 없이 SQL 쿼리에 직접 포함",
        "countermeasure": {
            "java":    "PreparedStatement 또는 CallableStatement 사용",
            "python":  "파라미터화 쿼리: cursor.execute(sql, (param,))",
            "php":     "PDO bindParam() 또는 mysqli_prepare() 사용",
            "c":       "SQL 쿼리 직접 생성 금지, DB 라이브러리 파라미터화 사용",
        },
        "kisa_ref":    "https://www.kisa.or.kr/ (SW보안약점진단가이드 SV-1)",
        "secure_code": {
            "java":   """// ✅ 안전한 코드
PreparedStatement pstmt = conn.prepareStatement(
    "SELECT * FROM users WHERE id = ?");
pstmt.setString(1, userId);
ResultSet rs = pstmt.executeQuery();""",
            "python": """# ✅ 안전한 코드
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))""",
        },
    },
    "SV-2": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "크로스사이트 스크립트",
        "english":     "Cross-Site Scripting (XSS)",
        "cwe":         "CWE-79",
        "risk":        "높음",
        "description": "웹 페이지에 악성 스크립트가 삽입되어 사용자 정보 탈취",
        "cause":       "사용자 입력을 HTML 응답에 인코딩 없이 출력",
        "countermeasure": {
            "java":    "OWASP Java Encoder 사용하여 출력 인코딩",
            "python":  "html.escape() 또는 markupsafe.escape() 사용",
            "php":     "htmlspecialchars($input, ENT_QUOTES) 사용",
            "javascript":"DOMPurify.sanitize() 사용, innerHTML 대신 textContent",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-2",
        "secure_code": {
            "python": """# ✅ 안전한 코드
import html
safe_output = html.escape(user_input)""",
        },
    },
    "SV-3": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "경로 조작 및 자원 삽입",
        "english":     "Path Traversal",
        "cwe":         "CWE-22",
        "risk":        "높음",
        "description": "../ 등으로 허용 범위 밖 파일에 접근",
        "cause":       "파일 경로 생성 시 외부 입력을 검증 없이 사용",
        "countermeasure": {
            "java":    "getCanonicalPath()로 정규화 후 허용 디렉토리 내인지 검사",
            "python":  "os.path.realpath() + 기준 디렉토리 범위 검사",
            "php":     "realpath() + 화이트리스트 검사",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-3",
        "secure_code": {
            "python": """# ✅ 안전한 코드
import os
BASE = os.path.realpath('/var/www/uploads')
target = os.path.realpath(os.path.join(BASE, user_input))
if not target.startswith(BASE + os.sep):
    raise ValueError("허용되지 않는 경로")""",
        },
    },
    "SV-4": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "OS 명령어 삽입",
        "english":     "OS Command Injection",
        "cwe":         "CWE-78",
        "risk":        "높음",
        "description": "외부 입력이 OS 명령어에 삽입되어 서버 임의 명령 실행",
        "cause":       "Runtime.exec(), system() 등에 외부 입력 직접 전달",
        "countermeasure": {
            "java":    "Runtime.exec(String[]) 배열 방식 사용, 메타문자 차단",
            "python":  "subprocess.run(list, shell=False) 사용",
            "php":     "escapeshellarg() 사용, 가능하면 직접 호출 회피",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-4",
        "secure_code": {
            "python": """# ✅ 안전한 코드
import subprocess
result = subprocess.run(['ls', '-la', target_dir],
                       shell=False, capture_output=True, timeout=10)""",
        },
    },
    "SV-5": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "LDAP 삽입",
        "english":     "LDAP Injection",
        "cwe":         "CWE-90",
        "risk":        "높음",
        "description": "LDAP 쿼리에 외부 입력이 삽입되어 디렉토리 정보 노출",
        "countermeasure": {"java":"LDAP 특수문자 이스케이프: (, ), *, /, NUL"},
        "kisa_ref":    "SW보안약점진단가이드 SV-5",
    },
    "SV-6": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "크로스사이트 요청 위조(CSRF)",
        "english":     "CSRF",
        "cwe":         "CWE-352",
        "risk":        "높음",
        "description": "인증된 사용자의 의도하지 않은 요청 실행 유도",
        "countermeasure": {
            "java":    "Spring Security CSRF 토큰 사용",
            "python":  "Django: CsrfViewMiddleware 활성화",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-6",
    },
    "SV-7": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "XXE(XML 외부 개체 주입)",
        "english":     "XML External Entity (XXE)",
        "cwe":         "CWE-611",
        "risk":        "높음",
        "description": "XML 파서가 외부 개체를 처리하여 파일 읽기·SSRF 발생",
        "countermeasure": {
            "java":    "DocumentBuilderFactory.setFeature() 외부 DTD 비활성화",
            "python":  "defusedxml 라이브러리 사용",
        },
        "secure_code": {
            "python": """# ✅ 안전한 코드
import defusedxml.ElementTree as ET
tree = ET.parse('data.xml')  # 외부 엔티티 자동 차단""",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-7",
    },
    "SV-8": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "서버사이드 요청 위조(SSRF)",
        "english":     "Server-Side Request Forgery (SSRF)",
        "cwe":         "CWE-918",
        "risk":        "높음",
        "description": "서버가 공격자가 지정한 내부 URL에 요청하여 내부 서비스 노출",
        "countermeasure": {
            "java":    "URL 화이트리스트 검증, RFC1918 사설IP 차단",
            "python":  "허용 도메인 목록 검증, requests 세션 훅 사용",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-8",
    },
    "SV-9": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "안전하지 않은 역직렬화",
        "english":     "Insecure Deserialization",
        "cwe":         "CWE-502",
        "risk":        "높음",
        "description": "신뢰할 수 없는 데이터 역직렬화로 원격코드 실행 가능",
        "countermeasure": {
            "java":    "ObjectInputFilter 사용, JSON/Protobuf로 대체",
            "python":  "pickle 대신 json.loads() 사용",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-9",
    },
    "SV-10": {
        "category":    "입력 데이터 검증 및 표현",
        "name":        "파일 업로드 취약점",
        "english":     "Unrestricted File Upload",
        "cwe":         "CWE-434",
        "risk":        "높음",
        "description": "악성 실행 파일 업로드 후 서버에서 실행 가능",
        "countermeasure": {
            "java":    "업로드 파일 확장자 화이트리스트, Magic Byte 검사, 저장 경로 웹루트 분리",
            "python":  "werkzeug secure_filename(), 확장자 제한, 경로 분리",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-10",
    },

    # ── 보안 기능 ──────────────────────────────────────────────────────────────
    "SV-20": {
        "category":    "보안 기능",
        "name":        "하드코딩된 비밀번호·키",
        "english":     "Hardcoded Credentials",
        "cwe":         "CWE-798",
        "risk":        "높음",
        "description": "소스코드에 자격증명이 하드코딩되어 버전관리 시스템에 노출",
        "countermeasure": {
            "java":    "Properties 파일 또는 환경변수 사용, Vault 권장",
            "python":  "os.environ.get() 또는 python-dotenv 사용",
            "all":     ".env 파일은 .gitignore에 반드시 포함",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-20",
    },
    "SV-21": {
        "category":    "보안 기능",
        "name":        "취약한 암호화 알고리즘",
        "english":     "Weak Cryptographic Algorithm",
        "cwe":         "CWE-327",
        "risk":        "높음",
        "description": "MD5·SHA-1·DES·RC4 등 취약한 알고리즘 사용",
        "countermeasure": {
            "java":    "AES-256-GCM, SHA-256 이상, TLS 1.3 사용",
            "python":  "hashlib.sha256(), cryptography 라이브러리 사용",
            "all":     "KISA 권고 암호 알고리즘: AES-256, SHA-3, RSA-3072 이상",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-21 / KISA 암호알고리즘 안내서",
    },
    "SV-22": {
        "category":    "보안 기능",
        "name":        "인증 없는 중요 기능 접근",
        "english":     "Missing Authentication",
        "cwe":         "CWE-306",
        "risk":        "높음",
        "description": "인증 없이 중요 기능에 접근 가능",
        "countermeasure": {
            "java":    "Spring Security: @PreAuthorize, SecurityConfig 강화",
            "python":  "Django: @login_required, FastAPI: Depends(get_current_user)",
        },
        "kisa_ref":    "SW보안약점진단가이드 SV-22",
    },

    # ── 개인정보 보호 (KISA 특화) ──────────────────────────────────────────────
    "SV-40": {
        "category":    "개인정보 보호",
        "name":        "주민등록번호 평문 저장",
        "english":     "RRN (Resident Registration Number) Plain Storage",
        "cwe":         "CWE-312",
        "risk":        "매우 높음",
        "description": "주민등록번호가 암호화 없이 DB에 저장 — 개인정보보호법 위반",
        "countermeasure": {
            "all":     "주민번호 수집 금지 원칙. 불가피시 AES-256 암호화 저장 + 마스킹 출력",
            "python":  "mask_rrn(rrn) → '900101-1******', 저장시 encrypt_aes256(rrn)",
            "legal":   "개인정보보호법 제24조: 고유식별정보 암호화 의무",
        },
        "kisa_ref":    "개인정보 처리 시스템 보안약점 가이드 / KISA",
        "kr_specific": True,
    },
    "SV-41": {
        "category":    "개인정보 보호",
        "name":        "신용카드 정보 평문 전송·저장",
        "english":     "Plaintext Payment Card Information",
        "cwe":         "CWE-311",
        "risk":        "매우 높음",
        "description": "신용카드 번호·CVV가 암호화 없이 전송 또는 저장",
        "countermeasure": {
            "all":     "PCI-DSS 준수 필수, CVV 절대 저장 금지, TLS 1.2+ 전송",
        },
        "kisa_ref":    "개인정보 처리 시스템 보안약점 가이드",
        "kr_specific": True,
    },

    # ── 전자정부 프레임워크 특화 ───────────────────────────────────────────────
    "SV-EG-1": {
        "category":    "전자정부 프레임워크",
        "name":        "eGovFrame SQL Injection",
        "english":     "eGovFrame iBatis/MyBatis SQL Injection",
        "cwe":         "CWE-89",
        "risk":        "높음",
        "description": "전자정부 프레임워크 iBatis/MyBatis에서 ${} 변수 직접 사용",
        "countermeasure": {
            "java":    "#{} 파라미터 바인딩 사용 (${} 금지), 검색 조건은 <if> 태그로 처리",
        },
        "secure_code": {
            "java":   """<!-- ✅ 안전한 코드 (MyBatis) -->
<select id="getUser" parameterType="String" resultType="UserVO">
    SELECT * FROM users WHERE user_id = #{userId}  <!-- #{} 사용 -->
</select>""",
        },
        "kisa_ref":    "전자정부 표준프레임워크 보안취약점 조치방법",
        "kr_specific": True,
    },
    "SV-EG-2": {
        "category":    "전자정부 프레임워크",
        "name":        "eGovFrame 파일 업로드 취약점",
        "english":     "eGovFrame File Upload Vulnerability",
        "cwe":         "CWE-434",
        "risk":        "높음",
        "description": "EgovFileUploadUtil 사용 시 파일 확장자 검증 미흡",
        "countermeasure": {
            "java":    "허용 확장자 화이트리스트, MIME 타입 검증, 저장 파일명 UUID로 변경",
        },
        "kisa_ref":    "전자정부 표준프레임워크 보안취약점 조치방법",
        "kr_specific": True,
    },
}

# KISA 암호 알고리즘 권고 (2024)
KISA_CRYPTO_GUIDANCE = {
    "block_cipher": {
        "recommended": ["AES-128", "AES-192", "AES-256", "ARIA-128", "ARIA-192", "ARIA-256", "SEED"],
        "deprecated":  ["DES", "3DES", "RC2", "RC4", "RC5", "SKIPJACK"],
        "note":        "ARIA: 국산 블록암호 알고리즘 (ISO/IEC 18033-3 표준)",
    },
    "hash": {
        "recommended": ["SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512"],
        "deprecated":  ["MD5", "SHA-1", "HAS-160"],
        "note":        "전자서명용 SHA-256 이상, 비밀번호 해시는 bcrypt/Argon2 권장",
    },
    "public_key": {
        "recommended": ["RSA-3072+", "ECDSA-256", "ECDH-256", "DH-3072+"],
        "deprecated":  ["RSA-1024", "DSA-1024", "ECDSA-192"],
    },
    "mac": {
        "recommended": ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"],
        "deprecated":  ["HMAC-MD5", "HMAC-SHA1"],
    },
    "reference":   "https://www.kisa.or.kr/ 암호알고리즘 및 키 길이 이용 안내서",
    "aria_info":   "ARIA: 국가보안연구소(NSRI)·KISA 공동 개발 국산 암호알고리즘",
}

# KISA 보안취약점 → ISMS-P 통제 매핑
KISA_TO_ISMS = {
    "SV-1":    ["2.6.4","2.8.1","2.8.2","2.10.5"],
    "SV-2":    ["2.8.1","2.8.2","2.10.5"],
    "SV-3":    ["2.6.2","2.6.3","2.8.1"],
    "SV-4":    ["2.8.1","2.10.5"],
    "SV-7":    ["2.8.1","2.8.2"],
    "SV-8":    ["2.6.1","2.6.7","2.8.1"],
    "SV-9":    ["2.8.1","2.8.2"],
    "SV-20":   ["2.7.1","2.7.2","2.5.4"],
    "SV-21":   ["2.7.1","2.7.2"],
    "SV-40":   ["3.1.3","3.2.3","2.7.1"],
    "SV-41":   ["2.7.1","3.2.3"],
    "SV-EG-1": ["2.6.4","2.8.1"],
    "SV-EG-2": ["2.8.1","2.10.5"],
}


class KISARemediationGuide:
    """KISA 보안취약점 조치방법 가이드 엔진"""

    def get_guide(self, sv_id: str) -> Optional[Dict]:
        return KISA_VULN_GUIDE.get(sv_id)

    def find_by_cwe(self, cwe_id: str) -> List[Dict]:
        return [
            {**v, "sv_id": k}
            for k, v in KISA_VULN_GUIDE.items()
            if v.get("cwe") == cwe_id
        ]

    def find_by_rule(self, rule_id: str) -> Optional[Dict]:
        """Ultra 규칙 ID → KISA 가이드 매핑"""
        rule_upper = rule_id.upper()
        cwe_rule_map = {
            "SQLI":      "SV-1",  "SQL":       "SV-1",
            "XSS":       "SV-2",  "SCRIPT":    "SV-2",
            "PATH":      "SV-3",  "TRAVERSAL": "SV-3",
            "CMD":       "SV-4",  "COMMAND":   "SV-4",
            "LDAP":      "SV-5",
            "CSRF":      "SV-6",
            "XXE":       "SV-7",  "XML_ENTITY":"SV-7",
            "SSRF":      "SV-8",
            "DESERIAL":  "SV-9",  "PICKLE":    "SV-9",
            "UPLOAD":    "SV-10",
            "HARDCODE":  "SV-20", "SECRET":    "SV-20",
            "WEAK_CRYPT":"SV-21", "MD5":       "SV-21", "SHA1":"SV-21",
            "AUTH":      "SV-22",
            "PII_KR":    "SV-40", "주민":      "SV-40",
            "EGOV":      "SV-EG-1",
        }
        for key, sv_id in cwe_rule_map.items():
            if key in rule_upper:
                guide = self.get_guide(sv_id)
                if guide:
                    return {**guide, "sv_id": sv_id}
        return None

    def get_isms_controls(self, sv_id: str) -> List[str]:
        return KISA_TO_ISMS.get(sv_id, [])

    def check_crypto_compliance(self, algorithm: str) -> Dict:
        """암호화 알고리즘 KISA 준수 여부 확인"""
        alg_upper = algorithm.upper().replace("-","")
        for category, info in KISA_CRYPTO_GUIDANCE.items():
            if category in ("reference","aria_info"):
                continue
            for alg in info.get("deprecated",[]):
                if alg.replace("-","").upper() in alg_upper:
                    return {
                        "compliant":   False,
                        "status":      "deprecated",
                        "category":    category,
                        "algorithm":   algorithm,
                        "recommended": info["recommended"],
                        "kisa_ref":    KISA_CRYPTO_GUIDANCE["reference"],
                    }
            for alg in info.get("recommended",[]):
                if alg.replace("-","").upper() in alg_upper:
                    return {
                        "compliant":   True,
                        "status":      "recommended",
                        "category":    category,
                        "algorithm":   algorithm,
                    }
        return {"compliant": None, "status": "unknown", "algorithm": algorithm}

    def get_kr_specific_guides(self) -> List[Dict]:
        """한국 특화 취약점 가이드만 반환"""
        return [
            {**v, "sv_id": k}
            for k, v in KISA_VULN_GUIDE.items()
            if v.get("kr_specific")
        ]

    def stats(self) -> Dict:
        kr_specific = sum(1 for v in KISA_VULN_GUIDE.values() if v.get("kr_specific"))
        by_cat = {}
        for v in KISA_VULN_GUIDE.values():
            cat = v.get("category","기타")
            by_cat[cat] = by_cat.get(cat,0) + 1
        return {
            "total_guides":  len(KISA_VULN_GUIDE),
            "kr_specific":   kr_specific,
            "by_category":   by_cat,
            "crypto_algos":  {
                cat: len(info.get("recommended",[]))
                for cat, info in KISA_CRYPTO_GUIDANCE.items()
                if isinstance(info, dict) and "recommended" in info
            },
            "isms_mappings": len(KISA_TO_ISMS),
            "source":        "한국인터넷진흥원(KISA) SW보안약점 진단가이드",
            "url":           "https://www.kisa.or.kr/",
        }
