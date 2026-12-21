"""
rules/world_class/ultra_rules_crypto_bs.py — Boneh–Shoup 기준 «암호 오용» P0 룰 6종

책: Jonathan Katz? 아니고 — Dan Boneh & Victor Shoup,
    *A Graduate Course in Applied Cryptography* (v0.6, https://toc.cryptobook.us/)
    장·절 번호와 (PDF 쪽 / 책 쪽) 쪽수를 references 에 함께 적는다.

  CRYPTO-BS-001  ECB 운용 모드 사용                       CRITICAL  §4.1, §5.3
  CRYPTO-BS-002  하드코딩된 키·IV·nonce                   CRITICAL  §5.5, §9.5, §8.10
  CRYPTO-BS-003  인증 없는 암호화(무결성 누락)            HIGH      §9.1, §9.4.1, §12.2.1
  CRYPTO-BS-004  취약 비밀번호 해시                        HIGH      §8.3, §18.4
  CRYPTO-BS-005  비밀 의존 비암호 난수                     HIGH(비밀 문맥) / MEDIUM(암호 헬퍼 대체)  §3.1, §3.7, §3.10
  CRYPTO-BS-006  TLS·인증서 검증 해제                      CRITICAL  §13.8, §21.10, §10.7

기존 룰과의 관계
  기존 ULTRA-CRYPTO-001/002/003/006·ULTRA-TLS-001, KISA 약한해시·하드코딩 키·난수·JWT 룰,
  Go/C#/Ruby 약한 해시 룰과 같은 줄이 겹친다. 룰 정의는 그대로 두고, 합쳐진 결과에서
  **같은 (파일, 줄)에 이 CRYPTO-BS 룰이 보고했으면 기존 룰의 같은 줄 보고를 내린다**
  (rules/overlap_dedupe.py). 기존 단위 시험과 이전 기준선 계보를 깨지 않으면서
  같은 줄이 두 룰로 중복 보고되지 않게 하려는 것이다.

오탐 가이드
  · 테스트(tests/·__tests__·spec·test_*)와 문서(docs/·*.md)는 `crypto_bs_scope` 가 건너뛴다.
    samples/·examples/ 는 조직 스캔 정책(2026-12-17 창기님 결정)대로 실제 실행 코드로 남긴다.
  · 주석·docstring 줄은 엔진(rules/suppression.py)이 건너뛴다.
  · 하드코딩 키: 환경변수·시크릿 참조($VAR, os.environ, process.env, ${{ secrets.* }})와
    자리표시자(your_key, change-me, placeholder, example, dummy …)는 `crypto_bs_hardcoded_key` 가 뺀다.
  · 인증 없는 암호화: 같은 파일에 HMAC·GCM·EtM 같은 인증 근거가 있으면 `crypto_bs_unauthenticated_encryption`
    이 뺀다(파일 단위 근사 — HMAC 이 다른 파일에 있는 경우는 한계).
  · 비밀번호 해시: 주변(±4줄·선언 줄·파일 이름)에 password·auth 문맥이 있을 때만 본다.
    체크섬·캐시 키용 md5/sha1 은 기존 약한 해시 룰이 문맥 심각도(LOW)로 다룬다.
  · Math.random(): 비밀 문맥이면 HIGH, 암호 헬퍼의 대체 구현(randomUuid·randomBytes 등)이면 MEDIUM.
    그 밖의 일반 사용(UI·샘플 시드·객체 id)은 보고하지 않는다 — 240개 저장소 파일럿 1차에서
    일반 MEDIUM 의 오탐률이 20%를 넘었고, 기존 난수 룰(ULTRA-CRYPTO-006·KISA-2-09·2-03)이
    문맥 LOW 로 계속 다룬다.
  · TLS 검증 해제: 개발용·자체서명이라고 줄에 명시한 표시(`# dev-only` 등)는 건너뛴다.
    Python `verify=False` 는 HTTP/TLS 클라이언트 자리에서만 본다(JWT `jwt.decode(verify=False)` 제외).
"""
from __future__ import annotations

from .ultra_rules_engine import UltraRule, Severity, Category

_BOOK = "Boneh–Shoup, A Graduate Course in Applied Cryptography (v0.6)"
_BOOK_URL = "https://toc.cryptobook.us/"


CRYPTO_BS_RULES = [
    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-001 — ECB 운용 모드 사용 (CRITICAL)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-001",
        name="ECB 운용 모드 사용 — 같은 평문 블록이 같은 암호문이 된다",
        severity=Severity.CRITICAL,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-327", "CWE-329"],
        owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조(안전조치의무)"],
        patterns=[
            r'["\']aes[-_](?:128|192|256)[-_]ecb["\']',
            r'["\']aes[-_]ecb["\']',
            r'["\'](?:aes|desede|blowfish)/ecb(?:/[a-z0-9]+)?["\']',
            r'\bCryptoJS\.(?-i:mode\.ECB)\b',
            r'\b(?:MCRYPT_|CRYPTO_)?(?-i:MODE_ECB)\b',
            r'\b(?-i:CipherMode)\.(?-i:ECB)\b',
            r'\b(?-i:modes)\.(?-i:ECB)\s*\(',
            r'\bNewECB(?:Encrypter|Decrypter)\b',
        ],
        languages=["python", "java", "javascript", "go", "csharp", "php", "kotlin", "ruby"],
        description=(
            "ECB 운용 모드는 각 블록을 독립적으로 암호화해 같은 평문 블록이 같은 암호문 블록이 된다 — "
            "패턴이 그대로 드러나 의미 보안(CPA)이 깨진다(Boneh–Shoup §4.1·§5.3)."
        ),
        remediation=(
            "AEAD — AES-GCM(고유 nonce) 또는 ChaCha20-Poly1305 를 사용한다. "
            "CBC 를 써야 하면 매번 새 무작위 IV + HMAC(SHA-256)로 Encrypt-then-MAC."
        ),
        references=[
            f"{_BOOK}, §4.1 (PDF p.112 / 책 p.96)",
            f"{_BOOK}, §5.3 (PDF p.197 / 책 p.181)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "ecb", "aes", "block-cipher", "boneh-shoup-4.1", "boneh-shoup-5.3"],
        cvss_base=8.1,
        exploitability="high",
        false_positive_rate="low",
        match_filter="crypto_bs_scope",
    ),

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-002 — 하드코딩된 키·IV·nonce (CRITICAL)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-002",
        name="하드코딩된 키·IV·nonce — 키가 소스에 고정되어 암호화가 무효화된다",
        severity=Severity.CRITICAL,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-321", "CWE-329", "CWE-798"],
        owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조(안전조치의무)", "정보통신망법 제45조"],
        patterns=[
            # Node createCipheriv: 두 번째 인수(키)가 문자열 리터럴 또는 Buffer.from('리터럴')
            r'create(?:De)?cipheriv\s*\(\s*["\'][^"\'\n]+["\']\s*,\s*'
            r'(?:b?["\'][A-Za-z0-9+/=_-]{8,}["\']|Buffer\.from\s*\(\s*["\'][A-Za-z0-9+/=_-]{8,}["\'])',
            # Node createCipheriv: 세 번째 인수(IV)가 문자열 리터럴 또는 Buffer.from('리터럴')
            r'create(?:De)?cipheriv\s*\([^)\n]*,[^,\n]*,\s*'
            r'(?:b?["\'][A-Za-z0-9+/=_-]{8,}["\']|Buffer\.from\s*\(\s*["\'][A-Za-z0-9+/=_-]{8,}["\'])',
            # Node createCipheriv: 0으로 채운 고정 IV — Buffer.alloc(16, 0)
            r'create(?:De)?cipheriv\s*\([^)\n]*Buffer\.alloc\s*\(\s*(?:12|16)\s*(?:,\s*0\s*)?\)',
            # iv / nonce 리터럴 대입
            r'\b(?:iv|iv_?bytes|initialization_?vector|nonce|nonce_?bytes|aes_?iv|cipher_?iv|IV|NONCE)'
            r'\s*[:=]\s*b?["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # secretKey / AES_KEY / SECRET_KEY 등 키 이름에 리터럴 대입
            r'\b(?:secret_?key|aes_?key|encryption_?key|encrypt_?key|decryption_?key|cipher_?key|'
            r'crypto_?key|hmac_?key|signing_?key|master_?key|private_?key|SECRET_KEY|AES_KEY|'
            r'ENCRYPTION_KEY|HMAC_KEY|secretKey|aesKey)\s*[:=]\s*b?["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # Python PyCryptodome: AES.new(b"literal-key", ...)
            r'\bAES\.new\s*\(\s*b?["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # Python cryptography: algorithms.AES(b"literal...")
            r'\balgorithms\.AES\s*\(\s*b?["\'][A-Za-z0-9+/=_-]{16,}["\']',
            # Java: new SecretKeySpec("literal...".getBytes(), ...) / new IvParameterSpec("literal...")
            r'new\s+(?:SecretKeySpec|IvParameterSpec)\s*\(\s*["\'][A-Za-z0-9+/=_-]{4,}["\']',
            # Go: aes.NewCipher([]byte("literal...")) / hmac.New(..., []byte("literal..."))
            r'(?:aes\.NewCipher|hmac\.New)\s*\(\s*(?:[^,\n]*,\s*)?\[\]byte\s*\(\s*'
            r'["\'][A-Za-z0-9+/=_-]{8,}["\']\s*\)',
            # PHP openssl_encrypt($data, 'AES-256-CBC', 'literal-key', ...)
            r'openssl_(?:en|de)crypt\s*\(\s*[^,\n]+,\s*["\'][^"\'\n]+["\']\s*,\s*'
            r'["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # Node createHmac('sha256', 'literal-secret') / jwt.sign(..., 'literal-secret')
            r'createHmac\s*\(\s*["\'][^"\'\n]+["\']\s*,\s*["\'][A-Za-z0-9+/=_-]{8,}["\']',
            r'jwt\.(?:sign|verify)\s*\(\s*[^,\n]+,\s*["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # Node 키·IV 변수에 Buffer.from('리터럴') 대입
            r'\b(?:iv|key|nonce|secret|secretKey|aesKey|aes_?key|secret_?key)\w*\s*[:=]\s*'
            r'Buffer\.from\s*\(\s*["\'][A-Za-z0-9+/=_-]{8,}["\']',
            # 고정 키 버퍼: Buffer.alloc(16|24|32) (0으로 채움)
            r'\b(?:iv|key|nonce|secret)\w*\s*[:=]\s*Buffer\.alloc\s*\(\s*(?:12|16|24|32)\s*(?:,\s*0\s*)?\)',
        ],
        languages=["python", "java", "javascript", "go", "csharp", "php", "ruby", "kotlin"],
        description=(
            "암호화 키·IV·nonce 가 소스코드의 문자열 리터럴로 고정되어 있다 — 저장소가 보이면 누구나 "
            "복호화할 수 있고, 같은 IV/nonce 재사용은 nonce 기반 암호의 안전성을 무너뜨린다"
            "(Boneh–Shoup §5.5·§9.5·§8.10)."
        ),
        remediation=(
            "키는 환경변수·KMS/HSM·시크릿 저장소에서 로드한다. IV/nonce 는 매 암호화마다 "
            "CSPRNG(crypto.randomBytes·secrets.token_bytes·SecureRandom)로 새로 만든다."
        ),
        references=[
            f"{_BOOK}, §5.5 (PDF p.217 / 책 p.201)",
            f"{_BOOK}, §9.5 (PDF p.393 / 책 p.377)",
            f"{_BOOK}, §8.10 (PDF p.340 / 책 p.324)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "hardcoded-key", "iv", "nonce", "boneh-shoup-5.5"],
        cvss_base=9.1,
        exploitability="very_high",
        false_positive_rate="medium",
        match_filter="crypto_bs_scope,crypto_bs_hardcoded_key",
    ),

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-003 — 인증 없는 암호화 (무결성 누락) (HIGH)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-003",
        name="인증 없는 암호화 — 무결성(MAC/AEAD) 없는 기밀성만의 암호화",
        severity=Severity.HIGH,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-353", "CWE-327"],
        owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조(안전조치의무)"],
        patterns=[
            r'create(?:De)?cipheriv\s*\(\s*["\'](?:aes|des|des3|bf|sm4)-(?:128-|192-|256-)?cbc["\']',
            r'\bcreateCipher\s*\(',
            r'Cipher\.getInstance\s*\(\s*["\'](?:AES|DES|DESede|Blowfish|SM4)/CBC(?:/[A-Za-z0-9]+)?["\']',
            r'\b(?-i:modes)\.(?-i:CBC)\s*\(',
            r'\bAES\.new\s*\([^)\n]*,\s*AES\.MODE_CBC\b',
            r'openssl_(?:en|de)crypt\s*\([^)\n]*["\'][a-z0-9-]+-cbc["\']',
            r'\bNewCBC(?:Encrypter|Decrypter)\s*\(',
            r'["\'](?:aes|des|des3|bf|sm4)-(?:128-|192-|256-)?cbc["\']',
        ],
        languages=["python", "java", "javascript", "go", "php", "ruby"],
        description=(
            "CBC 등 기밀성만 제공하는 모드로 암호화하면서 무결성(HMAC·AEAD 태그) 검증이 없다 — "
            "암호문 변조·패딩 오라클 공격에 노출된다(Boneh–Shoup §9.1·§9.4.1·§12.2.1)."
        ),
        remediation=(
            "AES-GCM 등 AEAD 를 쓰거나, CBC 라면 Encrypt-then-MAC(HMAC-SHA-256, 상수시간 비교)을 "
            "적용한다. Node 의 deprecated createCipher() 대신 createCipheriv() + 인증 모드."
        ),
        references=[
            f"{_BOOK}, §9.1 (PDF p.374 / 책 p.358)",
            f"{_BOOK}, §9.4.1 (PDF p.383 / 책 p.367)",
            f"{_BOOK}, §12.2.1 (PDF p.485 / 책 p.469)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "aead", "cbc", "integrity", "hmac", "boneh-shoup-9.1"],
        cvss_base=7.5,
        exploitability="high",
        false_positive_rate="medium",
        match_filter="crypto_bs_scope,crypto_bs_unauthenticated_encryption",
    ),

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-004 — 취약 비밀번호 해시 (HIGH)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-004",
        name="취약한 비밀번호 해시 — MD5/SHA-1 단일 해시로 비밀번호를 저장한다",
        severity=Severity.HIGH,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-916", "CWE-328", "CWE-327"],
        owasp_refs=["A02:2025", "A07:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조(안전조치의무)", "개인정보보호법 시행령 제30조(안전조치기준)"],
        patterns=[
            r'\bhashlib\.(?:md5|sha1)\s*\(',
            r'\bhashlib\.new\s*\(\s*["\'](?:md5|sha1)["\']',
            r'\bcreateHash\s*\(\s*["\'](?:md5|sha1)["\']',
            r'MessageDigest\.getInstance\s*\(\s*["\'](?:MD5|SHA-?1)["\']',
            r'\b(?:md5|sha1)\s*\(\s*\$?[A-Za-z_][\w\.]*(?:password|passwd|pwd|pass)\b',
            r'\b(?:md5|sha1)\s*\(\s*\$(?:password|passwd|pwd|pass|_POST\[)',
            r'\b(?:md5|sha1)\.(?:New|Sum)\s*\(',
            r'\b(?:MD5|SHA1)\.Create\s*\(',
            r'\bDigest::(?:MD5|SHA1)\b',
            r'\bCryptoJS\.(?:MD5|SHA1)\s*\(',
        ],
        languages=["python", "java", "javascript", "php", "ruby", "go", "csharp"],
        description=(
            "비밀번호를 MD5/SHA-1 같은 빠른 해시 한 번으로 저장한다 — 생일 공격과 사전·레인보우 공격 "
            "비용이 너무 낮고, salt·반복·메모리 경도(KDF)가 없다(Boneh–Shoup §8.3·§18.4)."
        ),
        remediation=(
            "Argon2id, scrypt, bcrypt 또는 PBKDF2-HMAC-SHA-256(충분한 반복·salt)로 저장한다. "
            "기존 MD5/SHA-1 해시는 다음 로그인 때 점진적으로 교체한다."
        ),
        references=[
            f"{_BOOK}, §8.3 (PDF p.309 / 책 p.293)",
            f"{_BOOK}, §18.4 (PDF p.738 / 책 p.724)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "password-hash", "md5", "sha1", "boneh-shoup-18.4"],
        cvss_base=7.5,
        exploitability="high",
        false_positive_rate="low",
        match_filter="crypto_bs_scope,crypto_bs_weak_password_hash",
    ),

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-005 — 비밀 의존 비암호 난수 (HIGH 비밀 문맥 / MEDIUM 일반)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-005",
        name="비밀 의존 비암호 난수 — Math.random()/Random()/random 은 예측 가능하다",
        # severity 는 기본값(HIGH) — 문맥 훅 crypto_bs_insecure_random 이 비밀 문맥 HIGH /
        # 암호 헬퍼 대체 구현 MEDIUM 을 정하고, 일반 용도는 필터가 건너뛴다(파일럿 1차 보강).
        severity=Severity.HIGH,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-338", "CWE-330"],
        owasp_refs=["A02:2025"],
        isms_p_ctrl="2.7.2",
        law_refs=["개인정보보호법 제29조(안전조치의무)"],
        patterns=[
            r'\bMath\.random\s*\(\s*\)',
            r'\bnew\s+(?:java\.util\.)?Random\s*\(',
            r'\bThreadLocalRandom\.current\s*\(\s*\)\s*\.\s*\w+\s*\(',
            r'\brandom\.(?:random|randint|randrange|choice|choices|shuffle|uniform|getrandbits|sample|randbytes)\s*\(',
            r'\brandom\.Random\s*\(',
            r'\b(?:mt_rand|array_rand)\s*\(',
            r'\bmath/rand\b',
            r'\brand\.(?:Intn|Int63|Int31|Float64|Read|Shuffle|Perm|NewSource)\b',
            r'\bRandom\.new\b',
        ],
        languages=["python", "java", "javascript", "php", "go", "csharp", "ruby"],
        description=(
            "토큰·nonce·IV·salt·OTP·세션 같은 비밀값을 비암호 PRNG(Math.random, java.util.Random, "
            "Python random, math/rand)로 만든다 — 내부 상태를 관찰·추측하면 다음 출력을 예측할 수 "
            "있다(Boneh–Shoup §3.1·§3.7·§3.10). 일반(비밀 문맥·암호 헬퍼 외) 사용은 기존 난수 룰이 "
            "문맥 LOW 로 다룬다."
        ),
        remediation=(
            "secrets.token_urlsafe()/token_hex(), crypto.randomBytes()/randomUUID(), "
            "SecureRandom, crypto/rand 를 사용한다."
        ),
        references=[
            f"{_BOOK}, §3.1 (PDF p.61 / 책 p.45)",
            f"{_BOOK}, §3.7 (PDF p.86 / 책 p.70)",
            f"{_BOOK}, §3.10 (PDF p.96 / 책 p.80)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "prng", "random", "token", "nonce", "boneh-shoup-3.10"],
        cvss_base=7.5,
        exploitability="medium",
        false_positive_rate="medium",
        match_filter="crypto_bs_scope,crypto_bs_insecure_random",
    ),

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO-BS-006 — TLS·인증서 검증 해제 (CRITICAL)
    # ══════════════════════════════════════════════════════════════════════════
    UltraRule(
        id="CRYPTO-BS-006",
        name="TLS·인증서 검증 해제 — 중간자(MITM) 공격 무방비",
        severity=Severity.CRITICAL,
        category=Category.CRYPTO_FAILURE,
        cwe_ids=["CWE-295"],
        owasp_refs=["A02:2025", "A07:2025"],
        isms_p_ctrl="2.7.3",
        law_refs=["개인정보보호법 제29조(안전조치의무)", "전자금융거래법 제21조"],
        patterns=[
            r'rejectUnauthorized\s*:\s*false',
            r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']?0["\']?',
            r'checkServerIdentity\s*:\s*\(\s*\)\s*=>\s*(?:\{\s*\}|null|undefined)',
            r'\bstrictSSL\s*:\s*false',
            r'\bverify\s*=\s*False\b',
            r'\b_create_unverified_context\s*\(',
            r'\bssl\.CERT_NONE\b',
            r'\bcheck_hostname\s*=\s*False\b',
            r'\bassert_hostname\s*=\s*False\b',
            r'InsecureSkipVerify\s*:\s*true',
            r'CURLOPT_SSL_VERIFYPEER\s*(?:=>|=|,)?\s*(?:false|0L?|FALSE)\b',
            r'CURLOPT_SSL_VERIFYHOST\s*(?:=>|=|,)?\s*(?:false|0L?|FALSE)\b',
            r'verify_peer(?:_name)?\s*["\']?\s*=>\s*false',
            r'allow_self_signed\s*["\']?\s*=>\s*true',
            r'OpenSSL::SSL::VERIFY_NONE',
            r'ServerCertificateValidationCallback\s*[+]?=\s*(?:[^;\n]*=>\s*true|delegate\s*\{?\s*return\s+true)',
            r'TrustStrategy[^\n;]*ALLOW_SELF_SIGNED',
            r'\.setHostnameVerifier\s*\(\s*(?:ALLOW_ALL|NoopHostnameVerifier|[^\n)]*ALLOW_ALL_HOSTNAME_VERIFIER)',
            r'\bTrustAllCerts\b',
            r'ALLOW_ALL_HOSTNAME_VERIFIER',
        ],
        languages=["python", "java", "javascript", "go", "csharp", "php", "ruby", "c", "cpp"],
        description=(
            "TLS 클라이언트가 서버 인증서·호스트 이름 검증을 끈다 — 인증서 체인과 이름 확인이 "
            "보장하는 인증을 버리므로 중간자가 어떤 인증서로든 세션을 가로챌 수 있다"
            "(Boneh–Shoup §13.8·§21.10·§10.7)."
        ),
        remediation=(
            "검증을 켠다(verify=True, rejectUnauthorized:true, InsecureSkipVerify:false). "
            "자체서명 서버는 코드로 끄지 말고 신뢰 CA 번들 또는 시스템 신뢰 저장소에 등록한다."
        ),
        references=[
            f"{_BOOK}, §13.8 (PDF p.582 / 책 p.566)",
            f"{_BOOK}, §21.10 (PDF p.911 / 책 p.897)",
            f"{_BOOK}, §10.7 (PDF p.433 / 책 p.417)",
            _BOOK_URL,
        ],
        tags=["crypto-bs", "boneh-shoup", "tls", "certificate", "mitm", "verify", "boneh-shoup-13.8"],
        cvss_base=9.1,
        exploitability="very_high",
        false_positive_rate="low",
        match_filter="crypto_bs_scope,crypto_bs_tls_verify",
    ),
]
