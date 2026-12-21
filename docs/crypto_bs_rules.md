# Boneh–Shoup 암호 오용 룰 (CRYPTO-BS-001 ~ 006)

> 《A Graduate Course in Applied Cryptography》 (Dan Boneh · Victor Shoup, v0.6,
> <https://toc.cryptobook.us/>)의 장·절을 근거로 넣은 **암호 오용 P0 룰 6종**이다.
> 룰 ID·심각도·패턴·책 근거·오탐 가이드는
> `deliverables/cryptography-boneh-shoup-20261221/03_프로젝트_반영_적용계획.md` §2.2 의 P0 를
> 구현한 것이다.

## 한눈에 보기

| 룰 ID | 이름 | 심각도 | CWE | 책 근거 (PDF 쪽 / 책 쪽) |
|---|---|---|---|---|
| `CRYPTO-BS-001` | ECB 운용 모드 사용 | CRITICAL | CWE-327, CWE-329 | §4.1 (112/96), §5.3 (197/181) |
| `CRYPTO-BS-002` | 하드코딩된 키·IV·nonce | CRITICAL | CWE-321, CWE-329, CWE-798 | §5.5 (217/201), §9.5 (393/377), §8.10 (340/324) |
| `CRYPTO-BS-003` | 인증 없는 암호화(무결성 누락) | HIGH | CWE-353, CWE-327 | §9.1 (374/358), §9.4.1 (383/367), §12.2.1 (485/469) |
| `CRYPTO-BS-004` | 취약한 비밀번호 해시 | HIGH | CWE-916, CWE-328, CWE-327 | §8.3 (309/293), §18.4 (738/724) |
| `CRYPTO-BS-005` | 비밀 의존 비암호 난수 | HIGH(비밀 문맥) / MEDIUM(암호 헬퍼 대체) | CWE-338, CWE-330 | §3.1 (61/45), §3.7 (86/70), §3.10 (96/80) |
| `CRYPTO-BS-006` | TLS·인증서 검증 해제 | CRITICAL | CWE-295 | §13.8 (582/566), §21.10 (911/897), §10.7 (433/417) |

- 구현: `rules/world_class/ultra_rules_crypto_bs.py` (`CRYPTO_BS_RULES`, 6룰)
- 문맥 필터: `rules/match_filters.py` ㉜절(`crypto_bs_*`)
- 기존 룰과의 같은 줄 중복 정리: `rules/overlap_dedupe.py`
- 회귀 시험·fixture: `tests/test_crypto_bs.py`, `tests/fixtures/crypto_bs/`

## 기존 룰과의 관계 (중복 보고 방지)

새 6룰은 기존 룰이 이미 보던 자리와 **같은 (파일, 줄)** 에서 겹친다. 룰 정의는 지우지 않고
(기존 단위 시험·이전 기준선 계보 보존), 합친 결과에서 **정본(CRYPTO-BS)이 그 줄을 보고했으면
그 줄의 기존 룰 보고를 내린다** — `rules/overlap_dedupe.py` 의 `SUPERSEDED_ON_SAME_LINE`.

| 정본 | 같은 줄에서 자리를 내주는 기존 룰 |
|---|---|
| `CRYPTO-BS-001` | `ULTRA-CRYPTO-002` |
| `CRYPTO-BS-002` | `ULTRA-CRYPTO-003`, `KR-GOV-KISA-2-02-HARDCODED-KEY`, `KR-GOV-KISA-2-05-PLAINTEXT-001`, `ULTRA-AUTH-001` |
| `CRYPTO-BS-003` | (새 자리 — 겹치는 기존 룰 없음) |
| `CRYPTO-BS-004` | `ULTRA-CRYPTO-001`, `KR-GOV-KISA-2-01-CRYPTO-WEAK`, `KR-GOV-KISA-2-04-CRYPTO-001`, `GO-SEC-004`, `CS-SEC-002`, `RB-SEC-008` |
| `CRYPTO-BS-005` | `ULTRA-CRYPTO-006`, `KR-GOV-KISA-2-03-RAND-WEAK`, `KR-GOV-KISA-2-09-RAND-001` |
| `CRYPTO-BS-006` | `ULTRA-TLS-001`, `KR-GOV-KISA-2-17-JWT-001`, `GO-SEC-006` |

- 서로 **다른 결함**이 한 줄에 있으면(예: `createCipheriv('aes-128-ecb', 'literal-key', …)`
  → ECB + 하드코딩 키) 정본끼리라 둘 다 남는다.
- 같은 (파일, 줄, 룰)은 한 건으로 합친다.
- 적용 지점: `UltraRulesEngine.scan_text`(Ultra 안), `main.py scan`(L1+Ultra 합친 뒤),
  조직 스캔(`run_org_scan.py` 의 `dedupe`).

## 룰별 탐지·오탐 가이드

### CRYPTO-BS-001 — ECB 운용 모드 (CRITICAL)

- 탐지: `aes-128-ecb`/`aes-256-ecb` 문자열, Java `Cipher.getInstance("AES/ECB/…")`,
  `MODE_ECB`(PyCryptodome `AES.MODE_ECB`·`CRYPTO_MODE_ECB`), `CipherMode.ECB`,
  `CryptoJS.mode.ECB`, `modes.ECB()`(cryptography), Go `NewECBEncrypter`.
- 양성: `crypto.createCipheriv('aes-256-ecb', key, iv)` · `AES.new(key, AES.MODE_ECB)`
- 음성: `modes.GCM(nonce)` · `createCipheriv('aes-256-gcm', …)`
- 오탐 가이드: 테스트 경로·문서에 적은 설명용 상수는 `crypto_bs_scope` 가 건너뛴다.
  주석 줄은 엔진이 건너뛴다.
- 고침: AES-GCM(고유 nonce) 또는 ChaCha20-Poly1305, CBC 면 새 IV + HMAC(Encrypt-then-MAC).

### CRYPTO-BS-002 — 하드코딩된 키·IV·nonce (CRITICAL)

- 탐지: `createCipheriv(…, 'literal-key' / Buffer.from('literal'))`, IV/nonce 리터럴 대입,
  `secretKey`/`AES_KEY`/`SECRET_KEY` 리터럴, `Buffer.alloc(16, 0)` 고정 IV,
  Java `new SecretKeySpec("literal…")`, Python `AES.new(b"literal…")`,
  Go `aes.NewCipher([]byte("literal…"))`, PHP `openssl_encrypt($d, 'AES-256-CBC', 'literal')`,
  `createHmac(…, 'literal')`, `jwt.sign(…, 'literal')`.
- 양성: `iv = '0000000000000000'` · `const secretKey = 'f3k9s0d8f7g6h5j4k3l2'`
- 음성: `key = os.environ['AES_KEY']` · `iv = get_random_bytes(16)` · `SECRET_KEY = 'your-secret-key-change-me'`
- 오탐 가이드: 환경변수·시크릿 참조(`$VAR`, `os.environ`, `process.env`, `${{ secrets.* }}`),
  템플릿 보간(`${…}`), 자리표시자(`your_*`, `change-me`, `placeholder`, `example`, `dummy`)는
  `crypto_bs_hardcoded_key` 가 뺀다. 공백이 있는 문자열(문장)은 키 리터럴 패턴에 맞지 않는다.
- 고침: 키는 환경변수·KMS/HSM·시크릿 저장소, IV/nonce 는 매번 CSPRNG 로 새로 만든다.

### CRYPTO-BS-003 — 인증 없는 암호화 (HIGH)

- 탐지: Node `createCipheriv('aes-*-cbc')`, deprecated `createCipher(`, Java
  `Cipher.getInstance("AES/CBC/PKCS5Padding")`, Python `modes.CBC(`, PyCryptodome
  `AES.MODE_CBC`, PHP `openssl_encrypt(…'-cbc')`, Go `NewCBCEncrypter`.
  같은 파일에 HMAC·GCM·EtM 같은 인증 근거가 **없을 때만** 보고한다.
- 양성: HMAC·GCM 이 없는 파일의 `createCipheriv('aes-256-cbc', key, iv)`
- 음성: 같은 파일에 `createHmac('sha256', key)`·GCM 이 있는 Encrypt-then-MAC 구성
- 오탐 가이드: `crypto_bs_unauthenticated_encryption` 이 파일의 코드 줄에서
  `createHmac|hmac.new|HmacSHA|GCM|authTag|Poly1305|AEAD|encrypt-then-mac` 를 찾으면 뺀다
  (주석 줄은 보지 않는다). `createCipher(` 는 인증과 무관하게 항상 보고한다.
- 한계: 파일 단위 근사다 — HMAC 이 **다른 파일**에 있는 구성은 찾지 못한다.
- 고침: AES-GCM 등 AEAD, 또는 CBC + HMAC-SHA-256(상수시간 비교).

### CRYPTO-BS-004 — 취약한 비밀번호 해시 (HIGH)

- 탐지: `hashlib.md5/sha1(`, `hashlib.new('md5'|'sha1')`, `createHash('md5'|'sha1')`,
  `MessageDigest.getInstance("MD5"|"SHA-1")`, PHP `md5($password)`/`sha1(…)`,
  Go `md5.New/Sum`, C# `MD5/SHA1.Create`, Ruby `Digest::MD5/SHA1`, `CryptoJS.MD5/SHA1`.
  **비밀번호 문맥**(주변 ±4줄·선언 줄·파일 이름에 password·passwd·pwd·auth·login·credential·비밀번호)
  일 때만 보고한다.
- 양성: `hashlib.md5(password.encode()).hexdigest()`
- 음성: `hashlib.md5(data).hexdigest()`(체크섬 — 기존 약한 해시 룰이 LOW 로 다룬다)
- 오탐 가이드: `crypto_bs_weak_password_hash` 가 비밀번호 문맥을 요구한다.
- 고침: Argon2id·scrypt·bcrypt·PBKDF2-HMAC-SHA-256(충분한 반복 + salt).

### CRYPTO-BS-005 — 비밀 의존 비암호 난수 (HIGH / MEDIUM)

- 탐지: `Math.random()`, `new Random()`(Java·C#), `ThreadLocalRandom.current()…`,
  Python `random.*`/`random.Random(`, PHP `mt_rand`/`array_rand`, Go `math/rand`·`rand.Intn`,
  Ruby `Random.new`.
- 심각도: 비밀 문맥(token·nonce·iv·salt·otp·secret·session·csrf·인증·발급·예약·code·키 이름…)이면
  **HIGH**, 암호 헬퍼의 대체 구현(`randomUuid`·`randomBytes`·`getRandomValues`·`web-crypto`…)이면
  **MEDIUM**.
- 2026-12-21 240개 저장소 파일럿 1차에서 «일반 MEDIUM» 을 그대로 적용하자 UI·샘플 시드·객체 id가
  대부분(오탐률 20% 초과)이라 **필터를 보강**했다: 비밀 문맥도 암호 헬퍼 대체 구현도 아닌 일반
  사용은 보고하지 않고, 기존 난수 룰(ULTRA-CRYPTO-006·KISA-2-09·2-03)이 문맥 LOW 로 계속 다룬다.
- 양성: `token = Math.random().toString(36).slice(2)` (HIGH) ·
  `export function randomUuid() { return Math.random()… }` (MEDIUM)
- 음성(건너뜀): `const hue = Math.floor(Math.random() * 360)` · `random.Random(seed)` 샘플 시드 ·
  `articles.sort(() => Math.random() - 0.5)` · `toast` id
- 고침: `secrets.token_urlsafe()`, `crypto.randomBytes()`/`randomUUID()`, `SecureRandom`, `crypto/rand`.

### CRYPTO-BS-006 — TLS·인증서 검증 해제 (CRITICAL)

- 탐지: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`,
  `checkServerIdentity: () => undefined`, `verify=False`(HTTP/TLS 클라이언트 자리),
  `ssl._create_unverified_context()`, `ssl.CERT_NONE`, `check_hostname = False`,
  `InsecureSkipVerify: true`, `CURLOPT_SSL_VERIFYPEER/VERIFYHOST => false|0`,
  `verify_peer => false`, `OpenSSL::SSL::VERIFY_NONE`, `ServerCertificateValidationCallback … => true`,
  `ALLOW_ALL_HOSTNAME_VERIFIER`, `NoopHostnameVerifier`, `TrustAllCerts`.
- 양성: `requests.get(url, verify=False)`
- 음성: `requests.get(url, verify=True)` · `jwt.decode(token, options={'verify_signature': False})`
  (`verify=False` 가 HTTP/TLS 자리가 아니면 `crypto_bs_tls_verify` 가 뺀다)
- 오탐 가이드: 줄에 개발용·자체서명 표시(`# dev-only self-signed`, `개발용`, `로컬 테스트`)가
  있으면 건너뛴다. 테스트·문서 경로도 건너뛴다.
- 고침: 검증을 켠다. 자체서명 서버는 신뢰 CA 번들·시스템 신뢰 저장소에 등록한다.
