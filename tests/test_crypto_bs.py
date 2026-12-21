"""
tests/test_crypto_bs.py — Boneh–Shoup 《응용 암호학》 기준 암호 오용 P0 룰 6종 회귀 시험

  CRYPTO-BS-001 ECB 운용 모드            CRYPTO-BS-004 취약 비밀번호 해시
  CRYPTO-BS-002 하드코딩 키·IV·nonce      CRYPTO-BS-005 비밀 의존 비암호 난수
  CRYPTO-BS-003 인증 없는 암호화           CRYPTO-BS-006 TLS·인증서 검증 해제

고정하는 것
  1. 룰마다 양성 fixture 1 + 음성 fixture 1 (tests/fixtures/crypto_bs/)
  2. 책 표의 탐지 패턴(언어별)과 심각도(HIGH 비밀 문맥 / MEDIUM 일반)
  3. 오탐 가이드 — 자리표시자·환경변수·주석·테스트/문서 경로·dev 한정 자체서명·
     비밀번호가 아닌 md5·UI 용 난수·JWT verify=False
  4. 같은 (파일, 줄) 중복 보고 없음 — CRYPTO-BS 정본이 기존 룰(ULTRA-CRYPTO-*·KISA·TLS)과
     같은 줄을 두 번 보고하지 않는다(rules/overlap_dedupe.py)
  5. 룰 메타데이터(책 근거·CWE·심각도·오탐 필터)와 전체 룰셋 편입
"""
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

FIXTURES = Path(__file__).parent / "fixtures" / "crypto_bs"

RULE_IDS = [
    "CRYPTO-BS-001", "CRYPTO-BS-002", "CRYPTO-BS-003",
    "CRYPTO-BS-004", "CRYPTO-BS-005", "CRYPTO-BS-006",
]


@pytest.fixture(scope="module")
def engine():
    from rules.world_class import get_ultra_engine
    return get_ultra_engine()


def ids(findings):
    return {f["rule_id"] for f in findings}


def scan(engine, code, language="python", filepath="app.py"):
    return engine.scan_text(code, language, filepath)


def fixture_findings(engine, filename, language, filepath):
    text = (FIXTURES / filename).read_text(encoding="utf-8")
    return engine.scan_text(text, language, filepath)


# ══════════════════════════════════════════════════════════════════════════════
# 1. 양성 / 음성 fixture — 룰별 최소 1쌍
# ══════════════════════════════════════════════════════════════════════════════
POSITIVE_FIXTURES = [
    ("bs001_ecb_positive.js", "javascript", "app.js", "CRYPTO-BS-001"),
    ("bs001_ecb_positive.java", "java", "EcbSample.java", "CRYPTO-BS-001"),
    ("bs002_hardcoded_key_positive.js", "javascript", "app.js", "CRYPTO-BS-002"),
    ("bs003_unauthenticated_positive.js", "javascript", "app.js", "CRYPTO-BS-003"),
    ("bs004_weak_password_hash_positive.py", "python", "password_store.py", "CRYPTO-BS-004"),
    ("bs005_insecure_random_positive.js", "javascript", "app.js", "CRYPTO-BS-005"),
    ("bs006_tls_verify_positive.py", "python", "client.py", "CRYPTO-BS-006"),
]

NEGATIVE_FIXTURES = [
    ("bs001_ecb_negative.py", "python", "aead.py", "CRYPTO-BS-001"),
    ("bs002_hardcoded_key_negative.js", "javascript", "app.js", "CRYPTO-BS-002"),
    ("bs003_unauthenticated_negative.js", "javascript", "app.js", "CRYPTO-BS-003"),
    ("bs004_weak_password_hash_negative.py", "python", "cache.py", "CRYPTO-BS-004"),
    ("bs005_insecure_random_negative.js", "javascript", "color.js", "CRYPTO-BS-005"),
    ("bs006_tls_verify_negative.py", "python", "client.py", "CRYPTO-BS-006"),
]


class TestFixturesPositive:
    @pytest.mark.parametrize("filename,lang,path,rule_id", POSITIVE_FIXTURES)
    def test_positive_fixture_is_detected(self, engine, filename, lang, path, rule_id):
        rows = fixture_findings(engine, filename, lang, path)
        assert rule_id in ids(rows), f"{filename}: {rule_id} 미탐지 — {sorted(ids(rows))}"

    @pytest.mark.parametrize("filename,lang,path,rule_id", POSITIVE_FIXTURES)
    def test_positive_fixture_has_book_reference(self, engine, filename, lang, path, rule_id):
        row = [f for f in fixture_findings(engine, filename, lang, path)
               if f["rule_id"] == rule_id][0]
        assert any("Boneh" in r and "PDF p." in r for r in row["references"]), row["references"]


class TestFixturesNegative:
    @pytest.mark.parametrize("filename,lang,path,rule_id", NEGATIVE_FIXTURES)
    def test_negative_fixture_is_not_reported(self, engine, filename, lang, path, rule_id):
        rows = fixture_findings(engine, filename, lang, path)
        assert rule_id not in ids(rows), f"{filename}: {rule_id} 오탐 — {rows}"


# ══════════════════════════════════════════════════════════════════════════════
# 2. 탐지 패턴 — 책 표(03 문서 §2.2)의 예시를 언어별로 고정
# ══════════════════════════════════════════════════════════════════════════════
class TestCryptoBS001Ecb:
    @pytest.mark.parametrize("code,lang,path", [
        ("cipher = AES.new(key, AES.MODE_ECB)", "python", "a.py"),
        ('Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");', "java", "A.java"),
        ("const c = crypto.createCipheriv('aes-128-ecb', key, iv);", "javascript", "a.js"),
        ("const c = crypto.createCipheriv('aes-256-ecb', key, iv);", "javascript", "a.js"),
        ("const encrypted = CryptoJS.AES.encrypt(msg, key, { mode: CryptoJS.mode.ECB });",
         "javascript", "a.js"),
        ("modes = [AES.MODE_ECB, AES.MODE_CBC]", "python", "a.py"),
        ("var cipher = Cipher.getInstance(CipherMode.ECB);", "csharp", "A.cs"),
        ("cipher = Cipher(algorithms.AES(key), modes.ECB())", "python", "a.py"),
        ("block, err := NewECBEncrypter(block)", "go", "a.go"),
        ("const c = crypto.createCipheriv('aes-256-ecb', key, iv);", "typescript", "a.ts"),
    ])
    def test_ecb_patterns_detected(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        assert "CRYPTO-BS-001" in ids(rows), (code, rows)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-001"][0]
        assert row["severity"] == "CRITICAL"

    @pytest.mark.parametrize("code,lang", [
        ("cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))", "python"),
        ("const c = crypto.createCipheriv('aes-256-gcm', key, iv);", "javascript"),
        ('Cipher c = Cipher.getInstance("AES/GCM/NoPadding");', "java"),
    ])
    def test_aead_modes_are_not_ecb(self, engine, code, lang):
        assert "CRYPTO-BS-001" not in ids(scan(engine, code, lang, "a.py" if lang == "python"
                                               else "a.java" if lang == "java" else "a.js"))


class TestCryptoBS002HardcodedKey:
    @pytest.mark.parametrize("code,lang,path", [
        ("const c = crypto.createCipheriv('aes-256-cbc', '0123456789abcdef', iv);",
         "javascript", "a.js"),
        ("iv = '0000000000000000'", "python", "a.py"),
        ("const iv = Buffer.alloc(16, 0);", "javascript", "a.js"),
        ("const secretKey = 'f3k9s0d8f7g6h5j4k3l2';", "javascript", "a.js"),
        ("AES_KEY = '0123456789abcdef0123456789abcdef'", "python", "a.py"),
        ("byte[] k = new SecretKeySpec(\"mySecretKey12345\".getBytes(), \"AES\").getEncoded();",
         "java", "A.java"),
        ("cipher = AES.new(b'0123456789abcdef', AES.MODE_GCM, nonce=nonce)", "python", "a.py"),
        ("block, _ := aes.NewCipher([]byte(\"0123456789abcdef\"))", "go", "a.go"),
        ("$cipher = openssl_encrypt($data, 'AES-256-CBC', '0123456789abcdef', 0, $iv);",
         "php", "a.php"),
        ("const token = jwt.sign(payload, 'my-hardcoded-jwt-secret', { expiresIn: '1h' });",
         "javascript", "a.js"),
        ("const key = Buffer.from('0123456789abcdef');", "javascript", "a.js"),
        ("iv = Buffer.alloc(12, 0)", "javascript", "a.js"),
    ])
    def test_hardcoded_key_patterns_detected(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        assert "CRYPTO-BS-002" in ids(rows), (code, rows)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-002"][0]
        assert row["severity"] == "CRITICAL"

    @pytest.mark.parametrize("code,lang,path", [
        ("const key = process.env.AES_KEY;", "javascript", "a.js"),
        ("key = os.environ['AES_KEY']", "python", "a.py"),
        ("iv = get_random_bytes(16)", "python", "a.py"),
        ("SECRET_KEY = 'your-secret-key-change-me'", "python", "a.py"),
        ("iv = '${IV_FROM_ENV}'", "javascript", "a.js"),
        ("key = config.get('key')", "python", "a.py"),
        ("// iv = '0000000000000000'", "javascript", "a.js"),
        ("const key = Buffer.from(process.env.AES_KEY, 'hex');", "javascript", "a.js"),
    ])
    def test_placeholder_and_env_values_are_not_hardcoded(self, engine, code, lang, path):
        assert "CRYPTO-BS-002" not in ids(scan(engine, code, lang, path)), code


class TestCryptoBS003Unauthenticated:
    @pytest.mark.parametrize("code,lang,path", [
        ("const c = crypto.createCipheriv('aes-256-cbc', key, iv);", "javascript", "a.js"),
        ("const c = crypto.createCipher('aes-256-cbc', password);", "javascript", "a.js"),
        ('Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");', "java", "A.java"),
        ("cipher = Cipher(algorithms.AES(key), modes.CBC(iv))", "python", "a.py"),
        ("cipher = AES.new(key, AES.MODE_CBC, iv) if True else None", "python", "a.py"),
        ("$c = openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv);", "php", "a.php"),
        ("enc := cipher.NewCBCEncrypter(block, iv)", "go", "a.go"),
    ])
    def test_unauthenticated_patterns_detected(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        assert "CRYPTO-BS-003" in ids(rows), (code, rows)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-003"][0]
        assert row["severity"] == "HIGH"

    def test_hmac_in_same_file_is_not_unauthenticated(self, engine):
        code = ("const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);\n"
                "const tag = crypto.createHmac('sha256', key).update(ct).digest();\n")
        assert "CRYPTO-BS-003" not in ids(scan(engine, code, "javascript", "a.js"))

    def test_gcm_in_same_file_is_not_unauthenticated(self, engine):
        code = ("const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);\n"
                "const gcm = crypto.createCipheriv('aes-256-gcm', key, iv);\n")
        assert "CRYPTO-BS-003" not in ids(scan(engine, code, "javascript", "a.js"))

    def test_deprecated_create_cipher_is_always_reported(self, engine):
        code = ("const cipher = crypto.createCipher('aes-256-cbc', password);\n"
                "const tag = crypto.createHmac('sha256', key).update(ct).digest();\n")
        assert "CRYPTO-BS-003" in ids(scan(engine, code, "javascript", "a.js"))


class TestCryptoBS004WeakPasswordHash:
    @pytest.mark.parametrize("code,lang,path", [
        ("password_hash = hashlib.md5(password.encode()).hexdigest()", "python", "pw.py"),
        ("password_hash = hashlib.sha1(password.encode()).hexdigest()", "python", "pw.py"),
        ("const h = crypto.createHash('md5').update(password).digest('hex');",
         "javascript", "auth.js"),
        ("const h = crypto.createHash('sha1').update(passwd).digest('hex');",
         "javascript", "auth.js"),
        ('MessageDigest md = MessageDigest.getInstance("MD5"); // in hashPassword',
         "java", "PasswordService.java"),
        ("$hash = md5($password);", "php", "login.php"),
        ("hash := md5.Sum([]byte(password))", "go", "auth.go"),
        ("var md5 = MD5.Create(); // PasswordHasher", "csharp", "PasswordHasher.cs"),
        ("hash = Digest::MD5.hexdigest(password)", "ruby", "auth.rb"),
    ])
    def test_password_hash_patterns_detected(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        assert "CRYPTO-BS-004" in ids(rows), (code, rows)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-004"][0]
        assert row["severity"] == "HIGH"

    def test_checksum_md5_is_not_password_hash(self, engine):
        rows = scan(engine, "h = hashlib.md5(data).hexdigest()", "python", "checksum.py")
        assert "CRYPTO-BS-004" not in ids(rows)
        # 기존 약한 해시 룰은 그대로 보고한다(지문 용도 → LOW)
        assert [f for f in rows if f["rule_id"] == "ULTRA-CRYPTO-001"
                and f["severity"] == "LOW"]

    def test_message_digest_without_password_context_is_not_reported(self, engine):
        code = ('MessageDigest md = MessageDigest.getInstance("MD5");\n'
                'String fp = hex(md.digest(fileBytes));\n')
        assert "CRYPTO-BS-004" not in ids(scan(engine, code, "java", "ChecksumUtil.java"))


class TestCryptoBS005InsecureRandom:
    def test_secret_context_is_high(self, engine):
        rows = scan(engine, "token = Math.random().toString(36).slice(2);",
                    "javascript", "auth.js")
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-005"]
        assert row and row[0]["severity"] == "HIGH"

    def test_crypto_helper_fallback_is_medium(self, engine):
        """plain-HTTP 데모용 암호 헬퍼 대체 구현(randomUuid/randomBytes) → MEDIUM."""
        code = ("export function randomUuid() {\n"
                "  return Math.random().toString(36).slice(2);\n"
                "}\n")
        rows = scan(engine, code, "javascript", "web-crypto.js")
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-005"]
        assert row and row[0]["severity"] == "MEDIUM"

    def test_general_web_random_is_left_to_legacy_rule(self, engine):
        """일반 Math.random() 은 CRYPTO-BS-005 가 보고하지 않고 기존 난수 룰이 문맥 LOW 로 다룬다."""
        rows = scan(engine, "const x = Math.random();", "javascript", "util.js")
        assert "CRYPTO-BS-005" not in ids(rows)
        assert "ULTRA-CRYPTO-006" in ids(rows)

    def test_ui_use_is_not_reported(self, engine):
        for code in ("const hue = Math.floor(Math.random() * 360);",
                     "articles.sort(() => Math.random() - 0.5);",
                     "confetti.push({ x: Math.random() * 200 });"):
            assert "CRYPTO-BS-005" not in ids(scan(engine, code, "javascript", "ui.js")), code

    @pytest.mark.parametrize("code,lang,path", [
        ("rnd = random.Random(seed)", "python", "make_sample_assets.py"),
        ("rnd = random.Random(hash(sid) % 997)", "python", "drama.py"),
        ("rng = random.Random(f\"{seed}|{key}\")", "python", "trajectory_lint.py"),
        ("rnd = random.Random(f\"{preset['id']}|{seed}\")", "python", "prompt_craft.py"),
        ("const toast=(msg)=>{const id=Date.now()+Math.random();}", "javascript", "App.jsx"),
        ('const types = ["DIGITAL","PRESERVATION","POLICY"];\n'
         'a: types[Math.floor(Math.random()*types.length)],', "javascript", "App.jsx"),
        ('const author = authors[Math.floor(Math.random() * authors.length)];',
         "javascript", "authors.js"),
        ('const prompt = "x";\n{a: Math.floor(Math.random() * 4)}, // maxTokens',
         "javascript", "App.jsx"),
    ])
    def test_pilot_false_positives_are_removed(self, engine, code, lang, path):
        """2026-12-21 240저장소 파일럿에서 드러난 오탐류(시드 샘플·UI·객체 id)를 줄인다."""
        assert "CRYPTO-BS-005" not in ids(scan(engine, code, lang, path)), code

    @pytest.mark.parametrize("code,lang,path", [
        ("private static final Random random = new Random();", "java", "TokenService.java"),
        ("otp = ''.join(random.choice(digits) for _ in range(6))", "python", "otp.py"),
        ("const sessionId = Math.random().toString(36).slice(2, 10);", "javascript", "session.js"),
        ("$token = bin2hex(mt_rand());", "php", "auth.php"),
        ("n := rand.Intn(1000000) // otp", "go", "otp.go"),
        ("const rnd = new Random();", "csharp", "SessionToken.cs"),
    ])
    def test_secret_context_patterns_are_high(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-005"]
        assert row, (code, rows)
        assert row[0]["severity"] == "HIGH"

    def test_random_uuid_fallback_is_medium(self, engine):
        code = ("function randomUuid() {\n"
                "  return Math.random().toString(36).slice(2);\n"
                "}\n")
        rows = scan(engine, code, "javascript", "web-crypto.js")
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-005"]
        assert row and row[0]["severity"] == "MEDIUM"

    def test_csprng_alternatives_are_not_reported(self, engine):
        for code, lang in [
            ("token = secrets.token_urlsafe(32)", "python"),
            ("const token = crypto.randomBytes(32).toString('hex');", "javascript"),
            ("byte[] b = new byte[32]; new SecureRandom().nextBytes(b);", "java"),
        ]:
            assert "CRYPTO-BS-005" not in ids(scan(engine, code, lang, "auth.py"
                                                   if lang == "python" else "auth.js"))


class TestCryptoBS006TlsVerify:
    @pytest.mark.parametrize("code,lang,path", [
        ("const c = https.request(url, { rejectUnauthorized: false });", "javascript", "a.js"),
        ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';", "javascript", "a.js"),
        ("const c = tls.connect({ checkServerIdentity: () => undefined });",
         "javascript", "a.js"),
        ("r = requests.get(url, verify=False)", "python", "a.py"),
        ("ctx = ssl._create_unverified_context()", "python", "a.py"),
        ("ctx.verify_mode = ssl.CERT_NONE", "python", "a.py"),
        ('tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}',
         "go", "a.go"),
        ("curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);", "c", "a.c"),
        ("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "php", "a.php"),
        ("'verify_peer' => false,", "php", "a.php"),
        ("http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "ruby", "a.rb"),
        ("ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => true;",
         "csharp", "a.cs"),
        ("conn.setHostnameVerifier(ALLOW_ALL_HOSTNAME_VERIFIER);", "java", "a.java"),
        ("builder.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);", "java", "a.java"),
    ])
    def test_tls_verify_disabled_patterns_detected(self, engine, code, lang, path):
        rows = scan(engine, code, lang, path)
        assert "CRYPTO-BS-006" in ids(rows), (code, rows)
        row = [f for f in rows if f["rule_id"] == "CRYPTO-BS-006"][0]
        assert row["severity"] == "CRITICAL"

    def test_jwt_verify_false_is_not_tls(self, engine):
        code = "jwt.decode(token, options={'verify_signature': False})"
        assert "CRYPTO-BS-006" not in ids(scan(engine, code, "python", "auth.py"))
        code = "jwt.decode(token, algorithms=['none'], verify=False)"
        assert "CRYPTO-BS-006" not in ids(scan(engine, code, "python", "auth.py"))

    def test_dev_only_self_signed_is_skipped(self, engine):
        code = "r = requests.get(url, verify=False)  # dev-only self-signed"
        assert "CRYPTO-BS-006" not in ids(scan(engine, code, "python", "a.py"))

    def test_verify_true_is_not_reported(self, engine):
        code = "r = requests.get(url, verify=True, timeout=15)"
        assert "CRYPTO-BS-006" not in ids(scan(engine, code, "python", "a.py"))


# ══════════════════════════════════════════════════════════════════════════════
# 3. 경로 allowlist — 테스트·문서 경로는 건너뛰고, 예제·샘플 실행 코드는 남긴다
# ══════════════════════════════════════════════════════════════════════════════
class TestScopeAllowlist:
    @pytest.mark.parametrize("path", [
        "tests/test_crypto.py", "tests/fixtures/crypto_bs/app.js",
        "__tests__/crypto.js", "spec/crypto.spec.ts", "docs/example.js",
        "README.md",
    ])
    def test_test_and_doc_paths_are_skipped(self, engine, path):
        rows = scan(engine, "const c = crypto.createCipheriv('aes-128-ecb', key, iv);",
                    "javascript", path)
        assert not [f for f in rows if f["rule_id"].startswith("CRYPTO-BS-")], path

    def test_examples_directory_is_treated_as_code(self, engine):
        rows = scan(engine, "const c = crypto.createCipheriv('aes-128-ecb', key, iv);",
                    "javascript", "examples/guesthouse/js/app.js")
        assert "CRYPTO-BS-001" in ids(rows)


# ══════════════════════════════════════════════════════════════════════════════
# 4. 같은 (파일, 줄) 중복 보고 없음 — 정본(CRYPTO-BS) 과 기존 룰의 관계
# ══════════════════════════════════════════════════════════════════════════════
class TestNoDuplicateAtSameLine:
    def test_ecb_supersedes_ultra_crypto_002(self, engine):
        rows = scan(engine, "cipher = AES.new(key, AES.MODE_ECB)", "python", "a.py")
        found = ids(rows)
        assert "CRYPTO-BS-001" in found
        assert "ULTRA-CRYPTO-002" not in found

    def test_hardcoded_key_supersedes_ultra_crypto_003(self, engine):
        rows = scan(engine, "AES_KEY = '0123456789abcdef0123456789abcdef'", "python", "a.py")
        found = ids(rows)
        assert "CRYPTO-BS-002" in found
        assert "ULTRA-CRYPTO-003" not in found

    def test_password_hash_supersedes_ultra_crypto_001_on_that_line(self, engine):
        rows = scan(engine, "password_hash = hashlib.sha1(password.encode()).hexdigest()",
                    "python", "pw.py")
        found_with_sev = {(f["rule_id"], f["severity"]) for f in rows}
        assert ("CRYPTO-BS-004", "HIGH") in found_with_sev
        assert not [f for f in rows if f["rule_id"] == "ULTRA-CRYPTO-001"]

    def test_non_password_weak_hash_stays_with_legacy_rule(self, engine):
        rows = scan(engine, "h = hashlib.md5(data).hexdigest()", "python", "a.py")
        assert ("ULTRA-CRYPTO-001", "LOW") in {(f["rule_id"], f["severity"]) for f in rows}
        assert "CRYPTO-BS-004" not in ids(rows)

    def test_ui_random_stays_with_legacy_rule_not_crypto_bs(self, engine):
        rows = scan(engine, "hue = Math.random() * 360", "javascript", "ui.js")
        found = ids(rows)
        assert "ULTRA-CRYPTO-006" in found
        assert "CRYPTO-BS-005" not in found

    def test_tls_verify_supersedes_ultra_tls_001(self, engine):
        rows = scan(engine, "r = requests.get(url, verify=False)", "python", "a.py")
        found = ids(rows)
        assert "CRYPTO-BS-006" in found
        assert "ULTRA-TLS-001" not in found

    def test_two_canonical_defects_on_one_line_are_both_kept(self, engine):
        """ECB 한 줄에 하드코딩 키까지 — 서로 다른 결함이므로 둘 다 남는다."""
        code = "const c = crypto.createCipheriv('aes-128-ecb', '0123456789abcdef', iv);"
        rows = scan(engine, code, "javascript", "a.js")
        found = ids(rows)
        assert "CRYPTO-BS-001" in found and "CRYPTO-BS-002" in found

    def test_same_rule_same_line_appears_once(self, engine):
        """한 줄이 여러 패턴에 걸려도 (파일, 줄, 룰) 은 한 번만."""
        code = "const c = crypto.createCipheriv('aes-128-ecb', key, iv);"
        rows = scan(engine, code, "javascript", "a.js")
        keys = [(f["rule_id"], f["line"]) for f in rows if f["rule_id"] == "CRYPTO-BS-001"]
        assert len(keys) == 1

    def test_combined_l1_ultra_dedupe_password_hash(self, monkeypatch, tmp_path):
        """L1(KISA 약한해시) + Ultra(CRYPTO-BS-004) 를 합친 결과에서 같은 줄은 한 룰만."""
        import rules.rule_set as rs
        from rules.rules_v5 import get_all_rules
        from scanner.hybrid_runner import HybridRunner
        from rules.overlap_dedupe import dedupe_findings

        monkeypatch.setattr(rs, "RULE_SET", get_all_rules())
        f = tmp_path / "pw.py"
        f.write_text("import hashlib\n"
                     "def store_password(p):\n"
                     "    return hashlib.md5(p.encode()).hexdigest()\n", encoding="utf-8")
        raw, _ = HybridRunner(enable_l2=False).scan_files([str(f)])
        ultra = engine_findings(tmp_path)
        merged = raw + ultra
        # 합치기 전에는 같은 줄에 기존 룰과 정본이 함께 있다(겹침이 실제로 존재)
        before = {(x["rule_id"], x["line"]) for x in merged}
        assert ("CRYPTO-BS-004", 3) in before
        assert ("KR-GOV-KISA-2-01-CRYPTO-WEAK", 3) in before or \
               ("KR-GOV-KISA-2-04-CRYPTO-001", 3) in before
        after = dedupe_findings(merged)
        line3 = [x["rule_id"] for x in after if x["line"] == 3]
        assert "CRYPTO-BS-004" in line3
        for legacy in ("KR-GOV-KISA-2-01-CRYPTO-WEAK", "KR-GOV-KISA-2-04-CRYPTO-001",
                       "ULTRA-CRYPTO-001"):
            assert legacy not in line3, line3

    def test_combined_l1_ultra_dedupe_tls_verify(self, monkeypatch, tmp_path):
        import rules.rule_set as rs
        from rules.rules_v5 import get_all_rules
        from scanner.hybrid_runner import HybridRunner
        from rules.overlap_dedupe import dedupe_findings

        monkeypatch.setattr(rs, "RULE_SET", get_all_rules())
        f = tmp_path / "client.py"
        f.write_text("import requests\n"
                     "def fetch(url):\n"
                     "    return requests.get(url, verify=False)\n", encoding="utf-8")
        raw, _ = HybridRunner(enable_l2=False).scan_files([str(f)])
        ultra = engine_findings(tmp_path)
        after = dedupe_findings(raw + ultra)
        line3 = [x["rule_id"] for x in after if x["line"] == 3]
        assert "CRYPTO-BS-006" in line3
        assert "KR-GOV-KISA-2-17-JWT-001" not in line3
        assert "ULTRA-TLS-001" not in line3


def engine_findings(tmp_path):
    from rules.world_class import get_ultra_engine
    eng = get_ultra_engine()
    out = []
    for p in sorted(tmp_path.glob("*")):
        if p.is_file():
            out.extend(eng.scan_file(str(p)))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# 5. 룰 메타데이터 · 룰셋 편입
# ══════════════════════════════════════════════════════════════════════════════
class TestRuleMetadata:
    def test_six_rules_are_registered(self, engine):
        from rules.world_class import ALL_ULTRA_RULES, CRYPTO_BS_RULES
        assert [r.id for r in CRYPTO_BS_RULES] == RULE_IDS
        assert len(CRYPTO_BS_RULES) == 6
        all_ids = [r.id for r in ALL_ULTRA_RULES]
        assert all_ids.count("CRYPTO-BS-001") == 1
        for rid in RULE_IDS:
            assert rid in all_ids

    def test_metadata_schema(self):
        from rules.world_class import CRYPTO_BS_RULES
        want_sev = {
            "CRYPTO-BS-001": "CRITICAL", "CRYPTO-BS-002": "CRITICAL",
            "CRYPTO-BS-003": "HIGH", "CRYPTO-BS-004": "HIGH",
            "CRYPTO-BS-005": "HIGH", "CRYPTO-BS-006": "CRITICAL",
        }
        for r in CRYPTO_BS_RULES:
            assert r.severity.value == want_sev[r.id], r.id
            assert r.cwe_ids and r.owasp_refs and r.isms_p_ctrl, r.id
            assert "Boneh" in " ".join(r.references) and "PDF p." in " ".join(r.references), r.id
            assert r.description and r.remediation, r.id
            assert "crypto_bs_scope" in r.match_filter, r.id
            assert "crypto-bs" in r.tags, r.id
            assert r.cvss_base >= 7.0, r.id

    def test_rule_doc_exists_and_lists_all_six(self):
        doc = Path(__file__).parent.parent / "docs" / "crypto_bs_rules.md"
        text = doc.read_text(encoding="utf-8")
        for rid in RULE_IDS:
            assert rid in text
        assert "Boneh" in text
