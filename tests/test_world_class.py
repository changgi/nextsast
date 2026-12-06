"""
tests/test_world_class.py — NextSAST v7.1 세계최고 엔진 + 정부기관 수집기 테스트
ultra_rules_engine / ultra_rules_extended / kr_gov_collector / global_vuln_collector
"""
import pytest, os, sys, json, tempfile, sqlite3
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


# ══ Fixtures ═════════════════════════════════════════════════════════════════
@pytest.fixture
def engine():
    from rules.world_class.ultra_rules_engine import UltraRulesEngine, ULTRA_RULES
    from rules.world_class.ultra_rules_extended import EXTENDED_RULES
    return UltraRulesEngine(ULTRA_RULES + EXTENDED_RULES)

@pytest.fixture
def kr_gov(tmp_path):
    from global_intel.collectors.kr_gov.kr_gov_collector import KRGovCollector
    return KRGovCollector(db_path=str(tmp_path / "kr_gov.db"))

@pytest.fixture
def global_col(tmp_path):
    from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
    return GlobalVulnCollector(db_path=str(tmp_path / "global.db"))

@pytest.fixture
def kisa_col(tmp_path):
    from global_intel.collectors.kisa_collector_v2 import KISACollectorV2
    return KISACollectorV2(db_path=str(tmp_path / "kisa.db"))

# 취약 코드 샘플들
VULN_PYTHON_SQLI = """
import sqlite3
def get_user(conn, user_id):
    conn.execute("SELECT * FROM users WHERE id = " + user_id)
"""

VULN_HARDCODED_SECRET = """
SECRET_KEY = "myHardcodedSecret123"
AWS_SECRET_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
password = "admin123"
"""

VULN_PII_KR = """
주민등록번호 = "901231-1234567"
resident_number = "8501011234567"
"""

VULN_SSRF = """
import requests
def fetch(url):
    r = requests.get(url=request.args.get('url'))
    return r.text
"""

VULN_XSS = """
from flask import request, Markup
def show():
    return Markup(request.args.get('name'))
"""

VULN_DESER = """
import pickle
def load_data(data):
    return pickle.loads(data)
"""

VULN_CMD_INJECT = """
import subprocess
def run(cmd):
    subprocess.Popen(cmd, shell=True)
"""

VULN_CRYPTO = """
import hashlib
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()
"""

VULN_JWT = """
import jwt
def decode_token(token):
    return jwt.decode(token, algorithms=['none'], verify=False)
"""

VULN_YAML = """
import yaml
def parse(data):
    return yaml.load(data)
"""

VULN_IDOR = """
from models import User
def get_user(request):
    return User.get(request.GET['user_id'])
"""


# ══ UltraRulesEngine 기본 테스트 ═════════════════════════════════════════════
class TestUltraRulesEngine:

    def test_engine_creation(self, engine):
        assert engine is not None
        assert len(engine.rules) >= 89

    def test_total_patterns(self, engine):
        stats = engine.stats()
        assert stats["total_patterns"] >= 300

    def test_language_coverage(self, engine):
        langs = engine.stats()["languages_covered"]
        required = ["python","java","javascript","go","yaml","dockerfile","hcl"]
        for lang in required:
            assert lang in langs, f"{lang} 지원 언어 누락"

    def test_severity_distribution(self, engine):
        s = engine.stats()["by_severity"]
        assert s.get("CRITICAL", 0) >= 30
        assert s.get("HIGH", 0) >= 20

    def test_scan_sqli(self, engine):
        findings = engine.scan_text(VULN_PYTHON_SQLI, "python", "db.py")
        sqli = [f for f in findings if "SQLI" in f["rule_id"]]
        assert len(sqli) >= 1
        assert sqli[0]["severity"] == "CRITICAL"

    def test_scan_hardcoded_secret(self, engine):
        findings = engine.scan_text(VULN_HARDCODED_SECRET, "python", "config.py")
        auth = [f for f in findings if "AUTH" in f["rule_id"]]
        assert len(auth) >= 1

    def test_scan_pii_kr_resident_number(self, engine):
        findings = engine.scan_text(VULN_PII_KR, "python", "users.py")
        pii = [f for f in findings if "PII-KR" in f["rule_id"]]
        assert len(pii) >= 1
        assert pii[0]["severity"] == "CRITICAL"
        assert "개인정보보호법" in str(pii[0]["law_refs"])

    def test_scan_ssrf(self, engine):
        findings = engine.scan_text(VULN_SSRF, "python", "api.py")
        ssrf = [f for f in findings if "SSRF" in f["rule_id"]]
        assert len(ssrf) >= 1

    def test_scan_xss(self, engine):
        findings = engine.scan_text(VULN_XSS, "python", "views.py")
        xss = [f for f in findings if "XSS" in f["rule_id"]]
        assert len(xss) >= 1

    def test_scan_deserialization(self, engine):
        findings = engine.scan_text(VULN_DESER, "python", "serial.py")
        deser = [f for f in findings if "DESER" in f["rule_id"]]
        assert len(deser) >= 1
        assert deser[0]["severity"] == "CRITICAL"

    def test_scan_command_injection(self, engine):
        findings = engine.scan_text(VULN_CMD_INJECT, "python", "cmd.py")
        cmd = [f for f in findings if "CMD" in f["rule_id"]]
        assert len(cmd) >= 1
        assert cmd[0]["severity"] == "CRITICAL"

    def test_scan_weak_crypto(self, engine):
        findings = engine.scan_text(VULN_CRYPTO, "python", "hash.py")
        crypto = [f for f in findings if "CRYPTO" in f["rule_id"]]
        assert len(crypto) >= 1

    def test_scan_jwt_none_alg(self, engine):
        findings = engine.scan_text(VULN_JWT, "python", "auth.py")
        jwt_issues = [f for f in findings if "AUTH" in f["rule_id"]]
        assert len(jwt_issues) >= 1

    def test_scan_yaml_unsafe(self, engine):
        findings = engine.scan_text(VULN_YAML, "python", "parse.py")
        yaml_issues = [f for f in findings if "DESER" in f["rule_id"]]
        assert len(yaml_issues) >= 1

    def test_scan_idor(self, engine):
        findings = engine.scan_text(VULN_IDOR, "python", "view.py")
        idor = [f for f in findings if "AUTH" in f["rule_id"] or "IDOR" in f["rule_id"]]
        assert len(idor) >= 1


class TestUltraRulesFinding:

    def test_finding_has_required_fields(self, engine):
        findings = engine.scan_text(VULN_PYTHON_SQLI, "python", "db.py")
        assert len(findings) > 0
        f = findings[0]
        required = ["rule_id","severity","cwe_ids","owasp_refs",
                    "isms_p_control","filepath","line","message",
                    "remediation","cvss_base"]
        for field in required:
            assert field in f, f"필드 누락: {field}"

    def test_finding_isms_p_mapping(self, engine):
        findings = engine.scan_text(VULN_PYTHON_SQLI, "python")
        sqli = [f for f in findings if "SQLI" in f["rule_id"]]
        assert sqli[0]["isms_p_control"] == "2.10.1"

    def test_finding_law_refs_for_pii(self, engine):
        findings = engine.scan_text(VULN_PII_KR, "python")
        pii = [f for f in findings if "PII-KR" in f["rule_id"]]
        assert len(pii) > 0
        law_refs = pii[0]["law_refs"]
        assert any("개인정보" in r for r in law_refs)

    def test_finding_cvss_score(self, engine):
        findings = engine.scan_text(VULN_CMD_INJECT, "python")
        cmd = [f for f in findings if "CMD" in f["rule_id"]]
        assert cmd[0]["cvss_base"] >= 9.0

    def test_finding_code_snippet(self, engine, tmp_path):
        f = tmp_path / "test.py"
        f.write_text(VULN_PYTHON_SQLI)
        findings = engine.scan_file(str(f))
        sqli = [fi for fi in findings if "SQLI" in fi["rule_id"]]
        assert len(sqli) > 0
        assert sqli[0]["code_snippet"] != ""

    def test_scan_directory(self, engine, tmp_path):
        (tmp_path / "app.py").write_text(VULN_PYTHON_SQLI)
        (tmp_path / "auth.py").write_text(VULN_HARDCODED_SECRET)
        (tmp_path / "users.py").write_text(VULN_PII_KR)
        findings = engine.scan_directory(str(tmp_path))
        assert len(findings) >= 3


class TestKRLawCoverage:
    """한국 법령 커버리지 테스트"""

    def test_resident_number_critical(self, engine):
        findings = engine.scan_text('resident = "901231-1234567"', "python")
        assert any(f["severity"] == "CRITICAL" and "PII" in f["rule_id"]
                   for f in findings)

    def test_credit_card_pan_detection(self, engine):
        code = 'card = "4532015112830366"'  # 유효한 Visa 테스트 번호
        findings = engine.scan_text(code, "python")
        assert any("PII" in f["rule_id"] or "FIN" in f["rule_id"]
                   for f in findings)

    def test_kr_law_refs_present(self, engine):
        """모든 한국법령 규칙에 law_refs 있는지"""
        from rules.world_class.ultra_rules_engine import ULTRA_RULES, Category
        kr_rules = [r for r in ULTRA_RULES
                    if r.category in (Category.KR_PERSONAL_DATA,
                                      Category.KR_ISMS,
                                      Category.KR_EGOVLAW,
                                      Category.KR_CRITICAL_INFRA)]
        for r in kr_rules:
            assert len(r.law_refs) > 0, f"{r.id}: law_refs 누락"

    def test_pipc_penalty_pattern(self, engine):
        """PIPC 처분사례 관련 패턴"""
        code = 'send_to_partner(user_data={"name": name, "email": email})'
        findings = engine.scan_text(code, "python")
        pipc = [f for f in findings if "KR" in f["rule_id"]]
        assert len(pipc) >= 1

    def test_financial_violation(self, engine):
        """전자금융거래법 위반 패턴"""
        code = 'user.password = request.form["password"]'
        findings = engine.scan_text(code, "python")
        assert any("FIN" in f["rule_id"] or "AUTH" in f["rule_id"]
                   for f in findings)


# ══ KRGovCollector 테스트 ═════════════════════════════════════════════════════
class TestKRGovCollector:

    def test_collector_creation(self, kr_gov):
        assert kr_gov is not None

    def test_db_initialized(self, kr_gov):
        conn = sqlite3.connect(kr_gov.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        assert "kr_gov_items" in tables
        assert "kr_laws" in tables
        assert "kr_precedents" in tables

    def test_laws_seeded(self, kr_gov):
        law = kr_gov.get_law_info("개인정보보호법")
        assert law is not None
        assert law["full_name"] == "개인정보보호법"
        assert law["enforcement_agency"] == "개인정보보호위원회"

    def test_precedents_seeded(self, kr_gov):
        prec = kr_gov.get_related_precedents("sql_injection")
        assert len(prec) >= 1
        assert prec[0]["case_id"] == "2016도13489"

    def test_extract_case_number(self, kr_gov):
        text = "대법원 2016도13489 판결에서 SQL Injection으로 유죄"
        case = kr_gov._extract_case_number(text)
        assert case == "2016도13489"

    def test_extract_penalty_amount(self, kr_gov):
        text = "개인정보보호위원회가 과징금 5억원을 부과"
        amount = kr_gov._extract_penalty(text)
        assert amount == 500_000_000

    def test_extract_security_patterns(self, kr_gov):
        text = "랜섬웨어 악성코드를 유포하여 비트코인을 갈취"
        patterns = kr_gov._extract_security_patterns(text)
        assert "ransomware" in patterns
        assert "malware" in patterns

    def test_severity_pipc_decision(self, kr_gov):
        sev = kr_gov._estimate_severity("과징금 3억원 부과", "pipc_decision")
        assert sev in ("CRITICAL", "HIGH")

    def test_severity_court_precedent(self, kr_gov):
        sev = kr_gov._estimate_severity("징역 2년 실형 선고", "court_precedent")
        assert sev == "HIGH"

    def test_feeds_configured(self):
        from global_intel.collectors.kr_gov.kr_gov_collector import KR_GOV_FEEDS
        assert len(KR_GOV_FEEDS) >= 20
        agencies = {f["agency_short"] for f in KR_GOV_FEEDS}
        required = {"NIS","MSIT","MOIS","PIPC","MOJ","SPO","NPA","COURT","MOL","FSI"}
        for a in required:
            assert a in agencies, f"{a} 기관 피드 누락"

    def test_law_system_complete(self):
        from global_intel.collectors.kr_gov.kr_gov_collector import KR_SECURITY_LAWS
        required_laws = ["개인정보보호법","정보통신망법","전자정부법","정보통신기반보호법"]
        for law in required_laws:
            assert law in KR_SECURITY_LAWS, f"{law} 법령 누락"

    def test_precedent_catalog(self):
        from global_intel.collectors.kr_gov.kr_gov_collector import KR_COURT_PRECEDENTS
        assert len(KR_COURT_PRECEDENTS) >= 6
        case_ids = [p["case_id"] for p in KR_COURT_PRECEDENTS]
        assert "2016도13489" in case_ids  # SQL Injection
        assert "2019도7972" in case_ids   # 랜섬웨어

    def test_stats_structure(self, kr_gov):
        s = kr_gov.stats()
        assert "total_items" in s
        assert "laws_indexed" in s
        assert "precedents_indexed" in s
        assert s["laws_indexed"] >= 6
        assert s["precedents_indexed"] >= 6


# ══ GlobalVulnCollector 테스트 ════════════════════════════════════════════════
class TestGlobalVulnCollector:

    def test_collector_creation(self, global_col):
        assert global_col is not None

    def test_db_initialized(self, global_col):
        conn = sqlite3.connect(global_col.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        assert "vuln_items" in tables
        assert "feed_stats" in tables

    def test_feeds_count(self):
        from global_intel.collectors.global_vuln_collector import GLOBAL_FEEDS
        assert len(GLOBAL_FEEDS) >= 30

    def test_country_coverage(self):
        from global_intel.collectors.global_vuln_collector import GLOBAL_FEEDS
        countries = {f["country"] for f in GLOBAL_FEEDS}
        required = {"KR","US","UK","DE","JP","AU","EU","GLOBAL"}
        for c in required:
            assert c in countries, f"{c} 국가 피드 누락"

    def test_severity_estimation(self, global_col):
        assert global_col._estimate_severity("Critical RCE vulnerability") == "CRITICAL"
        assert global_col._estimate_severity("High severity issue important") == "HIGH"
        assert global_col._estimate_severity("medium disclosure") == "MEDIUM"

    def test_cve_extraction(self, global_col):
        feed = {"id":"TEST","country":"US","org":"NVD","name":"test",
                "type":"rss","priority":1,"lang":"en"}
        item = global_col._build_item(feed, "CVE-2024-12345 RCE",
                                       "https://example.com","desc","2024-01-01","raw")
        assert item is not None
        cves = json.loads(item["cve_ids"])
        assert "CVE-2024-12345" in cves

    def test_save_and_retrieve(self, global_col):
        feed = {"id":"T1","country":"KR","org":"KISA","name":"test",
                "type":"rss","priority":1,"lang":"ko"}
        item = global_col._build_item(
            feed,"테스트 취약점","http://test.com","설명","2024-01-01","raw")
        global_col._save_items([item])
        results = global_col.get_by_country("KR", days=365)
        assert len(results) >= 1

    def test_stats_structure(self, global_col):
        s = global_col.stats()
        assert "total_items" in s
        assert "feeds_configured" in s
        assert s["feeds_configured"] >= 30


# ══ KISACollectorV2 테스트 ════════════════════════════════════════════════════
class TestKISACollectorV2:

    def test_channels_count(self):
        from global_intel.collectors.kisa_collector_v2 import KISA_RSS_CHANNELS
        assert len(KISA_RSS_CHANNELS) >= 14, f"채널 수 부족: {len(KISA_RSS_CHANNELS)}"

    def test_channels_categories(self):
        from global_intel.collectors.kisa_collector_v2 import KISA_RSS_CHANNELS
        cats = {c["category"] for c in KISA_RSS_CHANNELS}
        required = {"vulnerability","notice","alert","malware","threat","incident",
                    "sw_security","law","isms","education","monthly"}
        for cat in required:
            assert cat in cats, f"카테고리 누락: {cat}"

    def test_collector_creation(self, kisa_col):
        assert kisa_col is not None

    def test_db_initialized(self, kisa_col):
        conn = sqlite3.connect(kisa_col.db_path)
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        conn.close()
        assert "kisa_items" in tables
        assert "kisa_alert_history" in tables
        assert "kisa_collection_log" in tables

    def test_extract_affected_sw(self, kisa_col):
        text = "Apache HTTP Server 2.4.50 취약점, Windows 10 영향"
        affected = kisa_col._extract_affected(text)
        assert len(affected) > 0

    def test_extract_alert_level(self, kisa_col):
        assert kisa_col._extract_alert_level("심각 단계 경보 발령") == "심각"
        assert kisa_col._extract_alert_level("주의 단계로 상향") == "주의"
        assert kisa_col._extract_alert_level("일반 공지") == "정상"

    def test_alert_boost_values(self):
        from global_intel.collectors.kisa_collector_v2 import ALERT_BOOST
        assert ALERT_BOOST["정상"] == 1.00
        assert ALERT_BOOST["심각"] == 1.35
        assert ALERT_BOOST["경계"] == 1.20

    def test_kr_risk_score(self, kisa_col):
        score = kisa_col.kr_risk_score(7.5, "심각")
        assert score > 7.5  # AlertBoost 적용으로 증가
        score_normal = kisa_col.kr_risk_score(7.5, "정상")
        assert score > score_normal

    def test_stats_structure(self, kisa_col):
        s = kisa_col.stats()
        assert "total_items" in s
        assert "channels_configured" in s
        assert s["channels_configured"] >= 14


# ══ Part3 추가 규칙 테스트 ═══════════════════════════════════════════════════
class TestPart3Rules:

    @pytest.fixture
    def full_engine(self):
        from rules.world_class import get_ultra_engine
        return get_ultra_engine()

    def test_total_rules_135(self, full_engine):
        assert full_engine.stats()["total_rules"] >= 130

    def test_total_patterns_490(self, full_engine):
        assert full_engine.stats()["total_patterns"] >= 450

    def test_swift_language_supported(self, full_engine):
        langs = full_engine.stats()["languages_covered"]
        assert "swift" in langs

    def test_groovy_language_supported(self, full_engine):
        langs = full_engine.stats()["languages_covered"]
        assert "groovy" in langs

    def test_mobile_android_hardcoded(self, full_engine):
        code = 'String apiKey = "AKIAIOSFODNN7EXAMPLE";'
        findings = full_engine.scan_text(code, "java")
        mobile = [f for f in findings if "MOB" in f["rule_id"] or "AUTH" in f["rule_id"]]
        assert len(mobile) >= 1

    def test_mobile_ssl_pinning(self, full_engine):
        code = 'hostnameVerifier = HttpsURLConnection.ALLOW_ALL_HOSTNAME_VERIFIER;'
        findings = full_engine.scan_text(code, "java")
        ssl = [f for f in findings if "MOB" in f["rule_id"] or "TLS" in f["rule_id"]]
        assert len(ssl) >= 1

    def test_aws_iam_wildcard(self, full_engine):
        code = '{"Action": "*", "Resource": "*", "Effect": "Allow"}'
        findings = full_engine.scan_text(code, "json")
        aws = [f for f in findings if "AWS" in f["rule_id"]]
        assert len(aws) >= 1
        assert aws[0]["severity"] == "CRITICAL"

    def test_egov_sqli(self, full_engine):
        code = 'ibatis.queryForObject("SELECT * FROM ${tableName}", param);'
        findings = full_engine.scan_text(code, "java")
        egov = [f for f in findings if "GOV" in f["rule_id"] or "SQLI" in f["rule_id"]]
        assert len(egov) >= 1

    def test_hwp_xxe(self, full_engine):
        code = 'hwp_doc = hwpx.open(request.files["upload"].filename)'
        findings = full_engine.scan_text(code, "python")
        hwp = [f for f in findings if "GOV" in f["rule_id"] or "FILE" in f["rule_id"]]
        assert len(hwp) >= 1

    def test_mitre_process_injection(self, full_engine):
        code = 'kernel32.WriteProcessMemory(hProcess, addr, buf, size, None)'
        findings = full_engine.scan_text(code, "python")
        attck = [f for f in findings if "ATTCK" in f["rule_id"]]
        assert len(attck) >= 1
        assert attck[0]["severity"] == "CRITICAL"

    def test_debug_port_exposed(self, full_engine):
        code = 'CMD ["node", "--inspect=0.0.0.0:9229", "index.js"]'
        findings = full_engine.scan_text(code, "dockerfile")
        rt = [f for f in findings if "RT" in f["rule_id"]]
        assert len(rt) >= 1

    def test_elasticsearch_no_auth(self, full_engine):
        code = "es = Elasticsearch('http://localhost:9200')"
        findings = full_engine.scan_text(code, "python")
        data = [f for f in findings if "DATA" in f["rule_id"]]
        assert len(data) >= 1

    def test_redis_no_auth(self, full_engine):
        code = "r = redis.StrictRedis(host='localhost', port=6379)"
        findings = full_engine.scan_text(code, "python")
        data = [f for f in findings if "DATA" in f["rule_id"]]
        assert len(data) >= 1

    def test_kr_gov_rules_law_refs(self):
        from rules.world_class.ultra_rules_part3 import PART3_RULES
        kr_rules = [r for r in PART3_RULES if r.id.startswith("ULTRA-GOV") or r.id.startswith("ULTRA-KR")]
        for r in kr_rules:
            assert len(r.law_refs) > 0, f"{r.id}: 법령 참조 누락"

    def test_github_actions_injection(self, full_engine):
        code = """
        - run: echo ${{ github.event.head_commit.message }}
        """
        findings = full_engine.scan_text(code, "yaml")
        cicd = [f for f in findings if "CICD" in f["rule_id"]]
        assert len(cicd) >= 1

    def test_oauth_state_missing(self, full_engine):
        code = """
        @app.route('/callback')
        def callback():
            code = request.args.get('code')
            return exchange_code(code)
        """
        findings = full_engine.scan_text(code, "python")
        oauth = [f for f in findings if "OAUTH" in f["rule_id"]]
        assert len(oauth) >= 1

    def test_22_languages_supported(self, full_engine):
        langs = full_engine.stats()["languages_covered"]
        assert len(langs) >= 20, f"지원 언어 부족: {langs}"

    def test_critical_count_64(self, full_engine):
        s = full_engine.stats()
        assert s["by_severity"].get("CRITICAL", 0) >= 60
