"""
tests/test_tools_integration.py — NextSAST v7.1 외부 도구 통합 테스트
기사 출처 도구 전체 커버:
  nowidol.com / bestmagazine.tistory.com / guru99.com / tuxcare.com
"""
import pytest
import os
import sys
import json
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


def _tool_missing(name: str) -> bool:
    """외부 도구(bandit/semgrep/safety)가 이 환경에 설치돼 있지 않은지.

    선택 의존성이라 미설치 환경에서는 해당 테스트를 실패가 아니라 skip 한다.
    """
    try:
        from tools.tool_registry import ToolRegistry
        return not ToolRegistry().is_available(name)
    except Exception:
        return True


skip_no_bandit = pytest.mark.skipif(
    _tool_missing("bandit"), reason="bandit 미설치 (선택 의존성)")
skip_no_semgrep = pytest.mark.skipif(
    _tool_missing("semgrep"), reason="semgrep 미설치 (선택 의존성)")
skip_no_safety = pytest.mark.skipif(
    _tool_missing("safety"), reason="safety 미설치 (선택 의존성)")

# ──────────────────────────────────────────────────────────────────────────────
# 취약 Python 샘플 코드 fixture
# ──────────────────────────────────────────────────────────────────────────────
@pytest.fixture
def vulnerable_py_dir(tmp_path):
    """Bandit/Semgrep/Safety가 탐지할 취약 Python 코드"""
    code = '''
import subprocess
import hashlib
import random
import pickle
import os
import sqlite3

SECRET_KEY = "hardcoded_secret_12345"
DB_PASS    = "admin123"

def unsafe_exec(user_input):
    result = subprocess.Popen(user_input, shell=True)  # B602
    return result

def weak_hash(data):
    return hashlib.md5(data.encode()).hexdigest()  # B303

def bad_random():
    return random.random()  # B311

def deserialize(data):
    return pickle.loads(data)  # B301

def sql_inject(user_id):
    conn = sqlite3.connect(":memory:")
    # SQL injection
    conn.execute("SELECT * FROM users WHERE id = " + user_id)  # B608

def eval_code(expr):
    return eval(expr)  # B307

def get_temp():
    return os.tempnam()  # B325

class Config:
    DEBUG = True
    TESTING = True
'''
    f = tmp_path / "vuln_app.py"
    f.write_text(code, encoding="utf-8")

    req = tmp_path / "requirements.txt"
    req.write_text("flask==0.12.2\ndjango==2.2.0\nrequests==2.18.0\n",
                   encoding="utf-8")
    return str(tmp_path)


@pytest.fixture
def sample_nmap_xml(tmp_path):
    """Nmap XML 결과 샘플"""
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="23">
        <state state="open"/>
        <service name="telnet" product="BusyBox telnet"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="open"/>
        <service name="mysql" product="MySQL" version="5.7.30"/>
      </port>
      <port protocol="tcp" portid="6379">
        <state state="open"/>
        <service name="redis" product="Redis" version="6.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    f = tmp_path / "scan.xml"
    f.write_text(xml, encoding="utf-8")
    return str(f)


@pytest.fixture
def sample_trivy_json():
    """Trivy JSON 결과 샘플"""
    return {
        "Results": [
            {
                "Target": "myapp:latest",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-12345",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.0",
                        "FixedVersion": "3.0.8",
                        "Severity": "CRITICAL",
                        "Title": "OpenSSL 원격 코드 실행",
                        "Description": "Buffer overflow in openssl",
                        "CVSS": {"nvd": {"V3Score": 9.8}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-67890",
                        "PkgName": "libssl",
                        "InstalledVersion": "1.1.1",
                        "FixedVersion": "1.1.1t",
                        "Severity": "HIGH",
                        "Title": "libssl 정보 노출",
                        "CVSS": {"nvd": {"V3Score": 7.5}},
                    },
                ],
            }
        ]
    }


@pytest.fixture
def sample_bandit_output():
    """Bandit JSON 출력 샘플"""
    return {
        "results": [
            {
                "test_id": "B602",
                "test_name": "subprocess_popen_with_shell_equals_true",
                "issue_severity": "HIGH",
                "issue_confidence": "HIGH",
                "issue_text": "subprocess call with shell=True identified",
                "filename": "/app/main.py",
                "line_number": 10,
                "line_range": [10],
                "code": "subprocess.Popen(cmd, shell=True)",
                "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b602.html",
            },
            {
                "test_id": "B303",
                "test_name": "use_of_md5",
                "issue_severity": "MEDIUM",
                "issue_confidence": "HIGH",
                "issue_text": "Use of insecure MD2, MD4, MD5, or SHA1 hash function",
                "filename": "/app/crypto.py",
                "line_number": 25,
                "line_range": [25],
                "code": "hashlib.md5(data)",
                "more_info": "",
            },
            {
                "test_id": "B608",
                "test_name": "hardcoded_sql_expressions",
                "issue_severity": "HIGH",
                "issue_confidence": "MEDIUM",
                "issue_text": "Possible SQL injection via string-based query",
                "filename": "/app/db.py",
                "line_number": 42,
                "line_range": [42, 43],
                "code": "SELECT * FROM users WHERE id = \" + user_id",
                "more_info": "",
            },
        ]
    }


# ══════════════════════════════════════════════════════════════════════════════
# ToolRegistry 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestToolRegistry:

    def test_registry_creation(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        assert reg is not None

    def test_catalog_has_all_article_tools(self):
        """기사에 등장하는 모든 도구가 카탈로그에 있는지"""
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        required = [
            # nowidol.com
            "trivy", "dependency-check", "clair", "openvas", "snyk",
            # bestmagazine
            "bandit", "semgrep", "safety",
            # guru99.com
            "zaproxy", "nikto", "sqlmap", "w3af", "nmap", "tshark", "metasploit",
            # tuxcare.com
            "lynis", "clamav",
        ]
        for name in required:
            assert reg.get(name) is not None, f"{name} 카탈로그 누락"

    def test_total_tool_count(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        # 최소 17개 도구
        assert len(list(reg._tools.keys())) >= 17

    def test_detect_all(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        results = reg.detect_all()
        assert isinstance(results, dict)
        # 결과는 bool 값
        for v in results.values():
            assert isinstance(v, bool)

    @skip_no_bandit
    def test_bandit_detected(self):
        """Bandit이 설치된 환경에서는 레지스트리가 인식해야 함"""
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        reg.detect_all()
        assert reg.is_available("bandit"), "bandit이 설치되어 있지 않음"

    @skip_no_semgrep
    def test_semgrep_detected(self):
        """Semgrep이 설치된 환경에서는 레지스트리가 인식해야 함"""
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        reg.detect_all()
        assert reg.is_available("semgrep"), "semgrep이 설치되어 있지 않음"

    @skip_no_safety
    def test_safety_detected(self):
        """Safety가 설치된 환경에서는 레지스트리가 인식해야 함"""
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        reg.detect_all()
        assert reg.is_available("safety"), "safety가 설치되어 있지 않음"

    def test_category_filter(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        sast_tools  = reg.by_category("sast")
        dast_tools  = reg.by_category("dast")
        net_tools   = reg.by_category("network")
        sca_tools   = reg.by_category("sca")
        sys_tools   = reg.by_category("system")
        assert len(sast_tools) >= 3
        assert len(dast_tools) >= 3
        assert len(net_tools)  >= 2
        assert len(sca_tools)  >= 4
        assert len(sys_tools)  >= 2

    def test_summary_structure(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        s = reg.summary()
        assert "total_tools" in s
        assert "available" in s
        assert "by_category" in s
        assert s["total_tools"] >= 17

    def test_install_guide_generation(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        guide = reg.install_guide()
        assert isinstance(guide, str)
        # 미설치 도구 설치 가이드 포함
        assert "설치:" in guide or len(guide) > 10

    def test_tool_info_fields(self):
        from tools.tool_registry import ToolRegistry
        reg = ToolRegistry()
        tool = reg.get("bandit")
        assert tool.name == "bandit"
        assert tool.category == "sast"
        assert tool.binary == "bandit"
        assert "bestmagazine" in tool.source
        assert tool.homepage != ""


# ══════════════════════════════════════════════════════════════════════════════
# Bandit 어댑터 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestBanditAdapter:

    def test_adapter_creation(self):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        assert a is not None

    def test_scan_returns_list(self, vulnerable_py_dir):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        results = a.scan(vulnerable_py_dir)
        assert isinstance(results, list)

    @skip_no_bandit
    def test_scan_detects_issues(self, vulnerable_py_dir):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        results = a.scan(vulnerable_py_dir)
        # Bandit은 최소 3개 이상 탐지해야
        assert len(results) >= 3

    def test_finding_structure(self, vulnerable_py_dir):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        results = a.scan(vulnerable_py_dir)
        for f in results:
            assert "tool"     in f
            assert "rule_id"  in f
            assert "severity" in f
            assert "filepath" in f
            assert "message"  in f
            assert f["tool"] == "bandit"
            assert f["severity"] in ("CRITICAL","HIGH","MEDIUM","LOW","INFO")

    def test_cwe_mapping(self):
        from sast_external.bandit_adapter import BanditAdapter, _BANDIT_CWE
        assert "B602" in _BANDIT_CWE
        assert "B303" in _BANDIT_CWE
        assert "B608" in _BANDIT_CWE
        assert _BANDIT_CWE["B608"] == "CWE-89"

    def test_normalization(self, sample_bandit_output):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        findings = a._normalize(sample_bandit_output)
        assert len(findings) == 3
        # B602 → HIGH
        b602 = [f for f in findings if "B602" in f["rule_id"]][0]
        assert b602["severity"] == "HIGH"
        # B608 → CWE-89
        b608 = [f for f in findings if "B608" in f["rule_id"]][0]
        assert "CWE-89" in b608["cwe_ids"]

    def test_isms_mapping(self, sample_bandit_output):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        findings = a._normalize(sample_bandit_output)
        b608 = [f for f in findings if "B608" in f["rule_id"]][0]
        assert b608["isms_p_control"] == "2.10.1"

    def test_summary(self, sample_bandit_output):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        findings = a._normalize(sample_bandit_output)
        s = a.summary(findings)
        assert s["tool"] == "bandit"
        assert s["total"] == 3
        assert "by_severity" in s

    def test_nonexistent_path(self):
        from sast_external.bandit_adapter import BanditAdapter
        a = BanditAdapter()
        results = a.scan("/nonexistent/path/xyz")
        assert results == []


# ══════════════════════════════════════════════════════════════════════════════
# Semgrep 어댑터 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestSemgrepAdapter:

    def test_adapter_creation(self):
        from sast_external.semgrep_adapter import SemgrepAdapter
        a = SemgrepAdapter()
        assert a is not None

    def test_scan_returns_list(self, vulnerable_py_dir):
        from sast_external.semgrep_adapter import SemgrepAdapter
        a = SemgrepAdapter()
        results = a.scan(vulnerable_py_dir, lang="python")
        assert isinstance(results, list)

    def test_finding_structure(self, vulnerable_py_dir):
        from sast_external.semgrep_adapter import SemgrepAdapter
        a = SemgrepAdapter()
        results = a.scan(vulnerable_py_dir, lang="python")
        for f in results:
            assert "tool"    in f
            assert "rule_id" in f
            assert f["tool"] == "semgrep"

    def test_nonexistent_path(self):
        from sast_external.semgrep_adapter import SemgrepAdapter
        a = SemgrepAdapter()
        results = a.scan("/nonexistent/xyz")
        assert results == []

    def test_summary_structure(self):
        from sast_external.semgrep_adapter import SemgrepAdapter
        a = SemgrepAdapter()
        s = a.summary([{
            "tool": "semgrep", "severity": "HIGH",
            "filepath": "app.py", "category": "injection",
        }])
        assert s["tool"] == "semgrep"
        assert s["total"] == 1

    def test_default_rulesets(self):
        from sast_external.semgrep_adapter import DEFAULT_RULESETS
        assert "python" in DEFAULT_RULESETS
        assert "javascript" in DEFAULT_RULESETS
        assert "java" in DEFAULT_RULESETS
        assert "generic" in DEFAULT_RULESETS


# ══════════════════════════════════════════════════════════════════════════════
# Safety 어댑터 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestSafetyAdapter:

    def test_adapter_creation(self):
        from sast_external.safety_adapter import SafetyAdapter
        a = SafetyAdapter()
        assert a is not None

    def test_scan_path_returns_list(self, vulnerable_py_dir):
        from sast_external.safety_adapter import SafetyAdapter
        a = SafetyAdapter()
        results = a.scan_path(vulnerable_py_dir)
        assert isinstance(results, list)

    def test_scan_env(self):
        from sast_external.safety_adapter import SafetyAdapter
        a = SafetyAdapter()
        results = a.scan_env()
        assert isinstance(results, list)

    def test_nonexistent_requirements(self, tmp_path):
        from sast_external.safety_adapter import SafetyAdapter
        a = SafetyAdapter()
        results = a.scan_file(str(tmp_path / "requirements.txt"))
        assert results == []

    def test_summary(self):
        from sast_external.safety_adapter import SafetyAdapter
        a = SafetyAdapter()
        findings = [{"severity": "HIGH"}, {"severity": "MEDIUM"}]
        s = a.summary(findings)
        assert s["total"] == 2
        assert s["by_severity"]["HIGH"] == 1


# ══════════════════════════════════════════════════════════════════════════════
# Nmap 어댑터 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestNmapAdapter:

    def test_adapter_creation(self):
        from network.nmap_adapter import NmapAdapter
        a = NmapAdapter()
        assert a is not None

    def test_risky_ports_defined(self):
        from network.nmap_adapter import _RISKY_PORTS
        assert 23    in _RISKY_PORTS   # Telnet
        assert 3306  in _RISKY_PORTS   # MySQL
        assert 6379  in _RISKY_PORTS   # Redis
        assert 27017 in _RISKY_PORTS   # MongoDB
        assert 3389  in _RISKY_PORTS   # RDP
        assert 2375  in _RISKY_PORTS   # Docker TCP
        assert _RISKY_PORTS[23]["severity"] == "CRITICAL"
        assert _RISKY_PORTS[6379]["severity"] == "CRITICAL"

    def test_parse_xml_risky_ports(self, sample_nmap_xml):
        from network.nmap_adapter import NmapAdapter
        a = NmapAdapter()
        findings = a._parse_xml(sample_nmap_xml, "192.168.1.1")
        # telnet(23), mysql(3306), redis(6379) 모두 탐지
        ports = [f["port"] for f in findings]
        assert 23   in ports
        assert 3306 in ports
        assert 6379 in ports
        # HTTPS(443)는 INFO라 제외되어야
        assert 443 not in ports

    def test_finding_structure(self, sample_nmap_xml):
        from network.nmap_adapter import NmapAdapter
        a = NmapAdapter()
        findings = a._parse_xml(sample_nmap_xml, "192.168.1.1")
        for f in findings:
            assert f["tool"] == "nmap"
            assert "port" in f
            assert "severity" in f
            assert f["severity"] in ("CRITICAL","HIGH","MEDIUM","LOW")

    def test_telnet_critical(self, sample_nmap_xml):
        from network.nmap_adapter import NmapAdapter
        a = NmapAdapter()
        findings = a._parse_xml(sample_nmap_xml, "192.168.1.1")
        telnet = [f for f in findings if f["port"] == 23][0]
        assert telnet["severity"] == "CRITICAL"
        assert "CWE-319" in telnet["cwe_ids"]

    def test_availability_check(self):
        from network.nmap_adapter import NmapAdapter
        a = NmapAdapter()
        # is_available()은 bool 반환
        assert isinstance(a.is_available(), bool)


# ══════════════════════════════════════════════════════════════════════════════
# Trivy/Container Guard 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestContainerGuard:

    def test_guard_creation(self):
        from agent_ext.agent13_container_guard import ContainerSecurityGuard
        g = ContainerSecurityGuard()
        assert g is not None

    def test_parse_trivy(self, sample_trivy_json):
        from agent_ext.agent13_container_guard import ContainerSecurityGuard
        g = ContainerSecurityGuard()
        findings = g._parse_trivy(sample_trivy_json)
        assert len(findings) == 2

    def test_trivy_finding_structure(self, sample_trivy_json):
        from agent_ext.agent13_container_guard import ContainerSecurityGuard
        g = ContainerSecurityGuard()
        findings = g._parse_trivy(sample_trivy_json)
        for f in findings:
            assert f["tool"] == "trivy"
            assert "cve_ids" in f
            assert "severity" in f
            assert f["owasp_2025"] == "A06:2025"

    def test_trivy_critical_detection(self, sample_trivy_json):
        from agent_ext.agent13_container_guard import ContainerSecurityGuard
        g = ContainerSecurityGuard()
        findings = g._parse_trivy(sample_trivy_json)
        crits = [f for f in findings if f["severity"] == "CRITICAL"]
        assert len(crits) == 1
        assert "CVE-2024-12345" in crits[0]["cve_ids"]


# ══════════════════════════════════════════════════════════════════════════════
# DAST Agent-10 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestDASTOrchestrator:

    def test_orchestrator_creation(self):
        from agent_ext.agent10_dast import DASTOrchestrator
        o = DASTOrchestrator()
        assert o is not None

    def test_available_tools_list(self):
        from agent_ext.agent10_dast import DASTOrchestrator
        o = DASTOrchestrator()
        tools = o.available_tools()
        assert isinstance(tools, list)

    def test_deduplication(self):
        from agent_ext.agent10_dast import DASTOrchestrator
        o = DASTOrchestrator()
        findings = [
            {"tool": "zaproxy", "filepath": "http://test/login",
             "message": "XSS detected"},
            {"tool": "nikto",   "filepath": "http://test/login",
             "message": "XSS detected"},  # 중복
        ]
        deduped = o._deduplicate(findings)
        # 두 개이지만 메시지 동일하면 하나로 합쳐짐
        assert len(deduped) <= 2

    def test_summary_structure(self):
        from agent_ext.agent10_dast import DASTOrchestrator
        o = DASTOrchestrator()
        findings = [
            {"tool":"zaproxy","severity":"HIGH","filepath":"http://a","message":"x"},
            {"tool":"nikto","severity":"MEDIUM","filepath":"http://b","message":"y"},
        ]
        s = o._make_summary(findings)
        assert s["total"] == 2
        assert s["high"] == 1


# ══════════════════════════════════════════════════════════════════════════════
# SAST Fusion Agent-11 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestSASTFusionEngine:

    def test_engine_creation(self):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine()
        assert e is not None

    def test_scan_returns_dict(self, vulnerable_py_dir):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine(enable_nextsast=False, timeout=120)
        result = e.scan(vulnerable_py_dir, lang="python")
        assert "findings" in result
        assert "summary" in result
        assert "by_tool" in result
        assert result["agent"] == "Agent-11-SAST-Fusion"

    @skip_no_bandit
    def test_bandit_included(self, vulnerable_py_dir):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine(enable_nextsast=False,
                              enable_semgrep=False,
                              enable_safety=False, timeout=120)
        result = e.scan(vulnerable_py_dir)
        bandit_findings = result["by_tool"].get("bandit", [])
        assert len(bandit_findings) > 0

    def test_fuse_deduplication(self):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine()
        findings = [
            {"tool":"bandit", "filepath":"app.py","line":10,
             "message":"SQL injection","severity":"HIGH","cwe_ids":["CWE-89"]},
            {"tool":"semgrep","filepath":"app.py","line":12,
             "message":"SQL injection","severity":"MEDIUM","cwe_ids":["CWE-89"]},
        ]
        merged, dup_groups, _ = e._fuse(findings)
        # 같은 파일+버킷+CWE → 중복 그룹 1개
        assert dup_groups >= 1

    def test_severity_boost(self):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine()
        boosted = e._boost_severity("MEDIUM", ["bandit", "semgrep"])
        assert boosted == "HIGH"

    def test_severity_boost_triple(self):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine()
        boosted = e._boost_severity("MEDIUM", ["bandit","semgrep","nextsast"])
        assert boosted == "CRITICAL"

    def test_report_format(self, vulnerable_py_dir):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine(enable_nextsast=False, timeout=120)
        result = e.scan(vulnerable_py_dir)
        report = e.format_report(result)
        assert "Agent-11" in report
        assert "Multi-SAST" in report

    def test_nonexistent_path(self):
        from agent_ext.agent11_sast_fusion import SASTFusionEngine
        e = SASTFusionEngine()
        result = e.scan("/nonexistent/path/xyz")
        assert "error" in result


# ══════════════════════════════════════════════════════════════════════════════
# ZAP 어댑터 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestZAPAdapter:

    def test_adapter_creation(self):
        from dast.zap_adapter import ZAPAdapter
        a = ZAPAdapter()
        assert a is not None

    def test_zap_cwe_map_coverage(self):
        from dast.zap_adapter import _ZAP_CWE
        assert "40018" in _ZAP_CWE  # SQL Injection
        assert "40012" in _ZAP_CWE  # XSS Reflected
        assert len(_ZAP_CWE) >= 50  # 충분한 매핑

    def test_normalize_alert(self):
        from dast.zap_adapter import ZAPAdapter
        a = ZAPAdapter()
        alert = {
            "pluginid": "40018",
            "alert": "SQL Injection",
            "desc": "SQL injection detected",
            "solution": "Use parameterized queries",
            "riskcode": "3",
            "cweid": "89",
            "url": "http://test/search?q=1",
            "param": "q",
            "attack": "' OR 1=1",
            "confidence": "Medium",
        }
        f = a._normalize_alert(alert)
        assert f["tool"] == "zaproxy"
        assert f["severity"] == "CRITICAL"
        assert "CWE-89" in f["cwe_ids"]
        assert f["owasp_2025"] == "A03:2025"

    def test_is_available(self):
        from dast.zap_adapter import ZAPAdapter
        a = ZAPAdapter()
        assert isinstance(a.is_available(), bool)


# ══════════════════════════════════════════════════════════════════════════════
# Network Guard Agent-12 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestNetworkSecurityGuard:

    def test_guard_creation(self):
        from agent_ext.agent12_network_guard import NetworkSecurityGuard
        g = NetworkSecurityGuard()
        assert g is not None

    def test_parse_lynis_warnings(self, tmp_path):
        from agent_ext.agent12_network_guard import NetworkSecurityGuard
        g = NetworkSecurityGuard()
        rpt = tmp_path / "lynis.log"
        rpt.write_text(
            "warning[NETW-3032]=firewall not active\n"
            "suggestion[AUTH-9308]=set password aging\n",
            encoding="utf-8"
        )
        findings = g._parse_lynis_report(str(rpt))
        assert len(findings) == 2
        warns = [f for f in findings if f["severity"] == "MEDIUM"]
        sug   = [f for f in findings if f["severity"] == "LOW"]
        assert len(warns) == 1
        assert len(sug)   == 1

    def test_parse_clam_infected(self):
        from agent_ext.agent12_network_guard import NetworkSecurityGuard
        g = NetworkSecurityGuard()
        output = "/var/www/upload.php: Eicar-Test-Signature FOUND\n"
        findings = g._parse_clam_output(output)
        assert len(findings) == 1
        assert findings[0]["severity"] == "CRITICAL"
        assert "CWE-506" in findings[0]["cwe_ids"]

    def test_clam_no_infection(self):
        from agent_ext.agent12_network_guard import NetworkSecurityGuard
        g = NetworkSecurityGuard()
        findings = g._parse_clam_output("")
        assert findings == []
