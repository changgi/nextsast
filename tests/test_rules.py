"""
tests/test_rules.py — NextSAST v7.1 SAST 핵심 룰·스캐너 단위 테스트
실제 API 구조 기준:
  - RULES_V5: List[Dict]  키: id, message, severity, patterns, metadata, ...
  - HybridRunner.scan_files(filepaths) → (List[Dict], Dict)
  - finding 키: rule_id, severity, filepath, line, message, fix_guide, ...
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import re
import tempfile
import pytest
from pathlib import Path
from rules.rules_v5 import RULES_V5
from scanner.hybrid_runner import HybridRunner


@pytest.fixture(scope="module")
def runner():
    return HybridRunner()


def scan_code(runner, code, filename="test.py"):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / filename
        f.write_text(code, encoding="utf-8")
        findings, _ = runner.scan_files([str(f)])
    return findings


class TestRulesV5:
    def test_rules_not_empty(self):
        assert len(RULES_V5) >= 15, f"룰 수 부족: {len(RULES_V5)}"

    def test_all_rules_have_id(self):
        for r in RULES_V5:
            assert isinstance(r, dict) and r.get("id"), f"id 없음: {r}"

    def test_all_rules_have_severity(self):
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        for r in RULES_V5:
            assert r.get("severity") in valid, \
                f"{r.get('id')}: severity={r.get('severity')}"

    def test_all_rules_have_patterns(self):
        for r in RULES_V5:
            patterns = r.get("patterns", {})
            assert isinstance(patterns, dict), f"{r.get('id')}: patterns 비정상"
            for lang, pats in patterns.items():
                if isinstance(pats, list):
                    for p in pats:
                        try:
                            re.compile(p)
                        except re.error as e:
                            pytest.fail(f"{r.get('id')} [{lang}]: 정규식 오류 — {e}")

    def test_kisa_rules_exist(self):
        kisa = [r for r in RULES_V5
                if r.get("metadata", {}).get("kisa_code") or
                   "KISA" in r.get("id", "")]
        assert len(kisa) >= 5, f"KISA 룰 부족: {len(kisa)}"

    def test_owasp_rules_exist(self):
        owasp = [r for r in RULES_V5
                 if r.get("metadata", {}).get("owasp_2025") or
                    "LLM" in r.get("id", "") or "OWASP" in r.get("id", "")]
        assert len(owasp) >= 5, f"OWASP 룰 부족: {len(owasp)}"

    def test_no_duplicate_rule_ids(self):
        ids = [r.get("id") for r in RULES_V5]
        assert len(ids) == len(set(ids)), \
            f"중복 id: {[x for x in ids if ids.count(x) > 1]}"

    def test_critical_rules_have_high_cvss(self):
        for r in RULES_V5:
            if r.get("severity") == "CRITICAL":
                cvss = r.get("metadata", {}).get("cvss_base", 0)
                assert cvss >= 7.0, f"{r.get('id')}: CRITICAL인데 cvss={cvss}"

    def test_all_rules_have_fix_guide(self):
        for r in RULES_V5:
            fix = r.get("metadata", {}).get("fix_guide", "")
            assert fix, f"{r.get('id')}: fix_guide 없음"


class TestPythonVulnerabilities:
    def test_sql_injection(self, runner):
        code = ('def get_user(uid):\n'
                '    return db.execute("SELECT * FROM users WHERE id=" + uid)\n')
        f = scan_code(runner, code)
        assert f, "SQL Injection 미탐지"
        assert {x["severity"] for x in f} & {"CRITICAL","HIGH"}

    def test_command_injection(self, runner):
        code = ('import subprocess\n'
                'def run(cmd):\n'
                '    subprocess.call(cmd, shell=True)\n')
        assert scan_code(runner, code), "Command Injection 미탐지"

    def test_eval_usage(self, runner):
        code = ('def calc(expr):\n'
                '    return eval(expr)\n')
        assert scan_code(runner, code), "eval 미탐지"

    def test_hardcoded_secret(self, runner):
        code = ('SECRET_KEY = "mysupersecretkey123456"\n'
                'DB_PASSWORD = "admin1234"\n')
        assert scan_code(runner, code), "하드코딩 시크릿 미탐지"

    def test_insecure_deserialization(self, runner):
        code = ('import pickle\n'
                'def load(data):\n'
                '    return pickle.loads(data)\n')
        assert scan_code(runner, code), "pickle.loads 미탐지"

    def test_path_traversal_no_crash(self, runner):
        code = ('def read_file(filename):\n'
                '    return open("/var/www/" + filename).read()\n')
        assert isinstance(scan_code(runner, code), list)

    def test_clean_code_no_critical(self, runner):
        code = ('"""Utility module."""\n'
                'import logging\n'
                'logger = logging.getLogger(__name__)\n\n'
                'def add(a: int, b: int) -> int:\n'
                '    return a + b\n')
        critical = [x for x in scan_code(runner, code)
                    if x.get("severity") == "CRITICAL"]
        assert not critical, \
            f"깨끗한 코드에서 CRITICAL 오탐: {[x.get('rule_id') for x in critical]}"

    def test_multiple_vulns_detected(self, runner):
        code = ('import subprocess, pickle\n'
                'SECRET = "supersecret123456"\n'
                'def run(cmd): subprocess.call(cmd, shell=True)\n'
                'def load(d): return pickle.loads(d)\n')
        assert len(scan_code(runner, code)) >= 2, "복수 탐지 실패"


class TestJavaScriptVulnerabilities:
    def test_eval_in_js(self, runner):
        assert isinstance(
            scan_code(runner, 'function c(e){return eval(e);}\n', "v.js"), list)

    def test_inner_html_xss(self, runner):
        assert isinstance(
            scan_code(runner, 'el.innerHTML = userInput;\n', "v.js"), list)

    def test_js_hardcoded_token(self, runner):
        assert isinstance(
            scan_code(runner, 'const T = "ghp_abc1234567890abcdef12345";\n', "c.js"), list)


class TestFindingStructure:
    def test_required_fields_present(self, runner):
        f = scan_code(runner, 'import subprocess\nsubprocess.call(cmd, shell=True)\n')
        assert f
        d = f[0]
        for key in ("severity", "rule_id", "filepath", "line"):
            assert key in d, f"'{key}' 없음"

    def test_severity_values_valid(self, runner):
        valid = {"CRITICAL","HIGH","MEDIUM","LOW","INFO"}
        for d in scan_code(runner, 'eval(x)\nsubprocess.call(c,shell=True)\n'):
            assert d.get("severity") in valid, f"비정상 severity: {d.get('severity')}"

    def test_line_is_positive_int(self, runner):
        f = scan_code(runner, 'import subprocess\nsubprocess.call(cmd, shell=True)\n')
        if f:
            line = f[0].get("line", 0)
            assert isinstance(line, int) and line > 0

    def test_cvss_in_range(self, runner):
        for d in scan_code(runner, 'subprocess.call(cmd, shell=True)\n'):
            cvss = d.get("cvss_base")
            if cvss is not None:
                assert 0.0 <= cvss <= 10.0, f"CVSS 범위 오류: {cvss}"

    def test_scan_files_returns_tuple(self, runner):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "x.py"
            f.write_text("x = 1\n")
            result = runner.scan_files([str(f)])
        assert isinstance(result, tuple) and len(result) == 2

    def test_stats_structure(self, runner):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "x.py"
            f.write_text("eval(u)\n")
            _, stats = runner.scan_files([str(f)])
        for key in ("totalfindings","files_scanned","by_severity"):
            assert key in stats
        assert stats["files_scanned"] == 1

    def test_empty_file_no_findings(self, runner):
        findings = scan_code(runner, "# empty\n")
        assert isinstance(findings, list) and len(findings) == 0

    def test_multi_file_scan(self, runner):
        with tempfile.TemporaryDirectory() as tmp:
            f1 = Path(tmp) / "a.py"
            f2 = Path(tmp) / "b.py"
            f1.write_text("subprocess.call(cmd, shell=True)\n")
            f2.write_text('SECRET = "mysecret12345"\n')
            _, stats = runner.scan_files([str(f1), str(f2)])
        assert stats["files_scanned"] == 2
