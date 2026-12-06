"""
tests/test_reliability.py — 신뢰성 분석 엔진 단위 테스트
pytest 기반, 외부 의존성 없음
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from reliability.reliability_engine import ReliabilityEngine, DORA_LABELS


@pytest.fixture
def engine():
    return ReliabilityEngine()


# ── timeout 탐지 ──────────────────────────────────────────────────────────────

class TestTimeoutRules:
    def test_http_no_timeout(self, engine):
        code = "import requests\nresponse = requests.get('http://example.com')\n"
        f = engine._scan_content(code, "app.py")
        assert any(x.rule_id == "REL-001" for x in f), "REL-001 미탐지"

    def test_http_with_timeout_ok(self, engine):
        code = "import requests\nresponse = requests.get('http://example.com', timeout=30)\n"
        f = engine._scan_content(code, "app.py")
        assert not any(x.rule_id == "REL-001" for x in f), "timeout 있는데 탐지됨"

    def test_async_sleep_no_timeout(self, engine):
        code = "import asyncio\nasync def run():\n    await asyncio.sleep(10)\n"
        f = engine._scan_content(code, "async_app.py")
        assert any(x.rule_id == "REL-003" for x in f), "REL-003 미탐지"


# ── retry 탐지 ────────────────────────────────────────────────────────────────

class TestRetryRules:
    def test_infinite_retry(self, engine):
        code = (
            "while True:\n"
            "    try:\n"
            "        connect()\n"
            "    except Exception:\n"
            "        continue\n"
        )
        f = engine._scan_content(code, "app.py")
        assert any(x.rule_id == "REL-010" for x in f), "REL-010 무한재시도 미탐지"

    def test_excessive_retry_count(self, engine):
        code = "max_retries = 50\n"
        f = engine._scan_content(code, "config.py")
        assert any(x.rule_id == "REL-011" for x in f), "REL-011 과다재시도 미탐지"

    def test_normal_retry_count_ok(self, engine):
        code = "max_retries = 3\n"
        f = engine._scan_content(code, "config.py")
        assert not any(x.rule_id == "REL-011" for x in f), "정상 재시도 횟수 오탐"


# ── 오류 묵살 탐지 ────────────────────────────────────────────────────────────

class TestErrorHandlingRules:
    def test_bare_except_pass(self, engine):
        code = "try:\n    risky()\nexcept Exception:\n    pass\n"
        f = engine._scan_content(code, "app.py")
        assert any(x.rule_id == "REL-030" for x in f), "REL-030 미탐지"

    def test_except_with_log_ok(self, engine):
        code = "try:\n    risky()\nexcept Exception as e:\n    logger.exception(e)\n"
        f = engine._scan_content(code, "app.py")
        assert not any(x.rule_id == "REL-030" for x in f), "로그 있는 except 오탐"

    def test_bare_except_colon(self, engine):
        code = "try:\n    risky()\nexcept:\n    pass\n"
        f = engine._scan_content(code, "app.py")
        assert any(x.rule_id == "REL-031" for x in f), "REL-031 미탐지"


# ── async 블로킹 탐지 ─────────────────────────────────────────────────────────

class TestAsyncBlockingRules:
    def test_time_sleep_in_async(self, engine):
        code = "import time\nasync def handler():\n    time.sleep(5)\n    return 'ok'\n"
        f = engine._scan_content(code, "handler.py")
        assert any(x.rule_id == "REL-060" for x in f), "REL-060 미탐지"

    def test_asyncio_sleep_ok(self, engine):
        code = "import asyncio\nasync def handler():\n    await asyncio.sleep(5)\n    return 'ok'\n"
        f = engine._scan_content(code, "handler.py")
        assert not any(x.rule_id == "REL-060" for x in f), "asyncio.sleep 오탐"

    def test_sync_db_in_async(self, engine):
        code = "async def get_user(uid):\n    row = cursor.execute('SELECT * FROM users WHERE id=?', (uid,))\n    return row\n"
        f = engine._scan_content(code, "db.py")
        assert any(x.rule_id == "REL-061" for x in f), "REL-061 미탐지"


# ── DB 연결 풀 탐지 ───────────────────────────────────────────────────────────

class TestConnectionPoolRules:
    def test_per_request_connect(self, engine):
        code = "import psycopg2\ndef get_user(uid):\n    conn = psycopg2.connect(dsn)\n    return conn.execute('...')\n"
        f = engine._scan_content(code, "db.py")
        assert any(x.rule_id == "REL-080" for x in f), "REL-080 미탐지"


# ── 로깅 탐지 ─────────────────────────────────────────────────────────────────

class TestLoggingRules:
    def test_print_in_production(self, engine):
        code = "def process(data):\n    result = compute(data)\n    print(result)\n    return result\n"
        f = engine._scan_content(code, "service.py")
        assert any(x.rule_id == "REL-095" for x in f), "REL-095 미탐지"

    def test_basic_config(self, engine):
        code = "import logging\nlogging.basicConfig(level=logging.DEBUG)\n"
        f = engine._scan_content(code, "app.py")
        assert any(x.rule_id == "REL-096" for x in f), "REL-096 미탐지"


# ── DORA 리포트 ───────────────────────────────────────────────────────────────

class TestDORAReport:
    def test_report_structure(self, engine):
        code = (
            "import requests\n"
            "def call():\n    return requests.get('http://api')\n"
            "try:\n    call()\nexcept Exception:\n    pass\n"
        )
        findings = engine._scan_content(code, "svc.py")
        report   = engine.dora_report(findings)

        assert "reliability_score" in report
        assert "reliability_grade" in report
        assert "dora_metrics"      in report
        assert "antipatterns"      in report
        assert 0 <= report["reliability_score"] <= 100
        assert report["reliability_grade"] in ("A", "B", "C", "D", "F")

    def test_dora_metrics_keys(self, engine):
        report = engine.dora_report([])
        for key in ["deployment_frequency", "change_failure_rate", "mttr", "lead_time"]:
            assert key in report["dora_metrics"]

    def test_perfect_score_no_findings(self, engine):
        report = engine.dora_report([])
        assert report["reliability_score"] == 100
        assert report["reliability_grade"] == "A"

    def test_critical_lowers_score(self, engine):
        code = (
            "while True:\n"
            "    try:\n    connect()\n"
            "    except Exception:\n    continue\n"
        )
        findings = engine._scan_content(code, "app.py")
        report   = engine.dora_report(findings)
        assert report["reliability_score"] < 100

    def test_top_recommendations_limit(self, engine):
        code = (
            "import requests, time, psycopg2\n"
            "def f(): requests.get('http://a')\n"
            "try: risky()\nexcept Exception: pass\n"
            "async def g(): time.sleep(1)\n"
            "while True:\n    try: c()\n    except: continue\n"
            "conn = psycopg2.connect(dsn)\n"
        )
        findings = engine._scan_content(code, "big.py")
        report   = engine.dora_report(findings)
        assert len(report["top_recommendations"]) <= 5

    def test_finding_to_dict(self, engine):
        code = "import requests\ndef f():\n    return requests.get('http://x')\n"
        findings = engine._scan_content(code, "app.py")
        assert findings
        d = findings[0].to_dict()
        assert "rule_id"     in d
        assert "severity"    in d
        assert "dora_impact" in d
        assert "fix_guide"   in d
        assert "Reliability/" in d["category"]

    def test_dora_labels_complete(self, _=None):
        for key in ["deployment_frequency", "change_failure_rate", "mttr", "lead_time"]:
            assert key in DORA_LABELS
            assert DORA_LABELS[key]

    def test_rule_count(self, engine):
        assert engine.rule_count() >= 20, f"룰 수 부족: {engine.rule_count()}"

    def test_scan_path_python_only(self, engine, tmp_path):
        py_file  = tmp_path / "app.py"
        js_file  = tmp_path / "app.js"
        txt_file = tmp_path / "notes.txt"

        py_file.write_text("import requests\nrequests.get('http://x')\n")
        js_file.write_text("// js file\n")
        txt_file.write_text("not code\n")

        findings = engine.scan_path(str(tmp_path))
        # .txt 파일은 스캔 안 함
        txt_findings = [f for f in findings if f.filepath == str(txt_file)]
        assert len(txt_findings) == 0

    def test_scan_content_map(self, engine):
        content_map = {
            "svc.py":    "import requests\nrequests.get('http://api')\n",
            "worker.py": "try:\n    work()\nexcept Exception:\n    pass\n",
        }
        findings = engine.scan_content_map(content_map)
        file_set = {f.filepath for f in findings}
        assert "svc.py" in file_set
        assert "worker.py" in file_set
