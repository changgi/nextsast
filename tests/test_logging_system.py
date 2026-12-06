"""
tests/test_logging_system.py — NextSAST v7.1 로깅 시스템 테스트
에러/수행/결과/진행/감사 로그 전체 커버 (40개)
"""
import pytest
import os
import sys
import json
import time
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))


@pytest.fixture
def tmp_log_dir(tmp_path):
    return str(tmp_path / "logs")


@pytest.fixture
def logger(tmp_log_dir):
    from logging_system.nextsast_logger import NexTSASTLogger
    lg = NexTSASTLogger(log_dir=tmp_log_dir, scan_id="TEST-001",
                        console=False)
    yield lg
    lg.close()


# ══════════════════════════════════════════════════════════════════════════════
# NexTSASTLogger 기본 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestNexTSASTLogger:

    def test_logger_creation(self, tmp_log_dir):
        from logging_system.nextsast_logger import NexTSASTLogger
        lg = NexTSASTLogger(log_dir=tmp_log_dir, scan_id="T001", console=False)
        assert lg is not None
        assert lg.scan_id == "T001"
        lg.close()

    def test_log_dir_created(self, logger, tmp_log_dir):
        assert os.path.exists(tmp_log_dir)

    def test_exec_log(self, logger):
        entry = logger.exec("INIT", "TEST_AGENT", "TEST_EVENT",
                            "테스트 수행 로그", {"key": "value"})
        assert entry.kind == "EXEC"
        assert entry.phase == "INIT"
        assert entry.agent == "TEST_AGENT"
        assert entry.message == "테스트 수행 로그"

    def test_error_log(self, logger):
        try:
            raise ValueError("테스트 오류")
        except ValueError as e:
            entry = logger.error("SCAN", "BANDIT", "SCAN_FAILED",
                                 "스캔 실패", exc=e)
        assert entry.kind == "ERROR"
        assert entry.error_type == "ValueError"
        assert entry.traceback is not None

    def test_result_log(self, logger):
        entry = logger.result("ANALYSIS", "SEMGREP", "FINDING_DETECTED",
                              "SQL Injection 탐지",
                              data={"cwe": "CWE-89"},
                              severity="CRITICAL",
                              file_path="/app/db.py",
                              rule_id="SEMGREP-SQL-001")
        assert entry.kind == "RESULT"
        assert entry.severity == "CRITICAL"
        assert entry.file_path == "/app/db.py"
        assert entry.rule_id == "SEMGREP-SQL-001"

    def test_progress_log(self, logger):
        entry = logger.progress("SCAN", "FILE_WALKER", "FILE_SCAN",
                                "파일 스캔 중", current=50, total=100)
        assert entry.kind == "PROGRESS"
        assert entry.data["current"] == 50
        assert entry.data["total"] == 100
        assert entry.data["pct"] == 50.0

    def test_audit_log_has_checksum(self, logger):
        entry = logger.audit("INIT", "SYSTEM", "LOGGER_INIT",
                             "감사 로그 테스트", {"scan_id": "T001"})
        assert entry.kind == "AUDIT"
        assert entry.checksum != ""
        assert len(entry.checksum) == 16  # SHA256 앞 16자

    def test_warning_log(self, logger):
        entry = logger.warning("TOOL_RUN", "NMAP", "TOOL_SKIPPED",
                               "Nmap 미설치", {"reason": "not found"})
        assert entry.kind == "WARNING"

    def test_entries_accumulated(self, logger):
        initial = len(logger._entries)
        logger.exec("A", "B", "C", "msg1")
        logger.error("A", "B", "C", "msg2")
        logger.result("A", "B", "C", "msg3", severity="HIGH")
        assert len(logger._entries) >= initial + 3

    def test_json_file_created(self, logger, tmp_log_dir):
        logger.exec("TEST", "A", "B", "msg")
        json_files = list(Path(tmp_log_dir).rglob("*.json"))
        assert len(json_files) > 0

    def test_json_file_valid_jsonl(self, logger, tmp_log_dir):
        logger.exec("TEST", "A", "B", "msg")
        json_files = list(Path(tmp_log_dir).rglob("nextsast_*.json"))
        assert len(json_files) > 0
        with open(json_files[0], encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
        for line in lines:
            data = json.loads(line)
            assert "timestamp" in data
            assert "kind" in data
            assert "message" in data

    def test_full_log_file_created(self, logger, tmp_log_dir):
        logger.exec("TEST", "A", "B", "msg")
        full_files = list(Path(tmp_log_dir).rglob("*_full.log"))
        assert len(full_files) > 0

    def test_error_log_file_created(self, logger, tmp_log_dir):
        logger.error("TEST", "A", "B", "error msg")
        err_files = list(Path(tmp_log_dir).rglob("*_error.log"))
        assert len(err_files) > 0

    def test_result_log_file_created(self, logger, tmp_log_dir):
        logger.result("TEST", "A", "B", "result msg", severity="HIGH")
        res_files = list(Path(tmp_log_dir).rglob("*_result.log"))
        assert len(res_files) > 0

    def test_progress_log_file_created(self, logger, tmp_log_dir):
        logger.progress("TEST", "A", "B", "progress msg",
                        current=1, total=10)
        prog_files = list(Path(tmp_log_dir).rglob("*_progress.log"))
        assert len(prog_files) > 0

    def test_audit_log_file_created(self, logger, tmp_log_dir):
        logger.audit("TEST", "A", "B", "audit msg")
        audit_files = list(Path(tmp_log_dir).rglob("*_audit.log"))
        assert len(audit_files) > 0


# ══════════════════════════════════════════════════════════════════════════════
# Phase 컨텍스트 매니저
# ══════════════════════════════════════════════════════════════════════════════
class TestPhaseContext:

    def test_phase_context_success(self, logger):
        initial = len(logger._entries)
        with logger.phase("SAST", "bandit", "Bandit 시작", "Bandit 완료"):
            time.sleep(0.01)
        # PHASE_START + PHASE_END 로그 추가됨
        assert len(logger._entries) >= initial + 2

    def test_phase_context_exec_logged(self, logger):
        with logger.phase("SAST", "bandit"):
            pass
        phases = [e for e in logger._entries
                  if e.event in ("PHASE_START", "PHASE_END")]
        assert len(phases) >= 2

    def test_phase_context_duration(self, logger):
        with logger.phase("SAST", "bandit"):
            time.sleep(0.05)
        end_entries = [e for e in logger._entries if e.event == "PHASE_END"]
        assert len(end_entries) > 0
        dur = end_entries[-1].data.get("duration_ms", 0)
        assert dur >= 40  # 최소 40ms

    def test_phase_context_exception(self, logger):
        try:
            with logger.phase("SAST", "error_test"):
                raise RuntimeError("의도적 오류")
        except RuntimeError:
            pass
        err_entries = [e for e in logger._entries if e.kind == "ERROR"]
        assert len(err_entries) > 0

    def test_nested_phases(self, logger):
        with logger.phase("SCAN", "outer"):
            with logger.phase("SAST", "inner"):
                logger.exec("SAST", "inner", "WORK", "내부 작업")
        assert len(logger._entries) >= 5  # outer_start, inner_start, work, inner_end, outer_end


# ══════════════════════════════════════════════════════════════════════════════
# Summary / 저장
# ══════════════════════════════════════════════════════════════════════════════
class TestLoggerSummary:

    def test_summary_structure(self, logger):
        logger.exec("A", "B", "C", "msg")
        logger.error("A", "B", "C", "err")
        logger.result("A", "B", "C", "res", severity="HIGH")
        s = logger.summary()
        assert "scan_id" in s
        assert "total_logs" in s
        assert "by_kind" in s
        assert "by_phase" in s
        assert "error_count" in s
        assert "log_files" in s

    def test_summary_counts(self, logger):
        logger.exec("A", "B", "C", "msg1")
        logger.exec("A", "B", "C", "msg2")
        logger.error("A", "B", "C", "err1")
        s = logger.summary()
        assert s["by_kind"].get("EXEC", 0) >= 2
        assert s["error_count"] >= 1

    def test_summary_json_saved(self, logger, tmp_log_dir):
        logger.exec("A", "B", "C", "msg")
        path = logger.save_summary()
        assert os.path.exists(path)
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        assert "scan_id" in data

    def test_log_paths_dict(self, logger):
        paths = logger.log_paths
        assert "json" in paths
        assert "full" in paths
        assert "error" in paths
        assert "exec" in paths
        assert "result" in paths
        assert "progress" in paths
        assert "audit" in paths

    def test_context_manager(self, tmp_log_dir):
        from logging_system.nextsast_logger import NexTSASTLogger
        with NexTSASTLogger(log_dir=tmp_log_dir, console=False) as lg:
            lg.exec("A", "B", "C", "msg")
        # close() 호출 후 summary.json 생성 확인
        json_files = list(Path(tmp_log_dir).rglob("summary.json"))
        assert len(json_files) > 0


# ══════════════════════════════════════════════════════════════════════════════
# ScanPhaseLogger 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestScanPhaseLogger:

    def test_scan_init(self, logger, tmp_path):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        sp.scan_init(logger, "TEST-001", str(tmp_path), {"lang": "python"})
        audit_entries = [e for e in logger._entries if e.kind == "AUDIT"]
        assert len(audit_entries) > 0

    def test_file_discovery(self, logger, tmp_path):
        from logging_system.scan_logger import ScanPhaseLogger
        # 테스트용 파일 생성
        (tmp_path / "a.py").write_text("x=1")
        (tmp_path / "b.py").write_text("y=2")
        (tmp_path / "c.js").write_text("let z=3")
        sp = ScanPhaseLogger()
        files = sp.file_discovery(logger, str(tmp_path))
        assert ".py" in files
        assert len(files[".py"]) == 2

    def test_tool_start_returns_time(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        t = sp.tool_start(logger, "bandit", "./src")
        assert isinstance(t, float)
        assert t > 0

    def test_tool_done_logs(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        t = sp.tool_start(logger, "bandit", "./src")
        time.sleep(0.01)
        sp.tool_done(logger, "bandit", t, findings_count=5)
        exec_entries = [e for e in logger._entries
                        if e.event == "TOOL_DONE"]
        assert len(exec_entries) > 0
        assert exec_entries[-1].data["findings"] == 5

    def test_finding_log(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        finding = {
            "tool": "bandit", "rule_id": "BANDIT-B608",
            "severity": "HIGH", "filepath": "/app/db.py", "line": 42,
            "message": "SQL Injection", "cwe_ids": ["CWE-89"],
            "isms_p_control": "2.10.1", "owasp_2025": "A03:2025",
        }
        sp.finding(logger, finding)
        res_entries = [e for e in logger._entries
                       if e.kind == "RESULT" and e.event == "FINDING_DETECTED"]
        assert len(res_entries) > 0
        assert res_entries[-1].severity == "HIGH"
        assert res_entries[-1].rule_id == "BANDIT-B608"

    def test_findings_batch(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        findings = [
            {"tool":"bandit","rule_id":"B1","severity":"CRITICAL",
             "filepath":"/a.py","line":1,"message":"msg1","cwe_ids":["CWE-89"],
             "isms_p_control":"2.10.1","owasp_2025":""},
            {"tool":"bandit","rule_id":"B2","severity":"HIGH",
             "filepath":"/b.py","line":2,"message":"msg2","cwe_ids":["CWE-259"],
             "isms_p_control":"2.10.3","owasp_2025":""},
        ]
        sp.findings_batch(logger, "bandit", findings)
        # 개별 2개 + 요약 1개
        res_entries = [e for e in logger._entries if e.kind == "RESULT"]
        assert len(res_entries) >= 3

    def test_tool_error_logged(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        sp.tool_error(logger, "nmap", FileNotFoundError("nmap not found"))
        err_entries = [e for e in logger._entries if e.kind == "ERROR"]
        assert len(err_entries) > 0

    def test_tool_skipped_logged(self, logger):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        sp.tool_skipped(logger, "zaproxy", "바이너리 없음")
        warn_entries = [e for e in logger._entries if e.kind == "WARNING"]
        assert len(warn_entries) > 0

    def test_report_logging(self, logger, tmp_path):
        from logging_system.scan_logger import ScanPhaseLogger
        sp = ScanPhaseLogger()
        fake_report = tmp_path / "report.html"
        fake_report.write_text("<html></html>")
        t = sp.report_start(logger, "html")
        time.sleep(0.01)
        sp.report_done(logger, "html", str(fake_report), t)
        audit_entries = [e for e in logger._entries
                         if e.event == "REPORT_SAVED"]
        assert len(audit_entries) > 0
        assert audit_entries[-1].data.get("size_bytes", 0) > 0


# ══════════════════════════════════════════════════════════════════════════════
# HTML Report Generator 테스트
# ══════════════════════════════════════════════════════════════════════════════
class TestHTMLReportGenerator:

    def test_generator_creation(self):
        from reports_output.html_report_generator import HTMLReportGenerator
        g = HTMLReportGenerator()
        assert g is not None

    def test_generate_creates_file(self, tmp_path):
        from reports_output.html_report_generator import HTMLReportGenerator
        g = HTMLReportGenerator()
        scan_result = {
            "findings": [
                {"tool": "bandit", "severity": "HIGH",
                 "filepath": "/app/main.py", "line": 10,
                 "rule_id": "BANDIT-B602", "message": "shell=True detected",
                 "cwe_ids": ["CWE-78"], "isms_p_control": "2.10.1",
                 "owasp_2025": "A03:2025"},
            ],
            "summary": {
                "total": 1,
                "by_severity": {"HIGH": 1},
                "by_tool": {"bandit": 1},
            },
        }
        log_summary = {
            "scan_id": "TEST-001",
            "total_logs": 50,
            "duration_ms": 5000,
            "by_kind": {"EXEC": 20, "RESULT": 10, "ERROR": 0},
            "by_phase": {"SAST": 20, "INIT": 5},
            "error_count": 0,
            "errors": [],
            "log_files": {"json": "/tmp/test.json", "full": "/tmp/test.log"},
        }
        out_path = str(tmp_path / "report.html")
        result = g.generate(scan_result, log_summary, out_path)
        assert os.path.exists(result)
        size = os.path.getsize(result)
        assert size > 10000  # 최소 10KB

    def test_report_contains_key_elements(self, tmp_path):
        from reports_output.html_report_generator import HTMLReportGenerator
        g = HTMLReportGenerator()
        scan_result = {
            "findings": [],
            "summary": {"total": 0, "by_severity": {}, "by_tool": {}},
        }
        log_summary = {"scan_id": "T1", "total_logs": 0, "duration_ms": 0,
                       "by_kind": {}, "by_phase": {}, "error_count": 0,
                       "errors": [], "log_files": {}}
        out_path = str(tmp_path / "report.html")
        g.generate(scan_result, log_summary, out_path)
        content = open(out_path, encoding="utf-8").read()
        assert "NextSAST" in content
        assert "점검 결과" in content or "Result" in content
        assert "ISMS-P" in content
        assert "<!DOCTYPE html>" in content
