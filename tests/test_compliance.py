"""
tests/test_compliance.py — ISMS-P 컴플라이언스 매퍼 단위 테스트
compliance.isms_mapper 기준:
  - ISMSMapper.analyze(findings, scan_id, alert_level, sca_result) → ComplianceReport
  - ISMSMapper.map_finding_to_controls(finding) → List[str]
  - ISMSMapper.to_dict(report) → Dict
  - ISMSMapper.format_summary(report) → str
  - ComplianceReport attrs: scan_id, overall_score, compliant, non_compliant,
      partial, total_controls, controls, gap_items, priority_actions, alert_level
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from compliance.isms_mapper import ISMSMapper


# ── Fixture ──────────────────────────────────────────────────────────────────

@pytest.fixture
def mapper():
    return ISMSMapper()


@pytest.fixture
def critical_finding():
    return {
        "rule_id":       "KR-GOV-KISA-1-01-CODE-001",
        "severity":      "CRITICAL",
        "kisa_code":     "CWE-89",
        "kisa_category": "입력데이터 검증",
        "owasp_2025":    "A03",
        "cwe_ids":       ["CWE-89"],
        "isms_p_control": "2.10.1",
        "filepath":      "app.py",
        "line":          42,
        "message":       "SQL Injection 취약점",
    }


@pytest.fixture
def high_finding():
    return {
        "rule_id":       "KR-GOV-KISA-1-02-CODE-001",
        "severity":      "HIGH",
        "kisa_code":     "CWE-78",
        "kisa_category": "운영체제 명령어 삽입",
        "owasp_2025":    "A03",
        "cwe_ids":       ["CWE-78"],
        "isms_p_control": "2.10.2",
        "filepath":      "util.py",
        "line":          15,
        "message":       "Command Injection",
    }


@pytest.fixture
def multi_findings(critical_finding, high_finding):
    return [
        critical_finding,
        high_finding,
        {
            "rule_id":       "KR-GOV-KISA-2-01-CODE-001",
            "severity":      "HIGH",
            "kisa_code":     "CWE-798",
            "kisa_category": "하드코딩 자격증명",
            "owasp_2025":    "A07",
            "cwe_ids":       ["CWE-798"],
            "isms_p_control": "2.7.1",
            "filepath":      "config.py",
            "line":          8,
            "message":       "하드코딩된 비밀번호",
        },
        {
            "rule_id":       "KR-GOV-KISA-3-01-CODE-001",
            "severity":      "MEDIUM",
            "kisa_code":     "CWE-502",
            "kisa_category": "안전하지 않은 역직렬화",
            "owasp_2025":    "A08",
            "cwe_ids":       ["CWE-502"],
            "isms_p_control": "2.10.3",
            "filepath":      "data.py",
            "line":          55,
            "message":       "Pickle 역직렬화",
        },
    ]


# ── ISMSMapper 초기화 ─────────────────────────────────────────────────────────

class TestISMSMapperInit:
    def test_mapper_creates_successfully(self):
        mapper = ISMSMapper()
        assert mapper is not None

    def test_mapper_has_analyze_method(self, mapper):
        assert callable(mapper.analyze)

    def test_mapper_has_map_finding_method(self, mapper):
        assert callable(mapper.map_finding_to_controls)

    def test_mapper_has_to_dict_method(self, mapper):
        assert callable(mapper.to_dict)

    def test_mapper_has_format_summary_method(self, mapper):
        assert callable(mapper.format_summary)


# ── analyze() — 기본 동작 ─────────────────────────────────────────────────────

class TestAnalyzeBasic:
    def test_analyze_returns_report(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding], scan_id="test-001")
        assert report is not None

    def test_analyze_scan_id_stored(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding], scan_id="scan-XYZ")
        assert report.scan_id == "scan-XYZ"

    def test_analyze_total_controls_12(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        assert report.total_controls == 12

    def test_analyze_overall_score_in_range(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        assert 0.0 <= report.overall_score <= 100.0

    def test_analyze_empty_findings(self, mapper):
        report = mapper.analyze([])
        assert report is not None
        assert report.overall_score >= 80.0  # 취약점 없으면 높은 점수

    def test_analyze_compliant_plus_others_eq_total(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        total_check = report.compliant + report.non_compliant + report.partial
        assert total_check == report.total_controls

    def test_analyze_controls_list(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        assert isinstance(report.controls, list)
        assert len(report.controls) == 12  # 항상 12개 통제항목

    def test_analyze_gap_items_is_list(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        assert isinstance(report.gap_items, list)

    def test_analyze_scanned_at_exists(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        assert report.scanned_at is not None and report.scanned_at != ""


# ── analyze() — 취약점 영향 ────────────────────────────────────────────────────

class TestAnalyzeImpact:
    def test_critical_lowers_score(self, mapper):
        clean  = mapper.analyze([])
        risky  = mapper.analyze([{
            "rule_id": "test", "severity": "CRITICAL",
            "kisa_code": "CWE-89", "kisa_category": "입력검증",
            "owasp_2025": "A03", "cwe_ids": ["CWE-89"],
            "isms_p_control": "2.10.1",
            "filepath": "app.py", "line": 1, "message": "SQL Injection",
        }])
        assert risky.overall_score <= clean.overall_score

    def test_many_findings_lower_score(self, mapper, multi_findings):
        report_single = mapper.analyze([multi_findings[0]])
        report_multi  = mapper.analyze(multi_findings)
        assert report_multi.overall_score <= report_single.overall_score

    def test_alert_level_경계_applies_penalty(self, mapper, critical_finding):
        normal   = mapper.analyze([critical_finding], alert_level="정상")
        boundary = mapper.analyze([critical_finding], alert_level="경계")
        assert boundary.overall_score <= normal.overall_score

    def test_alert_level_심각_highest_penalty(self, mapper, critical_finding):
        normal  = mapper.analyze([critical_finding], alert_level="정상")
        serious = mapper.analyze([critical_finding], alert_level="심각")
        assert serious.overall_score <= normal.overall_score
        assert serious.alert_penalty >= 0

    def test_alert_penalty_is_float(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding], alert_level="경계")
        assert isinstance(report.alert_penalty, float)


# ── analyze() — controls 구조 ─────────────────────────────────────────────────

class TestControlStatus:
    def test_each_control_has_control_id(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        for ctrl in report.controls:
            assert hasattr(ctrl, "control_id") and ctrl.control_id

    def test_each_control_has_status(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        valid_statuses = {"준수", "부분 준수", "미준수", "compliant", "partial", "non_compliant"}
        for ctrl in report.controls:
            assert ctrl.status is not None

    def test_each_control_has_score(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        for ctrl in report.controls:
            assert hasattr(ctrl, "score")
            assert 0 <= ctrl.score <= 100

    def test_control_findings_list(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        for ctrl in report.controls:
            assert isinstance(ctrl.findings, list)

    def test_control_has_title(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        for ctrl in report.controls:
            assert hasattr(ctrl, "title") and ctrl.title


# ── map_finding_to_controls() ────────────────────────────────────────────────

class TestMapFindingToControls:
    def test_returns_list(self, mapper, critical_finding):
        result = mapper.map_finding_to_controls(critical_finding)
        assert isinstance(result, list)

    def test_returns_control_ids(self, mapper, critical_finding):
        result = mapper.map_finding_to_controls(critical_finding)
        # 반환값이 있으면 문자열 컨트롤 ID여야 함
        for ctrl_id in result:
            assert isinstance(ctrl_id, str)

    def test_sql_injection_maps_to_controls(self, mapper, critical_finding):
        result = mapper.map_finding_to_controls(critical_finding)
        # SQL Injection → 최소 1개 통제항목 매핑
        assert len(result) >= 1

    def test_command_injection_maps(self, mapper, high_finding):
        result = mapper.map_finding_to_controls(high_finding)
        assert isinstance(result, list)

    def test_empty_finding_no_error(self, mapper):
        try:
            result = mapper.map_finding_to_controls({})
            assert isinstance(result, list)
        except Exception as e:
            pytest.fail(f"빈 finding 처리 오류: {e}")


# ── to_dict() ────────────────────────────────────────────────────────────────

class TestToDict:
    def test_returns_dict(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        d = mapper.to_dict(report)
        assert isinstance(d, dict)

    def test_required_keys_present(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        d = mapper.to_dict(report)
        for key in ("scan_id", "overall_score", "controls", "gap_items"):
            assert key in d, f"to_dict에 '{key}' 없음"

    def test_json_serializable(self, mapper, multi_findings):
        import json
        report = mapper.analyze(multi_findings)
        d = mapper.to_dict(report)
        try:
            json.dumps(d, ensure_ascii=False)
        except (TypeError, ValueError) as e:
            pytest.fail(f"JSON 직렬화 실패: {e}")

    def test_overall_score_in_dict(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        d = mapper.to_dict(report)
        score = d.get("overall_score", -1)
        assert 0 <= score <= 100

    def test_controls_in_dict_is_list(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        d = mapper.to_dict(report)
        assert isinstance(d["controls"], list)


# ── format_summary() ─────────────────────────────────────────────────────────

class TestFormatSummary:
    def test_returns_string(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        assert isinstance(mapper.format_summary(report), str)

    def test_summary_not_empty(self, mapper, multi_findings):
        report = mapper.analyze(multi_findings)
        summary = mapper.format_summary(report)
        assert len(summary) > 10

    def test_summary_contains_score(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        summary = mapper.format_summary(report)
        # 점수 숫자가 포함되어야 함
        has_digit = any(c.isdigit() for c in summary)
        assert has_digit

    def test_summary_contains_isms(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        summary = mapper.format_summary(report)
        # "ISMS" 또는 "통제" 키워드 포함
        assert "ISMS" in summary or "통제" in summary or "점수" in summary


# ── 경계 케이스 ───────────────────────────────────────────────────────────────

class TestEdgeCases:
    def test_all_alert_levels(self, mapper, critical_finding):
        levels = ["정상", "관심", "주의", "경계", "심각"]
        scores = []
        for level in levels:
            r = mapper.analyze([critical_finding], alert_level=level)
            scores.append(r.overall_score)
        # 경보 단계가 높을수록 점수가 같거나 낮아야 함
        for i in range(len(scores) - 1):
            assert scores[i] >= scores[i + 1], \
                f"경보 단계 {levels[i]}→{levels[i+1]}: 점수가 올라감 ({scores[i]}→{scores[i+1]})"

    def test_scan_id_default_empty(self, mapper, critical_finding):
        report = mapper.analyze([critical_finding])
        assert isinstance(report.scan_id, str)

    def test_duplicate_findings_handled(self, mapper, critical_finding):
        # 같은 finding 10번 반복
        findings = [critical_finding] * 10
        try:
            report = mapper.analyze(findings)
            assert report is not None
        except Exception as e:
            pytest.fail(f"중복 finding 처리 오류: {e}")

    def test_low_severity_minimal_impact(self, mapper):
        low_findings = [{
            "rule_id": "test-low", "severity": "INFO",
            "kisa_code": "INFO", "kisa_category": "기타",
            "owasp_2025": "A00", "cwe_ids": [],
            "isms_p_control": "2.11.2",
            "filepath": "app.py", "line": 1, "message": "INFO",
        }]
        report = mapper.analyze(low_findings)
        assert report.overall_score >= 80.0
