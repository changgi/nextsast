"""
tests/test_integration.py — NextSAST v7.1 통합 테스트
conftest.py의 공통 fixture를 사용하는 다중 모듈 연계 시나리오 검증
"""
import pytest
from pathlib import Path


# ── 멀티 스캐너 연계 ──────────────────────────────────────────────────────────

class TestMultiScannerPipeline:
    """IaC + Reliability + SAST 동시 스캔 통합 시나리오"""

    def test_iac_scan_on_shared_project(self, iac_scanner, tmp_iac_project):
        """conftest의 tmp_iac_project fixture — IaC 스캐너 연동"""
        findings = iac_scanner.scan_path(str(tmp_iac_project))
        assert len(findings) >= 3, f"취약 IaC 프로젝트에서 탐지 부족: {len(findings)}"
        types = {f.iac_type for f in findings}
        assert "dockerfile" in types or "kubernetes" in types or "terraform" in types

    def test_reliability_scan_on_shared_project(
        self, reliability_engine, tmp_unreliable_project
    ):
        """conftest의 tmp_unreliable_project fixture — 신뢰성 엔진 연동"""
        findings = reliability_engine.scan_path(str(tmp_unreliable_project))
        assert len(findings) >= 2, f"신뢰성 이슈 탐지 부족: {len(findings)}"
        categories = {f.category for f in findings}
        assert len(categories) >= 2, "다양한 카테고리 탐지 필요"

    def test_sast_scan_on_shared_project(self, scan_python, tmp_py_project):
        """conftest의 tmp_py_project + scan_python fixture — SAST 연동"""
        app_py = str(tmp_py_project / "src" / "app.py")
        from scanner.hybrid_runner import HybridRunner
        runner = HybridRunner()
        findings, stats = runner.scan_files([app_py])
        assert len(findings) >= 2, f"취약 Python 파일에서 탐지 부족: {len(findings)}"
        assert stats["files_scanned"] == 1

    def test_aibom_scan_on_ai_project(self, aibom_gen, tmp_ai_project):
        """conftest의 tmp_ai_project + aibom_gen fixture — AIBOM 연동"""
        report = aibom_gen.analyze(str(tmp_ai_project))
        assert len(report.components) >= 1, "AI 컴포넌트 탐지 실패"
        assert len(report.shadow_findings) >= 1, "Shadow AI 탐지 실패"


# ── IaC + DORA 연계 ───────────────────────────────────────────────────────────

class TestIaCAndReliabilityIntegration:
    """IaC 취약점과 신뢰성 안티패턴의 상관관계 검증"""

    def test_iac_finding_has_full_structure(self, iac_scanner, tmp_iac_project):
        from tests.conftest import assert_iac_finding_valid
        findings = iac_scanner.scan_path(str(tmp_iac_project))
        assert findings
        for f in findings[:5]:
            assert_iac_finding_valid(f)

    def test_dora_report_from_unreliable_code(
        self, reliability_engine, tmp_unreliable_project
    ):
        findings = reliability_engine.scan_path(str(tmp_unreliable_project))
        report   = reliability_engine.dora_report(findings)
        assert report["reliability_score"] < 90, \
            "신뢰성 불량 코드에서 점수가 너무 높음"
        assert report["reliability_grade"] in ("B","C","D","F")

    def test_iac_summary_counts_match(self, iac_scanner, tmp_iac_project):
        findings = iac_scanner.scan_path(str(tmp_iac_project))
        summary  = iac_scanner.summary(findings)
        total_by_sev = sum(summary["by_severity"].values())
        assert summary["total"] == total_by_sev, \
            "summary total과 by_severity 합계 불일치"


# ── AIBOM + Compliance 연계 ───────────────────────────────────────────────────

class TestAIBOMCompliancePipeline:
    """AIBOM 생성 → CycloneDX 변환 → 컴플라이언스 검사 통합 흐름"""

    def test_full_pipeline(self, aibom_gen, tmp_ai_project):
        # 1. 분석
        report = aibom_gen.analyze(str(tmp_ai_project), project="integration-test")
        assert report.project == "integration-test"

        # 2. CycloneDX 변환
        bom = aibom_gen.to_cyclonedx(report)
        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.6"

        # 3. 컴플라이언스 결과 존재
        comp = report.compliance
        assert "compliant"   in comp
        assert "issue_count" in comp

        # 4. 위험 요약 일관성
        rs = report.risk_summary
        assert rs["total_components"] == len(report.components)

    def test_bom_vulnerability_count(self, aibom_gen, tmp_ai_project):
        report = aibom_gen.analyze(str(tmp_ai_project))
        bom    = aibom_gen.to_cyclonedx(report)
        assert len(bom.get("vulnerabilities", [])) == len(report.shadow_findings)

    def test_dict_output_serializable(self, aibom_gen, tmp_ai_project):
        import json
        report = aibom_gen.analyze(str(tmp_ai_project))
        d      = aibom_gen.to_dict(report)
        # JSON 직렬화 가능해야 함
        try:
            json.dumps(d, ensure_ascii=False)
        except (TypeError, ValueError) as e:
            pytest.fail(f"JSON 직렬화 실패: {e}")


# ── 공통 fixture 유효성 ────────────────────────────────────────────────────────

class TestConftextFixtures:
    """conftest fixture 자체가 올바른 구조를 생성하는지 검증"""

    def test_tmp_py_project_structure(self, tmp_py_project):
        assert (tmp_py_project / "src" / "app.py").exists()
        assert (tmp_py_project / "src" / "utils.py").exists()
        assert (tmp_py_project / "requirements.txt").exists()
        code = (tmp_py_project / "src" / "app.py").read_text()
        assert "subprocess" in code
        assert "pickle"     in code
        assert "SECRET"     in code

    def test_tmp_ai_project_structure(self, tmp_ai_project):
        assert (tmp_ai_project / "requirements.txt").exists()
        assert (tmp_ai_project / "app.py").exists()
        req = (tmp_ai_project / "requirements.txt").read_text()
        assert "openai"    in req
        assert "langchain" in req

    def test_tmp_iac_project_structure(self, tmp_iac_project):
        assert (tmp_iac_project / "Dockerfile").exists()
        assert (tmp_iac_project / "deploy.yaml").exists()
        assert (tmp_iac_project / "main.tf").exists()

    def test_tmp_unreliable_project_structure(self, tmp_unreliable_project):
        assert (tmp_unreliable_project / "service.py").exists()
        code = (tmp_unreliable_project / "service.py").read_text()
        assert "requests.get" in code
        assert "except Exception" in code
        assert "time.sleep"   in code

    def test_scan_python_fixture_works(self, scan_python):
        findings = scan_python(
            "import subprocess\nsubprocess.call(cmd, shell=True)\n"
        )
        assert isinstance(findings, list)
        assert len(findings) >= 1

    def test_scan_python_clean_code(self, scan_python):
        findings = scan_python("def add(a, b):\n    return a + b\n")
        critical = [f for f in findings if f["severity"] == "CRITICAL"]
        assert not critical

    def test_iac_scanner_fixture_instance(self, iac_scanner):
        from iac_rules.iac_scanner import IaCScanner
        assert isinstance(iac_scanner, IaCScanner)
        rc = iac_scanner.rule_count()
        total = sum(rc.values()) if isinstance(rc, dict) else rc
        assert total >= 30, f'IaC 룰 수 부족: {total}'

    def test_reliability_engine_fixture_instance(self, reliability_engine):
        from reliability.reliability_engine import ReliabilityEngine
        assert isinstance(reliability_engine, ReliabilityEngine)
        assert reliability_engine.rule_count() >= 20

    def test_aibom_gen_fixture_instance(self, aibom_gen):
        from aibom.aibom_generator import AIBOMGenerator
        assert isinstance(aibom_gen, AIBOMGenerator)


# ── 엔드-투-엔드 시나리오 ─────────────────────────────────────────────────────

class TestEndToEndScenarios:
    """실제 사용 시나리오 재현"""

    def test_scenario_ci_pre_merge_check(
        self, scan_python, iac_scanner, tmp_iac_project
    ):
        """
        PR merge 전 사전 점검 시나리오:
        1. Python SAST 스캔
        2. IaC 스캔
        3. 결과 통합 요약
        """
        # 1. Python 코드 스캔
        py_findings = scan_python(
            "import subprocess\nsubprocess.call(user_cmd, shell=True)\n"
        )
        # 2. IaC 스캔
        iac_findings = iac_scanner.scan_path(str(tmp_iac_project))

        # 3. 통합 요약
        all_critical = (
            [f for f in py_findings  if f.get("severity") == "CRITICAL"] +
            [f for f in iac_findings if f.severity == "CRITICAL"]
        )
        total = len(py_findings) + len(iac_findings)
        assert total >= 3, f"통합 이슈 탐지 부족: {total}"
        # CRITICAL이 하나라도 있으면 merge 차단
        assert len(all_critical) >= 1, "예상한 CRITICAL 탐지 없음"

    def test_scenario_ai_governance_check(self, aibom_gen, tmp_ai_project):
        """
        AI 거버넌스 점검 시나리오:
        1. AIBOM 생성
        2. 미승인 라이브러리 확인
        3. Shadow AI 탐지
        4. 컴플라이언스 결과 반환
        """
        report = aibom_gen.analyze(str(tmp_ai_project), project="governance-check")

        unapproved = [c for c in report.components if c.approved is False]
        shadow     = report.shadow_findings
        compliant  = report.compliance["compliant"]

        # langchain, crewai 등이 unapproved 목록에 있어야 함
        assert len(unapproved) >= 1, "미승인 라이브러리 탐지 실패"
        # Shadow AI 탐지
        assert len(shadow) >= 1, "Shadow AI 탐지 실패"
        # 미승인 + egress 라이브러리 존재 → 컴플라이언스 실패
        has_egress_unapproved = any(
            c.data_egress and c.approved is False
            for c in report.components
        )
        if has_egress_unapproved:
            assert not compliant, "외부 전송 미승인 라이브러리 있는데 compliant=True"

    def test_scenario_reliability_gate(
        self, reliability_engine, tmp_unreliable_project
    ):
        """
        배포 전 신뢰성 게이트 시나리오:
        D등급 이하 → 배포 차단 (종료 코드 1)
        """
        findings = reliability_engine.scan_path(str(tmp_unreliable_project))
        report   = reliability_engine.dora_report(findings)
        grade    = report["reliability_grade"]

        # 신뢰성 게이트: C 이하면 배포 경고
        gate_grades = ("C", "D", "F")
        assert grade in gate_grades, \
            f"불량 코드임에도 등급이 너무 높음: {grade}"
