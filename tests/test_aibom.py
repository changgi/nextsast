"""
tests/test_aibom.py — AI BOM 생성기 단위 테스트
pytest 기반, 외부 의존성 없음
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
import tempfile
from pathlib import Path
from aibom.aibom_generator import (
    AIBOMGenerator, AIComponent, ShadowAIFinding,
    AI_LIBRARY_CATALOG, SHADOW_AI_PATTERNS,
)


@pytest.fixture
def gen():
    return AIBOMGenerator(approved_list=["openai", "torch", "scikit-learn"])


@pytest.fixture
def gen_no_approved():
    return AIBOMGenerator()


@pytest.fixture
def tmp_project(tmp_path):
    """임시 프로젝트 디렉토리"""
    req = tmp_path / "requirements.txt"
    req.write_text(
        "openai==1.14.0\n"
        "langchain==0.1.0\n"
        "torch==2.2.0\n"
        "chromadb==0.4.22\n"
        "crewai==0.1.0\n"
    )
    app = tmp_path / "app.py"
    app.write_text(
        "from langchain.chat_models import ChatOpenAI\n"
        "import autogen\n"
        "client = openai.OpenAI()\n"
    )
    return tmp_path


# ── 카탈로그 검증 ─────────────────────────────────────────────────────────────

class TestCatalog:
    def test_catalog_not_empty(self):
        assert len(AI_LIBRARY_CATALOG) >= 20

    def test_required_libraries_present(self):
        required = ["openai", "anthropic", "langchain", "torch",
                    "transformers", "chromadb", "langchain-core"]
        for lib in required:
            assert lib in AI_LIBRARY_CATALOG, f"{lib} 카탈로그 없음"

    def test_all_entries_have_required_fields(self):
        for name, info in AI_LIBRARY_CATALOG.items():
            assert info.name,         f"{name}: name 없음"
            assert info.category,     f"{name}: category 없음"
            assert info.provider,     f"{name}: provider 없음"
            assert info.risk_level in ("HIGH", "MEDIUM", "LOW"), \
                f"{name}: risk_level 비정상"
            assert info.license_type, f"{name}: license_type 없음"

    def test_shadow_patterns_compilable(self):
        for rx, name in SHADOW_AI_PATTERNS:
            assert rx.pattern, f"{name}: 패턴 없음"


# ── 분석 기능 ─────────────────────────────────────────────────────────────────

class TestAnalyze:
    def test_analyze_returns_report(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project), project="test")
        assert report.project == "test"
        assert report.scan_id
        assert report.timestamp
        assert isinstance(report.components, list)
        assert isinstance(report.shadow_findings, list)

    def test_detects_requirements_packages(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        names  = {c.name.lower() for c in report.components}
        assert "openai"    in names
        assert "langchain" in names
        assert "torch"     in names

    def test_approved_flag_set_correctly(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        by_name = {c.name: c for c in report.components}
        if "openai" in by_name:
            assert by_name["openai"].approved is True
        if "langchain" in by_name:
            assert by_name["langchain"].approved is False

    def test_approved_none_when_no_list(self, gen_no_approved, tmp_project):
        report = gen_no_approved.analyze(str(tmp_project))
        for c in report.components:
            assert c.approved is None

    def test_shadow_ai_detected(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        assert len(report.shadow_findings) >= 1

    def test_analyze_single_file(self, gen, tmp_project):
        app_file = str(tmp_project / "app.py")
        report   = gen.analyze(app_file)
        assert isinstance(report.components, list)

    def test_no_duplicates(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        names  = [c.name.lower() for c in report.components]
        assert len(names) == len(set(names)), "중복 컴포넌트 존재"


# ── 위험 요약 ─────────────────────────────────────────────────────────────────

class TestRiskSummary:
    def test_risk_summary_structure(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        rs     = report.risk_summary
        assert "total_components"  in rs
        assert "by_risk_level"     in rs
        assert "data_egress_count" in rs
        assert "shadow_ai_count"   in rs
        assert "unapproved_count"  in rs
        assert "overall_risk"      in rs
        assert rs["overall_risk"]  in ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    def test_egress_libraries_tracked(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        egress = report.risk_summary["egress_libraries"]
        # openai, langchain 등은 data_egress=True
        assert len(egress) >= 1

    def test_unapproved_count_matches(self, gen, tmp_project):
        report     = gen.analyze(str(tmp_project))
        rs         = report.risk_summary
        unapproved = [c for c in report.components if c.approved is False]
        assert rs["unapproved_count"] == len(unapproved)

    def test_empty_project_low_risk(self, gen, tmp_path):
        # 빈 프로젝트
        (tmp_path / "README.md").write_text("# Empty project\n")
        report = gen.analyze(str(tmp_path))
        assert report.risk_summary["total_components"] == 0
        assert report.risk_summary["overall_risk"] == "LOW"


# ── 컴플라이언스 ──────────────────────────────────────────────────────────────

class TestCompliance:
    def test_compliance_structure(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        comp   = report.compliance
        assert "compliant"          in comp
        assert "issues"             in comp
        assert "issue_count"        in comp
        assert "guidelines_checked" in comp
        assert isinstance(comp["compliant"], bool)

    def test_high_risk_egress_creates_issue(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        comp   = report.compliance
        # openai, langchain 등 data_egress HIGH 라이브러리 존재
        if any(c.data_egress and c.risk_level == "HIGH"
               for c in report.components):
            assert not comp["compliant"]
            assert comp["issue_count"] >= 1

    def test_guidelines_checked_includes_kisa(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        texts  = " ".join(report.compliance["guidelines_checked"])
        assert "KISA" in texts

    def test_owasp_llm_in_guidelines(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        texts  = " ".join(report.compliance["guidelines_checked"])
        assert "OWASP" in texts


# ── CycloneDX BOM ─────────────────────────────────────────────────────────────

class TestCycloneDX:
    def test_bom_format(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        bom    = gen.to_cyclonedx(report)
        assert bom["bomFormat"]   == "CycloneDX"
        assert bom["specVersion"] == "1.6"
        assert "serialNumber"     in bom
        assert "metadata"         in bom
        assert "components"       in bom

    def test_bom_components_match(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        bom    = gen.to_cyclonedx(report)
        assert len(bom["components"]) == len(report.components)

    def test_bom_component_fields(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        bom    = gen.to_cyclonedx(report)
        if bom["components"]:
            comp = bom["components"][0]
            assert "name"       in comp
            assert "purl"       in comp
            assert "properties" in comp

    def test_shadow_vulnerabilities_in_bom(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        bom    = gen.to_cyclonedx(report)
        if report.shadow_findings:
            assert len(bom["vulnerabilities"]) == len(report.shadow_findings)

    def test_bom_metadata_has_tool(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        bom    = gen.to_cyclonedx(report)
        tools  = bom["metadata"].get("tools", [])
        assert any("NextSAST" in t.get("vendor", "") for t in tools)

    def test_to_dict_structure(self, gen, tmp_project):
        report = gen.analyze(str(tmp_project))
        d      = gen.to_dict(report)
        assert "scan_id"      in d
        assert "components"   in d
        assert "shadow_ai"    in d
        assert "risk_summary" in d
        assert "compliance"   in d


# ── Shadow AI 탐지 ────────────────────────────────────────────────────────────

class TestShadowAI:
    def test_langchain_import_detected(self, gen):
        code = "from langchain.chat_models import ChatOpenAI\n"
        findings = gen._detect_shadow_ai(code, "app.py")
        names = [f.pattern_name for f in findings]
        assert "LangChain 사용" in names

    def test_autogen_import_detected(self, gen):
        code = "import autogen\nagent = autogen.Agent()\n"
        findings = gen._detect_shadow_ai(code, "bot.py")
        names = [f.pattern_name for f in findings]
        assert "AutoGen 사용" in names

    def test_openai_client_detected(self, gen):
        code = "client = openai.OpenAI()\n"
        findings = gen._detect_shadow_ai(code, "api.py")
        names = [f.pattern_name for f in findings]
        assert "AI 클라이언트 초기화" in names

    def test_clean_code_no_shadow(self, gen):
        code = "import os\nimport json\ndef load_config():\n    return json.load(open('cfg.json'))\n"
        findings = gen._detect_shadow_ai(code, "utils.py")
        assert len(findings) == 0

    def test_finding_has_line_number(self, gen):
        code = "# header\n# line2\nfrom langchain import LLMChain\n"
        findings = gen._detect_shadow_ai(code, "app.py")
        if findings:
            assert findings[0].line_no == 3

    def test_shadow_finding_severity(self, gen):
        code = "from langchain import LLMChain\n"
        findings = gen._detect_shadow_ai(code, "app.py")
        for f in findings:
            assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")


# ── 파서 ──────────────────────────────────────────────────────────────────────

class TestParsers:
    def test_parse_requirements_finds_ai_libs(self, gen):
        req = "openai==1.14.0\nnumpy==1.26.0\ntorch==2.2.0\n"
        comps = gen._parse_requirements(req, "requirements.txt")
        names = {c.name.lower() for c in comps}
        assert "openai" in names
        assert "torch"  in names
        # numpy는 AI 카탈로그에 없으므로 미포함
        assert "numpy" not in names

    def test_parse_imports_finds_ai_libs(self, gen):
        code = "import torch\nfrom transformers import AutoModel\n"
        comps = gen._detect_from_imports(code, "model.py")
        names = {c.name.lower() for c in comps}
        assert "torch"        in names
        assert "transformers" in names

    def test_lookup_hyphen_underscore(self, gen):
        # langchain_core vs langchain-core
        info1 = gen._lookup("langchain-core")
        info2 = gen._lookup("langchain_core")
        assert info1 is not None
        assert info2 is not None

    def test_lookup_unknown_returns_none(self, gen):
        assert gen._lookup("completely-unknown-pkg-xyz") is None
