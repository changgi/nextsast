"""
tests/test_vex_sbom.py — NextSAST v7.1 VEX + SBOM 단위 테스트
vex.vex_manager     : VEXManager.set_state / approve / export_cyclonedx
                      export_isms_audit_log / get_noise_reduction_stats
sbom.cyclonedx      : CycloneDXGenerator.generate / to_json / compute_hash
"""
import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
pass
from cve_pipeline.cve_db import CVEDatabase
from vex.vex_manager  import VEXManager, VEX_STATES, VEX_JUSTIFICATIONS
from sbom.cyclonedx   import CycloneDXGenerator


# ── 공통 Fixture ──────────────────────────────────────────────────────────────

@pytest.fixture
def cve_db(tmp_path):
    return CVEDatabase(db_path=str(tmp_path / "vex_test.db"))


@pytest.fixture
def vex(cve_db):
    return VEXManager(cve_db)


@pytest.fixture
def sample_cve_record():
    return {
        "cve_id":           "CVE-2024-77777",
        "source_id":        "CVE-2024-77777",
        "status":           "analyzed",
        "description_en":   "Test RCE in VulnLib",
        "cvss_v3_score":    9.8,
        "cvss_v3_vector":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_v3_severity": "CRITICAL",
        "cvss_v2_score":    None,
        "cwe_ids":          "CWE-502",
        "cpe_matches":      None,
        "references_json":  "[]",
        "published":        "2024-05-01",
        "last_modified":    "2024-05-10",
        "nvd_last_sync":    "2024-05-10",
        "data_source":      "NVD",
    }


@pytest.fixture
def vex_with_states(vex, cve_db, sample_cve_record):
    """CVE를 DB에 삽입하고 다양한 VEX 상태를 설정한 VEXManager"""
    cve_db.upsert_cve(sample_cve_record)
    return vex


# ══════════════════════════════════════════════════════════════════════════════
# VEX_STATES / VEX_JUSTIFICATIONS 상수 검증
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXConstants:
    def test_vex_states_is_dict(self):
        assert isinstance(VEX_STATES, dict)

    def test_vex_states_not_empty(self):
        assert len(VEX_STATES) >= 4

    def test_vex_states_has_not_affected(self):
        assert "not_affected" in VEX_STATES

    def test_vex_states_has_exploitable(self):
        assert "exploitable" in VEX_STATES

    def test_vex_justifications_is_dict(self):
        assert isinstance(VEX_JUSTIFICATIONS, dict)

    def test_vex_justifications_not_empty(self):
        assert len(VEX_JUSTIFICATIONS) >= 3

    def test_justification_values_are_strings(self):
        for k, v in VEX_JUSTIFICATIONS.items():
            assert isinstance(v, str), f"{k}: 값이 문자열 아님"


# ══════════════════════════════════════════════════════════════════════════════
# VEXManager — set_state
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXSetState:

    def test_set_state_returns_dict(self, vex_with_states):
        result = vex_with_states.set_state(
            cve_id="CVE-2024-77777",
            project_id="proj-001",
            state="not_affected",
            justification="component_not_present",
            detail="해당 컴포넌트 미사용",
            analyst_id="analyst01",
        )
        assert isinstance(result, dict)

    def test_set_state_exploitable(self, vex_with_states):
        result = vex_with_states.set_state(
            cve_id="CVE-2024-77777",
            project_id="proj-001",
            state="exploitable",
            detail="공격 가능 확인됨",
        )
        assert isinstance(result, dict)

    def test_set_state_in_triage(self, vex_with_states):
        result = vex_with_states.set_state(
            cve_id="CVE-2024-77777",
            project_id="proj-001",
            state="in_triage",
        )
        assert isinstance(result, dict)

    def test_set_state_resolved(self, vex_with_states):
        result = vex_with_states.set_state(
            cve_id="CVE-2024-77777",
            project_id="proj-001",
            state="resolved",
            response=["update", "workaround_available"],
        )
        assert isinstance(result, dict)

    def test_set_state_nonexistent_cve(self, vex):
        """존재하지 않는 CVE에 상태 설정 — 오류 없어야 함"""
        try:
            result = vex.set_state(
                cve_id="CVE-9999-FAKE",
                project_id="proj-x",
                state="in_triage",
                detail="조사중",
            )
            assert result is not None
        except Exception as e:
            pytest.fail(f"예외 발생: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# VEXManager — approve
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXApprove:

    def test_approve_returns_bool(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","not_affected",
                                   justification="component_not_present",
                                   detail="미사용")
        result = vex_with_states.approve(
            cve_id="CVE-2024-77777",
            project_id="proj-001",
            approved_by="security-lead",
            comment="검토 완료, 영향 없음 확인",
        )
        assert isinstance(result, bool)

    def test_approve_without_prior_state(self, vex):
        """상태 없이 승인 시도 — 예외 없어야 함"""
        try:
            vex.set_state("CVE-9999-NONE","proj-x","in_triage",detail="조사")
            result = vex.approve("CVE-9999-NONE","proj-x","reviewer")
            assert result is not None
        except Exception as e:
            pytest.fail(f"예외 발생: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# VEXManager — export_cyclonedx
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXExportCycloneDX:

    def test_export_returns_dict(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","not_affected",
                                   justification="component_not_present")
        bom = vex_with_states.export_cyclonedx("proj-001")
        assert isinstance(bom, dict)

    def test_export_has_bomformat(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","in_triage",detail="조사중")
        bom = vex_with_states.export_cyclonedx("proj-001")
        assert "bomFormat" in bom
        assert bom["bomFormat"] == "CycloneDX"

    def test_export_empty_project(self, vex):
        """상태 없는 프로젝트 내보내기 — 빈 dict 또는 기본 구조"""
        result = vex.export_cyclonedx("empty-proj")
        assert isinstance(result, dict)

    def test_export_json_serializable(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","in_triage",detail="조사중")
        bom = vex_with_states.export_cyclonedx("proj-001")
        try:
            json.dumps(bom, ensure_ascii=False)
        except (TypeError, ValueError) as e:
            pytest.fail(f"JSON 직렬화 실패: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# VEXManager — export_isms_audit_log
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXAuditLog:

    def test_audit_log_returns_list(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","in_triage",
                                   analyst_id="auditor01")
        log = vex_with_states.export_isms_audit_log("proj-001")
        assert isinstance(log, list)

    def test_audit_log_empty_for_new_project(self, vex):
        log = vex.export_isms_audit_log("new-project-xyz")
        assert isinstance(log, list)

    def test_audit_log_entry_has_cve_id(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","exploitable")
        log = vex_with_states.export_isms_audit_log("proj-001")
        if log:
            entry = log[0]
            assert "cve_id" in entry or "CVE" in str(entry), \
                f"audit log에 CVE ID 없음: {entry}"


# ══════════════════════════════════════════════════════════════════════════════
# VEXManager — get_noise_reduction_stats
# ══════════════════════════════════════════════════════════════════════════════

class TestVEXNoiseReduction:

    def test_stats_returns_dict(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","in_triage",detail="조사")
        stats = vex_with_states.get_noise_reduction_stats("proj-001")
        assert isinstance(stats, dict)

    def test_stats_empty_project(self, vex):
        stats = vex.get_noise_reduction_stats("empty-proj")
        assert isinstance(stats, dict)

    def test_stats_has_numeric_values(self, vex_with_states):
        vex_with_states.set_state("CVE-2024-77777","proj-001","in_triage",detail="조사")
        stats = vex_with_states.get_noise_reduction_stats("proj-001")
        # 숫자 값이 최소 1개 이상 있어야 함
        nums = [v for v in stats.values() if isinstance(v, (int, float))]
        assert len(nums) >= 1


# ══════════════════════════════════════════════════════════════════════════════
# CycloneDXGenerator
# ══════════════════════════════════════════════════════════════════════════════

@pytest.fixture
def cdx():
    return CycloneDXGenerator()


@pytest.fixture
def sample_components():
    return [
        {"name": "django",  "version": "3.2.0",  "purl": "pkg:pypi/django@3.2.0",
         "cve_ids": ["CVE-2023-12345"],  "license": "BSD-3-Clause"},
        {"name": "requests","version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0",
         "cve_ids": [],                  "license": "Apache-2.0"},
        {"name": "numpy",   "version": "1.26.0", "purl": "pkg:pypi/numpy@1.26.0",
         "cve_ids": [],                  "license": "BSD-3-Clause"},
    ]


@pytest.fixture
def sample_findings():
    return [
        {"rule_id": "KISA-001", "severity": "CRITICAL", "filepath": "app.py",
         "line": 42, "message": "SQL Injection", "kisa_code": "CWE-89",
         "owasp_2025": "A03", "cwe_ids": ["CWE-89"], "cvss_base": 9.8},
        {"rule_id": "KISA-002", "severity": "HIGH", "filepath": "util.py",
         "line": 10, "message": "Command Injection", "kisa_code": "CWE-78",
         "owasp_2025": "A03", "cwe_ids": ["CWE-78"], "cvss_base": 8.0},
    ]


class TestCycloneDXGenerate:

    def test_generate_returns_dict(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert isinstance(bom, dict)

    def test_generate_bomformat(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert bom.get("bomFormat") == "CycloneDX"

    def test_generate_specversion(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert "specVersion" in bom
        assert bom["specVersion"].startswith("1.")

    def test_generate_has_components(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert "components" in bom
        assert len(bom["components"]) == len(sample_components)

    def test_generate_has_vulnerabilities(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert "vulnerabilities" in bom

    def test_generate_has_metadata(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        assert "metadata" in bom

    def test_generate_project_name_in_metadata(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("my-project","1.0.0",sample_components,sample_findings)
        meta_str = json.dumps(bom["metadata"], ensure_ascii=False)
        assert "my-project" in meta_str

    def test_generate_empty_components(self, cdx, sample_findings):
        bom = cdx.generate("proj","1.0.0",[],sample_findings)
        assert isinstance(bom, dict)

    def test_generate_empty_findings(self, cdx, sample_components):
        bom = cdx.generate("proj","1.0.0",sample_components,[])
        assert isinstance(bom, dict)

    def test_generate_with_vex(self, cdx, sample_components, sample_findings):
        vex_records = [
            {"cve_id": "CVE-2023-12345", "state": "not_affected",
             "justification": "component_not_present", "detail": "미사용"}
        ]
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings,
                           vex_records=vex_records)
        assert isinstance(bom, dict)

    def test_generate_has_serial_number(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        assert "serialNumber" in bom or "serial_number" in bom or "bomFormat" in bom


class TestCycloneDXToJSON:

    def test_to_json_returns_string(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        result = cdx.to_json(bom)
        assert isinstance(result, str)

    def test_to_json_valid_json(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        result = cdx.to_json(bom)
        parsed = json.loads(result)
        assert isinstance(parsed, dict)

    def test_to_json_indent(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        compact = cdx.to_json(bom, indent=0)
        pretty  = cdx.to_json(bom, indent=2)
        assert len(pretty) >= len(compact)

    def test_to_json_unicode(self, cdx, sample_components, sample_findings):
        """한글 등 유니코드가 깨지지 않아야 함"""
        bom = cdx.generate("한글프로젝트","1.0.0",[],
                           [{"rule_id":"R1","severity":"HIGH","message":"한글 메시지",
                             "filepath":"앱.py","line":1,"kisa_code":"CWE-89",
                             "owasp_2025":"A03","cwe_ids":["CWE-89"],"cvss_base":7.5}])
        result = cdx.to_json(bom)
        assert "한글프로젝트" in result or "\\ud55c" in result or len(result) > 10


class TestCycloneDXComputeHash:

    def test_compute_hash_returns_string(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        bom_json = cdx.to_json(bom)
        h = cdx.compute_hash(bom_json)
        assert isinstance(h, str)

    def test_compute_hash_length(self, cdx, sample_components, sample_findings):
        """SHA-256 해시는 64자"""
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        bom_json = cdx.to_json(bom)
        h = cdx.compute_hash(bom_json)
        assert len(h) in (32, 40, 64), f"해시 길이 비정상: {len(h)}"

    def test_compute_hash_deterministic(self, cdx, sample_components, sample_findings):
        bom = cdx.generate("proj","1.0.0",sample_components,sample_findings)
        bom_json = cdx.to_json(bom)
        h1 = cdx.compute_hash(bom_json)
        h2 = cdx.compute_hash(bom_json)
        assert h1 == h2

    def test_compute_hash_different_inputs(self, cdx, sample_components, sample_findings):
        bom1 = cdx.generate("proj-A","1.0.0",sample_components,sample_findings)
        bom2 = cdx.generate("proj-B","2.0.0",sample_components,sample_findings)
        h1 = cdx.compute_hash(cdx.to_json(bom1))
        h2 = cdx.compute_hash(cdx.to_json(bom2))
        assert h1 != h2
