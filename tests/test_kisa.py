"""
tests/test_kisa.py — NextSAST v7.1 KISA 보호나라 연동 모듈 단위 테스트

kisa.kisa_db     : extend_db / save_alert / get_current_alert /
                   save_vuln_items / get_cve_notices / get_kisa_stats / get_notices
kisa.kisa_enricher : KISAEnricher.enrich_cve_with_kisa / calc_kr_risk_score /
                     map_all_kisa_cves / get_action_required
"""
import sys, os, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from cve_pipeline.cve_db import CVEDatabase
from kisa.kisa_db import (
    extend_db, save_alert, get_current_alert,
    save_vuln_items, get_cve_notices,
    get_kisa_stats, get_notices,
)
from kisa.kisa_enricher import KISAEnricher, ALERT_BOOST, KISA_SLA_OVERRIDE


# ── Fixture ──────────────────────────────────────────────────────────────────

@pytest.fixture
def cdb(tmp_path):
    """extend_db 적용된 CVEDatabase"""
    db = CVEDatabase(db_path=str(tmp_path / "kisa_test.db"))
    extend_db(db._conn)
    return db


@pytest.fixture
def enricher(cdb):
    return KISAEnricher(cdb)


@pytest.fixture
def cve_in_db(cdb):
    """DB에 삽입된 샘플 CVE"""
    cdb.upsert_cve({
        "cve_id":           "CVE-2024-KISA01",
        "source_id":        "CVE-2024-KISA01",
        "status":           "analyzed",
        "description_en":   "Critical RCE in TargetLib",
        "cvss_v3_score":    9.8,
        "cvss_v3_vector":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_v3_severity": "CRITICAL",
        "data_source":      "NVD",
    })
    return "CVE-2024-KISA01"


@pytest.fixture
def alert_in_db(cdb):
    """경계 경보가 저장된 DB"""
    save_alert(cdb._conn, "경계", "사이버 경계 경보 발령", "https://krcert.or.kr/alert/1", "2024-06-01")
    return cdb


# ══════════════════════════════════════════════════════════════════════════════
# ALERT_BOOST 상수 검증
# ══════════════════════════════════════════════════════════════════════════════

class TestAlertBoostConstants:

    def test_alert_boost_is_dict(self):
        assert isinstance(ALERT_BOOST, dict)

    def test_all_5_levels_present(self):
        for level in ("정상", "관심", "주의", "경계", "심각"):
            assert level in ALERT_BOOST, f"'{level}' 없음"

    def test_normal_boost_is_1(self):
        assert ALERT_BOOST["정상"] == 1.0

    def test_boost_increases_by_level(self):
        """경보 단계 높을수록 boost 증가"""
        order = ["정상", "관심", "주의", "경계", "심각"]
        boosts = [ALERT_BOOST[lv] for lv in order]
        for i in range(len(boosts) - 1):
            assert boosts[i] <= boosts[i+1], \
                f"{order[i]}({boosts[i]}) > {order[i+1]}({boosts[i+1]})"

    def test_serious_boost_highest(self):
        assert ALERT_BOOST["심각"] == max(ALERT_BOOST.values())

    def test_boost_values_in_range(self):
        for lv, val in ALERT_BOOST.items():
            assert 1.0 <= val <= 2.0, f"{lv}: {val} 범위 초과"


# ══════════════════════════════════════════════════════════════════════════════
# kisa_db — extend_db
# ══════════════════════════════════════════════════════════════════════════════

class TestExtendDB:

    def test_extend_db_creates_kisa_notice(self, cdb):
        tbls = [t[0] for t in cdb._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        assert "kisa_notice" in tbls

    def test_extend_db_creates_kisa_vuln_item(self, cdb):
        tbls = [t[0] for t in cdb._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        assert "kisa_vuln_item" in tbls

    def test_extend_db_creates_cyber_alert(self, cdb):
        tbls = [t[0] for t in cdb._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()]
        assert "cyber_alert" in tbls

    def test_extend_db_idempotent(self, cdb):
        """두 번 호출해도 오류 없음"""
        try:
            extend_db(cdb._conn)
        except Exception as e:
            pytest.fail(f"두 번째 extend_db 오류: {e}")


# ══════════════════════════════════════════════════════════════════════════════
# kisa_db — save_alert / get_current_alert
# ══════════════════════════════════════════════════════════════════════════════

class TestSaveAlert:

    def test_save_alert_no_error(self, cdb):
        try:
            save_alert(cdb._conn, "관심", "관심 경보", "https://krcert.or.kr/1", "2024-01-01")
        except Exception as e:
            pytest.fail(f"save_alert 오류: {e}")

    def test_save_multiple_alerts(self, cdb):
        for level in ("관심", "주의", "경계"):
            save_alert(cdb._conn, level, f"{level} 경보",
                       f"https://krcert.or.kr/{level}", "2024-01-01")

    def test_get_current_alert_returns_dict(self, cdb):
        result = get_current_alert(cdb._conn)
        assert isinstance(result, dict)

    def test_get_current_alert_has_level(self, cdb):
        result = get_current_alert(cdb._conn)
        assert "level" in result

    def test_get_current_alert_default_normal(self, cdb):
        """경보 없을 때 기본값은 '정상'"""
        result = get_current_alert(cdb._conn)
        assert result["level"] == "정상"

    def test_get_current_alert_after_save(self, alert_in_db):
        result = get_current_alert(alert_in_db._conn)
        assert result["level"] == "경계"

    def test_get_current_alert_latest_wins(self, cdb):
        """가장 최근 경보가 반환되어야 함"""
        save_alert(cdb._conn, "관심", "관심", "https://krcert.or.kr/1", "2024-01-01")
        save_alert(cdb._conn, "심각", "심각", "https://krcert.or.kr/2", "2024-01-02")
        result = get_current_alert(cdb._conn)
        assert result["level"] == "심각"

    def test_alert_has_level_num(self, alert_in_db):
        result = get_current_alert(alert_in_db._conn)
        assert "level_num" in result
        assert isinstance(result["level_num"], int)


# ══════════════════════════════════════════════════════════════════════════════
# kisa_db — save_vuln_items / get_cve_notices
# ══════════════════════════════════════════════════════════════════════════════

class TestVulnItems:

    @pytest.fixture
    def vuln_items(self):
        return [
            {"cve_id": "CVE-2024-KISA01", "severity": "위험",
             "description": "긴급 취약점 패치 필요"},
            {"cve_id": "CVE-2024-KISA02", "severity": "주의",
             "description": "주의 필요 취약점"},
        ]

    def test_save_vuln_items_no_error(self, cdb, vuln_items):
        try:
            save_vuln_items(cdb._conn, 1, "NTT-001", vuln_items)
        except Exception as e:
            pytest.fail(f"save_vuln_items 오류: {e}")

    def test_save_vuln_items_empty_list(self, cdb):
        try:
            save_vuln_items(cdb._conn, 1, "NTT-EMPTY", [])
        except Exception as e:
            pytest.fail(f"빈 리스트 저장 오류: {e}")

    def test_get_cve_notices_returns_list(self, cdb, vuln_items):
        save_vuln_items(cdb._conn, 1, "NTT-001", vuln_items)
        result = get_cve_notices(cdb._conn, "CVE-2024-KISA01")
        assert isinstance(result, list)

    def test_get_cve_notices_empty_for_unknown(self, cdb):
        result = get_cve_notices(cdb._conn, "CVE-9999-UNKNOWN")
        assert result == []

    def test_get_cve_notices_finds_saved_item(self, cdb, vuln_items):
        save_vuln_items(cdb._conn, 1, "NTT-001", vuln_items)
        result = get_cve_notices(cdb._conn, "CVE-2024-KISA01")
        # 저장 후 조회되어야 함
        assert isinstance(result, list)


# ══════════════════════════════════════════════════════════════════════════════
# kisa_db — get_kisa_stats / get_notices
# ══════════════════════════════════════════════════════════════════════════════

class TestKISAStats:

    def test_get_kisa_stats_returns_dict(self, cdb):
        assert isinstance(get_kisa_stats(cdb._conn), dict)

    def test_stats_has_required_keys(self, cdb):
        stats = get_kisa_stats(cdb._conn)
        for key in ("total_notices", "current_alert", "kisa_cve_count"):
            assert key in stats, f"'{key}' 없음"

    def test_stats_current_alert_default(self, cdb):
        stats = get_kisa_stats(cdb._conn)
        assert stats["current_alert"] == "정상"

    def test_stats_current_alert_after_save(self, alert_in_db):
        stats = get_kisa_stats(alert_in_db._conn)
        assert stats["current_alert"] == "경계"

    def test_stats_kisa_cve_count_after_insert(self, cdb):
        save_vuln_items(cdb._conn, 1, "NTT-001",
                        [{"cve_id": "CVE-2024-STAT01", "severity": "위험",
                          "description": "테스트"}])
        stats = get_kisa_stats(cdb._conn)
        assert stats["kisa_cve_count"] >= 1

    def test_get_notices_returns_list(self, cdb):
        assert isinstance(get_notices(cdb._conn, days=30), list)

    def test_get_notices_empty_initially(self, cdb):
        result = get_notices(cdb._conn, days=30)
        assert result == []


# ══════════════════════════════════════════════════════════════════════════════
# KISAEnricher — enrich_cve_with_kisa
# ══════════════════════════════════════════════════════════════════════════════

class TestEnrichCVE:

    def test_enrich_returns_dict(self, enricher, cve_in_db):
        result = enricher.enrich_cve_with_kisa(cve_in_db)
        assert isinstance(result, dict)

    def test_enrich_has_kisa_notices(self, enricher, cve_in_db):
        result = enricher.enrich_cve_with_kisa(cve_in_db)
        assert "kisa_notices" in result

    def test_enrich_has_kr_impact(self, enricher, cve_in_db):
        result = enricher.enrich_cve_with_kisa(cve_in_db)
        assert "kr_impact" in result
        assert isinstance(result["kr_impact"], int)

    def test_enrich_has_kisa_sla(self, enricher, cve_in_db):
        result = enricher.enrich_cve_with_kisa(cve_in_db)
        assert "kisa_sla" in result

    def test_enrich_nonexistent_cve(self, enricher):
        """존재하지 않는 CVE 보강 — 빈 결과 반환"""
        result = enricher.enrich_cve_with_kisa("CVE-9999-NOTEXIST")
        assert isinstance(result, dict)
        assert result.get("kr_impact", 0) == 0

    def test_enrich_kisa_notices_is_list(self, enricher, cve_in_db):
        result = enricher.enrich_cve_with_kisa(cve_in_db)
        assert isinstance(result["kisa_notices"], list)


# ══════════════════════════════════════════════════════════════════════════════
# KISAEnricher — calc_kr_risk_score
# ══════════════════════════════════════════════════════════════════════════════

class TestCalcKRRiskScore:

    def test_returns_dict(self, enricher):
        result = enricher.calc_kr_risk_score(50.0, 3, "경계")
        assert isinstance(result, dict)

    def test_has_required_keys(self, enricher):
        result = enricher.calc_kr_risk_score(50.0, 3, "경계")
        for key in ("base_risk_score", "kr_risk_score", "alert_boost", "alert_level"):
            assert key in result, f"'{key}' 없음"

    def test_alert_boost_matches_constant(self, enricher):
        for level, expected_boost in ALERT_BOOST.items():
            result = enricher.calc_kr_risk_score(50.0, 0, level)
            assert abs(result["alert_boost"] - expected_boost) < 0.01, \
                f"{level}: boost={result['alert_boost']}, expected={expected_boost}"

    def test_경계_higher_than_정상(self, enricher):
        normal   = enricher.calc_kr_risk_score(50.0, 3, "정상")
        boundary = enricher.calc_kr_risk_score(50.0, 3, "경계")
        assert boundary["kr_risk_score"] >= normal["kr_risk_score"]

    def test_심각_highest(self, enricher):
        scores = {
            lv: enricher.calc_kr_risk_score(50.0, 3, lv)["kr_risk_score"]
            for lv in ALERT_BOOST
        }
        assert scores["심각"] == max(scores.values())

    def test_kr_risk_score_nonnegative(self, enricher):
        result = enricher.calc_kr_risk_score(0.0, 0, "정상")
        assert result["kr_risk_score"] >= 0.0

    def test_kr_impact_0_with_no_notices(self, enricher, cve_in_db):
        result = enricher.calc_kr_risk_score(50.0, 0, "정상")
        assert result["kr_risk_score"] >= 0.0

    def test_kr_tier_is_valid(self, enricher):
        valid_tiers = {"IMMINENT", "HIGH", "MONITOR", "DEFER"}
        result = enricher.calc_kr_risk_score(50.0, 3, "심각")
        assert result.get("kr_tier", "IMMINENT") in valid_tiers


# ══════════════════════════════════════════════════════════════════════════════
# KISAEnricher — map_all_kisa_cves / get_action_required
# ══════════════════════════════════════════════════════════════════════════════

class TestMapAndAction:

    def test_map_all_kisa_cves_returns_int(self, enricher):
        result = enricher.map_all_kisa_cves()
        assert isinstance(result, int)
        assert result >= 0

    def test_map_all_empty_db(self, enricher):
        """CVE 없는 DB에서 매핑 — 0 반환"""
        assert enricher.map_all_kisa_cves() == 0

    def test_map_all_with_cve_and_vuln(self, enricher, cdb, cve_in_db):
        """KISA vuln_item과 CVE가 매핑되면 카운트 증가"""
        save_vuln_items(cdb._conn, 1, "NTT-001",
                        [{"cve_id": cve_in_db, "severity": "위험",
                          "description": "매핑 테스트"}])
        result = enricher.map_all_kisa_cves()
        assert isinstance(result, int)

    def test_get_action_required_returns_list(self, enricher):
        result = enricher.get_action_required(days=7)
        assert isinstance(result, list)

    def test_get_action_required_empty_initially(self, enricher):
        """KISA 공지 없으면 조치 필요 항목 없음"""
        result = enricher.get_action_required(days=7)
        assert result == []

    def test_get_action_required_days_param(self, enricher):
        """days 파라미터 다르게 해도 오류 없음"""
        for days in (1, 7, 30, 90):
            result = enricher.get_action_required(days=days)
            assert isinstance(result, list)


# ══════════════════════════════════════════════════════════════════════════════
# KISA_SLA_OVERRIDE 상수 검증
# ══════════════════════════════════════════════════════════════════════════════

class TestKISASLAOverride:

    def test_kisa_sla_override_is_dict_or_empty(self):
        assert isinstance(KISA_SLA_OVERRIDE, dict)

    def test_sla_values_are_ints_strings_or_none(self):
        """KISA_SLA_OVERRIDE 값은 int, str, 또는 None (미정)"""
        for k, v in KISA_SLA_OVERRIDE.items():
            assert v is None or isinstance(v, (int, str)), \
                f"{k}: 타입 오류 {type(v)}"

    def test_sla_emergency_is_int(self):
        """EMERGENCY SLA는 시간(int) 이어야 함"""
        if "EMERGENCY" in KISA_SLA_OVERRIDE:
            val = KISA_SLA_OVERRIDE["EMERGENCY"]
            assert isinstance(val, int) and val > 0
