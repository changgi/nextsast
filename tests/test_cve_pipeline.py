"""
tests/test_cve_pipeline.py — CVE 파이프라인 단위 테스트
실제 DB 스키마(cve_pipeline.cve_db) 기준:
  - upsert_cve(cve_data): 컬럼명 = cve_id, source_id, cvss_v3_score,
      cvss_v3_severity, description_en, published, data_source 등
  - get_cve(cve_id) → dict | None
  - search_cve(severity, is_kev, epss_min, risk_tier, package, limit)
  - update_epss(cve_id, score, percentile)
  - begin_sync(source, sync_type) → int
  - finish_sync(sync_id, fetched, updated)
  - get_stats() → dict  (keys: total_cve, critical_count, ...)
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from cve_pipeline.cve_db import CVEDatabase


# ── Fixture ──────────────────────────────────────────────────────────────────

@pytest.fixture
def db(tmp_path):
    return CVEDatabase(db_path=str(tmp_path / "test_cve.db"))


@pytest.fixture
def sample_cve():
    return {
        "cve_id":           "CVE-2024-12345",
        "source_id":        "CVE-2024-12345",
        "status":           "analyzed",
        "description_en":   "Test SQL Injection in TestLib",
        "cvss_v3_score":    9.8,
        "cvss_v3_vector":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_v3_severity": "CRITICAL",
        "cvss_v2_score":    None,
        "cwe_ids":          "CWE-89",
        "cpe_matches":      None,
        "references_json":  "[]",
        "published":        "2024-01-15",
        "last_modified":    "2024-02-01",
        "nvd_last_sync":    "2024-02-01",
        "data_source":      "NVD",
    }


@pytest.fixture
def sample_medium_cve():
    return {
        "cve_id":           "CVE-2024-99999",
        "source_id":        "CVE-2024-99999",
        "status":           "analyzed",
        "description_en":   "Medium path traversal in ExampleLib",
        "cvss_v3_score":    5.3,
        "cvss_v3_vector":   "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "cvss_v3_severity": "MEDIUM",
        "cvss_v2_score":    None,
        "cwe_ids":          "CWE-22",
        "cpe_matches":      None,
        "references_json":  "[]",
        "published":        "2024-03-10",
        "last_modified":    "2024-03-10",
        "nvd_last_sync":    "2024-03-10",
        "data_source":      "NVD",
    }


# ── DB 초기화 ─────────────────────────────────────────────────────────────────

class TestDatabaseInit:
    def test_db_creates_successfully(self, tmp_path):
        db = CVEDatabase(db_path=str(tmp_path / "init_test.db"))
        assert db is not None

    def test_get_stats_returns_dict(self, db):
        stats = db.get_stats()
        assert isinstance(stats, dict)
        assert len(stats) >= 1

    def test_get_stats_has_total_cve_key(self, db):
        stats = db.get_stats()
        assert "total_cve" in stats

    def test_stats_total_zero_initially(self, db):
        stats = db.get_stats()
        assert stats["total_cve"] == 0


# ── upsert_cve ────────────────────────────────────────────────────────────────

class TestUpsertCVE:
    def test_upsert_returns_true(self, db, sample_cve):
        assert db.upsert_cve(sample_cve) is True

    def test_upsert_multiple_cves(self, db, sample_cve, sample_medium_cve):
        assert db.upsert_cve(sample_cve) is True
        assert db.upsert_cve(sample_medium_cve) is True

    def test_upsert_idempotent(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        assert db.upsert_cve(sample_cve) is True

    def test_upsert_updates_existing(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        updated = {**sample_cve, "description_en": "Updated description"}
        db.upsert_cve(updated)
        found = db.get_cve(sample_cve["cve_id"])
        if found:
            assert found.get("description_en") == "Updated description"

    def test_upsert_increments_total(self, db, sample_cve, sample_medium_cve):
        db.upsert_cve(sample_cve)
        db.upsert_cve(sample_medium_cve)
        stats = db.get_stats()
        assert stats["total_cve"] >= 2


# ── get_cve ───────────────────────────────────────────────────────────────────

class TestGetCVE:
    def test_get_existing_cve(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert found is not None
        assert found["cve_id"] == "CVE-2024-12345"

    def test_get_nonexistent_returns_none(self, db):
        assert db.get_cve("CVE-9999-99999") is None

    def test_get_preserves_severity(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert found["cvss_v3_severity"] == "CRITICAL"

    def test_get_preserves_cvss_score(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert abs(found["cvss_v3_score"] - 9.8) < 0.01

    def test_get_result_is_dict(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert isinstance(found, dict)

    def test_get_has_epss_field(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert "epss_score" in found

    def test_get_has_risk_tier_field(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert "risk_tier" in found


# ── search_cve ────────────────────────────────────────────────────────────────

class TestSearchCVE:
    def test_search_all_returns_list(self, db, sample_cve, sample_medium_cve):
        db.upsert_cve(sample_cve)
        db.upsert_cve(sample_medium_cve)
        results = db.search_cve()
        assert isinstance(results, list)
        assert len(results) >= 2

    def test_search_by_severity_critical(self, db, sample_cve, sample_medium_cve):
        db.upsert_cve(sample_cve)
        db.upsert_cve(sample_medium_cve)
        results = db.search_cve(severity="CRITICAL")
        assert len(results) >= 1
        assert all(r["cvss_v3_severity"] == "CRITICAL" for r in results)

    def test_search_by_severity_medium(self, db, sample_cve, sample_medium_cve):
        db.upsert_cve(sample_cve)
        db.upsert_cve(sample_medium_cve)
        results = db.search_cve(severity="MEDIUM")
        assert len(results) >= 1

    def test_search_limit(self, db, sample_cve):
        for i in range(10):
            db.upsert_cve({**sample_cve, "cve_id": f"CVE-2024-{i:05d}",
                           "source_id": f"CVE-2024-{i:05d}"})
        assert len(db.search_cve(limit=3)) <= 3

    def test_search_empty_db(self, db):
        results = db.search_cve()
        assert results == []

    def test_search_epss_min_filter(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        db.update_epss("CVE-2024-12345", 0.91, 0.97)
        results = db.search_cve(epss_min=0.5)
        for r in results:
            assert r.get("epss_score", 0) >= 0.5


# ── update_epss ───────────────────────────────────────────────────────────────

class TestUpdateEPSS:
    def test_update_epss_returns_true(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        assert db.update_epss("CVE-2024-12345", 0.77, 0.92) is True

    def test_update_epss_reflected_in_get(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        db.update_epss("CVE-2024-12345", 0.77, 0.92)
        found = db.get_cve("CVE-2024-12345")
        assert abs(found["epss_score"] - 0.77) < 0.01

    def test_update_epss_percentile_stored(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        db.update_epss("CVE-2024-12345", 0.55, 0.88)
        found = db.get_cve("CVE-2024-12345")
        assert abs(found.get("epss_percentile", 0) - 0.88) < 0.01

    def test_update_epss_nonexistent_no_error(self, db):
        try:
            db.update_epss("CVE-9999-99999", 0.5, 0.9)
        except Exception as e:
            pytest.fail(f"예외 발생: {e}")


# ── sync 트랜잭션 ─────────────────────────────────────────────────────────────

class TestSyncTransaction:
    def test_begin_sync_returns_int(self, db):
        sync_id = db.begin_sync("NVD", "FULL")
        assert isinstance(sync_id, int) and sync_id > 0

    def test_finish_sync_no_error(self, db):
        sync_id = db.begin_sync("NVD", "FULL")
        try:
            db.finish_sync(sync_id, fetched=10, updated=5)
        except Exception as e:
            pytest.fail(f"finish_sync 오류: {e}")

    def test_multiple_syncs(self, db):
        id1 = db.begin_sync("NVD", "FULL")
        id2 = db.begin_sync("KEV", "FULL")
        assert id1 != id2

    def test_get_last_sync_date(self, db):
        sync_id = db.begin_sync("NVD", "FULL")
        db.finish_sync(sync_id, fetched=5, updated=3)
        last = db.get_last_sync_date("NVD")
        assert last is None or isinstance(last, str)


# ── get_stats ─────────────────────────────────────────────────────────────────

class TestGetStats:
    def test_stats_keys_present(self, db):
        stats = db.get_stats()
        for key in ("total_cve", "critical_count", "high_count"):
            assert key in stats, f"stats에 '{key}' 없음"

    def test_stats_counts_after_insert(self, db, sample_cve, sample_medium_cve):
        db.upsert_cve(sample_cve)
        db.upsert_cve(sample_medium_cve)
        stats = db.get_stats()
        assert stats["total_cve"] >= 2
        assert stats["critical_count"] >= 1

    def test_stats_is_dict(self, db):
        assert isinstance(db.get_stats(), dict)

    def test_stats_last_syncs_field(self, db):
        stats = db.get_stats()
        assert "last_syncs" in stats


# ── 데이터 유효성 ──────────────────────────────────────────────────────────────

class TestCVEDataValidation:
    def test_cvss_score_range(self, db, sample_cve):
        db.upsert_cve(sample_cve)
        found = db.get_cve("CVE-2024-12345")
        assert 0.0 <= found["cvss_v3_score"] <= 10.0

    def test_bulk_insert_100_cves(self, db, sample_cve):
        import time
        start = time.time()
        for i in range(100):
            db.upsert_cve({**sample_cve,
                           "cve_id": f"CVE-2024-B{i:04d}",
                           "source_id": f"CVE-2024-B{i:04d}",
                           "cvss_v3_severity": "HIGH" if i % 2 == 0 else "MEDIUM"})
        elapsed = time.time() - start
        assert elapsed < 10.0, f"100개 삽입에 {elapsed:.1f}초 소요"
        assert db.get_stats()["total_cve"] >= 100

    def test_search_after_bulk(self, db, sample_cve):
        for i in range(20):
            db.upsert_cve({**sample_cve,
                           "cve_id": f"CVE-2024-S{i:04d}",
                           "source_id": f"CVE-2024-S{i:04d}",
                           "cvss_v3_severity": "CRITICAL"})
        results = db.search_cve(severity="CRITICAL", limit=10)
        assert len(results) == 10
