"""
pipeline.py — CVE 통합 파이프라인 오케스트레이터
  Full Sync / Incremental / Scheduled 모드 지원
  NVD → CISA KEV → EPSS → GHSA → OSV 순서 실행
  스케줄러: 매일 새벽 2시 증분 업데이트
"""
from __future__ import annotations
import logging, time, threading
from datetime import datetime, timezone
from typing import Dict

from cve_pipeline.cve_db    import CVEDatabase
from cve_pipeline.nvd_collector  import NVDCollector
from cve_pipeline.kev_collector  import KEVCollector
from cve_pipeline.epss_collector import EPSSCollector
from cve_pipeline.ghsa_collector import GHSACollector
from cve_pipeline.osv_collector  import OSVCollector
from risk.risk_engine        import RiskEngine

logger = logging.getLogger("nextsast.pipeline")


class CVEPipeline:
    """
    CVE 통합 수집 파이프라인
    모든 소스를 순서대로 실행하고 리스크 점수를 재계산
    """

    def __init__(
        self,
        db_path:      str  = None,
        nvd_api_key:  str  = None,
        github_token: str  = None,
        asset_weight: float = 3.0,
    ):
        self.db           = CVEDatabase(db_path)
        self.nvd          = NVDCollector(api_key=nvd_api_key, db=self.db)
        self.kev          = KEVCollector(db=self.db)
        self.epss         = EPSSCollector(db=self.db)
        self.ghsa         = GHSACollector(token=github_token, db=self.db)
        self.osv          = OSVCollector(db=self.db)
        self.risk_engine  = RiskEngine(asset_weight=asset_weight)
        self._scheduler   = None

    # ─── Full Sync ─────────────────────────────────────
    def run_full_sync(self, sources=None) -> Dict:
        """
        전체 동기화 (최초 실행 또는 강제 재수집)
        sources: ["nvd","kev","epss","ghsa","osv"] — None이면 전체
        """
        if sources is None:
            sources = ["nvd", "kev", "epss", "ghsa", "osv"]
        sources = [s.lower() for s in sources]

        logger.info(f"=== CVE Full Sync 시작: {sources} ===")
        start = time.time()
        results = {}

        if "nvd" in sources:
            logger.info("1/5 NVD 전체 수집...")
            f, u = self.nvd.full_sync()
            results["nvd"] = {"fetched": f, "updated": u}

        if "kev" in sources:
            logger.info("2/5 CISA KEV 수집...")
            f, u = self.kev.sync()
            results["kev"] = {"fetched": f, "updated": u}

        if "epss" in sources:
            logger.info("3/5 EPSS 점수 동기화...")
            f, u = self.epss.sync_bulk()
            results["epss"] = {"fetched": f, "updated": u}

        if "ghsa" in sources:
            logger.info("4/5 GitHub Advisory 수집...")
            f, u = self.ghsa.sync()
            results["ghsa"] = {"fetched": f, "updated": u}

        if "osv" in sources:
            logger.info("5/5 OSV 데이터 수집...")
            # 기본 패키지 목록으로 초기 수집
            results["osv"] = {"note": "패키지 스캔 시 on-demand 조회"}

        # 리스크 점수 재계산
        logger.info("리스크 점수 계산 중...")
        risk_updated = self.db.compute_risk_scores()

        elapsed = round(time.time() - start, 2)
        stats   = self.db.get_stats()

        summary = {
            "mode":         "full_sync",
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_sec":  elapsed,
            "sources":      results,
            "risk_recalc":  risk_updated,
            "db_stats":     stats,
        }
        logger.info(f"=== Full Sync 완료: {elapsed}s, CVE={stats['total_cve']:,} ===")
        return summary

    # ─── Incremental Sync ─────────────────────────────
    def run_incremental(self) -> Dict:
        """
        증분 업데이트 (일일 스케줄러에서 호출)
        변경된 CVE만 수집 → KEV/EPSS 갱신 → 리스크 재계산
        """
        logger.info("=== CVE 증분 업데이트 시작 ===")
        start   = time.time()
        results = {}

        # NVD 증분
        f, u = self.nvd.incremental_sync()
        results["nvd"] = {"fetched": f, "updated": u}

        # KEV 전체 갱신 (작은 파일 — 항상 Full)
        f, u = self.kev.sync()
        results["kev"] = {"fetched": f, "updated": u}

        # EPSS 전체 갱신 (일일 CSV)
        f, u = self.epss.sync_bulk()
        results["epss"] = {"fetched": f, "updated": u}

        # 리스크 재계산
        risk_updated = self.db.compute_risk_scores()

        elapsed = round(time.time() - start, 2)
        stats   = self.db.get_stats()
        summary = {
            "mode":         "incremental",
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_sec":  elapsed,
            "sources":      results,
            "risk_recalc":  risk_updated,
            "db_stats":     stats,
        }
        logger.info(f"증분 완료: {elapsed}s, 갱신={u}건")
        return summary

    # ─── 스케줄러 ──────────────────────────────────────
    def start_scheduler(self, interval_hours: float = 24.0):
        """
        백그라운드 자동 갱신 스케줄러
        기본: 24시간 간격 증분 업데이트
        """
        interval_sec = int(interval_hours * 3600)

        def _loop():
            logger.info(f"CVE 자동 갱신 스케줄러 시작 (간격: {interval_hours}h)")
            while True:
                time.sleep(interval_sec)
                try:
                    self.run_incremental()
                except Exception as e:
                    logger.error(f"스케줄러 오류: {e}")

        self._scheduler = threading.Thread(target=_loop, daemon=True)
        self._scheduler.start()
        logger.info("스케줄러 백그라운드 실행 중")

    # ─── 패키지 CVE 매핑 (SCA 연동) ──────────────────
    def match_packages(
        self, packages: List[Dict], scan_id: str, project_id: str = "default"
    ) -> List[Dict]:
        """
        SBOM 패키지 목록 → CVE 매핑
        packages: [{"ecosystem":"PyPI","name":"requests","version":"2.28.0"}]
        """
        matched = []
        for pkg in packages:
            ecosystem = pkg.get("ecosystem", "")
            name      = pkg.get("name", "")
            version   = pkg.get("version", "")

            # GHSA에서 먼저 조회
            rows = self.db._conn.execute("""
                SELECT g.ghsa_id, g.cve_id, g.severity,
                       g.vulnerable_range, g.patched_version,
                       c.cvss_v3_score, c.epss_score, c.is_kev,
                       c.risk_tier, c.risk_score
                FROM ghsa g
                LEFT JOIN cve c ON g.cve_id = c.cve_id
                WHERE g.ecosystem=? AND g.package_name=?
            """, (ecosystem, name)).fetchall()

            for r in rows:
                cve_id = r["cve_id"] or r["ghsa_id"]
                entry  = {
                    "package":    f"{ecosystem}/{name}@{version}",
                    "cve_id":     cve_id,
                    "severity":   r["severity"],
                    "cvss":       r["cvss_v3_score"] or 0,
                    "epss":       r["epss_score"] or 0,
                    "is_kev":     bool(r["is_kev"]),
                    "risk_tier":  r["risk_tier"] or "DEFER",
                    "risk_score": r["risk_score"] or 0,
                    "patched":    r["patched_version"] or "unknown",
                    "source":     "GHSA",
                }
                matched.append(entry)

                # 스캔 이력 저장
                self.db._conn.execute("""
                    INSERT INTO scan_cve_match
                    (scan_id, project_id, cve_id, package_name, package_version,
                     match_source, risk_tier, detected_at)
                    VALUES (?,?,?,?,?,'GHSA',?,?)
                """, (scan_id, project_id, cve_id, name, version,
                      r["risk_tier"] or "DEFER",
                      datetime.now(timezone.utc).isoformat()))

            # OSV에서 추가 조회
            osv_vulns = self.osv.query_package(ecosystem, name, version)
            for v in osv_vulns:
                cve_id = next(
                    (a for a in v.get("aliases", []) if a.startswith("CVE-")), v.get("id", "")
                )
                if not any(m["cve_id"] == cve_id for m in matched):
                    matched.append({
                        "package":   f"{ecosystem}/{name}@{version}",
                        "cve_id":    cve_id,
                        "severity":  "UNKNOWN",
                        "source":    "OSV",
                        "risk_tier": "MONITOR",
                    })

        self.db.commit()
        return matched

    def get_stats(self) -> Dict:
        return self.db.get_stats()


# 타입 힌트용
from typing import List  # noqa


# ─── KISA 통합 확장 ──────────────────────────────────────────────────────────
class CVEPipelineWithKISA(CVEPipeline):
    """
    CVEPipeline + KISA 보호나라 연동 확장판
    --sync-kisa  옵션으로 5개 채널 자동 수집
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._kisa_ready = False

    def _ensure_kisa(self):
        """KISA DB 스키마 초기화 (최초 1회)"""
        if self._kisa_ready:
            return
        try:
            from cve_pipeline.cve_db import migrate_kisa
            from kisa.kisa_db import KISA_DDL, ALERT_DDL
            migrate_kisa(self.db._conn)
            self.db._conn.executescript(KISA_DDL + ALERT_DDL)
            self.db._conn.commit()
            self._kisa_ready = True
        except Exception as e:
            logger.warning(f"KISA 스키마 초기화 오류: {e}")

    def run_kisa_sync(self, fetch_detail: bool = True) -> Dict:
        """
        KISA 보호나라 5채널 동기화
        NVD/EPSS/KEV 수집 후 단독 또는 함께 실행 가능
        """
        self._ensure_kisa()
        logger.info("=== KISA 보호나라 동기화 시작 ===")
        import time as _time
        start = _time.time()

        from kisa.kisa_collector import KISACollector
        from kisa.kisa_enricher import KISAEnricher
        from kisa.kisa_db import get_kisa_stats

        col      = KISACollector(db=self.db, delay=1.2)
        enricher = KISAEnricher(self.db)

        # 5채널 수집
        sync_result = col.sync_all(fetch_detail=fetch_detail)

        # CVE 교차 매핑
        mapped = enricher.map_all_kisa_cves()

        # 현재 경보단계 연동 리스크 부스트
        alert = col.get_current_alert_level()
        boosted = enricher.apply_alert_boost(alert.get("level", "정상"))

        elapsed = round(_time.time() - start, 2)
        stats   = get_kisa_stats(self.db._conn)

        summary = {
            "mode":           "kisa_sync",
            "completed_at":   __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc).isoformat(),
            "elapsed_sec":    elapsed,
            "channels":       sync_result["channels"],
            "total_new":      sync_result["total_new"],
            "cve_mapped":     mapped,
            "alert_level":    alert.get("level", "정상"),
            "alert_boosted":  boosted,
            "kisa_stats":     stats,
        }
        logger.info(
            f"=== KISA 동기화 완료: {elapsed}s | "
            f"신규={sync_result['total_new']}건 | "
            f"CVE매핑={mapped}건 | 경보={alert.get('level')} ==="
        )
        return summary

    def run_full_sync_with_kisa(self, sources=None) -> Dict:
        """NVD + KISA 통합 전체 동기화"""
        nvd_result  = self.run_full_sync(sources=sources)
        kisa_result = self.run_kisa_sync(fetch_detail=True)
        return {
            "nvd_pipeline": nvd_result,
            "kisa_pipeline": kisa_result,
            "total_cve": nvd_result.get("db_stats", {}).get("total_cve", 0),
        }
