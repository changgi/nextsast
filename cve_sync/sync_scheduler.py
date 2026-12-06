"""
sync_scheduler.py — CVE 증분 업데이트 스케줄러
전체 동기화 → 이후 매일 증분 업데이트 자동 실행
"""
import json
import logging
from datetime import datetime, timezone, timedelta

from .cve_db import CVEDatabase
from .nvd_client import NVDClient
from .kev_client import KEVClient
from .epss_client import EPSSClient
from .ghsa_client import GHSAClient

logger = logging.getLogger(__name__)


class CVESyncScheduler:
    """
    CVE 데이터 동기화 오케스트레이터

    [최초 실행]
    1. NVD 전체 동기화 (337,283+ CVE, 2000건 청크)
    2. CISA KEV 플래그 설정 (1,540+ CVE)
    3. EPSS 전체 점수 적용
    4. GHSA 오픈소스 취약점 추가
    5. 3차원 우선순위 계산

    [증분 업데이트 - 매일/매시간]
    1. NVD 증분: lastModStartDate ~ now (120일 윈도우 자동 분할)
    2. KEV 전체 재수집 (작은 데이터셋, 빠름)
    3. EPSS 신규 점수 업데이트
    4. 우선순위 재계산 (변경된 CVE만)
    """

    def __init__(self, db: CVEDatabase, nvd_api_key: str = None,
                 github_token: str = None, dry_run: bool = False):
        self.db = db
        self.dry_run = dry_run
        self.nvd = NVDClient(api_key=nvd_api_key)
        self.kev = KEVClient()
        self.epss = EPSSClient()
        self.ghsa = GHSAClient(token=github_token)

    # ── 메인 진입점 ───────────────────────────────────────────────
    def run(self, force_full: bool = False) -> dict:
        """
        자동 판단:
        - 전체 동기화 미완료 → 전체 동기화
        - 완료됨 → 증분 업데이트
        """
        result = {}
        if force_full or not self.db.is_full_sync_done("NVD"):
            logger.info("=== 전체 CVE 동기화 시작 (최초 1회) ===")
            result["nvd_full"] = self._full_sync_nvd()
        else:
            logger.info("=== 증분 CVE 업데이트 시작 ===")
            result["nvd_incremental"] = self._incremental_sync_nvd()

        result["kev"] = self._sync_kev()
        result["epss"] = self._sync_epss_incremental()
        result["ghsa"] = self._sync_ghsa()
        result["priority_recalc"] = self._recalculate_priorities()

        stats = self.db.get_stats()
        result["db_stats"] = stats
        logger.info(f"동기화 완료: {json.dumps(stats, ensure_ascii=False, indent=2)}")
        return result

    # ── 전체 동기화 ───────────────────────────────────────────────
    def _full_sync_nvd(self) -> dict:
        log_id = self.db.begin_sync_log("NVD", "FULL")
        counts = {"new": 0, "updated": 0, "skip": 0}
        try:
            for chunk in self.nvd.full_sync_generator():
                if not self.dry_run:
                    c = self.db.bulk_upsert_cves(chunk)
                    for k in counts: counts[k] += c[k]
                else:
                    counts["new"] += len(chunk)

            now_str = datetime.now(timezone.utc).isoformat()
            self.db.set_sync_state("NVD",
                last_sync_time=now_str,
                last_sync_count=counts["new"] + counts["updated"],
                total_records=counts["new"],
                full_sync_done=1,
                full_sync_time=now_str,
                error_count=0
            )
            self.db.finish_sync_log(log_id, "SUCCESS", **counts)
            logger.info(f"NVD 전체 동기화: {counts}")
        except Exception as e:
            self.db.finish_sync_log(log_id, "FAILED", error=str(e))
            self.db.set_sync_state("NVD", error_count=1, last_error=str(e))
            logger.error(f"NVD 전체 동기화 실패: {e}")
        return counts

    # ── 증분 업데이트 ─────────────────────────────────────────────
    def _incremental_sync_nvd(self) -> dict:
        last_str = self.db.get_last_sync_time("NVD")
        if last_str:
            # ISO 파싱
            try:
                last = datetime.fromisoformat(last_str.replace("Z","+00:00"))
            except Exception:
                last = datetime.now(timezone.utc) - timedelta(days=1)
        else:
            last = datetime.now(timezone.utc) - timedelta(hours=24)

        now = datetime.now(timezone.utc)
        log_id = self.db.begin_sync_log("NVD", "INCREMENTAL",
            window_from=last.isoformat(), window_to=now.isoformat())
        counts = {"new": 0, "updated": 0, "skip": 0}
        try:
            for chunk in self.nvd.incremental_sync_generator(last, now):
                if not self.dry_run:
                    c = self.db.bulk_upsert_cves(chunk)
                    for k in counts: counts[k] += c[k]
                else:
                    counts["new"] += len(chunk)

            self.db.set_sync_state("NVD",
                last_sync_time=now.isoformat(),
                last_sync_count=counts["new"] + counts["updated"]
            )
            self.db.finish_sync_log(log_id, "SUCCESS", **counts)
            logger.info(f"NVD 증분 업데이트: {counts}")
        except Exception as e:
            self.db.finish_sync_log(log_id, "FAILED", error=str(e))
            logger.error(f"NVD 증분 실패: {e}")
        return counts

    # ── KEV 동기화 ────────────────────────────────────────────────
    def _sync_kev(self) -> dict:
        log_id = self.db.begin_sync_log("KEV", "KEV")
        count = 0
        try:
            vulns = self.kev.fetch_all()
            for v in vulns:
                cve_id = v.get("cveID", "")
                if not cve_id: continue
                parsed = self.kev.parse(v)
                if not self.dry_run:
                    # KEV에 없는 CVE는 최소 레코드 생성
                    if not self.db.get_cve(cve_id):
                        self.db.upsert_cve({
                            "cve_id": cve_id, "source": "KEV",
                            "description": parsed.get("vulnerability_name",""),
                            "cvss_severity": "CRITICAL",
                            "kev_flag": 1,
                            "nextsast_priority": "IMMINENT",
                        })
                    self.db.update_kev_flag(cve_id, {
                        "dateAdded": parsed["date_added"],
                        "dueDate": parsed["due_date"],
                        "knownRansomwareCampaignUse": parsed["known_ransomware"],
                        "requiredAction": parsed["required_action"],
                    })
                count += 1

            now_str = datetime.now(timezone.utc).isoformat()
            self.db.set_sync_state("KEV",
                last_sync_time=now_str, last_sync_count=count,
                total_records=count, full_sync_done=1
            )
            self.db.finish_sync_log(log_id, "SUCCESS", new=count)
            logger.info(f"KEV 동기화 완료: {count}건")
        except Exception as e:
            self.db.finish_sync_log(log_id, "FAILED", error=str(e))
            logger.error(f"KEV 동기화 실패: {e}")
        return {"count": count}

    # ── EPSS 증분 업데이트 ────────────────────────────────────────
    def _sync_epss_incremental(self) -> dict:
        """
        전체 CSV.gz 스트리밍 (매일 갱신)
        파일 크기: ~20MB, 수십만 CVE 포함
        """
        log_id = self.db.begin_sync_log("EPSS", "EPSS")
        count = 0
        try:
            for batch in self.epss.fetch_all_scores():
                if not self.dry_run:
                    for item in batch:
                        if item["epss_score"] >= 0.01:  # 1% 이상만 DB 업데이트
                            self.db.update_epss(
                                item["cve_id"],
                                item["epss_score"],
                                item["epss_percentile"]
                            )
                count += len(batch)

            now_str = datetime.now(timezone.utc).isoformat()
            self.db.set_sync_state("EPSS",
                last_sync_time=now_str, last_sync_count=count,
                full_sync_done=1
            )
            self.db.finish_sync_log(log_id, "SUCCESS", new=count)
            logger.info(f"EPSS 갱신: {count}건")
        except Exception as e:
            self.db.finish_sync_log(log_id, "FAILED", error=str(e))
            logger.warning(f"EPSS 갱신 실패 (비필수): {e}")
        return {"count": count}

    # ── GHSA 동기화 ───────────────────────────────────────────────
    def _sync_ghsa(self) -> dict:
        log_id = self.db.begin_sync_log("GHSA", "GHSA")
        counts = {"new": 0, "updated": 0, "skip": 0}
        try:
            for batch in self.ghsa.fetch_reviewed():
                valid = [r for r in batch if r.get("cve_id")]
                if not self.dry_run and valid:
                    c = self.db.bulk_upsert_cves(valid)
                    for k in counts: counts[k] += c[k]

            now_str = datetime.now(timezone.utc).isoformat()
            self.db.set_sync_state("GHSA",
                last_sync_time=now_str,
                last_sync_count=counts["new"] + counts["updated"],
                full_sync_done=1
            )
            self.db.finish_sync_log(log_id, "SUCCESS", **counts)
            logger.info(f"GHSA 동기화: {counts}")
        except Exception as e:
            self.db.finish_sync_log(log_id, "FAILED", error=str(e))
            logger.warning(f"GHSA 동기화 실패 (비필수): {e}")
        return counts

    # ── 우선순위 재계산 ───────────────────────────────────────────
    def _recalculate_priorities(self) -> dict:
        """
        3차원 융합 알고리즘으로 전체 CVE 우선순위 재산정
        (변경된 CVE만 대상으로 효율적 처리)
        """
        try:
            from ..risk_engine import RiskScorer, Prioritizer
            scorer = RiskScorer()
            prioritizer = Prioritizer()
            conn = self.db._get_conn()

            # 최근 24시간 내 업데이트된 CVE만 재계산
            rows = conn.execute("""
                SELECT cve_id, cvss_v3_score, epss_score, kev_flag, lev_score
                FROM cves
                WHERE row_updated >= datetime('now','-1 day')
                   OR nextsast_priority = 'DEFER'
                LIMIT 50000
            """).fetchall()

            updated = 0
            for row in rows:
                score = scorer.compute(
                    cvss=row["cvss_v3_score"] or 0.0,
                    epss=row["epss_score"] or 0.0,
                    kev=bool(row["kev_flag"]),
                    lev=row["lev_score"] or 0.0,
                )
                priority = prioritizer.classify(
                    cvss=row["cvss_v3_score"] or 0.0,
                    epss=row["epss_score"] or 0.0,
                    kev=bool(row["kev_flag"]),
                )
                self.db.update_priority(row["cve_id"], priority, score)
                updated += 1

            logger.info(f"우선순위 재계산 완료: {updated}건")
            return {"recalculated": updated}
        except Exception as e:
            logger.warning(f"우선순위 재계산 실패: {e}")
            return {"recalculated": 0, "error": str(e)}

    # ── CLI 진입점 ────────────────────────────────────────────────
    @classmethod
    def cli(cls):
        """python -m nextsast.cve_sync.sync_scheduler 로 직접 실행"""
        import argparse
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s"
        )
        p = argparse.ArgumentParser(description="NextSAST CVE 동기화 스케줄러")
        p.add_argument("--db", default=str(DEFAULT_DB_PATH))
        p.add_argument("--nvd-key", help="NVD API Key (속도 10배)")
        p.add_argument("--github-token", help="GitHub Token (GHSA)")
        p.add_argument("--force-full", action="store_true", help="강제 전체 동기화")
        p.add_argument("--dry-run", action="store_true", help="실제 저장 없이 시뮬레이션")
        p.add_argument("--kev-only", action="store_true", help="KEV만 업데이트")
        p.add_argument("--epss-only", action="store_true", help="EPSS만 업데이트")
        args = p.parse_args()

        db = CVEDatabase(args.db)
        scheduler = cls(db, nvd_api_key=args.nvd_key,
                        github_token=args.github_token, dry_run=args.dry_run)

        if args.kev_only:
            result = scheduler._sync_kev()
        elif args.epss_only:
            result = scheduler._sync_epss_incremental()
        else:
            result = scheduler.run(force_full=args.force_full)

        print(json.dumps(result, ensure_ascii=False, indent=2))
        db.close()


try:
    from .cve_db import CVEDatabase
    DEFAULT_DB_PATH = CVEDatabase.__init__.__defaults__[0] if CVEDatabase.__init__.__defaults__ else "data/cve_master.db"
except:
    DEFAULT_DB_PATH = "data/cve_master.db"

if __name__ == "__main__":
    CVESyncScheduler.cli()
