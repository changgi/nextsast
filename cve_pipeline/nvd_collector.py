"""
nvd_collector.py — NVD API v2 전체/증분 동기화
기획서 2.1: resultsPerPage=2000 청크, 120일 윈도우 분할, hasKev 파라미터
"""
from __future__ import annotations
import time, json, logging, requests
from datetime import datetime, timezone, timedelta
from typing import Optional, Iterator, Dict, List, Tuple
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.nvd")

NVD_CVE   = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000
MAX_WIN   = 119    # 120일 제한 → 119일 안전 마진
RETRY_MAX = 5


class NVDCollector:
    """NVD API v2 Full Sync + Incremental Update"""

    def __init__(self, api_key: str = None, db: CVEDatabase = None):
        self.api_key = api_key
        self.db      = db
        self.session = requests.Session()
        if api_key:
            self.session.headers["apiKey"] = api_key
            self._delay = 0.7    # 인증키: 50 req/30s
        else:
            self._delay = 6.2    # 공개키: 6 req/30s

    # ─── Full Sync ─────────────────────────────────────────
    def full_sync(self) -> Tuple[int, int]:
        """전체 CVE 수집 (~337,283개+)"""
        logger.info("NVD Full Sync 시작...")
        sync_id = self.db.begin_sync("NVD", "FULL")
        fetched = updated = 0
        try:
            for chunk in self._paginate({}):
                updated += self._save_chunk(chunk)
                fetched += len(chunk)
                if fetched % 10000 == 0:
                    self.db.commit()
                    logger.info(f"  진행: {fetched:,}건 수집")
            self.db.commit()
            now = datetime.now(timezone.utc).isoformat()
            self.db.finish_sync(sync_id, fetched, updated, last_mod=now)
            logger.info(f"NVD Full Sync 완료: {fetched:,}건")
        except Exception as e:
            self.db.finish_sync(sync_id, fetched, updated, error=str(e))
            logger.error(f"NVD Full Sync 오류: {e}")
            raise
        return fetched, updated

    # ─── Incremental Sync ──────────────────────────────────
    def incremental_sync(self) -> Tuple[int, int]:
        """
        마지막 동기화 이후 변경 CVE만 수집
        lastModStartDate / lastModEndDate 120일 윈도우
        """
        last = self.db.get_last_sync_date("NVD")
        if not last:
            logger.info("이전 동기화 없음 → Full Sync")
            return self.full_sync()

        start_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
        end_dt   = datetime.now(timezone.utc)
        logger.info(f"NVD 증분: {start_dt.date()} ~ {end_dt.date()}")
        sync_id = self.db.begin_sync("NVD", "INCREMENTAL")
        fetched = updated = 0
        try:
            windows = self._windows(start_dt, end_dt, MAX_WIN)
            logger.info(f"  {len(windows)}개 윈도우 분할")
            for ws, we in windows:
                params = {
                    "lastModStartDate": self._fmt(ws),
                    "lastModEndDate":   self._fmt(we),
                }
                for chunk in self._paginate(params):
                    updated += self._save_chunk(chunk)
                    fetched += len(chunk)
            self.db.commit()
            now = datetime.now(timezone.utc).isoformat()
            self.db.finish_sync(sync_id, fetched, updated, last_mod=now)
            logger.info(f"NVD 증분 완료: {fetched:,}건")
        except Exception as e:
            self.db.finish_sync(sync_id, fetched, updated, error=str(e))
            logger.error(f"NVD 증분 오류: {e}")
            raise
        return fetched, updated

    def sync_kev_subset(self) -> int:
        """?hasKev — KEV 등재 CVE만 NVD에서 수집"""
        total = 0
        for chunk in self._paginate({"_hasKev": True}):
            self._save_chunk(chunk)
            total += len(chunk)
        self.db.commit()
        return total

    # ─── Pagination ────────────────────────────────────────
    def _paginate(self, params: Dict) -> Iterator[List[Dict]]:
        start_idx    = 0
        total_results = None
        has_kev = params.pop("_hasKev", False)

        while True:
            req = {**params, "startIndex": start_idx, "resultsPerPage": PAGE_SIZE}
            data = self._req(NVD_CVE, req, has_kev=has_kev)
            if not data:
                break
            if total_results is None:
                total_results = data.get("totalResults", 0)
                logger.info(f"  NVD 총 CVE: {total_results:,}")
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break
            yield vulns
            start_idx += len(vulns)
            if start_idx >= total_results:
                break
            time.sleep(self._delay)

    def _req(self, url: str, params: Dict, has_kev=False, retry=0) -> Optional[Dict]:
        try:
            if has_kev:
                from urllib.parse import urlencode
                qs = urlencode(params) + "&hasKev"
                resp = self.session.get(url + "?" + qs, timeout=30)
            else:
                resp = self.session.get(url, params=params, timeout=30)

            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 403:
                logger.warning("Rate Limit → 30초 대기")
                time.sleep(30)
                return self._req(url, params, has_kev, retry + 1)
            elif resp.status_code == 503 and retry < RETRY_MAX:
                time.sleep(60 * (retry + 1))
                return self._req(url, params, has_kev, retry + 1)
            else:
                logger.error(f"NVD HTTP {resp.status_code}")
                return None
        except requests.Timeout:
            if retry < RETRY_MAX:
                time.sleep(10 * (retry + 1))
                return self._req(url, params, has_kev, retry + 1)
        except Exception as e:
            logger.error(f"NVD 요청 예외: {e}")
        return None

    def _save_chunk(self, vulns: List[Dict]) -> int:
        """NVD 응답 → DB upsert"""
        updated = 0
        for item in vulns:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            # 영어 설명
            desc_en = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
            )

            # CVSS v3 (v3.1 우선 → v3.0 폴백)
            cvss_score = 0.0; cvss_vec = ""; cvss_sev = "NONE"
            metrics = cve.get("metrics", {})
            for key in ["cvssMetricV31", "cvssMetricV30"]:
                if metrics.get(key):
                    m = metrics[key][0].get("cvssData", {})
                    cvss_score = m.get("baseScore", 0.0)
                    cvss_vec   = m.get("vectorString", "")
                    cvss_sev   = m.get("baseSeverity", "NONE").upper()
                    break

            # CVSS v2
            cvss_v2 = 0.0
            if metrics.get("cvssMetricV2"):
                cvss_v2 = metrics["cvssMetricV2"][0].get("cvssData", {}).get("baseScore", 0.0)

            # CWE
            cwes = list(set(
                d["value"]
                for w in cve.get("weaknesses", [])
                for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")
            ))

            # References
            refs = [r.get("url", "") for r in cve.get("references", [])[:20]]

            rec = {
                "cve_id":          cve_id,
                "source_id":       cve.get("sourceIdentifier", ""),
                "status":          cve.get("vulnStatus", "Analyzed"),
                "description_en":  desc_en[:2000],
                "cvss_v3_score":   cvss_score,
                "cvss_v3_vector":  cvss_vec,
                "cvss_v3_severity":cvss_sev,
                "cvss_v2_score":   cvss_v2,
                "cwe_ids":         json.dumps(cwes),
                "cpe_matches":     "[]",
                "references_json": json.dumps(refs),
                "published":       cve.get("published", ""),
                "last_modified":   cve.get("lastModified", ""),
                "nvd_last_sync":   datetime.now(timezone.utc).isoformat(),
                "data_source":     "NVD",
            }
            if self.db.upsert_cve(rec):
                updated += 1
        return updated

    @staticmethod
    def _windows(start, end, max_days) -> List[Tuple]:
        wins = []
        cur = start
        while cur < end:
            we = min(cur + timedelta(days=max_days), end)
            wins.append((cur, we))
            cur = we + timedelta(seconds=1)
        return wins

    @staticmethod
    def _fmt(dt: datetime) -> str:
        """NVD ISO-8601 날짜 포맷 (UTC)"""
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "+00:00"
