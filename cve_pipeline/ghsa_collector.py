"""
ghsa_collector.py — GitHub Advisory Database 수집기
기획서 2.3:
  - /advisories REST API (type=reviewed + type=malware)
  - npm/PyPI/Maven/Go/Rust 패키지 생태계 취약점
  - 악성 패키지(Malware) 차단 목록 구성
"""
from __future__ import annotations
import requests, logging, time
from datetime import datetime, timezone
from typing import Dict, List, Tuple, Optional
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.ghsa")

GHSA_URL = "https://api.github.com/advisories"
PAGE_SIZE = 100


class GHSACollector:
    """GitHub Advisory Database 수집기"""

    def __init__(self, token: str = None, db: CVEDatabase = None):
        self.db = db
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def sync(self) -> Tuple[int, int]:
        """GHSA 전체 동기화 (reviewed + malware)"""
        logger.info("GHSA 동기화 시작...")
        sync_id = self.db.begin_sync("GHSA", "FULL")
        fetched = updated = 0

        try:
            # reviewed (검증된 취약점)
            for page in self._paginate("reviewed"):
                for adv in page:
                    if self._save_advisory(adv, "reviewed"):
                        updated += 1
                    fetched += 1

            # malware (악성 패키지)
            for page in self._paginate("malware"):
                for adv in page:
                    if self._save_advisory(adv, "malware"):
                        updated += 1
                    fetched += 1

            self.db.commit()
            now = datetime.now(timezone.utc).isoformat()
            self.db.finish_sync(sync_id, fetched, updated, last_mod=now)
            logger.info(f"GHSA 완료: {fetched}건 수집, {updated}건 저장")

        except Exception as e:
            self.db.finish_sync(sync_id, fetched, updated, error=str(e))
            logger.error(f"GHSA 오류: {e}")
        return fetched, updated

    def _paginate(self, adv_type: str):
        """GHSA 페이지네이션"""
        page = 1
        while True:
            resp = self._req({"type": adv_type, "per_page": PAGE_SIZE, "page": page})
            if not resp or not isinstance(resp, list) or len(resp) == 0:
                break
            yield resp
            if len(resp) < PAGE_SIZE:
                break
            page += 1
            time.sleep(1.0)

    def _req(self, params: Dict, retry=0) -> Optional[List]:
        try:
            resp = self.session.get(GHSA_URL, params=params, timeout=20)
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 429:
                wait = int(resp.headers.get("Retry-After", 60))
                logger.warning(f"GHSA Rate Limit → {wait}초 대기")
                time.sleep(wait)
                return self._req(params, retry + 1)
            else:
                logger.error(f"GHSA HTTP {resp.status_code}")
                return None
        except Exception as e:
            logger.error(f"GHSA 요청 오류: {e}")
            return None

    def _save_advisory(self, adv: Dict, adv_type: str) -> bool:
        """GHSA 어드바이저리 저장"""
        ghsa_id = adv.get("ghsa_id", "")
        if not ghsa_id:
            return False

        # CVE ID 추출
        cve_id = adv.get("cve_id", "")
        cve_ids = adv.get("cve_ids", [])
        if not cve_id and cve_ids:
            cve_id = cve_ids[0]

        # 생태계 + 패키지 추출
        ecosystem = pkg_name = vuln_range = patched = ""
        for vuln in adv.get("vulnerabilities", []):
            pkg = vuln.get("package", {})
            ecosystem = pkg.get("ecosystem", "")
            pkg_name  = pkg.get("name", "")
            vuln_range = vuln.get("vulnerable_version_range", "")
            patched    = vuln.get("first_patched_version", {}).get("identifier", "")
            break  # 첫 번째 패키지만

        severity = adv.get("severity", "UNKNOWN").upper()

        try:
            self.db._conn.execute("""
                INSERT INTO ghsa (
                    ghsa_id, cve_id, summary, severity,
                    ecosystem, package_name, vulnerable_range,
                    patched_version, published, updated
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(ghsa_id) DO UPDATE SET
                    severity=excluded.severity,
                    patched_version=excluded.patched_version,
                    updated=excluded.updated
            """, (
                ghsa_id, cve_id, adv.get("summary", "")[:500], severity,
                ecosystem, pkg_name, vuln_range, patched,
                adv.get("published_at", ""), adv.get("updated_at", "")
            ))

            # CVE 테이블에도 GHSA 소스로 upsert (CVE ID 있는 경우)
            if cve_id and cve_id.startswith("CVE-"):
                self.db._conn.execute("""
                    INSERT INTO cve (cve_id, data_source, cvss_v3_severity, nvd_last_sync)
                    VALUES (?, 'GHSA', ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        data_source = CASE
                            WHEN data_source='NVD' THEN 'NVD+GHSA'
                            ELSE data_source END
                """, (cve_id, severity,
                      datetime.now(timezone.utc).isoformat()))
            return True
        except Exception:
            return False
