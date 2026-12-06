"""
kev_collector.py — CISA KEV 카탈로그 수집기
기획서 2.2: cisagov/kev-data JSON + NVD ?hasKev 파라미터 연동
  - CISA 공식 JSON 직접 수집 (1,540개+ 실제 악용 CVE)
  - ransomware 캠페인 플래그, due_date, required_action 저장
  - 24시간 스케줄 자동 갱신
"""
from __future__ import annotations
import requests, logging, json
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.kev")

# CISA 공식 KEV JSON 엔드포인트
KEV_URL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_BACK = "https://raw.githubusercontent.com/cisagov/kev-data/main/data/known_exploited_vulnerabilities.json"


class KEVCollector:
    """CISA KEV 카탈로그 수집·갱신"""

    def __init__(self, db: CVEDatabase):
        self.db = db

    def sync(self) -> Tuple[int, int]:
        """KEV 전체 동기화 (전체 재수집 — 작은 파일이라 Full만 운용)"""
        logger.info("CISA KEV 동기화 시작...")
        sync_id = self.db.begin_sync("KEV", "FULL")

        data = self._fetch()
        if not data:
            self.db.finish_sync(sync_id, 0, 0, error="KEV 데이터 수집 실패")
            return 0, 0

        vulns  = data.get("vulnerabilities", [])
        logger.info(f"  KEV 총 {len(vulns)}건 수집")

        fetched = len(vulns)
        updated = 0
        for v in vulns:
            cve_id = v.get("cveID", "")
            if not cve_id:
                continue

            rec = {
                "cve_id":           cve_id,
                "vendor_project":   v.get("vendorProject", ""),
                "product":          v.get("product", ""),
                "vulnerability_name": v.get("vulnerabilityName", ""),
                "date_added":       v.get("dateAdded", ""),
                "short_description":v.get("shortDescription", "")[:1000],
                "required_action":  v.get("requiredAction", "")[:500],
                "due_date":         v.get("dueDate", ""),
                "known_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "notes":            v.get("notes", "")[:500],
                "cwes":             json.dumps(v.get("cwes", [])),
            }
            if self.db.upsert_kev(rec):
                updated += 1

        self.db.commit()
        now = datetime.now(timezone.utc).isoformat()
        self.db.finish_sync(sync_id, fetched, updated, last_mod=now)
        logger.info(f"KEV 동기화 완료: {updated}건 갱신 (ransomware={self._count_ransomware(vulns)}건)")
        return fetched, updated

    def _fetch(self) -> dict:
        """CISA 공식 URL → GitHub 백업 폴백"""
        for url in [KEV_URL, KEV_BACK]:
            try:
                resp = requests.get(url, timeout=20)
                if resp.status_code == 200:
                    return resp.json()
            except Exception as e:
                logger.warning(f"KEV 수집 실패({url}): {e}")
        return {}

    @staticmethod
    def _count_ransomware(vulns: List[Dict]) -> int:
        return sum(1 for v in vulns
                   if v.get("knownRansomwareCampaignUse", "").lower() == "known")
