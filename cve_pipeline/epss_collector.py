"""
epss_collector.py — EPSS(Exploit Prediction Scoring System) 수집기
기획서 3.1: FIRST.org EPSS API 매일 갱신
  - epss.csv.gz 일괄 다운로드 (~200,000개 CVE 점수)
  - 또는 개별 CVE 조회 API 사용
  - 점수: 0.0~1.0 (30일 내 악용 확률)
  - 임계값 0.088 이상 = High Priority 트리거
"""
from __future__ import annotations
import requests, logging, gzip, io, csv, time
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.epss")

EPSS_CSV_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_THRESHOLD = 0.088  # 기획서 3.2 임계값


class EPSSCollector:
    """EPSS 점수 일괄 동기화"""

    def __init__(self, db: CVEDatabase):
        self.db = db

    def sync_bulk(self) -> Tuple[int, int]:
        """
        전체 EPSS CSV 다운로드 (매일 새벽 실행 권장)
        약 20만개 CVE 점수를 한번에 갱신
        """
        logger.info("EPSS 전체 점수 동기화 시작...")
        sync_id = self.db.begin_sync("EPSS", "FULL")

        try:
            scores = self._download_csv()
            logger.info(f"  EPSS CSV {len(scores):,}건 파싱 완료")

            updated = 0
            batch = []
            for cve_id, score, pct in scores:
                batch.append((cve_id, score, pct))
                if len(batch) >= 5000:
                    for c, s, p in batch:
                        if self.db.update_epss(c, s, p):
                            updated += 1
                    self.db.commit()
                    batch = []

            for c, s, p in batch:
                if self.db.update_epss(c, s, p):
                    updated += 1
            self.db.commit()

            now = datetime.now(timezone.utc).isoformat()
            self.db.finish_sync(sync_id, len(scores), updated, last_mod=now)
            logger.info(f"EPSS 동기화 완료: {updated:,}건 갱신")
            return len(scores), updated

        except Exception as e:
            self.db.finish_sync(sync_id, 0, 0, error=str(e))
            logger.error(f"EPSS 동기화 오류: {e}")
            return 0, 0

    def query_single(self, cve_id: str) -> Dict:
        """단일 CVE EPSS 점수 조회"""
        try:
            resp = requests.get(EPSS_API_URL, params={"cve": cve_id}, timeout=10)
            if resp.status_code == 200:
                data = resp.json().get("data", [])
                if data:
                    score = float(data[0].get("epss", 0))
                    pct   = float(data[0].get("percentile", 0))
                    self.db.update_epss(cve_id, score, pct)
                    self.db.commit()
                    return {"cve_id": cve_id, "epss": score, "percentile": pct}
        except Exception as e:
            logger.warning(f"EPSS 단일 조회 오류({cve_id}): {e}")
        return {"cve_id": cve_id, "epss": 0.0, "percentile": 0.0}

    def query_batch(self, cve_ids: List[str]) -> Dict[str, float]:
        """최대 100개 배치 조회"""
        result = {}
        for i in range(0, len(cve_ids), 100):
            batch = cve_ids[i:i+100]
            try:
                resp = requests.get(
                    EPSS_API_URL,
                    params={"cve": ",".join(batch), "limit": 100},
                    timeout=15
                )
                if resp.status_code == 200:
                    for item in resp.json().get("data", []):
                        cid   = item.get("cve", "")
                        score = float(item.get("epss", 0))
                        pct   = float(item.get("percentile", 0))
                        result[cid] = score
                        self.db.update_epss(cid, score, pct)
            except Exception as e:
                logger.warning(f"EPSS 배치 오류: {e}")
            time.sleep(0.5)
        self.db.commit()
        return result

    def _download_csv(self) -> List[Tuple[str, float, float]]:
        """EPSS CSV.GZ 다운로드 파싱"""
        resp = requests.get(EPSS_CSV_URL, timeout=60, stream=True)
        resp.raise_for_status()

        content = b""
        for chunk in resp.iter_content(65536):
            content += chunk

        scores = []
        with gzip.open(io.BytesIO(content), "rt", encoding="utf-8") as gz:
            reader = csv.reader(gz)
            for row in reader:
                if len(row) < 3 or not row[0].startswith("CVE-"):
                    continue
                try:
                    cve_id = row[0].strip()
                    score  = float(row[1])
                    pct    = float(row[2])
                    scores.append((cve_id, score, pct))
                except (ValueError, IndexError):
                    continue
        return scores
