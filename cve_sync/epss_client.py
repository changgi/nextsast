"""
epss_client.py — EPSS (Exploit Prediction Scoring System) 클라이언트
매일 갱신 — 향후 30일 악용 확률 예측
"""
import csv, gzip, io, logging, time, urllib.request
from typing import Dict, Generator, List

logger = logging.getLogger(__name__)
EPSS_BASE = "https://epss.cyentia.com"

class EPSSClient:
    """
    EPSS API — 매일 갱신되는 CVE별 악용 확률
    임계치 0.088 = 상위 80~90% 위험도
    """
    def fetch_all_scores(self, date: str = None) -> Generator[List[Dict], None, None]:
        """전체 EPSS 점수 CSV.gz 스트리밍 (수십만 레코드)"""
        url = f"{EPSS_BASE}/epss_scores-current.csv.gz"
        if date:
            url = f"{EPSS_BASE}/epss_scores-{date}.csv.gz"
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"NextSAST-v6"})
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
            csv_data = gzip.decompress(raw).decode("utf-8")
            reader = csv.reader(io.StringIO(csv_data))
            # 첫 줄: 모델 날짜 정보
            next(reader, None)  # 모델 날짜 줄 skip
            # 두 번째 줄: 헤더
            next(reader, None)  # 헤더 줄 skip
            batch = []
            for row in reader:
                if len(row) < 3: continue
                batch.append({
                    "cve_id": row[0],
                    "epss_score": float(row[1]),
                    "epss_percentile": float(row[2]),
                })
                if len(batch) >= 5000:
                    yield batch; batch = []
            if batch: yield batch
        except Exception as e:
            logger.error(f"EPSS 다운로드 실패: {e}")

    def fetch_by_cve(self, cve_ids: List[str]) -> Dict[str, dict]:
        """특정 CVE 목록만 조회 (소규모 업데이트용)"""
        chunk_size = 100
        result = {}
        for i in range(0, len(cve_ids), chunk_size):
            chunk = cve_ids[i:i+chunk_size]
            cve_param = ",".join(chunk)
            url = f"{EPSS_BASE}/api/v1/scores?cves={cve_param}"
            try:
                req = urllib.request.Request(url, headers={"User-Agent":"NextSAST-v6"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    data = __import__("json").loads(r.read())
                for item in data.get("data",[]):
                    result[item["cve"]] = {
                        "epss_score": float(item.get("epss",0)),
                        "epss_percentile": float(item.get("percentile",0)),
                    }
                time.sleep(0.3)
            except Exception as e:
                logger.warning(f"EPSS API 오류: {e}")
        return result
