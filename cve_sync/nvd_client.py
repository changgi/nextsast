"""
nvd_client.py — NVD API v2 클라이언트
337,283+ CVE 전체 수집 + 120일 윈도우 증분 업데이트
"""
import time
import logging
import urllib.request
import urllib.parse
import json
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Tuple, Generator

logger = logging.getLogger(__name__)

NVD_BASE       = "https://services.nvd.nist.gov/rest/json"
NVD_CVE_EP     = f"{NVD_BASE}/cves/2.0"
NVD_CPE_EP     = f"{NVD_BASE}/cpematch/2.0"
PAGE_SIZE      = 2000        # NVD 최대 허용
RATE_DELAY     = 0.6         # API Key 없을 때 6초, 있을 때 0.6초
MAX_WINDOW_DAYS = 120        # NVD 정책: 증분 최대 120일


class NVDClient:
    """
    NVD API v2 클라이언트
    - 전체 동기화: 2,000건씩 페이지네이션으로 337K+ CVE 수집
    - 증분 업데이트: lastModStartDate/lastModEndDate (최대 120일 윈도우)
    - KEV 필터: ?hasKev 파라미터로 즉각 조치 대상만 별도 수집 가능
    """

    def __init__(self, api_key: str = None):
        self.api_key = api_key
        self.delay = 0.6 if api_key else 6.0   # API Key 있으면 속도 10배
        logger.info(f"NVD 클라이언트 초기화 (API Key: {'있음' if api_key else '없음'})")

    def _make_headers(self) -> dict:
        h = {"User-Agent": "NextSAST-v7.1 CVE Sync Engine"}
        if self.api_key:
            h["apiKey"] = self.api_key
        return h

    def _get(self, url: str, params: dict = None) -> dict:
        """HTTP GET with 재시도 로직"""
        if params:
            # + → %2B URL 인코딩 (NVD 날짜 파라미터 필수)
            qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
            url = f"{url}?{qs}"

        for attempt in range(3):
            try:
                req = urllib.request.Request(url, headers=self._make_headers())
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception as e:
                wait = (attempt + 1) * 5
                logger.warning(f"NVD API 오류 (시도 {attempt+1}/3): {e} → {wait}s 후 재시도")
                time.sleep(wait)
        raise RuntimeError(f"NVD API 실패: {url}")

    # ── 날짜 윈도우 분할 (120일 제한 준수) ────────────────────────
    @staticmethod
    def split_date_windows(start: datetime, end: datetime) -> List[Tuple[datetime, datetime]]:
        """
        start ~ end 구간을 MAX_WINDOW_DAYS 단위로 분할
        NVD API 정책: lastModStartDate ~ lastModEndDate 최대 120일
        """
        windows = []
        cur = start
        while cur < end:
            nxt = min(cur + timedelta(days=MAX_WINDOW_DAYS), end)
            windows.append((cur, nxt))
            cur = nxt
        return windows

    @staticmethod
    def _fmt_date(dt: datetime) -> str:
        """ISO-8601 UTC (NVD 요구 형식, + → %2B는 urlencode가 처리)"""
        return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "+00:00"

    # ── 전체 동기화 (Full Sync) ────────────────────────────────────
    def full_sync_generator(self) -> Generator[List[Dict], None, None]:
        """
        NVD 전체 CVE 스트리밍 제너레이터
        2,000건씩 청크를 yield → 호출자가 DB 저장
        총 337,283+ 건, API Key 없으면 ~30시간 소요 (rate limit)
        """
        start_idx = 0
        total = None
        fetched = 0
        logger.info("NVD 전체 동기화 시작...")

        while True:
            params = {
                "startIndex": start_idx,
                "resultsPerPage": PAGE_SIZE
            }
            data = self._get(NVD_CVE_EP, params)
            if total is None:
                total = data.get("totalResults", 0)
                logger.info(f"전체 CVE 수: {total:,}개")

            items = data.get("vulnerabilities", [])
            if not items:
                break

            records = [self._parse_cve(item) for item in items]
            yield records

            fetched += len(items)
            logger.info(f"진행: {fetched:,}/{total:,} ({fetched/total*100:.1f}%)")

            if fetched >= total:
                break
            start_idx += PAGE_SIZE
            time.sleep(self.delay)

        logger.info(f"전체 동기화 완료: {fetched:,}건")

    # ── 증분 업데이트 ─────────────────────────────────────────────
    def incremental_sync_generator(
        self, last_sync: datetime, now: datetime = None
    ) -> Generator[List[Dict], None, None]:
        """
        마지막 동기화 시점 이후 변경된 CVE만 수집
        120일 윈도우 자동 분할
        """
        if now is None:
            now = datetime.now(timezone.utc)

        windows = self.split_date_windows(last_sync, now)
        logger.info(f"증분 동기화: {len(windows)}개 윈도우 "
                    f"({last_sync.date()} ~ {now.date()})")

        for win_start, win_end in windows:
            logger.info(f"  윈도우: {win_start.date()} ~ {win_end.date()}")
            start_idx = 0

            while True:
                params = {
                    "startIndex": start_idx,
                    "resultsPerPage": PAGE_SIZE,
                    "lastModStartDate": self._fmt_date(win_start),
                    "lastModEndDate":   self._fmt_date(win_end),
                }
                data = self._get(NVD_CVE_EP, params)
                items = data.get("vulnerabilities", [])

                if not items:
                    break

                records = [self._parse_cve(item) for item in items]
                yield records

                total_in_window = data.get("totalResults", 0)
                start_idx += PAGE_SIZE
                if start_idx >= total_in_window:
                    break
                time.sleep(self.delay)

    # ── KEV 등재 CVE 전용 수집 ────────────────────────────────────
    def fetch_kev_cves(self) -> List[Dict]:
        """?hasKev 파라미터: KEV 등재 CVE만 즉시 필터링 수집"""
        logger.info("KEV 등재 CVE 전용 수집...")
        records = []
        start_idx = 0

        while True:
            params = {
                "startIndex": start_idx,
                "resultsPerPage": PAGE_SIZE,
                "hasKev": ""   # 값 없이 파라미터 존재만으로 필터링
            }
            data = self._get(NVD_CVE_EP, params)
            items = data.get("vulnerabilities", [])
            if not items:
                break
            records.extend(self._parse_cve(item) for item in items)
            total = data.get("totalResults", 0)
            start_idx += PAGE_SIZE
            if start_idx >= total:
                break
            time.sleep(self.delay)

        logger.info(f"KEV CVE 수집 완료: {len(records)}건")
        return records

    # ── NVD 응답 파싱 ─────────────────────────────────────────────
    def _parse_cve(self, raw: dict) -> dict:
        """NVD API v2 응답 → CVEDatabase 레코드 변환"""
        cve = raw.get("cve", {})
        cve_id = cve.get("id", "")

        # 설명 (한국어 우선 → 영어)
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "ko":
                desc = d.get("value", ""); break
        if not desc:
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", ""); break

        # CVSS v3/v2 점수
        metrics = cve.get("metrics", {})
        cvss3 = 0.0; cvss3_vec = ""; cvss2 = 0.0; severity = "NONE"

        for key in ("cvssMetricV31", "cvssMetricV30"):
            lst = metrics.get(key, [])
            if lst:
                m = lst[0].get("cvssData", {})
                cvss3 = m.get("baseScore", 0.0)
                cvss3_vec = m.get("vectorString", "")
                severity = m.get("baseSeverity", "NONE").upper()
                break

        lst2 = metrics.get("cvssMetricV2", [])
        if lst2:
            cvss2 = lst2[0].get("cvssData", {}).get("baseScore", 0.0)

        if not severity or severity == "NONE":
            if cvss3 >= 9.0: severity = "CRITICAL"
            elif cvss3 >= 7.0: severity = "HIGH"
            elif cvss3 >= 4.0: severity = "MEDIUM"
            elif cvss3 > 0.0: severity = "LOW"

        # CWE
        cwe_ids = []
        for w in cve.get("weaknesses", []):
            for wd in w.get("description", []):
                v = wd.get("value", "")
                if v.startswith("CWE-"):
                    cwe_ids.append(v)

        # CPE 매핑
        cpe_list = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable"):
                        cpe_list.append({
                            "criteria": match.get("criteria",""),
                            "versionStartIncluding": match.get("versionStartIncluding"),
                            "versionStartExcluding": match.get("versionStartExcluding"),
                            "versionEndIncluding": match.get("versionEndIncluding"),
                            "versionEndExcluding": match.get("versionEndExcluding"),
                        })

        # 참조
        refs = [r.get("url","") for r in cve.get("references", [])]

        return {
            "cve_id": cve_id,
            "source": "NVD",
            "state": cve.get("vulnStatus", "ANALYZED"),
            "description": desc[:2000],
            "cvss_v3_score": cvss3,
            "cvss_v3_vector": cvss3_vec,
            "cvss_v2_score": cvss2,
            "cvss_severity": severity,
            "cwe_ids": json.dumps(list(set(cwe_ids))),
            "cpe_match_json": json.dumps(cpe_list[:50]),
            "references_json": json.dumps(refs[:20]),
            "published": cve.get("published",""),
            "last_modified": cve.get("lastModified",""),
            "kev_flag": 0,
            "epss_score": 0.0,
            "epss_percentile": 0.0,
            "nextsast_priority": "DEFER",
            "nextsast_risk_score": 0.0,
        }
