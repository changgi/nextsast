"""
prioritizer.py — CVE 우선순위 의사결정 트리
문서 3.2절 4단계 분류:
  IMMINENT → HIGH → MONITOR → DEFER

SLA 기준:
  IMMINENT: 24~48시간 이내 즉각 차단
  HIGH:     14~30일 이내 조치
  MONITOR:  WAF 등 보완통제 우선, 분기 내 패치
  DEFER:    분기별 정기 패치
"""

EPSS_THRESHOLD = 0.088   # 상위 80~90% 악용 확률 임계치
CVSS_HIGH      = 7.0
CVSS_CRITICAL  = 9.0


class Prioritizer:
    """
    3차원 우선순위 분류기

    Rule 1 (IMMINENT): KEV 등재 = 즉각 차단
    Rule 2 (HIGH):     EPSS ≥ 0.088 AND CVSS ≥ 7.0
    Rule 3 (MONITOR):  높은 EPSS but 낮은 CVSS, 또는 높은 CVSS but 낮은 EPSS
    Rule 4 (DEFER):    그 외 모두
    """

    def classify(
        self,
        cvss: float = 0.0,
        epss: float = 0.0,
        kev: bool = False,
        ransomware: bool = False,
    ) -> str:
        # Rule 1: KEV or 랜섬웨어 캠페인 악용 → 즉각 차단
        if kev or ransomware:
            return "IMMINENT"

        # Rule 2: EPSS 임계치 이상 + CVSS High 이상
        if epss >= EPSS_THRESHOLD and cvss >= CVSS_HIGH:
            return "HIGH"

        # Rule 3: CVSS Critical이지만 EPSS 낮음 (이론적 위협)
        #         또는 EPSS 높지만 CVSS 낮음 (공격 시도는 있음)
        if cvss >= CVSS_CRITICAL and epss < EPSS_THRESHOLD:
            return "MONITOR"
        if epss >= EPSS_THRESHOLD and cvss < CVSS_HIGH:
            return "MONITOR"

        # Rule 4: 나머지
        return "DEFER"

    def get_sla_hours(self, priority: str) -> int:
        """조치 기한 (시간 단위)"""
        return {
            "IMMINENT": 48,
            "HIGH":     30 * 24,    # 30일
            "MONITOR":  90 * 24,    # 분기
            "DEFER":    180 * 24,   # 반기
        }.get(priority, 180 * 24)

    def get_sla_label(self, priority: str) -> str:
        return {
            "IMMINENT": "24~48시간 이내 즉각 조치 (CI 차단)",
            "HIGH":     "14~30일 이내 우선 조치",
            "MONITOR":  "WAF 보완통제 후 분기 내 패치",
            "DEFER":    "분기별 정기 패치 (리소스 여유 시)",
        }.get(priority, "분기 패치")

    def should_block_ci(self, priority: str) -> bool:
        """CI/CD 파이프라인 차단 여부"""
        return priority == "IMMINENT"

    def classify_batch(self, cve_records: list) -> list:
        results = []
        for r in cve_records:
            p = self.classify(
                cvss=r.get("cvss_v3_score", 0.0),
                epss=r.get("epss_score", 0.0),
                kev=bool(r.get("kev_flag", 0)),
                ransomware="Known" in str(r.get("kev_ransomware", "")),
            )
            results.append({**r, "nextsast_priority": p, "sla": self.get_sla_label(p)})
        return results
