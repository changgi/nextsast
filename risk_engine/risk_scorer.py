"""
risk_scorer.py — CVSS + EPSS + KEV + LEV 3차원 융합 리스크 점수
문서: CVE_취약점_관리_플랫폼_고도화_방안.docx 3.2절

Dynamic Risk Score = (CVSS_base × W_cvss)
                   + (EPSS_prob × 10 × W_epss)
                   + (KEV_flag × W_kev)
                   + (LEV_score × W_lev)
                   × Asset_Criticality_Weight
"""
import math


class RiskScorer:
    """
    3차원 융합 리스크 점수 산출기

    가중치 설계 (연구 기반):
    - CVSS: 이론적 심각도 (정적)
    - EPSS: 향후 30일 악용 확률 (동적, 매일 갱신)
    - KEV:  실제 야생 익스플로잇 (이진, 최우선)
    - LEV:  과거 통계 악용 확률 (소급 분석)
    """

    # 기본 가중치 (운영자 설정 변경 가능)
    W_CVSS = 0.30
    W_EPSS = 0.35
    W_KEV  = 0.25
    W_LEV  = 0.10

    # 자산 중요도 가중치 (1=낮음 ~ 5=매우 높음)
    DEFAULT_ASSET_WEIGHT = 3.0

    def compute(
        self,
        cvss: float = 0.0,
        epss: float = 0.0,
        kev: bool = False,
        lev: float = 0.0,
        asset_criticality: float = None,
    ) -> float:
        """
        최종 리스크 점수 반환 (0.0 ~ 100.0)

        Args:
            cvss: CVSS v3 기본 점수 (0.0~10.0)
            epss: EPSS 악용 확률 (0.0~1.0)
            kev:  CISA KEV 등재 여부
            lev:  NIST LEV 추정값 (0.0~1.0)
            asset_criticality: 자산 중요도 (1~5, 기본 3)
        """
        if asset_criticality is None:
            asset_criticality = self.DEFAULT_ASSET_WEIGHT

        # KEV는 즉각 최고 우선순위 보정
        kev_val = 10.0 if kev else 0.0

        raw = (
            (cvss * self.W_CVSS) +
            (min(epss * 10, 10.0) * self.W_EPSS) +
            (kev_val * self.W_KEV) +
            (min(lev * 10, 10.0) * self.W_LEV)
        )

        # 자산 중요도 선형 보정 (1→×0.5, 3→×1.0, 5→×1.4)
        criticality_factor = 0.5 + (asset_criticality - 1) * 0.225
        score = raw * criticality_factor * 10.0  # → 0~100

        return min(round(score, 2), 100.0)

    def epss_sigmoid_adjust(self, epss_raw: float) -> float:
        """
        EPSS sigmoid 정규화
        P(exploit) = 1 / (1 + e^(-β₀ + β₁·EPSS))
        극단값 보정용
        """
        try:
            return 1.0 / (1.0 + math.exp(-10.0 * (epss_raw - 0.088)))
        except OverflowError:
            return 1.0 if epss_raw > 0.088 else 0.0

    def batch_score(self, cve_records: list) -> list:
        """다수 CVE 일괄 점수 계산"""
        results = []
        for r in cve_records:
            score = self.compute(
                cvss=r.get("cvss_v3_score", 0.0),
                epss=r.get("epss_score", 0.0),
                kev=bool(r.get("kev_flag", 0)),
                lev=r.get("lev_score", 0.0),
            )
            results.append({**r, "nextsast_risk_score": score})
        return results
