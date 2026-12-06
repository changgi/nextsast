"""
risk_engine.py — 3차원 리스크 기반 우선순위 산정 엔진
기획서 섹션 3 완전 구현:
  RiskScore = CVSS×0.30 + EPSS×100×0.30 + KEV×0.25 + Ransomware×0.10 + Asset×0.15

  의사결정 트리 4단계:
    IMMINENT  → KEV 등재 또는 랜섬웨어 연루 → 24~48시간 즉각 조치
    HIGH      → EPSS≥0.088 AND CVSS≥7.0    → 14~30일 우선 조치
    MONITOR   → EPSS↑ 또는 CVSS↑ (둘 다 아님) → 환경 통제 + 추적
    DEFER     → 낮은 EPSS + 낮은 CVSS         → 분기별 정기 패치
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Dict, List

EPSS_THRESHOLD = 0.088   # 기획서 3.2 임계값 (상위 80~90% 백분위)

SLA_HOURS = {
    "IMMINENT": 48,
    "HIGH":     720,    # 30일
    "MONITOR":  2160,   # 90일
    "DEFER":    8760,   # 365일
}


@dataclass
class RiskResult:
    cve_id:        str
    risk_score:    float
    risk_tier:     str          # IMMINENT / HIGH / MONITOR / DEFER
    sla_hours:     int

    # 입력 지표
    cvss_score:    float = 0.0
    cvss_severity: str   = "NONE"
    epss_score:    float = 0.0
    epss_pct:      float = 0.0
    is_kev:        bool  = False
    is_ransomware: bool  = False
    asset_weight:  float = 3.0

    # 컨텍스트
    description:   str  = ""
    cwe_ids:       List[str] = field(default_factory=list)
    kev_action:    str  = ""
    kev_due_date:  str  = ""

    # 판정 근거 (감사 추적용)
    rationale:     str  = ""

    def to_dict(self) -> Dict:
        return asdict(self)


class RiskEngine:
    """
    3차원 CVE 리스크 산정 엔진
    DB 독립 — Finding 딕셔너리를 직접 수신해 점수 반환
    """

    def __init__(self, asset_weight: float = 3.0):
        self.asset_weight = max(1.0, min(5.0, asset_weight))  # 1~5 범위 클램프

    def score(self, cve_data: Dict) -> RiskResult:
        """
        단일 CVE 리스크 점수 계산
        cve_data: DB 또는 API 응답 딕셔너리
        """
        cve_id   = cve_data.get("cve_id", "UNKNOWN")
        cvss     = float(cve_data.get("cvss_v3_score") or cve_data.get("cvss_score") or 0)
        epss     = float(cve_data.get("epss_score") or 0)
        epss_pct = float(cve_data.get("epss_percentile") or 0)
        is_kev   = bool(cve_data.get("is_kev") or cve_data.get("kev") or False)
        ransom_raw = str(cve_data.get("kev_ransomware") or
                         cve_data.get("known_ransomware") or "").lower()
        is_ransom  = ransom_raw == "known"
        sev      = str(cve_data.get("cvss_v3_severity") or "NONE").upper()

        # ── 3차원 융합 공식 ──────────────────────────────
        # w1=0.30 CVSS (이론적 파급력)
        # w2=0.30 EPSS (실제 악용 예측)
        # w3=0.25 KEV  (실제 야생 악용 증거)
        # w4=0.10 랜섬웨어 가중치
        # w5=0.15 자산 중요도
        cvss_norm  = (cvss / 10.0) * 10          # 0~10 정규화
        epss_norm  = min(epss * 100, 10)          # 0~10 정규화 (max 10)
        kev_score  = 10.0 if is_kev else 0.0
        ransom_sc  = 5.0  if is_ransom else 0.0
        asset_sc   = self.asset_weight * 2        # 1~5 → 2~10

        risk_score = (
            cvss_norm * 0.30 +
            epss_norm * 0.30 +
            kev_score * 0.25 +
            ransom_sc * 0.10 +
            asset_sc  * 0.15
        )
        risk_score = round(min(risk_score, 10.0), 4)

        # ── 의사결정 트리 (기획서 3.2) ─────────────────
        if is_kev or is_ransom:
            tier = "IMMINENT"
            rationale = (
                f"CISA KEV 등재={is_kev}, 랜섬웨어={is_ransom} → "
                "즉각 조치 필요 (24~48h SLA)"
            )
        elif epss >= EPSS_THRESHOLD and cvss >= 7.0:
            tier = "HIGH"
            rationale = (
                f"EPSS={epss:.4f}(≥0.088 임계값), CVSS={cvss}(≥7.0) → "
                "공격 도구 성숙, 우선 조치 (14~30일 SLA)"
            )
        elif epss >= EPSS_THRESHOLD or cvss >= 7.0:
            tier = "MONITOR"
            if epss >= EPSS_THRESHOLD:
                rationale = f"EPSS={epss:.4f} 높음, CVSS={cvss} 낮음 → 환경 통제 우선"
            else:
                rationale = f"CVSS={cvss} 높음, EPSS={epss:.4f} 낮음 → 이론적 위협, 추적"
        else:
            tier = "DEFER"
            rationale = (
                f"CVSS={cvss}(낮음), EPSS={epss:.4f}(낮음), KEV=없음 → "
                "분기별 정기 패치 일정"
            )

        return RiskResult(
            cve_id        = cve_id,
            risk_score    = risk_score,
            risk_tier     = tier,
            sla_hours     = SLA_HOURS[tier],
            cvss_score    = cvss,
            cvss_severity = sev,
            epss_score    = epss,
            epss_pct      = epss_pct,
            is_kev        = is_kev,
            is_ransomware = is_ransom,
            asset_weight  = self.asset_weight,
            description   = str(cve_data.get("description_en") or "")[:300],
            cwe_ids       = _parse_json_list(cve_data.get("cwe_ids")),
            kev_action    = str(cve_data.get("kev_action") or ""),
            kev_due_date  = str(cve_data.get("kev_due_date") or ""),
            rationale     = rationale,
        )

    def score_batch(self, cve_list: List[Dict]) -> List[RiskResult]:
        """CVE 목록 일괄 점수 계산 → 리스크 내림차순 정렬"""
        results = [self.score(c) for c in cve_list]
        return sorted(results, key=lambda r: r.risk_score, reverse=True)

    def summarize(self, results: List[RiskResult]) -> Dict:
        """리스크 요약 통계"""
        tiers = {"IMMINENT": 0, "HIGH": 0, "MONITOR": 0, "DEFER": 0}
        for r in results:
            tiers[r.risk_tier] = tiers.get(r.risk_tier, 0) + 1

        top5 = [r.cve_id for r in results[:5]]
        kev_count   = sum(1 for r in results if r.is_kev)
        ransom_count= sum(1 for r in results if r.is_ransomware)

        return {
            "total":          len(results),
            "tier_breakdown": tiers,
            "kev_count":      kev_count,
            "ransomware_count": ransom_count,
            "top5_risk":      top5,
            "epss_high":      sum(1 for r in results if r.epss_score >= EPSS_THRESHOLD),
            "avg_cvss":       round(
                sum(r.cvss_score for r in results) / len(results), 2
            ) if results else 0.0,
            "avg_epss":       round(
                sum(r.epss_score for r in results) / len(results), 4
            ) if results else 0.0,
            "actionable_pct": round(
                (tiers["IMMINENT"] + tiers["HIGH"]) / len(results) * 100, 1
            ) if results else 0.0,
        }


def _parse_json_list(val) -> List[str]:
    if isinstance(val, list):
        return val
    if isinstance(val, str):
        try:
            return json.loads(val)
        except Exception:
            return []
    return []


import json  # noqa: E402 (모듈 하단 import — dataclass 전 의존성 없음)
