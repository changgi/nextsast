"""
risk_engine.py — 3차원 리스크 우선순위 산정 엔진
기획서 섹션 3 완전 구현:
  CVSS × EPSS × KEV/LEV 융합 공식
  4단계 의사결정 트리: IMMINENT / HIGH / MONITOR / DEFER
  SLA 자동 부여 + Asset Criticality 가중치
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional, Dict
from cve_pipeline.cve_db import CVEDatabase

# 기획서 3.2: SLA 정의
SLA_HOURS = {
    "IMMINENT": 48,    # 24~48시간 이내
    "HIGH":     720,   # 30일 이내
    "MONITOR":  2160,  # 90일 (분기 모니터)
    "DEFER":    8760,  # 365일 (연간 정기패치)
}

TIER_LABEL = {
    "IMMINENT": "🔴 즉각 조치 (48h)",
    "HIGH":     "🟠 우선 조치 (30d)",
    "MONITOR":  "🟡 모니터링 (분기)",
    "DEFER":    "🟢 지연 가능 (연간)",
}


@dataclass
class RiskScore:
    cve_id:        str
    cvss:          float
    epss:          float
    epss_pct:      float
    is_kev:        bool
    is_ransomware: bool
    asset_weight:  float        # 1~5 (자산 중요도)
    composite:     float = 0.0  # 최종 융합 점수
    tier:          str   = "DEFER"
    sla_hours:     int   = 8760
    tier_label:    str   = ""
    justification: str   = ""

    def __post_init__(self):
        self.composite  = self._compute()
        self.tier       = self._classify()
        self.sla_hours  = SLA_HOURS[self.tier]
        self.tier_label = TIER_LABEL[self.tier]
        self.justification = self._explain()

    def _compute(self) -> float:
        """
        기획서 3.2 동적 리스크 공식:
          Score = CVSS×0.30 + EPSS_norm×0.30 + KEV×0.25 + Ransomware×0.10 + Asset×0.05
        """
        epss_norm   = min(self.epss * 100, 10.0)  # 0~10 정규화
        kev_score   = 10.0 if self.is_kev else 0.0
        ransom_score= 5.0  if self.is_ransomware else 0.0
        asset_norm  = self.asset_weight * 2.0     # 1~5 → 2~10

        score = (
            self.cvss        * 0.30 +
            epss_norm        * 0.30 +
            kev_score        * 0.25 +
            ransom_score     * 0.10 +
            asset_norm       * 0.05
        )
        return round(score, 4)

    def _classify(self) -> str:
        """
        기획서 3.2 의사결정 트리 4단계:
        1. IMMINENT: KEV 등재 OR 랜섬웨어 캠페인 악용
        2. HIGH:     EPSS≥0.088 AND CVSS≥7.0
        3. MONITOR:  EPSS≥0.088 OR CVSS≥7.0
        4. DEFER:    나머지
        """
        if self.is_kev or self.is_ransomware:
            return "IMMINENT"
        if self.epss >= 0.088 and self.cvss >= 7.0:
            return "HIGH"
        if self.epss >= 0.088 or self.cvss >= 7.0:
            return "MONITOR"
        return "DEFER"

    def _explain(self) -> str:
        reasons = []
        if self.is_kev:
            reasons.append("CISA KEV 등재(실제 악용 확인)")
        if self.is_ransomware:
            reasons.append("랜섬웨어 캠페인 악용 확인")
        if self.epss >= 0.088:
            reasons.append(f"EPSS {self.epss:.3f} (상위 {(1-self.epss_pct)*100:.0f}% 고위험)")
        if self.cvss >= 9.0:
            reasons.append(f"CVSS {self.cvss} CRITICAL")
        elif self.cvss >= 7.0:
            reasons.append(f"CVSS {self.cvss} HIGH")
        return "; ".join(reasons) or "낮은 위험도"

    def to_dict(self) -> Dict:
        return {
            "cve_id":        self.cve_id,
            "cvss":          self.cvss,
            "epss":          self.epss,
            "epss_pct":      self.epss_pct,
            "is_kev":        self.is_kev,
            "is_ransomware": self.is_ransomware,
            "asset_weight":  self.asset_weight,
            "composite":     self.composite,
            "tier":          self.tier,
            "sla_hours":     self.sla_hours,
            "tier_label":    self.tier_label,
            "justification": self.justification,
        }


class RiskEngine:
    """CVE DB 전체 리스크 점수 일괄 계산 + 재계산"""

    def __init__(self, db: CVEDatabase):
        self.db = db

    def compute_all(self, asset_weight: float = 3.0) -> Dict:
        """전체 CVE 리스크 점수 재계산"""
        rows = self.db._conn.execute("""
            SELECT cve_id, cvss_v3_score, epss_score, epss_percentile,
                   is_kev, kev_ransomware
            FROM cve
        """).fetchall()

        counts = {"IMMINENT": 0, "HIGH": 0, "MONITOR": 0, "DEFER": 0}
        for row in rows:
            rs = RiskScore(
                cve_id        = row["cve_id"],
                cvss          = float(row["cvss_v3_score"] or 0),
                epss          = float(row["epss_score"] or 0),
                epss_pct      = float(row["epss_percentile"] or 0),
                is_kev        = bool(row["is_kev"]),
                is_ransomware = str(row["kev_ransomware"] or "").lower() == "known",
                asset_weight  = asset_weight,
            )
            self.db._conn.execute("""
                UPDATE cve SET risk_score=?, risk_tier=?, asset_weight=?
                WHERE cve_id=?
            """, (rs.composite, rs.tier, rs.asset_weight, rs.cve_id))
            counts[rs.tier] += 1

        self.db.commit()
        return {
            "total":    sum(counts.values()),
            "by_tier":  counts,
            "asset_weight_applied": asset_weight,
        }

    def score_single(self, cve_id: str, asset_weight: float = 3.0) -> Optional[RiskScore]:
        """단일 CVE 리스크 점수 계산"""
        row = self.db._conn.execute("""
            SELECT cve_id, cvss_v3_score, epss_score, epss_percentile,
                   is_kev, kev_ransomware
            FROM cve WHERE cve_id=?
        """, (cve_id,)).fetchone()
        if not row:
            return None
        return RiskScore(
            cve_id        = row["cve_id"],
            cvss          = float(row["cvss_v3_score"] or 0),
            epss          = float(row["epss_score"] or 0),
            epss_pct      = float(row["epss_percentile"] or 0),
            is_kev        = bool(row["is_kev"]),
            is_ransomware = str(row["kev_ransomware"] or "").lower() == "known",
            asset_weight  = asset_weight,
        )

    def get_top_threats(self, limit: int = 20) -> list[Dict]:
        """상위 위협 CVE 목록 (IMMINENT 우선)"""
        rows = self.db._conn.execute("""
            SELECT c.cve_id, c.cvss_v3_score, c.cvss_v3_severity,
                   c.epss_score, c.epss_percentile, c.is_kev,
                   c.kev_ransomware, c.risk_score, c.risk_tier,
                   c.description_en, c.published,
                   k.vendor_project, k.product, k.due_date, k.required_action
            FROM cve c
            LEFT JOIN kev k ON c.cve_id = k.cve_id
            ORDER BY
                CASE c.risk_tier
                    WHEN 'IMMINENT' THEN 0
                    WHEN 'HIGH'     THEN 1
                    WHEN 'MONITOR'  THEN 2
                    ELSE 3
                END,
                c.risk_score DESC
            LIMIT ?
        """, (limit,)).fetchall()

        result = []
        for r in rows:
            d = dict(r)
            d["tier_label"]  = TIER_LABEL.get(d["risk_tier"], "")
            d["sla_hours"]   = SLA_HOURS.get(d["risk_tier"], 8760)
            result.append(d)
        return result
