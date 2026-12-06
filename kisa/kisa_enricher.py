"""
kisa_enricher.py — KISA 공지 ↔ CVE DB 교차 보강 엔진
=====================================================
KISA 보안공지에서 수집한 한국어 취약점 정보를 NVD/EPSS/KEV와 교차 매핑:
  ① KISA 공지의 CVE ID → NVD에서 CVSS/EPSS/KEV 데이터 주입
  ② CVE DB의 CVE → 연관 KISA 공지 존재 여부 역방향 매핑
  ③ 한국영향도(kr_impact_score) + EPSS + KEV → 한국 우선순위 점수 산정
  ④ 사이버위기 경보단계 연동 → 경계/심각 시 전체 리스크 부스트

한국 특화 리스크 공식 (기존 NVD 3차원 공식 확장):
  KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20

  AlertBoost:  정상=1.0 / 관심=1.05 / 주의=1.10 / 경계=1.20 / 심각=1.35
  KR_Impact:   0~10 (한글 제품/기관 키워드 기반)
"""
from __future__ import annotations
import logging, re
from datetime import datetime, timezone
from typing import Dict, List
from cve_pipeline.cve_db import CVEDatabase
from kisa.kisa_db import get_cve_notices, get_current_alert

logger = logging.getLogger("nextsast.kisa_enricher")

# 경보단계 리스크 부스트 계수
ALERT_BOOST = {
    "정상": 1.00, "관심": 1.05,
    "주의": 1.10, "경계": 1.20, "심각": 1.35,
}

# KISA 긴급도 → 한국 SLA 단축 (시간)
KISA_SLA_OVERRIDE = {
    "EMERGENCY": 24,   # 24시간 즉각 조치
    "URGENT":    168,  # 7일
    "NORMAL":    None, # 기존 SLA 유지
}


class KISAEnricher:
    """KISA 공지 ↔ CVE DB 교차 보강"""

    def __init__(self, db: CVEDatabase):
        self.db   = db
        self.conn = db._conn

    # ─── CVE → KISA 공지 역방향 보강 ─────────────────────
    def enrich_cve_with_kisa(self, cve_id: str) -> Dict:
        """
        NVD CVE에 KISA 한국 컨텍스트 주입
        반환: KISA 공지 목록, 한국영향도, 권장 SLA
        """
        notices = get_cve_notices(self.conn, cve_id)
        if not notices:
            return {"kisa_notices": [], "kr_impact": 0, "kisa_sla": None}

        # 한국영향도 최대값
        kr_impact = max((n.get("kr_impact_score", 0) for n in notices), default=0)

        # 긴급도 최고값
        urgency_order = {"EMERGENCY": 3, "URGENT": 2, "NORMAL": 1}
        top_urgency = max(notices, key=lambda n: urgency_order.get(n.get("urgency","NORMAL"), 1))
        kisa_sla = KISA_SLA_OVERRIDE.get(top_urgency.get("urgency", "NORMAL"))

        return {
            "kisa_notices": notices,
            "kr_impact":    kr_impact,
            "kisa_sla":     kisa_sla,
            "urgency":      top_urgency.get("urgency", "NORMAL"),
            "latest_notice_date": notices[0].get("pub_date", "") if notices else "",
        }

    # ─── 한국 우선순위 점수 산정 ──────────────────────────
    def calc_kr_risk_score(
        self,
        base_risk_score: float,
        kr_impact:       int,
        alert_level:     str = "정상",
    ) -> Dict:
        """
        기존 3차원 리스크 점수 + 한국 컨텍스트 보강
        기획서 확장 공식: KR_RiskScore = base × AlertBoost + KR_Impact × 0.20
        """
        boost       = ALERT_BOOST.get(alert_level, 1.0)
        kr_contrib  = (kr_impact / 10.0) * 10 * 0.20
        kr_score    = min(base_risk_score * boost + kr_contrib, 10.0)
        kr_score    = round(kr_score, 4)

        # 티어 재산정
        if kr_score >= 8.5:
            tier = "IMMINENT"
        elif kr_score >= 6.5:
            tier = "HIGH"
        elif kr_score >= 4.0:
            tier = "MONITOR"
        else:
            tier = "DEFER"

        return {
            "base_risk_score": base_risk_score,
            "kr_risk_score":   kr_score,
            "alert_boost":     boost,
            "kr_impact":       kr_impact,
            "kr_tier":         tier,
            "alert_level":     alert_level,
        }

    # ─── KISA 공지 일괄 CVE 교차 매핑 ────────────────────
    def map_all_kisa_cves(self) -> int:
        """
        DB의 미매핑 KISA 공지 전체를 CVE 테이블과 교차 매핑
        kisa_notice.cve_ids → cve 테이블에 kisa_notice_id 기록
        """
        rows = self.conn.execute("""
            SELECT id, ntt_id, cve_ids, kr_impact_score, urgency, pub_date
            FROM kisa_notice
            WHERE cve_ids != '' AND mapped_to_nvd = 0
        """).fetchall()

        mapped = 0
        for row in rows:
            ntt_id    = row["ntt_id"]
            cve_list  = [c.strip() for c in (row["cve_ids"] or "").split(",") if c.strip()]
            kr_impact = row["kr_impact_score"] or 0
            urgency   = row["urgency"] or "NORMAL"

            for cve_id in cve_list:
                if not re.match(r'^CVE-\d{4}-\d{4,7}$', cve_id):
                    continue
                # CVE 테이블에 KISA 연동 마킹
                self.conn.execute("""
                    UPDATE cve SET
                        kisa_notice_id   = ?,
                        kisa_pub_date    = ?,
                        kisa_urgency     = ?,
                        kr_impact_score  = MAX(COALESCE(kr_impact_score,0), ?)
                    WHERE cve_id = ?
                """, (ntt_id, row["pub_date"], urgency, kr_impact, cve_id))

                # CVE 없으면 KISA 소스로 신규 삽입
                self.conn.execute("""
                    INSERT INTO cve (cve_id, data_source, kisa_notice_id,
                        kisa_pub_date, kisa_urgency, kr_impact_score, nvd_last_sync)
                    VALUES (?, 'KISA', ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        kisa_notice_id = excluded.kisa_notice_id,
                        kisa_pub_date  = excluded.kisa_pub_date,
                        kisa_urgency   = excluded.kisa_urgency,
                        kr_impact_score= MAX(COALESCE(cve.kr_impact_score,0),
                                             excluded.kr_impact_score),
                        data_source    = CASE
                            WHEN cve.data_source='NVD' THEN 'NVD+KISA'
                            ELSE cve.data_source END
                """, (cve_id, ntt_id, row["pub_date"], urgency, kr_impact,
                      datetime.now(timezone.utc).isoformat()))
                mapped += 1

            # 매핑 완료 마킹
            self.conn.execute(
                "UPDATE kisa_notice SET mapped_to_nvd=1 WHERE id=?", (row["id"],)
            )

        self.conn.commit()
        logger.info(f"KISA-CVE 교차 매핑 완료: {mapped}건")
        return mapped

    # ─── 경보단계 연동 리스크 재계산 ─────────────────────
    def apply_alert_boost(self, alert_level: str = None) -> int:
        """
        현재 경보단계를 모든 CVE 리스크 점수에 반영
        경계/심각 시 IMMINENT/HIGH 수가 급증 → 담당자 즉시 알림 트리거
        """
        if alert_level is None:
            alert = get_current_alert(self.conn)
            alert_level = alert.get("level", "정상")

        boost = ALERT_BOOST.get(alert_level, 1.0)
        if boost == 1.0:
            logger.info(f"경보단계 '{alert_level}' — 부스트 없음 (×1.0)")
            return 0

        logger.info(f"경보단계 '{alert_level}' 부스트 ×{boost} 적용 중...")

        # risk_score * boost + kr_impact * 0.20 재계산
        updated = self.conn.execute("""
            UPDATE cve SET
                kr_risk_score = MIN(
                    ROUND(risk_score * ? + COALESCE(kr_impact_score,0)/10.0 * 2.0, 4),
                    10.0
                ),
                risk_tier = CASE
                    WHEN MIN(risk_score * ?, 10.0) >= 8.5 THEN 'IMMINENT'
                    WHEN MIN(risk_score * ?, 10.0) >= 6.5 THEN 'HIGH'
                    WHEN MIN(risk_score * ?, 10.0) >= 4.0 THEN 'MONITOR'
                    ELSE 'DEFER'
                END
            WHERE risk_score > 0
        """, (boost, boost, boost, boost)).rowcount
        self.conn.commit()
        logger.info(f"리스크 점수 부스트 완료: {updated:,}건")
        return updated

    # ─── KISA 긴급 공지 알림 판단 ────────────────────────
    def get_action_required(self, days: int = 7) -> List[Dict]:
        """
        최근 N일 내 EMERGENCY/URGENT 공지 중 미조치 CVE 목록
        NextSAST 대시보드 핵심 알림 피드
        """
        rows = self.conn.execute("""
            SELECT n.title, n.pub_date, n.channel_name, n.link,
                   n.products, n.cve_ids, n.urgency, n.kr_impact_score,
                   n.action
            FROM kisa_notice n
            WHERE n.pub_date >= date('now', ?)
              AND n.urgency IN ('EMERGENCY', 'URGENT')
              AND n.cve_ids != ''
            ORDER BY
                CASE n.urgency WHEN 'EMERGENCY' THEN 0 ELSE 1 END,
                n.pub_date DESC
            LIMIT 30
        """, (f"-{days} days",)).fetchall()

        result = []
        for r in rows:
            cve_list = [c.strip() for c in (r["cve_ids"] or "").split(",") if c.strip()]
            entry = dict(r)
            entry["cve_list"]   = cve_list
            entry["cve_count"]  = len(cve_list)
            entry["products_list"] = [p.strip() for p in (r["products"] or "").split(",") if p.strip()]
            result.append(entry)

        return result
