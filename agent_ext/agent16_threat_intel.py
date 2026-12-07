"""
agent_ext/agent16_threat_intel.py
NextSAST v7.1 — Agent-16: Threat Intelligence Fusion (위협 인텔리전스 통합)

역할:
  - 전 세계 33개국 취약점 피드 자동 수집
  - 대한민국 8개 정부기관 보안 정보 수집
  - KISA 경보단계 자동 반영 (KR Risk Score)
  - CVE ↔ 코드 취약점 자동 매핑
  - CISA KEV(악용 확인 취약점) 우선순위 처리
  - 취약 의존성 ↔ 실제 악용 CVE 교차 검증
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class Agent16ThreatIntel:
    """
    AI 에이전트 16 — Threat Intelligence Fusion

    글로벌 위협 인텔리전스와 로컬 취약점 스캔 결과 교차 검증
    """

    AGENT_ID   = "agent-16"
    AGENT_NAME = "Threat Intel Fusion"
    VERSION    = "7.1"

    # 한국 특화 위협 우선순위
    KR_PRIORITY_RULES = [
        {
            "condition": "kisa_alert_level IN ('경계','심각')",
            "boost":     1.35,
            "reason":    "KISA 경보단계 경계/심각 — 국내 위협 격상",
        },
        {
            "condition": "cve IN KEV AND kr_sector IN ('금융','공공','의료')",
            "boost":     1.50,
            "reason":    "KEV 악용 + 국내 핵심 인프라 — 즉각 조치",
        },
        {
            "condition": "pipc_recent_penalty AND pii_exposed",
            "boost":     2.0,
            "reason":    "PIPC 최근 처분 + PII 노출 — 과징금 위험",
        },
    ]

    def run(self, findings: List[Dict] = None,
            scan_path: str = None,
            options: Dict = None) -> Dict:
        """에이전트 16 실행"""
        start   = time.time()
        options = options or {}
        findings = findings or []
        # offline=True — 외부 피드 네트워크 수집 없이 로컬 DB/기본값만 사용 (테스트·CI용)
        offline = bool(options.get("offline"))

        print(f"  [{self.AGENT_ID}] {self.AGENT_NAME} 시작...")

        result = {
            "agent":          self.AGENT_ID,
            "agent_name":     self.AGENT_NAME,
            "agent_findings": [],
            "intel_summary":  {},
            "cve_matches":    [],
            "kev_critical":   [],
            "kr_gov_alerts":  [],
            "risk_scores":    {},
            "elapsed_sec":    0,
        }

        try:
            # 1. 글로벌 취약점 피드 수집 (증분)
            intel_result = {} if offline else self._collect_intel(options)
            intel_result["offline"] = offline
            result["intel_summary"] = intel_result

            # 2. KISA 경보단계 확인
            kisa_alert = ({"level": "정상", "boost": 1.0}
                          if offline else self._get_kisa_alert())
            result["intel_summary"]["kisa_alert"] = kisa_alert

            # 3. 코드 스캔 결과의 CVE와 KEV 교차 검증
            if findings:
                cve_matches = self._match_cve_kev(findings)
                result["cve_matches"]  = cve_matches["matches"]
                result["kev_critical"] = cve_matches["kev_list"]
                result["agent_findings"].extend(
                    self._cve_to_findings(cve_matches))

            # 4. 정부기관 최신 보안 공지 수집
            kr_gov_result = {} if offline else self._collect_kr_gov(options)
            result["kr_gov_alerts"] = kr_gov_result.get("recent_decisions", [])

            # 5. 위험도 재계산 (KR Risk Score 적용)
            if findings:
                boosted = self._apply_kr_risk(
                    findings, kisa_alert, result["kev_critical"])
                result["risk_scores"] = boosted
                result["agent_findings"].extend(
                    self._risk_to_findings(boosted))

        except Exception as e:
            logger.error("[agent-16] 오류: %s", e)
            result["error"] = str(e)

        result["elapsed_sec"] = round(time.time() - start, 3)
        logger.info("[agent-16] 완료: findings=%d, kev=%d (%.1fs)",
                    len(result["agent_findings"]),
                    len(result["kev_critical"]),
                    result["elapsed_sec"])
        return result

    # ── 글로벌 인텔 수집 ────────────────────────────────────────────────────────
    def _collect_intel(self, options: Dict) -> Dict:
        """글로벌 취약점 피드 증분 수집"""
        try:
            from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
            c = GlobalVulnCollector()
            priority = options.get("intel_priority", 2)
            result = c.collect_all(priority_max=priority)
            stats  = c.stats()
            return {
                "new_items":      result.get("total_new", 0),
                "total_items":    stats.get("total_items", 0),
                "exploited":      stats.get("exploited_total", 0),
                "feeds":          result.get("feeds_attempted", 0),
            }
        except Exception as e:
            logger.debug("글로벌 인텔 수집 오류: %s", e)
            return {}

    # ── KISA 경보단계 ───────────────────────────────────────────────────────────
    def _get_kisa_alert(self) -> Dict:
        """KISA 현재 경보단계 + AlertBoost 계수"""
        try:
            from global_intel.collectors.kisa_collector_v2 import KISACollectorV2
            c = KISACollectorV2()
            level, boost = c.get_current_alert()
            return {"level": level, "boost": boost}
        except Exception:
            return {"level": "정상", "boost": 1.0}

    # ── CVE ↔ KEV 매핑 ──────────────────────────────────────────────────────────
    def _match_cve_kev(self, findings: List[Dict]) -> Dict:
        """
        코드 스캔 결과의 CVE 태그와 CISA KEV(악용 확인 취약점) 매핑
        KEV에 있는 CVE는 즉각 조치 필요
        """
        try:
            from global_intel.collectors.global_vuln_collector import GlobalVulnCollector
            gc = GlobalVulnCollector()
            kev_items = gc.get_exploited(days=365)
            kev_cves  = {
                cve for item in kev_items
                for cve in json.loads(item.get("cve_ids","[]") or "[]")
            }
        except Exception:
            kev_cves = set()

        matches  = []
        kev_list = []

        for f in findings:
            cwe_ids = f.get("cwe_ids", [])
            tags    = " ".join(f.get("tags", []))
            rule_id = f.get("rule_id", "")

            # CVE 태그 추출
            import re
            cves = re.findall(r'CVE-\d{4}-\d{4,7}', tags + rule_id)
            for cve in cves:
                if cve in kev_cves:
                    kev_list.append({
                        "cve":        cve,
                        "rule_id":    rule_id,
                        "severity":   "CRITICAL",
                        "reason":     "CISA KEV — 실제 악용 확인 취약점",
                        "original_severity": f.get("severity",""),
                    })
                    matches.append({"cve": cve, "rule_id": rule_id,
                                    "in_kev": True})
                else:
                    matches.append({"cve": cve, "rule_id": rule_id,
                                    "in_kev": False})

        return {"matches": matches[:50], "kev_list": kev_list[:20]}

    def _cve_to_findings(self, cve_result: Dict) -> List[Dict]:
        findings = []
        for kev in cve_result.get("kev_list", []):
            findings.append({
                "rule_id":     f"INTEL-KEV-{kev['cve'].replace('-','_')}",
                "severity":    "CRITICAL",
                "category":    "ThreatIntelKEV",
                "message":     (f"{kev['cve']} — {kev['reason']} "
                                f"(원래 심각도: {kev['original_severity']})"),
                "source_tool": "agent-16-threat-intel",
                "isms_p_control": "2.11.1",
                "cve_id":      kev["cve"],
                "law_refs":    ["정보통신기반보호법 제9조"],
            })
        return findings

    # ── 정부기관 수집 ───────────────────────────────────────────────────────────
    def _collect_kr_gov(self, options: Dict) -> Dict:
        """한국 정부기관 보안 정보 증분 수집"""
        try:
            from global_intel.collectors.kr_gov.kr_gov_collector import (
                KRGovCollector
            )
            c = KRGovCollector()
            # 우선순위 높은 기관만 수집 (PIPC, COURT, NIS)
            r = c.collect_all(agencies=["PIPC","COURT","NIS","FSI"],
                              priority_max=1)
            decisions = c.get_recent_decisions(days=30)
            return {
                "new_items":       r.get("total_new", 0),
                "recent_decisions": decisions[:10],
            }
        except Exception as e:
            logger.debug("정부기관 수집 오류: %s", e)
            return {}

    # ── KR Risk Score 적용 ─────────────────────────────────────────────────────
    def _apply_kr_risk(self, findings: List[Dict],
                        kisa_alert: Dict,
                        kev_list: List[Dict]) -> Dict:
        """
        KR Risk Score 계산 및 심각도 재분류
        KR_RiskScore = CVSS × AlertBoost + KR_Impact × 0.20
        """
        boost = kisa_alert.get("boost", 1.0)
        kev_rule_ids = {k["rule_id"] for k in kev_list}
        boosted = {"boosted_count": 0, "details": []}

        for f in findings:
            rule_id = f.get("rule_id", "")
            cvss    = float(f.get("cvss_base", 5.0))
            severity = f.get("severity","MEDIUM")

            # KEV 확인 취약점은 CRITICAL 상향
            if rule_id in kev_rule_ids:
                boosted["boosted_count"] += 1
                boosted["details"].append({
                    "rule_id": rule_id,
                    "reason":  "KEV 악용 확인",
                    "original": severity,
                    "boosted":  "CRITICAL",
                })
                continue

            # KR Impact 계산 (PII 관련 규칙은 가중치 높음)
            kr_impact = 0.0
            if "PII" in rule_id or "KR" in rule_id:
                kr_impact = cvss * 0.3
            elif "KR_PERSONAL" in rule_id or "FIN" in rule_id:
                kr_impact = cvss * 0.5

            kr_score = cvss * boost + kr_impact * 0.20

            if kr_score >= 9.0 and severity != "CRITICAL":
                boosted["boosted_count"] += 1
                boosted["details"].append({
                    "rule_id":    rule_id,
                    "kr_score":   round(kr_score, 2),
                    "original":   severity,
                    "boosted":    "CRITICAL",
                    "reason":     f"KR_RiskScore={kr_score:.2f} (경보:{kisa_alert['level']})",
                })

        return boosted

    def _risk_to_findings(self, risk_result: Dict) -> List[Dict]:
        findings = []
        for detail in risk_result.get("details", [])[:10]:
            findings.append({
                "rule_id":     f"INTEL-RISK-{detail['rule_id'][:15]}",
                "severity":    detail["boosted"],
                "category":    "ThreatIntelRiskBoost",
                "message":     (f"위험도 상향: {detail['original']} → "
                                f"{detail['boosted']} ({detail['reason']})"),
                "source_tool": "agent-16-threat-intel",
                "isms_p_control": "2.11.1",
                "law_refs":    ["정보통신기반보호법 제9조"],
            })
        return findings
