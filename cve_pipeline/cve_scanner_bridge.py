"""
cve_scanner_bridge.py — NextSAST SAST 결과 ↔ CVE DB 연동 브릿지
  - SAST Finding에 CVE 컨텍스트 보강 (EPSS, KEV, 리스크 티어)
  - SCA 패키지 → CVE 매핑
  - 오프라인 CVE DB로 완전 독립 운용
"""
from __future__ import annotations
import re
from typing import Dict, List


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

def enrich_finding_with_cve(finding: Dict, db) -> Dict:
    """
    SAST Finding에 CVE 정보 주입
    finding의 rule_id/metadata에서 CVE ID 추출 → DB 조회 → 보강
    """
    cve_ids = []

    # rule_id에서 CVE 추출
    rule_id = finding.get("rule_id", "")
    cve_ids += CVE_RE.findall(rule_id)

    # metadata에서 추출
    meta = finding.get("metadata") or {}
    for v in meta.values():
        if isinstance(v, str):
            cve_ids += CVE_RE.findall(v)

    # fix_guide에서 추출
    fix = finding.get("fix_guide", "")
    cve_ids += CVE_RE.findall(fix)

    if not cve_ids:
        return finding

    # 가장 높은 리스크 CVE로 Finding 보강
    best_cve = None
    best_score = -1.0
    for cve_id in set(cve_ids):
        cve = db.get_cve(cve_id.upper())
        if cve and (cve.get("risk_score") or 0) > best_score:
            best_cve = cve
            best_score = cve["risk_score"]

    if best_cve:
        finding["cve_enriched"] = {
            "cve_id":    best_cve["cve_id"],
            "cvss":      best_cve.get("cvss_v3_score", 0),
            "epss":      best_cve.get("epss_score", 0),
            "is_kev":    bool(best_cve.get("is_kev")),
            "risk_tier": best_cve.get("risk_tier", "DEFER"),
            "risk_score":best_cve.get("risk_score", 0),
            "kev_action":best_cve.get("kev_action", ""),
        }
        # KEV 등재 시 CRITICAL 상향
        if best_cve.get("is_kev") and finding.get("severity") != "CRITICAL":
            finding["severity"]    = "CRITICAL"
            finding["kev_escalated"] = True

    return finding


def enrich_findings_batch(findings: List[Dict], db) -> List[Dict]:
    """Finding 목록 일괄 CVE 보강"""
    return [enrich_finding_with_cve(f, db) for f in findings]


def summarize_cve_context(findings: List[Dict]) -> Dict:
    """CVE 보강된 Finding 요약"""
    cve_findings = [f for f in findings if f.get("cve_enriched")]
    kev_count    = sum(1 for f in cve_findings if f.get("cve_enriched", {}).get("is_kev"))
    tiers = {}
    for f in cve_findings:
        t = f.get("cve_enriched", {}).get("risk_tier", "DEFER")
        tiers[t] = tiers.get(t, 0) + 1
    return {
        "cve_enriched_count": len(cve_findings),
        "kev_escalated":      kev_count,
        "tier_breakdown":     tiers,
    }
