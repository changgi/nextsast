"""
cve_matcher.py — CVE DB ↔ 스캔 결과 매핑 레이어
기존 NextSAST 스캐너 결과에 실시간 CVE 인텔리전스 주입
"""
import json, re, logging
from typing import List, Dict
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

logger = logging.getLogger(__name__)

# CVE ID 패턴
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class CVEMatcher:
    """
    스캔 결과 finding에 CVE DB 정보 주입:
    - 정확한 CVSS v3 점수
    - EPSS 악용 확률
    - KEV 등재 여부 (즉각 차단 판단)
    - 3차원 우선순위 (IMMINENT/HIGH/MONITOR/DEFER)
    - SLA 조치 기한
    """

    def __init__(self, db=None):
        self.db = db  # CVEDatabase 인스턴스

    def enrich_findings(self, findings: List[Dict]) -> List[Dict]:
        """finding 목록에 CVE 정보 일괄 주입"""
        if not self.db:
            return findings
        enriched = []
        for f in findings:
            enriched.append(self._enrich_one(f))
        return enriched

    def _enrich_one(self, finding: Dict) -> Dict:
        f = dict(finding)
        # rule_id 또는 cve_id 필드에서 CVE 추출
        cve_ids = self._extract_cve_ids(f)
        if not cve_ids:
            return f

        # 첫 번째 CVE로 DB 조회
        cve_id = cve_ids[0]
        cve_rec = self.db.get_cve(cve_id)
        if not cve_rec:
            return f

        # CVE 정보 주입
        f["cve_id"]            = cve_id
        f["cvss_base"]         = cve_rec.get("cvss_v3_score", f.get("cvss_base", 0.0))
        f["cvss_v3_vector"]    = cve_rec.get("cvss_v3_vector", "")
        f["epss_score"]        = cve_rec.get("epss_score", 0.0)
        f["epss_percentile"]   = cve_rec.get("epss_percentile", 0.0)
        f["kev_flag"]          = bool(cve_rec.get("kev_flag", 0))
        f["kev_date_added"]    = cve_rec.get("kev_date_added", "")
        f["kev_ransomware"]    = cve_rec.get("kev_ransomware", "")
        f["nextsast_priority"] = cve_rec.get("nextsast_priority", "DEFER")
        f["nextsast_risk_score"] = cve_rec.get("nextsast_risk_score", 0.0)
        f["lev_score"]         = cve_rec.get("lev_score", 0.0)

        # KEV 등재 시 severity 강제 CRITICAL
        if f["kev_flag"]:
            f["severity"] = "CRITICAL"

        # CWE 목록
        if cve_rec.get("cwe_ids"):
            try:
                f["cwe_ids"] = json.loads(cve_rec["cwe_ids"])
            except Exception:
                pass

        # EPSS 임계치 경고
        if f["epss_score"] >= 0.088:
            f["epss_warning"] = f"EPSS {f['epss_score']:.3f} — 향후 30일 내 악용 확률 상위 20%"

        return f

    def _extract_cve_ids(self, finding: Dict) -> List[str]:
        cve_ids = []
        for field in ("cve_id", "rule_id", "description", "rule_name", "fix_guide"):
            val = finding.get(field, "")
            if val:
                found = CVE_PATTERN.findall(str(val))
                cve_ids.extend([c.upper() for c in found])
        return list(dict.fromkeys(cve_ids))  # 중복 제거

    def match_package(self, package: str, version: str,
                      ecosystem: str = None) -> List[Dict]:
        """
        패키지+버전으로 CVE 검색 (SCA용)
        returns: 영향받는 CVE 목록 (우선순위 정렬)
        """
        if not self.db:
            return []
        records = self.db.search_by_package(package, ecosystem)
        # 버전 범위 필터링 (간단한 버전 비교)
        matched = []
        for r in records:
            cpe_list = []
            try:
                cpe_list = json.loads(r.get("cpe_match_json", "[]"))
            except Exception:
                pass
            if self._version_in_range(version, cpe_list):
                matched.append(r)
        return sorted(matched, key=lambda x: x.get("nextsast_risk_score", 0), reverse=True)

    def _version_in_range(self, version: str, cpe_list: list) -> bool:
        """간단한 버전 범위 체크 (CPE 기반)"""
        if not cpe_list:
            return True  # 범위 미정의 → 보수적으로 True
        for cpe in cpe_list:
            start_incl = cpe.get("versionStartIncluding")
            end_excl   = cpe.get("versionEndExcluding")
            end_incl   = cpe.get("versionEndIncluding")
            try:
                from packaging.version import Version
                v = Version(version)
                ok = True
                if start_incl: ok = ok and (v >= Version(start_incl))
                if end_excl:   ok = ok and (v <  Version(end_excl))
                if end_incl:   ok = ok and (v <= Version(end_incl))
                if ok: return True
            except Exception:
                # packaging 미설치 시 이름 매칭만 수행
                return True
        return False

    def get_imminent_summary(self) -> Dict:
        """즉각 조치 필요 CVE 요약 (대시보드용)"""
        if not self.db:
            return {}
        imminent = self.db.get_imminent_cves()
        return {
            "imminent_count": len(imminent),
            "kev_count": self.db.get_stats().get("kev_count", 0),
            "top_5_imminent": [
                {
                    "cve_id": c["cve_id"],
                    "cvss": c.get("cvss_v3_score", 0),
                    "epss": c.get("epss_score", 0),
                    "kev_ransomware": c.get("kev_ransomware", ""),
                    "risk_score": c.get("nextsast_risk_score", 0),
                }
                for c in imminent[:5]
            ],
        }
