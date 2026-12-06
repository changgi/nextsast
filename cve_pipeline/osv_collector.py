"""
osv_collector.py — OSV(Open Source Vulnerabilities) 수집기
기획서 2.3: Google OSV API — Git 커밋 기반 버전 정밀 매핑
  - /v1/query (패키지별 조회)
  - /v1/querybatch (배치 조회)
  - 에코시스템: PyPI/npm/Maven/Go/Rust/Hex/NuGet/RubyGems
"""
from __future__ import annotations
import requests, logging, time
from datetime import datetime, timezone
from typing import Dict, List
from cve_pipeline.cve_db import CVEDatabase

logger = logging.getLogger("nextsast.osv")

OSV_API   = "https://api.osv.dev/v1"
OSV_QUERY = f"{OSV_API}/query"
OSV_BATCH = f"{OSV_API}/querybatch"

ECOSYSTEMS = [
    "PyPI", "npm", "Maven", "Go", "crates.io",
    "NuGet", "RubyGems", "Hex", "Packagist", "CRAN",
    "Bioconductor", "GSD", "OSS-Fuzz", "Linux",
]


class OSVCollector:
    """OSV 데이터베이스 수집기 (패키지 목록 기반)"""

    def __init__(self, db: CVEDatabase):
        self.db = db
        self.session = requests.Session()

    def query_package(self, ecosystem: str, name: str, version: str = None) -> List[Dict]:
        """단일 패키지 취약점 OSV 조회"""
        body: Dict = {"package": {"ecosystem": ecosystem, "name": name}}
        if version:
            body["version"] = version
        try:
            resp = self.session.post(OSV_QUERY=body, timeout=15)
            if resp.status_code == 200:
                vulns = resp.json().get("vulns", [])
                self._save_osv_list(vulns)
                return vulns
        except Exception as e:
            logger.warning(f"OSV 조회 오류({ecosystem}/{name}): {e}")
        return []

    def query_batch(self, packages: List[Dict]) -> Dict[str, List]:
        """
        배치 쿼리 — packages: [{"ecosystem":..,"name":..,"version":..}]
        최대 1,000개 배치
        """
        result = {}
        for i in range(0, len(packages), 1000):
            chunk = packages[i:i+1000]
            queries = [{"package": {"ecosystem": p["ecosystem"], "name": p["name"]},
                        **({"version": p["version"]} if p.get("version") else {})}
                       for p in chunk]
            try:
                resp = self.session.post(
                    OSV_BATCH={"queries": queries},
                    timeout=30
                )
                if resp.status_code == 200:
                    for j, res in enumerate(resp.json().get("results", [])):
                        vulns = res.get("vulns", [])
                        pkg   = chunk[j]
                        key   = f"{pkg['ecosystem']}:{pkg['name']}"
                        result[key] = vulns
                        self._save_osv_list(vulns)
            except Exception as e:
                logger.warning(f"OSV 배치 오류: {e}")
            time.sleep(0.5)
        self.db.commit()
        return result

    def _save_osv_list(self, vulns: List[Dict]):
        """OSV 취약점 목록 → DB 저장"""
        for v in vulns:
            osv_id = v.get("id", "")
            if not osv_id:
                continue

            # CVE ID 추출 (aliases)
            cve_id = ""
            for alias in v.get("aliases", []):
                if alias.startswith("CVE-"):
                    cve_id = alias
                    break

            # 패키지 정보
            ecosystem = pkg_name = introduced = fixed = ""
            for aff in v.get("affected", []):
                pkg = aff.get("package", {})
                ecosystem = pkg.get("ecosystem", "")
                pkg_name  = pkg.get("name", "")
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "introduced" in ev:
                            introduced = ev["introduced"]
                        if "fixed" in ev:
                            fixed = ev["fixed"]
                    break
                break

            # CVSS 심각도
            severity = "UNKNOWN"
            for sev in v.get("severity", []):
                score_str = sev.get("score", "")
                if "CVSS:3" in score_str:
                    # CVSS 벡터에서 심각도 추출
                    try:
                        from cvss import CVSS3
                        c = CVSS3(score_str)
                        severity = c.severities()[0].upper()
                    except Exception:
                        pass
                break

            try:
                self.db._conn.execute("""
                    INSERT INTO osv (
                        osv_id, cve_id, ecosystem, package_name,
                        introduced, fixed, severity, published, modified
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(osv_id) DO UPDATE SET
                        fixed=excluded.fixed,
                        modified=excluded.modified
                """, (
                    osv_id, cve_id, ecosystem, pkg_name,
                    introduced, fixed, severity,
                    v.get("published", ""), v.get("modified", "")
                ))
                # CVE 테이블 OSV 소스 표시
                if cve_id.startswith("CVE-"):
                    self.db._conn.execute("""
                        INSERT INTO cve (cve_id, data_source, nvd_last_sync)
                        VALUES (?, 'OSV', ?)
                        ON CONFLICT(cve_id) DO UPDATE SET
                            data_source = CASE
                                WHEN data_source LIKE '%OSV%' THEN data_source
                                ELSE data_source||'+OSV' END
                    """, (cve_id, datetime.now(timezone.utc).isoformat()))
            except Exception:
                pass
