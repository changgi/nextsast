"""
osv_client.py — OSV (Open Source Vulnerabilities) 클라이언트
Git 커밋 수준 정밀도의 오픈소스 취약점
"""
import json, logging, urllib.request, urllib.parse
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)
OSV_API = "https://api.osv.dev/v1"

class OSVClient:
    def query_package(self, name: str, ecosystem: str, version: str = None) -> List[Dict]:
        """패키지+버전으로 OSV 조회"""
        pkg = {"name": name, "ecosystem": ecosystem}
        if version: pkg["version"] = version
        payload = json.dumps({"package": pkg}).encode()
        try:
            req = urllib.request.Request(
                f"{OSV_API}/query", data=payload,
                headers={"Content-Type":"application/json","User-Agent":"NextSAST-v6"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read())
            return data.get("vulns", [])
        except Exception as e:
            logger.warning(f"OSV 조회 실패 ({name}@{version}): {e}")
            return []

    def get_vuln(self, osv_id: str) -> Optional[Dict]:
        """OSV ID로 상세 조회"""
        try:
            req = urllib.request.Request(
                f"{OSV_API}/vulns/{osv_id}",
                headers={"User-Agent":"NextSAST-v6"}
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())
        except: return None

    def parse_aliases(self, vuln: dict) -> List[str]:
        """CVE 별칭 추출"""
        aliases = vuln.get("aliases", [])
        return [a for a in aliases if a.startswith("CVE-")]
