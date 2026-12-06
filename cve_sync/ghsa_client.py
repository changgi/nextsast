"""
ghsa_client.py — GitHub Advisory Database 클라이언트
20,000+ 오픈소스 CVE (npm/PyPI/Maven/Go/Rust 등)
"""
import json, time, logging, urllib.request, urllib.parse
from typing import List, Dict, Generator

logger = logging.getLogger(__name__)
GHSA_BASE = "https://api.github.com/advisories"

class GHSAClient:
    def __init__(self, token: str = None):
        self.token = token

    def _headers(self) -> dict:
        h = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "NextSAST-v6"
        }
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def fetch_reviewed(self) -> Generator[List[Dict], None, None]:
        """검증된 취약점 (type=reviewed)"""
        yield from self._paginate({"type": "reviewed", "per_page": 100})

    def fetch_malware(self) -> Generator[List[Dict], None, None]:
        """악성 패키지 (type=malware)"""
        yield from self._paginate({"type": "malware", "per_page": 100})

    def _paginate(self, params: dict) -> Generator[List[Dict], None, None]:
        page = 1
        while True:
            params["page"] = page
            qs = urllib.parse.urlencode(params)
            url = f"{GHSA_BASE}?{qs}"
            try:
                req = urllib.request.Request(url, headers=self._headers())
                with urllib.request.urlopen(req, timeout=30) as r:
                    items = json.loads(r.read())
                    if not items: break
                    yield [self._parse(i) for i in items]
                    if len(items) < params.get("per_page", 100): break
                    page += 1
                    time.sleep(0.5)
            except Exception as e:
                logger.warning(f"GHSA API 오류: {e}")
                break

    def _parse(self, adv: dict) -> dict:
        cve_id = adv.get("cve_id", "") or adv.get("ghsa_id", "")
        ecosystems = []
        pkg_names = []
        for vuln in adv.get("vulnerabilities", []):
            pkg = vuln.get("package", {})
            eco = pkg.get("ecosystem", "")
            name = pkg.get("name", "")
            if eco: ecosystems.append(eco)
            if name: pkg_names.append(name)
        cvss = adv.get("cvss", {})
        return {
            "cve_id": cve_id if cve_id.startswith("CVE-") else "",
            "ghsa_id": adv.get("ghsa_id",""),
            "ghsa_ecosystem": ",".join(set(ecosystems)),
            "ghsa_package": ",".join(set(pkg_names)),
            "source": "GHSA",
            "description": (adv.get("description") or "")[:2000],
            "cvss_v3_score": cvss.get("score", 0.0),
            "cvss_severity": adv.get("severity","").upper() or "NONE",
            "published": adv.get("published_at",""),
            "last_modified": adv.get("updated_at",""),
        }
