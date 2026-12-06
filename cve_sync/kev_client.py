"""
kev_client.py — CISA KEV 카탈로그 통합
1,540+ 실제 악용 CVE 실시간 동기화
"""
import json, logging, urllib.request
from typing import List, Dict

logger = logging.getLogger(__name__)
KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_GITHUB   = "https://raw.githubusercontent.com/cisagov/kev-data/main/data/known_exploited_vulnerabilities.json"

class KEVClient:
    def fetch_all(self) -> List[Dict]:
        for url in [KEV_JSON_URL, KEV_GITHUB]:
            try:
                req = urllib.request.Request(url, headers={"User-Agent":"NextSAST-v6"})
                with urllib.request.urlopen(req, timeout=30) as r:
                    data = json.loads(r.read())
                vulns = data.get("vulnerabilities", [])
                logger.info(f"KEV 수집 완료: {len(vulns)}건")
                return vulns
            except Exception as e:
                logger.warning(f"KEV URL 실패 ({url}): {e}")
        return []

    def parse(self, vuln: dict) -> dict:
        return {
            "cve_id": vuln.get("cveID",""),
            "vendor": vuln.get("vendorProject",""),
            "product": vuln.get("product",""),
            "vulnerability_name": vuln.get("vulnerabilityName",""),
            "date_added": vuln.get("dateAdded",""),
            "short_description": vuln.get("shortDescription",""),
            "required_action": vuln.get("requiredAction",""),
            "due_date": vuln.get("dueDate",""),
            "known_ransomware": vuln.get("knownRansomwareCampaignUse","Unknown"),
            "notes": vuln.get("notes",""),
        }
