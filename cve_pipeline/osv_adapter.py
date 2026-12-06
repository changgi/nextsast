"""
cve_pipeline/osv_adapter.py
NextSAST v7.1 — OSV.dev Google 오픈소스 취약점 DB

https://osv.dev/ — Python·npm·Go·Rust·Java·Ruby 패키지 취약점 조회
"""
from __future__ import annotations
import json, logging, re, time, urllib.request
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

ECOSYSTEMS = {
    ".py":    "PyPI",   "requirements.txt":"PyPI",
    ".js":    "npm",    "package.json":    "npm",
    "go.sum": "Go",     "Cargo.lock":      "crates.io",
    "pom.xml":"Maven",  "Gemfile.lock":    "RubyGems",
    ".java":  "Maven",
}


class OSVAdapter:
    """Google OSV.dev 패키지 취약점 조회"""

    BASE_URL = "https://api.osv.dev/v1"

    def query_package(self, package: str, ecosystem: str,
                       version: str = "") -> List[Dict]:
        payload = {"package": {"name": package, "ecosystem": ecosystem}}
        if version:
            payload["version"] = version
        try:
            data_bytes = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{self.BASE_URL}/query",
                data=data_bytes,
                headers={"Content-Type":"application/json","User-Agent":"NextSAST/7.1"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            results = []
            for v in data.get("vulns",[]):
                osv_id  = v.get("id","")
                aliases = v.get("aliases",[])
                cve_id  = next((a for a in aliases if a.startswith("CVE-")), osv_id)
                cvss = 0.0
                for sev in v.get("severity",[]):
                    if sev.get("type") == "CVSS_V3":
                        try: cvss = float(sev.get("score",0))
                        except: pass
                        break
                results.append({
                    "osv_id":    osv_id,
                    "cve_id":    cve_id,
                    "package":   package,
                    "ecosystem": ecosystem,
                    "summary":   v.get("summary","")[:200],
                    "cvss_v3":   cvss,
                    "source":    "osv.dev",
                    "url":       f"https://osv.dev/vulnerability/{osv_id}",
                })
            return results
        except Exception as e:
            logger.debug("[OSV] %s/%s: %s", ecosystem, package, e)
            return []

    def scan_file(self, filepath: str) -> List[Dict]:
        """requirements.txt / package.json 등 스캔"""
        fname     = Path(filepath).name
        ecosystem = ECOSYSTEMS.get(fname, ECOSYSTEMS.get(
            Path(filepath).suffix, "PyPI"))
        results = []
        try:
            content = Path(filepath).read_text(encoding="utf-8",errors="replace")
            packages = re.findall(r"^([\w\-]+)[>=<!\s]*([\d\.]*)",
                                   content, re.M)
            for pkg, ver in packages[:30]:
                pkg = pkg.strip()
                if not pkg or pkg.startswith("#"):
                    continue
                hits = self.query_package(pkg, ecosystem, ver.strip())
                results.extend(hits)
                if hits:
                    time.sleep(0.1)
        except Exception as e:
            logger.debug("[OSV] scan_file %s: %s", filepath, e)
        return results

    def stats(self) -> Dict:
        return {
            "source":      "osv.dev",
            "url":         "https://osv.dev/",
            "ecosystems":  list(set(ECOSYSTEMS.values())),
            "description": "Google Open Source Vulnerability Database",
        }
