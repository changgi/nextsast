"""
cve_pipeline/cvedetails_adapter.py
NextSAST v7.1 — CVEDetails 스타일 제품별 취약점 통계

https://www.cvedetails.com/vulnerability-list/
NVD API를 통해 제품별 CVE를 수집하고 통계를 제공합니다.
"""
from __future__ import annotations
import json, logging, urllib.request
from datetime import datetime, timezone, timedelta
from typing import Dict, List

logger = logging.getLogger(__name__)

MAJOR_PRODUCTS = {
    "apache_log4j":     {"kw":"log4j apache",           "kr":1.5},
    "spring_framework": {"kw":"spring framework rce",   "kr":1.4},
    "openssl":          {"kw":"openssl vulnerability",  "kr":1.3},
    "nginx":            {"kw":"nginx vulnerability",    "kr":1.3},
    "wordpress":        {"kw":"wordpress vulnerability","kr":1.2},
    "python":           {"kw":"python vulnerability",   "kr":1.4},
    "django":           {"kw":"django vulnerability",   "kr":1.4},
    "fastapi":          {"kw":"fastapi starlette",      "kr":1.5},
    "struts2":          {"kw":"apache struts2",         "kr":1.4},
    # 한국 특화
    "egov":             {"kw":"egovframe egov",         "kr":3.0},
    "xpressengine":     {"kw":"xpressengine rhymix",   "kr":2.5},
    "gnuboard":         {"kw":"gnuboard5 freedom",      "kr":2.5},
    "mysql":            {"kw":"mysql vulnerability",   "kr":1.3},
    "redis":            {"kw":"redis vulnerability",   "kr":1.3},
    "apache_httpd":     {"kw":"apache httpd vulnerability","kr":1.3},
}


class CVEDetailsAdapter:
    """CVEDetails 스타일 제품별 CVE 수집·통계"""

    NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def fetch_product(self, product_key: str,
                       max_results: int = 10) -> List[Dict]:
        if product_key not in MAJOR_PRODUCTS:
            return []
        kw = MAJOR_PRODUCTS[product_key]["kw"]
        try:
            url = (f"{self.NVD_BASE}?keywordSearch={urllib.request.quote(kw)}"
                   f"&resultsPerPage={max_results}"
                   f"&cvssV3Severity=HIGH&cvssV3Severity=CRITICAL")
            req = urllib.request.Request(
                url, headers={"User-Agent":"NextSAST/7.1","Accept":"application/json"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            results = []
            for item in data.get("vulnerabilities",[]):
                cve   = item.get("cve",{})
                cve_id= cve.get("id","")
                descs = cve.get("descriptions",[])
                desc  = next((d["value"] for d in descs if d.get("lang")=="en"),"")
                cvss  = 0.0
                sev   = "NONE"
                for mk in ("cvssMetricV31","cvssMetricV30"):
                    ml = cve.get("metrics",{}).get(mk,[])
                    if ml:
                        cv   = ml[0].get("cvssData",{})
                        cvss = cv.get("baseScore",0)
                        sev  = cv.get("baseSeverity","NONE")
                        break
                results.append({
                    "cve_id":    cve_id,
                    "product":   product_key,
                    "severity":  sev,
                    "cvss_v3":   cvss,
                    "summary":   desc[:200],
                    "published": cve.get("published","")[:10],
                    "kr_relevance": MAJOR_PRODUCTS[product_key]["kr"],
                    "source":    "cvedetails+nvd",
                })
            return results
        except Exception as e:
            logger.debug("[CVEDetails] %s: %s", product_key, e)
            return []

    def stats(self) -> Dict:
        kr_products = [k for k,v in MAJOR_PRODUCTS.items() if v["kr"]>=2.0]
        return {
            "total_products": len(MAJOR_PRODUCTS),
            "kr_products":    kr_products,
            "source":         "cvedetails.com + nvd",
            "url":            "https://www.cvedetails.com/vulnerability-list/",
        }
