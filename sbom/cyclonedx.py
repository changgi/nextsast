"""
cyclonedx.py — CycloneDX v1.6 SBOM 생성기
미 연방정부 EO 14028 준수, OWASP Dependency-Track 100% 호환
"""
import json, hashlib, uuid
from datetime import datetime, timezone
from typing import List, Dict


class CycloneDXGenerator:
    """CycloneDX v1.6 SBOM 생성"""

    SPEC_VERSION = "1.6"
    BOM_FORMAT   = "CycloneDX"

    def generate(
        self,
        project: str,
        version: str,
        components: List[Dict],
        findings: List[Dict],
        vex_records: List[Dict] = None,
        metadata: dict = None,
    ) -> dict:
        """완전한 CycloneDX SBOM+VEX JSON 생성"""
        serial = f"urn:uuid:{uuid.uuid4()}"
        now    = datetime.now(timezone.utc).isoformat()

        bom = {
            "bomFormat": self.BOM_FORMAT,
            "specVersion": self.SPEC_VERSION,
            "serialNumber": serial,
            "version": 1,
            "metadata": {
                "timestamp": now,
                "tools": [{
                    "vendor": "NextSAST",
                    "name": "NextSAST",
                    "version": "7.1.0",
                }],
                "component": {
                    "type": "application",
                    "name": project,
                    "version": version,
                    "bom-ref": f"pkg:app/{project}@{version}",
                },
                "properties": [
                    {"name": "nextsast:scan_time", "value": now},
                    {"name": "nextsast:standards",
                     "value": "KISA-47,OWASP-2025,OWASP-AI-Top10,CWE-Top25"},
                ],
            },
            "components": [self._component(c) for c in components],
            "vulnerabilities": self._vulnerabilities(findings, vex_records or []),
        }
        return bom

    def _component(self, comp: dict) -> dict:
        purl = comp.get("purl") or f"pkg:{comp.get('type','generic')}/{comp.get('name','')}@{comp.get('version','')}"
        c = {
            "type": comp.get("type", "library"),
            "bom-ref": purl,
            "name": comp.get("name", ""),
            "version": comp.get("version", ""),
            "purl": purl,
        }
        if comp.get("hashes"):
            c["hashes"] = comp["hashes"]
        if comp.get("licenses"):
            c["licenses"] = comp["licenses"]
        return c

    def _vulnerabilities(self, findings: List[Dict], vex_records: List[Dict]) -> list:
        vex_map = {v["cve_id"]: v for v in vex_records}
        seen = set()
        result = []

        for f in findings:
            cve_id = (f.get("cve_id") or f.get("rule_id") or "")
            if not cve_id.startswith("CVE-"): continue
            if cve_id in seen: continue
            seen.add(cve_id)

            vuln = {
                "bom-ref": cve_id,
                "id": cve_id,
                "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"},
                "ratings": [{
                    "source": {"name": "NVD"},
                    "score": f.get("cvss_base", f.get("cvss_v3_score", 0.0)),
                    "severity": f.get("severity", "unknown").lower(),
                    "method": "CVSSv3",
                    "vector": f.get("cvss_v3_vector", ""),
                }],
                "cwes": f.get("cwe_ids", []),
                "description": f.get("description", f.get("rule_name", "")),
                "recommendation": f.get("fix_guide", ""),
                "affects": [{
                    "ref": f.get("purl", f.get("filepath", "")),
                }],
            }

            # VEX 상태 부여
            vex = vex_map.get(cve_id)
            if vex:
                analysis = {"state": vex.get("state", "in_triage")}
                if vex.get("justification"):
                    analysis["justification"] = vex["justification"]
                if vex.get("response"):
                    try: analysis["response"] = json.loads(vex["response"])
                    except: pass
                if vex.get("detail"):
                    analysis["detail"] = vex["detail"]
                vuln["analysis"] = analysis

            result.append(vuln)
        return result

    def to_json(self, bom: dict, indent: int = 2) -> str:
        return json.dumps(bom, ensure_ascii=False, indent=indent)

    def compute_hash(self, bom_json: str) -> str:
        return hashlib.sha256(bom_json.encode()).hexdigest()
