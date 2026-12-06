"""
reports/vex_generator.py
NextSAST v7.1 — VEX (Vulnerability Exploitability eXchange) 생성기

VEX는 소프트웨어 구성 요소가 특정 취약점에 실제로 영향을 받는지
여부를 명확히 하는 CycloneDX 1.6 기반 표준입니다.

CISA VEX 권고사항 준수:
https://www.cisa.gov/resources-tools/resources/minimum-requirements-vex

지원 상태:
  - not_affected  : 영향 없음 (사용하지 않는 코드 경로)
  - affected      : 영향 있음 (즉각 패치 필요)
  - fixed         : 패치 완료
  - under_investigation: 조사 중
"""
from __future__ import annotations
import json, re
from datetime import datetime, timezone
from typing import Dict, List, Optional

VEX_STATUSES = ["not_affected","affected","fixed","under_investigation"]
JUSTIFICATION_TYPES = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
    "vulnerable_code_not_in_execute_path",
]


def build_vex_document(
    product_name:    str,
    product_version: str,
    vulnerabilities: List[Dict],
    metadata:        Dict = None,
) -> Dict:
    """
    CycloneDX VEX 문서 생성

    Args:
        product_name:    제품명
        product_version: 버전
        vulnerabilities: 취약점 목록 (CVE·상태·근거 포함)
        metadata:        추가 메타데이터

    Returns:
        CycloneDX 1.6 VEX JSON
    """
    now     = datetime.now(timezone.utc).isoformat()
    metadata= metadata or {}

    vex_vulns = []
    for vuln in vulnerabilities:
        cve_id = vuln.get("cve","") or vuln.get("id","")
        status = vuln.get("status","under_investigation")
        if status not in VEX_STATUSES:
            status = "under_investigation"

        vex_vuln = {
            "id":    cve_id,
            "source":{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                      "name":"NVD"},
            "ratings": [{
                "source": {"name":"NVD"},
                "score":  vuln.get("cvss",0.0),
                "severity": vuln.get("severity","unknown").lower(),
                "method": "CVSSv3",
                "vector": vuln.get("cvss_vector",""),
            }],
            "cwes":  [int(c) for c in re.findall(r'\d+',
                      vuln.get("cwe","")) if c.isdigit()],
            "description": vuln.get("description","")[:500],
            "analysis": {
                "state":  status,
                "detail": vuln.get("analysis_detail",""),
                "justification": vuln.get("justification","") if status=="not_affected" else "",
                "response": _get_response(status),
            },
            "affects": [{
                "ref":     f"{product_name}@{product_version}",
                "versions":[{"range": f"vers:semver/<={product_version}"}],
            }],
        }

        # 패치 완료 정보
        if status == "fixed" and vuln.get("fixed_version"):
            vex_vuln["analysis"]["detail"] += \
                f" 패치 버전: {vuln['fixed_version']}"

        vex_vulns.append(vex_vuln)

    return {
        "bomFormat":   "CycloneDX",
        "specVersion": "1.6",
        "version":     1,
        "serialNumber": f"urn:uuid:nextsast-vex-{datetime.now().strftime('%Y%m%d%H%M%S')}",
        "metadata": {
            "timestamp": now,
            "tools": [{
                "vendor":  "NextSAST",
                "name":    "NextSAST VEX Generator",
                "version": "7.1.0",
            }],
            "component": {
                "type":    "application",
                "name":    product_name,
                "version": product_version,
                **metadata,
            },
        },
        "vulnerabilities": vex_vulns,
    }


def _get_response(status: str) -> List[str]:
    return {
        "affected":               ["update","will_not_fix"],
        "fixed":                  ["update"],
        "not_affected":           [],
        "under_investigation":    [],
    }.get(status, [])


def vex_from_scan_results(
    findings:     List[Dict],
    product_name: str = "NextSAST Target",
    product_ver:  str = "1.0.0",
) -> Dict:
    """
    스캔 결과에서 VEX 문서 자동 생성

    CVE가 있는 발견을 VEX 취약점으로 변환합니다.
    """
    seen_cves = set()
    vulns     = []

    for f in findings:
        cve = f.get("cve","")
        if not cve or cve in seen_cves:
            continue
        seen_cves.add(cve)

        # 자동 상태 결정
        severity = f.get("severity","MEDIUM")
        status   = "affected" if severity in ("CRITICAL","HIGH") else "under_investigation"

        vulns.append({
            "id":          cve,
            "cve":         cve,
            "status":      status,
            "severity":    severity,
            "cvss":        f.get("cvss_score",0.0),
            "description": f.get("message","")[:200],
            "justification": ("vulnerable_code_not_present"
                              if status=="not_affected" else ""),
            "analysis_detail": (
                f"NextSAST v7.1 스캔 결과: {f.get('rule_id','')} — "
                f"{f.get('filepath','unknown')} 라인 {f.get('line',0)}"
            ),
        })

    return build_vex_document(product_name, product_ver, vulns)


def save_vex(vex_doc: Dict, output_path: str) -> str:
    """VEX 문서 파일 저장"""
    from pathlib import Path
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(vex_doc, f, ensure_ascii=False, indent=2)
    return output_path
