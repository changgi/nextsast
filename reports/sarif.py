"""
sarif.py ─ OASIS SARIF 2.1.0 리포터

GitHub Advanced Security, Azure DevOps, VS Code SARIF Viewer 완전 호환
https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""

import json
from pathlib import Path
from typing import List, Dict

TOOL_NAME = "NextSAST"
TOOL_VERSION = "7.1.0"
INFO_URI = "https://www.kisa.or.kr"

SEV_SARIF = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
             "LOW": "note", "INFO": "none"}

CVSS_SARIF = {"CRITICAL": "9.5", "HIGH": "7.5", "MEDIUM": "5.0", "LOW": "3.0", "INFO": "1.0"}


def build_sarif(meta: Dict, findings: List[Dict]) -> Dict:
    # 규칙 목록 (중복 제거)
    rules_seen = {}
    for f in findings:
        rid = f.get("rule_id", "UNKNOWN")
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": f.get("rule_name", rid),
                "shortDescription": {
                    "text": f"{f.get('kisa_code','')} - {f.get('kisa_category','')}"
                },
                "fullDescription": {"text": f.get("message", "")},
                "help": {
                    "text": f.get("fix_guide", ""),
                    "markdown": f"**KISA 코드:** {f.get('kisa_code','')}\n\n"
                               f"**OWASP 2025:** {f.get('owasp_2025','')}\n\n"
                               f"**권고 조치:** {f.get('fix_guide','')}",
                },
                "properties": {
                    "tags": (f.get("cwe_ids", []) or []) + [f.get("owasp_2025", ""), f.get("kisa_code", "")],
                    "security-severity": CVSS_SARIF.get(f.get("severity", "MEDIUM"), "5.0"),
                    "kisa_code": f.get("kisa_code", ""),
                    "isms_p_control": f.get("isms_p_control", "2.9.4"),
                },
                "defaultConfiguration": {
                    "level": SEV_SARIF.get(f.get("severity", "MEDIUM"), "warning")
                },
                "helpUri": (f.get("references") or [""])[0],
            }

    # 결과 목록
    results = []
    for f in findings:
        uri = Path(f.get("filepath", "unknown")).as_posix()
        tp = f.get("taint_path") or []
        result = {
            "ruleId": f.get("rule_id", "UNKNOWN"),
            "level": SEV_SARIF.get(f.get("severity", "MEDIUM"), "warning"),
            "message": {
                "text": f"{f.get('kisa_code','')} [{f.get('owasp_2025','')}] - {f.get('message','')}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": f.get("line", 1),
                        "snippet": {"text": f.get("line_content", "")},
                    },
                }
            }],
            "fingerprints": {"finding_id/v1": f.get("finding_id", "")},
            "properties": {
                "kisa_code":       f.get("kisa_code", ""),
                "kisa_category":   f.get("kisa_category", ""),
                "owasp_2025":      f.get("owasp_2025", ""),
                "cwe_ids":         f.get("cwe_ids", []),
                "isms_p_control":  f.get("isms_p_control", ""),
                "cvss_base":       f.get("cvss_base", 0),
                "engine_tier":     f.get("engine_tier", ""),
                "status":          f.get("status", "OPEN"),
                "fix_guide":       f.get("fix_guide", ""),
                "confidence":      f.get("confidence", ""),
            },
        }
        if tp:
            result["codeFlows"] = [{
                "threadFlows": [{"locations": [
                    {"location": {"message": {"text": step}}}
                    for step in tp
                ]}]
            }]
        results.append(result)

    artifacts = [
        {"location": {"uri": Path(fp).as_posix()}}
        for fp in sorted(set(f.get("filepath", "") for f in findings))
    ]

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/CommitteeSpecificationDrafts/2.1/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": INFO_URI,
                    "organization": "NextSAST / KISA 기반 소스코드 보안진단 플랫폼",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
            "artifacts": artifacts,
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": meta.get("scan_date", ""),
                "commandLine": f"nextsast --path {meta.get('target_path','')}",
                "properties": {
                    "standards": ["KISA-47", "OWASP-2025", "CWE-TOP25-2025"],
                    "isms_p_version": "2022",
                }
            }],
            "properties": {
                "compliance_standards": {
                    "KISA": "소프트웨어 개발보안 가이드 2022 (47개 보안약점)",
                    "OWASP": "Top 10 2025",
                    "CWE": "Top 25 Most Dangerous Weaknesses 2025 (CISA+MITRE)",
                    "ISMS_P": "정보보호 및 개인정보보호 관리체계 통제항목 2.9.4",
                    "SARIF": "OASIS SARIF v2.1.0",
                }
            }
        }]
    }


def save_sarif(meta: Dict, findings: List[Dict], path: str):
    sarif = build_sarif(meta, findings)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)


# ══ v7.1 포렌식 SARIF 통합 ════════════════════════════════════════════════════

def build_forensic_sarif(forensic_findings: list, meta: dict = None) -> dict:
    """
    포렌식 수집 결과를 SARIF 2.1.0 형식으로 변환

    OS 로그·브라우저·솔루션 로그 탐지 결과를 GitHub/Azure DevOps와 호환되는
    SARIF 파일로 출력합니다.
    """
    meta = meta or {}
    rules_seen = {}
    results = []

    for f in forensic_findings:
        rule_id = f.get("rule_id") or f.get("solution_id", "FORENS-UNKNOWN")
        sev = f.get("severity", "MEDIUM")
        msg = f.get("context") or f.get("message") or f.get("description", "")
        src = f.get("source_path") or f.get("solution_name", "")
        line = int(f.get("line_no") or f.get("line", 1))
        category = f.get("category", "forensic")
        ts = f.get("collected_at", "")

        # 규칙 등록
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f.get("solution_name") or rule_id,
                "shortDescription": {"text": msg[:200] or rule_id},
                "fullDescription": {"text": msg[:1000] or rule_id},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev, "warning")},
                "properties": {
                    "category": category,
                    "severity": sev,
                    "tags": ["forensic", "log-analysis", "nextSAST-v7.1"],
                    "precision": "high",
                    "problem.severity": sev.lower(),
                },
                "helpUri": "https://nextsast.kr/forensic/rules/" + rule_id,
            }

        # SARIF result
        result = {
            "ruleId": rule_id,
            "level": SEV_SARIF.get(sev, "warning"),
            "message": {"text": msg[:500] if msg else rule_id},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": src or "forensic://unknown"},
                    "region": {"startLine": max(1, line)},
                },
                "logicalLocations": [{"name": category, "kind": "namespace"}],
            }],
            "properties": {
                "severity": sev,
                "category": category,
                "collectedAt": ts,
                "source": "nextSAST-forensic",
            },
        }

        # 법령 참조 추가
        law_refs = f.get("law_refs") or []
        if law_refs:
            result["properties"]["lawRefs"] = law_refs

        # ISMS-P 통제
        isms = f.get("isms_p_control") or f.get("isms_control", "")
        if isms:
            result["properties"]["ismsControl"] = isms

        results.append(result)

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/CommitteeSpecifications/2.1.0/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "NextSAST-Forensic",
                    "version": "7.1.0",
                    "informationUri": "https://nextsast.kr",
                    "rules": list(rules_seen.values()),
                    "properties": {
                        "description": "NextSAST v7.1 포렌식·로그·캐시 분석 엔진",
                        "solutionCatalog": "59개 솔루션 / 574패턴",
                        "mitreAttack": "19기법 / 11전술",
                    },
                }
            },
            "results": results,
            "properties": {
                "metaData": meta,
                "totalFindings": len(results),
                "criticalCount": sum(1 for f in forensic_findings if f.get("severity") == "CRITICAL"),
                "highCount": sum(1 for f in forensic_findings if f.get("severity") == "HIGH"),
            },
        }],
    }
    return sarif_doc


def save_forensic_sarif(forensic_findings: list,
                         output_path: str,
                         meta: dict = None) -> str:
    """포렌식 SARIF 파일 저장"""
    sarif = build_forensic_sarif(forensic_findings, meta)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)
    return output_path


def merge_sarif(code_sarif_path: str,
                forensic_findings: list,
                output_path: str) -> str:
    """
    코드 스캔 SARIF + 포렌식 결과를 단일 SARIF로 병합

    GitHub Actions에서 단일 업로드로 두 결과를 통합 표시
    """
    # 기존 코드 스캔 SARIF 로드
    try:
        with open(code_sarif_path, encoding="utf-8") as f:
            base_sarif = json.load(f)
    except (OSError, json.JSONDecodeError):
        base_sarif = {"version": "2.1.0", "$schema": "", "runs": []}

    # 포렌식 SARIF 생성
    forensic_sarif = build_forensic_sarif(forensic_findings)

    # runs 병합
    merged = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/CommitteeSpecifications/2.1.0/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": base_sarif.get("runs", []) + forensic_sarif["runs"],
    }

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(merged, f, ensure_ascii=False, indent=2)
    return output_path


def build_vt_sarif(vt_results: list, meta: dict = None) -> dict:
    """
    VirusTotal 스캔 결과를 SARIF 2.1.0으로 변환
    코드 스캔 SARIF와 병합 가능
    """
    meta    = meta or {}
    rules   = {}
    results = []

    for item in vt_results:
        sev      = item.get("severity","MEDIUM")
        detected = item.get("detected_by",0)
        total    = item.get("total_engines",0)
        fpath    = item.get("file_path") or item.get("exe_path","")
        fname    = item.get("file_name") or item.get("name","")
        sha256   = item.get("sha256") or item.get("hash_sha256","")
        names    = item.get("malware_names",[])
        trusted  = item.get("trusted_engines",{})
        vt_link  = item.get("vt_link","")

        rule_id  = f"VT-MALWARE-{sev}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id":   rule_id,
                "name": f"VirusTotal {sev} Detection",
                "shortDescription": {"text": f"VirusTotal {detected}/{total} engines detected malware"},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev,"warning")},
                "helpUri": vt_link or "https://www.virustotal.com",
                "properties": {"severity": sev, "tags": ["virustotal","malware"]},
            }

        msg = (f"{fname}: {detected}/{total} engines detected "
               f"({', '.join(list(names)[:3])})"
               if names else f"{fname}: {detected}/{total} engines detected")
        if trusted:
            msg += f" [신뢰엔진: {', '.join(list(trusted.keys())[:3])}]"

        results.append({
            "ruleId":  rule_id,
            "level":   SEV_SARIF.get(sev,"warning"),
            "message": {"text": msg[:500]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": fpath or fname or "unknown",
                    },
                },
            }],
            "properties": {
                "sha256":      sha256,
                "detected_by": detected,
                "total_engines": total,
                "vt_link":     vt_link,
                "malware_names": names[:5],
                "trusted_engines": trusted,
            },
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Documents/CommitteeSpecifications/2.1.0/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name":    "NextSAST-VirusTotal",
                    "version": "7.1.0",
                    "informationUri": "https://www.virustotal.com",
                    "rules":   list(rules.values()),
                }
            },
            "results":    results,
            "properties": {"meta": meta, "totalFindings": len(results)},
        }],
    }


def save_vt_sarif(vt_results: list, output_path: str, meta: dict = None) -> str:
    """VT SARIF 파일 저장"""
    sarif = build_vt_sarif(vt_results, meta)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path,"w",encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)
    return output_path
