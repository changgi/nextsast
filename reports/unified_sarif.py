"""
reports/unified_sarif.py
NextSAST v7.1 — 통합 SARIF 2.1.0 리포터

코드 스캔(SAST) + 포렌식 + VirusTotal + Sysmon 결과를
단일 SARIF 파일로 병합합니다.

SARIF(Static Analysis Results Interchange Format)는
GitHub Code Scanning, VS Code, Azure DevOps 등에서 지원하는
표준 보안 결과 형식입니다.
"""
from __future__ import annotations
import json, os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

SARIF_SCHEMA = ("https://raw.githubusercontent.com/oasis-tcs/"
                "sarif-spec/master/Documents/CommitteeSpecifications/"
                "2.1.0/sarif-schema-2.1.0.json")

SEV_SARIF = {
    "CRITICAL":"error","critical":"error",
    "HIGH":"error","high":"error",
    "MEDIUM":"warning","medium":"warning",
    "LOW":"note","low":"note",
    "INFO":"none","info":"none",
}

def build_unified_sarif(
    code_findings:    List[Dict] = None,
    forensic_findings:List[Dict] = None,
    vt_findings:      List[Dict] = None,
    sysmon_findings:  List[Dict] = None,
    sigma_findings:   List[Dict] = None,
    meta:             Dict       = None,
) -> Dict:
    """
    모든 수집기 결과를 단일 SARIF로 병합

    Args:
        code_findings:    SAST 코드 스캔 결과
        forensic_findings:포렌식 수집 결과
        vt_findings:      VirusTotal 스캔 결과
        sysmon_findings:  Sysmon·SysmonCollector 결과
        sigma_findings:   SIGMA 엔진 탐지 결과
        meta:             메타데이터 (프로젝트명·커밋 등)
    """
    meta = meta or {}
    runs = []

    # ── 코드 스캔 (SAST) run ──────────────────────────────────────────────────
    if code_findings:
        runs.append(_build_code_run(code_findings, meta))

    # ── 포렌식 run ────────────────────────────────────────────────────────────
    if forensic_findings:
        runs.append(_build_forensic_run(forensic_findings))

    # ── VirusTotal run ────────────────────────────────────────────────────────
    if vt_findings:
        from reports.sarif import build_vt_sarif
        vt_sarif = build_vt_sarif(vt_findings, meta)
        if vt_sarif.get("runs"):
            runs.extend(vt_sarif["runs"])

    # ── Sysmon run ────────────────────────────────────────────────────────────
    if sysmon_findings:
        runs.append(_build_sysmon_run(sysmon_findings))

    # ── SIGMA run ─────────────────────────────────────────────────────────────
    if sigma_findings:
        runs.append(_build_sigma_run(sigma_findings))

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs":    runs,
        "properties": {
            "generated_by": "NextSAST v7.1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_runs":   len(runs),
            "total_results":sum(len(r.get("results",[])) for r in runs),
            "meta":         meta,
        },
    }


def _build_code_run(findings: List[Dict], meta: Dict) -> Dict:
    rules   = {}
    results = []
    for f in findings:
        rule_id = f.get("rule_id","") or f.get("id","UNKNOWN")
        sev     = f.get("severity","MEDIUM")
        if rule_id not in rules:
            rules[rule_id] = {
                "id":   rule_id,
                "name": f.get("name","") or rule_id,
                "shortDescription": {"text": f.get("description","")[:200]},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev,"warning")},
                "helpUri": f.get("url",""),
                "properties": {
                    "severity": sev,
                    "cwe":      f.get("cwe",""),
                    "tags":     ["sast","nextsast"],
                },
            }
        filepath = f.get("filepath","") or f.get("file","unknown")
        line     = f.get("line",1) or 1
        results.append({
            "ruleId":  rule_id,
            "level":   SEV_SARIF.get(sev,"warning"),
            "message": {"text": f.get("message","") or f.get("detail","")[:300]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": filepath},
                "region": {"startLine": int(line)},
            }}],
            "properties": {
                "cvss":       f.get("cvss_score",0),
                "cve":        f.get("cve",""),
                "remediation":f.get("remediation","")[:200],
            },
        })
    return {
        "tool": {"driver": {
            "name":    "NextSAST SAST",
            "version": "7.1.0",
            "informationUri": "https://github.com/nextsast",
            "rules":   list(rules.values()),
        }},
        "results": results,
    }


def _build_forensic_run(findings: List[Dict]) -> Dict:
    rules   = {}
    results = []
    for f in findings:
        rule_id = f.get("pattern","") or f.get("rule","FOR-001")
        sev     = f.get("severity","MEDIUM")
        if rule_id not in rules:
            rules[rule_id] = {
                "id":   rule_id,
                "name": f.get("solution_name","") or "Forensic Finding",
                "shortDescription": {"text": f"포렌식 탐지: {rule_id}"},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev,"warning")},
                "properties": {"tags": ["forensic","nextsast"]},
            }
        results.append({
            "ruleId":  rule_id,
            "level":   SEV_SARIF.get(sev,"warning"),
            "message": {"text": (f.get("matched","") or f.get("context",""))[:300]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {
                    "uri": f.get("source_file","") or f.get("log_path","forensic"),
                },
            }}],
            "properties": {"source": f.get("solution_id","forensic")},
        })
    return {
        "tool": {"driver": {
            "name":    "NextSAST Forensic",
            "version": "7.1.0",
            "rules":   list(rules.values()),
        }},
        "results": results,
    }


def _build_sysmon_run(findings: List[Dict]) -> Dict:
    rules   = {}
    results = []
    for f in findings:
        cat   = f.get("category","sysmon")
        sev   = f.get("severity","MEDIUM")
        eid   = f.get("event_id",0)
        rid   = f.get("rule_id",f"SYSMON-EID-{eid}")
        if rid not in rules:
            rules[rid] = {
                "id":   rid,
                "name": f.get("event_name","Sysmon Event"),
                "shortDescription": {"text": f.get("finding","")[:200]},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev,"warning")},
                "helpUri": "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
                "properties": {"tags": ["sysmon","windows","nextsast"]},
            }
        results.append({
            "ruleId":  rid,
            "level":   SEV_SARIF.get(sev,"warning"),
            "message": {"text": f.get("finding","") or f.get("msg","")[:300]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {
                    "uri": f.get("image","") or f.get("exe_path","unknown"),
                },
            }}],
            "properties": {
                "pid":     f.get("process_id",0) or f.get("pid",0),
                "event_id":eid,
                "cmdline": f.get("cmdline","")[:200],
            },
        })
    return {
        "tool": {"driver": {
            "name":    "NextSAST SysmonGuard",
            "version": "7.1.0",
            "informationUri": "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon",
            "rules":   list(rules.values()),
        }},
        "results": results,
    }


def _build_sigma_run(findings: List[Dict]) -> Dict:
    rules   = {}
    results = []
    for f in findings:
        rule_id = f.get("rule_id","SIGMA-001")
        sev     = f.get("severity","medium")
        if rule_id not in rules:
            rules[rule_id] = {
                "id":   rule_id,
                "name": f.get("rule_title","SIGMA Rule"),
                "shortDescription": {"text": f.get("rule_title","")[:200]},
                "defaultConfiguration": {"level": SEV_SARIF.get(sev,"warning")},
                "helpUri": "https://github.com/SigmaHQ/sigma",
                "properties": {
                    "tactic":    f.get("tactic",""),
                    "technique": f.get("technique",""),
                    "tags":      ["sigma","mitre-attack","nextsast"],
                },
            }
        results.append({
            "ruleId":  rule_id,
            "level":   SEV_SARIF.get(sev,"warning"),
            "message": {"text": f.get("matched_value","") or f.get("context","")[:300]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {
                    "uri": f.get("source_db","forensic"),
                },
            }}],
            "properties": {
                "tactic":   f.get("tactic",""),
                "technique":f.get("technique",""),
            },
        })
    return {
        "tool": {"driver": {
            "name":    "NextSAST SIGMA Engine",
            "version": "7.1.0",
            "informationUri": "https://github.com/SigmaHQ/sigma",
            "rules":   list(rules.values()),
        }},
        "results": results,
    }


def save_unified_sarif(output_path: str, **kwargs) -> str:
    """통합 SARIF 저장"""
    sarif = build_unified_sarif(**kwargs)
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)
    return output_path
