"""
json_reporter.py ─ JSON 보고서 출력
"""

import json
from datetime import datetime
from typing import List, Dict


TOOL_INFO = {
    "name": "NextSAST",
    "version": "7.1.0",
    "standards": ["KISA-47", "OWASP-2025", "CWE-TOP25-2025", "ISMS-P-2.9.4", "SARIF-2.1.0"],
    "engine": "L1+L2+L3 Agentic 8-Agent Hybrid Engine",
}


def build_json(meta: Dict, findings: List[Dict], stats: Dict) -> Dict:
    return {
        "nextsast_version":  "7.1.0",
        "tool":              TOOL_INFO,
        "scan_metadata":     meta,
        "statistics":        stats,
        "compliance": {
            "kisa_47_coverage":   len(set(f.get("kisa_code","") for f in findings if f.get("kisa_code"))),
            "owasp_2025_coverage": len(set(f.get("owasp_2025","").split(":")[0] for f in findings if f.get("owasp_2025"))),
            "isms_p_control":     "2.9.4",
            "legal_basis": [
                "전자정부법 제45조 (정보시스템 보안조치)",
                "정보통신망법 제48조",
                "개인정보보호법 제29조 (안전조치의무)",
                "소프트웨어진흥법 제48조",
            ],
        },
        "findings": findings,
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }


def save_json(meta: Dict, findings: List[Dict], stats: Dict, path: str):
    data = build_json(meta, findings, stats)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
