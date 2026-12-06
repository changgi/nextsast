"""
sast_external/safety_adapter.py — NextSAST v7.1 Safety 어댑터
Safety: Python 의존성 CVE 취약점 검사 (bestmagazine.tistory.com 기사 도구)
"""
from __future__ import annotations
import json
import logging
import subprocess
import os
from typing import Dict, List

logger = logging.getLogger(__name__)

_SEV_MAP = {"critical": "CRITICAL", "high": "HIGH",
            "medium": "MEDIUM", "low": "LOW"}


class SafetyAdapter:
    """Safety Python 의존성 CVE 어댑터"""

    def __init__(self, timeout: int = 120):
        self.timeout = timeout

    def scan_file(self, requirements_file: str) -> List[Dict]:
        """requirements.txt 파일 검사"""
        if not os.path.exists(requirements_file):
            return []
        cmd = ["safety", "check", "-r", requirements_file,
               "--json", "--output", "screen"]
        return self._run(cmd)

    def scan_env(self) -> List[Dict]:
        """현재 Python 환경 전체 검사"""
        cmd = ["safety", "check", "--json", "--output", "screen"]
        return self._run(cmd)

    def scan_path(self, path: str) -> List[Dict]:
        """경로 내 requirements*.txt 자동 탐색 후 검사"""
        findings = []
        req_files = []
        for root, _, files in os.walk(path):
            for f in files:
                if f.startswith("requirements") and f.endswith(".txt"):
                    req_files.append(os.path.join(root, f))
        for rf in req_files[:5]:  # 최대 5개
            findings.extend(self.scan_file(rf))
        return findings

    def _run(self, cmd: List[str]) -> List[Dict]:
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            # Safety v3+는 --json으로 JSON 출력
            raw = (r.stdout or "").strip()
            if not raw:
                return []
            return self._normalize(raw)
        except subprocess.TimeoutExpired:
            logger.warning("Safety: 타임아웃")
            return []
        except FileNotFoundError:
            logger.warning("Safety: 바이너리 없음 — pip install safety")
            return []

    def _normalize(self, raw: str) -> List[Dict]:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        findings = []
        # Safety v3+ 구조
        vulns = []
        if isinstance(data, dict):
            vulns = data.get("vulnerabilities", data.get("affected_packages", []))
        elif isinstance(data, list):
            vulns = data

        for v in vulns:
            if isinstance(v, dict):
                pkg_name = v.get("package_name", v.get("package", ""))
                cve_id   = v.get("CVE", v.get("cve", ""))
                sev_raw  = v.get("severity", {})
                if isinstance(sev_raw, dict):
                    severity = _SEV_MAP.get(sev_raw.get("cvssv3", {}).get(
                        "base_severity", "medium").lower(), "MEDIUM")
                else:
                    severity = "MEDIUM"
                findings.append({
                    "tool":        "safety",
                    "rule_id":     f"SAFETY-{cve_id or pkg_name}",
                    "severity":    severity,
                    "filepath":    "requirements.txt",
                    "line":        0,
                    "message":     v.get("advisory", v.get("description", "")),
                    "package":     pkg_name,
                    "installed_version": v.get("installed_version", ""),
                    "fixed_version":     v.get("fixed_versions", []),
                    "cve_ids":     [cve_id] if cve_id else [],
                    "owasp_2025":  "A06:2025",  # Vulnerable Components
                    "isms_p_control": "2.2.3",
                    "source_tool": "safety",
                })
            elif isinstance(v, list) and len(v) >= 5:
                # Safety v2 구조: [package, affected, installed, advisory, id]
                pkg_name = v[0]
                findings.append({
                    "tool":        "safety",
                    "rule_id":     f"SAFETY-{v[4]}",
                    "severity":    "HIGH",
                    "filepath":    "requirements.txt",
                    "line":        0,
                    "message":     v[3],
                    "package":     pkg_name,
                    "installed_version": v[2],
                    "fixed_version": [],
                    "cve_ids":     [],
                    "owasp_2025":  "A06:2025",
                    "isms_p_control": "2.2.3",
                    "source_tool": "safety",
                })
        return findings

    def summary(self, findings: List[Dict]) -> Dict:
        by_sev: Dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
        return {"tool": "safety", "total": len(findings), "by_severity": by_sev}
