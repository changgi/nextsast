"""
agent_ext/agent17_virustotal.py
NextSAST v7.1 — Agent-17: VirusTotal Guard

Process Explorer 방식으로:
- 실행 중 프로세스 해시 → VT 자동 조회
- 포렌식 수집 파일 VT 검사
- 브라우저 다운로드 파일 검사
- 코드 취약점 ↔ VT 악성파일 교차 검증
"""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

AGENT_ID   = "agent-17"
AGENT_NAME = "VirusTotal Guard"
AGENT_VER  = "7.1.0"


class Agent17VirusTotalGuard:

    AGENT_ID   = AGENT_ID
    AGENT_NAME = AGENT_NAME

    def __init__(self, api_key: str = None,
                 forensic_dir: str = "./forensic_data"):
        self.forensic_dir = forensic_dir
        try:
            from forensic.collectors.virustotal_scanner import VirusTotalScanner
            self.vt = VirusTotalScanner(api_key=api_key,
                                        db_path=f"{forensic_dir}/vt_cache.db")
        except ImportError:
            self.vt = None

    def run(self, context: Dict = None) -> Dict:
        """에이전트 실행"""
        context = context or {}
        if not self.vt:
            return {"error": "VirusTotalScanner 로드 실패"}

        results = {
            "agent_id":   AGENT_ID,
            "agent_name": AGENT_NAME,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }

        # 전체 VT 스캔
        scan_result = self.vt.run_full_scan(
            scan_processes=context.get("scan_processes", True),
            scan_forensic=context.get("scan_forensic", True),
            scan_downloads=context.get("scan_downloads", True),
            forensic_dir=self.forensic_dir,
        )
        results["scan"] = scan_result
        results["stats"] = self.vt.stats()

        # 악성 발견 → 코드 스캔과 교차 검증
        code_findings = context.get("code_findings", [])
        if code_findings:
            results["cross_verify"] = self._cross_verify(
                scan_result, code_findings)

        # HTML 리포트
        try:
            from forensic.collectors.virustotal_scanner import generate_vt_html_report
            import os
            out = os.path.join(self.forensic_dir, "output",
                               "vt_report.html")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            generate_vt_html_report(self.vt, scan_result, out)
            results["html_report"] = out
        except Exception as e:
            logger.debug("VT HTML 보고서 실패: %s", e)

        results["completed_at"] = datetime.now(timezone.utc).isoformat()
        return results

    def _cross_verify(self, scan_result: Dict,
                      code_findings: List[Dict]) -> List[Dict]:
        """코드 취약점 ↔ VT 악성파일 교차 검증"""
        cross = []
        malicious = self.vt.get_malicious_files(min_detected=1)
        malicious_names = {f.get("file_name","").lower()
                           for f in malicious if f.get("file_name")}
        malicious_paths = {f.get("file_path","").lower()
                           for f in malicious if f.get("file_path")}

        for finding in code_findings:
            fpath = finding.get("filepath","").lower()
            fname = fpath.split("/")[-1].split("\\")[-1]
            if (fname in malicious_names or
                any(mp and mp in fpath for mp in malicious_paths)):
                cross.append({
                    "code_finding":  finding.get("rule_id",""),
                    "severity":      "CRITICAL",
                    "message": (f"코드 취약점 [{finding.get('rule_id','')}]가 "
                                f"VT 악성 탐지 파일과 동일: {fname}"),
                    "vt_detected": next(
                        (f.get("detected_by",0) for f in malicious
                         if f.get("file_name","").lower() == fname), 0),
                })
        return cross
