"""
dast/nikto_adapter.py — NextSAST v7.1 Nikto 어댑터
Nikto: 웹서버 취약점 스캐너, 7,000+ 위험 파일/구성 탐지
출처: guru99.com + tuxcare.com 기사 도구
"""
from __future__ import annotations
import json
import logging
import subprocess
import shutil
import tempfile
import os
from typing import Dict, List

logger = logging.getLogger(__name__)

_OSVDB_CWE = {
    "OSVDB-3268": "CWE-548",  # 디렉터리 목록
    "OSVDB-3092": "CWE-200",  # 민감 파일
    "OSVDB-3233": "CWE-200",  # 서버 정보 노출
    "OSVDB-0":    "CWE-16",   # 구성 오류
}


class NiktoAdapter:
    """
    Nikto 웹서버 취약점 스캐너 어댑터.
    nikto 바이너리 미설치 시 graceful degradation.
    """

    def __init__(self, timeout: int = 300):
        self.timeout = timeout
        self._bin = shutil.which("nikto") or shutil.which("nikto.pl")

    def scan(self, target: str, port: int = 443,
             ssl: bool = True, plugins: str = "ALL") -> List[Dict]:
        """
        target 서버를 Nikto로 스캔

        Args:
            target:  스캔 대상 호스트/URL
            port:    포트 (기본 443)
            ssl:     SSL 사용 여부
            plugins: Nikto 플러그인 ('ALL' 또는 콤마 구분)
        """
        if not self._bin:
            logger.info("Nikto: 미설치 — apt install nikto")
            return []

        out_file = tempfile.mktemp(suffix=".json")
        cmd = [
            self._bin,
            "-h", target,
            "-p", str(port),
            "-Format", "json",
            "-output", out_file,
            "-nointeractive",
            "-Plugins", plugins,
        ]
        if ssl:
            cmd += ["-ssl"]

        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            if os.path.exists(out_file):
                with open(out_file, encoding="utf-8") as f:
                    raw = f.read().strip()
                if raw:
                    return self._normalize(json.loads(raw), target)
            logger.debug("Nikto 출력 없음 (rc=%d)", r.returncode)
            return []
        except subprocess.TimeoutExpired:
            logger.warning("Nikto: 타임아웃 (%ds)", self.timeout)
            return []
        except Exception as e:
            logger.warning("Nikto 오류: %s", e)
            return []
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    def _normalize(self, data: Dict, target: str) -> List[Dict]:
        findings = []
        for vuln in data.get("vulnerabilities", []):
            osvdb  = vuln.get("OSVDB", "OSVDB-0")
            cwe_id = _OSVDB_CWE.get(osvdb, "CWE-16")
            method = vuln.get("method", "GET")
            url    = vuln.get("url", target)
            sev    = self._estimate_severity(vuln.get("message", ""))

            findings.append({
                "tool":        "nikto",
                "rule_id":     f"NIKTO-{osvdb}",
                "severity":    sev,
                "filepath":    url,
                "line":        0,
                "message":     vuln.get("message", ""),
                "method":      method,
                "cwe_ids":     [cwe_id],
                "owasp_2025":  self._cwe_to_owasp(cwe_id),
                "isms_p_control": "2.10.1",
                "osvdb":       osvdb,
                "source_tool": "nikto",
            })
        return findings

    def _estimate_severity(self, msg: str) -> str:
        msg_l = msg.lower()
        if any(k in msg_l for k in ("critical", "remote code", "rce", "injection")):
            return "CRITICAL"
        if any(k in msg_l for k in ("high", "xss", "sql", "directory traversal")):
            return "HIGH"
        if any(k in msg_l for k in ("medium", "header", "cookie", "csrf")):
            return "MEDIUM"
        return "LOW"

    def _cwe_to_owasp(self, cwe: str) -> str:
        m = {"CWE-548": "A01:2025", "CWE-200": "A05:2025", "CWE-16": "A05:2025"}
        return m.get(cwe, "")

    def is_available(self) -> bool:
        return self._bin is not None
