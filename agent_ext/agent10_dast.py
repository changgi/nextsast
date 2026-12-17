"""
agent_ext/agent10_dast.py — NextSAST v7.1 Agent-10: DAST Orchestrator
DAST 도구 통합 조율: OWASP ZAP + Nikto + SQLMap 결과 병합 및 중복 제거
출처: guru99.com 기사 도구 (ZAP, Nikto, SQLMap, w3af)
"""
from __future__ import annotations
import logging
import hashlib
from typing import Dict, List

logger = logging.getLogger(__name__)

# DAST 결과 심각도 우선순위
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class DASTOrchestrator:
    """
    Agent-10: DAST 도구 통합 오케스트레이터

    통합 도구:
      - OWASP ZAP : 웹 앱 동적 스캐너 (proxy/spider/ascan)
      - Nikto      : 웹서버 구성 취약점 (7,000+ 체크)
      - SQLMap     : SQL Injection 전문 탐지
      - w3af       : 웹 앱 공격·감사 프레임워크 (200+ 취약점)
    """

    def __init__(self, enable_zap: bool = True, enable_nikto: bool = True,
                 enable_sqlmap: bool = False, timeout: int = 300):
        self.enable_zap     = enable_zap
        self.enable_nikto   = enable_nikto
        self.enable_sqlmap  = enable_sqlmap
        self.timeout        = timeout
        self._results: Dict[str, List[Dict]] = {}

    # ── 전체 DAST 실행 ─────────────────────────────────────────────────────────
    def run_all(self, target_url: str) -> Dict:
        """
        대상 URL에 모든 DAST 도구 실행

        Returns:
            {
              "target": url,
              "findings": [...],  # 병합·중복제거된 결과
              "by_tool": {...},   # 도구별 결과
              "summary": {...},
            }
        """
        findings_all: List[Dict] = []

        # ── ZAP ───────────────────────────────────────────────────────────────
        if self.enable_zap:
            try:
                from dast.zap_adapter import ZAPAdapter
                zap = ZAPAdapter(timeout=self.timeout)
                if zap.is_available():
                    zap_findings = zap.scan_url_cli(target_url)
                    self._results["zaproxy"] = zap_findings
                    findings_all.extend(zap_findings)
                    logger.info("ZAP: %d개 발견", len(zap_findings))
                else:
                    logger.info("ZAP: 미설치 (skip)")
            except Exception as e:
                logger.warning("ZAP 오류: %s", e)

        # ── Nikto ─────────────────────────────────────────────────────────────
        if self.enable_nikto:
            try:
                from dast.nikto_adapter import NiktoAdapter
                nikto = NiktoAdapter(timeout=self.timeout)
                if nikto.is_available():
                    host = self._extract_host(target_url)
                    ssl  = target_url.startswith("https")
                    nikto_findings = nikto.scan(host, ssl=ssl)
                    self._results["nikto"] = nikto_findings
                    findings_all.extend(nikto_findings)
                    logger.info("Nikto: %d개 발견", len(nikto_findings))
                else:
                    logger.info("Nikto: 미설치 (skip)")
            except Exception as e:
                logger.warning("Nikto 오류: %s", e)

        # ── SQLMap (enable_sqlmap=True인 경우만) ──────────────────────────────
        if self.enable_sqlmap:
            try:
                sqlmap_findings = self._run_sqlmap(target_url)
                self._results["sqlmap"] = sqlmap_findings
                findings_all.extend(sqlmap_findings)
                logger.info("SQLMap: %d개 발견", len(sqlmap_findings))
            except Exception as e:
                logger.warning("SQLMap 오류: %s", e)

        # ── 병합·중복제거·정렬 ─────────────────────────────────────────────────
        merged = self._deduplicate(findings_all)
        merged.sort(key=lambda x: _SEV_ORDER.get(x.get("severity","INFO"), 4))

        return {
            "target":   target_url,
            "findings": merged,
            "by_tool":  self._results,
            "summary":  self._make_summary(merged),
            "agent":    "Agent-10-DAST",
        }

    # ── SQLMap 실행 ────────────────────────────────────────────────────────────
    def _run_sqlmap(self, url: str) -> List[Dict]:
        """SQLMap SQL Injection 탐지 (guru99.com 기사 도구)"""
        import shutil
        import subprocess
        import tempfile

        sqlmap_bin = shutil.which("sqlmap")
        if not sqlmap_bin:
            logger.info("SQLMap: 미설치 — pip install sqlmap")
            return []

        out_dir = tempfile.mkdtemp(prefix="sqlmap_")
        cmd = [
            sqlmap_bin, "-u", url,
            "--batch",          # 비대화형
            "--level", "1",
            "--risk", "1",
            "--output-dir", out_dir,
            "--forms",
            "--crawl", "1",
            "--timeout", "10",
            "--retries", "1",
        ]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.timeout)
            # SQLMap 결과 파싱 (session 파일)
            return self._parse_sqlmap_output(out_dir, url)
        except Exception as e:
            logger.warning("SQLMap 실행 오류: %s", e)
            return []

    def _parse_sqlmap_output(self, out_dir: str, url: str) -> List[Dict]:
        import glob
        findings = []
        for log_file in glob.glob(f"{out_dir}/**/log", recursive=True):
            try:
                with open(log_file, encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                if "sqlmap identified the following injection point" in content:
                    findings.append({
                        "tool":        "sqlmap",
                        "rule_id":     "SQLMAP-SQLI-001",
                        "severity":    "CRITICAL",
                        "filepath":    url,
                        "line":        0,
                        "message":     "SQL Injection 취약점 탐지 (SQLMap)",
                        "detail":      content[:500],
                        "cwe_ids":     ["CWE-89"],
                        "owasp_2025":  "A03:2025",
                        "isms_p_control": "2.10.1",
                        "source_tool": "sqlmap",
                    })
            except Exception:
                pass
        return findings

    # ── 중복 제거 ──────────────────────────────────────────────────────────────
    def _deduplicate(self, findings: List[Dict]) -> List[Dict]:
        seen = set()
        unique = []
        for f in findings:
            key = hashlib.sha256(
                f"{f.get('tool','')}-{f.get('filepath','')}-{f.get('message','')[:50]}".encode()
            ).hexdigest()
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _extract_host(self, url: str) -> str:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.hostname or url

    def _make_summary(self, findings: List[Dict]) -> Dict:
        by_sev: Dict[str, int] = {}
        by_tool: Dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
            t = f.get("tool", "unknown")
            by_tool[t] = by_tool.get(t, 0) + 1
        return {
            "total":       len(findings),
            "by_severity": by_sev,
            "by_tool":     by_tool,
            "critical":    by_sev.get("CRITICAL", 0),
            "high":        by_sev.get("HIGH", 0),
        }

    # ── 가용 도구 목록 ─────────────────────────────────────────────────────────
    def available_tools(self) -> List[str]:
        tools = []
        import shutil
        if shutil.which("zap.sh") or shutil.which("zaproxy"):
            tools.append("zaproxy")
        if shutil.which("nikto"):
            tools.append("nikto")
        if shutil.which("sqlmap"):
            tools.append("sqlmap")
        if shutil.which("w3af_console") or shutil.which("w3af"):
            tools.append("w3af")
        return tools
