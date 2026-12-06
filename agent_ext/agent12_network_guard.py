"""
agent_ext/agent12_network_guard.py — NextSAST v7.1 Agent-12: Network Security Guard

기사 출처 네트워크 도구 통합:
  - Nmap     : 포트 스캔 + 서비스 탐지 (guru99.com)
  - tshark   : 패킷 캡처·분석 (guru99.com / Wireshark)
  - OpenVAS  : 네트워크 취약점 스캐너 (nowidol.com)
  - Lynis    : 시스템 보안 감사 (tuxcare.com)
  - ClamAV   : 악성코드 스캔 (tuxcare.com)
"""
from __future__ import annotations
import logging
import shutil
import subprocess
import tempfile
import os
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class NetworkSecurityGuard:
    """
    Agent-12: 네트워크 + 시스템 보안 가드

    실행 흐름:
      1. Nmap    → 위험 포트/서비스 탐지
      2. Lynis   → 시스템 하드닝 감사 (설치된 경우)
      3. ClamAV  → 악성코드 스캔 (설치된 경우)
      4. tshark  → 패킷 캡처 분석 (설치된 경우)
    """

    def __init__(self, timeout: int = 180):
        self.timeout = timeout

    # ── Nmap 스캔 ─────────────────────────────────────────────────────────────
    def run_nmap(self, target: str, ports: str = "1-1024") -> List[Dict]:
        """Nmap 포트 스캔 — 위험 포트 개방 탐지"""
        try:
            from network.nmap_adapter import NmapAdapter
            adapter = NmapAdapter(timeout=self.timeout)
            if adapter.is_available():
                return adapter.scan(target, ports=ports)
            logger.info("Nmap: 미설치")
        except Exception as e:
            logger.warning("Nmap 오류: %s", e)
        return []

    # ── Lynis 시스템 감사 ─────────────────────────────────────────────────────
    def run_lynis(self, report_path: Optional[str] = None) -> List[Dict]:
        """
        Lynis 시스템 보안 감사 (tuxcare.com 기사 도구)
        CIS Benchmark 기반 300+ 보안 항목 감사
        """
        lynis_bin = shutil.which("lynis")
        if not lynis_bin:
            logger.info("Lynis: 미설치 — apt install lynis")
            return []

        rpt = report_path or tempfile.mktemp(suffix=".lynis")
        cmd = ["lynis", "audit", "system", "--quiet",
               "--no-colors", "--report-file", rpt]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.timeout)
            if os.path.exists(rpt):
                return self._parse_lynis_report(rpt)
        except subprocess.TimeoutExpired:
            logger.warning("Lynis: 타임아웃")
        except Exception as e:
            logger.warning("Lynis 오류: %s", e)
        finally:
            if not report_path:
                try:
                    os.unlink(rpt)
                except OSError:
                    pass
        return []

    def _parse_lynis_report(self, path: str) -> List[Dict]:
        findings = []
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    # WARNING 항목 파싱
                    if line.startswith("warning["):
                        # warning[NETW-3032]=
                        test_id = line.split("[")[1].split("]")[0]
                        detail  = line.split("=", 1)[1] if "=" in line else ""
                        findings.append({
                            "tool":        "lynis",
                            "rule_id":     f"LYNIS-{test_id}",
                            "severity":    "MEDIUM",
                            "filepath":    "system",
                            "line":        0,
                            "message":     f"Lynis 경고: {test_id} — {detail}",
                            "test_id":     test_id,
                            "cwe_ids":     ["CWE-16"],
                            "owasp_2025":  "A05:2025",
                            "isms_p_control": "2.6.1",
                            "source_tool": "lynis",
                        })
                    # SUGGESTION 항목
                    elif line.startswith("suggestion["):
                        test_id = line.split("[")[1].split("]")[0]
                        detail  = line.split("=", 1)[1] if "=" in line else ""
                        findings.append({
                            "tool":        "lynis",
                            "rule_id":     f"LYNIS-{test_id}-SUGGEST",
                            "severity":    "LOW",
                            "filepath":    "system",
                            "line":        0,
                            "message":     f"Lynis 권고사항: {test_id} — {detail}",
                            "test_id":     test_id,
                            "cwe_ids":     ["CWE-16"],
                            "owasp_2025":  "A05:2025",
                            "isms_p_control": "2.6.1",
                            "source_tool": "lynis",
                        })
        except Exception as e:
            logger.warning("Lynis 리포트 파싱 오류: %s", e)
        return findings

    # ── ClamAV 악성코드 스캔 ──────────────────────────────────────────────────
    def run_clamav(self, scan_path: str) -> List[Dict]:
        """
        ClamAV 악성코드 스캔 (tuxcare.com 기사 도구)
        악성코드/바이러스 탐지
        """
        clam_bin = shutil.which("clamscan")
        if not clam_bin:
            logger.info("ClamAV: 미설치 — apt install clamav")
            return []

        cmd = [clam_bin, "-r", scan_path, "--infected",
               "--no-summary", "--stdout"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=self.timeout)
            return self._parse_clam_output(r.stdout)
        except subprocess.TimeoutExpired:
            logger.warning("ClamAV: 타임아웃")
        except Exception as e:
            logger.warning("ClamAV 오류: %s", e)
        return []

    def _parse_clam_output(self, stdout: str) -> List[Dict]:
        findings = []
        for line in stdout.splitlines():
            if "FOUND" in line:
                parts = line.split(":")
                filepath = parts[0].strip() if parts else ""
                virus    = parts[1].strip().replace(" FOUND", "") if len(parts) > 1 else ""
                findings.append({
                    "tool":        "clamav",
                    "rule_id":     "CLAMAV-MALWARE",
                    "severity":    "CRITICAL",
                    "filepath":    filepath,
                    "line":        0,
                    "message":     f"악성코드 탐지: {virus}",
                    "virus_name":  virus,
                    "cwe_ids":     ["CWE-506"],
                    "owasp_2025":  "A08:2025",
                    "isms_p_control": "2.9.4",
                    "source_tool": "clamav",
                })
        return findings

    # ── tshark 패킷 분석 ──────────────────────────────────────────────────────
    def run_tshark(self, pcap_file: Optional[str] = None,
                   interface: str = "lo",
                   duration: int = 10) -> List[Dict]:
        """
        tshark/Wireshark 패킷 분석 (guru99.com 기사 도구)
        평문 프로토콜 탐지, 민감 정보 노출 확인
        """
        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            logger.info("tshark: 미설치 — apt install tshark")
            return []

        if pcap_file and os.path.exists(pcap_file):
            return self._analyze_pcap(pcap_file)
        else:
            return self._capture_and_analyze(interface, duration)

    def _capture_and_analyze(self, interface: str, duration: int) -> List[Dict]:
        cap_file = tempfile.mktemp(suffix=".pcap")
        try:
            subprocess.run(
                ["tshark", "-i", interface, "-a", f"duration:{duration}",
                 "-w", cap_file, "-q"],
                capture_output=True, timeout=duration + 15
            )
            if os.path.exists(cap_file):
                return self._analyze_pcap(cap_file)
        except Exception as e:
            logger.warning("tshark 캡처 오류: %s", e)
        finally:
            try:
                os.unlink(cap_file)
            except OSError:
                pass
        return []

    def _analyze_pcap(self, pcap_file: str) -> List[Dict]:
        findings = []
        checks = [
            # (filter, rule_id, severity, message, cwe)
            ("ftp",     "TSHARK-FTP-PLAINTEXT",   "HIGH",
             "FTP 평문 전송 탐지 (자격증명 노출 위험)", "CWE-319"),
            ("telnet",  "TSHARK-TELNET-PLAINTEXT", "CRITICAL",
             "Telnet 평문 전송 탐지 (세션 하이재킹 위험)", "CWE-319"),
            ("http",    "TSHARK-HTTP-SENSITIVE",   "MEDIUM",
             "HTTP 평문 통신 탐지 (HTTPS 미적용)", "CWE-319"),
            ("dns",     "TSHARK-DNS-LEAK",         "LOW",
             "DNS 쿼리 암호화 미적용", "CWE-200"),
        ]
        for proto_filter, rule_id, severity, message, cwe in checks:
            try:
                r = subprocess.run(
                    ["tshark", "-r", pcap_file, "-Y", proto_filter,
                     "-T", "fields", "-e", "frame.number", "-q"],
                    capture_output=True, text=True, timeout=30
                )
                if r.stdout.strip():
                    count = len(r.stdout.strip().splitlines())
                    findings.append({
                        "tool":        "tshark",
                        "rule_id":     rule_id,
                        "severity":    severity,
                        "filepath":    pcap_file,
                        "line":        0,
                        "message":     f"{message} ({count} 패킷)",
                        "packet_count": count,
                        "cwe_ids":     [cwe],
                        "owasp_2025":  "A02:2025",
                        "isms_p_control": "2.7.3",
                        "source_tool": "tshark",
                    })
            except Exception:
                pass
        return findings

    # ── 전체 실행 ──────────────────────────────────────────────────────────────
    def run_all(self, target: str = None, scan_path: str = None) -> Dict:
        findings_all = []

        if target:
            nmap_r = self.run_nmap(target)
            findings_all.extend(nmap_r)
            logger.info("Nmap: %d개 발견", len(nmap_r))

        if scan_path:
            lynis_r = self.run_lynis()
            findings_all.extend(lynis_r)
            logger.info("Lynis: %d개 발견", len(lynis_r))

            clam_r = self.run_clamav(scan_path)
            findings_all.extend(clam_r)
            logger.info("ClamAV: %d개 발견", len(clam_r))

        by_sev: Dict[str, int] = {}
        for f in findings_all:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1

        return {
            "target":    target,
            "scan_path": scan_path,
            "findings":  findings_all,
            "summary":   {
                "total": len(findings_all),
                "by_severity": by_sev,
            },
            "agent": "Agent-12-Network-Guard",
        }
