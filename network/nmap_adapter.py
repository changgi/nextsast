"""
network/nmap_adapter.py — NextSAST v7.1 Nmap 어댑터
Nmap: 네트워크 탐색·보안 감사 (guru99.com 기사 도구)
포트스캔 + 서비스 탐지 + CVE 관련 포트 위험 분석
"""
from __future__ import annotations
import logging
import shutil
import subprocess
import xml.etree.ElementTree as ET
import tempfile
import os
from typing import Dict, List

logger = logging.getLogger(__name__)

# 위험 포트 → 설명 + CWE
_RISKY_PORTS: Dict[int, Dict] = {
    21:   {"name": "FTP",          "severity": "HIGH",   "cwe": "CWE-319"},
    22:   {"name": "SSH",          "severity": "INFO",   "cwe": ""},
    23:   {"name": "Telnet",       "severity": "CRITICAL","cwe": "CWE-319"},
    25:   {"name": "SMTP",         "severity": "MEDIUM", "cwe": "CWE-16"},
    80:   {"name": "HTTP",         "severity": "MEDIUM", "cwe": "CWE-16"},
    110:  {"name": "POP3",         "severity": "MEDIUM", "cwe": "CWE-319"},
    135:  {"name": "MSRPC",        "severity": "HIGH",   "cwe": "CWE-284"},
    139:  {"name": "NetBIOS",      "severity": "HIGH",   "cwe": "CWE-284"},
    143:  {"name": "IMAP",         "severity": "MEDIUM", "cwe": "CWE-319"},
    443:  {"name": "HTTPS",        "severity": "INFO",   "cwe": ""},
    445:  {"name": "SMB",          "severity": "CRITICAL","cwe": "CWE-284"},
    1433: {"name": "MSSQL",        "severity": "HIGH",   "cwe": "CWE-89"},
    1521: {"name": "Oracle DB",    "severity": "HIGH",   "cwe": "CWE-89"},
    2375: {"name": "Docker TCP",   "severity": "CRITICAL","cwe": "CWE-284"},
    2376: {"name": "Docker TLS",   "severity": "HIGH",   "cwe": "CWE-284"},
    3306: {"name": "MySQL",        "severity": "HIGH",   "cwe": "CWE-89"},
    3389: {"name": "RDP",          "severity": "CRITICAL","cwe": "CWE-284"},
    4444: {"name": "Metasploit",   "severity": "CRITICAL","cwe": "CWE-284"},
    5432: {"name": "PostgreSQL",   "severity": "HIGH",   "cwe": "CWE-89"},
    5900: {"name": "VNC",          "severity": "HIGH",   "cwe": "CWE-284"},
    5984: {"name": "CouchDB",      "severity": "HIGH",   "cwe": "CWE-284"},
    6379: {"name": "Redis",        "severity": "CRITICAL","cwe": "CWE-284"},
    8080: {"name": "HTTP Alt",     "severity": "MEDIUM", "cwe": "CWE-16"},
    8443: {"name": "HTTPS Alt",    "severity": "MEDIUM", "cwe": "CWE-16"},
    9200: {"name": "Elasticsearch","severity": "CRITICAL","cwe": "CWE-284"},
    27017:{"name": "MongoDB",      "severity": "CRITICAL","cwe": "CWE-284"},
}


class NmapAdapter:
    """Nmap 네트워크 스캐너 어댑터"""

    def __init__(self, timeout: int = 300):
        self.timeout = timeout
        self._bin = shutil.which("nmap")

    def scan(self, target: str,
             ports: str = "1-65535",
             scan_type: str = "SV",
             os_detect: bool = False) -> List[Dict]:
        """
        target에 대한 Nmap 스캔 수행

        Args:
            target:    IP / 호스트명 / CIDR
            ports:     포트 범위 (예: '1-1024', '22,80,443', '1-65535')
            scan_type: 'S'=SYN, 'SV'=서비스버전, 'SC'=스크립트
            os_detect: OS 탐지 여부 (root 필요)
        """
        if not self._bin:
            logger.info("Nmap: 미설치 — apt install nmap")
            return []

        out_file = tempfile.mktemp(suffix=".xml")
        cmd = ["nmap", f"-{scan_type}", "-p", ports, "-oX", out_file, "--open"]
        if os_detect:
            cmd.append("-O")
        cmd.append(target)

        try:
            subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            if os.path.exists(out_file):
                return self._parse_xml(out_file, target)
            return []
        except subprocess.TimeoutExpired:
            logger.warning("Nmap: 타임아웃 (%ds)", self.timeout)
            return []
        except Exception as e:
            logger.warning("Nmap 오류: %s", e)
            return []
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    def scan_quick(self, target: str) -> List[Dict]:
        """Top 1000 포트 빠른 스캔"""
        return self.scan(target, ports="1-1024", scan_type="SV")

    def _parse_xml(self, xml_file: str, target: str) -> List[Dict]:
        findings = []
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            for host in root.findall("host"):
                addr_el = host.find("address")
                ip = addr_el.get("addr", target) if addr_el is not None else target

                ports_el = host.find("ports")
                if ports_el is None:
                    continue
                for port_el in ports_el.findall("port"):
                    portid  = int(port_el.get("portid", 0))
                    proto   = port_el.get("protocol", "tcp")
                    state_el = port_el.find("state")
                    state   = state_el.get("state", "") if state_el is not None else ""
                    if state != "open":
                        continue

                    svc_el  = port_el.find("service")
                    svc     = svc_el.get("name", "") if svc_el is not None else ""
                    prod    = svc_el.get("product", "") if svc_el is not None else ""
                    ver     = svc_el.get("version", "") if svc_el is not None else ""

                    risk_info = _RISKY_PORTS.get(portid, {})
                    if risk_info.get("severity", "INFO") == "INFO":
                        continue  # 일반 포트는 INFO 제외

                    severity = risk_info.get("severity", "LOW")
                    cwe_id   = risk_info.get("cwe", "")
                    name     = risk_info.get("name", svc)

                    findings.append({
                        "tool":      "nmap",
                        "rule_id":   f"NMAP-PORT-{portid}",
                        "severity":  severity,
                        "filepath":  f"{ip}:{portid}/{proto}",
                        "line":      0,
                        "message":   (
                            f"위험 포트 개방: {portid}/{proto} ({name}) "
                            f"서비스: {prod} {ver}".strip()
                        ),
                        "ip":        ip,
                        "port":      portid,
                        "protocol":  proto,
                        "service":   svc,
                        "product":   prod,
                        "version":   ver,
                        "cwe_ids":   [cwe_id] if cwe_id else [],
                        "owasp_2025": "A05:2025",  # Security Misconfiguration
                        "isms_p_control": "2.6.1",
                        "source_tool": "nmap",
                    })
        except ET.ParseError as e:
            logger.warning("Nmap XML 파싱 오류: %s", e)
        return findings

    def is_available(self) -> bool:
        return self._bin is not None
