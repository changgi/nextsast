"""
forensic/parsers/evtx_parser.py
NextSAST v7.1 — 포렌식 파일 파서 모음

Windows EVTX 이벤트 로그, 레지스트리 하이브, PCAP 네트워크 캡처,
SQLite DB (브라우저 캐시 포함) 파싱

설치 선택:
  pip install python-evtx   # EVTX 파싱
  pip install dpkt          # PCAP 파싱
  pip install python-registry  # 레지스트리
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sqlite3
import struct
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple


# ══ 유틸 ════════════════════════════════════════════════════════════════════

def _hash(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:16]


# ══ EVTX 파서 ═════════════════════════════════════════════════════════════════

# Windows 보안 이벤트 ID 맵핑
SECURITY_EVENT_IDS: Dict[int, Dict] = {
    # 로그인/로그오프
    4624: {"name": "로그인 성공",          "severity": "INFO",     "category": "auth"},
    4625: {"name": "로그인 실패",          "severity": "HIGH",     "category": "auth"},
    4634: {"name": "로그오프",             "severity": "INFO",     "category": "auth"},
    4648: {"name": "명시적 자격증명 로그인","severity": "MEDIUM",   "category": "auth"},
    4672: {"name": "관리자 로그인",        "severity": "MEDIUM",   "category": "auth"},
    4720: {"name": "계정 생성",            "severity": "HIGH",     "category": "account"},
    4722: {"name": "계정 활성화",          "severity": "MEDIUM",   "category": "account"},
    4723: {"name": "비밀번호 변경 시도",    "severity": "MEDIUM",   "category": "account"},
    4724: {"name": "비밀번호 초기화",      "severity": "HIGH",     "category": "account"},
    4728: {"name": "보안 그룹 멤버 추가",  "severity": "HIGH",     "category": "account"},
    4732: {"name": "로컬 그룹 멤버 추가",  "severity": "HIGH",     "category": "account"},
    4740: {"name": "계정 잠금",            "severity": "HIGH",     "category": "auth"},
    4756: {"name": "유니버설 그룹 멤버 추가","severity":"HIGH",    "category": "account"},
    4776: {"name": "자격증명 검증",        "severity": "MEDIUM",   "category": "auth"},
    # 프로세스
    4688: {"name": "프로세스 생성",        "severity": "LOW",      "category": "process"},
    4689: {"name": "프로세스 종료",        "severity": "INFO",     "category": "process"},
    # 정책
    4697: {"name": "서비스 설치",          "severity": "HIGH",     "category": "service"},
    4698: {"name": "예약 작업 생성",       "severity": "HIGH",     "category": "task"},
    4702: {"name": "예약 작업 수정",       "severity": "HIGH",     "category": "task"},
    4703: {"name": "토큰 권한 수정",       "severity": "CRITICAL", "category": "privilege"},
    4719: {"name": "감사 정책 변경",       "severity": "CRITICAL", "category": "policy"},
    # 네트워크
    5140: {"name": "네트워크 공유 접근",   "severity": "MEDIUM",   "category": "network"},
    5156: {"name": "네트워크 연결 허용",   "severity": "LOW",      "category": "network"},
    5157: {"name": "네트워크 연결 차단",   "severity": "MEDIUM",   "category": "network"},
    # PowerShell
    4103: {"name": "PowerShell 모듈 로깅", "severity": "MEDIUM",   "category": "powershell"},
    4104: {"name": "PowerShell 스크립트 블록","severity":"HIGH",   "category": "powershell"},
    # 방어 회피 의심
    1102: {"name": "감사 로그 지워짐",     "severity": "CRITICAL", "category": "evasion"},
    4616: {"name": "시스템 시간 변경",     "severity": "CRITICAL", "category": "evasion"},
    4657: {"name": "레지스트리 값 수정",   "severity": "HIGH",     "category": "registry"},
    4660: {"name": "객체 삭제",            "severity": "HIGH",     "category": "file"},
    4663: {"name": "객체 접근 시도",       "severity": "MEDIUM",   "category": "file"},
    # Sysmon
    1:    {"name": "Sysmon: 프로세스 생성","severity": "LOW",      "category": "sysmon"},
    3:    {"name": "Sysmon: 네트워크 연결","severity": "LOW",      "category": "sysmon"},
    7:    {"name": "Sysmon: 이미지 로드",  "severity": "MEDIUM",   "category": "sysmon"},
    11:   {"name": "Sysmon: 파일 생성",    "severity": "LOW",      "category": "sysmon"},
    13:   {"name": "Sysmon: 레지스트리",   "severity": "MEDIUM",   "category": "sysmon"},
}

# 위험 PowerShell 키워드
PS_DANGER_KEYWORDS = [
    "IEX", "Invoke-Expression", "DownloadString", "DownloadFile",
    "EncodedCommand", "-enc ", "-e ", "FromBase64String",
    "Net.WebClient", "WebClient", "Net.WebRequest",
    "Invoke-WebRequest", "Bypass", "Hidden", "WindowStyle",
    "VirtualAlloc", "Marshal", "CreateThread", "shellcode",
    "mimikatz", "sekurlsa", "lsadump", "kerberos",
    "Invoke-Mimikatz", "Invoke-ReflectivePEInjection",
]

SUSPICIOUS_PROCESSES = [
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    "bitsadmin.exe", "msiexec.exe", "wmic.exe", "psexec.exe",
    "nc.exe", "ncat.exe", "nmap.exe", "mimikatz.exe",
]


class EVTXParser:
    """
    Windows EVTX 이벤트 로그 파서

    python-evtx 없이도 텍스트 export된 EVTX를 처리하거나
    wevtutil 출력을 파싱합니다.
    """

    def __init__(self):
        self._evtx_available = self._check_evtx()

    def _check_evtx(self) -> bool:
        try:
            import Evtx.Evtx as evtx
            return True
        except ImportError:
            return False

    def parse_evtx_file(self, filepath: str) -> List[Dict]:
        """EVTX 파일 파싱 (python-evtx 필요)"""
        events = []
        if not self._evtx_available:
            return self._parse_evtx_text_fallback(filepath)
        try:
            import Evtx.Evtx as evtx
            import xml.etree.ElementTree as ET
            with evtx.Evtx(filepath) as log:
                for record in log.records():
                    try:
                        xml_str = record.xml()
                        event = self._parse_event_xml(xml_str)
                        if event:
                            events.append(event)
                    except Exception:
                        pass
        except Exception as e:
            events = self._parse_evtx_text_fallback(filepath)
        return events

    def _parse_event_xml(self, xml_str: str) -> Optional[Dict]:
        """XML 형식 이벤트 파싱"""
        import xml.etree.ElementTree as ET
        try:
            xml_str = re.sub(r' xmlns[^=]*="[^"]*"', '', xml_str)
            root = ET.fromstring(xml_str)
            sys = root.find("System")
            if sys is None:
                return None

            event_id_el = sys.find("EventID")
            event_id = int(event_id_el.text or 0) if event_id_el is not None else 0
            time_el = sys.find("TimeCreated")
            timestamp = time_el.get("SystemTime", "") if time_el is not None else ""
            channel_el = sys.find("Channel")
            channel = channel_el.text if channel_el is not None else ""
            computer_el = sys.find("Computer")
            computer = computer_el.text if computer_el is not None else ""

            # EventData 수집
            data_fields = {}
            event_data = root.find("EventData")
            if event_data is not None:
                for item in event_data:
                    name = item.get("Name", f"Data_{len(data_fields)}")
                    data_fields[name] = (item.text or "").strip()

            # 이벤트 분류
            info = SECURITY_EVENT_IDS.get(event_id, {})
            severity = info.get("severity", "INFO")
            event_name = info.get("name", f"EventID {event_id}")

            # 추가 분석
            extra_findings = self._analyze_event_data(event_id, data_fields)
            if extra_findings:
                severity = max([severity, extra_findings.get("severity", "INFO")],
                               key=lambda s: {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":0}.get(s,0))

            return {
                "event_id":    event_id,
                "event_name":  event_name,
                "severity":    severity,
                "timestamp":   timestamp,
                "channel":     channel,
                "computer":    computer,
                "data":        data_fields,
                "findings":    extra_findings or {},
                "hash":        _hash(f"{event_id}{timestamp}{computer}"),
            }
        except Exception:
            return None

    def _analyze_event_data(self, event_id: int, data: Dict) -> Dict:
        """이벤트 데이터 심층 분석"""
        findings = {}

        # 4688: 프로세스 생성 분석
        if event_id == 4688:
            new_proc = data.get("NewProcessName", "").lower()
            cmdline  = data.get("CommandLine", "").lower()
            parent   = data.get("ParentProcessName", "").lower()
            for proc in SUSPICIOUS_PROCESSES:
                if proc in new_proc:
                    findings = {"severity": "HIGH",
                                "desc": f"의심 프로세스: {new_proc}"}
                    break
            # PowerShell 인코딩 명령
            if "powershell" in new_proc and ("-enc" in cmdline or "-e " in cmdline):
                findings = {"severity": "CRITICAL",
                            "desc": "PowerShell 인코딩 명령 실행"}
            # cmd.exe → powershell 체인
            if "powershell" in new_proc and "cmd.exe" in parent:
                findings["desc"] = (findings.get("desc","") +
                                    " (cmd→PS 체인)")

        # 4104: PowerShell 스크립트 블록
        elif event_id == 4104:
            script = data.get("ScriptBlockText", "")
            for kw in PS_DANGER_KEYWORDS:
                if kw.lower() in script.lower():
                    findings = {"severity": "CRITICAL",
                                "desc": f"위험 PS 키워드: {kw}",
                                "keyword": kw}
                    break

        # 4625: 로그인 실패 분석
        elif event_id == 4625:
            logon_type = data.get("LogonType", "")
            failure_reason = data.get("FailureReason", "")
            target = data.get("TargetUserName", "")
            if target.lower() in ("administrator", "admin", "root"):
                findings = {"severity": "CRITICAL",
                            "desc": f"관리자 계정 로그인 실패 (Type:{logon_type})"}

        # 1102: 감사 로그 삭제
        elif event_id == 1102:
            findings = {"severity": "CRITICAL",
                        "desc": "감사 로그 삭제됨 — 방어 회피 의심",
                        "mitre": "T1070.001"}

        # 4698/4702: 예약 작업
        elif event_id in (4698, 4702):
            task = data.get("TaskName", "")
            cmd  = data.get("SubjectUserName", "")
            findings = {"severity": "HIGH",
                        "desc": f"예약 작업: {task}",
                        "mitre": "T1053"}

        return findings

    def _parse_evtx_text_fallback(self, filepath: str) -> List[Dict]:
        """텍스트 내보내기 형식 fallback 파서"""
        events = []
        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                content = f.read()
            # wevtutil 텍스트 출력 패턴
            event_blocks = re.split(r'\n\n+', content)
            for block in event_blocks[:1000]:
                if not block.strip():
                    continue
                event_id_m = re.search(r'Event ID:\s*(\d+)', block)
                time_m     = re.search(r'Date:\s*(.+)', block)
                if event_id_m:
                    eid = int(event_id_m.group(1))
                    info = SECURITY_EVENT_IDS.get(eid, {})
                    events.append({
                        "event_id":   eid,
                        "event_name": info.get("name", f"EventID {eid}"),
                        "severity":   info.get("severity", "INFO"),
                        "timestamp":  time_m.group(1).strip() if time_m else "",
                        "channel":    "unknown",
                        "raw":        block[:300],
                        "hash":       _hash(block[:100]),
                    })
        except (OSError, PermissionError):
            pass
        return events

    def collect_via_wevtutil(self, log_name: str = "Security",
                              count: int = 500) -> List[Dict]:
        """wevtutil을 통한 실시간 이벤트 수집 (Windows 전용)"""
        import subprocess
        events = []
        try:
            result = subprocess.run(
                ["wevtutil", "qe", log_name,
                 f"/count:{count}", "/format:XML", "/rd:true"],
                capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=30
            )
            if result.returncode == 0:
                # 여러 XML 이벤트 분리
                xml_events = re.findall(r'<Event.*?</Event>', result.stdout, re.DOTALL)
                for xml_str in xml_events:
                    event = self._parse_event_xml(xml_str)
                    if event:
                        events.append(event)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return events


# ══ 레지스트리 파서 ══════════════════════════════════════════════════════════

# 보안 관련 레지스트리 키
SECURITY_REGISTRY_KEYS = {
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run": {
        "name": "자동 시작 프로그램", "severity": "HIGH", "mitre": "T1547.001"},
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce": {
        "name": "1회성 자동 실행", "severity": "HIGH", "mitre": "T1547.001"},
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run": {
        "name": "사용자 자동 시작", "severity": "HIGH", "mitre": "T1547.001"},
    r"HKLM\SYSTEM\CurrentControlSet\Services": {
        "name": "서비스 목록", "severity": "MEDIUM", "mitre": "T1543.003"},
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon": {
        "name": "Winlogon 설정", "severity": "HIGH", "mitre": "T1547.004"},
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest": {
        "name": "WDigest 인증 (자격증명 평문 저장)", "severity": "CRITICAL",
        "mitre": "T1003.001"},
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell": {
        "name": "PowerShell 정책", "severity": "MEDIUM", "mitre": "T1059.001"},
    r"HKLM\SAM\SAM\Domains\Account\Users": {
        "name": "SAM 계정 DB", "severity": "CRITICAL", "mitre": "T1003.002"},
}


class RegistryParser:
    """
    Windows 레지스트리 파서

    NTUSER.DAT, SAM, SYSTEM, SOFTWARE 등 오프라인 하이브 파싱
    + reg query 런타임 수집
    """

    def __init__(self):
        self._reg_available = self._check_reg()

    def _check_reg(self) -> bool:
        try:
            import Registry.Registry as Registry
            return True
        except ImportError:
            return False

    def collect_runtime_registry(self) -> List[Dict]:
        """reg query로 보안 관련 키 수집 (Windows 전용)"""
        import platform
        if platform.system().lower() != "windows":
            return []

        import subprocess
        results = []
        for key, info in SECURITY_REGISTRY_KEYS.items():
            try:
                r = subprocess.run(
                    ["reg", "query", key, "/s"],
                    capture_output=True, encoding="cp949", errors="replace",
                    timeout=10
                )
                if r.returncode == 0 and r.stdout.strip():
                    values = self._parse_reg_output(r.stdout)
                    results.append({
                        "key":      key,
                        "name":     info["name"],
                        "severity": info["severity"],
                        "mitre":    info.get("mitre",""),
                        "values":   values[:20],
                        "raw":      r.stdout[:500],
                        "hash":     _hash(key + r.stdout[:100]),
                    })
            except (FileNotFoundError, subprocess.TimeoutExpired):
                break
        return results

    def _parse_reg_output(self, output: str) -> List[Dict]:
        """reg query 출력 파싱"""
        values = []
        for line in output.splitlines():
            line = line.strip()
            parts = re.split(r'\s{2,}', line)
            if len(parts) >= 3:
                values.append({
                    "name": parts[0],
                    "type": parts[1],
                    "data": parts[2][:200],
                })
        return values

    def analyze_autorun(self) -> List[Dict]:
        """자동 실행 항목 분석"""
        import subprocess
        import platform
        if platform.system().lower() != "windows":
            return []

        autorun_keys = [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ]
        results = []
        for key in autorun_keys:
            try:
                r = subprocess.run(
                    ["reg", "query", key],
                    capture_output=True, encoding="cp949", errors="replace",
                    timeout=10
                )
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        line = line.strip()
                        if not line or line.startswith("HKEY"):
                            continue
                        parts = re.split(r'\s{2,}', line)
                        if len(parts) >= 3:
                            data = parts[2]
                            suspicious = any(kw in data.lower()
                                            for kw in ["temp", "appdata",
                                                       ".exe", "powershell",
                                                       "cmd"])
                            results.append({
                                "key":        key,
                                "name":       parts[0],
                                "data":       data[:200],
                                "suspicious": suspicious,
                                "severity":   "HIGH" if suspicious else "INFO",
                            })
            except (FileNotFoundError, subprocess.TimeoutExpired):
                break
        return results


# ══ PCAP 파서 ═════════════════════════════════════════════════════════════════

class PCAPParser:
    """
    네트워크 패킷 캡처(PCAP) 파서

    dpkt 또는 scapy로 파싱 (선택적 설치)
    tshark가 있으면 통계 수집
    """

    def __init__(self):
        self._dpkt   = self._check_dpkt()
        self._tshark = self._check_tshark()

    def _check_dpkt(self) -> bool:
        try:
            import dpkt
            return True
        except ImportError:
            return False

    def _check_tshark(self) -> bool:
        import subprocess
        try:
            subprocess.run(["tshark", "--version"],
                           capture_output=True, timeout=5)
            return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def analyze_pcap_with_tshark(self, pcap_path: str) -> Dict:
        """tshark로 PCAP 통계 분석"""
        if not self._tshark:
            return {"error": "tshark 미설치"}
        if not os.path.exists(pcap_path):
            return {"error": "파일 없음"}

        import subprocess
        result = {}

        # 상위 대화 쌍
        try:
            r = subprocess.run(
                ["tshark", "-r", pcap_path, "-q",
                 "-z", "conv,tcp", "-z", "conv,udp"],
                capture_output=True, text=True, timeout=30
            )
            result["conversations"] = r.stdout[:3000]
        except Exception:
            pass

        # HTTP 요청 추출
        try:
            r = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "http.request",
                 "-T", "fields", "-e", "http.host",
                 "-e", "http.request.uri", "-e", "http.user_agent"],
                capture_output=True, text=True, timeout=30
            )
            http_lines = r.stdout.strip().splitlines()[:100]
            result["http_requests"] = http_lines
        except Exception:
            pass

        # DNS 쿼리
        try:
            r = subprocess.run(
                ["tshark", "-r", pcap_path, "-Y", "dns.qry.name",
                 "-T", "fields", "-e", "dns.qry.name"],
                capture_output=True, text=True, timeout=30
            )
            dns_queries = list(set(r.stdout.strip().splitlines()))[:100]
            result["dns_queries"] = dns_queries

            # 의심 도메인 탐지
            suspicious_dns = [
                q for q in dns_queries
                if any(kw in q.lower()
                       for kw in ["ngrok", ".onion", "pastebin",
                                   "temp.sh", "webhook.site"])
            ]
            result["suspicious_dns"] = suspicious_dns
        except Exception:
            pass

        # 통계
        try:
            r = subprocess.run(
                ["tshark", "-r", pcap_path, "-q", "-z", "io,stat,1"],
                capture_output=True, text=True, timeout=30
            )
            result["traffic_stats"] = r.stdout[:1000]
        except Exception:
            pass

        return self._analyze_pcap_findings(result)

    def _analyze_pcap_findings(self, data: Dict) -> Dict:
        """PCAP 데이터에서 보안 위협 탐지"""
        findings = []

        # 의심 DNS
        for dns in data.get("suspicious_dns", []):
            findings.append({
                "type":     "SuspiciousDNS",
                "severity": "CRITICAL",
                "desc":     f"의심 도메인 쿼리: {dns}",
                "ioc":      dns,
            })

        # HTTP User-Agent 분석
        suspicious_ua_patterns = [
            "python-requests", "sqlmap", "nikto", "masscan",
            "zgrab", "Go-http-client", "libwww-perl",
        ]
        for req in data.get("http_requests", []):
            for ua in suspicious_ua_patterns:
                if ua.lower() in req.lower():
                    findings.append({
                        "type":     "ScannerUA",
                        "severity": "HIGH",
                        "desc":     f"스캐너 User-Agent: {ua}",
                        "raw":      req[:200],
                    })

        data["findings"] = findings
        data["finding_count"] = len(findings)
        return data

    def parse_pcap_dpkt(self, pcap_path: str) -> List[Dict]:
        """dpkt로 PCAP 직접 파싱"""
        if not self._dpkt:
            return []
        import dpkt
        packets = []
        try:
            with open(pcap_path, "rb") as f:
                try:
                    pcap = dpkt.pcap.Reader(f)
                except Exception:
                    pcap = dpkt.pcapng.Reader(f)

                for ts, buf in pcap:
                    try:
                        eth = dpkt.ethernet.Ethernet(buf)
                        if not isinstance(eth.data, dpkt.ip.IP):
                            continue
                        ip = eth.data
                        src = self._ip_to_str(ip.src)
                        dst = self._ip_to_str(ip.dst)

                        proto = "other"
                        payload = ""
                        if isinstance(ip.data, dpkt.tcp.TCP):
                            proto = "TCP"
                            payload = bytes(ip.data.data).decode(
                                "utf-8", errors="replace")[:200]
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            proto = "UDP"

                        packets.append({
                            "timestamp": ts,
                            "src":   src,
                            "dst":   dst,
                            "proto": proto,
                            "payload": payload[:100],
                        })
                    except Exception:
                        pass

                    if len(packets) >= 10000:
                        break
        except (OSError, Exception):
            pass
        return packets

    def _ip_to_str(self, ip_bytes: bytes) -> str:
        return ".".join(str(b) for b in ip_bytes)


# ══ SQLite 브라우저 캐시 파서 ════════════════════════════════════════════════

class SQLiteCacheParser:
    """
    브라우저·앱 SQLite DB 내용 분석

    Chrome/Firefox 등의 캐시 DB에서 민감 정보 패턴 탐지
    """

    SENSITIVE_PATTERNS = {
        "주민등록번호": r'\b\d{6}[-]\d{7}\b',
        "신용카드":     r'\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})\b',
        "비밀번호":     r'(?:password|passwd|pwd)\s*[=:]\s*[^\s\'"]{6,}',
        "API 키":       r'(?:api[_-]?key|token|secret)[^\n]{0,30}[a-zA-Z0-9]{30,}',
        "AWS 키":       r'AKIA[0-9A-Z]{16}',
        "이메일":       r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b',
        "전화번호":     r'\b01[016789][-\s]?\d{3,4}[-\s]?\d{4}\b',
    }

    def analyze_sqlite_db(self, db_path: str) -> Dict:
        """SQLite DB 분석하여 민감 정보 탐지"""
        if not os.path.exists(db_path):
            return {"error": "파일 없음"}

        import shutil
        import tempfile
        findings = []
        table_data = {}

        try:
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as t:
                tmp = t.name
            shutil.copy2(db_path, tmp)
            conn = sqlite3.connect(tmp)
            conn.row_factory = sqlite3.Row

            # 전체 테이블 목록
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()]

            for table in tables[:20]:  # 최대 20개 테이블
                try:
                    rows = conn.execute(
                        f"SELECT * FROM [{table}] LIMIT 100"
                    ).fetchall()
                    if not rows:
                        continue

                    # 각 행의 텍스트 내용에서 민감 정보 탐지
                    for row in rows:
                        row_text = " ".join(str(v or "") for v in row)
                        for pattern_name, pattern in self.SENSITIVE_PATTERNS.items():
                            m = re.search(pattern, row_text)
                            if m:
                                findings.append({
                                    "table":   table,
                                    "pattern": pattern_name,
                                    "matched": m.group()[:50] + "***",
                                    "severity": "CRITICAL" if pattern_name in
                                                ("주민등록번호","신용카드","AWS 키")
                                                else "HIGH",
                                })

                    table_data[table] = len(rows)
                except Exception:
                    pass

            conn.close()
            os.unlink(tmp)

        except Exception as e:
            return {"error": str(e)}

        return {
            "tables":     table_data,
            "findings":   findings[:50],
            "total_findings": len(findings),
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

    def scan_browser_cache_dbs(self, browser_profile_path: str) -> List[Dict]:
        """브라우저 프로파일의 모든 SQLite DB 스캔"""
        results = []
        db_files = [
            "History", "Cookies", "Login Data", "Web Data",
            "Favicons", "Media History", "places.sqlite",
            "cookies.sqlite", "formhistory.sqlite",
        ]
        for db_name in db_files:
            db_path = os.path.join(browser_profile_path, db_name)
            if os.path.exists(db_path):
                result = self.analyze_sqlite_db(db_path)
                if result.get("findings"):
                    results.append({
                        "db": db_name,
                        "path": db_path,
                        **result,
                    })
        return results
