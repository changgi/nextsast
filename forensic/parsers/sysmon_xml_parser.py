"""
forensic/parsers/sysmon_xml_parser.py
NextSAST v7.1 — Windows Sysmon 이벤트 XML 파서

Sysmon (System Monitor)은 Microsoft Sysinternals의 강화된 이벤트 로깅 도구입니다.
https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

[지원 이벤트 ID]
  Event 1  - Process Create (프로세스 생성)
  Event 2  - File Creation Time (파일 생성시간 변경)
  Event 3  - Network Connection (네트워크 연결)
  Event 4  - Sysmon State Change
  Event 5  - Process Terminate (프로세스 종료)
  Event 6  - Driver Loaded (드라이버 로드)
  Event 7  - Image Loaded (DLL 로드)
  Event 8  - CreateRemoteThread (원격 스레드 생성 → 인젝션)
  Event 9  - RawAccessRead (Raw 디스크 읽기)
  Event 10 - ProcessAccess (프로세스 접근 → LSASS 덤프)
  Event 11 - FileCreate (파일 생성)
  Event 12 - RegistryEvent Object Create/Delete
  Event 13 - RegistryEvent Value Set
  Event 14 - RegistryEvent Key/Value Rename
  Event 15 - FileCreateStreamHash
  Event 16 - Sysmon Config Change
  Event 17 - PipeEvent Created
  Event 18 - PipeEvent Connected
  Event 19 - WmiEvent Filter
  Event 20 - WmiEvent Consumer
  Event 21 - WmiEvent Consumer to Filter
  Event 22 - DNS Query
  Event 23 - File Delete
  Event 25 - Process Tampering (프로세스 변조)
  Event 26 - File Delete Detected
  Event 29 - File Executable Created
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Generator, Iterator, List, Optional

logger = logging.getLogger(__name__)

# Sysmon 이벤트 ID별 분류
SYSMON_EVENT_MAP = {
    1:  {"name": "ProcessCreate",       "category": "process",   "severity_base": "INFO"},
    2:  {"name": "FileCreateTime",      "category": "file",      "severity_base": "MEDIUM"},
    3:  {"name": "NetworkConnect",      "category": "network",   "severity_base": "INFO"},
    4:  {"name": "SysmonStateChange",   "category": "sysmon",    "severity_base": "INFO"},
    5:  {"name": "ProcessTerminate",    "category": "process",   "severity_base": "INFO"},
    6:  {"name": "DriverLoad",          "category": "driver",    "severity_base": "HIGH"},
    7:  {"name": "ImageLoad",           "category": "image",     "severity_base": "INFO"},
    8:  {"name": "CreateRemoteThread",  "category": "injection", "severity_base": "CRITICAL"},
    9:  {"name": "RawAccessRead",       "category": "disk",      "severity_base": "HIGH"},
    10: {"name": "ProcessAccess",       "category": "process",   "severity_base": "HIGH"},
    11: {"name": "FileCreate",          "category": "file",      "severity_base": "INFO"},
    12: {"name": "RegistryCreate",      "category": "registry",  "severity_base": "MEDIUM"},
    13: {"name": "RegistrySet",         "category": "registry",  "severity_base": "MEDIUM"},
    14: {"name": "RegistryRename",      "category": "registry",  "severity_base": "MEDIUM"},
    15: {"name": "FileCreateStreamHash","category": "file",      "severity_base": "HIGH"},
    16: {"name": "SysmonConfigChange",  "category": "sysmon",    "severity_base": "HIGH"},
    17: {"name": "PipeCreate",          "category": "pipe",      "severity_base": "MEDIUM"},
    18: {"name": "PipeConnect",         "category": "pipe",      "severity_base": "MEDIUM"},
    19: {"name": "WmiFilterActivity",   "category": "wmi",       "severity_base": "HIGH"},
    20: {"name": "WmiConsumerActivity", "category": "wmi",       "severity_base": "HIGH"},
    21: {"name": "WmiConsumerFilter",   "category": "wmi",       "severity_base": "HIGH"},
    22: {"name": "DnsQuery",            "category": "dns",       "severity_base": "INFO"},
    23: {"name": "FileDelete",          "category": "file",      "severity_base": "MEDIUM"},
    25: {"name": "ProcessTampering",    "category": "process",   "severity_base": "CRITICAL"},
    26: {"name": "FileDeleteDetected",  "category": "file",      "severity_base": "HIGH"},
    29: {"name": "FileExecutableCreated","category":"file",      "severity_base": "HIGH"},
}

# 고위험 이벤트 (SIGMA 탐지 연동)
HIGH_RISK_EVENTS = {8, 9, 10, 19, 20, 21, 25}

# 의심 패턴
SUSPICIOUS_SYSMON_PATTERNS = {
    "process": [
        (r"mimikatz",       "CRITICAL", "Mimikatz 실행"),
        (r"\\Temp\\.*\.exe","HIGH",     "임시 디렉토리 실행"),
        (r"-[eE]nc\s+[A-Za-z0-9+/=]{20,}", "HIGH", "PowerShell 인코딩"),
        (r"cmd.*\/c.*certutil.*-urlcache", "HIGH", "CertUtil 다운로드"),
        (r"regsvr32.*\/s.*scrobj", "HIGH", "COM 스크립트릿 실행"),
    ],
    "network": [
        (r":4444$|:5555$|:9999$|:31337$", "CRITICAL", "악성 포트"),
        (r"\.ngrok\.io|\.ngrok\.app",      "CRITICAL", "ngrok 터널"),
        (r"TOR|:9050|:9051",               "HIGH",     "Tor 연결"),
    ],
    "registry": [
        (r"CurrentVersion\\Run", "HIGH", "자동 시작 레지스트리"),
        (r"Winlogon.*userinit", "CRITICAL", "로그인 스크립트 변조"),
        (r"AppInit_DLLs",       "CRITICAL", "AppInit DLL 주입"),
    ],
    "dns": [
        (r"\.ngrok\.(io|app)", "CRITICAL", "ngrok DNS"),
        (r"pastebin\.com|paste\.ee", "HIGH", "Pastebin C2"),
    ],
}


class SysmonXmlParser:
    """
    Windows Sysmon 이벤트 XML 파서

    Sysmon 로그를 파싱하여 포렌식 DB에 저장하고
    SIGMA 규칙과 연동합니다.
    """

    def __init__(self, db_path: str = "./forensic_data/sysmon_events.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS sysmon_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id    INTEGER,
                event_name  TEXT,
                category    TEXT,
                utc_time    TEXT,
                computer    TEXT,
                process_id  INTEGER DEFAULT 0,
                image       TEXT,
                cmdline     TEXT,
                dest_ip     TEXT,
                dest_port   INTEGER DEFAULT 0,
                target_obj  TEXT,
                details     TEXT DEFAULT '{}',
                severity    TEXT DEFAULT 'INFO',
                finding     TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_se_eid ON sysmon_events(event_id);
            CREATE INDEX IF NOT EXISTS idx_se_sev ON sysmon_events(severity);
            CREATE INDEX IF NOT EXISTS idx_se_ts  ON sysmon_events(utc_time DESC);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── XML 파싱 ──────────────────────────────────────────────────────────────
    def parse_file(self, xml_path: str,
                   batch_size: int = 500) -> Dict:
        """Sysmon 이벤트 XML 파일 파싱"""
        parsed  = 0
        stored  = 0
        high_events = []

        try:
            # wevtutil 내보내기 또는 직접 수집 형식
            context = ET.iterparse(xml_path, events=("end",))
            batch   = []
            for _, elem in context:
                if elem.tag.endswith("}Event") or elem.tag == "Event":
                    event = self._parse_event(elem)
                    if event:
                        batch.append(event)
                        parsed += 1
                        if event.get("severity") in ("CRITICAL","HIGH"):
                            high_events.append(event)
                    elem.clear()

                    if len(batch) >= batch_size:
                        stored += self._save_batch(batch)
                        batch.clear()

            if batch:
                stored += self._save_batch(batch)

        except ET.ParseError as e:
            logger.warning("[SysmonParser] XML 파싱 오류: %s", e)
        except FileNotFoundError:
            return {"error": f"파일 없음: {xml_path}"}

        return {
            "parsed":       parsed,
            "stored":       stored,
            "high_events":  len(high_events),
            "top_events":   high_events[:10],
        }

    def parse_evtx_sysmon(self, evtx_path: str) -> Dict:
        """EVTX 형식 Sysmon 로그 파싱 (python-evtx 사용)"""
        try:
            import Evtx.Evtx as evtx
            parsed = 0
            stored = 0
            batch  = []

            with evtx.Evtx(evtx_path) as log:
                for record in log.records():
                    try:
                        xml_str = record.xml()
                        root    = ET.fromstring(xml_str)
                        event   = self._parse_event(root)
                        if event:
                            batch.append(event)
                            parsed += 1
                    except Exception:
                        pass

                    if len(batch) >= 500:
                        stored += self._save_batch(batch)
                        batch.clear()

            if batch:
                stored += self._save_batch(batch)

            return {"parsed": parsed, "stored": stored}

        except ImportError:
            # wevtutil fallback
            return self._parse_via_wevtutil()

    def _parse_via_wevtutil(self) -> Dict:
        """wevtutil을 통한 실시간 Sysmon 이벤트 수집"""
        import subprocess
        try:
            result = subprocess.run(
                ["wevtutil","qe","Microsoft-Windows-Sysmon/Operational",
                 "/f:XML","/c:1000"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=30
            )
            if result.returncode != 0:
                return {"error": "wevtutil 실패"}

            # 여러 이벤트를 하나의 루트로 감싸기
            xml_content = f"<Events>{result.stdout}</Events>"
            try:
                root   = ET.fromstring(xml_content)
                batch  = []
                parsed = 0
                for event_elem in root.findall("Event"):
                    event = self._parse_event(event_elem)
                    if event:
                        batch.append(event)
                        parsed += 1
                stored = self._save_batch(batch)
                return {"parsed": parsed, "stored": stored, "source": "wevtutil"}
            except ET.ParseError:
                return {"error": "XML 파싱 실패"}
        except Exception as e:
            return {"error": str(e)[:100]}

    def _parse_event(self, elem: ET.Element) -> Optional[Dict]:
        """단일 Sysmon 이벤트 파싱"""
        ns = ""
        tag = elem.tag
        if "}" in tag:
            ns = tag.split("}")[0] + "}"

        def find(path):
            el = elem.find(f"{ns}{path}")
            return el.text.strip() if el is not None and el.text else ""

        def find_data(name):
            for d in elem.findall(f".//{ns}Data"):
                if d.get("Name","") == name and d.text:
                    return d.text.strip()
            return ""

        # 이벤트 ID
        event_id_str = find("System/EventID") or find("EventID")
        if not event_id_str:
            return None
        try:
            event_id = int(event_id_str)
        except ValueError:
            return None

        ev_info  = SYSMON_EVENT_MAP.get(event_id, {"name":"Unknown","category":"other","severity_base":"INFO"})
        utc_time = find("System/TimeCreated") or find_data("UtcTime")
        computer = find("System/Computer") or ""

        # 이벤트별 필드 추출
        image    = find_data("Image") or find_data("SourceImage") or ""
        cmdline  = find_data("CommandLine") or ""
        dest_ip  = find_data("DestinationIp") or ""
        dest_port_str = find_data("DestinationPort") or "0"
        try:
            dest_port = int(dest_port_str)
        except ValueError:
            dest_port = 0
        target   = (find_data("TargetObject") or find_data("TargetImage") or
                    find_data("QueryName") or find_data("FileName") or "")
        pid_str  = find_data("ProcessId") or "0"
        try:
            pid = int(pid_str)
        except ValueError:
            pid = 0

        # 상세 정보
        details = {}
        for d in elem.findall(f".//{ns}Data"):
            name = d.get("Name","")
            if name and d.text:
                details[name] = d.text.strip()[:200]

        # 심각도 분석
        severity, finding = self._analyze_severity(
            event_id, image, cmdline, dest_ip, dest_port, target)

        if severity == "INFO" and event_id not in HIGH_RISK_EVENTS:
            return None  # 정상 이벤트는 스킵

        return {
            "event_id":  event_id,
            "event_name":ev_info["name"],
            "category":  ev_info["category"],
            "utc_time":  utc_time,
            "computer":  computer[:60],
            "process_id":pid,
            "image":     image[:300],
            "cmdline":   cmdline[:500],
            "dest_ip":   dest_ip[:45],
            "dest_port": dest_port,
            "target_obj":target[:300],
            "details":   json.dumps(details, ensure_ascii=False),
            "severity":  severity,
            "finding":   finding[:300],
        }

    def _analyze_severity(self, event_id: int, image: str,
                           cmdline: str, dest_ip: str,
                           dest_port: int, target: str) -> tuple:
        """이벤트 심각도 분석"""
        ev_info = SYSMON_EVENT_MAP.get(event_id,{})
        base    = ev_info.get("severity_base","INFO")

        # 고위험 이벤트
        if event_id == 8:
            return "CRITICAL", f"원격 스레드 생성 — DLL 인젝션 의심"
        if event_id == 10:
            if "lsass" in (image+target).lower():
                return "CRITICAL", "LSASS 접근 — 자격증명 덤프 의심"
        if event_id == 25:
            return "CRITICAL", "프로세스 변조 탐지 (Process Tampering)"

        # 프로세스 패턴
        combined = f"{image} {cmdline} {target}".lower()
        for cat, patterns in SUSPICIOUS_SYSMON_PATTERNS.items():
            for pat, sev, desc in patterns:
                if re.search(pat, combined, re.I):
                    return sev, desc

        # 네트워크 의심 포트
        if event_id == 3 and dest_port in {4444,5555,9999,31337,9050,9051}:
            return "CRITICAL", f"의심 포트 연결: {dest_port}"

        # WMI 이벤트 구독
        if event_id in {19,20,21}:
            return "HIGH", "WMI 이벤트 구독 — 지속성/측면이동 의심"

        return base, ""

    def _save_batch(self, events: List[Dict]) -> int:
        conn = self._conn()
        saved = 0
        for ev in events:
            try:
                conn.execute("""
                    INSERT INTO sysmon_events
                    (event_id,event_name,category,utc_time,computer,
                     process_id,image,cmdline,dest_ip,dest_port,
                     target_obj,details,severity,finding)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    ev["event_id"], ev["event_name"], ev["category"],
                    ev["utc_time"], ev["computer"], ev["process_id"],
                    ev["image"], ev["cmdline"], ev["dest_ip"],
                    ev["dest_port"], ev["target_obj"], ev["details"],
                    ev["severity"], ev["finding"],
                ))
                saved += 1
            except sqlite3.Error:
                pass
        conn.commit()
        conn.close()
        return saved

    # ── 실시간 수집 ───────────────────────────────────────────────────────────
    def collect_live(self, channel: str = "Microsoft-Windows-Sysmon/Operational",
                     count: int = 500) -> Dict:
        """Windows에서 실시간 Sysmon 이벤트 수집"""
        return self._parse_via_wevtutil()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_critical_events(self, hours: int = 24) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM sysmon_events
            WHERE severity IN ('CRITICAL','HIGH')
            AND utc_time > datetime('now',?)
            ORDER BY utc_time DESC LIMIT 100
        """, (f"-{hours} hours",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_by_event_id(self, event_id: int,
                         limit: int = 50) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute(
            "SELECT * FROM sysmon_events WHERE event_id=? ORDER BY utc_time DESC LIMIT ?",
            (event_id, limit)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total  = conn.execute("SELECT COUNT(*) FROM sysmon_events").fetchone()[0]
        crit   = conn.execute("SELECT COUNT(*) FROM sysmon_events WHERE severity='CRITICAL'").fetchone()[0]
        by_id  = {r[0]:r[1] for r in conn.execute(
            "SELECT event_id, COUNT(*) FROM sysmon_events GROUP BY event_id ORDER BY 2 DESC LIMIT 10"
        ).fetchall()}
        conn.close()
        return {
            "total_events":   total,
            "critical_events":crit,
            "by_event_id":    by_id,
            "supported_event_ids": len(SYSMON_EVENT_MAP),
            "high_risk_event_ids": sorted(HIGH_RISK_EVENTS),
        }
