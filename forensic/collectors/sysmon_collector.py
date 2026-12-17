"""
forensic/collectors/sysmon_collector.py
NextSAST v7.1 — 크로스플랫폼 시스템 모니터링 통합 엔진

Windows Sysinternals 기능을 Python으로 구현 + 각 OS별 동등 도구 자동 선택:

┌─────────────────┬────────────────────┬─────────────────────┬──────────────────────┐
│ 기능            │ Windows            │ Linux               │ macOS                │
├─────────────────┼────────────────────┼─────────────────────┼──────────────────────┤
│ 프로세스 트리   │ procexp / WMI      │ /proc + ps          │ ps / sysctl          │
│ DLL·라이브러리  │ listdlls / WMI     │ /proc/PID/maps      │ vmmap / dylib_usage  │
│ 파일 핸들       │ handle / sysinternals│ lsof              │ lsof                 │
│ 네트워크 연결   │ tcpview / netstat  │ ss / /proc/net      │ lsof -i / netstat    │
│ 자동 시작       │ autoruns           │ systemd/cron/rc.d   │ launchd / plist      │
│ 파일 서명 검증  │ sigcheck / signtool│ gpg / sha256sum     │ codesign / spctl     │
│ 접근 권한       │ accesschk / icacls │ find -perm / getfacl│ ls -la / GetFileInfo │
│ 문자열 추출     │ strings            │ strings             │ strings              │
│ 실시간 감시     │ procmon / ETW      │ auditd / inotify    │ dtrace / fs_usage    │
│ 메모리 분석     │ rammap / vmmap     │ /proc/PID/maps      │ vm_stat / vmmap      │
│ 루트킷 탐지     │ Rootkitdetector    │ rkhunter/chkrootkit │ KnockKnock           │
│ 공통 (osquery)  │ ✅                 │ ✅                  │ ✅                   │
└─────────────────┴────────────────────┴─────────────────────┴──────────────────────┘
"""
from __future__ import annotations

# ── 플랫폼별 폴백 ──────────────────────────────────────────────────────────────
try:
    from utils.compat import IS_WINDOWS, IS_MACOS, IS_LINUX, safe_process_list, safe_network_connections
except ImportError:
    import sys
    IS_WINDOWS = sys.platform.startswith("win")
    IS_MACOS   = sys.platform == "darwin"
    IS_LINUX   = sys.platform.startswith("linux")
    safe_process_list = lambda: []
    safe_network_connections = lambda: []



import json
import logging
import os
import platform
import re
import sqlite3
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()


# ── 위험 특성 패턴 ─────────────────────────────────────────────────────────────
SUSPICIOUS_PATTERNS = {
    # 프로세스명
    "proc_name": [
        r"mimikatz", r"meterpreter", r"cobalt\s*strike", r"empire",
        r"psexec", r"wmiexec", r"powersploit",
        r"netcat|ncat|nc\.exe", r"nmap", r"masscan",
        r"cryptominer|xmrig|minerd",
    ],
    # 명령행 인자
    "cmdline": [
        r"-[eE]nc\s+[A-Za-z0-9+/=]{20,}",  # PowerShell 인코딩
        r"IEX\s*\(|Invoke-Expression",
        r"downloadstring|downloadfile",
        r"bash\s+-i\s+>&\s+/dev/tcp",
        r"nc\s+.*-e\s+/bin",
        r"curl\s+.*\|\s*sh",
        r"wget\s+.*-O\s*-\s*\|",
        r"python.*-c.*import.*os.*system",
        r"certutil.*-urlcache.*-f",
        r"regsvr32.*scrobj",
        r"wscript.*http",
        r"mshta.*http",
    ],
    # 자동 시작 경로
    "autorun_path": [
        r"\\Temp\\", r"/tmp/", r"\\AppData\\Local\\Temp",
        r"\\Downloads\\", r"/var/tmp/",
        r"\.vbs$", r"\.hta$", r"\.js$",
    ],
    # 비정상 네트워크 포트
    "suspicious_port": [
        4444, 4445, 5555, 6666, 7777, 8888, 9999,   # Metasploit
        31337, 12345, 54321,                          # 전통적 백도어
        2222, 2223, 2224,                             # 비표준 SSH
    ],
    # 비서명·비인증 실행 파일 위치
    "unsigned_location": [
        r"\\Temp\\.*\.exe$", r"C:\\Users\\.*\\AppData\\Local\\Temp",
        r"/tmp/.*\.(sh|elf|py|pl)$",
        r"C:\\ProgramData\\.*\.exe$",
    ],
}

# ── 자동 시작 위치 정의 (OS별) ────────────────────────────────────────────────
AUTORUN_LOCATIONS: Dict[str, List[Dict]] = {
    "windows": [
        {"key": "HKCU_Run",   "type": "registry",
         "path": r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"},
        {"key": "HKLM_Run",   "type": "registry",
         "path": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"},
        {"key": "HKLM_RunOnce","type": "registry",
         "path": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce"},
        {"key": "Startup_User","type": "directory",
         "path": os.path.expandvars(
             r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup")},
        {"key": "Startup_All", "type": "directory",
         "path": r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"},
        {"key": "Services",    "type": "service", "path": "services"},
        {"key": "ScheduledTasks","type":"task",    "path": "schtasks"},
        {"key": "Winlogon",    "type": "registry",
         "path": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"},
        {"key": "AppInit_DLLs","type": "registry",
         "path": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Windows"},
        {"key": "Browser_Helper","type":"registry",
         "path": r"HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"},
    ],
    "linux": [
        {"key": "systemd_user",   "type": "directory", "path": os.path.expanduser("~/.config/systemd/user")},
        {"key": "systemd_system", "type": "directory", "path": "/etc/systemd/system"},
        {"key": "cron_user",      "type": "file",       "path": os.path.expanduser("~/.crontab")},
        {"key": "cron_d",         "type": "directory",  "path": "/etc/cron.d"},
        {"key": "cron_daily",     "type": "directory",  "path": "/etc/cron.daily"},
        {"key": "rc_local",       "type": "file",       "path": "/etc/rc.local"},
        {"key": "init_d",         "type": "directory",  "path": "/etc/init.d"},
        {"key": "profile_d",      "type": "directory",  "path": "/etc/profile.d"},
        {"key": "bash_profile",   "type": "file",       "path": os.path.expanduser("~/.bash_profile")},
        {"key": "bashrc",         "type": "file",       "path": os.path.expanduser("~/.bashrc")},
        {"key": "xdg_autostart",  "type": "directory",  "path": "/etc/xdg/autostart"},
        {"key": "xdg_user_auto",  "type": "directory",  "path": os.path.expanduser("~/.config/autostart")},
        {"key": "crontab_root",   "type": "command",    "path": "crontab -l"},
        {"key": "at_jobs",        "type": "directory",  "path": "/var/spool/at"},
        {"key": "ld_preload",     "type": "file",       "path": "/etc/ld.so.preload"},  # 루트킷 징후
    ],
    "darwin": [
        {"key": "launch_agents_user","type":"directory",
         "path": os.path.expanduser("~/Library/LaunchAgents")},
        {"key": "launch_daemons",   "type":"directory", "path": "/Library/LaunchDaemons"},
        {"key": "launch_agents_lib","type":"directory", "path": "/Library/LaunchAgents"},
        {"key": "launch_daemons_sys","type":"directory","path": "/System/Library/LaunchDaemons"},
        {"key": "login_items",      "type":"command",   "path": "osascript -e 'tell app \"System Events\" to get login items'"},
        {"key": "cron_user",        "type":"command",   "path": "crontab -l"},
        {"key": "cron_d",           "type":"directory", "path": "/etc/cron.d"},
        {"key": "periodic_daily",   "type":"directory", "path": "/etc/periodic/daily"},
        {"key": "zshrc",            "type":"file",      "path": os.path.expanduser("~/.zshrc")},
        {"key": "bash_profile",     "type":"file",      "path": os.path.expanduser("~/.bash_profile")},
        {"key": "kext",             "type":"command",   "path": "kextstat"},  # 커널 확장
    ],
}


class SysmonCollector:
    """
    Sysinternals 기능 + 크로스플랫폼 시스템 모니터링 통합 엔진

    Windows/Linux/macOS 전체에서 동일한 인터페이스로:
    - 프로세스 트리 (DLL/라이브러리 포함)
    - 네트워크 연결 실시간 맵
    - 자동 시작 항목 전체 (Autoruns 방식)
    - 파일 디지털 서명 검증 (Sigcheck 방식)
    - 파일 핸들·열린 파일 (Handle/lsof 방식)
    - 명령행 인자 악성 패턴 탐지
    - 권한 이상 탐지 (SUID/서비스 권한)
    - 메모리 이상 감지
    - 실시간 파일 감시 (inotify/FSEvents)
    """

    def __init__(self,
                 db_path: str = "./forensic_data/sysmon.db",
                 vt_api_key: str = None):
        self.db_path    = db_path
        self.vt_api_key = vt_api_key or os.environ.get("VT_API_KEY","")
        self._platform  = PLATFORM
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS proc_snapshot (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                pid         INTEGER,
                ppid        INTEGER DEFAULT 0,
                name        TEXT,
                exe_path    TEXT,
                cmdline     TEXT,
                user        TEXT,
                cpu_pct     REAL DEFAULT 0,
                mem_mb      REAL DEFAULT 0,
                create_time TEXT,
                severity    TEXT DEFAULT 'CLEAN',
                findings    TEXT DEFAULT '[]',
                vt_detected INTEGER DEFAULT -1,
                dll_count   INTEGER DEFAULT 0,
                handle_count INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS network_connections (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                pid         INTEGER,
                proc_name   TEXT,
                proto       TEXT,
                local_addr  TEXT,
                local_port  INTEGER,
                remote_addr TEXT,
                remote_port INTEGER,
                state       TEXT,
                severity    TEXT DEFAULT 'CLEAN',
                is_suspicious INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS autorun_items (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time   TEXT,
                location    TEXT,
                name        TEXT,
                command     TEXT,
                enabled     INTEGER DEFAULT 1,
                signed      INTEGER DEFAULT -1,
                signer      TEXT DEFAULT '',
                hash_sha256 TEXT DEFAULT '',
                severity    TEXT DEFAULT 'CLEAN',
                vt_detected INTEGER DEFAULT -1,
                findings    TEXT DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS file_signatures (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time   TEXT,
                file_path   TEXT,
                hash_sha256 TEXT,
                hash_md5    TEXT,
                signed      INTEGER DEFAULT -1,
                signer      TEXT DEFAULT '',
                signer_valid INTEGER DEFAULT -1,
                entropy     REAL DEFAULT 0,
                strings_count INTEGER DEFAULT 0,
                suspicious_strings TEXT DEFAULT '[]',
                severity    TEXT DEFAULT 'CLEAN',
                vt_detected INTEGER DEFAULT -1
            );
            CREATE TABLE IF NOT EXISTS open_handles (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                snap_time   TEXT,
                pid         INTEGER,
                proc_name   TEXT,
                handle_type TEXT,
                handle_path TEXT,
                severity    TEXT DEFAULT 'CLEAN'
            );
            CREATE TABLE IF NOT EXISTS permissions_audit (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time   TEXT,
                path        TEXT,
                perm_octal  TEXT,
                owner       TEXT,
                group_owner TEXT,
                is_suid     INTEGER DEFAULT 0,
                is_sgid     INTEGER DEFAULT 0,
                is_world_write INTEGER DEFAULT 0,
                severity    TEXT DEFAULT 'CLEAN'
            );
            CREATE INDEX IF NOT EXISTS idx_ps_sev ON proc_snapshot(severity);
            CREATE INDEX IF NOT EXISTS idx_net_sev ON network_connections(is_suspicious);
            CREATE INDEX IF NOT EXISTS idx_ar_sev ON autorun_items(severity);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ══════════════════════════════════════════════════════════════════════════
    # 1. 프로세스 트리 (Process Explorer 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def snapshot_processes(self, check_vt: bool = False) -> List[Dict]:
        """
        전체 프로세스 트리 스냅샷 (Process Explorer 방식)
        - PID/PPID 트리 구조
        - 실행 파일 경로 및 명령행
        - 로드된 DLL/라이브러리 목록
        - 악성 패턴 탐지
        - VirusTotal 선택적 확인
        """
        snap_time = datetime.now(timezone.utc).isoformat()
        procs = self._enum_processes_native()
        results = []

        for proc in procs:
            findings = self._analyze_process(proc)
            severity = self._findings_to_severity(findings)

            # VT 확인 (선택)
            vt_detected = -1
            if check_vt and self.vt_api_key and proc.get("exe"):
                try:
                    from forensic.collectors.virustotal_scanner import VirusTotalScanner
                    vt = VirusTotalScanner(api_key=self.vt_api_key)
                    r  = vt.check_file_hash(file_path=proc["exe"])
                    if r and "detected_by" in r:
                        vt_detected = r["detected_by"]
                        if vt_detected >= 5:
                            severity = "CRITICAL"
                            findings.append({
                                "type": "vt_malware",
                                "msg":  f"VT {vt_detected}개 엔진 탐지",
                                "sev":  "CRITICAL",
                            })
                except Exception:
                    pass

            proc.update({
                "severity":    severity,
                "findings":    findings,
                "vt_detected": vt_detected,
                "snap_time":   snap_time,
            })
            results.append(proc)

            # DB 저장
            conn = self._conn()
            try:
                conn.execute("""
                    INSERT INTO proc_snapshot
                    (snap_time,pid,ppid,name,exe_path,cmdline,user,
                     cpu_pct,mem_mb,severity,findings,vt_detected,
                     dll_count,handle_count)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    snap_time, proc.get("pid",0), proc.get("ppid",0),
                    proc.get("name","")[:100], proc.get("exe","")[:500],
                    proc.get("cmdline","")[:1000], proc.get("user",""),
                    float(proc.get("cpu_pct",0)), float(proc.get("mem_mb",0)),
                    severity,
                    json.dumps(findings[:10], ensure_ascii=False),
                    vt_detected,
                    proc.get("dll_count",0), proc.get("handle_count",0),
                ))
                conn.commit()
            except sqlite3.Error:
                pass
            finally:
                conn.close()

        return results

    def _enum_processes_native(self) -> List[Dict]:
        """OS별 프로세스 열거"""
        if self._platform == "windows":
            return self._enum_win_processes()
        elif self._platform == "linux":
            return self._enum_linux_processes()
        elif self._platform == "darwin":
            return self._enum_mac_processes()
        return []

    def _enum_win_processes(self) -> List[Dict]:
        """Windows: WMI + tasklist (Process Explorer 방식)"""
        procs = []
        try:
            # WMIC로 상세 정보 수집
            result = subprocess.run(
                ["wmic", "process", "get",
                 "ProcessId,ParentProcessId,Name,ExecutablePath,"
                 "CommandLine,WorkingSetSize,ThreadCount",
                 "/format:csv"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=20
            )
            for line in result.stdout.strip().split("\n")[2:]:
                parts = line.strip().split(",")
                if len(parts) >= 7:
                    try:
                        procs.append({
                            "pid":     int(parts[6]) if parts[6].isdigit() else 0,
                            "ppid":    int(parts[5]) if parts[5].isdigit() else 0,
                            "name":    parts[3],
                            "exe":     parts[2],
                            "cmdline": parts[1],
                            "mem_mb":  int(parts[4])/1024/1024 if parts[4].isdigit() else 0,
                        })
                    except (IndexError, ValueError):
                        pass
        except Exception:
            # fallback: tasklist
            try:
                r = subprocess.run(
                    ["tasklist", "/FO", "CSV"],
                    capture_output=True, text=True,
                    encoding="cp949", errors="replace", timeout=15
                )
                for line in r.stdout.strip().split("\n")[1:]:
                    m = re.findall(r'"([^"]*)"', line)
                    if len(m) >= 4:
                        pid = int(m[1]) if m[1].isdigit() else 0
                        procs.append({"pid":pid,"name":m[0],"exe":"","cmdline":""})
            except Exception:
                pass
        return procs

    def _enum_linux_processes(self) -> List[Dict]:
        """/proc 파일시스템으로 프로세스 열거 (Process Explorer 방식)"""
        procs = []
        try:
            for pid_dir in Path("/proc").iterdir():
                if not pid_dir.name.isdigit():
                    continue
                try:
                    pid = int(pid_dir.name)
                    # 실행 파일 경로
                    exe = ""
                    try:
                        exe = os.readlink(f"/proc/{pid}/exe")
                    except (OSError, PermissionError):
                        pass
                    # 명령행
                    cmdline = ""
                    try:
                        raw = (pid_dir/"cmdline").read_bytes()
                        cmdline = raw.replace(b"\x00",b" ").decode(errors="replace").strip()
                    except Exception:
                        pass
                    # 프로세스명
                    name = ""
                    try:
                        name = (pid_dir/"comm").read_text().strip()
                    except Exception:
                        pass
                    # 부모 PID
                    ppid = 0
                    try:
                        status = (pid_dir/"status").read_text()
                        m = re.search(r"PPid:\s*(\d+)", status)
                        if m: ppid = int(m.group(1))
                    except Exception:
                        pass
                    # 메모리 (VmRSS)
                    mem_mb = 0.0
                    try:
                        status = (pid_dir/"status").read_text()
                        m = re.search(r"VmRSS:\s*(\d+)", status)
                        if m: mem_mb = int(m.group(1)) / 1024
                    except Exception:
                        pass
                    # 사용자
                    user = ""
                    try:
                        uid = re.search(r"Uid:\s*(\d+)",
                                        (pid_dir/"status").read_text())
                        if uid:
                            import pwd
                            user = pwd.getpwuid(int(uid.group(1))).pw_name
                    except Exception:
                        pass
                    # 로드된 라이브러리 수
                    dll_count = 0
                    try:
                        maps = (pid_dir/"maps").read_text()
                        dll_count = len(set(re.findall(r"/(lib|usr).*\.so",maps)))
                    except Exception:
                        pass

                    if name or exe:
                        procs.append({
                            "pid":pid,"ppid":ppid,"name":name,
                            "exe":exe,"cmdline":cmdline[:500],
                            "user":user,"mem_mb":mem_mb,
                            "dll_count":dll_count,
                        })
                except (PermissionError, ProcessLookupError):
                    pass
        except Exception:
            pass
        return procs

    def _enum_mac_processes(self) -> List[Dict]:
        """macOS: ps + sysctl (Activity Monitor 방식)"""
        procs = []
        try:
            result = subprocess.run(
                ["ps", "axww", "-o", "pid,ppid,user,%cpu,%mem,command"],
                capture_output=True, text=True, timeout=15
            )
            for line in result.stdout.strip().split("\n")[1:]:
                parts = line.strip().split(None, 5)
                if len(parts) >= 6:
                    try:
                        pid   = int(parts[0])
                        ppid  = int(parts[1])
                        user  = parts[2]
                        cmd   = parts[5]
                        exe   = cmd.split()[0] if cmd else ""
                        name  = os.path.basename(exe)
                        procs.append({
                            "pid":pid,"ppid":ppid,"user":user,
                            "name":name,"exe":exe,"cmdline":cmd[:500],
                            "cpu_pct":float(parts[3]) if parts[3] != "--" else 0,
                        })
                    except (ValueError, IndexError):
                        pass
        except Exception:
            pass
        return procs

    def _analyze_process(self, proc: Dict) -> List[Dict]:
        """프로세스 악성 패턴 분석"""
        findings = []
        name    = (proc.get("name","") or "").lower()
        cmdline = (proc.get("cmdline","") or "").lower()
        exe     = (proc.get("exe","") or "").lower()

        for pat in SUSPICIOUS_PATTERNS["proc_name"]:
            if re.search(pat, name, re.I):
                findings.append({"type":"sus_proc","msg":f"의심 프로세스명: {name}","sev":"CRITICAL"})
                break

        for pat in SUSPICIOUS_PATTERNS["cmdline"]:
            if re.search(pat, cmdline, re.I):
                findings.append({"type":"sus_cmd","msg":f"의심 명령행 패턴: {pat}","sev":"CRITICAL"})
                break

        # /tmp 실행 파일
        if "/tmp/" in exe or "\\temp\\" in exe:
            findings.append({"type":"tmp_exec","msg":f"임시 디렉토리 실행: {exe[:60]}","sev":"HIGH"})

        # root 실행 비시스템 프로세스
        if proc.get("user","") == "root" and exe and not exe.startswith(("/sbin","/bin","/usr/sbin","/usr/bin","/lib")):
            findings.append({"type":"root_nonystem","msg":f"root 실행 비시스템 바이너리: {exe[:60]}","sev":"HIGH"})

        return findings

    # ══════════════════════════════════════════════════════════════════════════
    # 2. 네트워크 연결 (TCPView 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def snapshot_network(self) -> List[Dict]:
        """
        TCP/UDP 연결 전체 스냅샷 (TCPView 방식)
        - 연결 프로세스 매핑
        - 의심 포트·IP 탐지
        - 비정상 LISTENING 포트
        """
        snap_time = datetime.now(timezone.utc).isoformat()
        conns = self._get_network_connections()
        results = []

        for c in conns:
            suspicious = self._analyze_connection(c)
            c["is_suspicious"] = 1 if suspicious else 0
            c["severity"]      = "HIGH" if suspicious else "CLEAN"
            c["snap_time"]     = snap_time

            conn = self._conn()
            try:
                conn.execute("""
                    INSERT INTO network_connections
                    (snap_time,pid,proc_name,proto,local_addr,local_port,
                     remote_addr,remote_port,state,severity,is_suspicious)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    snap_time, c.get("pid",0), c.get("name","")[:60],
                    c.get("proto",""), c.get("local_addr",""),
                    c.get("local_port",0), c.get("remote_addr",""),
                    c.get("remote_port",0), c.get("state",""),
                    c["severity"], c["is_suspicious"],
                ))
                conn.commit()
            except sqlite3.Error:
                pass
            finally:
                conn.close()
            results.append(c)

        return results

    def _get_network_connections(self) -> List[Dict]:
        """OS별 네트워크 연결 수집"""
        if self._platform == "windows":
            return self._net_windows()
        return self._net_unix()

    def _net_windows(self) -> List[Dict]:
        conns = []
        try:
            r = subprocess.run(
                ["netstat","-ano","-p","TCP"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=15
            )
            for line in r.stdout.strip().split("\n"):
                parts = line.strip().split()
                if len(parts) >= 5 and parts[0] in ("TCP","UDP"):
                    try:
                        la, lp = parts[1].rsplit(":",1)
                        ra, rp = parts[2].rsplit(":",1) if ":" in parts[2] else (parts[2],"0")
                        pid = int(parts[-1]) if parts[-1].isdigit() else 0
                        conns.append({
                            "proto":       parts[0],
                            "local_addr":  la, "local_port":  int(lp) if lp.isdigit() else 0,
                            "remote_addr": ra, "remote_port": int(rp) if rp.isdigit() else 0,
                            "state":       parts[3] if len(parts)>4 else "",
                            "pid": pid,
                        })
                    except (ValueError, IndexError):
                        pass
        except Exception:
            pass
        return conns

    def _net_unix(self) -> List[Dict]:
        conns = []
        # ss (Linux) 또는 netstat (macOS/Linux)
        cmd = (["ss","-tulpn","--no-header"] if self._platform=="linux"
               else ["netstat","-an","-p","tcp"])
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            for line in r.stdout.strip().split("\n"):
                if not line.strip():
                    continue
                # ss 출력 파싱
                parts = line.split()
                if len(parts) >= 5:
                    conns.append({
                        "proto":       parts[0],
                        "local_addr":  parts[4].rsplit(":",1)[0] if ":" in parts[4] else parts[4],
                        "local_port":  int(parts[4].rsplit(":",1)[-1]) if ":" in parts[4] and parts[4].rsplit(":",1)[-1].isdigit() else 0,
                        "remote_addr": parts[5].rsplit(":",1)[0] if len(parts)>5 and ":" in parts[5] else "",
                        "remote_port": int(parts[5].rsplit(":",1)[-1]) if len(parts)>5 and ":" in parts[5] and parts[5].rsplit(":",1)[-1].isdigit() else 0,
                        "state":       parts[1] if parts[1] not in ("0","*") else "",
                        "pid": 0,
                    })
        except Exception:
            pass

        # lsof로 프로세스 매핑
        try:
            r = subprocess.run(
                ["lsof","-i","-nP","-F","pcn"],
                capture_output=True, text=True, timeout=15
            )
            pid = 0; name = ""
            for line in r.stdout.strip().split("\n"):
                if line.startswith("p"): pid  = int(line[1:]) if line[1:].isdigit() else 0
                elif line.startswith("c"): name = line[1:]
                elif line.startswith("n"):
                    nc = line[1:]
                    if "->" in nc:
                        la,ra = nc.split("->",1)
                        conns.append({"proto":"TCP","pid":pid,"name":name,
                                      "local_addr":la.rsplit(":",1)[0],
                                      "local_port":int(la.rsplit(":",1)[-1]) if la.rsplit(":",1)[-1].isdigit() else 0,
                                      "remote_addr":ra.rsplit(":",1)[0],
                                      "remote_port":int(ra.rsplit(":",1)[-1]) if ra.rsplit(":",1)[-1].isdigit() else 0,
                                      "state":"ESTABLISHED"})
        except Exception:
            pass
        return conns[:500]

    def _analyze_connection(self, conn: Dict) -> bool:
        """의심 연결 탐지"""
        rport = conn.get("remote_port", 0)
        raddr = conn.get("remote_addr","")
        lport = conn.get("local_port", 0)

        # 의심 포트
        if rport in SUSPICIOUS_PATTERNS["suspicious_port"]:
            return True
        if lport in SUSPICIOUS_PATTERNS["suspicious_port"]:
            return True

        # Tor exit node 주요 포트
        if rport in (9001, 9030, 9050, 9051):
            return True

        # 비정상 원격 서버 포트 (ephemeral 포트 범위 49152~65535는 클라이언트 정상)
        # rport가 well-known 범위(1~1023)나 registered(1024~49151) 아닌 경우만
        # → 실제 서버가 고포트(49000+)에 LISTEN 중인 경우만 의심
        pass  # 고포트 판단은 LISTEN 상태에서만

        return False

    # ══════════════════════════════════════════════════════════════════════════
    # 3. 자동 시작 항목 (Autoruns 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def scan_autoruns(self) -> List[Dict]:
        """
        모든 자동 시작 항목 스캔 (Autoruns 방식)
        Windows: 레지스트리 Run키·서비스·예약작업·시작폴더
        Linux: systemd·cron·rc.d·profile.d·/etc/ld.so.preload
        macOS: LaunchAgents·LaunchDaemons·LoginItems·kext
        """
        scan_time = datetime.now(timezone.utc).isoformat()
        locations = AUTORUN_LOCATIONS.get(self._platform, [])
        all_items = []

        for loc in locations:
            items = self._scan_autorun_location(loc)
            for item in items:
                item["scan_time"]  = scan_time
                item["location"]   = loc["key"]
                findings  = self._analyze_autorun(item)
                item["severity"]   = self._findings_to_severity(findings)
                item["findings"]   = findings
                all_items.append(item)

                conn = self._conn()
                try:
                    conn.execute("""
                        INSERT INTO autorun_items
                        (scan_time,location,name,command,enabled,
                         signed,signer,hash_sha256,severity,findings)
                        VALUES (?,?,?,?,?,?,?,?,?,?)
                    """, (
                        scan_time, loc["key"],
                        item.get("name","")[:200], item.get("command","")[:500],
                        int(item.get("enabled",True)),
                        int(item.get("signed",-1)), item.get("signer","")[:100],
                        item.get("hash_sha256","")[:64],
                        item["severity"],
                        json.dumps(findings, ensure_ascii=False),
                    ))
                    conn.commit()
                except sqlite3.Error:
                    pass
                finally:
                    conn.close()

        return all_items

    def _scan_autorun_location(self, loc: Dict) -> List[Dict]:
        """자동 시작 위치별 스캔"""
        items  = []
        ltype  = loc.get("type","")
        lpath  = loc.get("path","")

        if ltype == "registry" and self._platform == "windows":
            items = self._scan_registry_key(lpath)

        elif ltype == "directory":
            if not lpath or not os.path.isdir(lpath):
                return []
            for entry in os.scandir(lpath):
                if entry.is_file():
                    sha256 = self._calc_hash(entry.path)
                    items.append({
                        "name":    entry.name,
                        "command": entry.path,
                        "signed":  self._check_signature(entry.path),
                        "hash_sha256": sha256,
                    })

        elif ltype == "file":
            if not lpath or not os.path.exists(lpath):
                return []
            try:
                content = open(lpath).read(2000)
                for line in content.split("\n"):
                    line = line.strip()
                    if line and not line.startswith("#"):
                        items.append({"name":os.path.basename(lpath),"command":line})
            except Exception:
                pass

        elif ltype == "command":
            try:
                r = subprocess.run(lpath.split(), capture_output=True,
                                   text=True, timeout=10)
                for line in r.stdout.strip().split("\n")[:50]:
                    if line.strip():
                        items.append({"name":"cmd_output","command":line.strip()})
            except Exception:
                pass

        elif ltype == "service" and self._platform == "windows":
            items = self._scan_windows_services()

        elif ltype == "task" and self._platform == "windows":
            items = self._scan_scheduled_tasks()

        return items

    def _scan_registry_key(self, reg_path: str) -> List[Dict]:
        """Windows 레지스트리 키 스캔"""
        items = []
        try:
            r = subprocess.run(
                ["reg","query", reg_path],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=10
            )
            for line in r.stdout.strip().split("\n"):
                m = re.match(r"\s+(\S+)\s+REG_\S+\s+(.+)$", line)
                if m:
                    name, val = m.group(1), m.group(2).strip()
                    items.append({
                        "name":    name,
                        "command": val,
                        "signed":  self._check_signature(val.split()[0]),
                        "hash_sha256": self._calc_hash(val.split()[0]),
                    })
        except Exception:
            pass
        return items

    def _scan_windows_services(self) -> List[Dict]:
        """Windows 서비스 목록"""
        items = []
        try:
            r = subprocess.run(
                ["sc","query","type=","all","state=","all"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=15
            )
            service_name = ""
            for line in r.stdout.split("\n"):
                m = re.match(r"SERVICE_NAME:\s*(.+)", line.strip())
                if m: service_name = m.group(1).strip()
                if "BINARY_PATH_NAME" in line and service_name:
                    path = line.split(":",1)[-1].strip()
                    items.append({
                        "name":    service_name,
                        "command": path,
                        "signed":  self._check_signature(path.split()[0]),
                    })
                    service_name = ""
        except Exception:
            pass
        return items

    def _scan_scheduled_tasks(self) -> List[Dict]:
        """Windows 예약 작업"""
        items = []
        try:
            r = subprocess.run(
                ["schtasks","/query","/fo","CSV","/v"],
                capture_output=True, text=True,
                encoding="cp949", errors="replace", timeout=20
            )
            for line in r.stdout.strip().split("\n")[1:]:
                parts = re.findall(r'"([^"]*)"', line)
                if len(parts) >= 8:
                    items.append({"name":parts[0], "command":parts[8] if len(parts)>8 else ""})
        except Exception:
            pass
        return items

    def _analyze_autorun(self, item: Dict) -> List[Dict]:
        """자동 시작 항목 분석"""
        findings = []
        cmd = (item.get("command","") or "").lower()
        loc = (item.get("location","") or "")

        # 임시 디렉토리
        if "/tmp/" in cmd or "\\temp\\" in cmd or "\\appdata\\local\\temp" in cmd:
            findings.append({"type":"tmp_autorun","msg":f"임시 경로 자동 시작: {cmd[:60]}","sev":"CRITICAL"})

        # 의심 명령
        for pat in SUSPICIOUS_PATTERNS["cmdline"]:
            if re.search(pat, cmd, re.I):
                findings.append({"type":"sus_cmd","msg":f"의심 자동 시작 명령: {pat}","sev":"CRITICAL"})
                break

        # /etc/ld.so.preload — 루트킷 징후
        if loc == "ld_preload":
            findings.append({"type":"ld_preload","msg":"ld.so.preload 발견 — 루트킷 의심","sev":"CRITICAL"})

        # 비서명
        if item.get("signed") == 0:
            findings.append({"type":"unsigned","msg":f"비서명 자동 시작: {cmd[:60]}","sev":"MEDIUM"})

        return findings

    # ══════════════════════════════════════════════════════════════════════════
    # 4. 파일 서명 검증 (Sigcheck 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def check_signatures(self, paths: List[str]) -> List[Dict]:
        """
        파일 디지털 서명 검증 (Sigcheck 방식)
        - Windows: signtool / PowerShell Get-AuthenticodeSignature
        - Linux:   gpg / sha256sum + objdump 엔트로피
        - macOS:   codesign + spctl
        Plus: 문자열 추출·엔트로피 계산
        """
        results = []
        scan_time = datetime.now(timezone.utc).isoformat()

        for fpath in paths:
            if not os.path.isfile(fpath):
                continue
            try:
                result = self._sigcheck_file(fpath, scan_time)
                results.append(result)
            except Exception:
                pass

        return results

    def _sigcheck_file(self, fpath: str, scan_time: str) -> Dict:
        """단일 파일 서명 검증"""
        sha256 = self._calc_hash(fpath)
        md5    = self._calc_hash(fpath, "md5")
        signed, signer, valid = self._check_signature_detail(fpath)
        entropy    = self._calc_entropy(fpath)
        sus_strings = self._extract_suspicious_strings(fpath)
        severity   = "CLEAN"

        findings = []
        if signed == 0:
            findings.append({"type":"unsigned","msg":f"비서명 파일: {os.path.basename(fpath)}","sev":"MEDIUM"})
        if entropy > 7.0:
            findings.append({"type":"high_entropy","msg":f"높은 엔트로피 {entropy:.2f} — 암호화/패킹 의심","sev":"HIGH"})
        if sus_strings:
            findings.append({"type":"sus_strings","msg":f"의심 문자열 {len(sus_strings)}개","sev":"HIGH"})
        if findings:
            severity = max((f["sev"] for f in findings),
                          key=lambda s: {"CRITICAL":3,"HIGH":2,"MEDIUM":1,"LOW":0}.get(s,0))

        r = {
            "file_path":        fpath,
            "hash_sha256":      sha256,
            "hash_md5":         md5,
            "signed":           signed,
            "signer":           signer,
            "signer_valid":     valid,
            "entropy":          round(entropy, 3),
            "strings_count":    len(sus_strings),
            "suspicious_strings": sus_strings[:10],
            "severity":         severity,
            "scan_time":        scan_time,
        }

        conn = self._conn()
        try:
            conn.execute("""
                INSERT INTO file_signatures
                (scan_time,file_path,hash_sha256,hash_md5,signed,signer,
                 signer_valid,entropy,strings_count,suspicious_strings,severity)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                scan_time, fpath[:500], sha256, md5, signed, signer[:100],
                valid, entropy, len(sus_strings),
                json.dumps(sus_strings[:10]), severity,
            ))
            conn.commit()
        except sqlite3.Error:
            pass
        finally:
            conn.close()

        return r

    def _check_signature(self, path: str) -> int:
        """-1=확인불가, 0=비서명, 1=서명"""
        if not path or not os.path.exists(path):
            return -1
        signed, _, _ = self._check_signature_detail(path)
        return signed

    def _check_signature_detail(self, path: str) -> Tuple[int,str,int]:
        """서명 상세 확인"""
        if not path or not os.path.exists(path):
            return -1,"",  -1
        if self._platform == "windows":
            try:
                r = subprocess.run(
                    ["powershell","-noprofile","-command",
                     f"(Get-AuthenticodeSignature '{path}').Status"],
                    capture_output=True, text=True,
                    encoding="cp949", errors="replace", timeout=10
                )
                status = r.stdout.strip()
                signed = 1 if "Valid" in status else 0
                signer = ""
                if signed:
                    r2 = subprocess.run(
                        ["powershell","-noprofile","-command",
                         f"(Get-AuthenticodeSignature '{path}').SignerCertificate.Subject"],
                        capture_output=True, text=True,
                        encoding="cp949", errors="replace", timeout=10
                    )
                    signer = r2.stdout.strip()[:100]
                return signed, signer, 1 if signed else 0
            except Exception:
                return -1,"",  -1

        elif self._platform == "darwin":
            try:
                r = subprocess.run(
                    ["codesign","-verify","--deep","--strict",path],
                    capture_output=True, text=True, timeout=10
                )
                signed = 1 if r.returncode == 0 else 0
                signer = ""
                if signed:
                    r2 = subprocess.run(
                        ["codesign","-dv",path],
                        capture_output=True, text=True, timeout=10
                    )
                    m = re.search(r"Authority=(.+)", r2.stderr)
                    signer = m.group(1) if m else ""
                return signed, signer[:100], signed
            except Exception:
                return -1,"",  -1

        else:  # Linux
            # ELF 파일 확인
            try:
                magic = open(path,"rb").read(4)
                if magic[:4] == b"\x7fELF":
                    # 시스템 바이너리 여부로 대체 판단
                    in_sys = path.startswith(("/bin","/sbin","/usr/bin","/usr/sbin","/lib","/usr/lib"))
                    return (1 if in_sys else 0), ("system" if in_sys else ""), (1 if in_sys else 0)
            except Exception:
                pass
            return -1,"",  -1

    def _calc_entropy(self, path: str) -> float:
        """파일 엔트로피 계산 (패킹·암호화 탐지)"""
        import math
        try:
            data = open(path,"rb").read(65536)
            if not data: return 0.0
            freq = [0]*256
            for b in data: freq[b] += 1
            ln = len(data)
            return -sum((f/ln)*math.log2(f/ln) for f in freq if f>0)
        except Exception:
            return 0.0

    def _extract_suspicious_strings(self, path: str) -> List[str]:
        """파일에서 의심 문자열 추출 (strings 방식)"""
        sus = []
        patterns = [
            r"http://\S+", r"https://\S+", r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+",  # nextsast:ignore — 추출용 정규식 목록
            r"(?:cmd|powershell|bash|sh)\s+[-/]",
            r"(?:AKIA|ASIA)[A-Z0-9]{16}",     # AWS 키
            r"password\s*=\s*\S+",
            r"(?:C2|C&C|cnc)[\s:]+\d",
        ]
        try:
            # strings 명령 또는 직접 추출
            result = subprocess.run(
                ["strings","-n","8",path],
                capture_output=True, text=True, timeout=10
            )
            text = result.stdout[:100000] if result.returncode==0 else ""
            if not text:
                # fallback: 직접 추출
                data = open(path,"rb").read(65536)
                text = data.decode(errors="replace")

            for pat in patterns:
                found = re.findall(pat, text, re.I)
                sus.extend(found[:3])
        except Exception:
            pass
        return list(set(sus))[:20]

    # ══════════════════════════════════════════════════════════════════════════
    # 5. 파일 핸들·열린 파일 (Handle/lsof 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def list_open_handles(self, pid: int = None,
                           max_results: int = 200) -> List[Dict]:
        """
        열린 파일 핸들 목록 (Handle/lsof 방식)
        - 특정 PID 또는 전체
        - 민감 파일 접근 탐지 (shadow, SAM 등)
        """
        snap_time = datetime.now(timezone.utc).isoformat()
        handles = []

        if self._platform == "windows":
            handles = self._handles_windows(pid)
        else:
            handles = self._handles_lsof(pid)

        results = []
        sensitive_paths = [
            r"/etc/shadow", r"/etc/passwd", r"C:\\Windows\\System32\\config\\SAM",
            r"\.ssh/", r"\.aws/", r"id_rsa", r"authorized_keys",
            r"\.bash_history", r"kube/config",
        ]

        for h in handles[:max_results]:
            sev = "CLEAN"
            hpath = h.get("path","")
            for sp in sensitive_paths:
                if re.search(sp, hpath, re.I):
                    sev = "HIGH"
                    break

            h["severity"]  = sev
            h["snap_time"] = snap_time
            results.append(h)

            conn = self._conn()
            try:
                conn.execute("""
                    INSERT INTO open_handles
                    (snap_time,pid,proc_name,handle_type,handle_path,severity)
                    VALUES (?,?,?,?,?,?)
                """, (snap_time, h.get("pid",0), h.get("name","")[:60],
                      h.get("type","")[:30], hpath[:500], sev))
                conn.commit()
            except sqlite3.Error:
                pass
            finally:
                conn.close()

        return results

    def _handles_windows(self, pid: int = None) -> List[Dict]:
        # handle.exe Sysinternals 또는 powershell fallback
        handles = []
        try:
            cmd = ["powershell","-noprofile","-command",
                   f"Get-Process{(' -Id '+str(pid)) if pid else ''} | "
                   "ForEach-Object {$p=$_; $p.Modules | Select @{N='pid';E={$p.Id}},@{N='name';E={$p.Name}},FileName}"]
            r = subprocess.run(cmd, capture_output=True, text=True,
                               encoding="cp949", errors="replace", timeout=20)
            for line in r.stdout.strip().split("\n")[3:]:
                parts = line.strip().split(None,2)
                if len(parts) >= 3:
                    handles.append({"pid":int(parts[0]) if parts[0].isdigit() else 0,
                                    "name":parts[1],"type":"module","path":parts[2]})
        except Exception:
            pass
        return handles

    def _handles_lsof(self, pid: int = None) -> List[Dict]:
        handles = []
        cmd = ["lsof","-F","pcftn"]
        if pid:
            cmd += ["-p", str(pid)]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            cur_pid=0; cur_name=""
            for line in r.stdout.split("\n"):
                if line.startswith("p"): cur_pid=int(line[1:]) if line[1:].isdigit() else 0
                elif line.startswith("c"): cur_name=line[1:]
                elif line.startswith("n"):
                    handles.append({"pid":cur_pid,"name":cur_name,
                                    "type":"file","path":line[1:]})
        except Exception:
            pass
        return handles

    # ══════════════════════════════════════════════════════════════════════════
    # 6. 권한 이상 탐지 (AccessChk 방식)
    # ══════════════════════════════════════════════════════════════════════════
    def audit_permissions(self, paths: List[str] = None) -> List[Dict]:
        """
        파일·디렉토리 권한 이상 탐지 (AccessChk 방식)
        - SUID/SGID 비트 세트 파일
        - World-writable 중요 디렉토리
        - 비정상 소유자
        """
        if paths is None:
            paths = self._get_default_audit_paths()

        results = []
        scan_time = datetime.now(timezone.utc).isoformat()

        for p in paths:
            if not os.path.exists(p):
                continue
            try:
                st   = os.stat(p)
                mode = st.st_mode
                is_suid     = bool(mode & stat.S_ISUID)
                is_sgid     = bool(mode & stat.S_ISGID)
                is_ww       = bool(mode & stat.S_IWOTH)
                perm_octal  = oct(mode)[-4:]
                sev = "CLEAN"
                if is_suid:
                    sev = "HIGH"
                if is_ww and p in ("/etc","/etc/passwd","/etc/shadow",
                                   "/var/www","/tmp"):
                    sev = "CRITICAL"

                try:
                    import pwd, grp
                    owner = pwd.getpwuid(st.st_uid).pw_name
                    group = grp.getgrgid(st.st_gid).gr_name
                except Exception:
                    owner = str(st.st_uid)
                    group = str(st.st_gid)

                r = {"path":p,"perm_octal":perm_octal,"owner":owner,
                     "group_owner":group,"is_suid":is_suid,"is_sgid":is_sgid,
                     "is_world_write":is_ww,"severity":sev,"scan_time":scan_time}
                results.append(r)

                conn = self._conn()
                try:
                    conn.execute("""
                        INSERT INTO permissions_audit
                        (scan_time,path,perm_octal,owner,group_owner,
                         is_suid,is_sgid,is_world_write,severity)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, (scan_time,p[:500],perm_octal,owner[:60],group[:60],
                          int(is_suid),int(is_sgid),int(is_ww),sev))
                    conn.commit()
                except sqlite3.Error:
                    pass
                finally:
                    conn.close()

            except (PermissionError, OSError):
                pass

        return results

    def _get_default_audit_paths(self) -> List[str]:
        if self._platform == "windows":
            return [r"C:\Windows\System32",r"C:\Windows\SysWOW64",
                    r"C:\Program Files",r"C:\ProgramData",
                    os.environ.get("TEMP","")]
        elif self._platform == "linux":
            return ["/bin","/sbin","/usr/bin","/usr/sbin",
                    "/tmp","/var/tmp","/etc","/etc/passwd",
                    "/etc/shadow","/etc/sudoers",
                    "/var/www","/opt","/home"]
        else:  # macOS
            return ["/bin","/sbin","/usr/bin","/usr/sbin",
                    "/private/tmp","/tmp","/etc",
                    "/Library/LaunchDaemons",
                    os.path.expanduser("~/Library/LaunchAgents")]


    def analyze_memory(self, max_procs: int = 10) -> Dict:
        """메모리 분석 (RAMMap/VMMap 방식)"""
        try:
            from forensic.collectors.memory_analyzer import MemoryAnalyzer
            ma = MemoryAnalyzer(db_path=self.db_path.replace("sysmon.db","memory.db"))
            return ma.scan_all_processes(max_procs=max_procs)
        except Exception as e:
            return {"error": str(e)}

    def detect_rootkits(self) -> Dict:
        """루트킷 탐지 (rkhunter/chkrootkit 방식)"""
        try:
            from forensic.collectors.rootkit_detector import RootkitDetector
            rd = RootkitDetector(db_path=self.db_path.replace("sysmon.db","rootkit.db"))
            return rd.scan()
        except Exception as e:
            return {"error": str(e)}

    def audit_file_snapshot(self) -> Dict:
        """파일 감시 스냅샷 (Process Monitor 방식)"""
        try:
            from forensic.collectors.file_watcher import FileWatcher
            fw = FileWatcher(db_path=self.db_path.replace("sysmon.db","file_events.db"))
            return fw.audit_snapshot()
        except Exception as e:
            return {"error": str(e)}

    def watch_files_start(self, on_alert=None) -> bool:
        """실시간 파일 감시 시작 (백그라운드)"""
        try:
            from forensic.collectors.file_watcher import FileWatcher
            self._file_watcher = FileWatcher(
                db_path=self.db_path.replace("sysmon.db","file_events.db"),
                on_alert=on_alert,
            )
            return self._file_watcher.start()
        except Exception as e:
            return False

    # ══════════════════════════════════════════════════════════════════════════
    # 7. 통합 실행
    # ══════════════════════════════════════════════════════════════════════════
    def run_full_analysis(self,
                           check_vt:        bool = False,
                           scan_processes:  bool = True,
                           scan_network:    bool = True,
                           scan_autoruns:   bool = True,
                           scan_signatures: bool = False,
                           scan_handles:    bool = False,
                           scan_permissions:bool = True) -> Dict:
        """
        전체 시스템 분석 실행 (Sysinternals Suite 방식)
        """
        results = {
            "platform":   self._platform,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        critical_total = 0
        high_total     = 0

        if scan_processes:
            procs = self.snapshot_processes(check_vt=check_vt)
            results["processes"] = procs
            critical_total += sum(1 for p in procs if p.get("severity")=="CRITICAL")
            high_total     += sum(1 for p in procs if p.get("severity")=="HIGH")

        if scan_network:
            nets = self.snapshot_network()
            results["network"] = nets
            high_total += sum(1 for n in nets if n.get("is_suspicious"))

        if scan_autoruns:
            runs = self.scan_autoruns()
            results["autoruns"] = runs
            critical_total += sum(1 for r in runs if r.get("severity")=="CRITICAL")
            high_total     += sum(1 for r in runs if r.get("severity")=="HIGH")

        if scan_permissions:
            perms = self.audit_permissions()
            results["permissions"] = perms
            high_total += sum(1 for p in perms if p.get("severity") in ("CRITICAL","HIGH"))

        if scan_handles:
            handles = self.list_open_handles()
            results["open_handles"] = handles

        results["summary"] = {
            "critical":       critical_total,
            "high":           high_total,
            "total_processes": len(results.get("processes",[])),
            "total_connections":len(results.get("network",[])),
            "total_autoruns": len(results.get("autoruns",[])),
            "suspicious_connections": sum(1 for n in results.get("network",[]) if n.get("is_suspicious")),
        }
        results["completed_at"] = datetime.now(timezone.utc).isoformat()
        return results

    # ══════════════════════════════════════════════════════════════════════════
    # 유틸
    # ══════════════════════════════════════════════════════════════════════════
    def _calc_hash(self, path: str, algo: str = "sha256") -> str:
        import hashlib
        try:
            h = hashlib.new(algo)
            with open(path,"rb") as f:
                for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    def _findings_to_severity(self, findings: List[Dict]) -> str:
        if not findings: return "CLEAN"
        rank = {"CRITICAL":3,"HIGH":2,"MEDIUM":1,"LOW":0}
        return max((f.get("sev","LOW") for f in findings),
                   key=lambda s: rank.get(s,0), default="CLEAN")

    def stats(self) -> Dict:
        conn = self._conn()
        procs    = conn.execute("SELECT COUNT(*) FROM proc_snapshot").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM proc_snapshot WHERE severity='CRITICAL'").fetchone()[0]
        sus_nets = conn.execute("SELECT COUNT(*) FROM network_connections WHERE is_suspicious=1").fetchone()[0]
        sus_runs = conn.execute("SELECT COUNT(*) FROM autorun_items WHERE severity!='CLEAN'").fetchone()[0]
        unsigned = conn.execute("SELECT COUNT(*) FROM file_signatures WHERE signed=0").fetchone()[0]
        perms    = conn.execute("SELECT COUNT(*) FROM permissions_audit WHERE is_suid=1").fetchone()[0]
        conn.close()
        return {
            "platform":          self._platform,
            "total_processes":   procs,
            "critical_processes":critical,
            "suspicious_connections": sus_nets,
            "suspicious_autoruns": sus_runs,
            "unsigned_files":    unsigned,
            "suid_files":        perms,
            "vt_configured":     bool(self.vt_api_key),
        }
