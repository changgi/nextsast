"""
forensic/collectors/os_log_collector.py
NextSAST v7.1 — OS 시스템·사용자 로그·캐시 수집기

Windows / Linux / macOS 모든 OS 지원
- 시스템 이벤트 로그, 감사 로그, 커널 로그
- 사용자 활동 로그, 히스토리, 임시 파일
- 증분 수집 (마지막 수집 시점 이후만)
- SQLite 누적 저장
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Generator

logger = logging.getLogger(__name__)

PLATFORM = platform.system().lower()  # windows / linux / darwin


# ══ OS별 수집 경로 정의 ═══════════════════════════════════════════════════════

WINDOWS_SYSTEM_PATHS = {
    "event_log_security": [
        r"C:\Windows\System32\winevt\Logs\Security.evtx",
        r"C:\Windows\System32\winevt\Logs\System.evtx",
        r"C:\Windows\System32\winevt\Logs\Application.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-TaskScheduler%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-WinRM%4Operational.evtx",
        r"C:\Windows\System32\winevt\Logs\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    ],
    "prefetch": [r"C:\Windows\Prefetch"],
    "wer": [r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"],
    "registry_hive": [
        r"C:\Windows\System32\config\SAM",
        r"C:\Windows\System32\config\SECURITY",
        r"C:\Windows\System32\config\SOFTWARE",
        r"C:\Windows\System32\config\SYSTEM",
    ],
    "scheduled_tasks": [r"C:\Windows\System32\Tasks"],
    "startup": [
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        r"C:\Windows\System32\wbem",
    ],
    "hosts_file": [r"C:\Windows\System32\drivers\etc\hosts"],
    "dns_cache": [],  # 런타임 수집
    "arp_cache": [],  # 런타임 수집
}

WINDOWS_USER_PATHS = {
    "temp": [
        os.path.join(os.environ.get("TEMP", ""), ""),
        os.path.join(os.environ.get("TMP", ""), ""),
    ],
    "recent": [
        os.path.join(os.environ.get("APPDATA", ""),
                     r"Microsoft\Windows\Recent"),
    ],
    "shell_bags": [
        os.path.join(os.environ.get("USERPROFILE", ""),
                     r"AppData\Local\Microsoft\Windows\UsrClass.dat"),
    ],
    "jump_lists": [
        os.path.join(os.environ.get("APPDATA", ""),
                     r"Microsoft\Windows\Recent\AutomaticDestinations"),
    ],
    "powershell_history": [
        os.path.join(os.environ.get("APPDATA", ""),
                     r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
    ],
    "lnk_files": [
        os.path.join(os.environ.get("APPDATA", ""),
                     r"Microsoft\Windows\Recent"),
    ],
    "amcache": [r"C:\Windows\AppCompat\Programs\Amcache.hve"],
    "shimcache": [],  # Registry에서 추출
    "user_assist": [],  # NTUSER.DAT에서 추출
}

LINUX_SYSTEM_PATHS = {
    "syslog": [
        "/var/log/syslog",
        "/var/log/syslog.1",
        "/var/log/messages",
        "/var/log/messages.1",
    ],
    "auth_log": [
        "/var/log/auth.log",
        "/var/log/auth.log.1",
        "/var/log/secure",
        "/var/log/secure.1",
    ],
    "kernel_log": [
        "/var/log/kern.log",
        "/var/log/kern.log.1",
        "/var/log/dmesg",
    ],
    "audit_log": [
        "/var/log/audit/audit.log",
        "/var/log/audit/audit.log.1",
    ],
    "cron_log": [
        "/var/log/cron",
        "/var/log/cron.log",
        "/var/log/cron.1",
    ],
    "dpkg_log": [
        "/var/log/dpkg.log",
        "/var/log/dpkg.log.1",
        "/var/log/apt/history.log",
        "/var/log/apt/term.log",
        "/var/log/yum.log",
        "/var/log/dnf.log",
    ],
    "daemon_log": [
        "/var/log/daemon.log",
        "/var/log/boot.log",
        "/var/log/btmp",   # 실패한 로그인
        "/var/log/wtmp",   # 성공한 로그인
        "/var/log/lastlog",
        "/var/log/faillog",
    ],
    "systemd_journal": ["/var/log/journal"],
    "crontab": ["/etc/crontab", "/etc/cron.d"],
    "hosts": ["/etc/hosts"],
    "sudoers": ["/etc/sudoers"],
    "passwd": ["/etc/passwd"],
    "shadow": ["/etc/shadow"],  # 권한 있을 때만
    "iptables": [],  # 런타임 수집
    "netstat": [],   # 런타임 수집
}

LINUX_USER_PATHS = {
    "bash_history":  ["~/.bash_history"],
    "zsh_history":   ["~/.zsh_history", "~/.zhistory"],
    "fish_history":  ["~/.local/share/fish/fish_history"],
    "vim_history":   ["~/.viminfo"],
    "ssh_known":     ["~/.ssh/known_hosts"],
    "ssh_auth_keys": ["~/.ssh/authorized_keys"],
    "recently_used": ["~/.local/share/recently-used.xbel"],
    "xsession":      ["~/.xsession-errors"],
    "trash":         ["~/.local/share/Trash/files"],
    "gnome_recently": ["~/.local/share/recently-used.xbel"],
    "user_cron":     [],  # crontab -l
}

MACOS_SYSTEM_PATHS = {
    "unified_log":   [],  # log show 명령
    "asl_log":       ["/var/log/asl"],
    "system_log":    ["/var/log/system.log"],
    "install_log":   ["/var/log/install.log"],
    "wifi_log":      [
        "/var/log/wifi.log",
        "/private/var/log/wifi.log",
    ],
    "fsevents":      ["/.fseventsd"],
    "spotlight":     ["/private/var/db/Spotlight-V100"],
    "quarantine":    [],  # sqlite3 ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2
    "mru":           [],  # 앱 최근 파일
    "launchd":       ["/Library/LaunchDaemons", "/Library/LaunchAgents"],
    "cron":          ["/etc/crontab", "/usr/lib/cron/tabs"],
}

MACOS_USER_PATHS = {
    "bash_history":   ["~/.bash_history"],
    "zsh_history":    ["~/.zsh_history"],
    "ssh_known":      ["~/.ssh/known_hosts"],
    "crash_reports":  ["~/Library/Logs/CrashReporter",
                       "/Library/Logs/CrashReporter"],
    "user_logs":      ["~/Library/Logs"],
    "preferences":    ["~/Library/Preferences"],
    "caches":         ["~/Library/Caches"],
    "recently_used":  ["~/Library/Application Support/com.apple.sharedfilelist"],
    "quarantine_db":  ["~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"],
    "keychain":       ["~/Library/Keychains"],
}


class OSLogCollector:
    """
    OS 시스템·사용자 로그·캐시 수집기

    Windows / Linux / macOS 완전 지원
    증분 수집 (last_collected 기준 신규 항목만)
    SQLite 누적 저장
    """

    def __init__(self, db_path: str = "./forensic_os.db",
                 output_dir: str = "./forensic_output"):
        self.db_path    = db_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.platform   = PLATFORM
        self._init_db()

    # ── DB 초기화 ─────────────────────────────────────────────────────────────
    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS os_log_items (
                hash          TEXT PRIMARY KEY,
                category      TEXT NOT NULL,     -- system/user/security/audit
                source_type   TEXT NOT NULL,     -- syslog/evtx/bash_history/...
                source_path   TEXT,
                platform      TEXT NOT NULL,     -- windows/linux/darwin
                content_brief TEXT,              -- 처음 500자
                file_size     INTEGER DEFAULT 0,
                line_count    INTEGER DEFAULT 0,
                event_time    TEXT,              -- 이벤트 발생 시각
                severity      TEXT DEFAULT 'INFO', -- CRITICAL/HIGH/MEDIUM/INFO
                findings      TEXT,              -- JSON: 탐지된 이상 항목
                keywords_hit  TEXT,              -- JSON: 탐지된 키워드
                collected_at  TEXT NOT NULL,
                last_modified TEXT
            );
            CREATE TABLE IF NOT EXISTS incremental_state (
                source_path   TEXT PRIMARY KEY,
                last_size     INTEGER DEFAULT 0,
                last_mtime    REAL DEFAULT 0,
                last_inode    INTEGER DEFAULT 0,
                collected_at  TEXT,
                total_lines   INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS collection_sessions (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id    TEXT UNIQUE,
                platform      TEXT,
                started_at    TEXT,
                completed_at  TEXT,
                files_scanned INTEGER DEFAULT 0,
                new_items     INTEGER DEFAULT 0,
                findings_count INTEGER DEFAULT 0,
                status        TEXT DEFAULT 'running'
            );
            CREATE INDEX IF NOT EXISTS idx_category   ON os_log_items(category);
            CREATE INDEX IF NOT EXISTS idx_source     ON os_log_items(source_type);
            CREATE INDEX IF NOT EXISTS idx_severity   ON os_log_items(severity);
            CREATE INDEX IF NOT EXISTS idx_event_time ON os_log_items(event_time);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, incremental: bool = True) -> Dict:
        """
        전체 OS 로그·캐시 수집

        Args:
            incremental: True면 마지막 수집 이후 변경된 파일만 처리
        """
        session_id = f"OSLG-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO collection_sessions
            (session_id, platform, started_at, status)
            VALUES (?,?,?,?)
        """, (session_id, self.platform,
              datetime.now(timezone.utc).isoformat(), "running"))
        conn.commit()
        conn.close()

        results = {}
        total_new = 0
        files_scanned = 0
        findings_total = 0

        print(f"\n[OS Log Collector] 플랫폼: {self.platform.upper()}")
        print(f"[OS Log Collector] 수집 모드: {'증분' if incremental else '전체'}")
        print(f"[OS Log Collector] 세션: {session_id}\n")

        # 플랫폼별 수집 실행
        collectors = {
            "windows": [
                ("system_eventlog", self._collect_windows_evtx),
                ("system_prefetch", self._collect_windows_prefetch),
                ("system_wer",      self._collect_windows_wer),
                ("user_temp",       self._collect_windows_user_temp),
                ("user_recent",     self._collect_windows_recent),
                ("user_ps_history", self._collect_windows_ps_history),
                ("runtime_dns",     self._collect_windows_runtime),
            ],
            "linux": [
                ("system_syslog",   self._collect_linux_syslog),
                ("system_auth",     self._collect_linux_auth),
                ("system_audit",    self._collect_linux_audit),
                ("system_kernel",   self._collect_linux_kernel),
                ("system_cron",     self._collect_linux_cron),
                ("system_package",  self._collect_linux_package),
                ("user_history",    self._collect_linux_user_history),
                ("user_ssh",        self._collect_linux_ssh),
                ("runtime_process", self._collect_linux_runtime),
            ],
            "darwin": [
                ("system_log",      self._collect_macos_system_log),
                ("system_crash",    self._collect_macos_crash),
                ("user_history",    self._collect_macos_user_history),
                ("user_quarantine", self._collect_macos_quarantine),
                ("runtime_process", self._collect_macos_runtime),
            ],
        }

        for cat_name, func in collectors.get(self.platform, []):
            try:
                items, new_cnt, findings = func(incremental=incremental)
                results[cat_name] = {
                    "items": items, "new": new_cnt,
                    "findings": findings, "status": "ok"
                }
                total_new     += new_cnt
                files_scanned += items
                findings_total += findings
                if items > 0:
                    logger.info("[OS] [%s] %d항목 (신규:%d, 탐지:%d)",
                                cat_name, items, new_cnt, findings)
            except PermissionError:
                logger.debug("[OS] [%s] 권한 없음 — 건너뜀", cat_name)
                results[cat_name] = {"items":0,"new":0,"findings":0,"status":"no_permission"}
            except Exception as e:
                logger.warning("[OS] [%s] 오류: %s", cat_name, e)
                results[cat_name] = {"items":0,"new":0,"findings":0,"status":f"error: {e}"}

        # 세션 완료
        conn = self._conn()
        conn.execute("""
            UPDATE collection_sessions SET
                completed_at=?, files_scanned=?, new_items=?, findings_count=?, status=?
            WHERE session_id=?
        """, (datetime.now(timezone.utc).isoformat(),
              files_scanned, total_new, findings_total,
              "completed", session_id))
        conn.commit()
        conn.close()

        return {
            "session_id":    session_id,
            "platform":      self.platform,
            "files_scanned": files_scanned,
            "new_items":     total_new,
            "findings":      findings_total,
            "results":       results,
            "collected_at":  datetime.now(timezone.utc).isoformat(),
        }

    # ── 증분 상태 관리 ────────────────────────────────────────────────────────
    def _is_changed(self, path: str) -> Tuple[bool, Dict]:
        """파일이 마지막 수집 이후 변경되었는지 확인"""
        try:
            stat = os.stat(path)
            conn = self._conn()
            row = conn.execute(
                "SELECT * FROM incremental_state WHERE source_path=?", (path,)
            ).fetchone()
            conn.close()
            if row is None:
                return True, {"size": stat.st_size, "mtime": stat.st_mtime,
                              "inode": stat.st_ino}
            changed = (stat.st_size != row["last_size"] or
                       stat.st_mtime > row["last_mtime"])
            return changed, {"size": stat.st_size, "mtime": stat.st_mtime,
                             "inode": stat.st_ino}
        except (OSError, PermissionError):
            return False, {}

    def _update_state(self, path: str, size: int, mtime: float,
                      inode: int, total_lines: int = 0) -> None:
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO incremental_state
            (source_path, last_size, last_mtime, last_inode, collected_at, total_lines)
            VALUES (?,?,?,?,?,?)
        """, (path, size, mtime, inode,
              datetime.now(timezone.utc).isoformat(), total_lines))
        conn.commit()
        conn.close()

    def _get_new_lines(self, path: str) -> List[str]:
        """증분: 이전 수집 이후 추가된 라인만 반환"""
        conn = self._conn()
        row = conn.execute(
            "SELECT total_lines FROM incremental_state WHERE source_path=?",
            (path,)
        ).fetchone()
        conn.close()
        prev_lines = row["total_lines"] if row else 0

        try:
            lines = self._read_log_lines(path)
            return lines[prev_lines:]
        except Exception:
            return []

    def _read_log_lines(self, path: str, max_lines: int = 50000) -> List[str]:
        """로그 파일 읽기 (gzip 지원)"""
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                    return f.readlines()[-max_lines:]
            else:
                with open(path, encoding="utf-8", errors="replace") as f:
                    return f.readlines()[-max_lines:]
        except (OSError, PermissionError, UnicodeDecodeError):
            return []

    # ── 보안 키워드 탐지 ──────────────────────────────────────────────────────
    SECURITY_KEYWORDS = {
        "CRITICAL": [
            r"root\s+shell", r"privilege\s+escalation", r"rootkit",
            r"sudo\s+su", r"NOPASSWD.*ALL",
            r"chmod\s+[0-7]*[46][0-7][0-7]\s+",  # setuid
            r"mkpasswd|usermod.*uid\s+0",
            r"eval\s*\(base64_decode",
            r"/etc/shadow.*cat\|type",
            r"rm\s+-rf\s+/",
            r"dd\s+if=.*of=.*dev",
            r"nc\s+-e\s+/bin",     # netcat reverse shell
            r"bash\s+-i\s+>&",     # bash reverse shell
            r"python.*os\.system", r"python.*subprocess",
        ],
        "HIGH": [
            r"authentication\s+failure",
            r"failed\s+password\s+for",
            r"invalid\s+user",
            r"Connection\s+closed\s+by\s+authenticating",
            r"brute.?force", r"dictionary\s+attack",
            r"SQL\s+syntax.*error", r"mysql.*error",
            r"Segmentation\s+fault",
            r"core\s+dumped",
            r"kernel:\s+.*BUG",
            r"OOM.*killer",
            r"CRON.*\(root\)",  # root cron job
            r"su\[.*\].*session\s+opened\s+for\s+user\s+root",
            r"accepted\s+publickey.*root",
            r"passwd.*changed",
            r"useradd|adduser",
            r"visudo|sudoedit",
        ],
        "MEDIUM": [
            r"failed\s+to\s+connect",
            r"connection\s+refused",
            r"permission\s+denied",
            r"access\s+denied",
            r"unauthorized",
            r"forbidden",
            r"certificate\s+expired",
            r"ssl.*error",
            r"disk\s+quota\s+exceeded",
            r"no\s+space\s+left",
            r"error.*mysql|mysql.*error",
            r"apache.*error",
            r"nginx.*error",
            r"segfault",
            r"SIGKILL|SIGSEGV",
        ],
    }

    def _analyze_lines(self, lines: List[str], source: str) -> Tuple[List[Dict], List[str]]:
        """
        로그 라인 보안 분석
        Returns: (findings, keywords_hit)
        """
        findings = []
        keywords_hit = []
        seen_rules = set()

        for line_no, line in enumerate(lines, 1):
            line_lower = line.lower()
            for severity, patterns in self.SECURITY_KEYWORDS.items():
                for pat in patterns:
                    if pat not in seen_rules:
                        try:
                            m = re.search(pat, line, re.IGNORECASE)
                            if m:
                                seen_rules.add(pat)
                                keywords_hit.append(pat[:40])
                                findings.append({
                                    "line": line_no,
                                    "severity": severity,
                                    "pattern": pat[:60],
                                    "matched": m.group()[:100],
                                    "context": line.strip()[:200],
                                    "source": source,
                                })
                        except re.error:
                            pass
        return findings, keywords_hit

    # ══ Linux 수집기 ═══════════════════════════════════════════════════════════

    def _collect_linux_syslog(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux syslog / messages 수집"""
        return self._collect_log_files(
            LINUX_SYSTEM_PATHS["syslog"],
            "system_syslog", incremental
        )

    def _collect_linux_auth(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux auth.log / secure 수집"""
        return self._collect_log_files(
            LINUX_SYSTEM_PATHS["auth_log"],
            "system_auth", incremental
        )

    def _collect_linux_audit(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux auditd 로그 수집"""
        return self._collect_log_files(
            LINUX_SYSTEM_PATHS["audit_log"],
            "system_audit", incremental
        )

    def _collect_linux_kernel(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux 커널 로그 + dmesg 수집"""
        items, new_cnt, findings = self._collect_log_files(
            LINUX_SYSTEM_PATHS["kernel_log"],
            "system_kernel", incremental
        )
        # journald 수집 (사용 가능한 경우)
        try:
            result = subprocess.run(
                ["journalctl", "-n", "10000", "--no-pager",
                 "--output=short-iso", "-p", "warning"],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0 and result.stdout:
                lines = result.stdout.splitlines()
                fs, kw = self._analyze_lines(lines, "journald")
                self._save_log_item(
                    source_type="journald",
                    source_path="journald://warning",
                    category="system",
                    content_brief=result.stdout[:500],
                    line_count=len(lines),
                    findings=fs,
                    keywords=kw,
                )
                new_cnt += 1
                findings += len(fs)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        return items + 1, new_cnt, findings

    def _collect_linux_cron(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux 크론 설정 및 로그 수집"""
        paths = LINUX_SYSTEM_PATHS["cron_log"] + [
            "/etc/crontab",
            "/var/spool/cron",
            "/var/spool/cron/crontabs",
        ]
        # etc/cron.d 하위 파일도 포함
        for d in ["/etc/cron.d", "/etc/cron.hourly",
                  "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"]:
            if os.path.isdir(d):
                for f in os.listdir(d):
                    paths.append(os.path.join(d, f))
        return self._collect_log_files(paths, "system_cron", incremental)

    def _collect_linux_package(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux 패키지 설치 로그"""
        return self._collect_log_files(
            LINUX_SYSTEM_PATHS["dpkg_log"],
            "system_package", incremental
        )

    def _collect_linux_user_history(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux 사용자 쉘 히스토리 수집"""
        paths = []
        # 모든 홈 디렉토리 검색
        try:
            with open("/etc/passwd") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 6:
                        home = parts[5]
                        uid  = int(parts[2]) if parts[2].isdigit() else 0
                        if uid >= 1000 or parts[0] == "root":  # 일반 사용자 + root
                            for hist in [".bash_history", ".zsh_history",
                                         ".ash_history", ".sh_history",
                                         ".fish_history", ".history",
                                         ".python_history", ".mysql_history",
                                         ".psql_history", ".redis-cli_history"]:
                                p = os.path.join(home, hist)
                                paths.append(p)
        except (OSError, PermissionError):
            paths = [os.path.expanduser(p)
                     for pp in LINUX_USER_PATHS.values() for p in pp]
        return self._collect_log_files(paths, "user_history", incremental)

    def _collect_linux_ssh(self, incremental: bool = True) -> Tuple[int,int,int]:
        """SSH 설정 및 키 파일 수집"""
        paths = []
        try:
            with open("/etc/passwd") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 6:
                        home = parts[5]
                        for ssh_file in ["authorized_keys", "known_hosts",
                                         "config", "id_rsa.pub", "id_ed25519.pub"]:
                            paths.append(os.path.join(home, ".ssh", ssh_file))
        except OSError:
            pass
        paths += ["/etc/ssh/sshd_config", "/etc/ssh/ssh_config"]
        return self._collect_log_files(paths, "user_ssh", incremental)

    def _collect_linux_runtime(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Linux 런타임 정보 수집 (프로세스, 네트워크)"""
        items = 0
        new_cnt = 0
        findings = 0
        runtime_data = {}

        # 실행 중인 프로세스
        try:
            r = subprocess.run(
                ["ps", "auxf"], capture_output=True, text=True, timeout=10
            )
            runtime_data["processes"] = r.stdout[:5000]
        except Exception:
            pass

        # 네트워크 연결
        try:
            r = subprocess.run(
                ["ss", "-tunaop"], capture_output=True, text=True, timeout=10
            )
            runtime_data["network"] = r.stdout[:5000]
        except Exception:
            try:
                r = subprocess.run(
                    ["netstat", "-tunaop"],
                    capture_output=True, text=True, timeout=10
                )
                runtime_data["network"] = r.stdout[:5000]
            except Exception:
                pass

        # /etc/hosts
        try:
            with open("/etc/hosts") as f:
                runtime_data["hosts"] = f.read()[:2000]
        except OSError:
            pass

        # /proc/net/arp
        try:
            with open("/proc/net/arp") as f:
                runtime_data["arp"] = f.read()[:1000]
        except OSError:
            pass

        # crontab -l (현재 사용자)
        try:
            r = subprocess.run(
                ["crontab", "-l"], capture_output=True, text=True, timeout=5
            )
            if r.returncode == 0:
                runtime_data["user_cron"] = r.stdout
        except Exception:
            pass

        if runtime_data:
            content = json.dumps(runtime_data, ensure_ascii=False)
            combined_lines = []
            for k, v in runtime_data.items():
                combined_lines.extend(v.splitlines())
            fs, kw = self._analyze_lines(combined_lines, "runtime")
            self._save_log_item(
                source_type="runtime_linux",
                source_path="runtime://linux",
                category="system",
                content_brief=content[:500],
                line_count=len(combined_lines),
                findings=fs,
                keywords=kw,
            )
            new_cnt = 1
            findings = len(fs)
            items = 1

        return items, new_cnt, findings

    # ══ Windows 수집기 (Linux 환경에서는 경로만 등록) ═════════════════════════

    def _collect_windows_evtx(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows Event Log 수집"""
        if self.platform != "windows":
            return 0, 0, 0
        # wevtutil 사용
        items, new_cnt, findings = 0, 0, 0
        for log_name in ["Security", "System", "Application",
                         "Microsoft-Windows-PowerShell/Operational"]:
            try:
                result = subprocess.run(
                    ["wevtutil", "qe", log_name,
                     "/count:1000", "/format:text", "/rd:true"],
                    capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=30
                )
                if result.returncode == 0:
                    lines = result.stdout.splitlines()
                    fs, kw = self._analyze_lines(lines, f"evtx:{log_name}")
                    self._save_log_item(
                        source_type="windows_evtx",
                        source_path=f"evtx://{log_name}",
                        category="system",
                        content_brief=result.stdout[:500],
                        line_count=len(lines),
                        findings=fs,
                        keywords=kw,
                    )
                    items += 1
                    new_cnt += 1
                    findings += len(fs)
            except Exception:
                pass
        return items, new_cnt, findings

    def _collect_windows_prefetch(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows Prefetch 파일 목록 수집"""
        if self.platform != "windows":
            return 0, 0, 0
        pf_dir = r"C:\Windows\Prefetch"
        return self._collect_file_list(pf_dir, "windows_prefetch", "*.pf")

    def _collect_windows_wer(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows Error Reporting 수집"""
        if self.platform != "windows":
            return 0, 0, 0
        paths = WINDOWS_SYSTEM_PATHS["wer"]
        return self._collect_log_files(paths, "windows_wer", incremental)

    def _collect_windows_user_temp(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows 사용자 임시 파일 목록"""
        if self.platform != "windows":
            return 0, 0, 0
        temp = os.environ.get("TEMP", "")
        return self._collect_file_list(temp, "windows_temp", "*")

    def _collect_windows_recent(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows 최근 파일 (.lnk) 목록"""
        if self.platform != "windows":
            return 0, 0, 0
        paths = WINDOWS_USER_PATHS.get("recent", [])
        return self._collect_log_files(paths, "windows_recent", incremental)

    def _collect_windows_ps_history(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows PowerShell 히스토리"""
        if self.platform != "windows":
            return 0, 0, 0
        paths = WINDOWS_USER_PATHS.get("powershell_history", [])
        return self._collect_log_files(paths, "windows_ps_history", incremental)

    def _collect_windows_runtime(self, incremental: bool = True) -> Tuple[int,int,int]:
        """Windows 런타임 정보"""
        if self.platform != "windows":
            return 0, 0, 0
        runtime_data = {}
        for cmd, key in [
            (["ipconfig", "/all"],   "ipconfig"),
            (["netstat", "-ano"],    "netstat"),
            (["tasklist", "/fo", "csv"], "tasklist"),
            (["schtasks", "/query", "/fo", "csv"], "schtasks"),
            (["reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"], "run_keys"),
        ]:
            try:
                r = subprocess.run(
                    cmd, capture_output=True, encoding="cp949",
                    errors="replace", timeout=15
                )
                runtime_data[key] = r.stdout[:3000]
            except Exception:
                pass

        if runtime_data:
            lines = []
            for v in runtime_data.values():
                lines.extend(v.splitlines())
            fs, kw = self._analyze_lines(lines, "windows_runtime")
            self._save_log_item(
                source_type="windows_runtime",
                source_path="runtime://windows",
                category="system",
                content_brief=json.dumps(runtime_data)[:500],
                line_count=len(lines),
                findings=fs,
                keywords=kw,
            )
            return 1, 1, len(fs)
        return 0, 0, 0

    # ══ macOS 수집기 ══════════════════════════════════════════════════════════

    def _collect_macos_system_log(self, incremental: bool = True) -> Tuple[int,int,int]:
        if self.platform != "darwin":
            return 0, 0, 0
        items, new_cnt, findings = self._collect_log_files(
            MACOS_SYSTEM_PATHS["system_log"], "macos_syslog", incremental
        )
        # unified log (최근 1시간)
        try:
            r = subprocess.run(
                ["log", "show", "--last", "1h", "--style", "syslog"],
                capture_output=True, text=True, timeout=30
            )
            if r.returncode == 0:
                lines = r.stdout.splitlines()
                fs, kw = self._analyze_lines(lines, "macos_unified_log")
                self._save_log_item(
                    source_type="macos_unified_log",
                    source_path="unified://macos",
                    category="system",
                    content_brief=r.stdout[:500],
                    line_count=len(lines),
                    findings=fs,
                    keywords=kw,
                )
                new_cnt += 1
                findings += len(fs)
        except Exception:
            pass
        return items + 1, new_cnt, findings

    def _collect_macos_crash(self, incremental: bool = True) -> Tuple[int,int,int]:
        if self.platform != "darwin":
            return 0, 0, 0
        paths = (MACOS_SYSTEM_PATHS["asl_log"] +
                 [os.path.expanduser(p)
                  for p in MACOS_USER_PATHS["crash_reports"]])
        return self._collect_log_files(paths, "macos_crash", incremental)

    def _collect_macos_user_history(self, incremental: bool = True) -> Tuple[int,int,int]:
        if self.platform != "darwin":
            return 0, 0, 0
        paths = [os.path.expanduser(p)
                 for pp in [MACOS_USER_PATHS["bash_history"],
                             MACOS_USER_PATHS["zsh_history"]] for p in pp]
        return self._collect_log_files(paths, "macos_user_history", incremental)

    def _collect_macos_quarantine(self, incremental: bool = True) -> Tuple[int,int,int]:
        if self.platform != "darwin":
            return 0, 0, 0
        # quarantine 이벤트 DB (SQLite)
        db_path = os.path.expanduser(
            "~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
        )
        if not os.path.exists(db_path):
            return 0, 0, 0
        try:
            conn = sqlite3.connect(db_path)
            rows = conn.execute("""
                SELECT LSQuarantineDataURLString, LSQuarantineOriginURLString,
                       LSQuarantineAgentBundleIdentifier, LSQuarantineTimeStamp
                FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 1000
            """).fetchall()
            conn.close()
            content = json.dumps([list(r) for r in rows[:20]], ensure_ascii=False)
            lines = [str(r) for r in rows]
            fs, kw = self._analyze_lines(lines, "quarantine_db")
            self._save_log_item(
                source_type="macos_quarantine",
                source_path=db_path,
                category="user",
                content_brief=content[:500],
                line_count=len(rows),
                findings=fs,
                keywords=kw,
            )
            return 1, 1, len(fs)
        except Exception as e:
            logger.debug("quarantine DB 오류: %s", e)
            return 0, 0, 0

    def _collect_macos_runtime(self, incremental: bool = True) -> Tuple[int,int,int]:
        if self.platform != "darwin":
            return 0, 0, 0
        runtime_data = {}
        for cmd, key in [
            (["ps", "auxf"],       "processes"),
            (["netstat", "-an"],   "network"),
            (["launchctl", "list"], "services"),
        ]:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                runtime_data[key] = r.stdout[:3000]
            except Exception:
                pass
        if runtime_data:
            lines = []
            for v in runtime_data.values():
                lines.extend(v.splitlines())
            fs, kw = self._analyze_lines(lines, "macos_runtime")
            self._save_log_item(
                source_type="macos_runtime",
                source_path="runtime://macos",
                category="system",
                content_brief=json.dumps(runtime_data)[:500],
                line_count=len(lines),
                findings=fs,
                keywords=kw,
            )
            return 1, 1, len(fs)
        return 0, 0, 0

    # ══ 공통 유틸리티 ══════════════════════════════════════════════════════════

    def _collect_log_files(self, paths: List[str],
                           source_type: str,
                           incremental: bool = True) -> Tuple[int,int,int]:
        items, new_cnt, findings = 0, 0, 0
        for path in paths:
            path = os.path.expanduser(path)
            if not path or not os.path.exists(path):
                continue
            if os.path.isdir(path):
                # 디렉토리: 하위 파일 재귀
                for root, _, files in os.walk(path):
                    for fname in files[:200]:  # 최대 200개
                        fp = os.path.join(root, fname)
                        i, n, f = self._collect_single_file(
                            fp, source_type, incremental)
                        items += i; new_cnt += n; findings += f
            else:
                i, n, f = self._collect_single_file(
                    path, source_type, incremental)
                items += i; new_cnt += n; findings += f
        return items, new_cnt, findings

    def _collect_single_file(self, path: str, source_type: str,
                             incremental: bool) -> Tuple[int,int,int]:
        try:
            if not os.path.isfile(path):
                return 0, 0, 0

            changed, stat_info = self._is_changed(path)
            if incremental and not changed:
                return 1, 0, 0  # 파일은 존재하나 변경 없음

            # 증분: 신규 라인만 처리
            if incremental and stat_info.get("size", 0) > 0:
                lines = self._get_new_lines(path)
            else:
                lines = self._read_log_lines(path)

            if not lines:
                return 1, 0, 0

            fs, kw = self._analyze_lines(lines, path)
            content_brief = "".join(lines[:5])[:500]

            file_size = stat_info.get("size", 0)
            self._save_log_item(
                source_type=source_type,
                source_path=path,
                category=self._guess_category(source_type),
                content_brief=content_brief,
                line_count=len(lines),
                findings=fs,
                keywords=kw,
                file_size=file_size,
            )
            # 증분 상태 업데이트
            existing_lines = self._get_existing_line_count(path)
            self._update_state(
                path, file_size,
                stat_info.get("mtime", 0),
                stat_info.get("inode", 0),
                existing_lines + len(lines)
            )
            return 1, 1, len(fs)

        except (PermissionError, OSError) as e:
            logger.debug("[%s] 파일 접근 오류: %s", path, e)
            return 0, 0, 0

    def _collect_file_list(self, directory: str, source_type: str,
                           pattern: str = "*") -> Tuple[int,int,int]:
        """파일 목록 수집 (내용 아닌 메타데이터)"""
        if not os.path.isdir(directory):
            return 0, 0, 0
        try:
            import fnmatch
            files = []
            for f in os.listdir(directory):
                if fnmatch.fnmatch(f, pattern):
                    fp = os.path.join(directory, f)
                    try:
                        st = os.stat(fp)
                        files.append({
                            "name": f,
                            "size": st.st_size,
                            "mtime": datetime.fromtimestamp(
                                st.st_mtime, tz=timezone.utc
                            ).isoformat(),
                        })
                    except OSError:
                        pass
            content = json.dumps(files[:100], ensure_ascii=False)
            self._save_log_item(
                source_type=source_type,
                source_path=directory,
                category="system",
                content_brief=content[:500],
                line_count=len(files),
                findings=[],
                keywords=[],
            )
            return len(files), 1, 0
        except PermissionError:
            return 0, 0, 0

    def _guess_category(self, source_type: str) -> str:
        if "user" in source_type or "history" in source_type:
            return "user"
        if "audit" in source_type or "security" in source_type:
            return "security"
        return "system"

    def _get_existing_line_count(self, path: str) -> int:
        conn = self._conn()
        row = conn.execute(
            "SELECT total_lines FROM incremental_state WHERE source_path=?",
            (path,)
        ).fetchone()
        conn.close()
        return row["total_lines"] if row else 0

    def _save_log_item(self, source_type: str, source_path: str,
                       category: str, content_brief: str,
                       line_count: int, findings: List[Dict],
                       keywords: List[str], file_size: int = 0) -> None:
        severity = "INFO"
        if findings:
            sevs = [f["severity"] for f in findings]
            if "CRITICAL" in sevs:
                severity = "CRITICAL"
            elif "HIGH" in sevs:
                severity = "HIGH"
            elif "MEDIUM" in sevs:
                severity = "MEDIUM"

        content_hash = hashlib.sha256(
            f"{source_path}{content_brief[:100]}{datetime.now().minute}".encode()
        ).hexdigest()

        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO os_log_items
            (hash, category, source_type, source_path, platform,
             content_brief, file_size, line_count, severity,
             findings, keywords_hit, collected_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            content_hash, category, source_type, source_path, self.platform,
            content_brief[:500], file_size, line_count, severity,
            json.dumps(findings[:20], ensure_ascii=False),
            json.dumps(keywords[:20], ensure_ascii=False),
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_findings(self, severity: str = None,
                     hours: int = 24, limit: int = 100) -> List[Dict]:
        conn = self._conn()
        if severity:
            rows = conn.execute("""
                SELECT * FROM os_log_items
                WHERE severity=? AND collected_at > datetime('now', ?)
                ORDER BY collected_at DESC LIMIT ?
            """, (severity, f"-{hours} hours", limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT * FROM os_log_items
                WHERE severity != 'INFO'
                AND collected_at > datetime('now', ?)
                ORDER BY collected_at DESC LIMIT ?
            """, (f"-{hours} hours", limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total = conn.execute("SELECT COUNT(*) FROM os_log_items").fetchone()[0]
        by_sev = {r[0]: r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM os_log_items GROUP BY severity")}
        by_type = {r[0]: r[1] for r in conn.execute(
            "SELECT source_type, COUNT(*) FROM os_log_items GROUP BY source_type")}
        sessions = conn.execute(
            "SELECT COUNT(*) FROM collection_sessions WHERE status='completed'"
        ).fetchone()[0]
        conn.close()
        return {
            "total_items": total,
            "by_severity": by_sev,
            "by_source_type": by_type,
            "sessions_completed": sessions,
            "platform": self.platform,
        }
