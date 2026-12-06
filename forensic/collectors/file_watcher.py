"""
forensic/collectors/file_watcher.py
NextSAST v7.1 — 실시간 파일 감시 엔진 (Process Monitor 방식)

[Windows]  ReadDirectoryChangesW (WinAPI) / watchdog
[Linux]    inotify (pyinotify / watchdog)
[macOS]    FSEvents (watchdog)

감시 대상:
  - 시스템 파일 (/etc/passwd·shadow·sudoers·crontab)
  - 자동 시작 위치 (systemd·LaunchDaemons·레지스트리)
  - 임시 디렉토리 실행 파일 생성
  - SSH 인증 파일
  - 웹 루트 (PHP 웹셸 생성 탐지)
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

# 감시 대상 경로 (OS별)
WATCH_TARGETS = {
    "linux": [
        {"path": "/etc/passwd",          "priority": 1, "reason": "사용자 계정 변경"},
        {"path": "/etc/shadow",           "priority": 1, "reason": "비밀번호 변경"},
        {"path": "/etc/sudoers",          "priority": 1, "reason": "sudo 권한 변경"},
        {"path": "/etc/crontab",          "priority": 1, "reason": "cron 작업 변경"},
        {"path": "/etc/cron.d",           "priority": 1, "reason": "cron.d 변경"},
        {"path": "/etc/ssh/sshd_config",  "priority": 1, "reason": "SSH 설정 변경"},
        {"path": "/etc/ld.so.preload",    "priority": 1, "reason": "LD 사전로드 변경"},
        {"path": "/etc/hosts",            "priority": 2, "reason": "DNS 리다이렉트"},
        {"path": "/tmp",                  "priority": 1, "reason": "임시 실행 파일"},
        {"path": "/var/tmp",              "priority": 1, "reason": "임시 실행 파일"},
        {"path": "/etc/systemd/system",   "priority": 1, "reason": "systemd 서비스 변경"},
        {"path": "/etc/init.d",           "priority": 2, "reason": "init 스크립트 변경"},
        {"path": "/etc/profile.d",        "priority": 2, "reason": "환경변수 변경"},
        {"path": "/var/www",              "priority": 1, "reason": "웹 루트 (웹셸 탐지)"},
        {"path": "/root/.ssh",            "priority": 1, "reason": "root SSH 키 변경"},
    ],
    "darwin": [
        {"path": "/etc/passwd",                    "priority": 1, "reason": "사용자 변경"},
        {"path": "/etc/hosts",                     "priority": 2, "reason": "DNS 변경"},
        {"path": os.path.expanduser("~/.ssh"),     "priority": 1, "reason": "SSH 키 변경"},
        {"path": "/Library/LaunchDaemons",         "priority": 1, "reason": "서비스 변경"},
        {"path": os.path.expanduser("~/Library/LaunchAgents"), "priority": 1, "reason": "LaunchAgent 변경"},
        {"path": "/private/tmp",                   "priority": 1, "reason": "임시 파일"},
    ],
    "windows": [
        {"path": os.environ.get("TEMP","C:\\Temp"),    "priority": 1, "reason": "임시 파일"},
        {"path": r"C:\Windows\System32\drivers",       "priority": 1, "reason": "드라이버 변경"},
        {"path": os.path.join(os.environ.get("APPDATA",""),r"Microsoft\Windows\Start Menu\Programs\Startup"),
         "priority": 1, "reason": "자동 시작 변경"},
        {"path": r"C:\Windows\System32",               "priority": 2, "reason": "시스템 파일"},
    ],
}

# 의심 파일 확장자/패턴
SUSPICIOUS_EXTENSIONS = {
    ".exe",".dll",".bat",".cmd",".vbs",".ps1",".hta",".js",
    ".elf",".sh",".py",".pl",".rb",".php",".phtml",
}

WEBSHELL_PATTERNS = [
    r"eval\s*\(\s*\$_",
    r"system\s*\(\s*\$_",
    r"passthru\s*\(\s*\$_",
    r"shell_exec\s*\(",
    r"exec\s*\(\s*\$_",
    r"base64_decode\s*\(",
    r"preg_replace\s*\(.*\/e['\"]",
]


class FileWatcher:
    """
    실시간 파일 감시 엔진 (Process Monitor 방식)

    inotify(Linux) / FSEvents(macOS) / watchdog(크로스플랫폼)
    로 파일 변경 이벤트를 실시간 감지합니다.
    """

    def __init__(self,
                 db_path: str = "./forensic_data/file_events.db",
                 on_alert: Optional[Callable] = None):
        self.db_path  = db_path
        self.on_alert = on_alert
        self._watchers: List[threading.Thread] = []
        self._running = False
        self._lock    = threading.Lock()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS file_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time  TEXT,
                event_type  TEXT,
                path        TEXT,
                file_name   TEXT,
                severity    TEXT DEFAULT 'MEDIUM',
                reason      TEXT,
                finding     TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_fe_sev ON file_events(severity);
            CREATE INDEX IF NOT EXISTS idx_fe_ts  ON file_events(event_time);
        """)
        conn.commit()
        conn.close()

    def _conn(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── 감시 시작 ─────────────────────────────────────────────────────────────
    def start(self, priority_max: int = 2) -> bool:
        """파일 감시 시작 (백그라운드 스레드)"""
        if self._running:
            return True
        targets = [t for t in WATCH_TARGETS.get(PLATFORM,[])
                   if t.get("priority",3) <= priority_max
                   and os.path.exists(t["path"])]

        if not targets:
            logger.warning("[FileWatcher] 감시 대상 없음")
            return False

        self._running = True

        # watchdog 라이브러리 시도
        try:
            from watchdog.observers import Observer
            from watchdog.events    import FileSystemEventHandler

            class _Handler(FileSystemEventHandler):
                def __init__(self_, watcher, reason):
                    self_.watcher = watcher
                    self_.reason  = reason

                def on_any_event(self_, event):
                    self_.watcher._handle_event(
                        event.event_type, event.src_path, self_.reason)

            observer = Observer()
            for t in targets:
                handler = _Handler(self, t["reason"])
                observer.schedule(handler, t["path"],
                                  recursive=os.path.isdir(t["path"]))
            observer.daemon = True
            observer.start()
            self._watchers.append(observer)
            logger.info("[FileWatcher] watchdog 감시 시작: %d개 경로", len(targets))
            return True
        except ImportError:
            pass

        # fallback: 폴링 감시
        t = threading.Thread(
            target=self._poll_loop, args=(targets,),
            daemon=True, name="FileWatcher-Poll"
        )
        t.start()
        self._watchers.append(t)
        logger.info("[FileWatcher] 폴링 감시 시작: %d개 경로", len(targets))
        return True

    def stop(self) -> None:
        self._running = False
        for w in self._watchers:
            if hasattr(w, "stop"):
                w.stop()

    # ── 폴링 감시 (watchdog 없을 때) ─────────────────────────────────────────
    def _poll_loop(self, targets: List[Dict]) -> None:
        """파일 mtime 폴링으로 변경 감지"""
        state = {}  # path → mtime

        # 초기 상태 기록
        for t in targets:
            path = t["path"]
            if os.path.isfile(path):
                try:
                    state[path] = os.path.getmtime(path)
                except OSError:
                    pass
            elif os.path.isdir(path):
                try:
                    for entry in os.scandir(path):
                        if entry.is_file():
                            state[entry.path] = entry.stat().st_mtime
                except (PermissionError, OSError):
                    pass

        while self._running:
            time.sleep(5)
            for t in targets:
                path   = t["path"]
                reason = t["reason"]
                if os.path.isfile(path):
                    try:
                        mtime = os.path.getmtime(path)
                        if path in state and state[path] != mtime:
                            self._handle_event("modified", path, reason)
                        state[path] = mtime
                    except OSError:
                        pass
                elif os.path.isdir(path):
                    try:
                        for entry in os.scandir(path):
                            if not entry.is_file():
                                continue
                            try:
                                mtime = entry.stat().st_mtime
                                if entry.path not in state:
                                    self._handle_event("created", entry.path, reason)
                                elif state[entry.path] != mtime:
                                    self._handle_event("modified", entry.path, reason)
                                state[entry.path] = mtime
                            except OSError:
                                pass
                    except (PermissionError, OSError):
                        pass

    # ── 이벤트 처리 ──────────────────────────────────────────────────────────
    def _handle_event(self, event_type: str, path: str, reason: str) -> None:
        """파일 이벤트 처리·분석·저장"""
        if not path:
            return

        fname = os.path.basename(path)
        ext   = os.path.splitext(fname)[1].lower()
        now   = datetime.now(timezone.utc).isoformat()

        severity = "MEDIUM"
        finding  = ""

        # 임시 디렉토리 실행 파일 생성
        if (("/tmp/" in path or "\\temp\\" in path.lower()) and
                ext in SUSPICIOUS_EXTENSIONS and event_type == "created"):
            severity = "CRITICAL"
            finding  = f"임시 경로 실행 파일 생성: {fname}"

        # 시스템 파일 수정
        elif path in ("/etc/passwd","/etc/shadow","/etc/sudoers",
                      "/etc/ssh/sshd_config","/etc/ld.so.preload"):
            severity = "CRITICAL"
            finding  = f"시스템 파일 변경: {path}"

        # 웹 루트 PHP 파일 생성 — 웹셸 탐지
        elif ("/var/www/" in path or "/htdocs/" in path) and ext in (".php",".phtml",".jsp"):
            if event_type == "created":
                webshell = self._check_webshell(path)
                if webshell:
                    severity = "CRITICAL"
                    finding  = f"웹셸 탐지: {fname}"
                else:
                    severity = "HIGH"
                    finding  = f"웹 루트 새 파일: {fname}"

        # 자동 시작 경로 파일 생성
        elif any(autostart in path for autostart in
                 ["/etc/systemd","/Library/LaunchDaemons",
                  "Start Menu\\Programs\\Startup"]):
            severity = "HIGH"
            finding  = f"자동 시작 변경: {fname}"

        event = {
            "event_time": now,
            "event_type": event_type,
            "path":       path,
            "file_name":  fname,
            "severity":   severity,
            "reason":     reason,
            "finding":    finding,
        }

        # DB 저장
        conn = self._conn()
        try:
            conn.execute("""
                INSERT INTO file_events
                (event_time,event_type,path,file_name,severity,reason,finding)
                VALUES (?,?,?,?,?,?,?)
            """, (now, event_type, path[:500], fname[:200],
                  severity, reason[:100], finding[:300]))
            conn.commit()
        except sqlite3.Error:
            pass
        finally:
            conn.close()

        if severity in ("CRITICAL","HIGH"):
            logger.warning("[FileWatcher] [%s] %s: %s",
                           severity, event_type, path)
            if self.on_alert:
                try:
                    self.on_alert(event)
                except Exception:
                    pass

    def _check_webshell(self, path: str) -> bool:
        """PHP 웹셸 패턴 탐지"""
        try:
            content = open(path).read(5000)
            return any(re.search(pat, content, re.I) for pat in WEBSHELL_PATTERNS)
        except Exception:
            return False

    # ── 일회성 스냅샷 감사 ────────────────────────────────────────────────────
    def audit_snapshot(self) -> Dict:
        """현재 감시 대상 파일들의 스냅샷 감사 (1회성)"""
        findings  = []
        targets   = WATCH_TARGETS.get(PLATFORM, [])
        snap_time = datetime.now(timezone.utc).isoformat()

        for t in targets:
            path = t["path"]
            if not os.path.exists(path):
                continue
            if os.path.isfile(path):
                self._audit_file(path, t["reason"], findings)
            elif os.path.isdir(path):
                try:
                    for entry in os.scandir(path):
                        if entry.is_file():
                            self._audit_file(entry.path, t["reason"], findings)
                except (PermissionError, OSError):
                    pass

        return {
            "snap_time":   snap_time,
            "platform":    PLATFORM,
            "targets":     len(targets),
            "findings":    findings,
            "critical":    sum(1 for f in findings if f.get("severity")=="CRITICAL"),
            "high":        sum(1 for f in findings if f.get("severity")=="HIGH"),
        }

    def _audit_file(self, path: str, reason: str,
                    findings: List[Dict]) -> None:
        fname = os.path.basename(path)
        ext   = os.path.splitext(fname)[1].lower()
        if ext in (".php",".phtml",".asp",".jsp") and self._check_webshell(path):
            findings.append({
                "severity": "CRITICAL",
                "path":     path,
                "reason":   reason,
                "msg":      f"웹셸 탐지: {fname}",
            })
        elif ext in SUSPICIOUS_EXTENSIONS and "/tmp/" in path:
            findings.append({
                "severity": "HIGH",
                "path":     path,
                "reason":   reason,
                "msg":      f"임시 실행 파일: {fname}",
            })

    def get_recent_events(self, hours: int = 1,
                           severity: str = None) -> List[Dict]:
        conn = self._conn()
        q = "SELECT * FROM file_events WHERE event_time > datetime('now',?) "
        params = [f"-{hours} hours"]
        if severity:
            q += "AND severity=? "
            params.append(severity)
        q += "ORDER BY event_time DESC LIMIT 200"
        rows = conn.execute(q, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total    = conn.execute("SELECT COUNT(*) FROM file_events").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM file_events WHERE severity='CRITICAL'").fetchone()[0]
        by_type  = {r[0]:r[1] for r in conn.execute(
            "SELECT event_type, COUNT(*) FROM file_events GROUP BY event_type"
        ).fetchall()}
        conn.close()
        return {
            "platform":     PLATFORM,
            "total_events": total,
            "critical":     critical,
            "by_type":      by_type,
            "is_running":   self._running,
            "watch_targets":len(WATCH_TARGETS.get(PLATFORM,[])),
        }
