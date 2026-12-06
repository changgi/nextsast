"""
forensic/collectors/userdata_collector.py
NextSAST v7.1 — OS별 사용자 계정 AppData·캐시·로그 수집기

Windows / Linux / macOS 사용자 계정 데이터 완전 수집:

Windows:
  - %APPDATA%       : 로밍 앱 데이터
  - %LOCALAPPDATA%  : 로컬 앱 데이터
  - %USERPROFILE%   : 사용자 홈 (최근 파일, 바탕화면 등)
  - %TEMP%/%TMP%    : 임시 파일
  - 이벤트 로그 캐시, 프리페치, 점프 목록, 썸네일 캐시

Linux:
  - ~/.cache/        : XDG 캐시 (앱별 캐시)
  - ~/.config/       : 설정 파일
  - ~/.local/share/  : 앱 데이터
  - ~/.bash_history 등 히스토리 파일 (전체 계정)
  - /var/log/        : 시스템 로그
  - /tmp/, /var/tmp/ : 임시 파일

macOS:
  - ~/Library/Application Support/
  - ~/Library/Caches/
  - ~/Library/Logs/
  - ~/Library/Preferences/
  - ~/Library/Saved Application State/
  - /private/var/log/
"""
from __future__ import annotations

import glob
import hashlib
import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

# ── 민감 정보 탐지 패턴 ────────────────────────────────────────────────────────
SENSITIVE_PATTERNS = {
    "주민등록번호":  (r"\b\d{6}[-\s]\d{7}\b",              "CRITICAL"),
    "신용카드":     (r"\b4\d{12}(?:\d{3})?\b|\b5[1-5]\d{14}\b", "CRITICAL"),
    "AWS 키":       (r"AKIA[0-9A-Z]{16}",                  "CRITICAL"),
    "API 토큰":     (r"(?:api[_-]?key|token|secret)\s*[=:]\s*['\"]?[A-Za-z0-9+/=_-]{20,}", "HIGH"),
    "비밀번호":     (r"(?:password|passwd|pwd)\s*[=:]\s*['\"]?.{6,30}", "HIGH"),
    "전화번호":     (r"\b01[016789][-\s]?\d{3,4}[-\s]?\d{4}\b", "MEDIUM"),
    "이메일":       (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "LOW"),
    "내부 IP":      (r"\b(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b", "MEDIUM"),
    "SSH 개인키":   (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "CRITICAL"),
    "연결문자열":   (r"(?:mongodb|mysql|postgresql|redis)://[^\s]+", "HIGH"),
}

# ── Windows 사용자 데이터 경로 ────────────────────────────────────────────────
WIN_USER_PATHS = {
    "appdata_roaming": {
        "base": os.environ.get("APPDATA", ""),
        "desc": "로밍 앱 데이터 (Outlook, Office 등)",
        "priority": 1,
        "scan_ext": [".log", ".dat", ".db", ".sqlite", ".json", ".xml", ".ini", ".cfg"],
    },
    "appdata_local": {
        "base": os.environ.get("LOCALAPPDATA", ""),
        "desc": "로컬 앱 데이터 (Chrome, Edge, 앱 캐시)",
        "priority": 1,
        "scan_ext": [".log", ".db", ".sqlite", ".dat", ".json"],
    },
    "appdata_local_temp": {
        "base": os.path.join(os.environ.get("LOCALAPPDATA",""), "Temp"),
        "desc": "로컬 임시 파일",
        "priority": 2,
        "scan_ext": [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs"],
    },
    "temp": {
        "base": os.environ.get("TEMP", os.environ.get("TMP","")),
        "desc": "시스템 임시 디렉토리",
        "priority": 2,
        "scan_ext": [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".sh"],
    },
    "recent_files": {
        "base": os.path.join(os.environ.get("APPDATA",""),
                             r"Microsoft\Windows\Recent"),
        "desc": "최근 파일 목록 (LNK)",
        "priority": 2,
        "scan_ext": [".lnk"],
    },
    "prefetch": {
        "base": r"C:\Windows\Prefetch",
        "desc": "프리페치 (실행 프로그램 이력)",
        "priority": 2,
        "scan_ext": [".pf"],
    },
    "startup": {
        "base": os.path.join(os.environ.get("APPDATA",""),
                             r"Microsoft\Windows\Start Menu\Programs\Startup"),
        "desc": "자동 시작 프로그램",
        "priority": 1,
        "scan_ext": [".exe", ".bat", ".cmd", ".vbs", ".ps1", ".lnk"],
    },
    "powershell_history": {
        "base": os.path.join(os.environ.get("APPDATA",""),
                             r"Microsoft\Windows\PowerShell\PSReadLine"),
        "desc": "PowerShell 명령 히스토리",
        "priority": 1,
        "scan_ext": [".txt", ".xml"],
    },
    "credential_manager": {
        "base": os.path.join(os.environ.get("LOCALAPPDATA",""),
                             r"Microsoft\Credentials"),
        "desc": "Windows 자격증명 저장소",
        "priority": 1,
        "scan_ext": [""],  # 확장자 없음
    },
    "thumbnail_cache": {
        "base": os.path.join(os.environ.get("LOCALAPPDATA",""),
                             r"Microsoft\Windows\Explorer"),
        "desc": "썸네일 캐시 (파일 접근 이력)",
        "priority": 3,
        "scan_ext": [".db"],
    },
}

# ── Linux 사용자 데이터 경로 ──────────────────────────────────────────────────
LINUX_USER_PATHS = {
    "xdg_cache": {
        "base": os.path.expanduser("~/.cache"),
        "desc": "XDG 캐시 (앱별 캐시 데이터)",
        "priority": 2,
        "scan_ext": [".log", ".db", ".sqlite", ".json", ".xml"],
        "max_depth": 3,
    },
    "xdg_config": {
        "base": os.path.expanduser("~/.config"),
        "desc": "XDG 설정 파일",
        "priority": 2,
        "scan_ext": [".conf", ".cfg", ".ini", ".json", ".yaml", ".yml"],
        "max_depth": 3,
    },
    "xdg_data": {
        "base": os.path.expanduser("~/.local/share"),
        "desc": "XDG 앱 데이터",
        "priority": 2,
        "scan_ext": [".db", ".sqlite", ".log", ".json"],
        "max_depth": 3,
    },
    "bash_history":   {"base": os.path.expanduser("~/.bash_history"),   "desc": "Bash 히스토리", "priority": 1},
    "zsh_history":    {"base": os.path.expanduser("~/.zsh_history"),    "desc": "Zsh 히스토리", "priority": 1},
    "fish_history":   {"base": os.path.expanduser("~/.local/share/fish/fish_history"), "desc": "Fish 히스토리", "priority": 2},
    "python_history": {"base": os.path.expanduser("~/.python_history"),  "desc": "Python REPL 히스토리", "priority": 2},
    "mysql_history":  {"base": os.path.expanduser("~/.mysql_history"),   "desc": "MySQL 히스토리", "priority": 1},
    "psql_history":   {"base": os.path.expanduser("~/.psql_history"),    "desc": "PostgreSQL 히스토리", "priority": 1},
    "redis_cli_hist": {"base": os.path.expanduser("~/.rediscli_history"),"desc": "Redis CLI 히스토리", "priority": 1},
    "ssh_known_hosts":{"base": os.path.expanduser("~/.ssh/known_hosts"), "desc": "SSH known_hosts", "priority": 2},
    "ssh_authorized": {"base": os.path.expanduser("~/.ssh/authorized_keys"), "desc": "SSH 인증키 목록", "priority": 1},
    "netrc":          {"base": os.path.expanduser("~/.netrc"),           "desc": "netrc 자격증명", "priority": 1},
    "aws_credentials":{"base": os.path.expanduser("~/.aws/credentials"), "desc": "AWS 자격증명", "priority": 1},
    "aws_config":     {"base": os.path.expanduser("~/.aws/config"),      "desc": "AWS 설정", "priority": 2},
    "kube_config":    {"base": os.path.expanduser("~/.kube/config"),     "desc": "Kubernetes kubeconfig", "priority": 1},
    "docker_config":  {"base": os.path.expanduser("~/.docker/config.json"), "desc": "Docker 레지스트리 인증", "priority": 1},
    "git_credentials":{"base": os.path.expanduser("~/.git-credentials"), "desc": "Git 자격증명", "priority": 1},
    "gnome_keyring":  {"base": os.path.expanduser("~/.local/share/keyrings"), "desc": "GNOME Keyring", "priority": 1},
    "trash":          {"base": os.path.expanduser("~/.local/share/Trash"), "desc": "휴지통 (삭제 파일)", "priority": 2},
    "systemd_user":   {"base": os.path.expanduser("~/.config/systemd/user"), "desc": "사용자 systemd 서비스", "priority": 1},
}

# ── macOS 사용자 데이터 경로 ──────────────────────────────────────────────────
MACOS_USER_PATHS = {
    "app_support": {
        "base": os.path.expanduser("~/Library/Application Support"),
        "desc": "앱 지원 데이터",
        "priority": 2,
        "scan_ext": [".db", ".sqlite", ".log", ".json", ".plist"],
        "max_depth": 3,
    },
    "caches": {
        "base": os.path.expanduser("~/Library/Caches"),
        "desc": "앱 캐시",
        "priority": 2,
        "scan_ext": [".db", ".sqlite", ".log"],
        "max_depth": 3,
    },
    "logs": {
        "base": os.path.expanduser("~/Library/Logs"),
        "desc": "사용자 앱 로그",
        "priority": 1,
        "scan_ext": [".log", ".crash", ".ips"],
        "max_depth": 3,
    },
    "preferences": {
        "base": os.path.expanduser("~/Library/Preferences"),
        "desc": "앱 설정 (plist)",
        "priority": 2,
        "scan_ext": [".plist"],
        "max_depth": 2,
    },
    "keychain": {
        "base": os.path.expanduser("~/Library/Keychains"),
        "desc": "Keychain (비밀번호/인증서)",
        "priority": 1,
    },
    "saved_state": {
        "base": os.path.expanduser("~/Library/Saved Application State"),
        "desc": "앱 저장 상태",
        "priority": 3,
        "scan_ext": [".plist"],
    },
    "recent_items": {
        "base": os.path.expanduser("~/Library/Application Support/com.apple.sharedfilelist"),
        "desc": "최근 파일/앱 목록",
        "priority": 2,
    },
    "quarantine_db": {
        "base": os.path.expanduser("~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"),
        "desc": "격리된 파일 DB (다운로드 이력)",
        "priority": 1,
    },
    "bash_history":   {"base": os.path.expanduser("~/.bash_history"),   "desc": "Bash 히스토리", "priority": 1},
    "zsh_history":    {"base": os.path.expanduser("~/.zsh_history"),    "desc": "Zsh 히스토리", "priority": 1},
    "aws_credentials":{"base": os.path.expanduser("~/.aws/credentials"), "desc": "AWS 자격증명", "priority": 1},
    "kube_config":    {"base": os.path.expanduser("~/.kube/config"),     "desc": "Kubernetes kubeconfig", "priority": 1},
    "docker_config":  {"base": os.path.expanduser("~/.docker/config.json"), "desc": "Docker 인증", "priority": 1},
    "ssh_known_hosts":{"base": os.path.expanduser("~/.ssh/known_hosts"), "desc": "SSH known_hosts", "priority": 2},
    "ssh_authorized": {"base": os.path.expanduser("~/.ssh/authorized_keys"), "desc": "SSH 인증키", "priority": 1},
}


class UserdataCollector:
    """
    OS별 사용자 계정 AppData·캐시·로그 수집기

    Windows: %APPDATA%, %LOCALAPPDATA%, %TEMP%
    Linux:   ~/.cache, ~/.config, ~/.local, 히스토리, 자격증명
    macOS:   ~/Library/* (Application Support, Caches, Logs, Preferences)

    증분 수집: 파일 크기 + mtime 추적 → 변경된 파일만 처리
    """

    SOURCE_TYPE = "userdata"

    def __init__(self, db_path: str = "./forensic_data/forensic_userdata.db",
                 output_dir: str = "./forensic_data/output/userdata"):
        self.db_path    = db_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._platform = PLATFORM

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS userdata_items (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id      TEXT,
                category        TEXT,
                path_key        TEXT,
                file_path       TEXT,
                file_name       TEXT,
                file_size       INTEGER DEFAULT 0,
                mtime           REAL DEFAULT 0,
                severity        TEXT DEFAULT 'INFO',
                findings        TEXT DEFAULT '[]',
                content_brief   TEXT DEFAULT '',
                collected_at    TEXT
            );
            CREATE TABLE IF NOT EXISTS userdata_sensitive (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id      TEXT,
                file_path       TEXT,
                pattern_name    TEXT,
                severity        TEXT,
                matched_sample  TEXT,
                line_no         INTEGER DEFAULT 0,
                collected_at    TEXT
            );
            CREATE TABLE IF NOT EXISTS incremental_state (
                file_path   TEXT PRIMARY KEY,
                last_size   INTEGER DEFAULT 0,
                last_mtime  REAL DEFAULT 0,
                last_hash   TEXT DEFAULT '',
                scan_count  INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_ud_session ON userdata_items(session_id);
            CREATE INDEX IF NOT EXISTS idx_ud_sev ON userdata_items(severity);
            CREATE INDEX IF NOT EXISTS idx_ud_cat ON userdata_items(category);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 메인 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, incremental: bool = True) -> Dict:
        """전체 사용자 데이터 수집"""
        session_id = f"UDATA-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        start      = time.time()
        results    = {}
        total_files   = 0
        total_findings = 0

        print(f"\n[UserdataCollector] 플랫폼: {self._platform.upper()}")
        print(f"[UserdataCollector] 모드: {'증분' if incremental else '전체'}")

        path_map = self._get_path_map()

        for key, path_info in path_map.items():
            base = path_info.get("base","")
            if not base or not os.path.exists(base):
                continue
            result = self._collect_path(
                session_id, key, path_info, incremental
            )
            results[key] = result
            total_files    += result.get("files", 0)
            total_findings += result.get("findings", 0)

        # 추가: 전체 사용자 계정 히스토리 수집 (Linux/macOS)
        if self._platform in ("linux","darwin"):
            hist_result = self._collect_all_user_histories(session_id)
            results["all_user_histories"] = hist_result
            total_findings += hist_result.get("findings", 0)

        elapsed = time.time() - start
        return {
            "session_id":   session_id,
            "platform":     self._platform,
            "incremental":  incremental,
            "files_scanned": total_files,
            "findings":     total_findings,
            "results":      results,
            "elapsed_sec":  round(elapsed, 2),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _get_path_map(self) -> Dict:
        """플랫폼별 경로 맵 반환"""
        return {
            "windows": WIN_USER_PATHS,
            "linux":   LINUX_USER_PATHS,
            "darwin":  MACOS_USER_PATHS,
        }.get(self._platform, LINUX_USER_PATHS)

    # ── 경로 수집 ─────────────────────────────────────────────────────────────
    def _collect_path(self, session_id: str, key: str,
                      path_info: Dict, incremental: bool) -> Dict:
        """단일 경로 수집"""
        base      = path_info.get("base","")
        desc      = path_info.get("desc","")
        priority  = path_info.get("priority", 3)
        scan_ext  = path_info.get("scan_ext", [])
        max_depth = path_info.get("max_depth", 2)

        files    = 0
        findings = 0
        items    = []

        try:
            if os.path.isfile(base):
                # 단일 파일
                item = self._process_file(session_id, key, base, incremental)
                if item:
                    items.append(item)
                    files += 1
                    findings += len(json.loads(item.get("findings","[]")))

            elif os.path.isdir(base):
                # 디렉토리 탐색
                for root, dirs, fnames in os.walk(base):
                    # 최대 깊이 제한
                    depth = root[len(base):].count(os.sep)
                    if depth >= max_depth:
                        dirs.clear()
                        continue

                    # 민감 디렉토리 스킵
                    dirs[:] = [d for d in dirs
                                if d not in {".git","node_modules","__pycache__",
                                             ".npm",".yarn","vendor"}]

                    for fname in fnames[:200]:  # 파일당 200개 제한
                        fpath = os.path.join(root, fname)
                        ext   = os.path.splitext(fname)[1].lower()
                        if scan_ext and ext not in scan_ext:
                            continue
                        item = self._process_file(
                            session_id, key, fpath, incremental)
                        if item:
                            items.append(item)
                            files += 1
                            findings += len(json.loads(item.get("findings","[]")))
                            if files >= 500:  # 경로당 최대 500파일
                                break
                    if files >= 500:
                        break

        except (PermissionError, OSError):
            pass

        # DB 저장
        if items:
            conn = self._conn()
            for item in items:
                try:
                    conn.execute("""
                        INSERT INTO userdata_items
                        (session_id, category, path_key, file_path, file_name,
                         file_size, mtime, severity, findings, content_brief, collected_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        item["session_id"], item["category"], item["path_key"],
                        item["file_path"], item["file_name"],
                        item.get("file_size",0), item.get("mtime",0),
                        item["severity"], item["findings"],
                        item.get("content_brief",""),
                        datetime.now(timezone.utc).isoformat(),
                    ))
                except sqlite3.Error:
                    pass
            conn.commit()
            conn.close()

        return {
            "desc":     desc,
            "priority": priority,
            "files":    files,
            "findings": findings,
        }

    def _process_file(self, session_id: str, key: str,
                      fpath: str, incremental: bool) -> Optional[Dict]:
        """단일 파일 처리 (증분 수집 포함)"""
        try:
            stat = os.stat(fpath)
            fsize = stat.st_size
            mtime = stat.st_mtime
        except OSError:
            return None

        # 증분 체크
        if incremental:
            conn = self._conn()
            row  = conn.execute(
                "SELECT last_size, last_mtime FROM incremental_state WHERE file_path=?",
                (fpath,)
            ).fetchone()
            conn.close()
            if row and row["last_size"] == fsize and abs(row["last_mtime"] - mtime) < 1:
                return None  # 변경 없음

        # 파일 분석
        severity = "INFO"
        findings = []
        content_brief = ""

        try:
            if fsize > 0 and fsize < 5 * 1024 * 1024:  # 5MB 이하만 내용 분석
                try:
                    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read(10000)
                    content_brief = content[:200].replace("\n"," ")

                    # 민감 정보 패턴 탐지
                    for pname, (pattern, sev) in SENSITIVE_PATTERNS.items():
                        try:
                            m = re.search(pattern, content, re.IGNORECASE)
                            if m:
                                findings.append({
                                    "pattern": pname,
                                    "severity": sev,
                                    "matched": m.group()[:50] + "***",
                                })
                                # 민감 정보 DB 저장
                                conn = self._conn()
                                conn.execute("""
                                    INSERT INTO userdata_sensitive
                                    (session_id, file_path, pattern_name, severity,
                                     matched_sample, collected_at)
                                    VALUES (?,?,?,?,?,?)
                                """, (
                                    session_id, fpath, pname, sev,
                                    m.group()[:20] + "***",
                                    datetime.now(timezone.utc).isoformat(),
                                ))
                                conn.commit()
                                conn.close()
                        except re.error:
                            pass

                    # 최고 심각도 산출
                    if findings:
                        sev_rank = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":0}
                        severity = max(findings,
                                       key=lambda f: sev_rank.get(f["severity"],0)
                                       )["severity"]
                except (UnicodeDecodeError, PermissionError):
                    pass

        except PermissionError:
            pass

        # 증분 상태 저장
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO incremental_state
            (file_path, last_size, last_mtime, scan_count)
            VALUES (?,?,?,COALESCE((SELECT scan_count FROM incremental_state WHERE file_path=?),0)+1)
        """, (fpath, fsize, mtime, fpath))
        conn.commit()
        conn.close()

        return {
            "session_id":    session_id,
            "category":      key,
            "path_key":      key,
            "file_path":     fpath,
            "file_name":     os.path.basename(fpath),
            "file_size":     fsize,
            "mtime":         mtime,
            "severity":      severity,
            "findings":      json.dumps(findings, ensure_ascii=False),
            "content_brief": content_brief,
        }

    # ── 전체 사용자 히스토리 수집 (Linux/macOS) ───────────────────────────────
    def _collect_all_user_histories(self, session_id: str) -> Dict:
        """
        시스템 전체 사용자 계정 히스토리 파일 수집
        /home/*/. 및 /root 경로
        """
        hist_files = [
            ".bash_history", ".zsh_history", ".sh_history",
            ".python_history", ".mysql_history", ".psql_history",
            ".rediscli_history", ".node_repl_history",
            ".sqlite_history", ".irb_history",
        ]
        # 자격증명 파일
        cred_files = [
            ".netrc", ".git-credentials", ".npmrc", ".pypirc",
            ".aws/credentials", ".kube/config",
            ".docker/config.json", ".ssh/id_rsa",
            ".ssh/id_ed25519", ".ssh/authorized_keys",
        ]

        all_target = hist_files + cred_files
        findings_total = 0
        found_paths   = []

        # 사용자 홈 디렉토리 탐색
        home_bases = []
        if self._platform == "linux":
            home_bases = ["/home", "/root"]
        elif self._platform == "darwin":
            home_bases = ["/Users", "/var/root"]

        for home_base in home_bases:
            if not os.path.isdir(home_base):
                continue
            try:
                entries = os.listdir(home_base)
            except PermissionError:
                continue
            for user in entries:
                user_home = os.path.join(home_base, user)
                if not os.path.isdir(user_home):
                    continue
                for target in all_target:
                    fpath = os.path.join(user_home, target)
                    if not os.path.exists(fpath):
                        continue
                    item = self._process_file(session_id, "user_history",
                                              fpath, False)
                    if item and item["severity"] != "INFO":
                        found_paths.append(fpath)
                        findings_total += len(json.loads(item.get("findings","[]")))
                        # DB 저장
                        conn = self._conn()
                        try:
                            conn.execute("""
                                INSERT INTO userdata_items
                                (session_id,category,path_key,file_path,file_name,
                                 file_size,mtime,severity,findings,content_brief,collected_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                            """, (
                                item["session_id"],"user_history","user_history",
                                item["file_path"],item["file_name"],
                                item.get("file_size",0),item.get("mtime",0),
                                item["severity"],item["findings"],
                                item.get("content_brief",""),
                                datetime.now(timezone.utc).isoformat(),
                            ))
                            conn.commit()
                        except sqlite3.Error:
                            pass
                        conn.close()

        return {
            "files":    len(found_paths),
            "findings": findings_total,
            "paths":    found_paths[:20],
        }

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_sensitive_findings(self, min_severity: str = "HIGH",
                                limit: int = 100) -> List[Dict]:
        """민감 정보 발견 목록"""
        sev_rank = {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":0}
        min_rank = sev_rank.get(min_severity, 3)
        sevs = [s for s, r in sev_rank.items() if r >= min_rank]

        conn = self._conn()
        rows = conn.execute(f"""
            SELECT * FROM userdata_sensitive
            WHERE severity IN ({','.join('?'*len(sevs))})
            ORDER BY severity DESC, collected_at DESC LIMIT ?
        """, sevs + [limit]).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_items_by_severity(self, severity: str = "HIGH") -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM userdata_items WHERE severity=?
            ORDER BY collected_at DESC LIMIT 200
        """, (severity,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total = conn.execute(
            "SELECT COUNT(*) FROM userdata_items"
        ).fetchone()[0]
        sensitive = conn.execute(
            "SELECT COUNT(*) FROM userdata_sensitive"
        ).fetchone()[0]
        by_sev = {r[0]:r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM userdata_items WHERE severity!='INFO' GROUP BY severity"
        ).fetchall()}
        by_cat = {r[0]:r[1] for r in conn.execute(
            "SELECT category, COUNT(*) FROM userdata_items GROUP BY category ORDER BY 2 DESC LIMIT 10"
        ).fetchall()}
        sensitive_by_pat = {r[0]:r[1] for r in conn.execute(
            "SELECT pattern_name, COUNT(*) FROM userdata_sensitive GROUP BY pattern_name ORDER BY 2 DESC"
        ).fetchall()}
        conn.close()
        return {
            "platform":       self._platform,
            "total_items":    total,
            "sensitive_count": sensitive,
            "by_severity":    by_sev,
            "by_category":    by_cat,
            "sensitive_by_pattern": sensitive_by_pat,
        }
