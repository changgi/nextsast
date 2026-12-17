"""
forensic/collectors/osquery_adapter.py
NextSAST v7.1 — osquery SQL 기반 OS 쿼리 통합

osquery는 SQL로 OS 정보를 조회하는 Facebook(Meta) 오픈소스 도구입니다.
Windows/Linux/macOS 전체에서 동일한 SQL 인터페이스를 제공합니다.
https://osquery.io/

[지원 테이블 (주요)]
  processes, process_open_files, process_memory_map
  users, logged_in_users, shadow
  listening_ports, process_ports
  startup_items, launchd, services
  file_events, hash
  kernel_modules, kextstat
  certificates
  registry (Windows)
  arp_cache, etc_hosts, dns_cache
"""
from __future__ import annotations
import json, logging, os, platform, sqlite3, subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

# 보안 관련 osquery 쿼리 사전
SECURITY_QUERIES: Dict[str, Dict] = {
    "suspicious_processes": {
        "sql":   "SELECT pid,name,path,cmdline,uid FROM processes WHERE path LIKE '/tmp/%' OR path LIKE '%\\Temp\\%'",
        "desc":  "임시 디렉토리 실행 프로세스",
        "sev":   "HIGH",
    },
    "listening_ports": {
        "sql":   "SELECT p.pid,p.name,l.port,l.protocol,l.address FROM listening_ports l JOIN processes p ON l.pid=p.pid WHERE l.port NOT IN (22,80,443,3306,5432,6379,8080,8443)",
        "desc":  "비표준 리스닝 포트",
        "sev":   "MEDIUM",
    },
    "startup_items": {
        "sql":   "SELECT name,path,args,type,source,status FROM startup_items",
        "desc":  "자동 시작 항목 전체",
        "sev":   "MEDIUM",
    },
    "suid_files": {
        "sql":   "SELECT path,filename,uid,gid,permissions FROM file WHERE permissions LIKE '%s%' AND type='regular' AND path NOT LIKE '/usr/%' AND path NOT LIKE '/bin/%'",
        "desc":  "비표준 SUID 파일",
        "sev":   "HIGH",
    },
    "shadow_users": {
        "sql":   "SELECT username,password_status,uid,gid FROM shadow WHERE password_status='active'",
        "desc":  "활성 사용자 계정",
        "sev":   "INFO",
    },
    "kernel_modules": {
        "sql":   "SELECT name,size,used_by,status FROM kernel_modules",
        "desc":  "로드된 커널 모듈",
        "sev":   "INFO",
    },
    "logged_in_users": {
        "sql":   "SELECT type,username,tty,host,time FROM logged_in_users",  # nextsast:ignore — osquery 표준 쿼리 정의
        "desc":  "현재 로그인 사용자",
        "sev":   "INFO",
    },
    "arp_cache": {
        "sql":   "SELECT address,mac,interface FROM arp_cache WHERE address NOT LIKE '169.254.%'",
        "desc":  "ARP 캐시 (내부 호스트)",
        "sev":   "INFO",
    },
    "certificates": {
        "sql":   "SELECT common_name,issuer,not_valid_before,not_valid_after,sha1,path FROM certificates WHERE path LIKE '/etc/%' OR path LIKE '%System32%'",
        "desc":  "시스템 인증서",
        "sev":   "INFO",
    },
    "crontab": {
        "sql":   "SELECT event,minute,hour,day_of_month,month,day_of_week,command,path FROM crontab",
        "desc":  "crontab 전체",
        "sev":   "MEDIUM",
    },
}


class OsqueryAdapter:
    """osquery SQL 기반 OS 쿼리 어댑터"""

    def __init__(self, db_path: str = "./forensic_data/osquery_results.db",
                 osquery_bin: str = None):
        self.db_path    = db_path
        self.osquery_bin = osquery_bin or self._find_osquery()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _find_osquery(self) -> str:
        candidates = {
            "linux":   ["/usr/bin/osqueryi","/usr/local/bin/osqueryi","/opt/osquery/bin/osqueryi"],
            "darwin":  ["/usr/local/bin/osqueryi","/opt/homebrew/bin/osqueryi"],
            "windows": [r"C:\Program Files\osquery\osqueryi.exe",
                        r"C:\Program Files (x86)\osquery\osqueryi.exe"],
        }.get(PLATFORM, [])
        for c in candidates:
            if os.path.exists(c):
                return c
        return "osqueryi"

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS osquery_results (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                query_name  TEXT,
                description TEXT,
                run_time    TEXT,
                row_count   INTEGER DEFAULT 0,
                severity    TEXT DEFAULT 'INFO',
                results_json TEXT DEFAULT '[]'
            );
        """)
        conn.commit()
        conn.close()

    def is_available(self) -> bool:
        """osquery 설치 여부 확인"""
        try:
            r = subprocess.run(
                [self.osquery_bin, "--version"],
                capture_output=True, timeout=5
            )
            return r.returncode == 0
        except Exception:
            return False

    def run_query(self, sql: str,
                   name: str = "custom",
                   severity: str = "INFO") -> Dict:
        """osquery SQL 실행"""
        if not self.is_available():
            return {"error": "osquery 미설치", "available": False,
                    "install": "https://osquery.io/downloads/"}
        try:
            r = subprocess.run(
                [self.osquery_bin, "--json", sql],
                capture_output=True, text=True, timeout=30
            )
            results = json.loads(r.stdout) if r.stdout.strip() else []
            self._save_result(name, sql[:100], results, severity)
            return {"ok": True, "rows": len(results), "results": results[:50]}
        except json.JSONDecodeError:
            return {"error": "JSON 파싱 실패", "output": r.stdout[:200]}
        except subprocess.TimeoutExpired:
            return {"error": "타임아웃"}
        except Exception as e:
            return {"error": str(e)[:100]}

    def run_security_queries(self) -> Dict:
        """보안 관련 쿼리 일괄 실행"""
        if not self.is_available():
            return {
                "available": False,
                "message":   "osquery 미설치",
                "install":   "https://osquery.io/downloads/",
                "alternative": "NextSAST SysmonCollector가 대체 기능 제공",
            }
        results = {}
        for name, q in SECURITY_QUERIES.items():
            r = self.run_query(q["sql"], name, q.get("sev","INFO"))
            results[name] = {**r, "desc": q["desc"], "severity": q.get("sev","INFO")}
        return {"available": True, "queries": len(SECURITY_QUERIES), "results": results}

    def _save_result(self, name: str, desc: str,
                      rows: list, severity: str) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            INSERT INTO osquery_results (query_name,description,run_time,row_count,severity,results_json)
            VALUES (?,?,?,?,?,?)
        """, (name, desc, datetime.now(timezone.utc).isoformat(),
              len(rows), severity,
              json.dumps(rows[:100], ensure_ascii=False)))
        conn.commit()
        conn.close()

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total = conn.execute("SELECT COUNT(*) FROM osquery_results").fetchone()[0]
        conn.close()
        return {
            "available":       self.is_available(),
            "osquery_bin":     self.osquery_bin,
            "total_queries":   total,
            "security_queries":len(SECURITY_QUERIES),
            "platform":        PLATFORM,
        }
