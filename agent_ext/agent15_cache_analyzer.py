"""
agent_ext/agent15_cache_analyzer.py
NextSAST v7.1 — Agent-15: Cache & Temp Analyzer (캐시·임시파일 분석)

역할:
  - OS 임시 파일·캐시 심층 분석
  - 브라우저 캐시에서 악성 콘텐츠 탐지
  - SQLite DB 민감 정보 자동 추출
  - 임시 디렉토리 악성 파일 패턴 탐지
  - 프리페치·최근 파일 접근 기록 분석
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

logger = logging.getLogger(__name__)

PLATFORM = platform.system().lower()

# 임시 파일 악성 패턴
MALICIOUS_TEMP_PATTERNS = [
    (r'\.(?:exe|dll|bat|cmd|vbs|ps1|sh|elf)$',   "CRITICAL", "실행 파일"),
    (r'\.(?:php|asp|aspx|jsp|cgi)$',              "CRITICAL", "웹셸 파일"),
    (r'(?:shell|backdoor|payload|exploit)',         "CRITICAL", "악성 파일명"),
    (r'(?:mimikatz|meterpreter|empire|cobalt)',     "CRITICAL", "해킹 도구"),
    (r'(?:crack|keygen|patch|hack)',                "HIGH",     "의심 파일"),
    (r'(?:ransom|crypt|encrypt|locker)',            "CRITICAL", "랜섬웨어 의심"),
    (r'\.(?:tmp|temp).*\d{6,}',                    "MEDIUM",   "다수 임시 파일"),
]

# 캐시에서 민감 URL 패턴
SENSITIVE_CACHED_URLS = [
    (r'/admin|/wp-admin|/phpmyadmin',              "HIGH",     "관리자 페이지 캐시"),
    (r'password=|passwd=|pwd=',                    "CRITICAL", "URL에 비밀번호 포함"),  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
    (r'token=|api_key=|secret=',                   "CRITICAL", "URL에 토큰/키 포함"),  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
    (r'(?:card|credit|debit).*\d{13,16}',          "CRITICAL", "카드번호 URL"),
    (r'\d{6}-\d{7}',                               "CRITICAL", "주민번호 URL"),
    (r'(?:192\.168|10\.\d+|172\.(?:1[6-9]|2\d|3[01]))\.',  "HIGH", "내부망 URL"),
]


class Agent15CacheAnalyzer:
    """
    AI 에이전트 15 — Cache & Temp Analyzer

    OS 캐시·임시파일·브라우저 캐시 심층 분석
    """

    AGENT_ID   = "agent-15"
    AGENT_NAME = "Cache & Temp Analyzer"
    VERSION    = "7.1"

    # OS별 캐시·임시 경로
    CACHE_PATHS = {
        "windows": {
            "temp": [
                os.environ.get("TEMP",""),
                os.environ.get("TMP",""),
                os.path.join(os.environ.get("WINDIR","C:\\Windows"),"Temp"),
            ],
            "browser_cache": [
                os.path.join(os.environ.get("LOCALAPPDATA",""),
                             r"Google\Chrome\User Data\Default\Cache"),
                os.path.join(os.environ.get("LOCALAPPDATA",""),
                             r"Microsoft\Edge\User Data\Default\Cache"),
            ],
            "recent": [
                os.path.join(os.environ.get("APPDATA",""),
                             r"Microsoft\Windows\Recent"),
            ],
        },
        "linux": {
            "temp": ["/tmp", "/var/tmp"],
            "browser_cache": [
                os.path.expanduser("~/.cache/google-chrome"),
                os.path.expanduser("~/.cache/chromium"),
                os.path.expanduser("~/.cache/mozilla"),
            ],
            "app_cache": [
                os.path.expanduser("~/.cache"),
                "/var/cache/apt",
                "/var/cache/yum",
            ],
        },
        "darwin": {
            "temp": ["/tmp", "/var/tmp"],
            "browser_cache": [
                os.path.expanduser(
                    "~/Library/Caches/com.google.Chrome"),
                os.path.expanduser(
                    "~/Library/Caches/org.mozilla.firefox"),
            ],
            "app_cache": [
                os.path.expanduser("~/Library/Caches"),
            ],
        },
    }

    def run(self, findings: List[Dict] = None,
            scan_path: str = None,
            options: Dict = None) -> Dict:
        """에이전트 15 실행"""
        start   = time.time()
        options = options or {}
        result  = {
            "agent":         self.AGENT_ID,
            "agent_name":    self.AGENT_NAME,
            "agent_findings": [],
            "cache_stats":   {},
            "sqlite_scan":   [],
            "temp_scan":     [],
            "elapsed_sec":   0,
        }

        print(f"  [{self.AGENT_ID}] {self.AGENT_NAME} 시작...")

        try:
            # 1. 임시 파일 스캔
            temp_findings = self._scan_temp_dirs()
            result["temp_scan"] = temp_findings
            result["agent_findings"].extend(
                self._to_findings(temp_findings, "temp"))

            # 2. 브라우저 SQLite DB 민감 정보 스캔
            sqlite_findings = self._scan_browser_sqlite()
            result["sqlite_scan"] = sqlite_findings
            result["agent_findings"].extend(
                self._to_findings(sqlite_findings, "sqlite"))

            # 3. 캐시 통계
            result["cache_stats"] = self._collect_cache_stats()

            logger.info("[agent-15] 완료: findings=%d",
                        len(result["agent_findings"]))

        except Exception as e:
            logger.error("[agent-15] 오류: %s", e)
            result["error"] = str(e)

        result["elapsed_sec"] = round(time.time() - start, 3)
        return result

    # ── 임시 파일 스캔 ────────────────────────────────────────────────────────
    def _scan_temp_dirs(self) -> List[Dict]:
        """임시 디렉토리 악성 파일 탐지"""
        findings = []
        temp_paths = self.CACHE_PATHS.get(PLATFORM, {}).get("temp", [])

        for temp_dir in temp_paths:
            if not temp_dir or not os.path.isdir(temp_dir):
                continue
            try:
                for fname in os.listdir(temp_dir)[:500]:
                    fpath = os.path.join(temp_dir, fname)
                    try:
                        stat = os.stat(fpath)
                    except OSError:
                        continue
                    fname_lower = fname.lower()

                    for pat, sev, desc in MALICIOUS_TEMP_PATTERNS:
                        if re.search(pat, fname_lower, re.IGNORECASE):
                            findings.append({
                                "type":    "TempFileThreat",
                                "severity": sev,
                                "path":    fpath,
                                "desc":    f"{desc}: {fname}",
                                "size":    stat.st_size,
                            })
                            break
            except (PermissionError, OSError):
                pass

        return findings[:20]

    # ── 브라우저 SQLite 스캔 ──────────────────────────────────────────────────
    def _scan_browser_sqlite(self) -> List[Dict]:
        """브라우저 SQLite DB에서 민감 정보 탐지"""
        from forensic.parsers import SQLiteCacheParser
        parser  = SQLiteCacheParser()
        results = []

        # 브라우저 프로파일 경로 탐색
        browser_paths = []
        paths_conf = self.CACHE_PATHS.get(PLATFORM, {})
        for path in paths_conf.get("browser_cache", []):
            if os.path.isdir(path):
                browser_paths.append(path)

        # 프로파일 내 SQLite DB 스캔
        db_names = ["History", "Cookies", "Login Data", "Web Data",
                    "places.sqlite", "cookies.sqlite",
                    "formhistory.sqlite"]
        for bpath in browser_paths[:5]:
            for db_name in db_names:
                db_path = os.path.join(bpath, db_name)
                if not os.path.exists(db_path):
                    # Default 프로파일 확인
                    db_path = os.path.join(bpath, "Default", db_name)
                if os.path.exists(db_path):
                    r = parser.analyze_sqlite_db(db_path)
                    if r.get("total_findings", 0) > 0:
                        results.append({
                            "db_path":  db_path,
                            "findings": r["findings"],
                            "count":    r["total_findings"],
                        })
        return results

    # ── 캐시 통계 ──────────────────────────────────────────────────────────────
    def _collect_cache_stats(self) -> Dict:
        """캐시 디렉토리 통계"""
        stats = {}
        for category, paths in self.CACHE_PATHS.get(PLATFORM, {}).items():
            total_size = 0
            file_count = 0
            for path in paths:
                if not path or not os.path.isdir(path):
                    continue
                try:
                    for root, _, files in os.walk(path):
                        for f in files:
                            try:
                                fp = os.path.join(root, f)
                                total_size += os.path.getsize(fp)
                                file_count += 1
                            except OSError:
                                pass
                        if file_count > 5000:
                            break
                except (OSError, PermissionError):
                    pass
            if file_count > 0:
                stats[category] = {
                    "files": file_count,
                    "size_mb": round(total_size/1024/1024, 1),
                }
        return stats

    def _to_findings(self, items: List, source: str) -> List[Dict]:
        """결과를 표준 Finding 형식으로 변환"""
        findings = []
        for item in items[:10]:
            sev = item.get("severity", "MEDIUM")
            if source == "temp":
                findings.append({
                    "rule_id":     "FORENS-TEMP-001",
                    "severity":    sev,
                    "category":    "ForensicTempFile",
                    "message":     item.get("desc",""),
                    "filepath":    item.get("path",""),
                    "source_tool": "agent-15-cache",
                    "isms_p_control": "2.10.1",
                })
            elif source == "sqlite":
                for f in item.get("findings",[])[:3]:
                    findings.append({
                        "rule_id":     "FORENS-SQLITE-001",
                        "severity":    f.get("severity","HIGH"),
                        "category":    "ForensicSQLiteSensitive",
                        "message":     f"브라우저 DB 민감 정보: {f.get('pattern','')}",
                        "filepath":    item.get("db_path",""),
                        "source_tool": "agent-15-cache",
                        "isms_p_control": "2.9.1",
                        "law_refs":    ["개인정보보호법 제29조"],
                    })
        return findings
