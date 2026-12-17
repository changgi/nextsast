"""
forensic/collectors/browser_collector.py
NextSAST v7.1 — 브라우저 DB·로그·캐시 완전 수집기

지원 브라우저:
  Chrome / Chromium / Edge (Chromium 기반)
  Firefox / Firefox ESR
  Safari (macOS)
  Brave / Opera / Vivaldi / Whale (카카오)

수집 항목:
  - History (방문 기록)
  - Downloads (다운로드 기록)
  - Cookies (쿠키 DB)
  - Login Data (저장된 로그인 정보 — 암호화됨)
  - Web Data (자동완성, 결제정보)
  - Bookmarks
  - Extensions (확장 프로그램 목록)
  - Cache 파일 목록
  - IndexedDB / LocalStorage 경로

증분 수집 + SQLite 누적 저장
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

PLATFORM = platform.system().lower()


# ══ 브라우저 경로 정의 ════════════════════════════════════════════════════════

def _home() -> str:
    return os.path.expanduser("~")


BROWSER_PROFILES: Dict[str, Dict] = {
    # ── Chrome ────────────────────────────────────────────────────────────────
    "chrome": {
        "name": "Google Chrome",
        "windows": [
            os.path.join(_home(), r"AppData\Local\Google\Chrome\User Data"),
        ],
        "linux": [
            os.path.join(_home(), ".config/google-chrome"),
            os.path.join(_home(), ".config/chromium"),
            "/root/.config/google-chrome",
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/Google/Chrome"),
        ],
        "profiles": ["Default", "Profile 1", "Profile 2", "Profile 3"],
        "db_files": ["History", "Cookies", "Login Data", "Web Data",
                     "Shortcuts", "Visited Links", "Top Sites",
                     "Favicons", "Media History"],
        "json_files": ["Bookmarks", "Preferences"],
        "cache_dirs": ["Cache", "Code Cache", "GPUCache", "ScriptCache"],
        "risk": "HIGH",
    },
    # ── Edge ──────────────────────────────────────────────────────────────────
    "edge": {
        "name": "Microsoft Edge",
        "windows": [
            os.path.join(_home(), r"AppData\Local\Microsoft\Edge\User Data"),
        ],
        "linux": [
            os.path.join(_home(), ".config/microsoft-edge"),
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/Microsoft Edge"),
        ],
        "profiles": ["Default", "Profile 1", "Profile 2"],
        "db_files": ["History", "Cookies", "Login Data", "Web Data",
                     "Media History", "Collections"],
        "json_files": ["Bookmarks", "Preferences"],
        "cache_dirs": ["Cache", "Code Cache"],
        "risk": "HIGH",
    },
    # ── Firefox ───────────────────────────────────────────────────────────────
    "firefox": {
        "name": "Mozilla Firefox",
        "windows": [
            os.path.join(_home(), r"AppData\Roaming\Mozilla\Firefox\Profiles"),
        ],
        "linux": [
            os.path.join(_home(), ".mozilla/firefox"),
            os.path.join(_home(), "snap/firefox/common/.mozilla/firefox"),
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/Firefox/Profiles"),
        ],
        "profiles": ["*.default", "*.default-release"],
        "db_files": ["places.sqlite", "cookies.sqlite",
                     "formhistory.sqlite", "logins.json",
                     "cert9.db", "key4.db",
                     "storage.sqlite", "webappsstore.sqlite",
                     "favicons.sqlite"],
        "json_files": ["logins.json", "addons.json", "extensions.json"],
        "cache_dirs": ["cache2", "startupCache", "thumbnails"],
        "risk": "HIGH",
    },
    # ── Safari ────────────────────────────────────────────────────────────────
    "safari": {
        "name": "Apple Safari",
        "windows": [],
        "linux": [],
        "darwin": [
            os.path.join(_home(), "Library/Safari"),
        ],
        "profiles": [""],
        "db_files": ["History.db", "Bookmarks.db",
                     "WebpageIcons.db", "Downloads.plist",
                     "BrowserState.db", "CloudTabs.db"],
        "json_files": [],
        "cache_dirs": [
            os.path.join(_home(), "Library/Caches/com.apple.Safari"),
        ],
        "risk": "MEDIUM",
    },
    # ── Brave ─────────────────────────────────────────────────────────────────
    "brave": {
        "name": "Brave Browser",
        "windows": [
            os.path.join(_home(), r"AppData\Local\BraveSoftware\Brave-Browser\User Data"),
        ],
        "linux": [
            os.path.join(_home(), ".config/BraveSoftware/Brave-Browser"),
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/BraveSoftware/Brave-Browser"),
        ],
        "profiles": ["Default"],
        "db_files": ["History", "Cookies", "Login Data", "Web Data"],
        "json_files": ["Bookmarks", "Preferences"],
        "cache_dirs": ["Cache"],
        "risk": "HIGH",
    },
    # ── Whale (네이버 웨일) ────────────────────────────────────────────────────
    "whale": {
        "name": "NAVER Whale",
        "windows": [
            os.path.join(_home(), r"AppData\Local\Naver\Naver Whale\User Data"),
        ],
        "linux": [
            os.path.join(_home(), ".config/naver-whale"),
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/Naver/Whale"),
        ],
        "profiles": ["Default"],
        "db_files": ["History", "Cookies", "Login Data", "Web Data"],
        "json_files": ["Bookmarks", "Preferences"],
        "cache_dirs": ["Cache"],
        "risk": "HIGH",
    },
    # ── Opera ─────────────────────────────────────────────────────────────────
    "opera": {
        "name": "Opera",
        "windows": [
            os.path.join(_home(), r"AppData\Roaming\Opera Software\Opera Stable"),
        ],
        "linux": [
            os.path.join(_home(), ".config/opera"),
        ],
        "darwin": [
            os.path.join(_home(), "Library/Application Support/com.operasoftware.Opera"),
        ],
        "profiles": [""],
        "db_files": ["History", "Cookies", "Login Data", "Web Data"],
        "json_files": ["Bookmarks"],
        "cache_dirs": ["Cache"],
        "risk": "MEDIUM",
    },
}

# 위험 URL 패턴 (방문 기록에서 탐지)
SUSPICIOUS_URL_PATTERNS = [
    # C2 / 원격 제어
    (r"ngrok\.io|\.ngrok\.app", "CRITICAL", "ngrok 터널 접속 — C2 가능"),
    (r"pastebin\.com|paste\.ee|hastebin\.com", "HIGH", "Pastebin 접속 — 악성코드 다운로드 경로"),
    (r"\.onion", "CRITICAL", "Tor .onion 사이트 접속"),
    (r"discord\.com/api/webhooks/", "HIGH", "Discord Webhook 접속 — 데이터 유출 경로"),
    (r"t\.me/|telegram\.me/", "MEDIUM", "Telegram 접속"),

    # 해킹 도구 다운로드
    (r"exploit-db\.com|exploitdb\.com", "HIGH", "ExploitDB 접속"),
    (r"github\.com.*(?:payload|exploit|shellcode|keylogger|stealer)", "HIGH", "의심스러운 GitHub 저장소"),
    (r"raw\.githubusercontent\.com.*(?:\.sh|\.ps1|\.bat)", "HIGH", "RAW 스크립트 직접 다운로드"),

    # 개인정보 유출 사이트
    (r"have.*been.*pwned|haveibeenpwned", "MEDIUM", "HIBP 조회 — 유출 계정 확인"),
    (r"pastebin\.com.*password|leak", "HIGH", "유출 패스워드 조회 가능성"),

    # 피싱 탐지 패턴
    (r"paypa1\.com|paypall\.com|payp4l\.com", "CRITICAL", "PayPal 피싱 사이트"),
    (r"g00gle\.com|go0gle\.com|go{3,}gle\.com", "CRITICAL", "Google 피싱 사이트"),
    (r"micros0ft\.com|microsofft\.com|rnicrosoft\.com", "CRITICAL", "Microsoft 피싱 사이트 (의심)"),
    (r"\.ru|\.cn.*(?:login|account|bank|payment)", "HIGH", "의심스러운 러시아/중국 도메인 로그인"),

    # 암호화폐 관련
    (r"coinhive|cryptonight|miner\.js", "CRITICAL", "크립토재킹 스크립트"),
    (r"localbitcoins|paxful\.com", "MEDIUM", "P2P 비트코인 거래"),

    # 국내 위협
    (r"(?:kali|hack|attack|exploit|crack)\.(?:kr|co\.kr)", "HIGH", "국내 해킹 관련 도메인"),
    (r"(?:무료|공짜|크랙|해킹).*다운", "MEDIUM", "불법 다운로드 가능성"),
]

# 쿠키/로그인 데이터 민감 사이트
SENSITIVE_SITES = [
    "bank", "banking", "금융", "금고",
    "gov.kr", "go.kr", "government",
    "health", "medical", "병원", "의료",
    "tax", "세금", "국세", "hometax",
    "stock", "invest", "증권", "투자",
    "paypal", "payment", "결제", "카드",
    "gmail", "naver", "kakao", "daum",
]


class BrowserCollector:
    """
    브라우저 DB·로그·캐시 수집기

    Chrome, Edge, Firefox, Safari, Brave, Whale, Opera 지원
    증분 수집 + SQLite 누적 저장
    """

    def __init__(self, db_path: str = "./forensic_browser.db",
                 output_dir: str = "./forensic_output"):
        self.db_path    = db_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.platform   = PLATFORM
        self._init_db()

    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS browser_items (
                hash          TEXT PRIMARY KEY,
                browser       TEXT NOT NULL,
                profile       TEXT,
                data_type     TEXT NOT NULL,  -- history/cookies/login/downloads/bookmarks
                source_path   TEXT,
                platform      TEXT,
                content_brief TEXT,
                record_count  INTEGER DEFAULT 0,
                suspicious    INTEGER DEFAULT 0,  -- 의심 항목 수
                severity      TEXT DEFAULT 'INFO',
                findings      TEXT,    -- JSON
                sensitive_sites TEXT,  -- JSON: 민감 사이트 쿠키/로그인 존재 여부
                collected_at  TEXT NOT NULL,
                last_modified TEXT
            );
            CREATE TABLE IF NOT EXISTS browser_history (
                hash         TEXT PRIMARY KEY,
                browser      TEXT,
                profile      TEXT,
                url          TEXT,
                title        TEXT,
                visit_time   TEXT,
                visit_count  INTEGER DEFAULT 1,
                severity     TEXT DEFAULT 'INFO',
                threat_type  TEXT,
                threat_desc  TEXT,
                collected_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS browser_cookies (
                hash         TEXT PRIMARY KEY,
                browser      TEXT,
                profile      TEXT,
                host         TEXT,
                name         TEXT,
                is_secure    INTEGER DEFAULT 0,
                is_httponly  INTEGER DEFAULT 0,
                samesite     TEXT,
                expires      TEXT,
                is_sensitive INTEGER DEFAULT 0,  -- 민감 사이트 여부
                collected_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS browser_downloads (
                hash         TEXT PRIMARY KEY,
                browser      TEXT,
                profile      TEXT,
                url          TEXT,
                target_path  TEXT,
                file_size    INTEGER DEFAULT 0,
                danger_type  INTEGER DEFAULT 0,
                start_time   TEXT,
                severity     TEXT DEFAULT 'INFO',
                threat_desc  TEXT,
                collected_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incremental_state (
                source_path  TEXT PRIMARY KEY,
                last_size    INTEGER DEFAULT 0,
                last_mtime   REAL DEFAULT 0,
                collected_at TEXT,
                record_count INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_browser  ON browser_items(browser);
            CREATE INDEX IF NOT EXISTS idx_datatype ON browser_items(data_type);
            CREATE INDEX IF NOT EXISTS idx_severity ON browser_items(severity);
            CREATE INDEX IF NOT EXISTS idx_url      ON browser_history(url);
            CREATE INDEX IF NOT EXISTS idx_visit    ON browser_history(visit_time);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, incremental: bool = True,
                    browsers: List[str] = None) -> Dict:
        """모든 브라우저 수집"""
        target_browsers = browsers or list(BROWSER_PROFILES.keys())
        results = {}
        total_new = 0
        total_suspicious = 0

        print(f"\n[Browser Collector] 플랫폼: {self.platform.upper()}")
        print(f"[Browser Collector] 대상: {', '.join(target_browsers)}\n")

        for browser_id in target_browsers:
            profile = BROWSER_PROFILES.get(browser_id)
            if not profile:
                continue
            base_paths = profile.get(self.platform, [])
            if not base_paths:
                continue

            # 설치 경로 확인
            found_paths = [p for p in base_paths if os.path.exists(p)]
            if not found_paths:
                logger.debug("[%s] 설치 안 됨 — 건너뜀", profile["name"])
                continue

            print(f"  📦 {profile['name']} 수집 중...")
            browser_result = self._collect_browser(
                browser_id, profile, found_paths[0], incremental)
            results[browser_id] = browser_result
            total_new += browser_result.get("new", 0)
            total_suspicious += browser_result.get("suspicious", 0)

        return {
            "browsers_found": len(results),
            "total_new": total_new,
            "total_suspicious": total_suspicious,
            "results": results,
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _collect_browser(self, browser_id: str, profile: Dict,
                         base_path: str, incremental: bool) -> Dict:
        """단일 브라우저 수집"""
        browser_name = profile["name"]
        total_new = 0
        total_suspicious = 0
        details = {}

        # 프로파일 목록 탐색
        profiles_found = self._find_profiles(base_path, profile)

        for prof_name, prof_path in profiles_found:
            logger.debug("[%s] 프로파일: %s", browser_name, prof_name)

            # 1. History 수집
            if h := self._collect_chromium_history(
                    browser_id, prof_name, prof_path, profile, incremental):
                details["history"] = h
                total_new += h.get("new", 0)
                total_suspicious += h.get("suspicious", 0)

            # 2. Cookies 수집
            if c := self._collect_chromium_cookies(
                    browser_id, prof_name, prof_path, profile, incremental):
                details["cookies"] = c
                total_new += c.get("new", 0)
                total_suspicious += c.get("suspicious", 0)

            # 3. Downloads 수집
            if d := self._collect_chromium_downloads(
                    browser_id, prof_name, prof_path, profile, incremental):
                details["downloads"] = d
                total_new += d.get("new", 0)
                total_suspicious += d.get("suspicious", 0)

            # 4. Login Data (암호화 여부 확인)
            if l := self._collect_login_data(
                    browser_id, prof_name, prof_path, profile):
                details["login_data"] = l

            # 5. Extensions (확장 프로그램 목록)
            if e := self._collect_extensions(
                    browser_id, prof_name, prof_path):
                details["extensions"] = e

            # 6. Cache 목록
            if ca := self._collect_cache_list(
                    browser_id, prof_name, prof_path, profile):
                details["cache"] = ca

        return {
            "browser": browser_name,
            "profiles": len(profiles_found),
            "new": total_new,
            "suspicious": total_suspicious,
            "details": details,
        }

    def _find_profiles(self, base_path: str,
                       profile_def: Dict) -> List[Tuple[str, str]]:
        """브라우저 프로파일 디렉토리 탐색"""
        found = []
        if not os.path.isdir(base_path):
            return found

        # Chromium 계열: Default, Profile N
        for prof_name in ["Default", "Profile 1", "Profile 2", "Profile 3",
                           "Profile 4", "Profile 5"]:
            prof_path = os.path.join(base_path, prof_name)
            if os.path.isdir(prof_path):
                found.append((prof_name, prof_path))

        # Firefox 계열: *.default, *.default-release
        if not found:
            try:
                for entry in os.listdir(base_path):
                    entry_path = os.path.join(base_path, entry)
                    if (os.path.isdir(entry_path) and
                            (entry.endswith(".default") or
                             entry.endswith(".default-release") or
                             ".default" in entry)):
                        found.append((entry, entry_path))
            except PermissionError:
                pass

        # Safari 계열: base_path 자체가 프로파일
        if not found and os.path.isdir(base_path):
            found.append(("default", base_path))

        return found[:5]  # 최대 5개

    # ── Chromium History 수집 ─────────────────────────────────────────────────
    def _collect_chromium_history(self, browser_id: str, prof_name: str,
                                   prof_path: str, profile: Dict,
                                   incremental: bool) -> Optional[Dict]:
        # Chrome/Edge/Brave: 'History' 파일
        # Firefox: 'places.sqlite'
        db_files = (["History"] if browser_id != "firefox"
                    else ["places.sqlite"])

        for db_name in db_files:
            db_path = os.path.join(prof_path, db_name)
            if not os.path.exists(db_path):
                continue

            try:
                # DB 잠금 회피: 임시 복사본
                with tempfile.NamedTemporaryFile(
                        suffix=".db", delete=False) as tmp:
                    tmp_path = tmp.name
                shutil.copy2(db_path, tmp_path)

                conn = sqlite3.connect(tmp_path)
                conn.row_factory = sqlite3.Row

                if browser_id != "firefox":
                    # Chromium History
                    rows = conn.execute("""
                        SELECT url, title, visit_count, last_visit_time
                        FROM urls
                        ORDER BY last_visit_time DESC LIMIT 10000
                    """).fetchall()
                else:
                    # Firefox places.sqlite
                    rows = conn.execute("""
                        SELECT url, title, visit_count, last_visit_date
                        FROM moz_places
                        WHERE visit_count > 0
                        ORDER BY last_visit_date DESC LIMIT 10000
                    """).fetchall()
                conn.close()
                os.unlink(tmp_path)

                suspicious = 0
                new_cnt = 0
                for row in rows:
                    url = str(row[0] or "")
                    title = str(row[1] or "")
                    severity, threat_type, threat_desc = self._check_url(url)
                    if severity != "INFO":
                        suspicious += 1

                    # 증분: 이미 수집된 URL 건너뜀
                    url_hash = hashlib.sha256(
                        f"{browser_id}{prof_name}{url}".encode()
                    ).hexdigest()
                    if incremental:
                        ch = self._conn()
                        exists = ch.execute(
                            "SELECT 1 FROM browser_history WHERE hash=?",
                            (url_hash,)
                        ).fetchone()
                        ch.close()
                        if exists:
                            continue

                    # 방문 시각 변환 (Chrome: microseconds since 1601-01-01)
                    visit_time = self._chrome_time_to_iso(
                        row[3] or 0, browser_id)

                    ch = self._conn()
                    ch.execute("""
                        INSERT OR REPLACE INTO browser_history
                        (hash, browser, profile, url, title,
                         visit_time, visit_count, severity,
                         threat_type, threat_desc, collected_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        url_hash, browser_id, prof_name,
                        url[:2000], title[:500], visit_time,
                        row[2] or 1, severity, threat_type, threat_desc,
                        datetime.now(timezone.utc).isoformat(),
                    ))
                    ch.commit()
                    ch.close()
                    new_cnt += 1

                return {"records": len(rows), "new": new_cnt,
                        "suspicious": suspicious}

            except (sqlite3.Error, OSError, PermissionError) as e:
                logger.debug("[history] %s: %s", db_path, e)
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass

        return None

    def _collect_chromium_cookies(self, browser_id: str, prof_name: str,
                                   prof_path: str, profile: Dict,
                                   incremental: bool) -> Optional[Dict]:
        db_name = "Cookies" if browser_id != "firefox" else "cookies.sqlite"
        db_path = os.path.join(prof_path, db_name)
        if not os.path.exists(db_path):
            return None

        try:
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as t:
                tmp = t.name
            shutil.copy2(db_path, tmp)
            conn = sqlite3.connect(tmp)
            conn.row_factory = sqlite3.Row

            if browser_id != "firefox":
                rows = conn.execute("""
                    SELECT host_key, name, is_secure, is_httponly,
                           samesite, expires_utc
                    FROM cookies ORDER BY host_key LIMIT 50000
                """).fetchall()
            else:
                rows = conn.execute("""
                    SELECT host, name, isSecure, isHttpOnly,
                           sameSite, expiry
                    FROM moz_cookies ORDER BY host LIMIT 50000
                """).fetchall()
            conn.close()
            os.unlink(tmp)

            sensitive_count = 0
            new_cnt = 0
            for row in rows:
                host = str(row[0] or "").lower()
                is_sensitive = int(any(s in host for s in SENSITIVE_SITES))
                if is_sensitive:
                    sensitive_count += 1

                c_hash = hashlib.sha256(
                    f"{browser_id}{prof_name}{row[0]}{row[1]}".encode()
                ).hexdigest()

                if incremental:
                    ch = self._conn()
                    exists = ch.execute(
                        "SELECT 1 FROM browser_cookies WHERE hash=?",
                        (c_hash,)
                    ).fetchone()
                    ch.close()
                    if exists:
                        continue

                # expires 변환
                try:
                    exp = self._chrome_time_to_iso(int(row[5] or 0), browser_id)
                except Exception:
                    exp = ""

                ch = self._conn()
                ch.execute("""
                    INSERT OR REPLACE INTO browser_cookies
                    (hash, browser, profile, host, name,
                     is_secure, is_httponly, samesite, expires,
                     is_sensitive, collected_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    c_hash, browser_id, prof_name,
                    str(row[0])[:200], str(row[1])[:200],
                    int(row[2] or 0), int(row[3] or 0),
                    str(row[4] or ""), exp,
                    is_sensitive,
                    datetime.now(timezone.utc).isoformat(),
                ))
                ch.commit()
                ch.close()
                new_cnt += 1

            return {
                "records": len(rows),
                "new": new_cnt,
                "sensitive_sites": sensitive_count,
                "suspicious": sensitive_count,
            }
        except (sqlite3.Error, OSError, PermissionError) as e:
            logger.debug("[cookies] %s: %s", db_path, e)
            try:
                os.unlink(tmp)
            except Exception:
                pass
        return None

    def _collect_chromium_downloads(self, browser_id: str, prof_name: str,
                                    prof_path: str, profile: Dict,
                                    incremental: bool) -> Optional[Dict]:
        """다운로드 기록 수집"""
        db_name = "History" if browser_id != "firefox" else "places.sqlite"
        db_path = os.path.join(prof_path, db_name)
        if not os.path.exists(db_path):
            return None

        try:
            with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as t:
                tmp = t.name
            shutil.copy2(db_path, tmp)
            conn = sqlite3.connect(tmp)
            conn.row_factory = sqlite3.Row

            if browser_id != "firefox":
                rows = conn.execute("""
                    SELECT tab_url, target_path, total_bytes,
                           danger_type, start_time, state
                    FROM downloads
                    ORDER BY start_time DESC LIMIT 10000
                """).fetchall()
            else:
                rows = conn.execute("""
                    SELECT p.url, a.content, 0, 0, a.dateAdded, 0
                    FROM moz_annos a
                    JOIN moz_places p ON a.place_id = p.id
                    WHERE a.anno_attribute_id IN (
                        SELECT id FROM moz_anno_attributes
                        WHERE name LIKE '%download%'
                    )
                    LIMIT 1000
                """).fetchall()
            conn.close()
            os.unlink(tmp)

            suspicious = 0
            new_cnt = 0
            for row in rows:
                url = str(row[0] or "")
                target = str(row[1] or "")
                danger = int(row[3] or 0)

                sev, ttype, tdesc = self._check_url(url)
                # danger_type: 0=OK, 1=file, 2=URL, 3=content, 4=safe, 5=uncommon...
                if danger in (1, 2, 3, 5, 6, 7) or sev != "INFO":
                    suspicious += 1
                    if sev == "INFO":
                        sev = "MEDIUM"
                    tdesc = tdesc or f"danger_type={danger}"

                d_hash = hashlib.sha256(
                    f"{browser_id}{prof_name}{url}{target}".encode()
                ).hexdigest()

                if incremental:
                    ch = self._conn()
                    exists = ch.execute(
                        "SELECT 1 FROM browser_downloads WHERE hash=?",
                        (d_hash,)
                    ).fetchone()
                    ch.close()
                    if exists:
                        continue

                start_time = self._chrome_time_to_iso(
                    int(row[4] or 0), browser_id)

                ch = self._conn()
                ch.execute("""
                    INSERT OR REPLACE INTO browser_downloads
                    (hash, browser, profile, url, target_path,
                     file_size, danger_type, start_time,
                     severity, threat_desc, collected_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    d_hash, browser_id, prof_name,
                    url[:2000], target[:500],
                    int(row[2] or 0), danger, start_time,
                    sev, tdesc or "",
                    datetime.now(timezone.utc).isoformat(),
                ))
                ch.commit()
                ch.close()
                new_cnt += 1

            return {"records": len(rows), "new": new_cnt, "suspicious": suspicious}

        except (sqlite3.Error, OSError, PermissionError) as e:
            logger.debug("[downloads] %s: %s", db_path, e)
            try:
                os.unlink(tmp)
            except Exception:
                pass
        return None

    def _collect_login_data(self, browser_id: str, prof_name: str,
                             prof_path: str, profile: Dict) -> Optional[Dict]:
        """로그인 데이터 존재 여부 및 개수 수집 (암호 자체는 수집 안 함)"""
        db_name = ("Login Data" if browser_id != "firefox" else "logins.json")
        db_path = os.path.join(prof_path, db_name)
        if not os.path.exists(db_path):
            return None

        try:
            if db_name == "logins.json":
                with open(db_path, encoding="utf-8", errors="replace") as f:
                    data = json.load(f)
                count = len(data.get("logins", []))
                sites = [l.get("hostname","") for l in data.get("logins", [])[:20]]
            else:
                with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as t:
                    tmp = t.name
                shutil.copy2(db_path, tmp)
                conn = sqlite3.connect(tmp)
                rows = conn.execute(
                    "SELECT origin_url FROM logins"
                ).fetchall()
                conn.close()
                os.unlink(tmp)
                count = len(rows)
                sites = [r[0][:100] for r in rows[:20]]

            sensitive = sum(1 for s in sites
                            if any(kw in s.lower() for kw in SENSITIVE_SITES))
            sev = "CRITICAL" if sensitive > 0 else "MEDIUM" if count > 0 else "INFO"

            lhash = hashlib.sha256(
                f"{browser_id}{prof_name}login_data".encode()
            ).hexdigest()
            ch = self._conn()
            ch.execute("""
                INSERT OR REPLACE INTO browser_items
                (hash, browser, profile, data_type, source_path, platform,
                 content_brief, record_count, suspicious, severity,
                 findings, sensitive_sites, collected_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                lhash, browser_id, prof_name, "login_data", db_path, PLATFORM,
                f"저장된 로그인: {count}개 (민감 사이트: {sensitive}개)",
                count, sensitive, sev,
                json.dumps([]), json.dumps(sites[:10]),
                datetime.now(timezone.utc).isoformat(),
            ))
            ch.commit()
            ch.close()
            return {"count": count, "sensitive": sensitive, "severity": sev}
        except Exception as e:
            logger.debug("[login_data] %s: %s", db_path, e)
        return None

    def _collect_extensions(self, browser_id: str, prof_name: str,
                             prof_path: str) -> Optional[Dict]:
        """확장 프로그램 목록 수집"""
        ext_dir = os.path.join(prof_path, "Extensions")
        if not os.path.isdir(ext_dir):
            return None

        extensions = []
        SUSPICIOUS_PERMS = [
            "nativeMessaging", "debugger", "management",
            "proxy", "webRequest", "webRequestBlocking",
        ]
        suspicious = 0

        try:
            for ext_id in os.listdir(ext_dir)[:100]:
                ext_path = os.path.join(ext_dir, ext_id)
                if not os.path.isdir(ext_path):
                    continue
                # manifest.json 읽기
                for ver_dir in sorted(os.listdir(ext_path))[:3]:
                    manifest_path = os.path.join(ext_path, ver_dir, "manifest.json")
                    if os.path.exists(manifest_path):
                        try:
                            with open(manifest_path, encoding="utf-8",
                                      errors="replace") as f:
                                manifest = json.load(f)
                            perms = manifest.get("permissions", []) or []
                            bg = manifest.get("background", {})
                            suspicious_perms = [p for p in perms
                                                if p in SUSPICIOUS_PERMS]
                            is_sus = len(suspicious_perms) > 0
                            if is_sus:
                                suspicious += 1
                            extensions.append({
                                "id": ext_id,
                                "name": manifest.get("name","")[:100],
                                "version": manifest.get("version",""),
                                "permissions": perms[:10],
                                "suspicious_perms": suspicious_perms,
                                "has_background": bool(bg),
                            })
                        except Exception:
                            pass
                        break

            ehash = hashlib.sha256(
                f"{browser_id}{prof_name}extensions".encode()
            ).hexdigest()
            ch = self._conn()
            ch.execute("""
                INSERT OR REPLACE INTO browser_items
                (hash, browser, profile, data_type, source_path, platform,
                 content_brief, record_count, suspicious, severity,
                 findings, collected_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                ehash, browser_id, prof_name, "extensions", ext_dir, PLATFORM,
                f"확장 프로그램: {len(extensions)}개 (의심: {suspicious}개)",
                len(extensions), suspicious,
                "HIGH" if suspicious > 0 else "INFO",
                json.dumps(extensions[:20], ensure_ascii=False),
                datetime.now(timezone.utc).isoformat(),
            ))
            ch.commit()
            ch.close()
            return {"count": len(extensions), "suspicious": suspicious}
        except (OSError, PermissionError):
            return None

    def _collect_cache_list(self, browser_id: str, prof_name: str,
                             prof_path: str, profile: Dict) -> Optional[Dict]:
        """캐시 파일 목록 및 크기 수집"""
        total_size = 0
        cache_files = 0
        for cache_dir in profile.get("cache_dirs", []):
            cache_path = os.path.join(prof_path, cache_dir)
            if not os.path.isdir(cache_path):
                continue
            try:
                for root, _, files in os.walk(cache_path):
                    for f in files:
                        try:
                            fp = os.path.join(root, f)
                            total_size += os.path.getsize(fp)
                            cache_files += 1
                        except OSError:
                            pass
            except (OSError, PermissionError):
                pass

        if cache_files == 0:
            return None

        return {
            "files": cache_files,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
        }

    # ── URL 위험도 분석 ───────────────────────────────────────────────────────
    def _check_url(self, url: str) -> Tuple[str, str, str]:
        """URL 위험도 분석 → (severity, threat_type, description)"""
        import re
        for pattern, sev, desc in SUSPICIOUS_URL_PATTERNS:
            try:
                if re.search(pattern, url, re.IGNORECASE):
                    return sev, pattern[:40], desc
            except re.error:
                pass
        return "INFO", "", ""

    def _chrome_time_to_iso(self, chrome_time: int, browser_id: str) -> str:
        """Chrome 시간(마이크로초, 1601-01-01 기준) → ISO 8601"""
        try:
            if chrome_time <= 0:
                return ""
            if browser_id == "firefox":
                # Firefox: microseconds since Unix epoch
                dt = datetime.fromtimestamp(
                    chrome_time / 1_000_000, tz=timezone.utc)
            else:
                # Chrome: microseconds since 1601-01-01 00:00:00 UTC
                CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
                dt = CHROME_EPOCH + timedelta(microseconds=chrome_time)
            return dt.isoformat()
        except (ValueError, OverflowError, OSError):
            return ""

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_suspicious_history(self, min_severity: str = "MEDIUM",
                                hours: int = 720) -> List[Dict]:
        """의심 방문 기록 조회"""
        sev_map = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        min_val = sev_map.get(min_severity, 2)
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM browser_history
            WHERE severity != 'INFO'
            AND collected_at > datetime('now', ?)
            ORDER BY visit_time DESC LIMIT 500
        """, (f"-{hours} hours",)).fetchall()
        conn.close()
        return [dict(r) for r in rows
                if sev_map.get(r["severity"],4) <= min_val]

    def get_sensitive_cookies(self) -> List[Dict]:
        """민감 사이트 쿠키 조회"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM browser_cookies
            WHERE is_sensitive=1
            ORDER BY collected_at DESC LIMIT 200
        """).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_suspicious_downloads(self) -> List[Dict]:
        """의심 다운로드 조회"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM browser_downloads
            WHERE severity != 'INFO'
            ORDER BY start_time DESC LIMIT 200
        """).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        hist_total  = conn.execute("SELECT COUNT(*) FROM browser_history").fetchone()[0]
        hist_sus    = conn.execute(
            "SELECT COUNT(*) FROM browser_history WHERE severity != 'INFO'"
        ).fetchone()[0]
        cookie_total = conn.execute("SELECT COUNT(*) FROM browser_cookies").fetchone()[0]
        cookie_sens  = conn.execute(
            "SELECT COUNT(*) FROM browser_cookies WHERE is_sensitive=1"
        ).fetchone()[0]
        dl_total = conn.execute("SELECT COUNT(*) FROM browser_downloads").fetchone()[0]
        dl_sus   = conn.execute(
            "SELECT COUNT(*) FROM browser_downloads WHERE severity != 'INFO'"
        ).fetchone()[0]
        by_browser = {r[0]: r[1] for r in conn.execute(
            "SELECT browser, COUNT(*) FROM browser_history GROUP BY browser")}
        conn.close()
        return {
            "history_total":    hist_total,
            "history_suspicious": hist_sus,
            "cookies_total":    cookie_total,
            "cookies_sensitive": cookie_sens,
            "downloads_total":  dl_total,
            "downloads_suspicious": dl_sus,
            "by_browser":       by_browser,
        }
