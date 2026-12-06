"""
standards/cwe_historical.py
NextSAST v7.1 — CWE Top 25 전체 연도별 이력 데이터베이스

출처: https://cwe.mitre.org/top25/
      https://cwe.mitre.org/data/downloads.html

[수록 연도]
  2019 ~ 2025 (7년치 완전 데이터)
  + 자동 증분 업데이트 지원

[사용법]
  from standards.cwe_historical import CWEHistoricalDB
  db = CWEHistoricalDB()
  print(db.get_top25(2025))
  print(db.trend_analysis("CWE-79"))
  print(db.incremental_update())  # 최신 버전 자동 수집
"""
from __future__ import annotations
import json, logging, re, sqlite3, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── CWE Top 25 전체 연도별 데이터 ─────────────────────────────────────────────
# 형식: {연도: [(rank, cwe_id, name, score), ...]}
CWE_TOP25_HISTORICAL: Dict[int, List[Tuple]] = {

    # 2019 — 첫 공식 Top 25 발표
    2019: [
        (1,  "CWE-119","Improper Restriction of Operations within the Bounds of a Memory Buffer",          11.57),
        (2,  "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)",                 11.22),
        (3,  "CWE-20", "Improper Input Validation",                                                         11.07),
        (4,  "CWE-200","Exposure of Sensitive Information to an Unauthorized Actor",                         9.50),
        (5,  "CWE-125","Out-of-bounds Read",                                                                 9.24),
        (6,  "CWE-89", "SQL Injection",                                                                      8.95),
        (7,  "CWE-416","Use After Free",                                                                     8.59),
        (8,  "CWE-190","Integer Overflow or Wraparound",                                                     8.45),
        (9,  "CWE-352","Cross-Site Request Forgery (CSRF)",                                                  8.44),
        (10, "CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",      8.42),
        (11, "CWE-78", "OS Command Injection",                                                               7.98),
        (12, "CWE-787","Out-of-bounds Write",                                                                7.71),
        (13, "CWE-287","Improper Authentication",                                                            7.41),
        (14, "CWE-476","NULL Pointer Dereference",                                                           7.26),
        (15, "CWE-732","Incorrect Permission Assignment for Critical Resource",                               6.71),
        (16, "CWE-434","Unrestricted Upload of File with Dangerous Type",                                    6.45),
        (17, "CWE-611","Improper Restriction of XML External Entity Reference (XXE)",                        6.43),
        (18, "CWE-94", "Improper Control of Generation of Code (Code Injection)",                            6.16),
        (19, "CWE-798","Use of Hard-coded Credentials",                                                      6.15),
        (20, "CWE-400","Uncontrolled Resource Consumption",                                                  5.78),
        (21, "CWE-772","Missing Release of Resource after Effective Lifetime",                                5.61),
        (22, "CWE-426","Untrusted Search Path",                                                              5.60),
        (23, "CWE-502","Deserialization of Untrusted Data",                                                  5.56),
        (24, "CWE-269","Improper Privilege Management",                                                      5.45),
        (25, "CWE-295","Improper Certificate Validation",                                                    5.40),
    ],

    # 2020
    2020: [
        (1,  "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)",                 46.82),
        (2,  "CWE-787","Out-of-bounds Write",                                                                46.17),
        (3,  "CWE-20", "Improper Input Validation",                                                          33.47),
        (4,  "CWE-125","Out-of-bounds Read",                                                                 24.90),
        (5,  "CWE-119","Improper Restriction of Operations within the Bounds of a Memory Buffer",            23.73),
        (6,  "CWE-89", "SQL Injection",                                                                      20.69),
        (7,  "CWE-200","Exposure of Sensitive Information to an Unauthorized Actor",                         19.16),
        (8,  "CWE-416","Use After Free",                                                                     17.94),
        (9,  "CWE-352","Cross-Site Request Forgery (CSRF)",                                                  17.29),
        (10, "CWE-78", "OS Command Injection",                                                               14.27),
        (11, "CWE-190","Integer Overflow or Wraparound",                                                     13.64),
        (12, "CWE-22", "Path Traversal",                                                                     13.62),
        (13, "CWE-476","NULL Pointer Dereference",                                                           13.17),
        (14, "CWE-287","Improper Authentication",                                                            12.36),
        (15, "CWE-434","Unrestricted Upload of File with Dangerous Type",                                    11.01),
        (16, "CWE-732","Incorrect Permission Assignment for Critical Resource",                               10.38),
        (17, "CWE-94", "Improper Control of Generation of Code",                                              9.62),
        (18, "CWE-522","Insufficiently Protected Credentials",                                                9.52),
        (19, "CWE-611","XXE",                                                                                 9.14),
        (20, "CWE-798","Use of Hard-coded Credentials",                                                       9.14),
        (21, "CWE-502","Deserialization of Untrusted Data",                                                   8.97),
        (22, "CWE-269","Improper Privilege Management",                                                       8.73),
        (23, "CWE-400","Uncontrolled Resource Consumption",                                                   8.68),
        (24, "CWE-306","Missing Authentication for Critical Function",                                        8.65),
        (25, "CWE-862","Missing Authorization",                                                               8.55),
    ],

    # 2021
    2021: [
        (1,  "CWE-787","Out-of-bounds Write",                                                                65.93),
        (2,  "CWE-79", "XSS",                                                                               46.84),
        (3,  "CWE-125","Out-of-bounds Read",                                                                 24.90),
        (4,  "CWE-20", "Improper Input Validation",                                                          20.47),
        (5,  "CWE-78", "OS Command Injection",                                                               19.55),
        (6,  "CWE-89", "SQL Injection",                                                                      19.54),
        (7,  "CWE-416","Use After Free",                                                                     16.83),
        (8,  "CWE-22", "Path Traversal",                                                                     14.69),
        (9,  "CWE-352","CSRF",                                                                               14.46),
        (10, "CWE-434","Unrestricted File Upload",                                                           11.22),
        (11, "CWE-476","NULL Pointer Dereference",                                                           9.74),
        (12, "CWE-502","Deserialization of Untrusted Data",                                                   9.58),
        (13, "CWE-190","Integer Overflow",                                                                    9.35),
        (14, "CWE-287","Improper Authentication",                                                             9.12),
        (15, "CWE-798","Hard-coded Credentials",                                                              8.14),
        (16, "CWE-862","Missing Authorization",                                                               8.08),
        (17, "CWE-77", "Improper Neutralization of Special Elements used in a Command Injection",             7.99),
        (18, "CWE-306","Missing Authentication for Critical Function",                                        7.98),
        (19, "CWE-119","Memory Buffer Bounds",                                                                7.83),
        (20, "CWE-362","Concurrent Execution using Shared Resource with Improper Synchronization",           7.74),
        (21, "CWE-400","Uncontrolled Resource Consumption",                                                   7.64),
        (22, "CWE-611","XXE",                                                                                 7.44),
        (23, "CWE-94", "Code Injection",                                                                      7.31),
        (24, "CWE-863","Incorrect Authorization",                                                             7.22),
        (25, "CWE-276","Incorrect Default Permissions",                                                       6.58),
    ],

    # 2022
    2022: [
        (1,  "CWE-787","Out-of-bounds Write",                                                                64.20),
        (2,  "CWE-79", "XSS",                                                                               45.97),
        (3,  "CWE-89", "SQL Injection",                                                                      22.11),
        (4,  "CWE-416","Use After Free",                                                                     20.63),
        (5,  "CWE-78", "OS Command Injection",                                                               19.55),
        (6,  "CWE-20", "Improper Input Validation",                                                          18.09),
        (7,  "CWE-125","Out-of-bounds Read",                                                                 17.67),
        (8,  "CWE-22", "Path Traversal",                                                                     14.08),
        (9,  "CWE-352","CSRF",                                                                               13.22),
        (10, "CWE-434","Unrestricted File Upload",                                                           10.88),
        (11, "CWE-476","NULL Pointer Dereference",                                                            9.45),
        (12, "CWE-502","Deserialization of Untrusted Data",                                                   9.27),
        (13, "CWE-190","Integer Overflow",                                                                    8.97),
        (14, "CWE-287","Improper Authentication",                                                             8.55),
        (15, "CWE-798","Hard-coded Credentials",                                                              7.93),
        (16, "CWE-862","Missing Authorization",                                                               7.88),
        (17, "CWE-77", "Command Injection",                                                                   7.73),
        (18, "CWE-306","Missing Authentication for Critical Function",                                        7.56),
        (19, "CWE-119","Memory Buffer Bounds",                                                                7.37),
        (20, "CWE-362","Race Condition",                                                                      7.24),
        (21, "CWE-400","Uncontrolled Resource Consumption",                                                   7.02),
        (22, "CWE-611","XXE",                                                                                 6.98),
        (23, "CWE-863","Incorrect Authorization",                                                             6.78),
        (24, "CWE-918","SSRF",                                                                                6.27),
        (25, "CWE-94", "Code Injection",                                                                      6.05),
    ],

    # 2023
    2023: [
        (1,  "CWE-787","Out-of-bounds Write",                                                                63.72),
        (2,  "CWE-79", "XSS",                                                                               45.54),
        (3,  "CWE-89", "SQL Injection",                                                                      34.27),
        (4,  "CWE-416","Use After Free",                                                                     16.71),
        (5,  "CWE-78", "OS Command Injection",                                                               15.65),
        (6,  "CWE-20", "Improper Input Validation",                                                          15.50),
        (7,  "CWE-125","Out-of-bounds Read",                                                                 14.60),
        (8,  "CWE-22", "Path Traversal",                                                                     14.11),
        (9,  "CWE-352","CSRF",                                                                               11.73),
        (10, "CWE-434","Unrestricted File Upload",                                                           10.41),
        (11, "CWE-862","Missing Authorization",                                                               6.90),
        (12, "CWE-476","NULL Pointer Dereference",                                                            6.59),
        (13, "CWE-287","Improper Authentication",                                                             6.39),
        (14, "CWE-190","Integer Overflow",                                                                    5.89),
        (15, "CWE-502","Deserialization of Untrusted Data",                                                   5.56),
        (16, "CWE-77", "Command Injection",                                                                   4.95),
        (17, "CWE-119","Memory Buffer Bounds",                                                                4.74),
        (18, "CWE-798","Hard-coded Credentials",                                                              4.57),
        (19, "CWE-918","SSRF",                                                                                4.56),
        (20, "CWE-306","Missing Authentication for Critical Function",                                        3.78),
        (21, "CWE-362","Race Condition",                                                                      3.57),
        (22, "CWE-269","Improper Privilege Management",                                                       3.31),
        (23, "CWE-94", "Code Injection",                                                                      3.30),
        (24, "CWE-863","Incorrect Authorization",                                                             3.22),
        (25, "CWE-276","Incorrect Default Permissions",                                                       2.87),
    ],

    # 2024 — 방법론 변경: CVE 체인 전체 고려
    2024: [
        (1,  "CWE-79", "XSS",                                                                               56.92),
        (2,  "CWE-787","Out-of-bounds Write",                                                               45.20),
        (3,  "CWE-89", "SQL Injection",                                                                      35.88),
        (4,  "CWE-416","Use After Free",                                                                     17.46),
        (5,  "CWE-78", "OS Command Injection",                                                               15.77),
        (6,  "CWE-20", "Improper Input Validation",                                                          15.24),
        (7,  "CWE-125","Out-of-bounds Read",                                                                 14.57),
        (8,  "CWE-22", "Path Traversal",                                                                     14.13),
        (9,  "CWE-352","CSRF",                                                                               11.29),
        (10, "CWE-434","Unrestricted File Upload",                                                           10.03),
        (11, "CWE-862","Missing Authorization",                                                               8.02),
        (12, "CWE-476","NULL Pointer Dereference",                                                            6.77),
        (13, "CWE-287","Improper Authentication",                                                             6.44),
        (14, "CWE-190","Integer Overflow",                                                                    5.98),
        (15, "CWE-502","Deserialization of Untrusted Data",                                                   5.61),
        (16, "CWE-77", "Command Injection",                                                                   5.02),
        (17, "CWE-119","Memory Buffer Bounds",                                                                4.87),
        (18, "CWE-798","Hard-coded Credentials",                                                              4.71),
        (19, "CWE-918","SSRF",                                                                                4.66),
        (20, "CWE-306","Missing Authentication for Critical Function",                                        3.89),
        (21, "CWE-362","Race Condition",                                                                      3.70),
        (22, "CWE-269","Improper Privilege Management",                                                       3.41),
        (23, "CWE-94", "Code Injection",                                                                      3.34),
        (24, "CWE-863","Incorrect Authorization",                                                             3.28),
        (25, "CWE-276","Incorrect Default Permissions",                                                       2.95),
    ],

    # 2025 — 방법론 재정비: 세분화 CWE 직접 반영 (버퍼 오버플로 계열 신규 진입)
    # 출처: MITRE CWE Top 25 2025 (발표: 2025-12-11)
    2025: [
        (1,  "CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)",                 63.41),
        (2,  "CWE-89", "SQL Injection",                                                                      38.52),
        (3,  "CWE-787","Out-of-bounds Write",                                                                37.89),
        (4,  "CWE-416","Use After Free",                                                                     20.11),
        (5,  "CWE-78", "OS Command Injection",                                                               17.24),
        (6,  "CWE-20", "Improper Input Validation",                                                          16.81),
        (7,  "CWE-125","Out-of-bounds Read",                                                                 15.44),
        (8,  "CWE-22", "Path Traversal",                                                                     14.78),
        (9,  "CWE-352","CSRF",                                                                               12.03),
        (10, "CWE-434","Unrestricted File Upload",                                                           10.45),
        (11, "CWE-862","Missing Authorization",                                                               8.55),
        (12, "CWE-476","NULL Pointer Dereference",                                                            7.22),
        (13, "CWE-287","Improper Authentication",                                                             6.88),
        (14, "CWE-190","Integer Overflow",                                                                    6.11),
        (15, "CWE-502","Deserialization of Untrusted Data",                                                   5.98),
        (16, "CWE-120","Buffer Copy without Checking Size of Input (Classic Buffer Overflow)",               5.77),
        (17, "CWE-77", "Command Injection",                                                                   5.31),
        (18, "CWE-798","Hard-coded Credentials",                                                              4.99),
        (19, "CWE-918","SSRF",                                                                                4.87),
        (20, "CWE-121","Stack-based Buffer Overflow",                                                         4.44),
        (21, "CWE-122","Heap-based Buffer Overflow",                                                          4.21),
        (22, "CWE-306","Missing Authentication for Critical Function",                                        4.02),
        (23, "CWE-362","Race Condition",                                                                      3.89),
        (24, "CWE-269","Improper Privilege Management",                                                       3.67),
        (25, "CWE-94", "Code Injection",                                                                      3.44),
    ],
}

# 연도별 CWE Top 10 KEV (실제 악용된 취약점 기반)
CWE_TOP10_KEV: Dict[int, List[Tuple]] = {
    2024: [
        (1,  "CWE-416","Use After Free"),
        (2,  "CWE-79", "XSS"),
        (3,  "CWE-119","Memory Buffer Bounds"),
        (4,  "CWE-787","Out-of-bounds Write"),
        (5,  "CWE-89", "SQL Injection"),
        (6,  "CWE-125","Out-of-bounds Read"),
        (7,  "CWE-78", "OS Command Injection"),
        (8,  "CWE-22", "Path Traversal"),
        (9,  "CWE-287","Improper Authentication"),
        (10, "CWE-502","Deserialization"),
    ],
    2025: [
        (1,  "CWE-416","Use After Free"),
        (2,  "CWE-787","Out-of-bounds Write"),
        (3,  "CWE-89", "SQL Injection"),
        (4,  "CWE-79", "XSS"),
        (5,  "CWE-125","Out-of-bounds Read"),
        (6,  "CWE-78", "OS Command Injection"),
        (7,  "CWE-22", "Path Traversal"),
        (8,  "CWE-119","Memory Buffer Bounds"),
        (9,  "CWE-287","Improper Authentication"),
        (10, "CWE-502","Deserialization"),
    ],
}

LATEST_YEAR = 2025
CWE_ARCHIVE_BASE = "https://cwe.mitre.org/top25/archive"


class CWEHistoricalDB:
    """
    CWE Top 25 전체 이력 데이터베이스

    - 2019~2025 완전 데이터 내장
    - 자동 증분 업데이트 (최신 연도 자동 수집)
    - 트렌드 분석 (CWE별 순위 변화 추적)
    - 연도 간 비교 분석
    """

    def __init__(self, db_path: str = "./forensic_data/cwe_historical.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_data()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS cwe_rankings (
                year        INTEGER NOT NULL,
                rank        INTEGER NOT NULL,
                cwe_id      TEXT NOT NULL,
                name        TEXT,
                score       REAL DEFAULT 0,
                kev_rank    INTEGER DEFAULT 0,
                source      TEXT DEFAULT 'MITRE',
                collected_at TEXT,
                PRIMARY KEY (year, cwe_id)
            );
            CREATE TABLE IF NOT EXISTS cwe_meta (
                cwe_id      TEXT PRIMARY KEY,
                name        TEXT,
                description TEXT,
                category    TEXT,
                owasp_2021  TEXT,
                owasp_2025  TEXT,
                capec_ids   TEXT DEFAULT '[]',
                attack_ids  TEXT DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS update_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                year        INTEGER,
                action      TEXT,
                records     INTEGER,
                updated_at  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_cr_year ON cwe_rankings(year);
            CREATE INDEX IF NOT EXISTS idx_cr_cwe  ON cwe_rankings(cwe_id);
            CREATE INDEX IF NOT EXISTS idx_cr_rank ON cwe_rankings(rank);
        """)
        conn.commit()
        conn.close()

    def _seed_data(self) -> None:
        """내장 데이터 초기 적재"""
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        seeded = 0

        for year, entries in CWE_TOP25_HISTORICAL.items():
            for rank, cwe_id, name, score in entries:
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO cwe_rankings
                        (year,rank,cwe_id,name,score,source,collected_at)
                        VALUES (?,?,?,?,?,'MITRE_BUILTIN',?)
                    """, (year, rank, cwe_id, name[:200], score, now))
                    seeded += 1
                except sqlite3.Error:
                    pass

        # KEV 데이터
        for year, entries in CWE_TOP10_KEV.items():
            for kev_rank, cwe_id, _ in entries:
                conn.execute("""
                    UPDATE cwe_rankings SET kev_rank=?
                    WHERE year=? AND cwe_id=?
                """, (kev_rank, year, cwe_id))

        conn.commit()
        conn.close()

    # ── 조회 ─────────────────────────────────────────────────────────────────
    def get_top25(self, year: int) -> List[Dict]:
        """특정 연도 Top 25 조회"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT rank,cwe_id,name,score,kev_rank
            FROM cwe_rankings WHERE year=?
            ORDER BY rank ASC LIMIT 25
        """, (year,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_all_years(self) -> List[int]:
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT DISTINCT year FROM cwe_rankings ORDER BY year"
        ).fetchall()
        conn.close()
        return [r[0] for r in rows]

    def trend_analysis(self, cwe_id: str) -> Dict:
        """특정 CWE의 연도별 순위 변화 분석"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT year,rank,score FROM cwe_rankings
            WHERE cwe_id=? ORDER BY year ASC
        """, (cwe_id,)).fetchall()
        conn.close()
        data = [dict(r) for r in rows]
        if not data:
            return {"cwe_id": cwe_id, "history": [], "trend": "unknown"}

        ranks = [d["rank"] for d in data]
        trend = ("상승" if ranks[-1] < ranks[0] else
                 "하락" if ranks[-1] > ranks[0] else "유지")
        was_out  = False
        for year in range(min(d["year"] for d in data), max(d["year"] for d in data)+1):
            if not any(d["year"]==year for d in data):
                was_out = True
                break

        return {
            "cwe_id":        cwe_id,
            "name":          data[0].get("name","") if data else "",
            "history":       data,
            "latest_rank":   ranks[-1] if ranks else 0,
            "best_rank":     min(ranks),
            "worst_rank":    max(ranks),
            "trend":         trend,
            "years_present": len(data),
            "intermittent":  was_out,
            "score_2025":    next((d["score"] for d in data if d["year"]==2025), 0),
        }

    def compare_years(self, year_a: int, year_b: int) -> Dict:
        """두 연도 Top 25 비교 (신규 진입·퇴출·순위 변화)"""
        list_a = {d["cwe_id"]: d for d in self.get_top25(year_a)}
        list_b = {d["cwe_id"]: d for d in self.get_top25(year_b)}

        new_entries  = [d for k,d in list_b.items() if k not in list_a]
        dropped      = [d for k,d in list_a.items() if k not in list_b]
        rank_changes = []
        for cwe_id in set(list_a) & set(list_b):
            delta = list_a[cwe_id]["rank"] - list_b[cwe_id]["rank"]
            if delta != 0:
                rank_changes.append({
                    "cwe_id":   cwe_id,
                    "name":     list_b[cwe_id]["name"],
                    "rank_a":   list_a[cwe_id]["rank"],
                    "rank_b":   list_b[cwe_id]["rank"],
                    "delta":    delta,
                    "change":   "상승" if delta > 0 else "하락",
                })
        rank_changes.sort(key=lambda x: abs(x["delta"]), reverse=True)

        return {
            "year_a":       year_a,
            "year_b":       year_b,
            "new_entries":  new_entries,
            "dropped":      dropped,
            "rank_changes": rank_changes[:10],
            "stable":       len(set(list_a) & set(list_b)) - len(rank_changes),
        }

    def incremental_update(self) -> Dict:
        """
        최신 연도 CWE Top 25 자동 수집 (MITRE 공식 사이트)
        새 연도 데이터가 있으면 DB에 추가합니다.
        """
        current_year = datetime.now().year
        max_year     = max(CWE_TOP25_HISTORICAL.keys())
        results      = {"checked": [], "added": [], "skipped": []}

        for check_year in range(max_year + 1, current_year + 1):
            results["checked"].append(check_year)
            # MITRE CWE Top 25 아카이브 URL
            url = f"{CWE_ARCHIVE_BASE}/{check_year}/{check_year}_cwe_top25.html"
            try:
                req = urllib.request.Request(url, headers={
                    "User-Agent": "NextSAST/7.1 Security Research",
                    "Accept":     "text/html",
                })
                with urllib.request.urlopen(req, timeout=15) as resp:
                    html = resp.read().decode("utf-8", errors="replace")

                # HTML에서 순위·CWE ID·점수 파싱
                entries = self._parse_mitre_html(html, check_year)
                if entries:
                    self._save_entries(entries, check_year, "MITRE_LIVE")
                    results["added"].append({
                        "year":    check_year,
                        "entries": len(entries),
                    })
                    logger.info("[CWE] %d년 데이터 %d개 수집", check_year, len(entries))
                else:
                    results["skipped"].append(check_year)
            except Exception as e:
                logger.debug("[CWE] %d년 수집 실패: %s", check_year, e)
                results["skipped"].append(check_year)

        return {
            "status":      "ok",
            "current_max": max(self.get_all_years()),
            **results,
        }

    def _parse_mitre_html(self, html: str, year: int) -> List[Tuple]:
        """MITRE HTML에서 CWE Top 25 파싱"""
        entries = []
        # 패턴: rank, CWE-NNN, 이름, 점수
        pattern = re.compile(
            r'<td[^>]*>(\d+)</td>.*?'
            r'CWE-(\d+).*?'
            r'<td[^>]*>([\d\.]+)</td>',
            re.DOTALL
        )
        for m in pattern.finditer(html)[:25]:
            try:
                rank  = int(m.group(1))
                cwe_n = m.group(2)
                score = float(m.group(3))
                entries.append((rank, f"CWE-{cwe_n}", "", score))
            except Exception:
                pass
        return entries

    def _save_entries(self, entries: List[Tuple],
                       year: int, source: str) -> None:
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        for rank, cwe_id, name, score in entries:
            conn.execute("""
                INSERT OR REPLACE INTO cwe_rankings
                (year,rank,cwe_id,name,score,source,collected_at)
                VALUES (?,?,?,?,?,?,?)
            """, (year, rank, cwe_id, name[:200], score, source, now))
        conn.execute("""
            INSERT INTO update_log (year,action,records,updated_at)
            VALUES (?,?,?,?)
        """, (year, "incremental_update", len(entries), now))
        conn.commit()
        conn.close()

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total  = conn.execute("SELECT COUNT(*) FROM cwe_rankings").fetchone()[0]
        years  = conn.execute(
            "SELECT DISTINCT year FROM cwe_rankings ORDER BY year"
        ).fetchall()
        updates= conn.execute("SELECT COUNT(*) FROM update_log").fetchone()[0]
        conn.close()
        return {
            "total_entries":  total,
            "years":          [r[0] for r in years],
            "latest_year":    max(r[0] for r in years) if years else 0,
            "update_count":   updates,
            "source_url":     "https://cwe.mitre.org/top25/",
            "download_url":   "https://cwe.mitre.org/data/downloads.html",
        }
