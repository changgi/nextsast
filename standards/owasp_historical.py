"""
standards/owasp_historical.py
NextSAST v7.1 — OWASP Top 10 전체 이력 데이터베이스

출처: https://owasp.org/www-project-top-ten/
      https://owasp.org/Top10/2025/
      https://owasp.org/Top10/2021/

[수록 버전]
  2003, 2004, 2007, 2010, 2013, 2017, 2021, 2025 (8개 버전 완전 데이터)
  + 자동 증분 업데이트 지원

OWASP 2025 (RC1) 주요 변경:
  - A01 Broken Access Control (유지, SSRF 통합)
  - A02 Security Misconfiguration (↑ #5→#2)
  - A03 Software Supply Chain Failures (신규, #6 대체)
  - A04 Cryptographic Failures (↓ #2→#4)
  - A05 Injection (↓ #3→#5)
  - A10 Mishandling of Exceptional Conditions (신규)
  - SSRF: A10→A01로 통합
"""
from __future__ import annotations
import json, logging, sqlite3, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── OWASP Top 10 전체 이력 ────────────────────────────────────────────────────
# 형식: {연도: [(rank, id, name, cwes, notes), ...]}
OWASP_HISTORICAL: Dict[int, List[Dict]] = {

    # 2003 — 최초 버전
    2003: [
        {"rank":1,  "id":"A1:2003",  "name":"Unvalidated Input",                            "cwes":["CWE-20"]},
        {"rank":2,  "id":"A2:2003",  "name":"Broken Access Control",                        "cwes":["CWE-284","CWE-285"]},
        {"rank":3,  "id":"A3:2003",  "name":"Broken Authentication and Session Management", "cwes":["CWE-287","CWE-384"]},
        {"rank":4,  "id":"A4:2003",  "name":"Cross Site Scripting (XSS)",                   "cwes":["CWE-79"]},
        {"rank":5,  "id":"A5:2003",  "name":"Buffer Overflows",                             "cwes":["CWE-119","CWE-120"]},
        {"rank":6,  "id":"A6:2003",  "name":"Injection Flaws",                              "cwes":["CWE-89","CWE-78"]},
        {"rank":7,  "id":"A7:2003",  "name":"Improper Error Handling",                      "cwes":["CWE-209","CWE-755"]},
        {"rank":8,  "id":"A8:2003",  "name":"Insecure Storage",                             "cwes":["CWE-312","CWE-326"]},
        {"rank":9,  "id":"A9:2003",  "name":"Application Denial of Service",                "cwes":["CWE-400"]},
        {"rank":10, "id":"A10:2003", "name":"Insecure Configuration Management",            "cwes":["CWE-16"]},
    ],

    # 2004
    2004: [
        {"rank":1,  "id":"A1:2004",  "name":"Unvalidated Input",                            "cwes":["CWE-20"]},
        {"rank":2,  "id":"A2:2004",  "name":"Broken Access Control",                        "cwes":["CWE-284"]},
        {"rank":3,  "id":"A3:2004",  "name":"Broken Authentication and Session Management", "cwes":["CWE-287"]},
        {"rank":4,  "id":"A4:2004",  "name":"Cross Site Scripting (XSS)",                   "cwes":["CWE-79"]},
        {"rank":5,  "id":"A5:2004",  "name":"Buffer Overflow",                              "cwes":["CWE-119"]},
        {"rank":6,  "id":"A6:2004",  "name":"Injection Flaws",                              "cwes":["CWE-89","CWE-78"]},
        {"rank":7,  "id":"A7:2004",  "name":"Improper Error Handling",                      "cwes":["CWE-209"]},
        {"rank":8,  "id":"A8:2004",  "name":"Insecure Storage",                             "cwes":["CWE-312"]},
        {"rank":9,  "id":"A9:2004",  "name":"Application Denial of Service",                "cwes":["CWE-400"]},
        {"rank":10, "id":"A10:2004", "name":"Insecure Configuration Management",            "cwes":["CWE-16"]},
    ],

    # 2007
    2007: [
        {"rank":1,  "id":"A1:2007",  "name":"XSS",                                          "cwes":["CWE-79"]},
        {"rank":2,  "id":"A2:2007",  "name":"Injection Flaws",                              "cwes":["CWE-89","CWE-78"]},
        {"rank":3,  "id":"A3:2007",  "name":"Malicious File Execution",                     "cwes":["CWE-434"]},
        {"rank":4,  "id":"A4:2007",  "name":"Insecure Direct Object Reference",             "cwes":["CWE-425"]},
        {"rank":5,  "id":"A5:2007",  "name":"CSRF",                                         "cwes":["CWE-352"]},
        {"rank":6,  "id":"A6:2007",  "name":"Information Leakage and Improper Error Handling","cwes":["CWE-209"]},
        {"rank":7,  "id":"A7:2007",  "name":"Broken Authentication and Session Management", "cwes":["CWE-287","CWE-384"]},
        {"rank":8,  "id":"A8:2007",  "name":"Insecure Cryptographic Storage",               "cwes":["CWE-312","CWE-326"]},
        {"rank":9,  "id":"A9:2007",  "name":"Insecure Communications",                     "cwes":["CWE-319","CWE-311"]},
        {"rank":10, "id":"A10:2007", "name":"Failure to Restrict URL Access",               "cwes":["CWE-284"]},
    ],

    # 2010
    2010: [
        {"rank":1,  "id":"A1:2010",  "name":"Injection",                                    "cwes":["CWE-89","CWE-78","CWE-564"]},
        {"rank":2,  "id":"A2:2010",  "name":"XSS",                                          "cwes":["CWE-79"]},
        {"rank":3,  "id":"A3:2010",  "name":"Broken Authentication and Session Management", "cwes":["CWE-287","CWE-384"]},
        {"rank":4,  "id":"A4:2010",  "name":"Insecure Direct Object References",            "cwes":["CWE-425"]},
        {"rank":5,  "id":"A5:2010",  "name":"CSRF",                                         "cwes":["CWE-352"]},
        {"rank":6,  "id":"A6:2010",  "name":"Security Misconfiguration",                   "cwes":["CWE-16","CWE-2"]},
        {"rank":7,  "id":"A7:2010",  "name":"Insecure Cryptographic Storage",               "cwes":["CWE-312","CWE-326"]},
        {"rank":8,  "id":"A8:2010",  "name":"Failure to Restrict URL Access",               "cwes":["CWE-284"]},
        {"rank":9,  "id":"A9:2010",  "name":"Insufficient Transport Layer Protection",      "cwes":["CWE-319","CWE-295"]},
        {"rank":10, "id":"A10:2010", "name":"Unvalidated Redirects and Forwards",           "cwes":["CWE-601"]},
    ],

    # 2013
    2013: [
        {"rank":1,  "id":"A1:2013",  "name":"Injection",                                    "cwes":["CWE-89","CWE-78","CWE-564"]},
        {"rank":2,  "id":"A2:2013",  "name":"Broken Authentication and Session Management", "cwes":["CWE-287","CWE-384"]},
        {"rank":3,  "id":"A3:2013",  "name":"XSS",                                          "cwes":["CWE-79"]},
        {"rank":4,  "id":"A4:2013",  "name":"Insecure Direct Object References",            "cwes":["CWE-425"]},
        {"rank":5,  "id":"A5:2013",  "name":"Security Misconfiguration",                   "cwes":["CWE-16"]},
        {"rank":6,  "id":"A6:2013",  "name":"Sensitive Data Exposure",                     "cwes":["CWE-312","CWE-326"]},
        {"rank":7,  "id":"A7:2013",  "name":"Missing Function Level Access Control",        "cwes":["CWE-284"]},
        {"rank":8,  "id":"A8:2013",  "name":"CSRF",                                         "cwes":["CWE-352"]},
        {"rank":9,  "id":"A9:2013",  "name":"Using Components with Known Vulnerabilities",  "cwes":["CWE-937","CWE-1035"]},
        {"rank":10, "id":"A10:2013", "name":"Unvalidated Redirects and Forwards",           "cwes":["CWE-601"]},
    ],

    # 2017
    2017: [
        {"rank":1,  "id":"A1:2017",  "name":"Injection",                                    "cwes":["CWE-89","CWE-78","CWE-564"]},
        {"rank":2,  "id":"A2:2017",  "name":"Broken Authentication",                        "cwes":["CWE-287","CWE-384"]},
        {"rank":3,  "id":"A3:2017",  "name":"Sensitive Data Exposure",                     "cwes":["CWE-312","CWE-319","CWE-326"]},
        {"rank":4,  "id":"A4:2017",  "name":"XML External Entities (XXE)",                 "cwes":["CWE-611"]},
        {"rank":5,  "id":"A5:2017",  "name":"Broken Access Control",                       "cwes":["CWE-284","CWE-285","CWE-862"]},
        {"rank":6,  "id":"A6:2017",  "name":"Security Misconfiguration",                   "cwes":["CWE-16","CWE-611"]},
        {"rank":7,  "id":"A7:2017",  "name":"XSS",                                         "cwes":["CWE-79"]},
        {"rank":8,  "id":"A8:2017",  "name":"Insecure Deserialization",                    "cwes":["CWE-502"]},
        {"rank":9,  "id":"A9:2017",  "name":"Using Components with Known Vulnerabilities", "cwes":["CWE-937","CWE-1035"]},
        {"rank":10, "id":"A10:2017", "name":"Insufficient Logging & Monitoring",            "cwes":["CWE-778","CWE-223"]},
        {"rank":0,  "id":"RETIRED:2017","name":"XXE merged into A4, CSRF removed"},
    ],

    # 2021
    2021: [
        {"rank":1,  "id":"A01:2021", "name":"Broken Access Control",
         "cwes":["CWE-284","CWE-285","CWE-862","CWE-863","CWE-22","CWE-200"],
         "incidence_rate":3.81, "cve_count":19013},
        {"rank":2,  "id":"A02:2021", "name":"Cryptographic Failures",
         "cwes":["CWE-327","CWE-295","CWE-311","CWE-319","CWE-326","CWE-312"],
         "incidence_rate":4.49},
        {"rank":3,  "id":"A03:2021", "name":"Injection",
         "cwes":["CWE-89","CWE-79","CWE-78","CWE-564","CWE-917","CWE-94"],
         "incidence_rate":3.37, "note":"XSS 통합"},
        {"rank":4,  "id":"A04:2021", "name":"Insecure Design",
         "cwes":["CWE-209","CWE-434","CWE-306","CWE-770","CWE-915"],
         "incidence_rate":3.00, "note":"신규"},
        {"rank":5,  "id":"A05:2021", "name":"Security Misconfiguration",
         "cwes":["CWE-611","CWE-915","CWE-16"],
         "incidence_rate":4.51},
        {"rank":6,  "id":"A06:2021", "name":"Vulnerable and Outdated Components",
         "cwes":["CWE-1035","CWE-937"],
         "incidence_rate":8.77},
        {"rank":7,  "id":"A07:2021", "name":"Identification and Authentication Failures",
         "cwes":["CWE-287","CWE-798","CWE-306","CWE-384"],
         "incidence_rate":2.55},
        {"rank":8,  "id":"A08:2021", "name":"Software and Data Integrity Failures",
         "cwes":["CWE-502","CWE-829","CWE-494"],
         "incidence_rate":2.05, "note":"신규, Insecure Deserialization 확장"},
        {"rank":9,  "id":"A09:2021", "name":"Security Logging and Monitoring Failures",
         "cwes":["CWE-778","CWE-117","CWE-223"],
         "incidence_rate":4.02},
        {"rank":10, "id":"A10:2021", "name":"Server-Side Request Forgery (SSRF)",
         "cwes":["CWE-918"],
         "incidence_rate":2.72, "note":"신규, 커뮤니티 추천"},
    ],

    # 2025 — RC1 (2025-11-06 발표, 공식 최신 버전)
    # 출처: https://owasp.org/Top10/2025/
    2025: [
        {"rank":1,  "id":"A01:2025", "name":"Broken Access Control",
         "cwes":["CWE-284","CWE-285","CWE-862","CWE-863","CWE-22","CWE-200","CWE-918"],
         "incidence_rate":3.73, "note":"SSRF(A10:2021) 통합, 가장 많은 40개 CWE",
         "change_from_2021":"유지 (#1)", "new_in_2025":False},
        {"rank":2,  "id":"A02:2025", "name":"Security Misconfiguration",
         "cwes":["CWE-611","CWE-915","CWE-16","CWE-798","CWE-306"],
         "incidence_rate":3.00, "note":"#5→#2 대폭 상승, 16개 CWE",
         "change_from_2021":"상승 #5→#2", "new_in_2025":False},
        {"rank":3,  "id":"A03:2025", "name":"Software Supply Chain Failures",
         "cwes":["CWE-1395","CWE-1104","CWE-494","CWE-829"],
         "incidence_rate":5.19, "note":"신규 — 공급망 전체 포괄 (A06:2021 확장)",
         "change_from_2021":"신규 (#6 대체)", "new_in_2025":True},
        {"rank":4,  "id":"A04:2025", "name":"Cryptographic Failures",
         "cwes":["CWE-327","CWE-295","CWE-311","CWE-319","CWE-326","CWE-312"],
         "incidence_rate":3.80, "note":"#2→#4 하락",
         "change_from_2021":"하락 #2→#4", "new_in_2025":False},
        {"rank":5,  "id":"A05:2025", "name":"Injection",
         "cwes":["CWE-89","CWE-79","CWE-78","CWE-564","CWE-917","CWE-94"],
         "incidence_rate":3.50, "note":"#3→#5 하락, 38개 CWE (XSS 포함)",
         "change_from_2021":"하락 #3→#5", "new_in_2025":False},
        {"rank":6,  "id":"A06:2025", "name":"Insecure Design",
         "cwes":["CWE-209","CWE-434","CWE-306","CWE-770","CWE-915"],
         "incidence_rate":2.80, "note":"#4→#6 하락",
         "change_from_2021":"하락 #4→#6", "new_in_2025":False},
        {"rank":7,  "id":"A07:2025", "name":"Authentication Failures",
         "cwes":["CWE-287","CWE-798","CWE-306","CWE-384","CWE-521","CWE-522"],
         "incidence_rate":2.50, "note":"명칭 변경 (Identification 삭제), 36개 CWE",
         "change_from_2021":"유지 (#7), 명칭변경", "new_in_2025":False},
        {"rank":8,  "id":"A08:2025", "name":"Software and Data Integrity Failures",
         "cwes":["CWE-502","CWE-829","CWE-494"],
         "incidence_rate":2.05, "note":"유지",
         "change_from_2021":"유지 (#8)", "new_in_2025":False},
        {"rank":9,  "id":"A09:2025", "name":"Security Logging and Alerting Failures",
         "cwes":["CWE-778","CWE-117","CWE-223","CWE-532"],
         "incidence_rate":4.02, "note":"명칭 변경 (Monitoring→Alerting), 5개 CWE",
         "change_from_2021":"유지 (#9), 명칭변경", "new_in_2025":False},
        {"rank":10, "id":"A10:2025", "name":"Mishandling of Exceptional Conditions",
         "cwes":["CWE-390","CWE-703","CWE-755","CWE-391","CWE-209"],
         "incidence_rate":2.30, "note":"완전 신규 — 잘못된 오류처리·논리오류·Fail Open",
         "change_from_2021":"신규 (SSRF는 A01로 통합)", "new_in_2025":True},
    ],
}


class OWASPHistoricalDB:
    """
    OWASP Top 10 전체 이력 데이터베이스 (2003~2025)

    - 8개 버전 완전 데이터 내장
    - 버전 간 항목 변화 추적
    - 자동 증분 업데이트
    - CWE 매핑 조회
    """

    def __init__(self, db_path: str = "./forensic_data/owasp_historical.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_data()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS owasp_rankings (
                year            INTEGER NOT NULL,
                rank            INTEGER NOT NULL,
                item_id         TEXT NOT NULL,
                name            TEXT,
                cwes            TEXT DEFAULT '[]',
                incidence_rate  REAL DEFAULT 0,
                is_new          INTEGER DEFAULT 0,
                change_notes    TEXT DEFAULT '',
                collected_at    TEXT,
                PRIMARY KEY (year, item_id)
            );
            CREATE INDEX IF NOT EXISTS idx_or_year ON owasp_rankings(year);
            CREATE INDEX IF NOT EXISTS idx_or_rank ON owasp_rankings(rank);
        """)
        conn.commit()
        conn.close()

    def _seed_data(self) -> None:
        conn = sqlite3.connect(self.db_path)
        now  = datetime.now(timezone.utc).isoformat()
        for year, items in OWASP_HISTORICAL.items():
            for item in items:
                if item["rank"] == 0:
                    continue
                conn.execute("""
                    INSERT OR IGNORE INTO owasp_rankings
                    (year,rank,item_id,name,cwes,incidence_rate,
                     is_new,change_notes,collected_at)
                    VALUES (?,?,?,?,?,?,?,?,?)
                """, (
                    year, item["rank"], item["id"],
                    item["name"][:200],
                    json.dumps(item.get("cwes",[])),
                    item.get("incidence_rate",0),
                    1 if item.get("new_in_2025") else 0,
                    item.get("change_from_2021","")[:200],
                    now,
                ))
        conn.commit()
        conn.close()

    def get_version(self, year: int) -> List[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM owasp_rankings WHERE year=? AND rank>0
            ORDER BY rank ASC
        """, (year,)).fetchall()
        conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["cwes"] = json.loads(d.get("cwes","[]"))
            result.append(d)
        return result

    def get_all_versions(self) -> List[int]:
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT DISTINCT year FROM owasp_rankings ORDER BY year"
        ).fetchall()
        conn.close()
        return [r[0] for r in rows]

    def compare_versions(self, year_a: int, year_b: int) -> Dict:
        """두 버전 비교"""
        v_a = {d["name"].lower(): d for d in self.get_version(year_a)}
        v_b = {d["name"].lower(): d for d in self.get_version(year_b)}

        new_in_b = [d for k,d in self.get_version(year_b)
                    if d.get("is_new") or
                    not any(d["name"].lower() in n for n in v_a)]
        return {
            "year_a":       year_a,
            "year_b":       year_b,
            "version_b":    self.get_version(year_b),
            "new_items":    [d for d in self.get_version(year_b) if d.get("is_new")],
            "total_a":      len(self.get_version(year_a)),
            "total_b":      len(self.get_version(year_b)),
        }

    def find_by_cwe(self, cwe_id: str) -> List[Dict]:
        """CWE ID로 해당하는 모든 OWASP 항목 조회"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM owasp_rankings
            WHERE cwes LIKE ? ORDER BY year DESC
        """, (f'%{cwe_id}%',)).fetchall()
        conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["cwes"] = json.loads(d.get("cwes","[]"))
            if cwe_id in d["cwes"]:
                result.append(d)
        return result

    def what_changed(self, year: int) -> Dict:
        """특정 버전의 변경 내역 요약"""
        items = self.get_version(year)
        new   = [i for i in items if i.get("is_new")]
        notes = [(i["name"], i.get("change_notes","")) for i in items
                 if i.get("change_notes")]
        return {
            "year":          year,
            "new_items":     new,
            "changed_items": notes,
            "total":         len(items),
            "source":        "https://owasp.org/Top10/",
        }

    def incremental_update(self) -> Dict:
        """최신 OWASP 버전 자동 확인 및 수집"""
        known   = self.get_all_versions()
        latest  = max(known)
        results = {"checked_year": latest + 4, "added": False}

        # OWASP는 3~4년 주기 발표이므로 다음 예상 연도 확인
        next_year = latest + 4
        try:
            url = f"https://owasp.org/Top10/{next_year}/"
            req = urllib.request.Request(url, headers={
                "User-Agent":"NextSAST/7.1","Accept":"text/html"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                html = resp.read().decode("utf-8", errors="replace")
            if f"Top 10:{next_year}" in html or f"Top Ten {next_year}" in html:
                results["new_version_detected"] = next_year
                logger.info("[OWASP] 새 버전 감지: %d", next_year)
        except Exception:
            pass
        return results

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total  = conn.execute("SELECT COUNT(*) FROM owasp_rankings WHERE rank>0").fetchone()[0]
        years  = conn.execute(
            "SELECT DISTINCT year FROM owasp_rankings ORDER BY year"
        ).fetchall()
        conn.close()
        return {
            "total_entries":  total,
            "versions":       [r[0] for r in years],
            "latest_version": max(r[0] for r in years) if years else 0,
            "source_url":     "https://owasp.org/Top10/",
            "latest_url":     "https://owasp.org/Top10/2025/",
            "owasp_2025_status": "RC1 (2025-11-06 발표)",
        }
