"""
standards/standards_updater.py
NextSAST v7.1 — 보안 표준 자동 증분 업데이터

CWE Top 25 / OWASP Top 10 / ISMS-P 를 자동으로 최신 상태로 유지합니다.

[수집 주기]
  - CWE Top 25:  연 1회 (매년 12월 MITRE 발표)
  - OWASP Top 10: 3~4년 주기
  - ISMS-P:       연 1회 이상 (KISA 고시)

[참조 소스]
  - https://cwe.mitre.org/top25/
  - https://cwe.mitre.org/data/downloads.html
  - https://owasp.org/Top10/
  - https://isms.kisa.or.kr/
  - https://nvd.nist.gov/ (CVSS·CWE 연계)
"""
from __future__ import annotations
import logging
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class StandardsUpdater:
    """
    보안 표준 전체 자동 증분 업데이터

    스케줄:
      - 매주 월요일 CWE 신규 매핑 확인
      - 매월 첫째 날 OWASP 업데이트 확인
      - 매 분기 ISMS-P 고시 변경 확인
      - 매년 12월 CWE Top 25 새 버전 수집
    """

    def __init__(self, db_base: str = "./forensic_data"):
        self.db_base = db_base
        Path(db_base).mkdir(parents=True, exist_ok=True)
        self._init_meta_db()

    def _init_meta_db(self) -> None:
        conn = sqlite3.connect(f"{self.db_base}/standards_meta.db")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS update_schedule (
                standard    TEXT PRIMARY KEY,
                last_check  TEXT,
                last_update TEXT,
                next_check  TEXT,
                version     TEXT,
                status      TEXT DEFAULT 'ok'
            );
            CREATE TABLE IF NOT EXISTS update_history (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                standard    TEXT,
                action      TEXT,
                detail      TEXT,
                records     INTEGER DEFAULT 0,
                duration_ms INTEGER DEFAULT 0,
                timestamp   TEXT
            );
            INSERT OR IGNORE INTO update_schedule (standard,version,status)
            VALUES
              ('CWE_TOP25','2025','scheduled'),
              ('OWASP_TOP10','2025','scheduled'),
              ('ISMS_P','2023','scheduled'),
              ('NVD_CVE','daily','scheduled');
        """)
        conn.commit()
        conn.close()

    def run_all(self, force: bool = False) -> Dict:
        """전체 표준 업데이트 실행"""
        now    = datetime.now(timezone.utc)
        result = {
            "started":  now.isoformat(),
            "updates":  {},
            "errors":   [],
        }

        tasks = [
            ("CWE_TOP25",   self._update_cwe),
            ("OWASP_TOP10", self._update_owasp),
            ("ISMS_P",      self._update_isms),
        ]

        for name, fn in tasks:
            t_start = time.time()
            try:
                sub = fn(force=force)
                elapsed = int((time.time()-t_start)*1000)
                result["updates"][name] = {**sub, "duration_ms": elapsed}
                self._log_update(name, "success", str(sub), sub.get("added",0), elapsed)
            except Exception as e:
                result["errors"].append({"standard":name,"error":str(e)})
                self._log_update(name, "error", str(e), 0, 0)
                logger.error("[Updater] %s 실패: %s", name, e)

        result["finished"] = datetime.now(timezone.utc).isoformat()
        return result

    def _update_cwe(self, force: bool = False) -> Dict:
        """CWE Top 25 증분 업데이트"""
        from standards.cwe_historical import CWEHistoricalDB
        db  = CWEHistoricalDB(f"{self.db_base}/cwe_historical.db")
        res = db.incremental_update()
        self._mark_checked("CWE_TOP25",
                            str(max(db.get_all_years())) if db.get_all_years() else "")
        return {
            "action":        "cwe_incremental",
            "years_checked": res.get("checked",[]),
            "added":         len(res.get("added",[])),
            "current_max":   res.get("current_max",0),
            "source":        "https://cwe.mitre.org/top25/",
        }

    def _update_owasp(self, force: bool = False) -> Dict:
        """OWASP Top 10 신규 버전 확인"""
        from standards.owasp_historical import OWASPHistoricalDB
        db  = OWASPHistoricalDB(f"{self.db_base}/owasp_historical.db")
        res = db.incremental_update()
        self._mark_checked("OWASP_TOP10",
                            str(max(db.get_all_versions())) if db.get_all_versions() else "")
        return {
            "action":         "owasp_check",
            "versions":       db.get_all_versions(),
            "latest":         max(db.get_all_versions()) if db.get_all_versions() else 0,
            "new_detected":   res.get("new_version_detected"),
            "source":         "https://owasp.org/Top10/",
        }

    def _update_isms(self, force: bool = False) -> Dict:
        """ISMS-P 고시 변경 확인"""
        from standards.isms_historical import ISMSHistoricalDB
        db  = ISMSHistoricalDB(f"{self.db_base}/isms_historical.db")
        res = db.incremental_update()
        self._mark_checked("ISMS_P",
                            str(max(db.get_all_versions())) if db.get_all_versions() else "")
        return {
            "action":         "isms_check",
            "versions":       db.get_all_versions(),
            "latest":         max(db.get_all_versions()) if db.get_all_versions() else 0,
            "new_found":      res.get("found",[]),
            "source":         "https://isms.kisa.or.kr/",
        }

    def _mark_checked(self, standard: str, version: str) -> None:
        conn = sqlite3.connect(f"{self.db_base}/standards_meta.db")
        now  = datetime.now(timezone.utc).isoformat()
        next_check = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
        conn.execute("""
            UPDATE update_schedule
            SET last_check=?, version=?, next_check=?
            WHERE standard=?
        """, (now, version, next_check, standard))
        conn.commit()
        conn.close()

    def _log_update(self, standard: str, action: str,
                     detail: str, records: int, duration_ms: int) -> None:
        conn = sqlite3.connect(f"{self.db_base}/standards_meta.db")
        conn.execute("""
            INSERT INTO update_history
            (standard,action,detail,records,duration_ms,timestamp)
            VALUES (?,?,?,?,?,?)
        """, (standard, action, detail[:200], records, duration_ms,
               datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

    def get_schedule(self) -> List[Dict]:
        conn = sqlite3.connect(f"{self.db_base}/standards_meta.db")
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM update_schedule").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_history(self, limit: int = 50) -> List[Dict]:
        conn = sqlite3.connect(f"{self.db_base}/standards_meta.db")
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM update_history ORDER BY timestamp DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def full_stats(self) -> Dict:
        """전체 표준 DB 통계"""
        from standards.cwe_historical import CWEHistoricalDB, CWE_TOP25_HISTORICAL
        from standards.owasp_historical import OWASPHistoricalDB, OWASP_HISTORICAL
        from standards.isms_historical import ISMSHistoricalDB, ISMS_P_VERSIONS

        cdb  = CWEHistoricalDB(f"{self.db_base}/cwe_historical.db")
        odb  = OWASPHistoricalDB(f"{self.db_base}/owasp_historical.db")
        idb  = ISMSHistoricalDB(f"{self.db_base}/isms_historical.db")

        cs   = cdb.stats()
        os_  = odb.stats()
        is_  = idb.stats()

        return {
            "cwe_top25": {
                "years":        cs["years"],
                "latest":       cs["latest_year"],
                "total_entries":cs["total_entries"],
                "source":       "https://cwe.mitre.org/top25/",
                "download":     "https://cwe.mitre.org/data/downloads.html",
            },
            "owasp_top10": {
                "versions":     os_["versions"],
                "latest":       os_["latest_version"],
                "total_entries":os_["total_entries"],
                "2025_status":  os_["owasp_2025_status"],
                "source":       "https://owasp.org/Top10/",
            },
            "isms_p": {
                "years":        is_["years_covered"],
                "latest":       is_["latest_year"],
                "latest_controls":is_["latest_controls"],
                "source":       "https://isms.kisa.or.kr/",
            },
            "schedule":   self.get_schedule(),
            "last_update":datetime.now(timezone.utc).isoformat(),
        }
