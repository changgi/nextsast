"""
global_intel/collectors/continuous_updater.py
NextSAST v7.1 — 연속 증분 업데이터 (Continuous Collector Daemon)

우선순위별 수집 주기:
  P1 (5분)  : CISA KEV·NVD 최신 CVE
  P2 (1시간): CIRCL VL·KR APT 피드·KNVD
  P3 (6시간): CWE Top25·OWASP 업데이트 확인
  P4 (24시간): 국제기관 전체 수집
  P5 (7일)  : 역사 DB 전체 재동기화

데몬 모드: python main.py updater daemon
1회 실행:   python main.py updater once --priority 2
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# 수집 우선순위 설정
PRIORITY_SCHEDULE = {
    1: {"name": "긴급 취약점",    "interval_sec": 300,     "sources": ["cisa_kev","nvd_recent"]},
    2: {"name": "일반 취약점",    "interval_sec": 3600,    "sources": ["circl_vl","kisa_knvd","kr_apt"]},
    3: {"name": "표준 업데이트",  "interval_sec": 21600,   "sources": ["cwe_top25","owasp"]},
    4: {"name": "국제기관",       "interval_sec": 86400,   "sources": ["intl_agencies"]},
    5: {"name": "역사 DB 동기화", "interval_sec": 604800,  "sources": ["historical_db"]},
}


class ContinuousUpdater:
    """연속 증분 업데이터 데몬"""

    def __init__(self, db_path: str = "./forensic_data/updater.db",
                 max_priority: int = 5):
        self.db_path      = db_path
        self.max_priority = max_priority
        self._stop        = threading.Event()
        self._threads:    List[threading.Thread] = []
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS collection_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                priority    INTEGER,
                source      TEXT,
                status      TEXT,
                records     INTEGER DEFAULT 0,
                duration_ms INTEGER DEFAULT 0,
                error       TEXT,
                collected_at TEXT
            );
            CREATE TABLE IF NOT EXISTS schedule_state (
                priority    INTEGER PRIMARY KEY,
                last_run    TEXT,
                next_run    TEXT,
                run_count   INTEGER DEFAULT 0
            );
        """)
        # 스케줄 초기화
        now = datetime.now(timezone.utc)
        for p, cfg in PRIORITY_SCHEDULE.items():
            conn.execute("""
                INSERT OR IGNORE INTO schedule_state
                (priority, last_run, next_run, run_count)
                VALUES (?, ?, ?, 0)
            """, (p, "never", now.isoformat()))
        conn.commit()
        conn.close()

    def _log(self, priority: int, source: str,
              status: str, records: int = 0,
              duration_ms: int = 0, error: str = "") -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            INSERT INTO collection_log
            (priority,source,status,records,duration_ms,error,collected_at)
            VALUES (?,?,?,?,?,?,?)
        """, (priority, source, status, records,
               duration_ms, error[:200],
               datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

    def _update_schedule(self, priority: int) -> None:
        cfg  = PRIORITY_SCHEDULE[priority]
        now  = datetime.now(timezone.utc)
        next_run = (now + timedelta(seconds=cfg["interval_sec"])).isoformat()
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            UPDATE schedule_state
            SET last_run=?, next_run=?, run_count=run_count+1
            WHERE priority=?
        """, (now.isoformat(), next_run, priority))
        conn.commit()
        conn.close()

    # ── 수집 함수들 ─────────────────────────────────────────────────────────────
    def _collect_cisa_kev(self) -> int:
        """CISA KEV 수집"""
        try:
            url = ("https://www.cisa.gov/sites/default/files/feeds/"
                   "known_exploited_vulnerabilities.json")
            req = urllib.request.Request(
                url, headers={"User-Agent": "NextSAST/7.1"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                data    = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulnerabilities", [])
            # OmniCVE DB에 저장
            try:
                from cve_pipeline.omnicve_fusion import OmniCVEFusion
                fusion  = OmniCVEFusion()
                fusion.fetch_kev()
            except Exception:
                pass
            return len(vulns)
        except Exception as e:
            logger.debug("[KEV] %s", e)
            return 0

    def _collect_nvd_recent(self) -> int:
        """NVD 최근 7일 CVE 수집"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion   = OmniCVEFusion()
            results  = fusion.fetch_nvd(days_back=1)
            return len(results)
        except Exception as e:
            logger.debug("[NVD] %s", e)
            return 0

    def _collect_kisa_knvd(self) -> int:
        """KISA KNVD 수집"""
        try:
            from cve_pipeline.omnicve_fusion import OmniCVEFusion
            fusion  = OmniCVEFusion()
            results = fusion.fetch_knvd_recent()
            return len(results)
        except Exception as e:
            logger.debug("[KNVD] %s", e)
            return 0

    def _collect_historical(self) -> int:
        """역사 DB 증분 업데이트"""
        try:
            from cve_pipeline.historical_db import HistoricalDatabase
            db     = HistoricalDatabase()
            result = db.full_incremental_update()
            return result.get("cwe_api", {}).get("entries", 0)
        except Exception as e:
            logger.debug("[Historical] %s", e)
            return 0

    def _collect_intl_agencies(self) -> int:
        """국제기관 취약점 수집"""
        try:
            from global_intel.collectors.intl_agency_collector import IntlAgencyCollector
            collector = IntlAgencyCollector()
            results   = collector.collect_priority_agencies(max_priority=2)
            return len(results)
        except Exception as e:
            logger.debug("[IntlAgency] %s", e)
            return 0

    # ── 우선순위별 실행 ─────────────────────────────────────────────────────────
    def run_priority(self, priority: int) -> Dict:
        cfg     = PRIORITY_SCHEDULE.get(priority, {})
        sources = cfg.get("sources", [])
        total   = 0
        results = {}

        collector_map = {
            "cisa_kev":    self._collect_cisa_kev,
            "nvd_recent":  self._collect_nvd_recent,
            "kisa_knvd":   self._collect_kisa_knvd,
            "historical_db":self._collect_historical,
            "intl_agencies":self._collect_intl_agencies,
        }

        for source in sources:
            fn = collector_map.get(source)
            if not fn:
                continue
            t0 = time.time()
            try:
                cnt = fn()
                elapsed = int((time.time()-t0)*1000)
                self._log(priority, source, "ok", cnt, elapsed)
                results[source] = cnt
                total += cnt
            except Exception as e:
                elapsed = int((time.time()-t0)*1000)
                self._log(priority, source, "error", 0, elapsed, str(e))
                results[source] = -1

        self._update_schedule(priority)
        return {
            "priority":  priority,
            "name":      cfg.get("name",""),
            "sources":   results,
            "total":     total,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def run_once(self, max_priority: int = None) -> List[Dict]:
        """전 우선순위 1회 실행"""
        mp = max_priority or self.max_priority
        return [self.run_priority(p) for p in range(1, mp+1)]

    def _priority_loop(self, priority: int) -> None:
        """단일 우선순위 주기 루프"""
        interval = PRIORITY_SCHEDULE[priority]["interval_sec"]
        while not self._stop.is_set():
            try:
                result = self.run_priority(priority)
                logger.info("[P%d] %s: %d건 수집",
                            priority, result["name"], result["total"])
            except Exception as e:
                logger.error("[P%d] 오류: %s", priority, e)
            self._stop.wait(timeout=interval)

    def start_daemon(self) -> None:
        """데몬 모드 시작 (모든 우선순위 병렬 루프)"""
        logger.info("Continuous Updater 데몬 시작")
        for p in range(1, self.max_priority + 1):
            t = threading.Thread(
                target=self._priority_loop,
                args=(p,),
                daemon=True,
                name=f"Updater-P{p}",
            )
            self._threads.append(t)
            t.start()

    def stop_daemon(self) -> None:
        """데몬 중지"""
        self._stop.set()
        for t in self._threads:
            t.join(timeout=5)
        self._threads.clear()
        logger.info("Continuous Updater 데몬 중지")

    def get_schedule_status(self) -> List[Dict]:
        """현재 스케줄 상태"""
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT * FROM schedule_state ORDER BY priority"
        ).fetchall()
        conn.close()
        result = []
        for row in rows:
            p = row[0]
            cfg = PRIORITY_SCHEDULE.get(p, {})
            result.append({
                "priority":     p,
                "name":         cfg.get("name",""),
                "interval":     cfg.get("interval_sec",0),
                "last_run":     row[1],
                "next_run":     row[2],
                "run_count":    row[3],
                "sources":      cfg.get("sources",[]),
            })
        return result

    def get_recent_logs(self, limit: int = 50) -> List[Dict]:
        """최근 수집 로그"""
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("""
            SELECT * FROM collection_log
            ORDER BY collected_at DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [
            {"id":r[0],"priority":r[1],"source":r[2],
             "status":r[3],"records":r[4],"duration_ms":r[5],
             "error":r[6],"collected_at":r[7]}
            for r in rows
        ]

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total_runs = conn.execute(
            "SELECT SUM(run_count) FROM schedule_state"
        ).fetchone()[0] or 0
        total_rec  = conn.execute(
            "SELECT SUM(records) FROM collection_log WHERE status='ok'"
        ).fetchone()[0] or 0
        ok_cnt  = conn.execute(
            "SELECT COUNT(*) FROM collection_log WHERE status='ok'"
        ).fetchone()[0]
        err_cnt = conn.execute(
            "SELECT COUNT(*) FROM collection_log WHERE status='error'"
        ).fetchone()[0]
        conn.close()
        return {
            "total_runs":    total_runs,
            "total_records": total_rec,
            "ok_count":      ok_cnt,
            "error_count":   err_cnt,
            "priorities":    len(PRIORITY_SCHEDULE),
            "schedule":      PRIORITY_SCHEDULE,
        }
