"""
forensic/collectors/incremental_scheduler.py
NextSAST v7.1 — 증분 수집 자동 스케줄러

기능:
  - 지정 간격으로 자동 증분 수집
  - 변경 파일만 처리 (inotify/FSEvents/ReadDirectoryChanges)
  - 수집 이력 SQLite 저장
  - 우선순위 큐 (CRITICAL 솔루션 더 자주 수집)
  - 수집 결과 실시간 콜백
  - 백그라운드 데몬 모드
"""
from __future__ import annotations

import json
import logging
import os
import platform
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()


class ForensicScheduler:
    """
    증분 수집 자동 스케줄러

    수집 주기 (기본값):
      P1 (보안솔루션·OS 감사로그):  60초
      P2 (웹서버·DB 로그):          300초 (5분)
      P3 (브라우저·미들웨어):        900초 (15분)
      P4 (시스템 로그·캐시):        3600초 (1시간)

    사용 예:
        scheduler = ForensicScheduler(base_dir="./forensic_data")
        scheduler.start(daemon=True)
        # 또는
        scheduler.run_once()           # 즉시 1회 실행
        scheduler.run_incremental()    # 증분 1회
    """

    DEFAULT_INTERVALS = {
        1: 60,     # P1: 보안 솔루션·감사로그 — 1분
        2: 300,    # P2: 웹서버·DB — 5분
        3: 900,    # P3: 브라우저·미들웨어 — 15분
        4: 3600,   # P4: 기타 로그·캐시 — 1시간
    }

    def __init__(self, base_dir: str = "./forensic_data",
                 intervals: Dict[int, int] = None,
                 callback: Callable = None):
        self.base_dir  = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.intervals = intervals or self.DEFAULT_INTERVALS
        self.callback  = callback  # 수집 완료 시 호출
        self._running  = False
        self._thread: Optional[threading.Thread] = None
        self._last_run: Dict[str, float] = {}
        self._db_path  = str(self.base_dir / "scheduler.db")
        self._init_db()

        # 수집기 초기화 (지연 로딩)
        self._engine = None

    def _init_db(self) -> None:
        conn = sqlite3.connect(self._db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS schedule_log (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                collector     TEXT NOT NULL,
                priority      INTEGER DEFAULT 1,
                started_at    TEXT,
                completed_at  TEXT,
                new_items     INTEGER DEFAULT 0,
                findings      INTEGER DEFAULT 0,
                status        TEXT DEFAULT 'ok',
                error_msg     TEXT
            );
            CREATE TABLE IF NOT EXISTS schedule_state (
                collector     TEXT PRIMARY KEY,
                last_run      REAL DEFAULT 0,
                run_count     INTEGER DEFAULT 0,
                total_findings INTEGER DEFAULT 0
            );
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path)

    def _get_engine(self):
        if self._engine is None:
            from forensic import ForensicEngine
            self._engine = ForensicEngine(base_dir=str(self.base_dir))
        return self._engine

    # ── 즉시 실행 (1회) ──────────────────────────────────────────────────────
    def run_once(self, collectors: List[str] = None) -> Dict:
        """전체 수집 1회 실행 (전체 모드)"""
        logger.info("[Scheduler] 전체 수집 시작")
        eng = self._get_engine()
        result = eng.collect_all(
            incremental=False,
            collectors=collectors or ["os", "browser", "solution"]
        )
        self._log_run("all", 1, result)
        if self.callback:
            self.callback(result)
        return result

    def run_incremental(self, collectors: List[str] = None) -> Dict:
        """증분 수집 1회 실행"""
        logger.info("[Scheduler] 증분 수집 시작")
        eng = self._get_engine()
        result = eng.collect_all(
            incremental=True,
            collectors=collectors or ["os", "browser", "solution", "userdata"]
        )
        self._log_run("all", 1, result)
        if self.callback:
            self.callback(result)
        return result

    # ── 우선순위 기반 스케줄링 ────────────────────────────────────────────────
    def run_by_priority(self, priority: int) -> Dict:
        """우선순위 기반 수집"""
        from forensic.collectors.solution_log_collector import (
            SolutionLogCollector, SOLUTION_CATALOG
        )
        target_sols = [
            s["id"] for s in SOLUTION_CATALOG
            if s.get("priority", 3) <= priority
        ]
        eng = self._get_engine()

        started = time.time()
        result = eng.solution.collect_all(
            incremental=True,
            priority_max=priority
        )
        elapsed = time.time() - started

        conn = self._conn()
        conn.execute("""
            INSERT INTO schedule_log
            (collector, priority, started_at, completed_at, new_items, findings, status)
            VALUES (?,?,?,?,?,?,?)
        """, (
            f"solution_p{priority}", priority,
            datetime.now(timezone.utc).isoformat(),
            datetime.now(timezone.utc).isoformat(),
            result.get("new_items", 0),
            result.get("total_findings", 0),
            "ok"
        ))
        conn.commit()
        conn.close()

        logger.info("[P%d] 수집 완료: %.1fs, 발견=%d",
                    priority, elapsed, result.get("total_findings", 0))
        return result

    # ── 백그라운드 스케줄러 시작 ──────────────────────────────────────────────
    def start(self, daemon: bool = True) -> None:
        """백그라운드 스케줄러 시작"""
        if self._running:
            logger.warning("[Scheduler] 이미 실행 중")
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._scheduler_loop,
            daemon=daemon,
            name="ForensicScheduler"
        )
        self._thread.start()
        logger.info("[Scheduler] 백그라운드 스케줄러 시작")
        print(f"[Scheduler] 백그라운드 수집 시작")
        print(f"  P1 (보안솔루션):  {self.intervals[1]}초 주기")
        print(f"  P2 (웹서버·DB):   {self.intervals[2]}초 주기")
        print(f"  P3 (브라우저):    {self.intervals[3]}초 주기")
        print(f"  P4 (기타):        {self.intervals[4]}초 주기")

    def stop(self) -> None:
        """스케줄러 중지"""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("[Scheduler] 중지")

    def _scheduler_loop(self) -> None:
        """스케줄러 메인 루프"""
        # 시작 시 전체 수집 1회
        try:
            self.run_once()
        except Exception as e:
            logger.error("[Scheduler] 초기 수집 실패: %s", e)

        while self._running:
            now = time.time()
            for priority, interval in sorted(self.intervals.items()):
                key = f"priority_{priority}"
                last = self._last_run.get(key, 0)
                if now - last >= interval:
                    try:
                        result = self.run_by_priority(priority)
                        self._last_run[key] = now
                        findings = result.get("total_findings", 0)
                        if findings > 0:
                            logger.warning(
                                "[P%d] 발견: %d건 (CRITICAL=%d, HIGH=%d)",
                                priority, findings,
                                result.get("critical", 0),
                                result.get("high", 0)
                            )
                    except Exception as e:
                        logger.error("[P%d] 수집 오류: %s", priority, e)
            time.sleep(10)  # 10초마다 스케줄 확인

    def _log_run(self, collector: str, priority: int, result: Dict) -> None:
        conn = self._conn()
        new_items = result.get("new_items", 0)
        findings  = result.get("summary", {}).get("total_findings", 0)
        conn.execute("""
            INSERT INTO schedule_log
            (collector, priority, started_at, completed_at, new_items, findings)
            VALUES (?,?,?,?,?,?)
        """, (collector, priority,
              result.get("collected_at", ""),
              datetime.now(timezone.utc).isoformat(),
              new_items, findings))
        conn.execute("""
            INSERT OR REPLACE INTO schedule_state
            (collector, last_run, run_count, total_findings)
            VALUES (?,?,
                COALESCE((SELECT run_count FROM schedule_state WHERE collector=?),0)+1,
                COALESCE((SELECT total_findings FROM schedule_state WHERE collector=?),0)+?)
        """, (collector, time.time(), collector, collector, findings))
        conn.commit()
        conn.close()

    # ── 파일시스템 감시 (실시간) ──────────────────────────────────────────────
    def watch_paths(self, paths: List[str]) -> None:
        """
        지정 경로 실시간 감시 (inotify/watchdog)
        변경 감지 시 즉시 증분 수집
        """
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler

            class ForensicHandler(FileSystemEventHandler):
                def __init__(self, scheduler, path):
                    self._scheduler = scheduler
                    self._path = path
                    self._last_event = 0

                def on_modified(self, event):
                    now = time.time()
                    if now - self._last_event < 5:  # 5초 디바운스
                        return
                    self._last_event = now
                    logger.info("[Watch] 변경 감지: %s", event.src_path)
                    try:
                        self._scheduler.run_incremental(["solution"])
                    except Exception as e:
                        logger.error("[Watch] 수집 오류: %s", e)

            observer = Observer()
            for path in paths:
                if os.path.exists(path):
                    handler = ForensicHandler(self, path)
                    observer.schedule(handler, path, recursive=True)
                    logger.info("[Watch] 감시 시작: %s", path)

            observer.start()
            logger.info("[Watch] 파일시스템 감시 시작 (%d개 경로)", len(paths))
            return observer
        except ImportError:
            logger.info("[Watch] watchdog 미설치 — 폴링 방식 사용")
            return None

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def stats(self) -> Dict:
        conn = self._conn()
        total_runs = conn.execute(
            "SELECT COUNT(*) FROM schedule_log"
        ).fetchone()[0]
        total_findings = conn.execute(
            "SELECT COALESCE(SUM(findings),0) FROM schedule_log"
        ).fetchone()[0]
        last_run = conn.execute(
            "SELECT completed_at FROM schedule_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        recent = conn.execute(
            "SELECT * FROM schedule_log ORDER BY id DESC LIMIT 5"
        ).fetchall()
        conn.close()
        return {
            "is_running":    self._running,
            "total_runs":    total_runs,
            "total_findings": total_findings,
            "last_run":      last_run[0] if last_run else None,
            "intervals":     self.intervals,
            "recent_runs":   [dict(r) for r in recent],
        }
