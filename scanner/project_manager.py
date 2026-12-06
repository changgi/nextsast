"""
scanner/project_manager.py
NextSAST v7.1 — 멀티 테넌트 프로젝트 관리

다중 조직/프로젝트의 스캔 설정·결과·정책을 통합 관리합니다.

기능:
  - 조직(Organization) · 프로젝트(Project) · 환경(Environment) 3계층
  - 프로젝트별 스캔 정책 (허용 심각도, 예외 규칙, 커스텀 룰셋)
  - 정기 스캔 스케줄 (cron 형식)
  - 프로젝트별 알림 설정 (이메일·Slack)
  - 스캔 결과 히스토리 및 추세
  - ISMS-P 인증 기관 기준 준수 여부 추적
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class ProjectManager:
    """
    멀티 테넌트 프로젝트 관리자

    조직 → 프로젝트 → 환경 3계층 구조로 스캔 설정을 관리합니다.
    """

    def __init__(self, db_path: str = "./scanner/projects.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._scheduler_thread: Optional[threading.Thread] = None
        self._scheduler_running = False

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS organizations (
                org_id       TEXT PRIMARY KEY,
                name         TEXT NOT NULL,
                contact      TEXT DEFAULT '',
                plan         TEXT DEFAULT 'standard',  -- standard/enterprise
                max_projects INTEGER DEFAULT 10,
                created_at   TEXT,
                settings     TEXT DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS projects (
                project_id   TEXT PRIMARY KEY,
                org_id       TEXT NOT NULL REFERENCES organizations(org_id),
                name         TEXT NOT NULL,
                repo_url     TEXT DEFAULT '',
                branch       TEXT DEFAULT 'main',
                language     TEXT DEFAULT '',
                scan_path    TEXT DEFAULT './',
                -- 스캔 정책
                fail_on      TEXT DEFAULT 'HIGH',   -- 실패 기준 심각도
                excluded_rules TEXT DEFAULT '[]',   -- 제외할 규칙 ID 목록
                custom_ruleset TEXT DEFAULT 'default',
                -- 스캔 스케줄 (cron 형식)
                schedule_cron  TEXT DEFAULT '',     -- '0 9 * * 1' = 월요일 09:00
                schedule_enabled INTEGER DEFAULT 0,
                last_scan_at   TEXT DEFAULT '',
                next_scan_at   TEXT DEFAULT '',
                -- 알림 설정
                notify_email TEXT DEFAULT '',
                notify_slack TEXT DEFAULT '',
                notify_on    TEXT DEFAULT 'CRITICAL',
                -- 상태
                enabled      INTEGER DEFAULT 1,
                created_at   TEXT,
                updated_at   TEXT,
                tags         TEXT DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS environments (
                env_id      TEXT PRIMARY KEY,
                project_id  TEXT REFERENCES projects(project_id),
                name        TEXT NOT NULL,  -- production/staging/dev
                scan_target TEXT DEFAULT '',
                settings    TEXT DEFAULT '{}',
                created_at  TEXT
            );
            CREATE TABLE IF NOT EXISTS scan_history (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id   TEXT,
                env_id       TEXT DEFAULT '',
                scan_id      TEXT UNIQUE,
                status       TEXT DEFAULT 'running',
                started_at   TEXT,
                completed_at TEXT,
                total_findings INTEGER DEFAULT 0,
                critical     INTEGER DEFAULT 0,
                high         INTEGER DEFAULT 0,
                passed       INTEGER DEFAULT 0,  -- CI pass/fail
                triggered_by TEXT DEFAULT 'manual',
                summary      TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_proj_org ON projects(org_id);
            CREATE INDEX IF NOT EXISTS idx_hist_proj ON scan_history(project_id);
            CREATE INDEX IF NOT EXISTS idx_hist_time ON scan_history(started_at);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 조직 관리 ─────────────────────────────────────────────────────────────
    def create_org(self, org_id: str, name: str,
                   contact: str = "", plan: str = "standard") -> Dict:
        now = datetime.now(timezone.utc).isoformat()
        try:
            conn = self._conn()
            conn.execute("""
                INSERT INTO organizations (org_id,name,contact,plan,created_at)
                VALUES (?,?,?,?,?)
            """, (org_id, name, contact, plan, now))
            conn.commit()
            conn.close()
            return {"ok": True, "org_id": org_id, "name": name}
        except sqlite3.IntegrityError:
            return {"ok": False, "error": f"이미 존재하는 org_id: {org_id}"}

    def get_org(self, org_id: str) -> Optional[Dict]:
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM organizations WHERE org_id=?", (org_id,)
        ).fetchone()
        conn.close()
        return dict(row) if row else None

    # ── 프로젝트 관리 ─────────────────────────────────────────────────────────
    def create_project(self, project_id: str, org_id: str,
                        name: str, **kwargs) -> Dict:
        """프로젝트 생성"""
        now = datetime.now(timezone.utc).isoformat()
        try:
            conn = self._conn()
            conn.execute("""
                INSERT INTO projects
                (project_id, org_id, name, repo_url, branch, language,
                 scan_path, fail_on, excluded_rules, schedule_cron,
                 schedule_enabled, notify_email, notify_slack,
                 notify_on, created_at, updated_at, tags)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                project_id, org_id, name,
                kwargs.get("repo_url",""),
                kwargs.get("branch","main"),
                kwargs.get("language",""),
                kwargs.get("scan_path","./"),
                kwargs.get("fail_on","HIGH"),
                json.dumps(kwargs.get("excluded_rules",[])),
                kwargs.get("schedule_cron",""),
                int(kwargs.get("schedule_enabled",False)),
                kwargs.get("notify_email",""),
                kwargs.get("notify_slack",""),
                kwargs.get("notify_on","CRITICAL"),
                now, now,
                json.dumps(kwargs.get("tags",[])),
            ))
            conn.commit()
            conn.close()
            return {"ok": True, "project_id": project_id, "name": name}
        except sqlite3.IntegrityError:
            return {"ok": False, "error": f"이미 존재: {project_id}"}

    def get_project(self, project_id: str) -> Optional[Dict]:
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM projects WHERE project_id=?", (project_id,)
        ).fetchone()
        conn.close()
        if not row:
            return None
        p = dict(row)
        for k in ["excluded_rules","tags"]:
            try:
                p[k] = json.loads(p[k])
            except Exception:
                pass
        return p

    def list_projects(self, org_id: str = None) -> List[Dict]:
        conn = self._conn()
        if org_id:
            rows = conn.execute(
                "SELECT * FROM projects WHERE org_id=? ORDER BY name",
                (org_id,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM projects ORDER BY org_id, name"
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def update_project(self, project_id: str, **kwargs) -> bool:
        allowed = {"repo_url","branch","language","scan_path","fail_on",
                   "excluded_rules","schedule_cron","schedule_enabled",
                   "notify_email","notify_slack","notify_on","enabled","tags"}
        updates = {k:v for k,v in kwargs.items() if k in allowed}
        if not updates:
            return False
        now = datetime.now(timezone.utc).isoformat()
        # JSON 직렬화
        for key in ["excluded_rules","tags"]:
            if key in updates and isinstance(updates[key], list):
                updates[key] = json.dumps(updates[key])
        set_clause = ", ".join(f"{k}=?" for k in updates)
        values     = list(updates.values()) + [now, project_id]
        conn = self._conn()
        conn.execute(
            f"UPDATE projects SET {set_clause}, updated_at=? WHERE project_id=?",
            values
        )
        changed = conn.execute("SELECT changes()").fetchone()[0]
        conn.commit()
        conn.close()
        return changed > 0

    # ── 스캔 이력 ─────────────────────────────────────────────────────────────
    def record_scan(self, project_id: str, scan_id: str,
                    findings: List[Dict],
                    triggered_by: str = "manual") -> str:
        """스캔 결과 기록"""
        by_sev = {}
        for f in findings:
            s = f.get("severity","INFO")
            by_sev[s] = by_sev.get(s,0) + 1

        project = self.get_project(project_id)
        fail_on = project["fail_on"] if project else "HIGH"
        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        fail_rank = sev_rank.get(fail_on.upper(), 1)
        passed = not any(
            sev_rank.get(s,4) <= fail_rank
            for s in by_sev
        )

        now = datetime.now(timezone.utc).isoformat()
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO scan_history
            (project_id, scan_id, status, started_at, completed_at,
             total_findings, critical, high, passed, triggered_by, summary)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (
            project_id, scan_id, "completed",
            now, now,
            len(findings),
            by_sev.get("CRITICAL",0),
            by_sev.get("HIGH",0),
            int(passed),
            triggered_by,
            json.dumps(by_sev, ensure_ascii=False),
        ))
        # last_scan_at 업데이트
        conn.execute(
            "UPDATE projects SET last_scan_at=? WHERE project_id=?",
            (now, project_id)
        )
        conn.commit()
        conn.close()
        return "passed" if passed else "failed"

    def get_scan_history(self, project_id: str, limit: int = 20) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM scan_history
            WHERE project_id=?
            ORDER BY started_at DESC LIMIT ?
        """, (project_id, limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── 정기 스캔 스케줄러 ────────────────────────────────────────────────────
    def start_scheduler(self) -> None:
        """정기 스캔 스케줄러 시작"""
        if self._scheduler_running:
            return
        self._scheduler_running = True
        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop,
            daemon=True,
            name="ScanScheduler",
        )
        self._scheduler_thread.start()
        logger.info("[Scheduler] 정기 스캔 스케줄러 시작")

    def stop_scheduler(self) -> None:
        self._scheduler_running = False
        if self._scheduler_thread:
            self._scheduler_thread.join(timeout=5)

    def _scheduler_loop(self) -> None:
        """매분 실행되는 스케줄 확인 루프"""
        while self._scheduler_running:
            now = datetime.now()
            self._check_scheduled_scans(now)
            # 다음 분 00초까지 대기
            sleep_secs = 60 - now.second
            time.sleep(max(1, sleep_secs))

    def _check_scheduled_scans(self, now: datetime) -> None:
        """현재 시각에 실행할 스캔 확인"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM projects
            WHERE schedule_enabled=1
            AND schedule_cron != ''
            AND enabled=1
        """).fetchall()
        conn.close()

        for row in rows:
            if self._cron_matches(row["schedule_cron"], now):
                logger.info("[Scheduler] 정기 스캔 시작: %s", row["project_id"])
                self._run_scheduled_scan(dict(row))

    def _run_scheduled_scan(self, project: Dict) -> None:
        """스케줄된 스캔 실행"""
        project_id = project["project_id"]
        scan_path  = project.get("scan_path","./")
        scan_id    = f"SCHED-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

        try:
            # Ultra Rules 스캔 실행
            import sys
            sys.path.insert(0,".")
            from rules.world_class import get_ultra_engine
            eng = get_ultra_engine()
            findings = []
            if scan_path and scan_path != "./" and not __import__("os").path.isdir(scan_path):
                logger.warning("[Scheduler] 경로 없음: %s", scan_path)
            else:
                findings = eng.scan_directory(scan_path)

            result = self.record_scan(
                project_id, scan_id, findings,
                triggered_by="scheduler"
            )
            logger.info("[Scheduler] %s 완료: %s (%d건)",
                        project_id, result, len(findings))

            # 알림 발송 (설정된 경우)
            notify_on = project.get("notify_on","CRITICAL")
            sev_rank  = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
            target_findings = [
                f for f in findings
                if sev_rank.get(f.get("severity",""),4)
                <= sev_rank.get(notify_on,0)
            ]
            if target_findings and (project.get("notify_email") or
                                    project.get("notify_slack")):
                from forensic.reporters import NotificationReporter
                nr = NotificationReporter(config={
                    "alert_email": project.get("notify_email",""),
                    "slack_webhook": project.get("notify_slack",""),
                })
                nr.notify(target_findings, source=f"정기스캔:{project_id}")

        except Exception as e:
            logger.error("[Scheduler] %s 오류: %s", project_id, e)

    def _cron_matches(self, cron: str, now: datetime) -> bool:
        """
        간단한 cron 표현식 매칭
        형식: 분 시 일 월 요일 (0=일요일, 1=월요일...6=토요일)
        예: '0 9 * * 1' = 매주 월요일 09:00
            '30 18 * * 1-5' = 평일 18:30
            '0 */6 * * *' = 6시간마다
        """
        try:
            parts = cron.strip().split()
            if len(parts) != 5:
                return False
            minute, hour, day, month, weekday = parts
            return (self._match_field(minute,   now.minute)    and
                    self._match_field(hour,     now.hour)      and
                    self._match_field(day,      now.day)       and
                    self._match_field(month,    now.month)     and
                    self._match_field(weekday,  now.weekday()+1))
        except Exception:
            return False

    def _match_field(self, field: str, value: int) -> bool:
        """cron 필드 매칭"""
        if field == "*":
            return True
        if "/" in field:
            _, step = field.split("/")
            return value % int(step) == 0
        if "-" in field:
            start, end = field.split("-")
            return int(start) <= value <= int(end)
        if "," in field:
            return str(value) in field.split(",")
        try:
            return int(field) == value
        except ValueError:
            return False

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def stats(self) -> Dict:
        conn = self._conn()
        orgs   = conn.execute("SELECT COUNT(*) FROM organizations").fetchone()[0]
        projs  = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        sched  = conn.execute(
            "SELECT COUNT(*) FROM projects WHERE schedule_enabled=1"
        ).fetchone()[0]
        scans  = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        passed = conn.execute(
            "SELECT COUNT(*) FROM scan_history WHERE passed=1"
        ).fetchone()[0]
        conn.close()
        return {
            "organizations": orgs,
            "projects":      projs,
            "scheduled":     sched,
            "total_scans":   scans,
            "passed_scans":  passed,
            "scheduler_running": self._scheduler_running,
        }

    def get_dashboard(self) -> Dict:
        """전체 대시보드 데이터"""
        conn = self._conn()
        projects = conn.execute("SELECT * FROM projects ORDER BY name").fetchall()
        recent_scans = conn.execute("""
            SELECT sh.*, p.name as project_name
            FROM scan_history sh
            JOIN projects p ON sh.project_id=p.project_id
            ORDER BY sh.started_at DESC LIMIT 10
        """).fetchall()
        conn.close()
        return {
            "projects":    [dict(r) for r in projects],
            "recent_scans": [dict(r) for r in recent_scans],
            "stats":       self.stats(),
        }
