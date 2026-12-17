"""
forensic/db/forensic_db_manager.py
NextSAST v7.1 — 포렌식 통합 DB 관리자

수집된 모든 포렌식 데이터를 단일 통합 DB로 관리:
  - 3개 DB(OS/브라우저/솔루션) 통합 뷰
  - 데이터 보존 정책 (6개월/1년)
  - 압축 백업
  - 통계 쿼리 최적화
  - 중복 제거
  - 내보내기 (JSON/CSV/SARIF)
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import logging
import os
import shutil
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple

logger = logging.getLogger(__name__)


class ForensicDBManager:
    """
    포렌식 통합 DB 관리자

    3개 분산 DB를 통합 관리하고 최적화된 쿼리 인터페이스 제공
    """

    # 데이터 보존 정책
    RETENTION_POLICY = {
        "audit_log":     365,  # 감사 로그: 1년
        "solution_critical": 180,  # 솔루션 CRITICAL: 6개월
        "solution_high":  90,   # 솔루션 HIGH: 3개월
        "browser_history": 30,  # 브라우저: 1개월
        "os_log":          90,   # OS 로그: 3개월
        "scheduler_log":   30,   # 스케줄 로그: 1개월
    }

    def __init__(self, base_dir: str = "./forensic_data"):
        self.base_dir    = Path(base_dir)
        self.os_db       = str(self.base_dir / "forensic_os.db")
        self.browser_db  = str(self.base_dir / "forensic_browser.db")
        self.solution_db = str(self.base_dir / "forensic_solution.db")
        self.unified_db  = str(self.base_dir / "forensic_unified.db")
        self._init_unified_db()

    def _init_unified_db(self) -> None:
        """통합 DB 초기화 — 3개 DB의 통합 뷰"""
        conn = sqlite3.connect(self.unified_db)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS unified_findings (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                source_db    TEXT NOT NULL,  -- os/browser/solution
                source_type  TEXT,
                severity     TEXT,
                category     TEXT,
                title        TEXT,
                description  TEXT,
                mitre_tactic TEXT,
                mitre_tech   TEXT,
                law_refs     TEXT,
                isms_control TEXT,
                collected_at TEXT,
                hash         TEXT UNIQUE
            );
            CREATE TABLE IF NOT EXISTS retention_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                table_name  TEXT,
                deleted     INTEGER DEFAULT 0,
                run_at      TEXT
            );
            CREATE TABLE IF NOT EXISTS backup_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                backup_path TEXT,
                size_bytes  INTEGER,
                created_at  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_unified_sev  ON unified_findings(severity);
            CREATE INDEX IF NOT EXISTS idx_unified_src  ON unified_findings(source_db);
            CREATE INDEX IF NOT EXISTS idx_unified_ts   ON unified_findings(collected_at);
        """)
        conn.commit()
        conn.close()

    # ── 통합 싱크 ─────────────────────────────────────────────────────────────
    def sync_all(self) -> Dict:
        """3개 DB → 통합 DB 동기화"""
        total_synced = 0
        total_synced += self._sync_solution_db()
        total_synced += self._sync_os_db()
        total_synced += self._sync_browser_db()
        return {
            "synced": total_synced,
            "synced_at": datetime.now(timezone.utc).isoformat(),
        }

    def _sync_solution_db(self) -> int:
        if not os.path.exists(self.solution_db):
            return 0
        try:
            src = sqlite3.connect(self.solution_db)
            src.row_factory = sqlite3.Row
            rows = src.execute("""
                SELECT solution_name, category, severity,
                       context, pattern, collected_at
                FROM solution_findings
                WHERE severity IN ('CRITICAL','HIGH')
                ORDER BY collected_at DESC LIMIT 5000
            """).fetchall()
            src.close()

            dst = sqlite3.connect(self.unified_db)
            inserted = 0
            for r in rows:
                h = hashlib.sha256(
                    f"solution{r['severity']}{r['context'][:50]}".encode()
                ).hexdigest()
                try:
                    dst.execute("""
                        INSERT OR IGNORE INTO unified_findings
                        (source_db, source_type, severity, category,
                         title, description, isms_control, collected_at, hash)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, ("solution", r["category"], r["severity"],
                          r["category"],
                          f"[{r['solution_name']}] {r['pattern'][:50]}",
                          r["context"][:300],
                          "2.10.1", r["collected_at"], h))
                    if dst.execute("SELECT changes()").fetchone()[0]:
                        inserted += 1
                except sqlite3.Error:
                    pass
            dst.commit()
            dst.close()
            return inserted
        except Exception:
            return 0

    def _sync_os_db(self) -> int:
        if not os.path.exists(self.os_db):
            return 0
        try:
            src = sqlite3.connect(self.os_db)
            src.row_factory = sqlite3.Row
            rows = src.execute("""
                SELECT source_type, severity, content_brief,
                       findings, collected_at
                FROM os_log_items
                WHERE severity != 'INFO'
                ORDER BY collected_at DESC LIMIT 2000
            """).fetchall()
            src.close()

            dst = sqlite3.connect(self.unified_db)
            inserted = 0
            for r in rows:
                h = hashlib.sha256(
                    f"os{r['severity']}{r['content_brief'][:50]}".encode()
                ).hexdigest()
                try:
                    dst.execute("""
                        INSERT OR IGNORE INTO unified_findings
                        (source_db, source_type, severity, category,
                         title, description, isms_control, collected_at, hash)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, ("os", r["source_type"], r["severity"],
                          "system",
                          f"OS: {r['source_type']}",
                          r["content_brief"][:300] or "",
                          "2.9.5", r["collected_at"], h))
                    if dst.execute("SELECT changes()").fetchone()[0]:
                        inserted += 1
                except sqlite3.Error:
                    pass
            dst.commit()
            dst.close()
            return inserted
        except Exception:
            return 0

    def _sync_browser_db(self) -> int:
        if not os.path.exists(self.browser_db):
            return 0
        try:
            src = sqlite3.connect(self.browser_db)
            src.row_factory = sqlite3.Row
            rows = src.execute("""
                SELECT browser, url, title, severity,
                       threat_type, threat_desc, visit_time, collected_at
                FROM browser_history
                WHERE severity != 'INFO'
                ORDER BY collected_at DESC LIMIT 1000
            """).fetchall()
            src.close()

            dst = sqlite3.connect(self.unified_db)
            inserted = 0
            for r in rows:
                h = hashlib.sha256(
                    f"browser{r['url'][:80]}".encode()
                ).hexdigest()
                try:
                    dst.execute("""
                        INSERT OR IGNORE INTO unified_findings
                        (source_db, source_type, severity, category,
                         title, description, isms_control, collected_at, hash)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, ("browser", r["browser"], r["severity"],
                          "browser",
                          f"[{r['browser']}] {r['url'][:80]}",
                          r["threat_desc"] or "",
                          "2.9.1", r["collected_at"] or r["visit_time"], h))
                    if dst.execute("SELECT changes()").fetchone()[0]:
                        inserted += 1
                except sqlite3.Error:
                    pass
            dst.commit()
            dst.close()
            return inserted
        except Exception:
            return 0

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def unified_stats(self) -> Dict:
        """통합 통계"""
        if not os.path.exists(self.unified_db):
            return {}
        try:
            conn = sqlite3.connect(self.unified_db)
            total = conn.execute(
                "SELECT COUNT(*) FROM unified_findings"
            ).fetchone()[0]
            by_sev = {r[0]: r[1] for r in conn.execute(
                "SELECT severity, COUNT(*) FROM unified_findings "
                "GROUP BY severity")}
            by_src = {r[0]: r[1] for r in conn.execute(
                "SELECT source_db, COUNT(*) FROM unified_findings "
                "GROUP BY source_db")}
            recent = conn.execute("""
                SELECT severity, source_type, title, collected_at
                FROM unified_findings
                WHERE severity IN ('CRITICAL','HIGH')
                ORDER BY collected_at DESC LIMIT 20
            """).fetchall()
            conn.close()
            return {
                "total": total,
                "by_severity": by_sev,
                "by_source": by_src,
                "recent_critical": [dict(zip(
                    ["severity","source_type","title","collected_at"], r
                )) for r in recent],
            }
        except Exception:
            return {}

    # ── 데이터 보존 정책 ──────────────────────────────────────────────────────
    def apply_retention(self) -> Dict:
        """오래된 데이터 삭제 (보존 기간 초과 항목)"""
        deleted = {}

        # 솔루션 DB — LOW/INFO 3개월 이상
        if os.path.exists(self.solution_db):
            try:
                conn = sqlite3.connect(self.solution_db)
                result = conn.execute("""
                    DELETE FROM solution_findings
                    WHERE severity IN ('LOW','INFO')
                    AND collected_at < datetime('now', '-90 days')
                """)
                deleted["solution_low"] = result.rowcount
                conn.commit()
                conn.close()
            except Exception:
                pass

        # 브라우저 DB — 1개월 이상
        if os.path.exists(self.browser_db):
            try:
                conn = sqlite3.connect(self.browser_db)
                result = conn.execute("""
                    DELETE FROM browser_history
                    WHERE collected_at < datetime('now', '-30 days')
                    AND severity = 'INFO'
                """)
                deleted["browser_info"] = result.rowcount
                conn.commit()
                conn.close()
            except Exception:
                pass

        # 통합 DB VACUUM
        if os.path.exists(self.unified_db):
            try:
                conn = sqlite3.connect(self.unified_db)
                conn.execute("VACUUM")
                conn.close()
            except Exception:
                pass

        conn = sqlite3.connect(self.unified_db)
        conn.execute("""
            INSERT INTO retention_log (table_name, deleted, run_at)
            VALUES (?,?,?)
        """, ("all", sum(deleted.values()),
              datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

        return {"deleted": deleted,
                "run_at": datetime.now(timezone.utc).isoformat()}

    # ── 압축 백업 ─────────────────────────────────────────────────────────────
    def backup(self, backup_dir: str = None) -> str:
        """모든 DB를 압축 백업"""
        backup_dir = Path(backup_dir or str(self.base_dir / "backups"))
        backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = str(backup_dir / f"forensic_backup_{ts}.tar.gz")

        import tarfile
        with tarfile.open(backup_path, "w:gz") as tar:
            for db_file in [self.os_db, self.browser_db,
                            self.solution_db, self.unified_db]:
                if os.path.exists(db_file):
                    tar.add(db_file, arcname=os.path.basename(db_file))

        size = os.path.getsize(backup_path)
        conn = sqlite3.connect(self.unified_db)
        conn.execute("""
            INSERT INTO backup_log (backup_path, size_bytes, created_at)
            VALUES (?,?,?)
        """, (backup_path, size, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        conn.close()

        logger.info("[DB] 백업 완료: %s (%d bytes)", backup_path, size)
        return backup_path

    # ── 내보내기 ──────────────────────────────────────────────────────────────
    def export_json(self, output_path: str,
                    min_severity: str = "HIGH") -> str:
        """JSON 내보내기"""
        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        min_rank = sev_rank.get(min_severity, 1)

        if not os.path.exists(self.unified_db):
            self.sync_all()

        conn = sqlite3.connect(self.unified_db)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM unified_findings
            ORDER BY severity, collected_at DESC
        """).fetchall()
        conn.close()

        findings = [dict(r) for r in rows
                    if sev_rank.get(r["severity"],4) <= min_rank]

        export_data = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool":         "NextSAST-v7.1-Forensic",
            "total":        len(findings),
            "findings":     findings,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export_data, f, ensure_ascii=False, indent=2)
        return output_path

    def export_csv(self, output_path: str) -> str:
        """CSV 내보내기"""
        if not os.path.exists(self.unified_db):
            self.sync_all()

        conn = sqlite3.connect(self.unified_db)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT severity, source_db, source_type, category,
                   title, description, isms_control, collected_at
            FROM unified_findings
            ORDER BY severity, collected_at DESC
        """).fetchall()
        conn.close()

        with open(output_path, "w", newline="",
                  encoding="utf-8-sig") as f:  # BOM for Excel
            writer = csv.DictWriter(f, fieldnames=[
                "severity","source_db","source_type","category",
                "title","description","isms_control","collected_at"
            ])
            writer.writeheader()
            for r in rows:
                writer.writerow(dict(r))
        return output_path

    def db_sizes(self) -> Dict:
        """모든 DB 파일 크기"""
        sizes = {}
        for name, path in [
            ("os_db",       self.os_db),
            ("browser_db",  self.browser_db),
            ("solution_db", self.solution_db),
            ("unified_db",  self.unified_db),
        ]:
            if os.path.exists(path):
                sizes[name] = os.path.getsize(path)
        return sizes
