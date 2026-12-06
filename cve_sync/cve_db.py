"""
cve_db.py — CVE 마스터 데이터베이스 (SQLite)
전체 337,283+ CVE 영구 보관 + 증분 업데이트 상태 추적
"""
import sqlite3
import json
import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = Path(__file__).parent.parent / "data" / "cve_master.db"


class CVEDatabase:
    """
    CVE 마스터 DB — 전체 NVD/KEV/GHSA/OSV/EPSS 데이터 통합 저장소
    최초 전체 동기화 후 증분 업데이트만 수행 (속도 최적화)
    """

    SCHEMA_VERSION = 6  # v6.0

    def __init__(self, db_path: str = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: Optional[sqlite3.Connection] = None
        self._init_db()

    # ── 연결 ──────────────────────────────────────────────────────
    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA cache_size=-64000")   # 64MB 캐시
        return self._conn

    def close(self):
        if self._conn:
            self._conn.close()
            self._conn = None

    # ── 스키마 초기화 ─────────────────────────────────────────────
    def _init_db(self):
        conn = self._get_conn()
        conn.executescript("""
        -- 스키마 버전 관리
        CREATE TABLE IF NOT EXISTS schema_meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        -- ─── 핵심: CVE 마스터 테이블 ─────────────────────────────
        CREATE TABLE IF NOT EXISTS cves (
            cve_id          TEXT PRIMARY KEY,  -- CVE-YYYY-NNNNN
            source          TEXT DEFAULT 'NVD', -- NVD|GHSA|OSV
            state           TEXT DEFAULT 'ANALYZED', -- ANALYZED|AWAITING_ANALYSIS|MODIFIED|REJECTED
            description     TEXT,
            cvss_v3_score   REAL DEFAULT 0.0,
            cvss_v3_vector  TEXT,
            cvss_v2_score   REAL DEFAULT 0.0,
            cvss_severity   TEXT,  -- CRITICAL|HIGH|MEDIUM|LOW|NONE
            cwe_ids         TEXT,  -- JSON 배열 ["CWE-89","CWE-79"]
            cpe_match_json  TEXT,  -- JSON: 영향받는 소프트웨어 목록
            references_json TEXT,  -- JSON: 참조 URL 목록
            published       TEXT,  -- ISO-8601
            last_modified   TEXT,  -- ISO-8601
            -- CISA KEV 필드
            kev_flag        INTEGER DEFAULT 0, -- 1=KEV 등재
            kev_date_added  TEXT,
            kev_due_date    TEXT,
            kev_ransomware  TEXT,  -- 랜섬웨어 캠페인 악용 여부
            kev_action      TEXT,  -- 조치 지침
            -- EPSS 필드 (매일 갱신)
            epss_score      REAL DEFAULT 0.0,  -- 0.0~1.0
            epss_percentile REAL DEFAULT 0.0,  -- 백분위
            epss_updated    TEXT,  -- 마지막 EPSS 갱신일
            -- GHSA 필드
            ghsa_id         TEXT,
            ghsa_ecosystem  TEXT,  -- npm|PyPI|Maven|Go|Rust 등
            ghsa_package    TEXT,
            -- NIST LEV 추정값
            lev_score       REAL DEFAULT 0.0,  -- 0.0~1.0
            -- NextSAST 내부 필드
            nextsast_priority TEXT DEFAULT 'DEFER', -- IMMINENT|HIGH|MONITOR|DEFER
            nextsast_risk_score REAL DEFAULT 0.0,
            row_updated     TEXT DEFAULT (datetime('now'))
        );

        -- CVE 인덱스 (검색 성능 최적화)
        CREATE INDEX IF NOT EXISTS idx_cves_severity   ON cves(cvss_severity);
        CREATE INDEX IF NOT EXISTS idx_cves_kev        ON cves(kev_flag);
        CREATE INDEX IF NOT EXISTS idx_cves_epss       ON cves(epss_score);
        CREATE INDEX IF NOT EXISTS idx_cves_modified   ON cves(last_modified);
        CREATE INDEX IF NOT EXISTS idx_cves_priority   ON cves(nextsast_priority);
        CREATE INDEX IF NOT EXISTS idx_cves_ecosystem  ON cves(ghsa_ecosystem);

        -- ─── CPE 매핑 테이블 (버전 범위 정밀 매칭) ────────────────
        CREATE TABLE IF NOT EXISTS cpe_matches (
            match_id        TEXT PRIMARY KEY,
            cve_id          TEXT NOT NULL REFERENCES cves(cve_id),
            cpe_uri         TEXT NOT NULL,   -- cpe:2.3:a:vendor:product:...
            vendor          TEXT,
            product         TEXT,
            version_start_incl TEXT,
            version_start_excl TEXT,
            version_end_incl   TEXT,
            version_end_excl   TEXT,
            vulnerable      INTEGER DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_cpe_cve    ON cpe_matches(cve_id);
        CREATE INDEX IF NOT EXISTS idx_cpe_vendor ON cpe_matches(vendor, product);

        -- ─── 동기화 상태 추적 (증분 업데이트 핵심) ─────────────────
        CREATE TABLE IF NOT EXISTS sync_state (
            source           TEXT PRIMARY KEY, -- NVD|KEV|GHSA|OSV|EPSS
            last_sync_time   TEXT,             -- 마지막 성공 동기화 시각 (ISO-8601 UTC)
            last_sync_count  INTEGER DEFAULT 0,-- 마지막 동기화에서 처리된 레코드 수
            total_records    INTEGER DEFAULT 0,-- 전체 저장된 레코드 수
            full_sync_done   INTEGER DEFAULT 0,-- 전체 동기화 완료 여부 (1=완료)
            full_sync_time   TEXT,             -- 전체 동기화 완료 시각
            next_sync_time   TEXT,             -- 다음 예약 동기화 시각
            error_count      INTEGER DEFAULT 0,
            last_error       TEXT
        );

        -- ─── 동기화 이력 로그 ────────────────────────────────────
        CREATE TABLE IF NOT EXISTS sync_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            source      TEXT NOT NULL,
            sync_type   TEXT NOT NULL,  -- FULL|INCREMENTAL|KEV|EPSS|GHSA|OSV
            started_at  TEXT NOT NULL,
            finished_at TEXT,
            records_new INTEGER DEFAULT 0,
            records_upd INTEGER DEFAULT 0,
            records_skip INTEGER DEFAULT 0,
            status      TEXT DEFAULT 'RUNNING', -- RUNNING|SUCCESS|FAILED
            error_msg   TEXT,
            window_from TEXT,  -- 증분: 시작 날짜
            window_to   TEXT   -- 증분: 종료 날짜
        );

        -- ─── VEX 예외처리 테이블 ─────────────────────────────────
        CREATE TABLE IF NOT EXISTS vex_records (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id          TEXT NOT NULL,
            project         TEXT,
            component       TEXT,
            state           TEXT NOT NULL, -- exploitable|not_affected|in_triage|resolved
            justification   TEXT,          -- vulnerable_code_not_in_execute_path 등
            response        TEXT,          -- JSON 배열
            detail          TEXT,
            analyst         TEXT,
            created_at      TEXT DEFAULT (datetime('now')),
            updated_at      TEXT DEFAULT (datetime('now')),
            UNIQUE(cve_id, project, component)
        );

        -- ─── SBOM 아티팩트 추적 ───────────────────────────────────
        CREATE TABLE IF NOT EXISTS sbom_artifacts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            project     TEXT NOT NULL,
            version     TEXT,
            git_hash    TEXT,
            sbom_json   TEXT,  -- CycloneDX JSON
            generated_at TEXT DEFAULT (datetime('now')),
            cve_count   INTEGER DEFAULT 0,
            risk_score  REAL DEFAULT 0.0
        );
        """)
        conn.commit()

        # 스키마 버전 기록
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta VALUES (?,?)",
            ("schema_version", str(self.SCHEMA_VERSION))
        )
        conn.commit()
        logger.debug(f"CVE DB 초기화 완료: {self.db_path}")

    # ── CVE CRUD ──────────────────────────────────────────────────
    def upsert_cve(self, record: Dict[str, Any]) -> str:
        """CVE 삽입 또는 갱신. 반환: 'new'|'updated'|'skip'"""
        conn = self._get_conn()
        cve_id = record.get("cve_id", "")
        if not cve_id:
            return "skip"

        existing = conn.execute(
            "SELECT last_modified FROM cves WHERE cve_id=?", (cve_id,)
        ).fetchone()

        if existing:
            if existing["last_modified"] == record.get("last_modified"):
                return "skip"
            conn.execute("""
                UPDATE cves SET
                    state=:state, description=:description,
                    cvss_v3_score=:cvss_v3_score, cvss_v3_vector=:cvss_v3_vector,
                    cvss_v2_score=:cvss_v2_score, cvss_severity=:cvss_severity,
                    cwe_ids=:cwe_ids, cpe_match_json=:cpe_match_json,
                    references_json=:references_json, last_modified=:last_modified,
                    kev_flag=:kev_flag, epss_score=:epss_score,
                    nextsast_priority=:nextsast_priority,
                    nextsast_risk_score=:nextsast_risk_score,
                    row_updated=datetime('now')
                WHERE cve_id=:cve_id
            """, record)
            conn.commit()
            return "updated"
        else:
            cols = [
                "cve_id","source","state","description",
                "cvss_v3_score","cvss_v3_vector","cvss_v2_score","cvss_severity",
                "cwe_ids","cpe_match_json","references_json","published","last_modified",
                "kev_flag","ghsa_id","ghsa_ecosystem","ghsa_package",
                "epss_score","epss_percentile","nextsast_priority","nextsast_risk_score"
            ]
            placeholders = ",".join(f":{c}" for c in cols)
            conn.execute(
                f"INSERT OR IGNORE INTO cves ({','.join(cols)}) VALUES ({placeholders})",
                {c: record.get(c) for c in cols}
            )
            conn.commit()
            return "new"

    def bulk_upsert_cves(self, records: List[Dict]) -> Dict[str, int]:
        """배치 upsert — 페이지네이션 청크 처리용"""
        counts = {"new": 0, "updated": 0, "skip": 0}
        for r in records:
            result = self.upsert_cve(r)
            counts[result] += 1
        return counts

    def update_kev_flag(self, cve_id: str, kev_data: Dict):
        """CISA KEV 플래그 업데이트"""
        self._get_conn().execute("""
            UPDATE cves SET
                kev_flag=1,
                kev_date_added=:date_added,
                kev_due_date=:due_date,
                kev_ransomware=:ransomware,
                kev_action=:action,
                nextsast_priority='IMMINENT',
                row_updated=datetime('now')
            WHERE cve_id=:cve_id
        """, {
            "cve_id": cve_id,
            "date_added": kev_data.get("dateAdded"),
            "due_date": kev_data.get("dueDate"),
            "ransomware": kev_data.get("knownRansomwareCampaignUse","Unknown"),
            "action": kev_data.get("requiredAction","")
        })
        self._get_conn().commit()

    def update_epss(self, cve_id: str, score: float, percentile: float):
        """EPSS 점수 업데이트 (매일 갱신)"""
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._get_conn().execute("""
            UPDATE cves SET
                epss_score=?, epss_percentile=?, epss_updated=?,
                row_updated=datetime('now')
            WHERE cve_id=?
        """, (score, percentile, today, cve_id))
        self._get_conn().commit()

    def update_priority(self, cve_id: str, priority: str, risk_score: float):
        self._get_conn().execute("""
            UPDATE cves SET nextsast_priority=?, nextsast_risk_score=?,
                row_updated=datetime('now')
            WHERE cve_id=?
        """, (priority, risk_score, cve_id))
        self._get_conn().commit()

    # ── 동기화 상태 관리 (증분 업데이트 핵심) ─────────────────────
    def get_sync_state(self, source: str) -> Dict:
        row = self._get_conn().execute(
            "SELECT * FROM sync_state WHERE source=?", (source,)
        ).fetchone()
        return dict(row) if row else {}

    def set_sync_state(self, source: str, **kwargs):
        existing = self.get_sync_state(source)
        if existing:
            sets = ", ".join(f"{k}=:{k}" for k in kwargs)
            self._get_conn().execute(
                f"UPDATE sync_state SET {sets} WHERE source=:source",
                {"source": source, **kwargs}
            )
        else:
            kwargs["source"] = source
            cols = ",".join(kwargs.keys())
            phs  = ",".join(f":{k}" for k in kwargs)
            self._get_conn().execute(
                f"INSERT INTO sync_state ({cols}) VALUES ({phs})", kwargs
            )
        self._get_conn().commit()

    def get_last_sync_time(self, source: str) -> Optional[str]:
        state = self.get_sync_state(source)
        return state.get("last_sync_time")

    def is_full_sync_done(self, source: str) -> bool:
        state = self.get_sync_state(source)
        return bool(state.get("full_sync_done", 0))

    def begin_sync_log(self, source: str, sync_type: str,
                       window_from: str = None, window_to: str = None) -> int:
        cur = self._get_conn().execute("""
            INSERT INTO sync_log (source, sync_type, started_at, window_from, window_to)
            VALUES (?,?,datetime('now'),?,?)
        """, (source, sync_type, window_from, window_to))
        self._get_conn().commit()
        return cur.lastrowid

    def finish_sync_log(self, log_id: int, status: str,
                        new: int = 0, upd: int = 0, skip: int = 0, error: str = None):
        self._get_conn().execute("""
            UPDATE sync_log SET
                finished_at=datetime('now'), status=?,
                records_new=?, records_upd=?, records_skip=?, error_msg=?
            WHERE id=?
        """, (status, new, upd, skip, error, log_id))
        self._get_conn().commit()

    # ── 조회 API ──────────────────────────────────────────────────
    def get_cve(self, cve_id: str) -> Optional[Dict]:
        row = self._get_conn().execute(
            "SELECT * FROM cves WHERE cve_id=?", (cve_id,)
        ).fetchone()
        return dict(row) if row else None

    def search_by_package(self, package: str, ecosystem: str = None) -> List[Dict]:
        """패키지명으로 CVE 검색 (SCA 통합용)"""
        q = "SELECT * FROM cves WHERE ghsa_package LIKE ?"
        params: list = [f"%{package}%"]
        if ecosystem:
            q += " AND ghsa_ecosystem=?"
            params.append(ecosystem)
        q += " ORDER BY cvss_v3_score DESC LIMIT 200"
        rows = self._get_conn().execute(q, params).fetchall()
        return [dict(r) for r in rows]

    def get_kev_cves(self) -> List[Dict]:
        """KEV 등재 CVE 전체 (IMMINENT 우선순위)"""
        rows = self._get_conn().execute(
            "SELECT * FROM cves WHERE kev_flag=1 ORDER BY cvss_v3_score DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_high_epss_cves(self, threshold: float = 0.088) -> List[Dict]:
        """EPSS 임계치(0.088) 이상 CVE"""
        rows = self._get_conn().execute(
            "SELECT * FROM cves WHERE epss_score>=? ORDER BY epss_score DESC LIMIT 500",
            (threshold,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_imminent_cves(self) -> List[Dict]:
        """즉각 조치 필요 (Imminent Threat)"""
        rows = self._get_conn().execute(
            "SELECT * FROM cves WHERE nextsast_priority='IMMINENT' "
            "ORDER BY nextsast_risk_score DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    def count_by_priority(self) -> Dict[str, int]:
        rows = self._get_conn().execute(
            "SELECT nextsast_priority, COUNT(*) as cnt FROM cves GROUP BY nextsast_priority"
        ).fetchall()
        return {r["nextsast_priority"]: r["cnt"] for r in rows}

    def get_stats(self) -> Dict:
        conn = self._get_conn()
        total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        kev   = conn.execute("SELECT COUNT(*) FROM cves WHERE kev_flag=1").fetchone()[0]
        crit  = conn.execute("SELECT COUNT(*) FROM cves WHERE cvss_severity='CRITICAL'").fetchone()[0]
        high  = conn.execute("SELECT COUNT(*) FROM cves WHERE cvss_severity='HIGH'").fetchone()[0]
        epss_high = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE epss_score>=0.088"
        ).fetchone()[0]
        priority = self.count_by_priority()
        sync_states = {}
        for row in conn.execute("SELECT * FROM sync_state").fetchall():
            sync_states[row["source"]] = dict(row)
        return {
            "total_cves": total,
            "kev_count": kev,
            "critical_count": crit,
            "high_count": high,
            "high_epss_count": epss_high,
            "by_priority": priority,
            "sync_states": sync_states,
            "db_path": str(self.db_path),
        }

    # ── VEX 관리 ──────────────────────────────────────────────────
    def upsert_vex(self, cve_id: str, project: str, component: str,
                   state: str, justification: str = None,
                   response: list = None, detail: str = None,
                   analyst: str = "nextsast"):
        self._get_conn().execute("""
            INSERT INTO vex_records
                (cve_id,project,component,state,justification,response,detail,analyst,updated_at)
            VALUES (?,?,?,?,?,?,?,?,datetime('now'))
            ON CONFLICT(cve_id,project,component) DO UPDATE SET
                state=excluded.state, justification=excluded.justification,
                response=excluded.response, detail=excluded.detail,
                analyst=excluded.analyst, updated_at=datetime('now')
        """, (cve_id, project, component, state, justification,
              json.dumps(response or []), detail, analyst))
        self._get_conn().commit()

    def get_vex_record(self, cve_id: str, project: str = None) -> Optional[Dict]:
        if project:
            row = self._get_conn().execute(
                "SELECT * FROM vex_records WHERE cve_id=? AND project=?",
                (cve_id, project)
            ).fetchone()
        else:
            row = self._get_conn().execute(
                "SELECT * FROM vex_records WHERE cve_id=? LIMIT 1",
                (cve_id,)
            ).fetchone()
        return dict(row) if row else None

    def export_vex_audit_log(self) -> List[Dict]:
        rows = self._get_conn().execute(
            "SELECT * FROM vex_records ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]
