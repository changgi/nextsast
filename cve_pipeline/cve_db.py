"""
cve_db.py — NextSAST v7.1 로컬 CVE 데이터베이스
SQLite 기반 전체 CVE 저장소 + 증분 업데이트 지원

기획서 섹션 2 구현:
  - NVD 337,283개+ CVE 전체 저장
  - CISA KEV 1,540개+ 실제 악용 CVE 연동
  - EPSS 악용 예측 점수 동기화
  - GitHub Advisory / OSV 생태계 데이터
  - 오프라인 완전 운용 가능
"""
from __future__ import annotations
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, List


DB_PATH = Path(__file__).parent.parent / "data" / "nextsast_cve.db"


def get_connection(db_path: str = None) -> sqlite3.Connection:
    path = Path(db_path or DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=10000")
    return conn


def init_db(db_path: str = None):
    """DB 스키마 초기화 - 전체 CVE 저장 구조"""
    conn = get_connection(db_path)
    conn.executescript("""
    -- ══════════════════════════════════════════════════
    -- 핵심 CVE 테이블 (NVD API v2 전체 동기화)
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS cve (
        cve_id          TEXT PRIMARY KEY,
        source_id       TEXT,                   -- NVD/GHSA/OSV
        status          TEXT DEFAULT 'Analyzed',
        description_en  TEXT,
        description_ko  TEXT,

        -- CVSS v3.1
        cvss_v3_score   REAL DEFAULT 0.0,
        cvss_v3_vector  TEXT,
        cvss_v3_severity TEXT,                  -- CRITICAL/HIGH/MEDIUM/LOW

        -- CVSS v2 (레거시)
        cvss_v2_score   REAL DEFAULT 0.0,

        -- EPSS (매일 갱신)
        epss_score      REAL DEFAULT 0.0,       -- 0.0 ~ 1.0 악용 예측 확률
        epss_percentile REAL DEFAULT 0.0,
        epss_updated    TEXT,

        -- CISA KEV
        is_kev          INTEGER DEFAULT 0,      -- 1=KEV 등재
        kev_date_added  TEXT,
        kev_ransomware  TEXT,                   -- Known/Unknown
        kev_due_date    TEXT,
        kev_action      TEXT,

        -- 위협 컨텍스트
        cwe_ids         TEXT,                   -- JSON 배열 ["CWE-89","CWE-79"]
        cpe_matches     TEXT,                   -- JSON 배열
        references_json TEXT,                   -- JSON 배열

        -- 타임스탬프
        published       TEXT,
        last_modified   TEXT,
        nvd_last_sync   TEXT,

        -- 3차원 리스크 점수 (계산된 값)
        risk_score      REAL DEFAULT 0.0,       -- 융합 우선순위 점수
        risk_tier       TEXT DEFAULT 'DEFER',   -- IMMINENT/HIGH/MONITOR/DEFER
        asset_weight    REAL DEFAULT 3.0,       -- 자산 중요도 가중치

        -- 소스
        data_source     TEXT DEFAULT 'NVD'      -- NVD/KEV/GHSA/OSV
    );

    -- ══════════════════════════════════════════════════
    -- CISA KEV 전용 테이블 (상세 정보)
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS kev (
        cve_id              TEXT PRIMARY KEY,
        vendor_project      TEXT,
        product             TEXT,
        vulnerability_name  TEXT,
        date_added          TEXT,
        short_description   TEXT,
        required_action     TEXT,
        due_date            TEXT,
        known_ransomware    TEXT,
        notes               TEXT,
        cwes                TEXT,
        FOREIGN KEY(cve_id) REFERENCES cve(cve_id)
    );

    -- ══════════════════════════════════════════════════
    -- GitHub Advisory Database (GHSA)
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS ghsa (
        ghsa_id         TEXT PRIMARY KEY,
        cve_id          TEXT,
        summary         TEXT,
        severity        TEXT,
        ecosystem       TEXT,           -- npm/PyPI/Maven/Go/Rust
        package_name    TEXT,
        vulnerable_range TEXT,
        patched_version TEXT,
        published       TEXT,
        updated         TEXT,
        FOREIGN KEY(cve_id) REFERENCES cve(cve_id)
    );

    -- ══════════════════════════════════════════════════
    -- OSV 데이터베이스
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS osv (
        osv_id          TEXT PRIMARY KEY,
        cve_id          TEXT,
        ecosystem       TEXT,
        package_name    TEXT,
        introduced      TEXT,           -- 취약점 도입 커밋
        fixed           TEXT,           -- 수정 커밋/버전
        severity        TEXT,
        published       TEXT,
        modified        TEXT,
        FOREIGN KEY(cve_id) REFERENCES cve(cve_id)
    );

    -- ══════════════════════════════════════════════════
    -- VEX (Vulnerability Exploitability eXchange)
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS vex (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id          TEXT NOT NULL,
        project_id      TEXT NOT NULL,
        state           TEXT NOT NULL,  -- exploitable/not_affected/in_triage/resolved
        justification   TEXT,           -- vulnerable_code_not_in_execute_path 등
        response        TEXT,           -- JSON 배열
        detail          TEXT,
        analyst_id      TEXT,
        created_at      TEXT,
        updated_at      TEXT,
        approved_by     TEXT,
        approved_at     TEXT,
        UNIQUE(cve_id, project_id)
    );

    -- ══════════════════════════════════════════════════
    -- 동기화 메타데이터 (증분 업데이트 이력)
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS sync_meta (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        source          TEXT NOT NULL,  -- NVD/KEV/GHSA/OSV/EPSS
        sync_type       TEXT NOT NULL,  -- FULL/INCREMENTAL
        started_at      TEXT,
        completed_at    TEXT,
        records_fetched INTEGER DEFAULT 0,
        records_updated INTEGER DEFAULT 0,
        last_mod_date   TEXT,           -- 마지막 수집 기준 날짜 (증분용)
        status          TEXT DEFAULT 'RUNNING',  -- RUNNING/SUCCESS/ERROR
        error_message   TEXT
    );

    -- ══════════════════════════════════════════════════
    -- 스캔 결과 + CVE 매칭 이력
    -- ══════════════════════════════════════════════════
    CREATE TABLE IF NOT EXISTS scan_cve_match (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id         TEXT NOT NULL,
        project_id      TEXT,
        cve_id          TEXT NOT NULL,
        package_name    TEXT,
        package_version TEXT,
        file_path       TEXT,
        match_source    TEXT,           -- NVD/GHSA/OSV
        risk_tier       TEXT,
        detected_at     TEXT,
        FOREIGN KEY(cve_id) REFERENCES cve(cve_id)
    );

    -- ══════════════════════════════════════════════════
    -- 인덱스 (성능 최적화)
    -- ══════════════════════════════════════════════════
    CREATE INDEX IF NOT EXISTS idx_cve_severity   ON cve(cvss_v3_severity);
    CREATE INDEX IF NOT EXISTS idx_cve_kev        ON cve(is_kev);
    CREATE INDEX IF NOT EXISTS idx_cve_epss       ON cve(epss_score);
    CREATE INDEX IF NOT EXISTS idx_cve_risk_tier  ON cve(risk_tier);
    CREATE INDEX IF NOT EXISTS idx_cve_modified   ON cve(last_modified);
    CREATE INDEX IF NOT EXISTS idx_cve_published  ON cve(published);
    CREATE INDEX IF NOT EXISTS idx_ghsa_pkg       ON ghsa(ecosystem, package_name);
    CREATE INDEX IF NOT EXISTS idx_osv_pkg        ON osv(ecosystem, package_name);
    CREATE INDEX IF NOT EXISTS idx_vex_project    ON vex(project_id, cve_id);
    CREATE INDEX IF NOT EXISTS idx_match_scan     ON scan_cve_match(scan_id);
    """)
    conn.commit()
    conn.close()
    print(f"  ✅ CVE DB 초기화 완료: {DB_PATH}")


class CVEDatabase:
    """CVE 데이터베이스 CRUD + 쿼리 엔진"""

    def __init__(self, db_path: str = None):
        self.db_path = db_path or str(DB_PATH)
        init_db(self.db_path)
        self._conn = get_connection(self.db_path)

    def upsert_cve(self, cve_data: Dict) -> bool:
        """CVE 레코드 삽입/갱신 (UPSERT)"""
        try:
            self._conn.execute("""
                INSERT INTO cve (
                    cve_id, source_id, status, description_en,
                    cvss_v3_score, cvss_v3_vector, cvss_v3_severity,
                    cvss_v2_score, cwe_ids, cpe_matches, references_json,
                    published, last_modified, nvd_last_sync, data_source
                ) VALUES (
                    :cve_id, :source_id, :status, :description_en,
                    :cvss_v3_score, :cvss_v3_vector, :cvss_v3_severity,
                    :cvss_v2_score, :cwe_ids, :cpe_matches, :references_json,
                    :published, :last_modified, :nvd_last_sync, :data_source
                )
                ON CONFLICT(cve_id) DO UPDATE SET
                    status          = excluded.status,
                    description_en  = excluded.description_en,
                    cvss_v3_score   = excluded.cvss_v3_score,
                    cvss_v3_vector  = excluded.cvss_v3_vector,
                    cvss_v3_severity= excluded.cvss_v3_severity,
                    cvss_v2_score   = excluded.cvss_v2_score,
                    cwe_ids         = excluded.cwe_ids,
                    cpe_matches     = excluded.cpe_matches,
                    references_json = excluded.references_json,
                    last_modified   = excluded.last_modified,
                    nvd_last_sync   = excluded.nvd_last_sync
            """, cve_data)
            return True
        except Exception:
            return False

    def upsert_kev(self, kev_data: Dict) -> bool:
        """KEV 레코드 삽입/갱신 + CVE 테이블 KEV 플래그 업데이트"""
        try:
            self._conn.execute("""
                INSERT INTO kev (
                    cve_id, vendor_project, product, vulnerability_name,
                    date_added, short_description, required_action,
                    due_date, known_ransomware, notes, cwes
                ) VALUES (
                    :cve_id, :vendor_project, :product, :vulnerability_name,
                    :date_added, :short_description, :required_action,
                    :due_date, :known_ransomware, :notes, :cwes
                )
                ON CONFLICT(cve_id) DO UPDATE SET
                    date_added        = excluded.date_added,
                    required_action   = excluded.required_action,
                    due_date          = excluded.due_date,
                    known_ransomware  = excluded.known_ransomware
            """, kev_data)
            # CVE 테이블 KEV 플래그 업데이트
            self._conn.execute("""
                UPDATE cve SET
                    is_kev         = 1,
                    kev_date_added = :date_added,
                    kev_ransomware = :known_ransomware,
                    kev_due_date   = :due_date,
                    kev_action     = :required_action,
                    risk_tier      = 'IMMINENT'
                WHERE cve_id = :cve_id
            """, kev_data)
            return True
        except Exception:
            return False

    def update_epss(self, cve_id: str, score: float, percentile: float) -> bool:
        """EPSS 점수 갱신"""
        now = datetime.now(timezone.utc).isoformat()
        try:
            self._conn.execute("""
                UPDATE cve SET
                    epss_score      = ?,
                    epss_percentile = ?,
                    epss_updated    = ?
                WHERE cve_id = ?
            """, (score, percentile, now, cve_id))
            return True
        except Exception:
            return False

    def compute_risk_scores(self, asset_weight: float = 3.0):
        """
        3차원 리스크 점수 일괄 계산
        기획서 섹션 3.2 수식 구현:
          RiskScore = (CVSS × w1) + (EPSS×100 × w2) + (KEV_flag × w3) + Asset_Weight × w4
        """
        rows = self._conn.execute("""
            SELECT cve_id, cvss_v3_score, epss_score, is_kev, kev_ransomware
            FROM cve
        """).fetchall()

        updated = 0
        for row in rows:
            cvss  = float(row["cvss_v3_score"] or 0)
            epss  = float(row["epss_score"] or 0)
            is_kev= int(row["is_kev"] or 0)
            ransom= 1.0 if (row["kev_ransomware"] or "").lower() == "known" else 0.0

            # 3차원 융합 공식
            # w1=0.30(CVSS), w2=0.30(EPSS), w3=0.25(KEV), w4=0.15(Asset)
            score = (
                cvss  * 0.30 +
                min(epss * 100, 10) * 0.30 +
                (10.0 if is_kev else 0) * 0.25 +
                (5.0 if ransom else 0) * 0.10 +
                asset_weight * 0.15
            )

            # 의사결정 트리 (기획서 3.2)
            if is_kev or ransom:
                tier = "IMMINENT"
            elif epss >= 0.088 and cvss >= 7.0:
                tier = "HIGH"
            elif epss >= 0.088 or cvss >= 7.0:
                tier = "MONITOR"
            else:
                tier = "DEFER"

            self._conn.execute("""
                UPDATE cve SET risk_score=?, risk_tier=?, asset_weight=?
                WHERE cve_id=?
            """, (round(score, 4), tier, asset_weight, row["cve_id"]))
            updated += 1

        self._conn.commit()
        return updated

    def get_stats(self) -> Dict:
        """DB 통계 조회"""
        r = {}
        r["total_cve"]      = self._conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
        r["total_kev"]      = self._conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
        r["total_ghsa"]     = self._conn.execute("SELECT COUNT(*) FROM ghsa").fetchone()[0]
        r["total_osv"]      = self._conn.execute("SELECT COUNT(*) FROM osv").fetchone()[0]
        r["imminent"]       = self._conn.execute("SELECT COUNT(*) FROM cve WHERE risk_tier='IMMINENT'").fetchone()[0]
        r["high_priority"]  = self._conn.execute("SELECT COUNT(*) FROM cve WHERE risk_tier='HIGH'").fetchone()[0]
        r["critical_count"] = self._conn.execute("SELECT COUNT(*) FROM cve WHERE cvss_v3_severity='CRITICAL'").fetchone()[0]
        r["high_count"]     = self._conn.execute("SELECT COUNT(*) FROM cve WHERE cvss_v3_severity='HIGH'").fetchone()[0]
        r["kev_count"]      = self._conn.execute("SELECT COUNT(*) FROM cve WHERE is_kev=1").fetchone()[0]

        last_sync = self._conn.execute("""
            SELECT source, completed_at, records_fetched
            FROM sync_meta
            WHERE status='SUCCESS'
            ORDER BY completed_at DESC LIMIT 5
        """).fetchall()
        r["last_syncs"] = [dict(row) for row in last_sync]
        return r

    def search_cve(
        self,
        severity: str = None,
        is_kev: bool = None,
        epss_min: float = None,
        risk_tier: str = None,
        package: str = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict]:
        """CVE 검색 쿼리"""
        conditions = []
        params = []
        if severity:
            conditions.append("c.cvss_v3_severity = ?")
            params.append(severity.upper())
        if is_kev is not None:
            conditions.append("c.is_kev = ?")
            params.append(1 if is_kev else 0)
        if epss_min is not None:
            conditions.append("c.epss_score >= ?")
            params.append(epss_min)
        if risk_tier:
            conditions.append("c.risk_tier = ?")
            params.append(risk_tier.upper())
        if package:
            conditions.append("""
                (EXISTS (SELECT 1 FROM ghsa g WHERE g.cve_id=c.cve_id AND g.package_name LIKE ?)
                 OR EXISTS (SELECT 1 FROM osv o WHERE o.cve_id=c.cve_id AND o.package_name LIKE ?))
            """)
            params.extend([f"%{package}%", f"%{package}%"])

        where = " AND ".join(conditions) if conditions else "1=1"
        sql = f"""
            SELECT c.*, k.vendor_project, k.product, k.vulnerability_name,
                   k.required_action, k.known_ransomware
            FROM cve c
            LEFT JOIN kev k ON c.cve_id = k.cve_id
            WHERE {where}
            ORDER BY c.risk_score DESC, c.cvss_v3_score DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])
        rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_cve(self, cve_id: str) -> Optional[Dict]:
        """단일 CVE 상세 조회"""
        row = self._conn.execute("""
            SELECT c.*, k.vendor_project, k.product, k.vulnerability_name,
                   k.required_action, k.due_date, k.known_ransomware, k.notes
            FROM cve c
            LEFT JOIN kev k ON c.cve_id = k.cve_id
            WHERE c.cve_id = ?
        """, (cve_id,)).fetchone()
        return dict(row) if row else None

    def begin_sync(self, source: str, sync_type: str) -> int:
        """동기화 시작 기록"""
        now = datetime.now(timezone.utc).isoformat()
        cur = self._conn.execute("""
            INSERT INTO sync_meta (source, sync_type, started_at, status)
            VALUES (?, ?, ?, 'RUNNING')
        """, (source, sync_type, now))
        self._conn.commit()
        return cur.lastrowid

    def finish_sync(
        self, sync_id: int, fetched: int, updated: int,
        last_mod: str = None, error: str = None
    ):
        """동기화 완료 기록"""
        now = datetime.now(timezone.utc).isoformat()
        status = "ERROR" if error else "SUCCESS"
        self._conn.execute("""
            UPDATE sync_meta SET
                completed_at    = ?,
                records_fetched = ?,
                records_updated = ?,
                last_mod_date   = ?,
                status          = ?,
                error_message   = ?
            WHERE id = ?
        """, (now, fetched, updated, last_mod, status, error, sync_id))
        self._conn.commit()

    def get_last_sync_date(self, source: str) -> Optional[str]:
        """마지막 성공 동기화 날짜 조회 (증분 업데이트용)"""
        row = self._conn.execute("""
            SELECT last_mod_date FROM sync_meta
            WHERE source=? AND status='SUCCESS' AND last_mod_date IS NOT NULL
            ORDER BY completed_at DESC LIMIT 1
        """, (source,)).fetchone()
        return row["last_mod_date"] if row else None

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


# ─── KISA 확장 컬럼 마이그레이션 ─────────────────────────────────────────
KISA_ALTER_STMTS = [
    "ALTER TABLE cve ADD COLUMN kisa_notice_id TEXT DEFAULT ''",
    "ALTER TABLE cve ADD COLUMN kisa_pub_date TEXT DEFAULT ''",
    "ALTER TABLE cve ADD COLUMN kisa_urgency TEXT DEFAULT ''",
    "ALTER TABLE cve ADD COLUMN kr_impact_score INTEGER DEFAULT 0",
    "ALTER TABLE cve ADD COLUMN kr_risk_score REAL DEFAULT 0.0",
]

def migrate_kisa(conn: sqlite3.Connection):
    """cve 테이블에 KISA 컬럼 추가 (없으면)"""
    existing = {row[1] for row in conn.execute("PRAGMA table_info(cve)").fetchall()}
    for stmt in KISA_ALTER_STMTS:
        col = stmt.split("ADD COLUMN ")[1].split()[0]
        if col not in existing:
            try:
                conn.execute(stmt)
            except Exception:
                pass
    conn.commit()
