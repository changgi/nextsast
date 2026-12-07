"""
kisa_db.py — KISA 보호나라 전용 DB 스키마 + CRUD
  cve_db.py의 CVEDatabase에 KISA 테이블을 동적 확장
"""
from __future__ import annotations
import sqlite3, logging
from datetime import datetime, timezone
from typing import Dict, List

logger = logging.getLogger("nextsast.kisa_db")

# kisa_notice 테이블 DDL
KISA_DDL = """
CREATE TABLE IF NOT EXISTS kisa_notice (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ntt_id          TEXT NOT NULL,           -- 보호나라 게시글 ID
    channel         TEXT NOT NULL,           -- SECURITY_NOTICE / VULN_INFO 등
    channel_name    TEXT,                    -- 보안공지 / 취약점 정보 등
    title           TEXT,                    -- 게시글 제목
    link            TEXT,                    -- 원문 URL
    pub_date        TEXT,                    -- 게시일 (YYYY-MM-DD)
    priority        TEXT DEFAULT 'NORMAL',   -- CRITICAL/HIGH/MEDIUM/LOW/NORMAL
    urgency         TEXT DEFAULT 'NORMAL',   -- EMERGENCY/URGENT/NORMAL
    cve_ids         TEXT DEFAULT '',         -- comma-separated CVE IDs
    products        TEXT DEFAULT '',         -- comma-separated 영향 제품
    action          TEXT DEFAULT '',         -- 해결/조치 방안 요약
    description     TEXT DEFAULT '',         -- 공지 설명 요약
    refs            TEXT DEFAULT '',         -- 참고 URL 목록
    kr_impact_score INTEGER DEFAULT 0,       -- 한국영향도 0~10
    alert_level     TEXT DEFAULT '',         -- 경보단계 (경보단계 채널용)
    vuln_count      INTEGER DEFAULT 0,       -- CVE 포함 행 수
    rec_hash        TEXT,                    -- 변경 감지 해시
    fetched_at      TEXT,                    -- 수집 일시
    mapped_to_nvd   INTEGER DEFAULT 0,       -- NVD 교차 매핑 완료 여부
    UNIQUE(ntt_id, channel)
);

CREATE TABLE IF NOT EXISTS kisa_vuln_item (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    notice_id   INTEGER REFERENCES kisa_notice(id),
    ntt_id      TEXT,
    cve_id      TEXT,
    product     TEXT,
    vuln_name   TEXT,       -- 한국어 취약점 명칭
    created_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_kisa_vuln_cve ON kisa_vuln_item(cve_id);
CREATE INDEX IF NOT EXISTS idx_kisa_notice_date ON kisa_notice(pub_date DESC);
CREATE INDEX IF NOT EXISTS idx_kisa_notice_channel ON kisa_notice(channel);
CREATE INDEX IF NOT EXISTS idx_kisa_cve_ids ON kisa_notice(cve_ids);
"""

# 경보단계 이력 테이블 DDL
ALERT_DDL = """
CREATE TABLE IF NOT EXISTS cyber_alert (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    level       TEXT NOT NULL,          -- 정상/관심/주의/경계/심각
    level_num   INTEGER DEFAULT 0,      -- 0=정상 1=관심 2=주의 3=경계 4=심각
    title       TEXT,
    link        TEXT,
    pub_date    TEXT,
    created_at  TEXT
);
"""


class KISADatabase:
    """KISA 보호나라 DB — 파일 경로 기반 래퍼.

    이 모듈의 함수(get_notices · get_kisa_stats · get_current_alert)를
    sqlite3.Connection 위에서 묶어 API 서버(api/api_server.py)와
    CLI(main.py)가 함께 쓰는 클래스 인터페이스를 제공한다.
    """

    def __init__(self, db_path: str = "./data/kisa.db"):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        extend_db(self.conn)

    def get_current_alert_level(self) -> str:
        """현재 사이버위기 경보단계 문자열(정상/관심/주의/경계/심각)"""
        return get_current_alert(self.conn).get("level", "정상")

    def get_stats(self) -> Dict:
        return get_kisa_stats(self.conn)

    def get_recent_notices(self, limit: int = 20, urgency: str = None) -> List[Dict]:
        return get_notices(self.conn, urgency=urgency, limit=limit)

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


def extend_db(conn: sqlite3.Connection):
    """기존 CVEDatabase 커넥션에 KISA 테이블 추가"""
    conn.executescript(KISA_DDL + ALERT_DDL)
    conn.commit()
    logger.info("KISA DB 확장 완료 (kisa_notice, kisa_vuln_item, cyber_alert)")


def save_vuln_items(conn: sqlite3.Connection, notice_id: int, ntt_id: str, vuln_table: List[Dict]):
    """취약점 상세 항목 저장"""
    now = datetime.now(timezone.utc).isoformat()
    for item in vuln_table:
        try:
            conn.execute("""
                INSERT INTO kisa_vuln_item (notice_id, ntt_id, cve_id, product, vuln_name, created_at)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT DO NOTHING
            """, (notice_id, ntt_id, item.get("cve_id",""),
                  item.get("product",""), item.get("vuln_name",""), now))
        except Exception:
            pass
    conn.commit()


def save_alert(conn: sqlite3.Connection, level: str, title: str, link: str, pub_date: str):
    """경보단계 이력 저장"""
    level_num = {"정상":0, "관심":1, "주의":2, "경계":3, "심각":4}.get(level, 0)
    conn.execute("""
        INSERT INTO cyber_alert (level, level_num, title, link, pub_date, created_at)
        VALUES (?,?,?,?,?,?)
    """, (level, level_num, title, link, pub_date,
          datetime.now(timezone.utc).isoformat()))
    conn.commit()


def get_notices(
    conn: sqlite3.Connection,
    channel: str = None,
    urgency: str = None,
    days: int = 30,
    limit: int = 20,
) -> List[Dict]:
    """KISA 공지 조회"""
    conds = [f"pub_date >= date('now', '-{days} days')"]
    params = []
    if channel:
        conds.append("channel = ?"); params.append(channel)
    if urgency:
        conds.append("urgency = ?"); params.append(urgency)
    sql = f"""
        SELECT n.*, GROUP_CONCAT(v.cve_id) as mapped_cves
        FROM kisa_notice n
        LEFT JOIN kisa_vuln_item v ON v.ntt_id = n.ntt_id
        WHERE {' AND '.join(conds)}
        GROUP BY n.id
        ORDER BY n.pub_date DESC, n.urgency DESC
        LIMIT ?
    """
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_cve_notices(conn: sqlite3.Connection, cve_id: str) -> List[Dict]:
    """특정 CVE가 포함된 KISA 공지 목록"""
    rows = conn.execute("""
        SELECT n.ntt_id, n.title, n.pub_date, n.channel_name,
               n.products, n.action, n.urgency, n.kr_impact_score, n.link
        FROM kisa_notice n
        WHERE n.cve_ids LIKE ?
        ORDER BY n.pub_date DESC
        LIMIT 10
    """, (f"%{cve_id}%",)).fetchall()
    return [dict(r) for r in rows]


def get_current_alert(conn: sqlite3.Connection) -> Dict:
    """현재(최신) 사이버위기 경보단계 조회"""
    row = conn.execute("""
        SELECT * FROM cyber_alert ORDER BY created_at DESC LIMIT 1
    """).fetchone()
    if row:
        return dict(row)
    return {"level": "정상", "level_num": 0}


def get_kisa_stats(conn: sqlite3.Connection) -> Dict:
    """KISA DB 통계"""
    total   = conn.execute("SELECT COUNT(*) FROM kisa_notice").fetchone()[0]
    urgent  = conn.execute("SELECT COUNT(*) FROM kisa_notice WHERE urgency='EMERGENCY'").fetchone()[0]
    recent  = conn.execute("SELECT COUNT(*) FROM kisa_notice WHERE pub_date >= date('now','-7 days')").fetchone()[0]
    cve_mapped = conn.execute("SELECT COUNT(DISTINCT cve_id) FROM kisa_vuln_item WHERE cve_id != ''").fetchone()[0]
    alert   = get_current_alert(conn)

    channel_counts = {}
    for row in conn.execute("SELECT channel_name, COUNT(*) as cnt FROM kisa_notice GROUP BY channel_name").fetchall():
        channel_counts[row["channel_name"]] = row["cnt"]

    return {
        "total_notices":     total,
        "emergency_count":   urgent,
        "recent_7days":      recent,
        "kisa_cve_count":    cve_mapped,
        "current_alert":     alert.get("level", "정상"),
        "alert_level_num":   alert.get("level_num", 0),
        "channel_breakdown": channel_counts,
    }
