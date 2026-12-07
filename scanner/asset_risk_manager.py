"""
scanner/asset_risk_manager.py
NextSAST v7.1 — Nexpose/InsightVM 스타일 자산 위험 관리

자산(서버·앱·DB) 중심으로 취약점을 매핑하고
비즈니스 임팩트 기반 위험 우선순위를 제공합니다.

참조: https://help.rapid7.com/nexpose/ko-kr/Files/glossary.html
"""
from __future__ import annotations
import json, sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


# 자산 중요도 등급
ASSET_CRITICALITY = {
    "production":       5.0,  # 운영 서버
    "database":         5.0,  # DB 서버
    "authentication":   5.0,  # 인증 서버
    "payment":          5.0,  # 결제 서버
    "staging":          3.0,  # 스테이징
    "development":      1.5,  # 개발
    "test":             1.0,  # 테스트
    "internal_tool":    2.0,  # 내부 도구
}

# Nexpose 위험 등급
NEXPOSE_RISK_GRADES = {
    "CRITICAL":   {"label":"위험", "score_min":9.0, "response_sla":"즉시(24h)"},
    "SEVERE":     {"label":"심각", "score_min":7.0, "response_sla":"72시간"},
    "MODERATE":   {"label":"중간", "score_min":4.0, "response_sla":"7일"},
    "LOW":        {"label":"낮음", "score_min":0.0, "response_sla":"30일"},
}


class AssetRiskManager:
    """
    Nexpose/InsightVM 스타일 자산 위험 관리자

    자산 인벤토리와 취약점을 매핑하여
    비즈니스 임팩트 기반 우선순위를 제공합니다.
    """

    def __init__(self, db_path: str = "./forensic_data/asset_risk.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS assets (
                asset_id    TEXT PRIMARY KEY,
                name        TEXT,
                type        TEXT,
                criticality TEXT DEFAULT 'development',
                ip          TEXT,
                os          TEXT,
                tags        TEXT DEFAULT '[]',
                owner       TEXT,
                created_at  TEXT
            );
            CREATE TABLE IF NOT EXISTS asset_vulns (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id    TEXT,
                cve_id      TEXT,
                rule_id     TEXT,
                cvss_v3     REAL DEFAULT 0,
                qrs         REAL DEFAULT 0,
                severity    TEXT,
                status      TEXT DEFAULT 'open',
                discovered  TEXT,
                resolved    TEXT
            );
            CREATE TABLE IF NOT EXISTS risk_scores (
                asset_id    TEXT PRIMARY KEY,
                risk_score  REAL DEFAULT 0,
                risk_grade  TEXT DEFAULT 'LOW',
                vuln_count  INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                last_calc   TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_av_asset ON asset_vulns(asset_id);
            CREATE INDEX IF NOT EXISTS idx_av_sev   ON asset_vulns(severity);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    def register_asset(self, asset: Dict) -> str:
        """자산 등록"""
        asset_id = asset.get("asset_id") or f"ASSET-{asset.get('name','').upper()[:10]}"
        conn     = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO assets
            (asset_id,name,type,criticality,ip,os,tags,owner,created_at)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            asset_id,
            asset.get("name",""),
            asset.get("type","server"),
            asset.get("criticality","development"),
            asset.get("ip",""),
            asset.get("os",""),
            json.dumps(asset.get("tags",[])),
            asset.get("owner",""),
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()
        return asset_id

    def map_findings_to_assets(self, findings: List[Dict],
                                 asset_id: str = "ASSET-DEFAULT") -> None:
        """발견 목록 → 자산 매핑"""
        conn = self._conn()
        now  = datetime.now(timezone.utc).isoformat()
        for f in findings:
            conn.execute("""
                INSERT INTO asset_vulns
                (asset_id,cve_id,rule_id,cvss_v3,qrs,severity,discovered)
                VALUES (?,?,?,?,?,?,?)
            """, (
                asset_id,
                f.get("cve",""),
                f.get("rule_id",""),
                f.get("cvss_v3",0.0) or f.get("cvss",0.0),
                f.get("qrs",0.0),
                f.get("severity","MEDIUM"),
                now,
            ))
        conn.commit()
        conn.close()
        self._recalc_risk(asset_id)

    def _recalc_risk(self, asset_id: str) -> None:
        """자산 위험 점수 재계산"""
        conn = self._conn()
        # 자산 중요도
        asset = conn.execute("SELECT * FROM assets WHERE asset_id=?",
                              (asset_id,)).fetchone()
        if not asset:
            conn.close()
            return
        criticality = ASSET_CRITICALITY.get(
            asset["criticality"] if asset else "development", 2.0)

        # 취약점 통계
        vulns = conn.execute("""
            SELECT severity, COUNT(*) c, MAX(cvss_v3) max_cvss
            FROM asset_vulns WHERE asset_id=? AND status='open'
            GROUP BY severity
        """, (asset_id,)).fetchall()

        sev_map = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        max_cvss = 0.0
        for v in vulns:
            sev_map[v["severity"] if v["severity"] in sev_map else "LOW"] += v["c"]
            if v["max_cvss"] and v["max_cvss"] > max_cvss:
                max_cvss = v["max_cvss"]

        # Nexpose Risk Score = (CRITICAL×5 + HIGH×3 + MEDIUM×1) × 자산중요도
        raw_score = (sev_map["CRITICAL"]*5 + sev_map["HIGH"]*3 +
                     sev_map["MEDIUM"]*1)  * criticality
        risk_score = min(raw_score, 1000.0)

        # 등급
        grade = ("CRITICAL" if max_cvss >= 9.0 else
                 "SEVERE"   if max_cvss >= 7.0 else
                 "MODERATE" if max_cvss >= 4.0 else "LOW")

        conn.execute("""
            INSERT OR REPLACE INTO risk_scores
            (asset_id,risk_score,risk_grade,vuln_count,critical_count,last_calc)
            VALUES (?,?,?,?,?,?)
        """, (
            asset_id, risk_score, grade,
            sum(sev_map.values()),
            sev_map["CRITICAL"],
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()

    def get_risk_dashboard(self) -> Dict:
        """전체 자산 위험 대시보드"""
        conn = self._conn()
        assets = conn.execute("""
            SELECT a.*, r.risk_score, r.risk_grade, r.vuln_count, r.critical_count
            FROM assets a
            LEFT JOIN risk_scores r ON a.asset_id=r.asset_id
            ORDER BY r.risk_score DESC NULLS LAST
        """).fetchall()

        total_critical = conn.execute(
            "SELECT COUNT(*) FROM asset_vulns WHERE severity='CRITICAL' AND status='open'"
        ).fetchone()[0]
        total_assets   = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        conn.close()

        return {
            "total_assets":        total_assets,
            "total_critical_vulns":total_critical,
            "assets":              [dict(a) for a in assets],
            "risk_sla":            NEXPOSE_RISK_GRADES,
            "generated_at":        datetime.now(timezone.utc).isoformat(),
        }

    def get_top_risks(self, limit: int = 10) -> List[Dict]:
        """가장 위험한 자산 상위 N개"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT a.name, a.type, a.criticality,
                   r.risk_score, r.risk_grade, r.critical_count, r.vuln_count
            FROM assets a
            JOIN risk_scores r ON a.asset_id=r.asset_id
            ORDER BY r.risk_score DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def remediation_queue(self, asset_id: str = None) -> List[Dict]:
        """수정 대기열 (QRS 순 정렬)"""
        conn  = self._conn()
        where = "WHERE status='open'"
        params = []
        if asset_id:
            where += " AND asset_id=?"
            params.append(asset_id)
        rows  = conn.execute(f"""
            SELECT asset_id,cve_id,rule_id,cvss_v3,qrs,severity,discovered
            FROM asset_vulns {where}
            ORDER BY qrs DESC, cvss_v3 DESC LIMIT 50
        """, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        assets = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        vulns  = conn.execute("SELECT COUNT(*) FROM asset_vulns").fetchone()[0]
        open_v = conn.execute(
            "SELECT COUNT(*) FROM asset_vulns WHERE status='open'"
        ).fetchone()[0]
        conn.close()
        return {
            "total_assets":   assets,
            "total_vulns":    vulns,
            "open_vulns":     open_v,
            "risk_grades":    list(NEXPOSE_RISK_GRADES.keys()),
            "asset_types":    list(ASSET_CRITICALITY.keys()),
            "nexpose_ref":    "https://help.rapid7.com/nexpose/",
        }
