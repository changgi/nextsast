"""
cve_pipeline/epss_scorer.py
NextSAST v7.1 — CVE EPSS 점수 기반 위험 우선순위

EPSS (Exploit Prediction Scoring System):
  - FIRST.org 제공 CVE 악용 가능성 예측 점수 (0~1)
  - CVSS와 결합하여 실제 위험 우선순위 산정
  - KEV(Known Exploited Vulnerabilities)와 교차 검증
  - NVD + EPSS API 통합

우선순위 공식:
  NexSAST_Score = CVSS × 0.6 + EPSS × 10 × 0.4 + KEV_Boost
  KEV_Boost = 2.0 (KEV에 있으면) / 0 (없으면)
  KR_Score  = NexSAST_Score × AlertBoost (KISA 경보)
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

EPSS_API_URL   = "https://api.first.org/data/v1/epss"
NVD_CVE_URL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# EPSS 임계값 (실제 악용 위험 분류)
EPSS_THRESHOLDS = {
    "CRITICAL": 0.7,   # 70%+ 악용 가능성 → 즉각 패치
    "HIGH":     0.4,   # 40~70% → 7일 내 패치
    "MEDIUM":   0.1,   # 10~40% → 30일 내 패치
    "LOW":      0.0,   # 10% 미만 → 계획적 패치
}


class EPSSScorer:
    """
    CVE EPSS 점수 기반 위험 우선순위 산정기

    EPSS API를 통해 CVE별 악용 가능성을 가져와
    기존 CVSS 점수와 결합한 통합 위험도를 산출
    """

    def __init__(self, db_path: str = "./cve_pipeline/epss_cache.db",
                 cache_hours: int = 24):
        self.db_path     = db_path
        self.cache_hours = cache_hours
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._kev_set: set = set()
        self._kev_loaded = False

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS epss_scores (
                cve_id       TEXT PRIMARY KEY,
                epss_score   REAL DEFAULT 0,
                percentile   REAL DEFAULT 0,
                cvss_score   REAL DEFAULT 0,
                in_kev       INTEGER DEFAULT 0,
                nextsast_score REAL DEFAULT 0,
                severity_epss TEXT DEFAULT 'LOW',
                fetched_at   TEXT,
                epss_date    TEXT
            );
            CREATE TABLE IF NOT EXISTS prioritized_findings (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id         TEXT,
                cve_id          TEXT,
                original_severity TEXT,
                epss_severity   TEXT,
                cvss            REAL DEFAULT 0,
                epss            REAL DEFAULT 0,
                nextsast_score  REAL DEFAULT 0,
                in_kev          INTEGER DEFAULT 0,
                priority        INTEGER DEFAULT 99,
                message         TEXT,
                filepath        TEXT,
                analyzed_at     TEXT
            );
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── EPSS 점수 가져오기 ────────────────────────────────────────────────────
    def fetch_epss(self, cve_ids: List[str]) -> Dict[str, Dict]:
        """EPSS API에서 CVE 점수 일괄 조회 (캐시 활용)"""
        results = {}
        to_fetch = []

        conn = self._conn()
        for cve_id in cve_ids:
            # 캐시 확인
            row = conn.execute(
                "SELECT * FROM epss_scores WHERE cve_id=?", (cve_id,)
            ).fetchone()
            if row:
                fetched_at = row["fetched_at"] or ""
                try:
                    age_hours = (
                        datetime.now(timezone.utc) -
                        datetime.fromisoformat(fetched_at.replace("Z","+00:00"))
                    ).total_seconds() / 3600
                    if age_hours < self.cache_hours:
                        results[cve_id] = dict(row)
                        continue
                except Exception:
                    pass
            to_fetch.append(cve_id)
        conn.close()

        # 배치 조회 (최대 30개씩)
        for i in range(0, len(to_fetch), 30):
            batch = to_fetch[i:i+30]
            self._fetch_epss_batch(batch, results)
            if i + 30 < len(to_fetch):
                time.sleep(0.5)  # Rate limiting

        return results

    def _fetch_epss_batch(self, cve_ids: List[str],
                           results: Dict) -> None:
        """EPSS API 배치 요청"""
        try:
            cve_param = ",".join(cve_ids)
            url = f"{EPSS_API_URL}?cve={cve_param}&limit=100"
            req = urllib.request.Request(
                url,
                headers={"User-Agent":"NextSAST/7.1", "Accept":"application/json"}
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())

            conn = self._conn()
            for item in data.get("data", []):
                cve_id  = item.get("cve","")
                epss    = float(item.get("epss", 0))
                pctile  = float(item.get("percentile", 0))
                epss_date = item.get("date","")
                sev_epss = self._epss_to_severity(epss)
                now = datetime.now(timezone.utc).isoformat()

                conn.execute("""
                    INSERT OR REPLACE INTO epss_scores
                    (cve_id, epss_score, percentile, in_kev,
                     severity_epss, fetched_at, epss_date)
                    VALUES (?,?,?,?,?,?,?)
                """, (cve_id, epss, pctile,
                      1 if cve_id in self._kev_set else 0,
                      sev_epss, now, epss_date))
                results[cve_id] = {
                    "cve_id":      cve_id,
                    "epss_score":  epss,
                    "percentile":  pctile,
                    "in_kev":      cve_id in self._kev_set,
                    "severity_epss": sev_epss,
                    "fetched_at":  now,
                }
            conn.commit()
            conn.close()
            logger.info("[EPSS] %d개 CVE 점수 조회 완료", len(data.get("data",[])))

        except urllib.error.URLError as e:
            logger.warning("[EPSS] API 조회 실패: %s", e)
            # 캐시에서 fallback
            for cve_id in cve_ids:
                if cve_id not in results:
                    results[cve_id] = self._get_fallback(cve_id)
        except Exception as e:
            logger.debug("[EPSS] 오류: %s", e)

    def _get_fallback(self, cve_id: str) -> Dict:
        """EPSS API 실패 시 캐시 fallback"""
        conn = self._conn()
        row = conn.execute(
            "SELECT * FROM epss_scores WHERE cve_id=?", (cve_id,)
        ).fetchone()
        conn.close()
        if row:
            return dict(row)
        return {"cve_id": cve_id, "epss_score": 0.0,
                "percentile": 0.0, "in_kev": False,
                "severity_epss": "LOW"}

    # ── KEV 로드 ──────────────────────────────────────────────────────────────
    def load_kev(self) -> int:
        """CISA KEV 목록 로드 (로컬 캐시 또는 API)"""
        kev_cache = Path(self.db_path).parent / "kev_cache.json"
        # 캐시 유효 확인 (24시간)
        if kev_cache.exists():
            age = time.time() - kev_cache.stat().st_mtime
            if age < 86400:
                try:
                    with open(kev_cache) as f:
                        kev_data = json.load(f)
                    self._kev_set = {
                        v["cveID"] for v in kev_data.get("vulnerabilities",[])
                    }
                    self._kev_loaded = True
                    logger.info("[KEV] 캐시에서 %d개 로드", len(self._kev_set))
                    return len(self._kev_set)
                except Exception:
                    pass

        try:
            req = urllib.request.Request(
                KEV_URL,
                headers={"User-Agent":"NextSAST/7.1"}
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                kev_data = json.loads(resp.read().decode())

            self._kev_set = {
                v["cveID"] for v in kev_data.get("vulnerabilities",[])
            }
            with open(kev_cache, "w") as f:
                json.dump(kev_data, f)

            self._kev_loaded = True
            logger.info("[KEV] %d개 KEV 로드 완료", len(self._kev_set))
            return len(self._kev_set)

        except Exception as e:
            logger.warning("[KEV] 로드 실패: %s", e)
            # DB에서 기존 KEV 데이터 복원
            conn = self._conn()
            rows = conn.execute(
                "SELECT cve_id FROM epss_scores WHERE in_kev=1"
            ).fetchall()
            conn.close()
            self._kev_set = {r[0] for r in rows}
            return len(self._kev_set)

    # ── 위험도 계산 ───────────────────────────────────────────────────────────
    def calculate_nextsast_score(self, cve_id: str,
                                  cvss: float,
                                  epss_score: float,
                                  in_kev: bool,
                                  kr_alert_boost: float = 1.0) -> float:
        """
        NextSAST 통합 위험도 점수 계산

        Formula:
            base = CVSS × 0.6 + EPSS × 10 × 0.4
            kev_boost = +2.0 if in KEV
            nextsast_score = (base + kev_boost) × kr_alert_boost
        """
        base        = cvss * 0.6 + epss_score * 10 * 0.4
        kev_boost   = 2.0 if in_kev else 0.0
        raw_score   = base + kev_boost
        final_score = min(raw_score * kr_alert_boost, 15.0)  # 최대 15
        return round(final_score, 3)

    def _epss_to_severity(self, epss: float) -> str:
        if epss >= EPSS_THRESHOLDS["CRITICAL"]:
            return "CRITICAL"
        elif epss >= EPSS_THRESHOLDS["HIGH"]:
            return "HIGH"
        elif epss >= EPSS_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        return "LOW"

    # ── 발견 목록 우선순위화 ─────────────────────────────────────────────────
    def prioritize_findings(self, findings: List[Dict],
                             kr_alert_boost: float = 1.0) -> List[Dict]:
        """
        코드 스캔 결과를 EPSS+CVSS+KEV 기반으로 재우선순위화

        Args:
            findings: Ultra Rules 또는 포렌식 스캔 결과
            kr_alert_boost: KISA 경보 가중치 (정상=1.0, 심각=1.35)

        Returns:
            nextsast_score 내림차순 정렬된 finding 목록
        """
        import re
        # CVE ID 추출
        cve_map: Dict[str, List[int]] = {}
        for i, f in enumerate(findings):
            tags = " ".join(f.get("tags",[]))
            rule_id = f.get("rule_id","")
            cves = re.findall(r"CVE-\d{4}-\d{4,7}", tags + rule_id)
            for cve in cves:
                cve_map.setdefault(cve, []).append(i)

        # EPSS 점수 일괄 조회
        epss_data = self.fetch_epss(list(cve_map.keys())) if cve_map else {}

        enriched = []
        for i, f in enumerate(findings):
            f = dict(f)
            cvss    = float(f.get("cvss_base", 5.0))
            sev     = f.get("severity","MEDIUM")
            tags    = " ".join(f.get("tags",[]))
            rule_id = f.get("rule_id","")

            # CVE 찾기
            cves = re.findall(r"CVE-\d{4}-\d{4,7}", tags + rule_id)
            best_epss   = 0.0
            best_in_kev = False
            best_cve    = ""

            for cve in cves:
                ep = epss_data.get(cve,{})
                score = float(ep.get("epss_score",0))
                in_kev = bool(ep.get("in_kev",False)) or cve in self._kev_set
                if score > best_epss or (in_kev and not best_in_kev):
                    best_epss   = score
                    best_in_kev = in_kev
                    best_cve    = cve

            # NextSAST 통합 점수
            ns_score = self.calculate_nextsast_score(
                best_cve, cvss, best_epss, best_in_kev, kr_alert_boost
            )

            # 심각도 상향 조건
            epss_sev = self._epss_to_severity(best_epss)
            if best_in_kev and sev != "CRITICAL":
                sev = "CRITICAL"
                f["severity_reason"] = "KEV 악용 확인 — 즉각 패치 필요"
            elif epss_sev == "CRITICAL" and sev not in ("CRITICAL","HIGH"):
                sev = "HIGH"
                f["severity_reason"] = f"EPSS {best_epss:.3f} — 높은 악용 가능성"

            f.update({
                "nextsast_score": ns_score,
                "epss_score":     best_epss,
                "epss_percentile": float(epss_data.get(best_cve,{}).get("percentile",0)),
                "in_kev":         best_in_kev,
                "epss_severity":  epss_sev,
                "best_cve":       best_cve,
                "severity":       sev,
                "kr_boost_applied": kr_alert_boost > 1.0,
            })
            enriched.append(f)

        # NextSAST Score 내림차순 정렬
        enriched.sort(key=lambda f: (
            f["nextsast_score"],
            {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":0}.get(f.get("severity","INFO"),0)
        ), reverse=True)

        # DB 저장
        self._save_prioritized(enriched)
        return enriched

    def _save_prioritized(self, findings: List[Dict]) -> None:
        conn = self._conn()
        now = datetime.now(timezone.utc).isoformat()
        for i, f in enumerate(findings[:500]):
            conn.execute("""
                INSERT INTO prioritized_findings
                (rule_id, cve_id, original_severity, epss_severity,
                 cvss, epss, nextsast_score, in_kev, priority,
                 message, filepath, analyzed_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                f.get("rule_id",""),
                f.get("best_cve",""),
                f.get("severity",""),
                f.get("epss_severity",""),
                float(f.get("cvss_base",0)),
                float(f.get("epss_score",0)),
                float(f.get("nextsast_score",0)),
                int(f.get("in_kev",False)),
                i + 1,
                str(f.get("message",""))[:500],
                str(f.get("filepath",""))[:500],
                now,
            ))
        conn.commit()
        conn.close()

    def get_top_priority(self, limit: int = 20) -> List[Dict]:
        """우선순위 상위 발견 목록"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM prioritized_findings
            ORDER BY nextsast_score DESC, in_kev DESC
            LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total = conn.execute(
            "SELECT COUNT(*) FROM epss_scores"
        ).fetchone()[0]
        high_epss = conn.execute(
            "SELECT COUNT(*) FROM epss_scores WHERE epss_score >= 0.4"
        ).fetchone()[0]
        kev_count = len(self._kev_set)
        prioritized = conn.execute(
            "SELECT COUNT(*) FROM prioritized_findings"
        ).fetchone()[0]
        conn.close()
        return {
            "epss_cached":      total,
            "high_epss":        high_epss,
            "kev_loaded":       kev_count,
            "prioritized":      prioritized,
            "thresholds":       EPSS_THRESHOLDS,
            "formula":          "CVSS×0.6 + EPSS×10×0.4 + KEV_Boost×2.0",
        }
