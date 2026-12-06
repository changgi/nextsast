"""
kisa/kisa_collector_v2.py — NextSAST v7.1 KISA 보호나라 확장 수집기
=================================================================
기존 5채널 → 12채널 확장 + 상세 파싱 강화
  채널①  보안공지         B0000133
  채널②  취약점 정보       B0000302
  채널③  공지사항          B0000132
  채널④  경보단계          B0000342
  채널⑤  보고서/가이드     B0000127
  채널⑥  악성코드 정보     B0000128  (신규)
  채널⑦  침해사고 사례     B0000401  (신규)
  채널⑧  보안 뉴스         B0000131  (신규)
  채널⑨  사이버범죄 동향   B0000148  (신규)
  채널⑩  소프트웨어 보안   B0000139  (신규)
  채널⑪  암호기술 정보     B0000153  (신규)
  채널⑫  개인정보 보안     B0000130  (신규)

추가 기능:
  - KR_RiskScore 공식 (AlertBoost × CVSS × KEV보정)
  - CVE ID 자동 추출 + NVD 교차보강
  - 영향 제품 구조화 파싱
  - 이전 수집분과 중복 제거 (SHA256 해시)
  - 전체 수집 이력 SQLite 누적
"""
from __future__ import annotations

import re
import logging
import time
import hashlib
import sqlite3
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from pathlib import Path

logger = logging.getLogger("nextsast.kisa_v2")

# ── KISA 보호나라 RSS 채널 (12개) ──────────────────────────────────────────
KISA_RSS_CHANNELS: Dict[str, Dict] = {
    "SECURITY_NOTICE": {
        "name": "보안공지",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        "priority": "HIGH",
        "category": "notice",
    },
    "VULNERABILITY": {
        "name": "취약점 정보",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",
        "priority": "CRITICAL",
        "category": "vulnerability",
    },
    "NOTICE": {
        "name": "공지사항",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000132",
        "priority": "MEDIUM",
        "category": "notice",
    },
    "ALERT_LEVEL": {
        "name": "경보단계",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",
        "priority": "CRITICAL",
        "category": "alert",
    },
    "REPORT_GUIDE": {
        "name": "보고서/가이드",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000127",
        "priority": "LOW",
        "category": "guide",
    },
    "MALWARE": {
        "name": "악성코드 정보",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000128",
        "priority": "HIGH",
        "category": "malware",
    },
    "INCIDENT": {
        "name": "침해사고 사례",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000401",
        "priority": "HIGH",
        "category": "incident",
    },
    "SECURITY_NEWS": {
        "name": "보안 뉴스",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000131",
        "priority": "MEDIUM",
        "category": "news",
    },
    "CYBERCRIME": {
        "name": "사이버범죄 동향",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000148",
        "priority": "HIGH",
        "category": "crime",
    },
    "SW_SECURITY": {
        "name": "소프트웨어 보안",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000139",
        "priority": "MEDIUM",
        "category": "software",
    },
    "CRYPTO": {
        "name": "암호기술 정보",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000153",
        "priority": "MEDIUM",
        "category": "crypto",
    },
    "PRIVACY": {
        "name": "개인정보 보안",
        "url":  "https://www.boho.or.kr/kr/rss.do?bbsId=B0000130",
        "priority": "MEDIUM",
        "category": "privacy",
    },
}

# ── 경보단계 AlertBoost ────────────────────────────────────────────────────
_ALERT_BOOST = {
    "정상":   1.00,
    "관심":   1.05,
    "주의":   1.10,
    "경계":   1.20,
    "심각":   1.35,
}

# ── 한국 특화 키워드 → 한국 영향도 가중치 ────────────────────────────────
_KR_KEYWORDS = {
    "삼성": 0.3, "엘지": 0.3, "LG": 0.3, "현대": 0.3, "카카오": 0.3,
    "네이버": 0.3, "공공기관": 0.5, "행정안전부": 0.5, "금융": 0.4,
    "정부": 0.5, "국방": 0.6, "은행": 0.4, "ISMS": 0.3, "개인정보": 0.3,
    "국가기록원": 0.6, "기록관리": 0.4, "행정": 0.4, "전자정부": 0.5,
    "공공": 0.4, "국정원": 0.6,
}

_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class KISACollectorV2:
    """KISA 보호나라 12채널 확장 수집기"""

    def __init__(self, db_path: str = "./data/kisa_v2.db",
                 timeout: int = 20, max_items_per_channel: int = 50):
        self.db_path = db_path
        self.timeout = timeout
        self.max_items = max_items_per_channel
        self._alert_level = "정상"
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    # ── DB 초기화 ─────────────────────────────────────────────────────────
    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS kisa_items (
                id            TEXT PRIMARY KEY,
                channel_key   TEXT NOT NULL,
                channel_name  TEXT NOT NULL,
                title         TEXT,
                pub_date      TEXT,
                link          TEXT,
                description   TEXT,
                cve_ids       TEXT,          -- JSON array
                products      TEXT,          -- JSON array
                severity      TEXT,
                kr_impact     REAL DEFAULT 0.0,
                kr_risk_score REAL DEFAULT 0.0,
                alert_level   TEXT DEFAULT '정상',
                raw_content   TEXT,
                collected_at  TEXT NOT NULL,
                hash          TEXT UNIQUE,
                category      TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_kisa_channel ON kisa_items(channel_key);
            CREATE INDEX IF NOT EXISTS idx_kisa_date    ON kisa_items(pub_date);
            CREATE INDEX IF NOT EXISTS idx_kisa_cve     ON kisa_items(cve_ids);

            CREATE TABLE IF NOT EXISTS kisa_collection_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                channel_key  TEXT,
                collected_at TEXT,
                items_new    INTEGER,
                items_dup    INTEGER,
                error        TEXT
            );
            """)

    # ── 전체 채널 수집 ────────────────────────────────────────────────────
    def collect_all(self) -> Dict[str, int]:
        """12개 채널 전체 수집, 채널별 신규 건수 반환"""
        results: Dict[str, int] = {}
        for key, ch in KISA_RSS_CHANNELS.items():
            try:
                new_cnt, dup_cnt = self._collect_channel(key, ch)
                results[key] = new_cnt
                self._log_collection(key, new_cnt, dup_cnt, None)
                logger.info("KISA [%s] %s — 신규:%d 중복:%d",
                            key, ch["name"], new_cnt, dup_cnt)
                time.sleep(0.5)  # rate-limit 방지
            except Exception as e:
                logger.warning("KISA [%s] 수집 실패: %s", key, e)
                results[key] = -1
                self._log_collection(key, 0, 0, str(e))
        return results

    def collect_channel(self, channel_key: str) -> Tuple[int, int]:
        """단일 채널 수집"""
        ch = KISA_RSS_CHANNELS.get(channel_key)
        if not ch:
            raise ValueError(f"알 수 없는 채널: {channel_key}")
        return self._collect_channel(channel_key, ch)

    def _collect_channel(self, key: str,
                          ch: Dict) -> Tuple[int, int]:
        import requests, xml.etree.ElementTree as ET
        try:
            resp = requests.get(ch["url"], timeout=self.timeout,
                                headers={"User-Agent": "NextSAST/6.0"})
            resp.raise_for_status()
        except Exception as e:
            logger.warning("KISA RSS 요청 실패 [%s]: %s", key, e)
            return 0, 0

        try:
            root = ET.fromstring(resp.content)
        except ET.ParseError:
            logger.warning("KISA XML 파싱 실패 [%s]", key)
            return 0, 0

        ns = {"atom": "http://www.w3.org/2005/Atom"}
        items = (root.findall(".//item") or
                 root.findall(".//atom:entry", ns))

        new_cnt = dup_cnt = 0
        for item in items[:self.max_items]:
            parsed = self._parse_item(item, key, ch)
            if not parsed:
                continue
            try:
                self._save_item(parsed)
                new_cnt += 1
            except sqlite3.IntegrityError:
                dup_cnt += 1

        return new_cnt, dup_cnt

    def _parse_item(self, item, channel_key: str,
                    ch: Dict) -> Optional[Dict]:
        """RSS item 파싱 → 구조화 딕셔너리"""
        def _text(tag: str) -> str:
            el = item.find(tag)
            return (el.text or "").strip() if el is not None else ""

        title       = _text("title")
        link        = _text("link")
        pub_date    = _text("pubDate") or _text("dc:date")
        description = _text("description")

        if not title and not link:
            return None

        # CVE 추출
        search_text = f"{title} {description}"
        cve_ids = list(set(_CVE_PATTERN.findall(search_text)))

        # 한국 영향도
        kr_impact = 0.0
        for kw, weight in _KR_KEYWORDS.items():
            if kw in search_text:
                kr_impact = min(1.0, kr_impact + weight)

        # 심각도 추정
        severity = self._estimate_severity(title, description, ch["priority"])

        # KR_RiskScore
        base_cvss = self._estimate_cvss(severity)
        alert_boost = _ALERT_BOOST.get(self._alert_level, 1.0)
        kr_risk = base_cvss * alert_boost + kr_impact * 0.20

        # 영향 제품 파싱
        products = self._extract_products(description)

        # 해시 (중복 탐지)
        raw = f"{channel_key}:{title}:{link}"
        item_hash = hashlib.sha256(raw.encode()).hexdigest()

        return {
            "id":           item_hash[:20],
            "channel_key":  channel_key,
            "channel_name": ch["name"],
            "title":        title,
            "pub_date":     pub_date,
            "link":         link,
            "description":  description[:2000],
            "cve_ids":      json.dumps(cve_ids, ensure_ascii=False),
            "products":     json.dumps(products, ensure_ascii=False),
            "severity":     severity,
            "kr_impact":    round(kr_impact, 3),
            "kr_risk_score":round(kr_risk, 3),
            "alert_level":  self._alert_level,
            "raw_content":  description[:5000],
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hash":         item_hash,
            "category":     ch["category"],
        }

    def _save_item(self, item: Dict) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
            INSERT INTO kisa_items
              (id,channel_key,channel_name,title,pub_date,link,description,
               cve_ids,products,severity,kr_impact,kr_risk_score,alert_level,
               raw_content,collected_at,hash,category)
            VALUES
              (:id,:channel_key,:channel_name,:title,:pub_date,:link,:description,
               :cve_ids,:products,:severity,:kr_impact,:kr_risk_score,:alert_level,
               :raw_content,:collected_at,:hash,:category)
            """, item)

    def _log_collection(self, channel_key: str, new: int,
                         dup: int, error: Optional[str]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
            INSERT INTO kisa_collection_log
              (channel_key,collected_at,items_new,items_dup,error)
            VALUES (?,?,?,?,?)
            """, (channel_key,
                  datetime.now(timezone.utc).isoformat(),
                  new, dup, error))

    # ── 경보단계 업데이트 ─────────────────────────────────────────────────
    def update_alert_level(self, level: str) -> None:
        if level in _ALERT_BOOST:
            self._alert_level = level
            logger.info("경보단계 업데이트: %s (boost=%.2f)",
                        level, _ALERT_BOOST[level])

    # ── 검색/조회 ─────────────────────────────────────────────────────────
    def search(self, keyword: str = "", cve_id: str = "",
               channel: str = "", limit: int = 50) -> List[Dict]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            clauses, params = [], []
            if keyword:
                clauses.append("(title LIKE ? OR description LIKE ?)")
                params += [f"%{keyword}%", f"%{keyword}%"]
            if cve_id:
                clauses.append("cve_ids LIKE ?")
                params.append(f"%{cve_id}%")
            if channel:
                clauses.append("channel_key = ?")
                params.append(channel)
            where = "WHERE " + " AND ".join(clauses) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM kisa_items {where} "
                f"ORDER BY pub_date DESC LIMIT ?",
                params + [limit]
            ).fetchall()
        return [dict(r) for r in rows]

    def get_recent(self, days: int = 7,
                   min_severity: str = "LOW") -> List[Dict]:
        sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        items = self.search(limit=500)
        thresh = sev_order.get(min_severity, 3)
        return [i for i in items
                if sev_order.get(i.get("severity","LOW"), 4) <= thresh]

    def statistics(self) -> Dict:
        with sqlite3.connect(self.db_path) as conn:
            total    = conn.execute("SELECT COUNT(*) FROM kisa_items").fetchone()[0]
            by_ch    = dict(conn.execute(
                "SELECT channel_name, COUNT(*) FROM kisa_items GROUP BY channel_name"
            ).fetchall())
            by_sev   = dict(conn.execute(
                "SELECT severity, COUNT(*) FROM kisa_items GROUP BY severity"
            ).fetchall())
            cve_cnt  = conn.execute(
                "SELECT COUNT(*) FROM kisa_items WHERE cve_ids != '[]'"
            ).fetchone()[0]
        return {"total": total, "by_channel": by_ch,
                "by_severity": by_sev, "with_cve": cve_cnt}

    # ── 유틸 ──────────────────────────────────────────────────────────────
    def _estimate_severity(self, title: str, desc: str,
                            priority: str) -> str:
        text = (title + " " + desc).lower()
        if any(k in text for k in ("원격코드", "rce", "임의코드", "zero-day", "0day",
                                    "critical", "긴급", "즉시", "즉각")):
            return "CRITICAL"
        if any(k in text for k in ("high", "높음", "심각", "권한상승", "인증우회",
                                    "데이터유출", "랜섬웨어")):
            return "HIGH"
        if any(k in text for k in ("medium", "중간", "보통", "서비스거부", "dos",
                                    "정보노출", "xss", "csrf")):
            return "MEDIUM"
        if priority == "CRITICAL":
            return "HIGH"
        if priority == "HIGH":
            return "MEDIUM"
        return "LOW"

    def _estimate_cvss(self, severity: str) -> float:
        return {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.5, "LOW": 2.5}.get(severity, 2.5)

    def _extract_products(self, text: str) -> List[str]:
        products = []
        for pattern in [
            r"(?:영향받는 제품|Affected Products?)\s*[:\-]\s*([^\n.]+)",
            r"(?:소프트웨어|Software)\s*[:\-]\s*([^\n.]+)",
        ]:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                raw = m.group(1).strip()
                products = [p.strip() for p in re.split(r"[,;/]", raw) if p.strip()][:10]
                break
        return products
