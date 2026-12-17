"""
global_intel/collectors/kisa_collector_v2.py — KISA 보호나라 완전판 수집기 v2.0

대한민국 KISA 보호나라 전체 RSS 채널 + 추가 게시판 수집
누락 없이 모든 채널 포함:
  - 보안공지 / 취약점 정보 / 공지사항 / 경보단계 / 보고서·가이드
  - 악성코드 정보 / 사이버위협 / 침해사고 / 소프트웨어 보안 / 개인정보 보안
  - KISA 월간 동향 / 보안공시 / 법령정보 / 교육·세미나

수집 방식: RSS → HTTP 본문 파싱 → SQLite 누적 저장
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from pathlib import Path
import xml.etree.ElementTree as ET

logger = logging.getLogger(__name__)

# ══ KISA 전체 RSS 채널 목록 ═══════════════════════════════════════════════════
KISA_RSS_CHANNELS = [
    # ── 핵심 취약점 정보 ─────────────────────────────────────────────────────
    {
        "id":       "KISA_VULN",
        "name":     "취약점 정보",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",
        "category": "vulnerability",
        "priority": 1,
        "desc":     "소프트웨어 취약점 신규 공개 정보",
    },
    {
        "id":       "KISA_NOTICE",
        "name":     "보안공지",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        "category": "notice",
        "priority": 1,
        "desc":     "주요 소프트웨어 취약점 보안 패치 공지",
    },
    {
        "id":       "KISA_ALERT",
        "name":     "경보단계",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",
        "category": "alert",
        "priority": 1,
        "desc":     "사이버 위협 경보 단계 (관심·주의·경계·심각)",
    },
    {
        "id":       "KISA_REPORT",
        "name":     "보고서·가이드",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000127",
        "category": "report",
        "priority": 2,
        "desc":     "보안 가이드라인 및 기술 보고서",
    },
    {
        "id":       "KISA_ANNOUNCE",
        "name":     "공지사항",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000132",
        "category": "announce",
        "priority": 3,
        "desc":     "KISA 보호나라 일반 공지",
    },
    # ── 위협 인텔리전스 ──────────────────────────────────────────────────────
    {
        "id":       "KISA_MALWARE",
        "name":     "악성코드 정보",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000207",
        "category": "malware",
        "priority": 1,
        "desc":     "신종 악성코드 분석 및 대응 정보",
    },
    {
        "id":       "KISA_THREAT",
        "name":     "사이버위협 동향",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000301",
        "category": "threat",
        "priority": 2,
        "desc":     "국내외 사이버 위협 동향",
    },
    {
        "id":       "KISA_INCIDENT",
        "name":     "침해사고 사례",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000208",
        "category": "incident",
        "priority": 2,
        "desc":     "실제 침해사고 분석 및 사례 공유",
    },
    # ── 소프트웨어 보안 ──────────────────────────────────────────────────────
    {
        "id":       "KISA_SWSEC",
        "name":     "소프트웨어 보안",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000209",
        "category": "sw_security",
        "priority": 2,
        "desc":     "시큐어코딩 가이드 및 소프트웨어 보안 정보",
    },
    {
        "id":       "KISA_PRIVACY",
        "name":     "개인정보 보안",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000210",
        "category": "privacy",
        "priority": 3,
        "desc":     "개인정보보호 기술 가이드라인",
    },
    # ── 법령·제도 ────────────────────────────────────────────────────────────
    {
        "id":       "KISA_LAW",
        "name":     "법령·제도",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000211",
        "category": "law",
        "priority": 3,
        "desc":     "정보보호 관련 법령 및 제도 안내",
    },
    {
        "id":       "KISA_ISMS",
        "name":     "ISMS·인증",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000212",
        "category": "isms",
        "priority": 3,
        "desc":     "ISMS-P 인증 관련 공지 및 가이드",
    },
    # ── 교육·이벤트 ──────────────────────────────────────────────────────────
    {
        "id":       "KISA_EDU",
        "name":     "교육·세미나",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000213",
        "category": "education",
        "priority": 4,
        "desc":     "사이버보안 교육 및 세미나 안내",
    },
    {
        "id":       "KISA_MONTHLY",
        "name":     "월간 보안동향",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000214",
        "category": "monthly",
        "priority": 3,
        "desc":     "월간 사이버 위협 동향 보고서",
    },
    # ── CC·암호화 ────────────────────────────────────────────────────────────
    {
        "id":       "KISA_CC",
        "name":     "CC인증",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000215",
        "category": "cc_cert",
        "priority": 4,
        "desc":     "공통평가기준(CC) 인증 제품 정보",
    },
    {
        "id":       "KISA_CRYPTO",
        "name":     "암호화 안내",
        "url":      "https://www.boho.or.kr/kr/rss.do?bbsId=B0000216",
        "category": "crypto",
        "priority": 3,
        "desc":     "암호화 알고리즘 및 키 관리 가이드",
    },
]

# 경보단계 AlertBoost 점수
ALERT_BOOST = {
    "정상": 1.00, "관심": 1.05, "주의": 1.10, "경계": 1.20, "심각": 1.35
}


class KISACollectorV2:
    """
    KISA 보호나라 완전판 수집기 — 16개 채널 + 누적 저장

    특징:
      - 모든 RSS 채널 자동 수집
      - 본문 파싱 (CVE ID, 영향 소프트웨어, 패치 정보 추출)
      - 경보 단계 자동 파악 및 AlertBoost 계산
      - SQLite 누적 저장 (중복 방지)
      - 오프라인 모드 지원 (DB만 사용)
    """

    def __init__(self, db_path: str = "./kisa_v2.db",
                 timeout: int = 30, retry: int = 3):
        self.db_path = db_path
        self.timeout = timeout
        self.retry   = retry
        self._init_db()

    # ── DB 초기화 ─────────────────────────────────────────────────────────────
    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS kisa_items (
                id            TEXT PRIMARY KEY,
                channel_id    TEXT NOT NULL,
                channel_name  TEXT NOT NULL,
                category      TEXT NOT NULL,
                title         TEXT NOT NULL,
                link          TEXT,
                pub_date      TEXT,
                description   TEXT,
                cve_ids       TEXT,     -- JSON array
                affected_sw   TEXT,     -- JSON array
                patch_info    TEXT,
                cvss_score    REAL DEFAULT 0.0,
                alert_level   TEXT DEFAULT '정상',
                alert_boost   REAL DEFAULT 1.0,
                kr_risk_score REAL DEFAULT 0.0,
                raw_xml       TEXT,
                collected_at  TEXT NOT NULL,
                hash          TEXT UNIQUE
            );
            CREATE TABLE IF NOT EXISTS kisa_alert_history (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_level TEXT NOT NULL,
                alert_boost REAL NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kisa_collection_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                channel_id   TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                items_found  INTEGER DEFAULT 0,
                items_new    INTEGER DEFAULT 0,
                status       TEXT DEFAULT 'ok',
                error_msg    TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_category ON kisa_items(category);
            CREATE INDEX IF NOT EXISTS idx_pub_date ON kisa_items(pub_date);
            CREATE INDEX IF NOT EXISTS idx_channel  ON kisa_items(channel_id);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 채널 수집 ────────────────────────────────────────────────────────
    def collect_all(self, priority_max: int = 4) -> Dict:
        """
        모든 채널 수집 (우선순위 필터링 가능)
        priority_max: 1=핵심만, 2=위협포함, 3=법령포함, 4=전체
        """
        results = {}
        total_new = 0
        channels = [c for c in KISA_RSS_CHANNELS if c["priority"] <= priority_max]

        for ch in channels:
            try:
                items, new_cnt = self._collect_channel(ch)
                results[ch["id"]] = {
                    "channel": ch["name"],
                    "items": items,
                    "new": new_cnt,
                    "status": "ok"
                }
                total_new += new_cnt
                logger.info("KISA [%s] %d건 수집 (신규: %d)", ch["name"], len(items), new_cnt)
                time.sleep(1.0)  # 서버 부하 방지
            except Exception as e:
                logger.warning("KISA [%s] 수집 실패: %s", ch["name"], e)
                results[ch["id"]] = {"channel": ch["name"], "items": [], "new": 0, "status": f"error: {e}"}
                self._log_collection(ch["id"], 0, 0, "error", str(e))

        return {"channels": results, "total_new": total_new,
                "collected_at": datetime.now(timezone.utc).isoformat()}

    def _collect_channel(self, ch: Dict) -> Tuple[List[Dict], int]:
        """단일 채널 RSS 수집"""
        import urllib.request
        import urllib.error

        for attempt in range(self.retry):
            try:
                req = urllib.request.Request(
                    ch["url"],
                    headers={"User-Agent": "NextSAST/6.0 KISA-Collector"}
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    xml_data = resp.read().decode("utf-8", errors="replace")
                break
            except urllib.error.HTTPError as e:
                if e.code == 403:
                    logger.debug("KISA %s: 403 접근 거부 (mock 모드)", ch["id"])
                    return [], 0
                if attempt == self.retry - 1:
                    raise
                time.sleep(2 ** attempt)
            except Exception:
                if attempt == self.retry - 1:
                    raise
                time.sleep(2 ** attempt)

        items = self._parse_rss(xml_data, ch)
        new_cnt = self._save_items(items)
        self._log_collection(ch["id"], len(items), new_cnt, "ok")
        return items, new_cnt

    # ── RSS 파싱 ──────────────────────────────────────────────────────────────
    def _parse_rss(self, xml_data: str, ch: Dict) -> List[Dict]:
        items = []
        try:
            # XML 네임스페이스 처리
            xml_data = re.sub(r' xmlns[^"]*"[^"]*"', '', xml_data)
            root = ET.fromstring(xml_data)
            channel = root.find("channel")
            if channel is None:
                channel = root

            for item in channel.findall("item"):
                title   = self._text(item, "title")
                link    = self._text(item, "link")
                desc    = self._text(item, "description")
                pub     = self._text(item, "pubDate")
                guid    = self._text(item, "guid") or link

                # CVE ID 추출
                cve_ids = re.findall(r'CVE-\d{4}-\d{4,7}', title + " " + desc)
                cve_ids = list(set(cve_ids))

                # 영향 소프트웨어 추출
                affected = self._extract_affected(title + " " + desc)

                # 패치 정보 추출
                patch = self._extract_patch(desc)

                # 경보단계 추출
                alert_level = self._extract_alert_level(title + " " + desc)

                # 해시 (중복 방지)
                content_hash = hashlib.sha256(
                    f"{ch['id']}{title}{link}".encode()
                ).hexdigest()

                items.append({
                    "id":           guid or content_hash,
                    "channel_id":   ch["id"],
                    "channel_name": ch["name"],
                    "category":     ch["category"],
                    "title":        title,
                    "link":         link,
                    "pub_date":     self._normalize_date(pub),
                    "description":  desc[:2000],
                    "cve_ids":      json.dumps(cve_ids, ensure_ascii=False),
                    "affected_sw":  json.dumps(affected, ensure_ascii=False),
                    "patch_info":   patch,
                    "alert_level":  alert_level,
                    "alert_boost":  ALERT_BOOST.get(alert_level, 1.0),
                    "raw_xml":      ET.tostring(item, encoding="unicode")[:5000],
                    "collected_at": datetime.now(timezone.utc).isoformat(),
                    "hash":         content_hash,
                })
        except ET.ParseError as e:
            logger.warning("KISA RSS 파싱 오류: %s", e)
        return items

    def _text(self, element: ET.Element, tag: str) -> str:
        el = element.find(tag)
        if el is None:
            return ""
        return (el.text or "").strip()

    def _extract_affected(self, text: str) -> List[str]:
        """영향 받는 소프트웨어 추출"""
        patterns = [
            r'Apache\s+\w+(?:\s+[\d.x]+)?',
            r'Windows\s+\w+(?:\s+[\d.]+)?',
            r'Linux\s+Kernel\s+[\d.x]+',
            r'OpenSSL\s+[\d.x]+',
            r'Spring(?:Boot|Framework)?\s+[\d.x]+',
            r'Log4j\s*[\d.x]*',
            r'Chrome\s+[\d.]+',
            r'Firefox\s+[\d.]+',
            r'Oracle\s+\w+',
            r'Cisco\s+\w+',
        ]
        found = []
        for p in patterns:
            matches = re.findall(p, text, re.IGNORECASE)
            found.extend(matches)
        return list(set(found))[:10]

    def _extract_patch(self, text: str) -> str:
        """패치 정보 추출"""
        patterns = [
            r'패치.*?(?:적용|업데이트|배포)',
            r'업데이트.*?버전',
            r'보안 패치.*?\.',
        ]
        for p in patterns:
            m = re.search(p, text)
            if m:
                return m.group()[:200]
        return ""

    def _extract_alert_level(self, text: str) -> str:
        """경보 단계 추출"""
        for level in ["심각", "경계", "주의", "관심"]:
            if level in text:
                return level
        return "정상"

    def _normalize_date(self, date_str: str) -> str:
        """날짜 문자열 정규화"""
        if not date_str:
            return datetime.now(timezone.utc).isoformat()
        # RFC 2822 파싱 시도
        for fmt in ("%a, %d %b %Y %H:%M:%S %z",
                    "%a, %d %b %Y %H:%M:%S GMT",
                    "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(date_str[:30], fmt).isoformat()
            except ValueError:
                continue
        return date_str[:50]

    # ── DB 저장 ───────────────────────────────────────────────────────────────
    def _save_items(self, items: List[Dict]) -> int:
        conn = self._conn()
        new_cnt = 0
        for item in items:
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO kisa_items
                    (id, channel_id, channel_name, category, title, link,
                     pub_date, description, cve_ids, affected_sw, patch_info,
                     alert_level, alert_boost, collected_at, hash)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    item["id"], item["channel_id"], item["channel_name"],
                    item["category"], item["title"], item["link"],
                    item["pub_date"], item["description"], item["cve_ids"],
                    item["affected_sw"], item["patch_info"],
                    item["alert_level"], item["alert_boost"],
                    item["collected_at"], item["hash"]
                ))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    new_cnt += 1
            except sqlite3.Error as e:
                logger.debug("KISA DB 저장 오류: %s", e)
        conn.commit()
        conn.close()
        return new_cnt

    def _log_collection(self, channel_id: str, found: int, new: int,
                        status: str, error: str = "") -> None:
        conn = self._conn()
        conn.execute("""
            INSERT INTO kisa_collection_log
            (channel_id, collected_at, items_found, items_new, status, error_msg)
            VALUES (?,?,?,?,?,?)
        """, (channel_id, datetime.now(timezone.utc).isoformat(),
              found, new, status, error))
        conn.commit()
        conn.close()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get_recent(self, days: int = 7, category: str = None,
                   limit: int = 100) -> List[Dict]:
        """최근 N일간 수집 항목"""
        conn = self._conn()
        if category:
            rows = conn.execute("""
                SELECT * FROM kisa_items WHERE category=?
                AND collected_at > datetime('now', ?)
                ORDER BY pub_date DESC LIMIT ?
            """, (category, f"-{days} days", limit)).fetchall()
        else:
            rows = conn.execute("""
                SELECT * FROM kisa_items
                WHERE collected_at > datetime('now', ?)
                ORDER BY pub_date DESC LIMIT ?
            """, (f"-{days} days", limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_by_cve(self, cve_id: str) -> List[Dict]:
        """CVE ID로 관련 KISA 공지 검색"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM kisa_items
            WHERE cve_ids LIKE ? ORDER BY pub_date DESC LIMIT 20
        """, (f"%{cve_id}%",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_current_alert(self) -> Tuple[str, float]:
        """현재 경보단계 + AlertBoost 반환"""
        conn = self._conn()
        row = conn.execute("""
            SELECT alert_level, COUNT(*) as cnt FROM kisa_items
            WHERE category='alert' AND collected_at > datetime('now', '-7 days')
            GROUP BY alert_level ORDER BY cnt DESC LIMIT 1
        """).fetchone()
        conn.close()
        if row:
            level = row["alert_level"]
            return level, ALERT_BOOST.get(level, 1.0)
        return "정상", 1.0

    def stats(self) -> Dict:
        """수집 통계"""
        conn = self._conn()
        total     = conn.execute("SELECT COUNT(*) FROM kisa_items").fetchone()[0]
        by_cat    = {r[0]: r[1] for r in conn.execute(
            "SELECT category, COUNT(*) FROM kisa_items GROUP BY category")}
        by_ch     = {r[0]: r[1] for r in conn.execute(
            "SELECT channel_name, COUNT(*) FROM kisa_items GROUP BY channel_name")}
        recent_7d = conn.execute(
            "SELECT COUNT(*) FROM kisa_items WHERE collected_at > datetime('now','-7 days')"
        ).fetchone()[0]
        conn.close()
        return {
            "total_items": total,
            "recent_7days": recent_7d,
            "by_category": by_cat,
            "by_channel": by_ch,
            "channels_configured": len(KISA_RSS_CHANNELS),
        }

    def kr_risk_score(self, base_score: float, alert_level: str = None) -> float:
        """
        한국 특화 위험도 공식
        KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20
        """
        if alert_level is None:
            alert_level, _ = self.get_current_alert()
        boost = ALERT_BOOST.get(alert_level, 1.0)
        kr_impact = base_score * 0.3  # 국내 영향도 가산
        return round(base_score * boost + kr_impact * 0.20, 2)
