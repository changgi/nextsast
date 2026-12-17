"""
global_intel/collectors/global_vuln_collector.py — NextSAST v7.1 글로벌 취약점 인텔리전스

전 세계 주요 보안 기관 취약점 정보를 수집하여 누적 저장:

국가별 출처:
  🇰🇷 KR: KISA 보호나라 (16채널), KrCERT
  🇺🇸 US: NVD, CISA KEV, US-CERT, ICS-CERT, NIST
  🇪🇺 EU: ENISA, CERT-EU
  🇬🇧 UK: NCSC UK
  🇩🇪 DE: BSI CERT-Bund
  🇫🇷 FR: ANSSI CERT-FR
  🇯🇵 JP: JVN (IPA/JPCERT), JPCERT/CC
  🇨🇳 CN: CNVD (China NVD)
  🇦🇺 AU: ACSC
  🇨🇦 CA: CCCS (CCIRC)
  🌐 Global: OSV, GHSA, OVAL, CVE.org, Exploit-DB, Packet Storm
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import urllib.request
import urllib.error

logger = logging.getLogger(__name__)


# ══ 전 세계 피드 정의 ═════════════════════════════════════════════════════════
GLOBAL_FEEDS: List[Dict] = [

    # ── 🇰🇷 한국 (KR) ────────────────────────────────────────────────────────
    {
        "id": "KR_KISA_VULN", "country": "KR", "org": "KISA 보호나라",
        "name": "취약점 정보",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000302",
        "type": "rss", "priority": 1,
        "lang": "ko", "desc": "국내 소프트웨어 취약점 공시",
    },
    {
        "id": "KR_KISA_NOTICE", "country": "KR", "org": "KISA 보호나라",
        "name": "보안공지",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133",
        "type": "rss", "priority": 1,
        "lang": "ko", "desc": "주요 취약점 보안 패치 공지",
    },
    {
        "id": "KR_KISA_ALERT", "country": "KR", "org": "KISA 보호나라",
        "name": "경보단계",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000342",
        "type": "rss", "priority": 1,
        "lang": "ko", "desc": "사이버 위협 경보 단계",
    },
    {
        "id": "KR_KISA_MALWARE", "country": "KR", "org": "KISA 보호나라",
        "name": "악성코드 정보",
        "url": "https://www.boho.or.kr/kr/rss.do?bbsId=B0000207",
        "type": "rss", "priority": 2,
        "lang": "ko", "desc": "신종 악성코드 분석 정보",
    },
    {
        "id": "KR_KRCERT", "country": "KR", "org": "KrCERT",
        "name": "KrCERT 취약점",
        "url": "https://www.krcert.or.kr/rss/vulnerabilityRss.do",
        "type": "rss", "priority": 1,
        "lang": "ko", "desc": "KrCERT 취약점 공시",
    },

    # ── 🇺🇸 미국 (US) ────────────────────────────────────────────────────────
    {
        "id": "US_NVD_RECENT", "country": "US", "org": "NIST NVD",
        "name": "NVD Recent CVEs",
        "url": "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss-analyzed.xml",
        "type": "rss", "priority": 1,
        "lang": "en", "desc": "NIST NVD 최신 CVE (분석 완료)",
    },
    {
        "id": "US_CISA_KEV", "country": "US", "org": "CISA",
        "name": "KEV (Known Exploited Vulnerabilities)",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "type": "json", "priority": 1,
        "lang": "en", "desc": "CISA 악용 확인 취약점 목록",
    },
    {
        "id": "US_USCERT", "country": "US", "org": "US-CERT",
        "name": "US-CERT Alerts",
        "url": "https://www.cisa.gov/uscert/ncas/alerts.xml",
        "type": "rss", "priority": 1,
        "lang": "en", "desc": "US-CERT 보안 경보",
    },
    {
        "id": "US_ICS_CERT", "country": "US", "org": "ICS-CERT",
        "name": "ICS-CERT Advisories",
        "url": "https://www.cisa.gov/uscert/ics/advisories.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "산업제어시스템 취약점 권고",
    },
    {
        "id": "US_CISA_NEWS", "country": "US", "org": "CISA",
        "name": "CISA News",
        "url": "https://www.cisa.gov/news.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "CISA 뉴스 및 공지",
    },

    # ── 🇬🇧 영국 (UK) ────────────────────────────────────────────────────────
    {
        "id": "UK_NCSC", "country": "UK", "org": "NCSC UK",
        "name": "NCSC UK Alerts",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/news-alerts-and-guidance.json",
        "type": "json", "priority": 2,
        "lang": "en", "desc": "영국 국가사이버보안센터 경보",
    },
    {
        "id": "UK_NCSC_RSS", "country": "UK", "org": "NCSC UK",
        "name": "NCSC UK RSS",
        "url": "https://www.ncsc.gov.uk/feeds/news-and-blogs.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "NCSC 뉴스 및 블로그",
    },

    # ── 🇩🇪 독일 (DE) ────────────────────────────────────────────────────────
    {
        "id": "DE_BSI", "country": "DE", "org": "BSI",
        "name": "BSI CERT-Bund WID",
        "url": "https://wid.cert-bund.de/content/public/securityAdvisory/filter;advisory=all;advisoryFeed=all/rss",
        "type": "rss", "priority": 2,
        "lang": "de", "desc": "독일 BSI 취약점 보고서",
    },
    {
        "id": "DE_BSI_NEWS", "country": "DE", "org": "BSI",
        "name": "BSI 보안 뉴스",
        "url": "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSS_Cybersicherheit_en.xml",
        "type": "rss", "priority": 3,
        "lang": "de", "desc": "BSI 사이버보안 뉴스",
    },

    # ── 🇫🇷 프랑스 (FR) ──────────────────────────────────────────────────────
    {
        "id": "FR_CERT", "country": "FR", "org": "ANSSI CERT-FR",
        "name": "CERT-FR Bulletins",
        "url": "https://www.cert.ssi.gouv.fr/feed/",
        "type": "rss", "priority": 2,
        "lang": "fr", "desc": "프랑스 CERT 취약점 권고",
    },

    # ── 🇯🇵 일본 (JP) ────────────────────────────────────────────────────────
    {
        "id": "JP_JVN", "country": "JP", "org": "IPA/JPCERT JVN",
        "name": "JVN 취약점 정보",
        "url": "https://jvn.jp/rss/jvn.rdf",
        "type": "rss", "priority": 1,
        "lang": "ja", "desc": "일본 JVN 취약점 데이터베이스",
    },
    {
        "id": "JP_JPCERT", "country": "JP", "org": "JPCERT/CC",
        "name": "JPCERT 알림",
        "url": "https://www.jpcert.or.jp/rss/jpcert.rdf",
        "type": "rss", "priority": 2,
        "lang": "ja", "desc": "JPCERT/CC 보안 알림",
    },
    {
        "id": "JP_IPA", "country": "JP", "org": "IPA",
        "name": "IPA 보안 정보",
        "url": "https://www.ipa.go.jp/security/rss/alert.rdf",
        "type": "rss", "priority": 2,
        "lang": "ja", "desc": "IPA 보안 정보 제공",
    },

    # ── 🇦🇺 호주 (AU) ────────────────────────────────────────────────────────
    {
        "id": "AU_ACSC", "country": "AU", "org": "ACSC",
        "name": "ACSC Alerts",
        "url": "https://www.cyber.gov.au/about-us/news-media-publications/alerts-and-advisories/rss.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "호주 사이버보안센터 경보",
    },

    # ── 🇨🇦 캐나다 (CA) ──────────────────────────────────────────────────────
    {
        "id": "CA_CCCS", "country": "CA", "org": "CCCS",
        "name": "CCCS Advisories",
        "url": "https://cyber.gc.ca/api/v1/rss/en/advisories",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "캐나다 사이버보안센터 권고",
    },

    # ── 🇪🇺 유럽연합 (EU) ────────────────────────────────────────────────────
    {
        "id": "EU_ENISA", "country": "EU", "org": "ENISA",
        "name": "ENISA 뉴스",
        "url": "https://www.enisa.europa.eu/news/enisa-news/RSS",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "EU 사이버보안청 뉴스",
    },
    {
        "id": "EU_CERT", "country": "EU", "org": "CERT-EU",
        "name": "CERT-EU 권고",
        "url": "https://www.cert.europa.eu/publications/threat-intelligence/feed",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "EU 기관 CERT 보안 권고",
    },

    # ── 🌐 글로벌 데이터베이스 ──────────────────────────────────────────────
    {
        "id": "GLOBAL_OSV", "country": "GLOBAL", "org": "Google OSV",
        "name": "OSV 취약점 데이터베이스",
        "url": "https://api.osv.dev/v1/query",
        "type": "api", "priority": 1,
        "lang": "en", "desc": "Google OSV: Python/npm/Maven/Go/Rust 등",
    },
    {
        "id": "GLOBAL_GHSA", "country": "GLOBAL", "org": "GitHub",
        "name": "GitHub Security Advisories",
        "url": "https://api.github.com/advisories",
        "type": "api", "priority": 1,
        "lang": "en", "desc": "GitHub GHSA 보안 권고",
    },
    {
        "id": "GLOBAL_EXPLOIT_DB", "country": "GLOBAL", "org": "Exploit-DB",
        "name": "Exploit Database",
        "url": "https://www.exploit-db.com/rss.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "공개 익스플로잇 DB",
    },
    {
        "id": "GLOBAL_PACKETSTORM", "country": "GLOBAL", "org": "Packet Storm",
        "name": "Packet Storm Security",
        "url": "https://rss.packetstormsecurity.com/",
        "type": "rss", "priority": 3,
        "lang": "en", "desc": "Packet Storm 취약점·익스플로잇",
    },
    {
        "id": "GLOBAL_SECURITYFOCUS", "country": "GLOBAL", "org": "SecurityFocus",
        "name": "SecurityFocus Vulnerabilities",
        "url": "https://www.securityfocus.com/rss/vulnerabilities.xml",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "SecurityFocus Bugtraq",
    },
    {
        "id": "GLOBAL_FULLDISC", "country": "GLOBAL", "org": "Full Disclosure",
        "name": "Full Disclosure Mailing List",
        "url": "https://seclists.org/rss/fulldisclosure.rss",
        "type": "rss", "priority": 3,
        "lang": "en", "desc": "취약점 전체 공개 메일링리스트",
    },
    {
        "id": "GLOBAL_CERT_CC", "country": "GLOBAL", "org": "CERT/CC",
        "name": "CERT/CC Advisories",
        "url": "https://www.kb.cert.org/vuls/atomfeed",
        "type": "atom", "priority": 1,
        "lang": "en", "desc": "카네기멜론 CERT/CC 취약점",
    },
    {
        "id": "GLOBAL_VULNWATCH", "country": "GLOBAL", "org": "VulnWatch",
        "name": "VulnWatch",
        "url": "https://seclists.org/rss/vulnwatch.rss",
        "type": "rss", "priority": 3,
        "lang": "en", "desc": "VulnWatch 취약점 목록",
    },
    {
        "id": "GLOBAL_OSS_SEC", "country": "GLOBAL", "org": "oss-security",
        "name": "oss-security ML",
        "url": "https://seclists.org/rss/oss-sec.rss",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "오픈소스 보안 메일링리스트",
    },
    {
        "id": "GLOBAL_BUGTRAQ", "country": "GLOBAL", "org": "Bugtraq",
        "name": "Bugtraq",
        "url": "https://seclists.org/rss/bugtraq.rss",
        "type": "rss", "priority": 2,
        "lang": "en", "desc": "Bugtraq 취약점 리스트",
    },
]


class GlobalVulnCollector:
    """
    전 세계 취약점 인텔리전스 수집기

    33개+ 피드 / 21개국 기관 / RSS·JSON·API·Atom 모두 지원
    SQLite 누적 저장 (중복 방지, 무결성 보장)
    """

    def __init__(self, db_path: str = "./global_vuln.db",
                 timeout: int = 30, retry: int = 2):
        self.db_path = db_path
        self.timeout = timeout
        self.retry   = retry
        self._init_db()

    # ── DB 초기화 ─────────────────────────────────────────────────────────────
    def _init_db(self) -> None:
        conn = self._conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS vuln_items (
                hash           TEXT PRIMARY KEY,
                feed_id        TEXT NOT NULL,
                country        TEXT NOT NULL,
                org            TEXT NOT NULL,
                feed_name      TEXT NOT NULL,
                title          TEXT NOT NULL,
                link           TEXT,
                pub_date       TEXT,
                description    TEXT,
                cve_ids        TEXT,     -- JSON array
                cvss_score     REAL DEFAULT 0.0,
                severity       TEXT DEFAULT 'UNKNOWN',
                affected_sw    TEXT,     -- JSON array
                exploited      INTEGER DEFAULT 0,  -- KEV 포함 여부
                lang           TEXT DEFAULT 'en',
                raw_data       TEXT,
                collected_at   TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS feed_stats (
                feed_id        TEXT PRIMARY KEY,
                last_collected TEXT,
                total_items    INTEGER DEFAULT 0,
                last_new       INTEGER DEFAULT 0,
                last_error     TEXT,
                success_count  INTEGER DEFAULT 0,
                fail_count     INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_country  ON vuln_items(country);
            CREATE INDEX IF NOT EXISTS idx_cve      ON vuln_items(cve_ids);
            CREATE INDEX IF NOT EXISTS idx_pub_date ON vuln_items(pub_date);
            CREATE INDEX IF NOT EXISTS idx_severity ON vuln_items(severity);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 전체 수집 ─────────────────────────────────────────────────────────────
    def collect_all(self, countries: List[str] = None,
                    priority_max: int = 3) -> Dict:
        """
        전체 피드 수집

        Args:
            countries: 수집할 국가 코드 목록 (None이면 전체)
            priority_max: 우선순위 필터 (1=핵심, 2=중요, 3=일반)
        """
        feeds = GLOBAL_FEEDS
        if countries:
            feeds = [f for f in feeds if f["country"] in countries]
        feeds = [f for f in feeds if f["priority"] <= priority_max]

        results = {}
        total_new = 0

        for feed in feeds:
            try:
                items, new_cnt = self._collect_feed(feed)
                results[feed["id"]] = {
                    "feed": feed["name"], "country": feed["country"],
                    "org": feed["org"], "items": len(items),
                    "new": new_cnt, "status": "ok"
                }
                total_new += new_cnt
                self._update_stats(feed["id"], len(items), new_cnt)
                logger.info("[%s/%s] %s: %d건 (신규:%d)",
                            feed["country"], feed["org"],
                            feed["name"], len(items), new_cnt)
                time.sleep(1.5)
            except Exception as e:
                logger.warning("[%s] 수집 실패: %s", feed["id"], e)
                results[feed["id"]] = {
                    "feed": feed["name"], "country": feed["country"],
                    "org": feed["org"], "items": 0,
                    "new": 0, "status": f"error: {e}"
                }
                self._update_stats(feed["id"], 0, 0, str(e))

        return {
            "feeds_attempted": len(feeds),
            "feeds_ok": sum(1 for r in results.values() if r["status"] == "ok"),
            "total_new": total_new,
            "results": results,
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    # ── 피드 유형별 수집 ──────────────────────────────────────────────────────
    def _collect_feed(self, feed: Dict) -> Tuple[List[Dict], int]:
        ftype = feed.get("type", "rss")
        if ftype in ("rss", "atom"):
            return self._collect_rss(feed)
        elif ftype == "json":
            return self._collect_json(feed)
        elif ftype == "api":
            return self._collect_api(feed)
        return [], 0

    def _fetch(self, url: str) -> bytes:
        """HTTP 가져오기 (재시도 포함)"""
        for attempt in range(self.retry):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "NextSAST/6.0 GlobalVulnCollector",
                        "Accept": "application/rss+xml,application/xml,application/json,*/*",
                    }
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.read()
            except (urllib.error.HTTPError, urllib.error.URLError) as e:
                if attempt == self.retry - 1:
                    raise
                time.sleep(2 ** attempt)
        return b""

    def _collect_rss(self, feed: Dict) -> Tuple[List[Dict], int]:
        """RSS/Atom 수집"""
        data = self._fetch(feed["url"])
        xml_str = data.decode("utf-8", errors="replace")
        xml_str = re.sub(r' xmlns[^=]*="[^"]*"', '', xml_str)

        items = []
        try:
            root = ET.fromstring(xml_str)
            # RSS 2.0 / Atom 모두 처리
            entries = (root.findall(".//item") or
                       root.findall(".//entry"))
            for entry in entries:
                title = (self._el(entry, "title") or
                         self._el(entry, "{http://www.w3.org/2005/Atom}title") or "")
                link  = (self._el(entry, "link") or
                         self._el_attr(entry, "link", "href") or "")
                desc  = (self._el(entry, "description") or
                         self._el(entry, "summary") or
                         self._el(entry, "content") or "")
                pub   = (self._el(entry, "pubDate") or
                         self._el(entry, "published") or
                         self._el(entry, "updated") or "")

                item = self._build_item(feed, title, link, desc, pub,
                                        ET.tostring(entry, encoding="unicode")[:3000])
                if item:
                    items.append(item)
        except ET.ParseError as e:
            logger.debug("[%s] XML 파싱 오류: %s", feed["id"], e)
        return items, self._save_items(items)

    def _collect_json(self, feed: Dict) -> Tuple[List[Dict], int]:
        """JSON 피드 수집 (CISA KEV 등)"""
        data = self._fetch(feed["url"])
        try:
            obj = json.loads(data)
        except json.JSONDecodeError:
            return [], 0

        items = []
        # CISA KEV 형식
        if "vulnerabilities" in obj:
            for v in obj["vulnerabilities"]:
                cve_id = v.get("cveID", "")
                title  = v.get("vulnerabilityName", cve_id)
                desc   = v.get("shortDescription", "")
                pub    = v.get("dateAdded", "")
                item   = self._build_item(
                    feed, title, "", desc, pub,
                    json.dumps(v, ensure_ascii=False)[:3000]
                )
                if item:
                    item["cve_ids"] = json.dumps([cve_id], ensure_ascii=False)
                    item["exploited"] = 1  # KEV는 모두 악용 확인
                    items.append(item)
        # NCSC UK 형식
        elif "items" in obj:
            for v in obj["items"]:
                title = v.get("title", "")
                desc  = v.get("summary", "")
                pub   = v.get("date", "")
                link  = v.get("url", "")
                item  = self._build_item(feed, title, link, desc, pub,
                                          json.dumps(v)[:3000])
                if item:
                    items.append(item)
        return items, self._save_items(items)

    def _collect_api(self, feed: Dict) -> Tuple[List[Dict], int]:
        """API 수집 (OSV, GHSA 등) — 기본 구현"""
        if feed["id"] == "GLOBAL_GHSA":
            return self._collect_ghsa()
        elif feed["id"] == "GLOBAL_OSV":
            return [], 0  # OSV는 별도 패키지별 조회
        return [], 0

    def _collect_ghsa(self) -> Tuple[List[Dict], int]:
        """GitHub Security Advisories 수집"""
        try:
            data = self._fetch("https://api.github.com/advisories?per_page=100&type=reviewed")
            items_raw = json.loads(data)
            items = []
            feed = next(f for f in GLOBAL_FEEDS if f["id"] == "GLOBAL_GHSA")
            for adv in items_raw:
                cves = [id["value"] for id in adv.get("identifiers", [])
                        if id.get("type") == "CVE"]
                item = self._build_item(
                    feed,
                    title=adv.get("summary", ""),
                    link=adv.get("html_url", ""),
                    desc=adv.get("description", "")[:1000],
                    pub=adv.get("published_at", ""),
                    raw=json.dumps(adv)[:3000],
                )
                if item:
                    item["cve_ids"] = json.dumps(cves, ensure_ascii=False)
                    sev = adv.get("severity", "").upper()
                    item["severity"] = sev if sev in ("CRITICAL","HIGH","MEDIUM","LOW") else "UNKNOWN"
                    cvss = adv.get("cvss", {})
                    if cvss:
                        item["cvss_score"] = cvss.get("score", 0.0)
                    items.append(item)
            return items, self._save_items(items)
        except Exception as e:
            logger.debug("GHSA 수집 오류: %s", e)
            return [], 0

    # ── 아이템 빌드 ───────────────────────────────────────────────────────────
    def _build_item(self, feed: Dict, title: str, link: str,
                    desc: str, pub: str, raw: str) -> Optional[Dict]:
        if not title.strip():
            return None
        content_hash = hashlib.sha256(
            f"{feed['id']}{title}{link}".encode()
        ).hexdigest()
        cve_ids = list(set(re.findall(r'CVE-\d{4}-\d{4,7}',
                                       title + " " + desc)))
        severity = self._estimate_severity(title + " " + desc)
        return {
            "hash":         content_hash,
            "feed_id":      feed["id"],
            "country":      feed["country"],
            "org":          feed["org"],
            "feed_name":    feed["name"],
            "title":        title[:500],
            "link":         link[:1000],
            "pub_date":     self._normalize_date(pub),
            "description":  desc[:3000],
            "cve_ids":      json.dumps(cve_ids, ensure_ascii=False),
            "cvss_score":   0.0,
            "severity":     severity,
            "affected_sw":  json.dumps([]),
            "exploited":    0,
            "lang":         feed.get("lang", "en"),
            "raw_data":     raw[:5000],
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _el(self, element: ET.Element, tag: str) -> str:
        el = element.find(tag)
        return (el.text or "").strip() if el is not None else ""

    def _el_attr(self, element: ET.Element, tag: str, attr: str) -> str:
        el = element.find(tag)
        return (el.get(attr, "") or "").strip() if el is not None else ""

    def _estimate_severity(self, text: str) -> str:
        text_l = text.lower()
        if any(k in text_l for k in ("critical","cvss 9","cvss 10","actively exploited","rce")):
            return "CRITICAL"
        if any(k in text_l for k in ("high","important","significant","remote code")):
            return "HIGH"
        if any(k in text_l for k in ("medium","moderate","disclosure")):
            return "MEDIUM"
        if any(k in text_l for k in ("low","minor","informational")):
            return "LOW"
        return "UNKNOWN"

    def _normalize_date(self, date_str: str) -> str:
        if not date_str:
            return datetime.now(timezone.utc).isoformat()
        for fmt in ("%a, %d %b %Y %H:%M:%S %z",
                    "%Y-%m-%dT%H:%M:%SZ",
                    "%Y-%m-%dT%H:%M:%S%z",
                    "%Y-%m-%d"):
            try:
                return datetime.strptime(date_str[:25].strip(), fmt).isoformat()
            except ValueError:
                continue
        return date_str[:50]

    # ── DB 저장 ───────────────────────────────────────────────────────────────
    def _save_items(self, items: List[Dict]) -> int:
        if not items:
            return 0
        conn = self._conn()
        new_cnt = 0
        for item in items:
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO vuln_items
                    (hash, feed_id, country, org, feed_name, title, link,
                     pub_date, description, cve_ids, cvss_score, severity,
                     affected_sw, exploited, lang, raw_data, collected_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    item["hash"], item["feed_id"], item["country"], item["org"],
                    item["feed_name"], item["title"], item["link"],
                    item["pub_date"], item["description"], item["cve_ids"],
                    item["cvss_score"], item["severity"], item["affected_sw"],
                    item["exploited"], item["lang"], item["raw_data"],
                    item["collected_at"],
                ))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    new_cnt += 1
            except sqlite3.Error as e:
                logger.debug("DB 저장 오류: %s", e)
        conn.commit()
        conn.close()
        return new_cnt

    def _update_stats(self, feed_id: str, total: int, new: int,
                      error: str = "") -> None:
        conn = self._conn()
        conn.execute("""
            INSERT INTO feed_stats (feed_id, last_collected, total_items, last_new, last_error, success_count)
            VALUES (?,?,?,?,?,1)
            ON CONFLICT(feed_id) DO UPDATE SET
                last_collected=excluded.last_collected,
                total_items=total_items + excluded.total_items,
                last_new=excluded.last_new,
                last_error=excluded.last_error,
                success_count=success_count + (CASE WHEN ?='' THEN 1 ELSE 0 END),
                fail_count=fail_count + (CASE WHEN ?!='' THEN 1 ELSE 0 END)
        """, (feed_id, datetime.now(timezone.utc).isoformat(),
              total, new, error, error, error))
        conn.commit()
        conn.close()

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def search_cve(self, cve_id: str) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM vuln_items WHERE cve_ids LIKE ?
            ORDER BY pub_date DESC LIMIT 50
        """, (f"%{cve_id}%",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_by_country(self, country: str, days: int = 30,
                        limit: int = 100) -> List[Dict]:
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM vuln_items WHERE country=?
            AND collected_at > datetime('now', ?)
            ORDER BY pub_date DESC LIMIT ?
        """, (country, f"-{days} days", limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_exploited(self, days: int = 30) -> List[Dict]:
        """악용 확인(KEV) 취약점만 반환"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM vuln_items WHERE exploited=1
            AND collected_at > datetime('now', ?)
            ORDER BY pub_date DESC
        """, (f"-{days} days",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total   = conn.execute("SELECT COUNT(*) FROM vuln_items").fetchone()[0]
        by_ctry = {r[0]: r[1] for r in conn.execute(
            "SELECT country, COUNT(*) FROM vuln_items GROUP BY country ORDER BY 2 DESC")}
        by_sev  = {r[0]: r[1] for r in conn.execute(
            "SELECT severity, COUNT(*) FROM vuln_items GROUP BY severity")}
        exploited= conn.execute("SELECT COUNT(*) FROM vuln_items WHERE exploited=1").fetchone()[0]
        recent   = conn.execute(
            "SELECT COUNT(*) FROM vuln_items WHERE collected_at > datetime('now','-7 days')"
        ).fetchone()[0]
        conn.close()
        return {
            "total_items": total,
            "recent_7days": recent,
            "exploited_total": exploited,
            "by_country": by_ctry,
            "by_severity": by_sev,
            "feeds_configured": len(GLOBAL_FEEDS),
        }
