"""
threat_intel/global_collector.py — NextSAST v7.1 글로벌 위협 인텔리전스 수집기
==========================================================================
12개국 보안 기관 취약점 정보 실시간 누적 수집

기관 목록:
  🇰🇷 KR   KISA 보호나라          — 12채널 RSS (kisa_collector_v2 연동)
  🇺🇸 US   CISA KEV               — Known Exploited Vulnerabilities
  🇺🇸 US   NVD/NIST               — National Vulnerability Database
  🇺🇸 US   US-CERT                — ICS-CERT Alerts + Advisories
  🇯🇵 JP   JPCERT/CC              — Japan Computer Emergency Response Team
  🇯🇵 JP   JVN (Japan Vuln Notes) — 일본 취약점 노트
  🇬🇧 UK   NCSC-UK                — National Cyber Security Centre
  🇪🇺 EU   ENISA                  — European Union Agency for Cybersecurity
  🇩🇪 DE   BSI                    — Bundesamt für Sicherheit
  🇦🇺 AU   ASD/ACSC               — Australian Cyber Security Centre
  🇨🇦 CA   CCCS                   — Canadian Centre for Cyber Security
  🌐 GL   GitHub GHSA             — GitHub Security Advisories
  🌐 GL   OSV                    — Google Open Source Vulnerabilities
  🌐 GL   CVE Mitre               — Official CVE List
"""
from __future__ import annotations

import re
import json
import time
import logging
import sqlite3
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

logger = logging.getLogger("nextsast.threat_intel")

_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# ── 글로벌 수집 소스 정의 ──────────────────────────────────────────────────
GLOBAL_SOURCES: Dict[str, Dict] = {

    # ── US / CISA ──────────────────────────────────────────────────────────
    "CISA_KEV": {
        "country": "US", "country_name": "미국",
        "agency": "CISA", "agency_full": "Cybersecurity and Infrastructure Security Agency",
        "type": "json_api",
        "url":  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "priority": "CRITICAL",
        "description": "알려진 악용 취약점(KEV) 카탈로그 — 즉시 패치 필요",
    },
    "US_CERT_ALERTS": {
        "country": "US", "country_name": "미국",
        "agency": "US-CERT", "agency_full": "United States Computer Emergency Readiness Team",
        "type": "rss",
        "url":  "https://www.cisa.gov/uscert/ncas/alerts.xml",
        "priority": "HIGH",
        "description": "US-CERT 공식 보안 경보",
    },
    "US_CERT_BULLETINS": {
        "country": "US", "country_name": "미국",
        "agency": "US-CERT", "agency_full": "United States Computer Emergency Readiness Team",
        "type": "rss",
        "url":  "https://www.cisa.gov/uscert/ncas/bulletins.xml",
        "priority": "MEDIUM",
        "description": "US-CERT 주간 취약점 요약 게시판",
    },
    "ICS_CERT_ADVISORIES": {
        "country": "US", "country_name": "미국",
        "agency": "ICS-CERT",
        "type": "rss",
        "url":  "https://www.cisa.gov/uscert/ics/advisories-feed/",
        "priority": "HIGH",
        "description": "산업제어시스템(ICS/SCADA) 보안 권고",
    },

    # ── Japan / JPCERT ────────────────────────────────────────────────────
    "JPCERT_ALERTS": {
        "country": "JP", "country_name": "일본",
        "agency": "JPCERT/CC",
        "type": "rss",
        "url":  "https://www.jpcert.or.jp/rss/jpcert.rdf",
        "priority": "HIGH",
        "description": "JPCERT/CC 최신 보안 경보 및 취약점",
    },
    "JVN_VULNS": {
        "country": "JP", "country_name": "일본",
        "agency": "JVN",
        "type": "rss",
        "url":  "https://jvn.jp/rss/jvn.rdf",
        "priority": "MEDIUM",
        "description": "일본 취약점 노트(JVN) RSS",
    },
    "JVNDB": {
        "country": "JP", "country_name": "일본",
        "agency": "JVN DB",
        "type": "rss",
        "url":  "https://jvndb.jvn.jp/en/rss/jvndb.rdf",
        "priority": "MEDIUM",
        "description": "JVN 취약점 데이터베이스 (영문)",
    },

    # ── UK / NCSC ─────────────────────────────────────────────────────────
    "NCSC_UK_ALERTS": {
        "country": "UK", "country_name": "영국",
        "agency": "NCSC-UK",
        "type": "rss",
        "url":  "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
        "priority": "HIGH",
        "description": "영국 국가사이버보안센터 보안 권고 및 지침",
    },
    "NCSC_UK_GUIDANCE": {
        "country": "UK", "country_name": "영국",
        "agency": "NCSC-UK",
        "type": "rss",
        "url":  "https://www.ncsc.gov.uk/api/1/services/v1/guidance-rss-feed.xml",
        "priority": "LOW",
        "description": "NCSC-UK 보안 가이드라인",
    },

    # ── EU / ENISA ────────────────────────────────────────────────────────
    "ENISA_NEWS": {
        "country": "EU", "country_name": "유럽연합",
        "agency": "ENISA",
        "type": "rss",
        "url":  "https://www.enisa.europa.eu/news/enisa-news/RSS",
        "priority": "MEDIUM",
        "description": "EU 사이버보안청 최신 뉴스 및 위협 보고서",
    },

    # ── Germany / BSI ─────────────────────────────────────────────────────
    "BSI_WARNINGS": {
        "country": "DE", "country_name": "독일",
        "agency": "BSI",
        "type": "rss",
        "url":  "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed_Warnungen/RSSNewsfeed_Warnungen.xml",
        "priority": "HIGH",
        "description": "독일 연방정보보안청(BSI) 보안 경고",
    },
    "BSI_PRESS": {
        "country": "DE", "country_name": "독일",
        "agency": "BSI",
        "type": "rss",
        "url":  "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed_Presse/RSSNewsfeed_Presse.xml",
        "priority": "LOW",
        "description": "BSI 보도자료",
    },

    # ── Australia / ACSC ──────────────────────────────────────────────────
    "ACSC_ALERTS": {
        "country": "AU", "country_name": "호주",
        "agency": "ACSC",
        "type": "rss",
        "url":  "https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/feed",
        "priority": "HIGH",
        "description": "호주 사이버보안센터(ACSC) 경보 및 권고",
    },

    # ── Canada / CCCS ─────────────────────────────────────────────────────
    "CCCS_ADVISORIES": {
        "country": "CA", "country_name": "캐나다",
        "agency": "CCCS",
        "type": "rss",
        "url":  "https://www.cyber.gc.ca/api/node/security-advisory?_format=api_json",
        "priority": "HIGH",
        "description": "캐나다 사이버보안센터 보안 권고",
    },

    # ── Global OSS ────────────────────────────────────────────────────────
    "GHSA_FEED": {
        "country": "GL", "country_name": "글로벌",
        "agency": "GitHub Security",
        "type": "graphql",
        "url":  "https://api.github.com/graphql",
        "priority": "HIGH",
        "description": "GitHub Security Advisory Database (모든 생태계)",
    },
    "OSV_ALL": {
        "country": "GL", "country_name": "글로벌",
        "agency": "Google OSV",
        "type": "json_api",
        "url":  "https://api.osv.dev/v1/query",
        "priority": "MEDIUM",
        "description": "Google Open Source Vulnerabilities (PyPI/npm/Maven/Go/Rust)",
    },
    "CVE_MITRE_RECENT": {
        "country": "GL", "country_name": "글로벌",
        "agency": "MITRE CVE",
        "type": "json_api",
        "url":  "https://cveawg.mitre.org/api/cve/recent",
        "priority": "HIGH",
        "description": "MITRE CVE 공식 최신 목록",
    },
}


class GlobalThreatIntelCollector:
    """
    글로벌 위협 인텔리전스 통합 수집기

    수집 전략:
      1. RSS/Atom  : XML 피드 파싱
      2. JSON API  : 구조화 JSON 수집
      3. GraphQL   : GitHub GHSA 쿼리
      4. 전체 SQLite 누적 저장 (중복 해시 제거)
      5. 수집 이력 로그 자동 기록
    """

    def __init__(self, db_path: str = "./data/global_threat.db",
                 timeout: int = 25):
        self.db_path = db_path
        self.timeout = timeout
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    # ── DB 초기화 ─────────────────────────────────────────────────────────
    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS threat_items (
                id            TEXT PRIMARY KEY,
                source_key    TEXT NOT NULL,
                country       TEXT,
                agency        TEXT,
                title         TEXT,
                pub_date      TEXT,
                link          TEXT,
                summary       TEXT,
                cve_ids       TEXT,   -- JSON array
                cvss_score    REAL DEFAULT 0.0,
                severity      TEXT DEFAULT 'MEDIUM',
                category      TEXT,
                products      TEXT,   -- JSON array
                is_kev        INTEGER DEFAULT 0,   -- CISA KEV 여부
                raw           TEXT,
                collected_at  TEXT NOT NULL,
                hash          TEXT UNIQUE,
                tags          TEXT    -- JSON array
            );
            CREATE INDEX IF NOT EXISTS idx_ti_source  ON threat_items(source_key);
            CREATE INDEX IF NOT EXISTS idx_ti_country ON threat_items(country);
            CREATE INDEX IF NOT EXISTS idx_ti_date    ON threat_items(pub_date);
            CREATE INDEX IF NOT EXISTS idx_ti_cve     ON threat_items(cve_ids);
            CREATE INDEX IF NOT EXISTS idx_ti_kev     ON threat_items(is_kev);

            CREATE TABLE IF NOT EXISTS collection_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                source_key  TEXT,
                collected_at TEXT,
                items_new   INTEGER DEFAULT 0,
                items_dup   INTEGER DEFAULT 0,
                duration_ms INTEGER DEFAULT 0,
                error       TEXT
            );
            """)

    # ── 전체 수집 ─────────────────────────────────────────────────────────
    def collect_all(self, sources: List[str] = None,
                    delay: float = 1.0) -> Dict[str, int]:
        """모든 소스(또는 지정 소스) 수집. 채널별 신규 건수 반환."""
        targets = sources or list(GLOBAL_SOURCES.keys())
        results: Dict[str, int] = {}
        for key in targets:
            src = GLOBAL_SOURCES.get(key)
            if not src:
                continue
            t0 = time.time()
            try:
                new_cnt, dup_cnt = self._collect_source(key, src)
                results[key] = new_cnt
                dur = int((time.time() - t0) * 1000)
                self._log(key, new_cnt, dup_cnt, dur, None)
                logger.info("[%s][%s/%s] 신규:%d 중복:%d (%dms)",
                            src["country"], src["agency"], key,
                            new_cnt, dup_cnt, dur)
            except Exception as e:
                results[key] = -1
                self._log(key, 0, 0, 0, str(e)[:200])
                logger.warning("[%s] 수집 실패: %s", key, e)
            time.sleep(delay)
        return results

    def collect_country(self, country_code: str) -> Dict[str, int]:
        """특정 국가 코드의 소스만 수집 (예: 'JP', 'US', 'KR')"""
        keys = [k for k, v in GLOBAL_SOURCES.items()
                if v["country"] == country_code.upper()]
        return self.collect_all(keys)

    def collect_critical_only(self) -> Dict[str, int]:
        """CRITICAL 우선순위 소스만 수집 (CISA KEV, KISA 경보 등)"""
        keys = [k for k, v in GLOBAL_SOURCES.items()
                if v["priority"] == "CRITICAL"]
        return self.collect_all(keys)

    # ── 소스별 수집 ───────────────────────────────────────────────────────
    def _collect_source(self, key: str,
                         src: Dict) -> Tuple[int, int]:
        kind = src.get("type", "rss")
        if kind == "rss":
            return self._collect_rss(key, src)
        elif kind == "json_api":
            if "cisa.gov/sites" in src["url"]:
                return self._collect_cisa_kev(key, src)
            return self._collect_json(key, src)
        elif kind == "graphql":
            return self._collect_ghsa(key, src)
        return 0, 0

    def _collect_rss(self, key: str, src: Dict) -> Tuple[int, int]:
        import requests
        import xml.etree.ElementTree as ET
        try:
            r = requests.get(src["url"], timeout=self.timeout,
                             headers={"User-Agent": "NextSAST/6.0"})
            r.raise_for_status()
        except Exception as e:
            logger.debug("RSS 요청 실패 [%s]: %s", key, e)
            return 0, 0

        try:
            root = ET.fromstring(r.content)
        except ET.ParseError:
            return 0, 0

        ns = {"atom": "http://www.w3.org/2005/Atom",
              "dc":   "http://purl.org/dc/elements/1.1/",
              "rdf":  "http://www.w3.org/1999/02/22-rdf-syntax-ns#"}
        items = (root.findall(".//item") or
                 root.findall(".//atom:entry", ns))

        new_cnt = dup_cnt = 0
        for item in items[:50]:
            parsed = self._parse_rss_item(item, key, src, ns)
            if parsed:
                if self._save(parsed):
                    new_cnt += 1
                else:
                    dup_cnt += 1
        return new_cnt, dup_cnt

    def _parse_rss_item(self, item, key: str,
                         src: Dict, ns: Dict) -> Optional[Dict]:
        def _t(tag: str) -> str:
            # 네임스페이스 없는 버전 먼저
            el = item.find(tag)
            if el is None:
                for prefix, uri in ns.items():
                    el = item.find(f"{{{uri}}}{tag.split(':')[-1]}")
                    if el is not None:
                        break
            return (el.text or "").strip() if el is not None else ""

        title   = _t("title")
        link    = _t("link")
        date    = _t("pubDate") or _t("date") or _t("updated")
        summary = _t("description") or _t("summary") or _t("content")

        if not title:
            return None

        text    = f"{title} {summary}"
        cves    = list(set(_CVE_PATTERN.findall(text)))
        sev     = self._infer_severity(text, src.get("priority", "MEDIUM"))
        item_hash = hashlib.sha256(f"{key}:{title}:{link}".encode()).hexdigest()

        return {
            "id":           item_hash[:24],
            "source_key":   key,
            "country":      src.get("country", "GL"),
            "agency":       src.get("agency", ""),
            "title":        title,
            "pub_date":     date,
            "link":         link,
            "summary":      summary[:2000],
            "cve_ids":      json.dumps(cves),
            "cvss_score":   0.0,
            "severity":     sev,
            "category":     src.get("type", "rss"),
            "products":     json.dumps([]),
            "is_kev":       0,
            "raw":          summary[:5000],
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "hash":         item_hash,
            "tags":         json.dumps([src.get("country",""), src.get("agency","")]),
        }

    def _collect_cisa_kev(self, key: str,
                           src: Dict) -> Tuple[int, int]:
        """CISA KEV JSON 카탈로그 수집"""
        import requests
        try:
            r = requests.get(src["url"], timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
        except Exception as e:
            logger.debug("CISA KEV 실패: %s", e)
            return 0, 0

        vulns = data.get("vulnerabilities", [])
        new_cnt = dup_cnt = 0
        for v in vulns:
            cve_id    = v.get("cveID", "")
            title     = f"[KEV] {cve_id} — {v.get('vulnerabilityName','')}"
            summary   = (f"벤더: {v.get('vendorProject','')} | "
                         f"제품: {v.get('product','')} | "
                         f"추가일: {v.get('dateAdded','')} | "
                         f"마감: {v.get('dueDate','')} | "
                         f"{v.get('shortDescription','')}")
            item_hash = hashlib.sha256(f"KEV:{cve_id}".encode()).hexdigest()
            parsed = {
                "id":           item_hash[:24],
                "source_key":   key,
                "country":      "US",
                "agency":       "CISA",
                "title":        title,
                "pub_date":     v.get("dateAdded",""),
                "link":         f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "summary":      summary[:2000],
                "cve_ids":      json.dumps([cve_id] if cve_id else []),
                "cvss_score":   0.0,
                "severity":     "CRITICAL",  # KEV는 항상 CRITICAL
                "category":     "kev",
                "products":     json.dumps([v.get("product","")]),
                "is_kev":       1,
                "raw":          json.dumps(v),
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "hash":         item_hash,
                "tags":         json.dumps(["KEV","CISA","must-patch"]),
            }
            if self._save(parsed):
                new_cnt += 1
            else:
                dup_cnt += 1
        return new_cnt, dup_cnt

    def _collect_json(self, key: str, src: Dict) -> Tuple[int, int]:
        """범용 JSON API 수집"""
        import requests
        try:
            r = requests.get(src["url"], timeout=self.timeout,
                             headers={"User-Agent": "NextSAST/6.0"})
            r.raise_for_status()
            data = r.json()
        except Exception as e:
            logger.debug("JSON API 실패 [%s]: %s", key, e)
            return 0, 0
        # 범용 파싱 (배열 또는 items 키)
        items = data if isinstance(data, list) else data.get("items", [])
        new_cnt = dup_cnt = 0
        for item in items[:50]:
            if not isinstance(item, dict):
                continue
            title   = (item.get("title") or item.get("id") or "")[:300]
            summary = str(item.get("description") or item.get("summary", ""))[:2000]
            link    = item.get("link") or item.get("url") or ""
            cves    = list(set(_CVE_PATTERN.findall(f"{title} {summary}")))
            h       = hashlib.sha256(f"{key}:{title}:{link}".encode()).hexdigest()
            parsed  = {
                "id": h[:24], "source_key": key,
                "country": src.get("country","GL"),
                "agency": src.get("agency",""),
                "title": title, "pub_date": item.get("date",""),
                "link": link, "summary": summary,
                "cve_ids": json.dumps(cves), "cvss_score": 0.0,
                "severity": self._infer_severity(f"{title} {summary}",
                                                  src.get("priority","MEDIUM")),
                "category": "json_api", "products": json.dumps([]),
                "is_kev": 0, "raw": json.dumps(item)[:3000],
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "hash": h, "tags": json.dumps([src.get("country","")]),
            }
            if self._save(parsed):
                new_cnt += 1
            else:
                dup_cnt += 1
        return new_cnt, dup_cnt

    def _collect_ghsa(self, key: str, src: Dict) -> Tuple[int, int]:
        """GitHub Security Advisory GraphQL 수집"""
        import requests
        query = """
        {
          securityAdvisories(first: 50, orderBy: {field: UPDATED_AT, direction: DESC}) {
            nodes {
              ghsaId
              summary
              severity
              publishedAt
              updatedAt
              identifiers { type value }
              references { url }
              vulnerabilities(first: 5) {
                nodes {
                  package { ecosystem name }
                  vulnerableVersionRange
                }
              }
            }
          }
        }
        """
        headers = {"User-Agent": "NextSAST/6.0"}
        token = __import__("os").environ.get("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            r = requests.post(src["url"], json={"query": query},
                              headers=headers, timeout=self.timeout)
            data = r.json()
        except Exception as e:
            logger.debug("GHSA GraphQL 실패: %s", e)
            return 0, 0

        nodes = (data.get("data", {}).get("securityAdvisories", {}).get("nodes") or [])
        new_cnt = dup_cnt = 0
        for n in nodes:
            cves  = [i["value"] for i in n.get("identifiers", [])
                     if i["type"] == "CVE"]
            pkgs  = [v["package"]["name"]
                     for v in n.get("vulnerabilities", {}).get("nodes", [])
                     if v.get("package")]
            sev   = n.get("severity", "MODERATE").upper()
            sev   = {"CRITICAL":"CRITICAL","HIGH":"HIGH","MODERATE":"MEDIUM",
                     "LOW":"LOW"}.get(sev, "MEDIUM")
            h     = hashlib.sha256(f"GHSA:{n['ghsaId']}".encode()).hexdigest()
            parsed = {
                "id": h[:24], "source_key": key,
                "country": "GL", "agency": "GitHub Security",
                "title": f"[GHSA] {n['ghsaId']} — {n.get('summary','')[:200]}",
                "pub_date": n.get("publishedAt",""),
                "link": n.get("references",[{}])[0].get("url","") if n.get("references") else "",
                "summary": n.get("summary","")[:2000],
                "cve_ids": json.dumps(cves), "cvss_score": 0.0,
                "severity": sev, "category": "ghsa",
                "products": json.dumps(pkgs),
                "is_kev": 0,
                "raw": json.dumps(n)[:3000],
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "hash": h,
                "tags": json.dumps(["GHSA","GitHub"]),
            }
            if self._save(parsed):
                new_cnt += 1
            else:
                dup_cnt += 1
        return new_cnt, dup_cnt

    # ── 저장 ──────────────────────────────────────────────────────────────
    def _save(self, item: Dict) -> bool:
        """저장 성공 True, 중복 False"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""
                INSERT INTO threat_items
                  (id,source_key,country,agency,title,pub_date,link,summary,
                   cve_ids,cvss_score,severity,category,products,is_kev,
                   raw,collected_at,hash,tags)
                VALUES
                  (:id,:source_key,:country,:agency,:title,:pub_date,:link,:summary,
                   :cve_ids,:cvss_score,:severity,:category,:products,:is_kev,
                   :raw,:collected_at,:hash,:tags)
                """, item)
            return True
        except sqlite3.IntegrityError:
            return False

    def _log(self, key: str, new: int, dup: int, dur: int,
              error: Optional[str]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
            INSERT INTO collection_log
              (source_key,collected_at,items_new,items_dup,duration_ms,error)
            VALUES (?,?,?,?,?,?)
            """, (key, datetime.now(timezone.utc).isoformat(),
                  new, dup, dur, error))

    # ── 조회 ──────────────────────────────────────────────────────────────
    def search(self, keyword: str = "", country: str = "",
               cve_id: str = "", kev_only: bool = False,
               min_severity: str = "LOW", limit: int = 100) -> List[Dict]:
        sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            clauses, params = [], []
            if keyword:
                clauses.append("(title LIKE ? OR summary LIKE ?)")
                params += [f"%{keyword}%", f"%{keyword}%"]
            if country:
                clauses.append("country = ?")
                params.append(country.upper())
            if cve_id:
                clauses.append("cve_ids LIKE ?")
                params.append(f"%{cve_id}%")
            if kev_only:
                clauses.append("is_kev = 1")
            thresh = sev_order.get(min_severity, 3)
            sev_list = [s for s, o in sev_order.items() if o <= thresh]
            if sev_list:
                placeholders = ",".join("?" * len(sev_list))
                clauses.append(f"severity IN ({placeholders})")
                params.extend(sev_list)
            where = "WHERE " + " AND ".join(clauses) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM threat_items {where} "
                f"ORDER BY pub_date DESC LIMIT ?",
                params + [limit]
            ).fetchall()
        return [dict(r) for r in rows]

    def get_kev(self) -> List[Dict]:
        """CISA KEV 목록 전체 반환"""
        return self.search(kev_only=True, min_severity="CRITICAL", limit=1000)

    def get_recent_critical(self, days: int = 7) -> List[Dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM threat_items "
                "WHERE severity IN ('CRITICAL','HIGH') AND pub_date >= ? "
                "ORDER BY pub_date DESC LIMIT 200",
                (cutoff,)
            ).fetchall()
        return [dict(r) for r in rows]

    def statistics(self) -> Dict:
        with sqlite3.connect(self.db_path) as conn:
            total      = conn.execute("SELECT COUNT(*) FROM threat_items").fetchone()[0]
            by_country = dict(conn.execute(
                "SELECT country, COUNT(*) FROM threat_items GROUP BY country"
            ).fetchall())
            by_agency  = dict(conn.execute(
                "SELECT agency, COUNT(*) FROM threat_items GROUP BY agency"
            ).fetchall())
            by_sev     = dict(conn.execute(
                "SELECT severity, COUNT(*) FROM threat_items GROUP BY severity"
            ).fetchall())
            kev_cnt    = conn.execute(
                "SELECT COUNT(*) FROM threat_items WHERE is_kev=1"
            ).fetchone()[0]
            cve_cnt    = conn.execute(
                "SELECT COUNT(DISTINCT value) FROM threat_items, "
                "json_each(threat_items.cve_ids) WHERE value != ''"
            ).fetchone()[0] if total else 0
        return {
            "total":      total,
            "kev_count":  kev_cnt,
            "cve_unique": cve_cnt,
            "by_country": by_country,
            "by_agency":  by_agency,
            "by_severity":by_sev,
            "sources":    len(GLOBAL_SOURCES),
        }

    # ── 헬퍼 ──────────────────────────────────────────────────────────────
    def _infer_severity(self, text: str, priority: str) -> str:
        t = text.lower()
        if any(k in t for k in ("critical","긴급","rce","zero-day","0day",
                                  "actively exploited","known exploited",
                                  "arbitrary code","remote code")):
            return "CRITICAL"
        if any(k in t for k in ("high","심각","privilege escalation",
                                  "authentication bypass","data breach")):
            return "HIGH"
        if any(k in t for k in ("medium","moderate","중간","xss","csrf",
                                  "information disclosure","denial of service")):
            return "MEDIUM"
        return {"CRITICAL":"HIGH","HIGH":"MEDIUM","MEDIUM":"LOW"}.get(priority,"LOW")

    def source_list(self) -> List[Dict]:
        return [
            {"key": k, "country": v["country"],
             "agency": v["agency"], "priority": v["priority"],
             "description": v["description"]}
            for k, v in GLOBAL_SOURCES.items()
        ]
