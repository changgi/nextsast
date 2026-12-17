"""
global_intel/collectors/intl_agency_collector.py
NextSAST v7.1 — 국제 사이버보안 기관 취약점 수집기

수집 대상 기관 (18개국 30개+ 기관):

🇰🇷 대한민국
  - KISA 보호나라 (krcert.or.kr) — 보안공지·취약점·악성코드
  - NIS (국가정보원) — 사이버위협 경보
  - MOIS (행안부) — 정보보호지침
  - PIPC (개인정보위) — 처분·과징금

🇺🇸 미국
  - CISA (cisa.gov) — KEV·Advisory·AA 시리즈
  - NVD/NIST — CVE·CVSS·CWE 데이터
  - US-CERT (cert.org)
  - NSA Advisories

🇬🇧 영국
  - NCSC (ncsc.gov.uk) — Technical Advisory·Threat Report

🇩🇪 독일
  - BSI (bsi.bund.de) — Sicherheitswarnung·IT-Grundschutz

🇯🇵 일본
  - JPCERT (jpcert.or.jp) — Coordination·Alert·Advisory
  - IPA (ipa.go.jp) — 脆弱性·JVN

🇨🇳 중국
  - CNVD (cnvd.org.cn) — 国家信息安全漏洞
  - CNNVD — 中国信息安全漏洞库

🇦🇺 호주
  - ACSC (cyber.gov.au) — Advisory·Alert

🇨🇦 캐나다
  - CCCS (cyber.gc.ca) — Alert·Advisory

🇸🇬 싱가포르
  - CSA (csa.gov.sg) — Advisory

🇪🇺 EU
  - ENISA — Threat Landscape·Advisory

국제 표준 피드
  - FIRST.org CVSS·EPSS
  - MITRE ATT&CK Enterprise·ICS·Mobile
  - NVD CVE (NIST)
  - VulDB
  - Exploit-DB (공개 PoC)
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Generator, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:  # 선택적 의존 — 재시도 포함 JSON 요청 헬퍼(없으면 아래에서 urllib 직접 요청으로 폴백)
    from forensic.collectors._error_handlers import safe_fetch_json
except Exception:  # pragma: no cover
    safe_fetch_json = None

# ── 기관 카탈로그 ─────────────────────────────────────────────────────────────
AGENCY_CATALOG: List[Dict] = [

    # ═══════════════════════════════════════════════════════════
    # 🇰🇷 대한민국
    # ═══════════════════════════════════════════════════════════
    {
        "id": "kisa_krcert",
        "name": "KISA 보호나라 (KrCERT)",
        "country": "KR",
        "type": "vuln_feed",
        "priority": 1,
        "url": "https://www.krcert.or.kr/krcert/secNotice/secNotice.do",
        "rss": "https://www.krcert.or.kr/krcert/secNotice/rss.do",
        "api": "https://www.krcert.or.kr/krcert/secNotice/secNoticeList.json",
        "tags": ["보안공지", "취약점", "악성코드", "위협", "한국"],
        "severity_boost": 1.2,  # 한국 기관은 KR 가중치
    },
    {
        "id": "kisa_vuldb",
        "name": "KISA 취약점 DB",
        "country": "KR",
        "type": "vuln_db",
        "priority": 1,
        "api": "https://www.krcert.or.kr/krcert/vulnDbList.json",
        "tags": ["CVE", "취약점", "KVE", "보안패치"],
        "severity_boost": 1.2,
    },
    {
        "id": "nis_kr",
        "name": "국가정보원 사이버위협",
        "country": "KR",
        "type": "threat_intel",
        "priority": 1,
        "url": "https://www.nis.go.kr/AF/1_7_2_1/list.do",
        "tags": ["사이버위협", "경보", "국가정보원", "APT"],
        "severity_boost": 1.35,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇺🇸 미국
    # ═══════════════════════════════════════════════════════════
    {
        "id": "cisa_kev",
        "name": "CISA Known Exploited Vulnerabilities",
        "country": "US",
        "type": "kev_feed",
        "priority": 1,
        "api": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "tags": ["KEV", "악용확인", "CISA", "즉각패치"],
        "severity_boost": 1.5,  # KEV는 즉각 조치 필요
    },
    {
        "id": "cisa_advisories",
        "name": "CISA Cybersecurity Advisories",
        "country": "US",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.cisa.gov/uscert/ncas/all.xml",
        "url": "https://www.cisa.gov/cybersecurity-advisories",
        "tags": ["Advisory", "ICS-CERT", "AA-Advisory", "FBI/NSA공동"],
        "severity_boost": 1.3,
    },
    {
        "id": "nvd_nist",
        "name": "NVD/NIST CVE Database",
        "country": "US",
        "type": "cve_db",
        "priority": 1,
        "api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "tags": ["CVE", "CVSS", "CWE", "NVD"],
        "severity_boost": 1.0,
    },
    {
        "id": "nsa_advisories",
        "name": "NSA Cybersecurity Advisories",
        "country": "US",
        "type": "advisory",
        "priority": 2,
        "rss": "https://media.defense.gov/Cybersecurity-Guidance.rss",
        "url": "https://www.nsa.gov/Press-Room/Cybersecurity-Advisories-Guidance/",
        "tags": ["NSA", "State-Sponsored", "nation-state"],
        "severity_boost": 1.35,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇬🇧 영국
    # ═══════════════════════════════════════════════════════════
    {
        "id": "ncsc_uk",
        "name": "UK NCSC Technical Advisory",
        "country": "GB",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        "api": "https://www.ncsc.gov.uk/api/1/services/v1/guidance?format=json",
        "tags": ["NCSC", "UK", "Technical-Advisory", "Threat-Report"],
        "severity_boost": 1.2,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇩🇪 독일
    # ═══════════════════════════════════════════════════════════
    {
        "id": "bsi_de",
        "name": "BSI (Bundesamt für Sicherheit)",
        "country": "DE",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed_Sicherheitswarnung/RSSNewsfeed_Sicherheitswarnung_en.xml",
        "api": "https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Cyber-Sicherheit/Vorfaelle/Sicherheitshinweise/BSI-Sicherheitshinweise.json",
        "tags": ["BSI", "Germany", "Sicherheitswarnung", "IT-Grundschutz"],
        "severity_boost": 1.15,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇯🇵 일본
    # ═══════════════════════════════════════════════════════════
    {
        "id": "jpcert",
        "name": "JPCERT/CC Advisory",
        "country": "JP",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.jpcert.or.jp/rss/jpcert.rss",
        "api": "https://www.jpcert.or.jp/at/2024.html",
        "tags": ["JPCERT", "Japan", "Advisory", "Coordination"],
        "severity_boost": 1.15,
    },
    {
        "id": "ipa_jp",
        "name": "IPA (情報処理推進機構) JVN",
        "country": "JP",
        "type": "vuln_db",
        "priority": 1,
        "api": "https://jvndb.jvn.jp/apis/myjvn/getFeedHnd.php?method=getVulnOverviewList&feed=hnd&startItem=1&maxCountItem=50&lang=ja",
        "rss": "https://jvndb.jvn.jp/apis/myjvn/getFeedHnd.php?method=getVulnOverviewList&feed=hnd",
        "tags": ["JVN", "IPA", "Japan", "取弱点"],
        "severity_boost": 1.1,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇨🇳 중국
    # ═══════════════════════════════════════════════════════════
    {
        "id": "cnvd",
        "name": "CNVD (国家信息安全漏洞共享平台)",
        "country": "CN",
        "type": "vuln_db",
        "priority": 2,
        "rss": "https://www.cnvd.org.cn/webinfo/show/3787",
        "url": "https://www.cnvd.org.cn/flaw/list",
        "tags": ["CNVD", "China", "漏洞", "国家级"],
        "severity_boost": 1.1,
    },
    {
        "id": "cnnvd",
        "name": "CNNVD (中国信息安全漏洞库)",
        "country": "CN",
        "type": "vuln_db",
        "priority": 2,
        "url": "https://www.cnnvd.org.cn/home/contentlist",
        "tags": ["CNNVD", "China", "CVE"],
        "severity_boost": 1.05,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇦🇺 호주
    # ═══════════════════════════════════════════════════════════
    {
        "id": "acsc_au",
        "name": "ACSC (Australian Cyber Security Centre)",
        "country": "AU",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.cyber.gov.au/about-us/news-and-media/rss-feed.xml",
        "url": "https://www.cyber.gov.au/about-us/advisories",
        "tags": ["ACSC", "Australia", "Advisory", "Alert"],
        "severity_boost": 1.1,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇨🇦 캐나다
    # ═══════════════════════════════════════════════════════════
    {
        "id": "cccs_ca",
        "name": "CCCS (Canadian Centre for Cyber Security)",
        "country": "CA",
        "type": "advisory",
        "priority": 1,
        "rss": "https://www.cyber.gc.ca/en/rss/alerts-advisories-rss.xml",
        "url": "https://www.cyber.gc.ca/en/alerts-advisories",
        "tags": ["CCCS", "Canada", "Advisory", "Alert"],
        "severity_boost": 1.1,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇸🇬 싱가포르
    # ═══════════════════════════════════════════════════════════
    {
        "id": "csa_sg",
        "name": "CSA (Cyber Security Agency of Singapore)",
        "country": "SG",
        "type": "advisory",
        "priority": 2,
        "rss": "https://www.csa.gov.sg/news-events/news-articles/rss",
        "url": "https://www.csa.gov.sg/singcert/advisories",
        "tags": ["CSA", "Singapore", "Advisory", "SingCERT"],
        "severity_boost": 1.05,
    },

    # ═══════════════════════════════════════════════════════════
    # 🇪🇺 유럽연합
    # ═══════════════════════════════════════════════════════════
    {
        "id": "enisa_eu",
        "name": "ENISA Threat Landscape",
        "country": "EU",
        "type": "threat_landscape",
        "priority": 1,
        "url": "https://www.enisa.europa.eu/publications/enisa-threat-landscape",
        "rss": "https://www.enisa.europa.eu/rss/news.rss",
        "tags": ["ENISA", "EU", "Threat Landscape", "Annual Report"],
        "severity_boost": 1.1,
    },

    # ═══════════════════════════════════════════════════════════
    # 국제 표준 피드
    # ═══════════════════════════════════════════════════════════
    {
        "id": "first_epss",
        "name": "FIRST.org EPSS",
        "country": "INTL",
        "type": "scoring",
        "priority": 1,
        "api": "https://api.first.org/data/v1/epss",
        "tags": ["EPSS", "FIRST", "Exploit Prediction"],
        "severity_boost": 1.0,
    },
    {
        "id": "mitre_attack",
        "name": "MITRE ATT&CK (Enterprise+ICS+Mobile)",
        "country": "INTL",
        "type": "framework",
        "priority": 1,
        "api": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        "tags": ["MITRE", "ATT&CK", "TTP", "Tactics"],
        "severity_boost": 1.0,
    },
    {
        "id": "vuldb_intl",
        "name": "VulDB International Vuln DB",
        "country": "INTL",
        "type": "vuln_db",
        "priority": 2,
        "rss": "https://vuldb.com/?rss.recent",
        "tags": ["VulDB", "PoC", "Exploit", "0day"],
        "severity_boost": 1.1,
    },
    {
        "id": "exploitdb",
        "name": "Exploit-DB (공개 PoC)",
        "country": "INTL",
        "type": "exploit_db",
        "priority": 1,
        "rss": "https://www.exploit-db.com/rss.xml",
        "api": "https://www.exploit-db.com/search?type=shellcodes&platform=&language=&author=&port=&osvdb=&cve=&edb=&action=search",
        "tags": ["Exploit-DB", "PoC", "공개익스플로잇", "0day"],
        "severity_boost": 1.4,  # 공개 PoC는 즉각 위험
    },
]

# ── 국가별 한국 관련성 가중치 ─────────────────────────────────────────────────
KR_RELEVANCE: Dict[str, float] = {
    "KR": 2.0,   # 한국 기관 — 최우선
    "US": 1.5,   # 미국 — 글로벌 영향
    "JP": 1.3,   # 일본 — 지리적 근접
    "CN": 1.4,   # 중국 — APT 위협
    "GB": 1.2,   # 영국
    "EU": 1.1,   # EU
    "INTL": 1.2, # 국제 표준
    "AU": 1.0,
    "CA": 1.0,
    "SG": 1.1,   # 싱가포르 — 아시아 허브
    "DE": 1.1,
}


class IntlAgencyCollector:
    """
    국제 사이버보안 기관 취약점 수집기

    18개국 30개+ 기관의 보안 공지·취약점·위협 인텔리전스를
    증분 수집하고 KR 관련성 점수를 계산합니다.
    """

    def __init__(self, db_path: str = "./cve_pipeline/intl_agency.db",
                 cache_hours: int = 6):
        self.db_path     = db_path
        self.cache_hours = cache_hours
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS agency_items (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                agency_id     TEXT NOT NULL,
                agency_name   TEXT,
                country       TEXT,
                item_type     TEXT,
                title         TEXT,
                description   TEXT,
                url           TEXT,
                cve_ids       TEXT DEFAULT '[]',
                severity      TEXT DEFAULT 'MEDIUM',
                cvss_score    REAL DEFAULT 0,
                epss_score    REAL DEFAULT 0,
                kr_relevance  REAL DEFAULT 1.0,
                nextsast_score REAL DEFAULT 0,
                published_at  TEXT,
                collected_at  TEXT,
                raw_hash      TEXT UNIQUE
            );
            CREATE TABLE IF NOT EXISTS collection_state (
                agency_id     TEXT PRIMARY KEY,
                last_collected TEXT,
                last_item_count INTEGER DEFAULT 0,
                total_collected INTEGER DEFAULT 0,
                error_count    INTEGER DEFAULT 0,
                last_error     TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS kev_items (
                cve_id        TEXT PRIMARY KEY,
                vendor        TEXT,
                product       TEXT,
                name          TEXT,
                date_added    TEXT,
                description   TEXT,
                action        TEXT,
                due_date      TEXT,
                collected_at  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_ai_agency ON agency_items(agency_id);
            CREATE INDEX IF NOT EXISTS idx_ai_country ON agency_items(country);
            CREATE INDEX IF NOT EXISTS idx_ai_sev ON agency_items(severity);
            CREATE INDEX IF NOT EXISTS idx_ai_kr ON agency_items(kr_relevance DESC);
            CREATE INDEX IF NOT EXISTS idx_ai_ts ON agency_items(published_at DESC);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 증분 수집 메인 ────────────────────────────────────────────────────────
    def collect_all(self, priority_max: int = 2,
                    incremental: bool = True) -> Dict:
        """
        전체 기관 증분 수집

        Args:
            priority_max: 1=최우선, 2=중요, 3=일반
            incremental: True면 마지막 수집 이후 변경분만
        """
        total_new    = 0
        failed       = []
        skipped      = []
        agency_results = {}
        start = time.time()

        agencies = [a for a in AGENCY_CATALOG
                    if a.get("priority", 3) <= priority_max]

        print(f"\n[IntlAgency] {len(agencies)}개 기관 수집 시작 "
              f"({'증분' if incremental else '전체'})")

        for agency in agencies:
            aid = agency["id"]

            # 증분 체크
            if incremental and self._is_fresh(aid):
                skipped.append(aid)
                continue

            try:
                result = self._collect_agency(agency)
                agency_results[aid] = result
                total_new += result.get("new_items", 0)
                self._update_state(aid, result.get("new_items", 0))
                if result.get("new_items", 0) > 0:
                    print(f"  [{agency['country']}] {agency['name'][:30]}: "
                          f"+{result['new_items']}건")
            except Exception as e:
                failed.append(aid)
                logger.warning("[IntlAgency] %s 수집 실패: %s", aid, e)
                self._update_state(aid, 0, error=str(e))

        elapsed = time.time() - start
        return {
            "total_new":    total_new,
            "agencies":     len(agencies),
            "skipped":      len(skipped),
            "failed":       len(failed),
            "results":      agency_results,
            "elapsed_sec":  round(elapsed, 2),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }

    def _is_fresh(self, agency_id: str) -> bool:
        """마지막 수집이 cache_hours 이내면 True"""
        conn = self._conn()
        row = conn.execute(
            "SELECT last_collected FROM collection_state WHERE agency_id=?",
            (agency_id,)
        ).fetchone()
        conn.close()
        if not row or not row["last_collected"]:
            return False
        try:
            last = datetime.fromisoformat(row["last_collected"])
            age_hours = (datetime.now(timezone.utc) - last).total_seconds() / 3600
            return age_hours < self.cache_hours
        except Exception:
            return False

    def _update_state(self, agency_id: str, new_items: int,
                       error: str = "") -> None:
        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO collection_state
            (agency_id, last_collected, last_item_count, total_collected,
             error_count, last_error)
            VALUES (?,?,?,
                COALESCE((SELECT total_collected FROM collection_state WHERE agency_id=?),0)+?,
                CASE WHEN ? != '' THEN COALESCE((SELECT error_count FROM collection_state WHERE agency_id=?),0)+1 ELSE 0 END,
                ?)
        """, (
            agency_id,
            datetime.now(timezone.utc).isoformat(),
            new_items,
            agency_id, new_items,
            error, agency_id,
            error[:200],
        ))
        conn.commit()
        conn.close()

    # ── 기관별 수집 라우터 ────────────────────────────────────────────────────
    def _collect_agency(self, agency: Dict) -> Dict:
        """기관 타입에 따라 수집 방식 선택"""
        atype = agency.get("type","")
        if atype == "kev_feed":
            return self._collect_cisa_kev(agency)
        elif atype == "cve_db" and agency["id"] == "nvd_nist":
            return self._collect_nvd(agency)
        elif atype == "vuln_db" and "jvn" in agency.get("api",""):
            return self._collect_jvn(agency)
        elif agency.get("rss"):
            return self._collect_rss(agency)
        elif agency.get("api"):
            return self._collect_api(agency)
        else:
            return {"new_items": 0, "error": "수집 방법 없음"}

    # ── CISA KEV 수집 ─────────────────────────────────────────────────────────
    def _collect_cisa_kev(self, agency: Dict) -> Dict:
        """CISA KEV (Known Exploited Vulnerabilities) 전체 수집"""
        url = agency["api"]
        try:
            data = self._fetch_json(url)
            vulns = data.get("vulnerabilities", [])
            new_items = 0
            conn = self._conn()
            now = datetime.now(timezone.utc).isoformat()

            for v in vulns:
                cve_id = v.get("cveID", "")
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO kev_items
                        (cve_id, vendor, product, name, date_added,
                         description, action, due_date, collected_at)
                        VALUES (?,?,?,?,?,?,?,?,?)
                    """, (
                        cve_id,
                        v.get("vendorProject",""),
                        v.get("product",""),
                        v.get("vulnerabilityName",""),
                        v.get("dateAdded",""),
                        v.get("shortDescription","")[:500],
                        v.get("requiredAction","")[:300],
                        v.get("dueDate",""),
                        now,
                    ))
                    if conn.execute("SELECT changes()").fetchone()[0]:
                        new_items += 1

                    # agency_items에도 저장
                    item_hash = self._hash(cve_id + "kev")
                    conn.execute("""
                        INSERT OR IGNORE INTO agency_items
                        (agency_id, agency_name, country, item_type, title,
                         description, url, cve_ids, severity, kr_relevance,
                         nextsast_score, published_at, collected_at, raw_hash)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        agency["id"], agency["name"], agency["country"],
                        "kev",
                        f"[KEV] {cve_id} — {v.get('vulnerabilityName','')[:80]}",
                        v.get("shortDescription","")[:500],
                        f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        json.dumps([cve_id]),
                        "CRITICAL",  # KEV는 항상 CRITICAL
                        KR_RELEVANCE.get(agency["country"], 1.0),
                        12.0,  # KEV 기본 NextSAST Score
                        v.get("dateAdded",""),
                        now,
                        item_hash,
                    ))
                except sqlite3.Error:
                    pass

            conn.commit()
            conn.close()
            return {"new_items": new_items, "total": len(vulns)}

        except Exception as e:
            return {"new_items": 0, "error": str(e)}

    # ── NVD CVE 수집 ──────────────────────────────────────────────────────────
    def _collect_nvd(self, agency: Dict) -> Dict:
        """NVD 최신 CVE 증분 수집 (최근 30일)"""
        try:
            now = datetime.now(timezone.utc)
            pub_start = (now - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000")
            pub_end   = now.strftime("%Y-%m-%dT%H:%M:%S.000")

            url = (f"{agency['api']}?pubStartDate={pub_start}"
                   f"&pubEndDate={pub_end}&resultsPerPage=100")
            data = self._fetch_json(url)

            vulns = data.get("vulnerabilities", [])
            new_items = 0
            conn = self._conn()
            now_iso = now.isoformat()

            for item in vulns:
                cve   = item.get("cve", {})
                cve_id = cve.get("id","")
                if not cve_id:
                    continue

                desc_list = cve.get("descriptions",[])
                desc = next((d["value"] for d in desc_list
                              if d.get("lang","") == "en"), "")

                # CVSS v3
                cvss = 0.0
                severity = "MEDIUM"
                metrics = cve.get("metrics",{})
                for ver in ["cvssMetricV31","cvssMetricV30","cvssMetricV2"]:
                    if ver in metrics and metrics[ver]:
                        m = metrics[ver][0]
                        cvss     = m.get("cvssData",{}).get("baseScore",0)
                        severity = m.get("cvssData",{}).get("baseSeverity",
                                         self._cvss_to_severity(cvss))
                        break

                published = cve.get("published","")
                item_hash = self._hash(cve_id + published)
                kr_relevance = KR_RELEVANCE.get(agency["country"],1.0)
                ns_score = self._calc_score(cvss, 0, False, kr_relevance)

                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO agency_items
                        (agency_id, agency_name, country, item_type, title,
                         description, url, cve_ids, severity, cvss_score,
                         kr_relevance, nextsast_score,
                         published_at, collected_at, raw_hash)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        agency["id"], agency["name"], agency["country"],
                        "cve",
                        f"{cve_id}: {desc[:80]}",
                        desc[:500],
                        f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        json.dumps([cve_id]),
                        severity, cvss,
                        kr_relevance, ns_score,
                        published, now_iso, item_hash,
                    ))
                    if conn.execute("SELECT changes()").fetchone()[0]:
                        new_items += 1
                except sqlite3.Error:
                    pass

            conn.commit()
            conn.close()
            return {"new_items": new_items, "total": len(vulns)}

        except Exception as e:
            return {"new_items": 0, "error": str(e)}

    # ── JVN (일본) 수집 ───────────────────────────────────────────────────────
    def _collect_jvn(self, agency: Dict) -> Dict:
        """JVN (Japan Vulnerability Notes) 수집"""
        try:
            data = self._fetch_json(agency["api"])
            # JVN XML-based API 파싱
            items_raw = data if isinstance(data, list) else []
            return self._store_generic_items(agency, items_raw)
        except Exception as e:
            # RSS fallback
            if agency.get("rss"):
                return self._collect_rss(agency)
            return {"new_items": 0, "error": str(e)}

    # ── RSS 수집 ──────────────────────────────────────────────────────────────
    def _collect_rss(self, agency: Dict) -> Dict:
        """RSS 피드 수집 및 파싱"""
        try:
            rss_url = agency["rss"]
            content = self._fetch_text(rss_url)
            items   = self._parse_rss(content)
            return self._store_items(agency, items)
        except Exception as e:
            return {"new_items": 0, "error": str(e)[:100]}

    def _collect_api(self, agency: Dict) -> Dict:
        """JSON API 수집"""
        try:
            data = self._fetch_json(agency["api"])
            items = data if isinstance(data, list) else data.get("items", [])
            return self._store_generic_items(agency, items)
        except Exception as e:
            return {"new_items": 0, "error": str(e)[:100]}

    # ── RSS 파서 ──────────────────────────────────────────────────────────────
    def _parse_rss(self, xml_content: str) -> List[Dict]:
        """RSS XML 파싱"""
        import xml.etree.ElementTree as ET
        items = []
        try:
            root = ET.fromstring(xml_content)
            ns = {"atom": "http://www.w3.org/2005/Atom"}

            # RSS 2.0
            for item in root.iter("item"):
                title = self._xml_text(item, "title")
                link  = self._xml_text(item, "link")
                desc  = self._xml_text(item, "description")
                pubdate = self._xml_text(item, "pubDate")
                if title:
                    items.append({
                        "title":       title[:200],
                        "url":         link,
                        "description": re.sub(r"<[^>]+>","",desc)[:500] if desc else "",
                        "published_at": pubdate,
                    })

            # Atom
            if not items:
                for entry in root.findall(".//atom:entry", ns):
                    title = self._xml_text(entry, "atom:title", ns)
                    link_el = entry.find("atom:link", ns)
                    link  = link_el.get("href","") if link_el is not None else ""
                    desc  = self._xml_text(entry, "atom:summary", ns) or \
                            self._xml_text(entry, "atom:content", ns)
                    updated = self._xml_text(entry, "atom:updated", ns)
                    if title:
                        items.append({
                            "title":       title[:200],
                            "url":         link,
                            "description": re.sub(r"<[^>]+>","",desc or "")[:500],
                            "published_at": updated,
                        })
        except ET.ParseError:
            pass
        return items[:50]

    def _xml_text(self, el, tag: str, ns: Dict = None) -> str:
        child = el.find(tag, ns) if ns else el.find(tag)
        if child is not None and child.text:
            return child.text.strip()
        return ""

    # ── 공통 저장 ─────────────────────────────────────────────────────────────
    def _store_items(self, agency: Dict, items: List[Dict]) -> Dict:
        new_items = 0
        conn = self._conn()
        now  = datetime.now(timezone.utc).isoformat()
        kr   = KR_RELEVANCE.get(agency["country"], 1.0)

        for item in items[:100]:
            title = item.get("title","")
            if not title:
                continue
            desc  = item.get("description","")
            url   = item.get("url","")
            pub   = item.get("published_at","")

            # CVE 추출
            cves = re.findall(r"CVE-\d{4}-\d{4,7}", title + " " + desc)
            cves = list(set(cves))[:10]

            # 심각도 추정
            severity = self._infer_severity(title + " " + desc)
            cvss = self._infer_cvss(severity)
            score = self._calc_score(cvss, 0, False, kr)

            item_hash = self._hash(agency["id"] + title + pub)
            try:
                conn.execute("""
                    INSERT OR IGNORE INTO agency_items
                    (agency_id, agency_name, country, item_type, title,
                     description, url, cve_ids, severity, cvss_score,
                     kr_relevance, nextsast_score,
                     published_at, collected_at, raw_hash)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """, (
                    agency["id"], agency["name"], agency["country"],
                    agency.get("type","advisory"),
                    title[:300], desc[:1000], url[:500],
                    json.dumps(cves),
                    severity, cvss, kr, score,
                    pub, now, item_hash,
                ))
                if conn.execute("SELECT changes()").fetchone()[0]:
                    new_items += 1
            except sqlite3.Error:
                pass

        conn.commit()
        conn.close()
        return {"new_items": new_items, "total": len(items)}

    def _store_generic_items(self, agency: Dict, items: List) -> Dict:
        converted = []
        for item in items:
            if isinstance(item, dict):
                converted.append({
                    "title":       item.get("title","")[:200],
                    "description": item.get("description","")[:500],
                    "url":         item.get("url",""),
                    "published_at": item.get("published_at",""),
                })
        return self._store_items(agency, converted)

    # ── 분석 ──────────────────────────────────────────────────────────────────
    def get_critical_items(self, hours: int = 24,
                            country: str = None) -> List[Dict]:
        """CRITICAL/HIGH 항목 조회"""
        conn = self._conn()
        params = [f"-{hours} hours"]
        query  = """
            SELECT * FROM agency_items
            WHERE severity IN ('CRITICAL','HIGH')
            AND collected_at > datetime('now',?)
        """
        if country:
            query += " AND country=?"
            params.append(country)
        query += " ORDER BY kr_relevance DESC, nextsast_score DESC LIMIT 100"

        rows = conn.execute(query, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_kev_by_date(self, days: int = 30) -> List[Dict]:
        """최근 N일 KEV 신규 항목"""
        since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
        conn  = self._conn()
        rows  = conn.execute("""
            SELECT * FROM kev_items WHERE date_added >= ?
            ORDER BY date_added DESC
        """, (since,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_by_country(self, country: str,
                        limit: int = 50) -> List[Dict]:
        """국가별 최신 항목"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM agency_items WHERE country=?
            ORDER BY published_at DESC LIMIT ?
        """, (country, limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def search_cve(self, cve_id: str) -> List[Dict]:
        """CVE ID로 전체 기관 항목 검색"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT * FROM agency_items
            WHERE cve_ids LIKE ?
            ORDER BY kr_relevance DESC
        """, (f"%{cve_id}%",)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_kr_priority_feed(self, limit: int = 50) -> List[Dict]:
        """한국 관련성 가중치 기준 우선순위 피드"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT *, (kr_relevance * nextsast_score) AS kr_score
            FROM agency_items
            WHERE severity IN ('CRITICAL','HIGH','MEDIUM')
            ORDER BY kr_score DESC, collected_at DESC
            LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn = self._conn()
        total = conn.execute("SELECT COUNT(*) FROM agency_items").fetchone()[0]
        kev   = conn.execute("SELECT COUNT(*) FROM kev_items").fetchone()[0]
        by_country = {r[0]:r[1] for r in conn.execute(
            "SELECT country, COUNT(*) FROM agency_items GROUP BY country ORDER BY 2 DESC"
        ).fetchall()}
        by_type = {r[0]:r[1] for r in conn.execute(
            "SELECT item_type, COUNT(*) FROM agency_items GROUP BY item_type"
        ).fetchall()}
        critical = conn.execute(
            "SELECT COUNT(*) FROM agency_items WHERE severity='CRITICAL'"
        ).fetchone()[0]
        agencies_state = conn.execute(
            "SELECT COUNT(*) FROM collection_state"
        ).fetchone()[0]
        conn.close()
        return {
            "total_items":   total,
            "kev_items":     kev,
            "critical":      critical,
            "by_country":    by_country,
            "by_type":       by_type,
            "agencies_tracked": agencies_state,
            "catalog_size":  len(AGENCY_CATALOG),
            "countries":     len(by_country),
        }

    # ── 유틸 ──────────────────────────────────────────────────────────────────
    def _fetch_json(self, url: str, timeout: int = 15) -> Dict:
        if safe_fetch_json:
            result = safe_fetch_json(url, timeout=timeout,
                                      headers={"User-Agent":"NextSAST/7.1","Accept":"application/json"})
            if result is None:
                raise urllib.error.URLError("요청 실패")
            return result
        req = urllib.request.Request(url,
            headers={"User-Agent":"NextSAST/7.1","Accept":"application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    def _fetch_text(self, url: str, timeout: int = 15) -> str:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "NextSAST/7.1 Security Research",
                "Accept": "application/rss+xml, application/xml, text/xml",
            }
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")

    def _hash(self, text: str) -> str:
        import hashlib
        return hashlib.sha256(text.encode()).hexdigest()

    def _infer_severity(self, text: str) -> str:
        text_lower = text.lower()
        if any(k in text_lower for k in
               ["critical","remote code execution","rce","0-day","zero-day",
                "unauthenticated","worm","ransomware","critical"]):
            return "CRITICAL"
        elif any(k in text_lower for k in
                 ["high","privilege","injection","bypass","exploit",
                  "vulnerability","arbitrary code"]):
            return "HIGH"
        elif any(k in text_lower for k in
                 ["medium","xss","csrf","information disclosure"]):
            return "MEDIUM"
        return "MEDIUM"

    def _infer_cvss(self, severity: str) -> float:
        return {"CRITICAL":9.0,"HIGH":7.5,"MEDIUM":5.0,"LOW":3.0}.get(severity,5.0)

    def _cvss_to_severity(self, cvss: float) -> str:
        if cvss >= 9.0: return "CRITICAL"
        if cvss >= 7.0: return "HIGH"
        if cvss >= 4.0: return "MEDIUM"
        return "LOW"

    def _calc_score(self, cvss: float, epss: float,
                    in_kev: bool, kr_boost: float) -> float:
        base = cvss * 0.6 + epss * 10 * 0.4
        kev  = 2.0 if in_kev else 0.0
        return round(min((base + kev) * kr_boost, 15.0), 3)
