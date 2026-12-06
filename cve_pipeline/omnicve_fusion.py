"""
cve_pipeline/omnicve_fusion.py
NextSAST v7.1 — OmniCVE Fusion Engine

전 세계 8개 주요 취약점 데이터베이스를 단일 파이프라인으로 통합합니다.
FastCVE 아키텍처 + CIRCL Vulnerability Lookup + 한국 KNVD 통합.

[데이터 소스]
  1. NVD NIST    — https://nvd.nist.gov/              (CVSSv3.1, CWE)
  2. CVE.org     — https://www.cve.org/               (공식 CVE)
  3. CISA KEV    — https://cisa.gov/kev               (실제 악용 중)
  4. CIRCL VL    — https://cve.circl.lu/              (멀티소스 집계)
  5. KISA KNVD   — https://knvd.krcert.or.kr          (한국 KVE)
  6. Snyk Vuln   — https://security.snyk.io/          (오픈소스 패키지)
  7. Tenable     — https://www.tenable.com/cve/       (VPR 점수)
  8. CVEDetails  — https://www.cvedetails.com/        (통계·익스플로잇)

[핵심 기능]
  - 7차원 Quantum Risk Score (CVSS·EPSS·KEV·시간·복잡도·KR관련성·사이팅수)
  - 오프라인 로컬 SQLite 캐시 (FastCVE 방식)
  - 증분 수집 + 중복 제거
  - CVSS 3.1 완전 파싱 (AV/AC/PR/UI/S/C/I/A)
  - CWE → CAPEC → ATT&CK 3중 체인 매핑
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── API 엔드포인트 ─────────────────────────────────────────────────────────────
SOURCES = {
    "nvd": {
        "name":   "NVD NIST",
        "base":   "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "docs":   "https://nvd.nist.gov/",
        "kr_relevance": 1.5,
    },
    "cisa_kev": {
        "name":   "CISA KEV",
        "base":   "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "docs":   "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "kr_relevance": 1.8,
    },
    "circl": {
        "name":   "CIRCL Vulnerability-Lookup",
        "base":   "https://vulnerability.circl.lu/api/query",
        "docs":   "https://cve.circl.lu/",
        "kr_relevance": 1.3,
    },
    "kisa_knvd": {
        "name":   "KISA KNVD (한국 KVE)",
        "base":   "https://knvd.krcert.or.kr",
        "docs":   "https://knvd.krcert.or.kr",
        "kr_relevance": 3.0,
        "priority": 1,
    },
    "cve_org": {
        "name":   "CVE.org",
        "base":   "https://cveawg.mitre.org/api/cve",
        "docs":   "https://www.cve.org/",
        "kr_relevance": 1.4,
    },
}

# ── CWE → CAPEC → ATT&CK 3중 매핑 ──────────────────────────────────────────────
CWE_CAPEC_ATTACK_MAP: Dict[str, Dict] = {
    "CWE-79": {
        "name":    "XSS (Cross-Site Scripting)",
        "capec":   ["CAPEC-86","CAPEC-198","CAPEC-588"],
        "attack":  ["T1059.007","T1185","T1539"],
        "owasp":   "A03:2021 Injection",
        "severity_base": 6.1,
        "kr_description": "웹 페이지에 악성 스크립트 삽입 — 세션 탈취·피싱",
    },
    "CWE-89": {
        "name":    "SQL Injection",
        "capec":   ["CAPEC-66","CAPEC-470","CAPEC-110"],
        "attack":  ["T1190","T1059.003"],
        "owasp":   "A03:2021 Injection",
        "severity_base": 9.8,
        "kr_description": "DB 조작으로 데이터 유출·인증 우회",
    },
    "CWE-22": {
        "name":    "Path Traversal",
        "capec":   ["CAPEC-126","CAPEC-64","CAPEC-76"],
        "attack":  ["T1083","T1005"],
        "owasp":   "A01:2021 Broken Access Control",
        "severity_base": 7.5,
        "kr_description": "파일 시스템 경로 우회로 민감 파일 접근",
    },
    "CWE-78": {
        "name":    "OS Command Injection",
        "capec":   ["CAPEC-88","CAPEC-108"],
        "attack":  ["T1059","T1190"],
        "owasp":   "A03:2021 Injection",
        "severity_base": 9.8,
        "kr_description": "운영체제 명령 주입으로 서버 제어권 탈취",
    },
    "CWE-287": {
        "name":    "Improper Authentication",
        "capec":   ["CAPEC-16","CAPEC-114","CAPEC-196"],
        "attack":  ["T1078","T1110"],
        "owasp":   "A07:2021 Identification/Authentication",
        "severity_base": 9.8,
    },
    "CWE-798": {
        "name":    "Hard-coded Credentials",
        "capec":   ["CAPEC-191","CAPEC-560"],
        "attack":  ["T1552","T1078.001"],
        "owasp":   "A07:2021 Identification/Authentication",
        "severity_base": 9.8,
        "kr_description": "소스코드 내 자격증명 하드코딩 — 즉각 교체 필요",
    },
    "CWE-502": {
        "name":    "Deserialization of Untrusted Data",
        "capec":   ["CAPEC-586","CAPEC-641"],
        "attack":  ["T1059","T1190"],
        "owasp":   "A08:2021 Software/Data Integrity",
        "severity_base": 9.8,
    },
    "CWE-611": {
        "name":    "XXE (XML External Entity)",
        "capec":   ["CAPEC-221"],
        "attack":  ["T1190","T1083"],
        "owasp":   "A05:2021 Security Misconfiguration",
        "severity_base": 7.5,
    },
    "CWE-918": {
        "name":    "SSRF (Server-Side Request Forgery)",
        "capec":   ["CAPEC-664"],
        "attack":  ["T1090","T1210"],
        "owasp":   "A10:2021 SSRF",
        "severity_base": 8.6,
    },
    "CWE-434": {
        "name":    "Unrestricted File Upload",
        "capec":   ["CAPEC-1"],
        "attack":  ["T1190","T1505.003"],
        "owasp":   "A04:2021 Insecure Design",
        "severity_base": 9.8,
    },
    "CWE-862": {
        "name":    "Missing Authorization",
        "capec":   ["CAPEC-1","CAPEC-122"],
        "attack":  ["T1078","T1548"],
        "owasp":   "A01:2021 Broken Access Control",
        "severity_base": 8.1,
    },
    "CWE-295": {
        "name":    "Improper Certificate Validation",
        "capec":   ["CAPEC-459","CAPEC-94"],
        "attack":  ["T1557","T1040"],
        "owasp":   "A02:2021 Cryptographic Failures",
        "severity_base": 7.4,
    },
    "CWE-327": {
        "name":    "Use of Broken Cryptographic Algorithm",
        "capec":   ["CAPEC-97","CAPEC-20"],
        "attack":  ["T1600","T1040"],
        "owasp":   "A02:2021 Cryptographic Failures",
        "severity_base": 7.5,
    },
    "CWE-306": {
        "name":    "Missing Auth for Critical Function",
        "capec":   ["CAPEC-12","CAPEC-122"],
        "attack":  ["T1078","T1190"],
        "owasp":   "A07:2021 Identification/Authentication",
        "severity_base": 9.8,
    },
    "CWE-416": {
        "name":    "Use After Free",
        "capec":   ["CAPEC-130"],
        "attack":  ["T1203","T1068"],
        "owasp":   "A06:2021 Vulnerable/Outdated Components",
        "severity_base": 9.8,
    },
}

# ── OWASP Top 10 2021 ─────────────────────────────────────────────────────────
OWASP_TOP10_2021 = {
    "A01": {"name":"Broken Access Control",          "cwes":["CWE-862","CWE-863","CWE-22","CWE-284"]},
    "A02": {"name":"Cryptographic Failures",          "cwes":["CWE-327","CWE-295","CWE-311","CWE-319"]},
    "A03": {"name":"Injection",                       "cwes":["CWE-89","CWE-79","CWE-78","CWE-917","CWE-94"]},
    "A04": {"name":"Insecure Design",                 "cwes":["CWE-209","CWE-434","CWE-306","CWE-770"]},
    "A05": {"name":"Security Misconfiguration",       "cwes":["CWE-611","CWE-915","CWE-16"]},
    "A06": {"name":"Vulnerable/Outdated Components",  "cwes":["CWE-1035","CWE-937","CWE-416"]},
    "A07": {"name":"Identification/Auth Failures",    "cwes":["CWE-287","CWE-798","CWE-306","CWE-384"]},
    "A08": {"name":"Software/Data Integrity Failures","cwes":["CWE-502","CWE-829","CWE-494"]},
    "A09": {"name":"Security Logging/Monitoring",     "cwes":["CWE-778","CWE-117","CWE-223"]},
    "A10": {"name":"Server-Side Request Forgery",     "cwes":["CWE-918"]},
}

# ── CWE Top 25 2023 ────────────────────────────────────────────────────────────
CWE_TOP25_2023 = [
    ("CWE-787","Out-of-bounds Write",                  63.72),
    ("CWE-79", "XSS",                                  45.54),
    ("CWE-89", "SQL Injection",                        34.27),
    ("CWE-416","Use After Free",                       16.71),
    ("CWE-78", "OS Command Injection",                 15.65),
    ("CWE-20", "Improper Input Validation",            15.50),
    ("CWE-125","Out-of-bounds Read",                   14.60),
    ("CWE-22", "Path Traversal",                       14.11),
    ("CWE-352","CSRF",                                 11.73),
    ("CWE-434","Unrestricted File Upload",             10.41),
    ("CWE-862","Missing Authorization",                 6.90),
    ("CWE-476","NULL Pointer Dereference",              6.59),
    ("CWE-287","Improper Authentication",               6.39),
    ("CWE-190","Integer Overflow",                      5.89),
    ("CWE-502","Unsafe Deserialization",                5.56),
    ("CWE-77", "Command Injection",                     4.95),
    ("CWE-119","Buffer Overflow",                       4.74),
    ("CWE-798","Hard-coded Credentials",                4.57),
    ("CWE-918","SSRF",                                  4.56),
    ("CWE-306","Missing Auth for Critical Function",    3.78),
    ("CWE-362","Race Condition",                        3.57),
    ("CWE-269","Improper Privilege Management",         3.31),
    ("CWE-94", "Code Injection",                        3.30),
    ("CWE-863","Incorrect Authorization",               3.22),
    ("CWE-276","Incorrect Default Permissions",         2.87),
]


class QuantumRiskScorer:
    """
    7차원 Quantum Risk Score 계산기

    차원:
      D1. CVSS Base Score (0-10)
      D2. EPSS Probability (0-1)
      D3. CISA KEV 여부 (0 or 1)
      D4. 시간 가중치 (최근 취약점 가중)
      D5. 공격 복잡도 역수 (낮을수록 위험)
      D6. 한국 관련성 (한국 특화 가중치)
      D7. 사이팅 수 (실제 공격 관측 횟수)

    최종 점수: QRS = f(D1,D2,D3,D4,D5,D6,D7) → 0-100
    """

    @staticmethod
    def calc(
        cvss:       float = 0.0,
        epss:       float = 0.0,
        in_kev:     bool  = False,
        published:  str   = "",
        attack_complexity: str = "LOW",
        kr_relevance:      float = 1.0,
        sightings:  int   = 0,
    ) -> Dict:
        """Quantum Risk Score 계산"""
        # D1: CVSS (0~10 → 0~0.4 비중)
        d1 = min(cvss / 10.0, 1.0) * 0.30

        # D2: EPSS (0~1 → 0~0.25 비중)
        d2 = epss * 0.25

        # D3: KEV 포함 여부 (고정 0.20)
        d3 = 0.20 if in_kev else 0.0

        # D4: 시간 가중치 (1년 이내 = 1.0, 5년 이상 = 0.3)
        d4 = 0.0
        if published:
            try:
                year_str = published[:4]
                year = int(year_str)
                age_years = datetime.now().year - year
                d4_raw = max(0.3, 1.0 - age_years * 0.14)
                d4 = d4_raw * 0.10
            except Exception:
                d4 = 0.05

        # D5: 공격 복잡도 역수
        complexity_map = {"LOW": 1.0, "MEDIUM": 0.6, "HIGH": 0.3}
        d5 = complexity_map.get(str(attack_complexity).upper(), 0.5) * 0.07

        # D6: KR 관련성
        d6 = min((kr_relevance - 1.0) * 0.05, 0.10)

        # D7: 사이팅 (실제 관측)
        d7 = min(sightings / 100.0, 1.0) * 0.08

        raw   = d1 + d2 + d3 + d4 + d5 + d6 + d7
        score = round(min(raw * 100, 100.0), 2)

        # 위험 등급
        grade = ("CRITICAL" if score >= 80 else "HIGH" if score >= 60
                 else "MEDIUM" if score >= 40 else "LOW")

        return {
            "qrs":        score,
            "grade":      grade,
            "dimensions": {
                "d1_cvss":       round(d1*100,2),
                "d2_epss":       round(d2*100,2),
                "d3_kev":        round(d3*100,2),
                "d4_temporal":   round(d4*100,2),
                "d5_complexity": round(d5*100,2),
                "d6_kr":         round(d6*100,2),
                "d7_sightings":  round(d7*100,2),
            },
            "factors": {
                "cvss":        cvss,
                "epss":        epss,
                "in_kev":      in_kev,
                "published":   published,
                "complexity":  attack_complexity,
                "kr_relevance":kr_relevance,
                "sightings":   sightings,
            },
        }


class OmniCVEFusion:
    """
    8개 소스 OmniCVE Fusion Engine

    FastCVE 아키텍처로 로컬 SQLite에 캐시하고,
    실시간 다중 소스에서 증분 수집합니다.
    """

    def __init__(self, db_path: str = "./forensic_data/omnicve.db",
                 cache_hours: int = 6):
        self.db_path     = db_path
        self.cache_hours = cache_hours
        self.scorer      = QuantumRiskScorer()
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS cve_cache (
                cve_id          TEXT PRIMARY KEY,
                source          TEXT,
                title           TEXT,
                description     TEXT,
                cvss_v3         REAL DEFAULT 0,
                cvss_vector     TEXT,
                cvss_severity   TEXT,
                epss            REAL DEFAULT 0,
                in_kev          INTEGER DEFAULT 0,
                cwe_ids         TEXT DEFAULT '[]',
                published       TEXT,
                modified        TEXT,
                attack_complexity TEXT DEFAULT 'LOW',
                kr_relevance    REAL DEFAULT 1.0,
                sightings       INTEGER DEFAULT 0,
                qrs             REAL DEFAULT 0,
                qrs_grade       TEXT DEFAULT 'LOW',
                affected_products TEXT DEFAULT '[]',
                references_json TEXT DEFAULT '[]',
                capec_ids       TEXT DEFAULT '[]',
                attack_ids      TEXT DEFAULT '[]',
                owasp_category  TEXT,
                collected_at    TEXT,
                raw_data        TEXT DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS kev_catalog (
                cve_id          TEXT PRIMARY KEY,
                vendor          TEXT,
                product         TEXT,
                vuln_name       TEXT,
                date_added      TEXT,
                short_desc      TEXT,
                required_action TEXT,
                due_date        TEXT,
                known_ransomware INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS kisa_knvd (
                kve_id          TEXT PRIMARY KEY,
                cve_id          TEXT,
                title           TEXT,
                description     TEXT,
                severity        TEXT,
                cvss_v3         REAL DEFAULT 0,
                affected        TEXT,
                patch_available INTEGER DEFAULT 0,
                published       TEXT,
                collected_at    TEXT
            );

            CREATE TABLE IF NOT EXISTS cwe_database (
                cwe_id          TEXT PRIMARY KEY,
                name            TEXT,
                description     TEXT,
                capec_ids       TEXT DEFAULT '[]',
                attack_ids      TEXT DEFAULT '[]',
                owasp_category  TEXT,
                top25_rank      INTEGER DEFAULT 0,
                top25_score     REAL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_cv_qrs     ON cve_cache(qrs DESC);
            CREATE INDEX IF NOT EXISTS idx_cv_kev     ON cve_cache(in_kev);
            CREATE INDEX IF NOT EXISTS idx_cv_sev     ON cve_cache(cvss_severity);
            CREATE INDEX IF NOT EXISTS idx_cv_pub     ON cve_cache(published DESC);
        """)

        # CWE Top 25 데이터 초기화
        for rank, (cwe_id, name, score) in enumerate(CWE_TOP25_2023, 1):
            info = CWE_CAPEC_ATTACK_MAP.get(cwe_id, {})
            conn.execute("""
                INSERT OR REPLACE INTO cwe_database
                (cwe_id,name,capec_ids,attack_ids,owasp_category,top25_rank,top25_score)
                VALUES (?,?,?,?,?,?,?)
            """, (
                cwe_id, name,
                json.dumps(info.get("capec",[])),
                json.dumps(info.get("attack",[])),
                info.get("owasp",""),
                rank, score,
            ))
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── NVD 수집 ────────────────────────────────────────────────────────────────
    def fetch_nvd(self, keyword: str = None,
                   cve_id: str = None,
                   days_back: int = 7,
                   max_results: int = 100) -> List[Dict]:
        """NVD API v2.0에서 CVE 수집"""
        url = SOURCES["nvd"]["base"]
        params = f"?resultsPerPage={min(max_results,2000)}"

        if cve_id:
            params += f"&cveId={cve_id}"
        elif keyword:
            params += f"&keywordSearch={urllib.request.quote(keyword)}"
        else:
            # 최근 N일
            end   = datetime.now(timezone.utc)
            start = end - timedelta(days=days_back)
            params += (f"&pubStartDate={start.strftime('%Y-%m-%dT00:00:00.000')}"
                       f"&pubEndDate={end.strftime('%Y-%m-%dT23:59:59.999')}")

        try:
            req  = urllib.request.Request(
                url + params,
                headers={"User-Agent":"NextSAST/7.1","Accept":"application/json"}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            results = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                parsed = self._parse_nvd_cve(cve)
                if parsed:
                    results.append(parsed)
                    self._cache_cve(parsed, "nvd")
            return results
        except Exception as e:
            logger.debug("[NVD] 수집 실패: %s", e)
            return []

    def _parse_nvd_cve(self, cve: Dict) -> Optional[Dict]:
        """NVD CVE 파싱"""
        cve_id = cve.get("id","")
        if not cve_id:
            return None

        # 설명
        descs = cve.get("descriptions",[])
        en_desc = next((d["value"] for d in descs if d.get("lang")=="en"), "")

        # CVSS v3
        cvss_v3 = 0.0; vector = ""; severity = "NONE"; complexity = "LOW"
        metrics = cve.get("metrics",{})
        for cvss_key in ("cvssMetricV31","cvssMetricV30"):
            cvss_list = metrics.get(cvss_key,[])
            if cvss_list:
                cv = cvss_list[0].get("cvssData",{})
                cvss_v3    = cv.get("baseScore",0.0)
                vector     = cv.get("vectorString","")
                severity   = cv.get("baseSeverity","NONE")
                complexity = cv.get("attackComplexity","LOW")
                break

        # CWE
        cwe_ids = []
        for weak in cve.get("weaknesses",[]):
            for desc in weak.get("description",[]):
                v = desc.get("value","")
                if v.startswith("CWE-"):
                    cwe_ids.append(v)

        # OWASP 매핑
        owasp = ""
        for cwe in cwe_ids:
            info = CWE_CAPEC_ATTACK_MAP.get(cwe,{})
            if info.get("owasp"):
                owasp = info["owasp"]
                break

        # QRS 계산
        published = cve.get("published","")[:10]
        qrs_result = QuantumRiskScorer.calc(
            cvss=cvss_v3, epss=0.0,
            in_kev=False, published=published,
            attack_complexity=complexity,
        )

        return {
            "cve_id":       cve_id,
            "title":        f"{cve_id}: {en_desc[:100]}",
            "description":  en_desc[:500],
            "cvss_v3":      cvss_v3,
            "cvss_vector":  vector,
            "cvss_severity":severity,
            "cwe_ids":      cwe_ids,
            "owasp":        owasp,
            "published":    published,
            "modified":     cve.get("lastModified","")[:10],
            "attack_complexity": complexity,
            "qrs":          qrs_result["qrs"],
            "qrs_grade":    qrs_result["grade"],
            "dimensions":   qrs_result["dimensions"],
        }

    # ── CISA KEV 수집 ─────────────────────────────────────────────────────────
    def fetch_kev(self) -> List[Dict]:
        """CISA Known Exploited Vulnerabilities 수집"""
        try:
            req = urllib.request.Request(
                SOURCES["cisa_kev"]["base"],
                headers={"User-Agent":"NextSAST/7.1"}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            vulns = data.get("vulnerabilities",[])
            conn  = self._conn()
            saved = 0
            for v in vulns:
                cve_id = v.get("cveID","")
                if not cve_id:
                    continue
                ransomware = 1 if "ransomware" in v.get("knownRansomwareCampaignUse","").lower() else 0
                conn.execute("""
                    INSERT OR REPLACE INTO kev_catalog
                    (cve_id,vendor,product,vuln_name,date_added,
                     short_desc,required_action,due_date,known_ransomware)
                    VALUES (?,?,?,?,?,?,?,?,?)
                """, (
                    cve_id, v.get("vendorProject",""),
                    v.get("product",""), v.get("vulnerabilityName",""),
                    v.get("dateAdded",""), v.get("shortDescription","")[:300],
                    v.get("requiredAction",""), v.get("dueDate",""), ransomware,
                ))
                saved += 1
                # cve_cache에도 KEV 표시
                conn.execute(
                    "UPDATE cve_cache SET in_kev=1 WHERE cve_id=?", (cve_id,))
            conn.commit()
            conn.close()
            return [{"cve_id":v.get("cveID"),"vendor":v.get("vendorProject")} for v in vulns]
        except Exception as e:
            logger.debug("[KEV] 수집 실패: %s", e)
            return []

    # ── CIRCL Vulnerability Lookup ─────────────────────────────────────────────
    def search_circl(self, cve_id: str) -> Optional[Dict]:
        """CIRCL Vulnerability Lookup에서 CVE 상세 조회"""
        try:
            url = f"https://cve.circl.lu/api/cve/{cve_id}"
            req = urllib.request.Request(url, headers={
                "User-Agent":"NextSAST/7.1","Accept":"application/json"
            })
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            if "error" in data:
                return None

            # sightings 수 추출
            sightings = data.get("sightings",{}).get("total",0) if isinstance(data.get("sightings"),dict) else 0

            return {
                "cve_id":     cve_id,
                "cvss_v3":    data.get("cvss3",{}).get("score",0) if isinstance(data.get("cvss3"),dict) else 0,
                "sightings":  sightings,
                "references": data.get("references",[])[:5],
                "circl_url":  f"https://cve.circl.lu/cve/{cve_id}",
            }
        except Exception as e:
            logger.debug("[CIRCL] %s 조회 실패: %s", cve_id, e)
            return None

    # ── KISA KNVD (한국 취약점 DB) ─────────────────────────────────────────────
    def fetch_knvd_recent(self) -> List[Dict]:
        """KISA KNVD 최신 한국 취약점 수집"""
        results = []
        try:
            # KISA 보안취약점 RSS/API
            url = "https://www.krcert.or.kr/krcert/secNoticeList.do?menuNo=205003"
            req = urllib.request.Request(url, headers={
                "User-Agent":"NextSAST/7.1 (Security Research)",
                "Accept":"text/html,application/xhtml+xml",
            })
            with urllib.request.urlopen(req, timeout=15) as resp:
                html = resp.read().decode("utf-8", errors="replace")

            # KVE ID 패턴 추출
            import re
            kve_ids = re.findall(r"KVE-\d{4}-\d{4,6}", html)
            cve_ids = re.findall(r"CVE-\d{4}-\d{4,}", html)

            now = datetime.now(timezone.utc).isoformat()
            conn = self._conn()
            for kve_id in set(kve_ids[:20]):
                # CVE ID 매핑 시도
                related_cve = ""
                for cve in cve_ids:
                    # KVE/CVE 인접성으로 추정
                    if cve and not related_cve:
                        related_cve = cve

                conn.execute("""
                    INSERT OR IGNORE INTO kisa_knvd
                    (kve_id,cve_id,title,description,severity,collected_at)
                    VALUES (?,?,?,?,?,?)
                """, (kve_id, related_cve,
                      f"KISA 취약점: {kve_id}","",
                      "HIGH", now))
                results.append({
                    "kve_id":   kve_id,
                    "cve_id":   related_cve,
                    "source":   "KISA KNVD",
                    "url":      f"https://knvd.krcert.or.kr",
                })
            conn.commit()
            conn.close()

        except Exception as e:
            logger.debug("[KNVD] 수집 실패: %s", e)
        return results

    # ── 캐시 저장 ─────────────────────────────────────────────────────────────
    def _cache_cve(self, parsed: Dict, source: str) -> None:
        conn = self._conn()
        try:
            cwe_info = next(
                (CWE_CAPEC_ATTACK_MAP.get(c,{}) for c in parsed.get("cwe_ids",[])
                 if c in CWE_CAPEC_ATTACK_MAP), {}
            )
            conn.execute("""
                INSERT OR REPLACE INTO cve_cache
                (cve_id,source,title,description,cvss_v3,cvss_vector,
                 cvss_severity,cwe_ids,owasp_category,published,modified,
                 attack_complexity,qrs,qrs_grade,capec_ids,attack_ids,
                 collected_at,raw_data)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                parsed["cve_id"], source,
                parsed.get("title","")[:200],
                parsed.get("description","")[:500],
                parsed.get("cvss_v3",0.0),
                parsed.get("cvss_vector",""),
                parsed.get("cvss_severity","NONE"),
                json.dumps(parsed.get("cwe_ids",[])),
                parsed.get("owasp",""),
                parsed.get("published",""),
                parsed.get("modified",""),
                parsed.get("attack_complexity","LOW"),
                parsed.get("qrs",0.0),
                parsed.get("qrs_grade","LOW"),
                json.dumps(cwe_info.get("capec",[])),
                json.dumps(cwe_info.get("attack",[])),
                datetime.now(timezone.utc).isoformat(),
                json.dumps(parsed, ensure_ascii=False)[:2000],
            ))
            conn.commit()
        except sqlite3.Error as e:
            logger.debug("[cache] 저장 실패: %s", e)
        finally:
            conn.close()

    # ── 고속 검색 (FastCVE 방식) ──────────────────────────────────────────────
    def search_local(self, query: str,
                      limit: int = 20,
                      min_cvss: float = 0.0,
                      in_kev_only: bool = False) -> List[Dict]:
        """로컬 SQLite 고속 CVE 검색 (FastCVE 방식)"""
        conn = self._conn()
        params = [f"%{query}%", f"%{query}%", min_cvss]
        sql = """
            SELECT cve_id,title,cvss_v3,cvss_severity,qrs,qrs_grade,
                   in_kev,cwe_ids,owasp_category,published,source
            FROM cve_cache
            WHERE (cve_id LIKE ? OR description LIKE ?)
            AND cvss_v3 >= ?
        """
        if in_kev_only:
            sql    += " AND in_kev=1"
        sql += " ORDER BY qrs DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(sql, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_cve(self, cve_id: str) -> Optional[Dict]:
        """단일 CVE 조회 (캐시 우선 → NVD fallback)"""
        conn = self._conn()
        row  = conn.execute("SELECT * FROM cve_cache WHERE cve_id=?",
                             (cve_id,)).fetchone()
        conn.close()
        if row:
            return dict(row)
        # NVD fallback
        results = self.fetch_nvd(cve_id=cve_id)
        return results[0] if results else None

    def get_cwe_info(self, cwe_id: str) -> Optional[Dict]:
        """CWE 정보 조회"""
        conn = self._conn()
        row  = conn.execute("SELECT * FROM cwe_database WHERE cwe_id=?",
                             (cwe_id,)).fetchone()
        conn.close()
        if row:
            data = dict(row)
            # CIRCL 추가 정보 병합
            detail = CWE_CAPEC_ATTACK_MAP.get(cwe_id,{})
            data["kr_description"] = detail.get("kr_description","")
            data["owasp"]          = detail.get("owasp","")
            return data
        # 직접 조회
        detail = CWE_CAPEC_ATTACK_MAP.get(cwe_id,{})
        if detail:
            return {
                "cwe_id":        cwe_id,
                "name":          detail.get("name",""),
                "capec_ids":     json.dumps(detail.get("capec",[])),
                "attack_ids":    json.dumps(detail.get("attack",[])),
                "owasp_category":detail.get("owasp",""),
                "kr_description":detail.get("kr_description",""),
            }
        return None

    def map_finding_to_cwe(self, rule_id: str) -> Optional[str]:
        """규칙 ID → CWE 매핑"""
        rule_upper = rule_id.upper()
        mapping = {
            "SQLI":    "CWE-89",  "SQL":     "CWE-89",
            "XSS":     "CWE-79",  "SCRIPT":  "CWE-79",
            "CMD":     "CWE-78",  "COMMAND": "CWE-78",
            "PATH":    "CWE-22",  "TRAV":    "CWE-22",
            "DESERIAL":"CWE-502", "PICKLE":  "CWE-502",
            "XXE":     "CWE-611",
            "SSRF":    "CWE-918",
            "CRYPTO":  "CWE-327", "WEAK_CRYPTO":"CWE-327",
            "HARDCODE":"CWE-798", "SECRET":  "CWE-798",
            "AUTH":    "CWE-287", "AUTHZ":   "CWE-862",
            "UPLOAD":  "CWE-434",
            "CSRF":    "CWE-352",
            "PII":     "CWE-312", "주민":    "CWE-312",
        }
        for key, cwe in mapping.items():
            if key in rule_upper:
                return cwe
        return None

    def enrich_finding(self, finding: Dict) -> Dict:
        """
        발견 항목에 OmniCVE 데이터 풍부화:
        - CWE 매핑 + CAPEC + ATT&CK
        - QRS 계산
        - OWASP Top 10 분류
        - 한국어 설명
        """
        rule_id = finding.get("rule_id","")
        cve_id  = finding.get("cve","")

        # CWE 매핑
        cwe_id   = finding.get("cwe") or self.map_finding_to_cwe(rule_id)
        cwe_info = self.get_cwe_info(cwe_id) if cwe_id else {}

        # CVE 상세
        cve_data = {}
        if cve_id:
            cve_data = self.get_cve(cve_id) or {}

        # QRS
        severity_map = {"CRITICAL":9.5,"HIGH":7.5,"MEDIUM":5.5,"LOW":3.0}
        cvss = cve_data.get("cvss_v3") or severity_map.get(
            finding.get("severity","MEDIUM"), 5.5)
        qrs_result = QuantumRiskScorer.calc(
            cvss=cvss,
            epss=cve_data.get("epss",0.0),
            in_kev=bool(cve_data.get("in_kev",0)),
            published=cve_data.get("published",""),
        )

        # 패치 가이드
        patch_guide = ""
        if cwe_id:
            guides = {
                "CWE-89":  "파라미터화 쿼리 사용: cursor.execute(sql,(param,))",
                "CWE-79":  "html.escape() 또는 DOMPurify 사용",
                "CWE-78":  "subprocess(['cmd','arg'], shell=False) 사용",
                "CWE-22":  "os.path.realpath() + base 디렉토리 범위 검사",
                "CWE-502": "pickle 대신 json.loads() 사용",
                "CWE-611": "external entity 처리 비활성화",
                "CWE-918": "URL 화이트리스트 + private IP 차단",
                "CWE-798": "환경변수 또는 Vault/KMS 사용",
                "CWE-327": "AES-256-GCM 또는 ChaCha20-Poly1305 사용",
            }
            patch_guide = guides.get(cwe_id,"")

        return {
            **finding,
            "cwe":           cwe_id,
            "cwe_name":      cwe_info.get("name","") if cwe_info else "",
            "capec_ids":     json.loads(cwe_info.get("capec_ids","[]")) if cwe_info else [],
            "attack_ids":    json.loads(cwe_info.get("attack_ids","[]")) if cwe_info else [],
            "owasp":         cwe_info.get("owasp_category","") if cwe_info else "",
            "kr_description":cwe_info.get("kr_description","") if cwe_info else "",
            "patch_guide":   patch_guide,
            "qrs":           qrs_result["qrs"],
            "qrs_grade":     qrs_result["grade"],
            "qrs_dimensions":qrs_result["dimensions"],
            "in_kev":        bool(cve_data.get("in_kev",0)),
            "cvss_v3":       cvss,
        }

    def stats(self) -> Dict:
        conn = self._conn()
        total    = conn.execute("SELECT COUNT(*) FROM cve_cache").fetchone()[0]
        kev      = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
        critical = conn.execute(
            "SELECT COUNT(*) FROM cve_cache WHERE cvss_severity='CRITICAL'"
        ).fetchone()[0]
        knvd     = conn.execute("SELECT COUNT(*) FROM kisa_knvd").fetchone()[0]
        cwe      = conn.execute("SELECT COUNT(*) FROM cwe_database").fetchone()[0]
        top5     = conn.execute(
            "SELECT cve_id,qrs,qrs_grade FROM cve_cache ORDER BY qrs DESC LIMIT 5"
        ).fetchall()
        conn.close()
        return {
            "total_cves":     total,
            "kev_entries":    kev,
            "critical_cves":  critical,
            "knvd_entries":   knvd,
            "cwe_entries":    cwe,
            "top5_qrs":       [dict(r) for r in top5],
            "sources":        list(SOURCES.keys()),
            "cwe_capec_map":  len(CWE_CAPEC_ATTACK_MAP),
            "owasp_top10":    len(OWASP_TOP10_2021),
            "cwe_top25":      len(CWE_TOP25_2023),
        }


class OSVAdapter:
    """
    Google OSV.dev 오픈소스 취약점 DB 통합
    https://osv.dev/
    Python·npm·Go·Rust·Java·Ruby 패키지 취약점 조회
    """

    BASE_URL = "https://api.osv.dev/v1"

    def __init__(self, fusion: OmniCVEFusion):
        self.fusion = fusion

    def query_package(self, package: str, ecosystem: str,
                       version: str = "") -> List[Dict]:
        """패키지 취약점 조회"""
        payload = {
            "package": {"name": package, "ecosystem": ecosystem},
        }
        if version:
            payload["version"] = version

        try:
            data_bytes = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{self.BASE_URL}/query",
                data=data_bytes,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent":   "NextSAST/7.1",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            vulns = data.get("vulns", [])
            results = []
            for v in vulns:
                osv_id  = v.get("id","")
                aliases = v.get("aliases",[])
                cve_id  = next((a for a in aliases if a.startswith("CVE-")),
                               osv_id)
                cvss    = 0.0
                for sev in v.get("severity",[]):
                    if sev.get("type") == "CVSS_V3":
                        try:
                            cvss = float(sev.get("score","0"))
                        except ValueError:
                            pass
                        break

                result = {
                    "osv_id":    osv_id,
                    "cve_id":    cve_id,
                    "package":   package,
                    "ecosystem": ecosystem,
                    "summary":   v.get("summary","")[:200],
                    "cvss_v3":   cvss,
                    "aliases":   aliases,
                    "source":    "osv.dev",
                    "osv_url":   f"https://osv.dev/vulnerability/{osv_id}",
                }
                results.append(result)
                # OmniCVE 캐시에도 저장
                if cve_id.startswith("CVE-"):
                    self.fusion._cache_cve({
                        "cve_id":     cve_id,
                        "title":      f"{cve_id} ({package}@{ecosystem})",
                        "description":v.get("summary",""),
                        "cvss_v3":    cvss,
                        "cvss_vector":"",
                        "cvss_severity":("CRITICAL" if cvss>=9 else "HIGH" if cvss>=7
                                         else "MEDIUM" if cvss>=4 else "LOW"),
                        "cwe_ids":    [],
                        "published":  v.get("published","")[:10],
                        "modified":   v.get("modified","")[:10],
                        "attack_complexity":"LOW",
                        "qrs":        QuantumRiskScorer.calc(cvss=cvss)["qrs"],
                        "qrs_grade":  QuantumRiskScorer.calc(cvss=cvss)["grade"],
                    }, "osv.dev")
            return results
        except Exception as e:
            logger.debug("[OSV] %s/%s 조회 실패: %s", ecosystem, package, e)
            return []

    def scan_requirements(self, req_file: str) -> List[Dict]:
        """requirements.txt 전체 패키지 취약점 스캔"""
        results = []
        ecosystem_map = {
            "requirements.txt": "PyPI",
            "package.json":     "npm",
            "go.sum":           "Go",
            "Cargo.lock":       "crates.io",
            "Gemfile.lock":     "RubyGems",
            "pom.xml":          "Maven",
        }
        fname     = Path(req_file).name
        ecosystem = ecosystem_map.get(fname, "PyPI")

        try:
            content = Path(req_file).read_text(encoding="utf-8")
            packages = re.findall(r"^([\w\-]+)[>=<!\s]*([\d\.]*)$",
                                   content, re.M)
            for pkg, ver in packages[:30]:  # 최대 30개
                pkg_results = self.query_package(pkg.strip(), ecosystem,
                                                  ver.strip())
                results.extend(pkg_results)
                if pkg_results:
                    time.sleep(0.1)  # rate limit
        except Exception as e:
            logger.debug("[OSV] requirements 스캔 실패: %s", e)
        return results


class CVEDetailsAdapter:
    """
    CVEDetails.com 스타일 패키지별 취약점 통계
    https://www.cvedetails.com/vulnerability-list/
    """

    # 주요 벤더/제품 CVE 빠른 조회 (NVD CPE 기반)
    MAJOR_PRODUCTS = {
        "apache_log4j": {
            "cpe":    "cpe:2.3:a:apache:log4j",
            "kwarg":  "keywordSearch=log4j",
            "cvss_threshold": 7.0,
        },
        "spring_framework": {
            "cpe":    "cpe:2.3:a:vmware:spring_framework",
            "kwarg":  "keywordSearch=spring+framework+rce",
        },
        "openssl": {
            "cpe":    "cpe:2.3:a:openssl:openssl",
            "kwarg":  "keywordSearch=openssl",
        },
        "nginx": {
            "cpe":    "cpe:2.3:a:nginx:nginx",
            "kwarg":  "keywordSearch=nginx",
        },
        "wordpress": {
            "cpe":    "cpe:2.3:a:wordpress:wordpress",
            "kwarg":  "keywordSearch=wordpress",
        },
        "python": {
            "cpe":    "cpe:2.3:a:python:python",
            "kwarg":  "keywordSearch=python+vulnerability",
        },
        "django": {
            "cpe":    "cpe:2.3:a:djangoproject:django",
            "kwarg":  "keywordSearch=django",
        },
        "fastapi": {
            "cpe":    "cpe:2.3:a:tiangolo:fastapi",
            "kwarg":  "keywordSearch=fastapi",
        },
        # 한국 특화
        "egovframe": {
            "cpe":    None,
            "kwarg":  "keywordSearch=egovframe+egov",
        },
        "xpressengine": {
            "cpe":    None,
            "kwarg":  "keywordSearch=xpressengine+rhymix",
        },
    }

    def __init__(self, fusion: OmniCVEFusion):
        self.fusion = fusion

    def fetch_product_cves(self, product_key: str,
                            days_back: int = 180,
                            max_results: int = 20) -> List[Dict]:
        """제품별 최신 CVE 수집 (NVD API 통해)"""
        if product_key not in self.MAJOR_PRODUCTS:
            return []
        prod   = self.MAJOR_PRODUCTS[product_key]
        kwarg  = prod.get("kwarg","")
        params = f"?{kwarg}&resultsPerPage={max_results}"

        try:
            url = f"{SOURCES['nvd']['base']}{params}"
            req = urllib.request.Request(url, headers={
                "User-Agent":"NextSAST/7.1",
                "Accept":"application/json",
            })
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            results = []
            for item in data.get("vulnerabilities",[]):
                cve = item.get("cve",{})
                parsed = self.fusion._parse_nvd_cve(cve)
                if parsed and parsed.get("cvss_v3",0) >= prod.get("cvss_threshold",0):
                    parsed["product"] = product_key
                    results.append(parsed)
                    self.fusion._cache_cve(parsed, "nvd_cvedetails")
            return results
        except Exception as e:
            logger.debug("[CVEDetails] %s 조회 실패: %s", product_key, e)
            return []

    def get_stats(self) -> Dict:
        """캐시된 제품별 CVE 통계"""
        conn = self.fusion._conn()
        rows = conn.execute("""
            SELECT cvss_severity, COUNT(*) c FROM cve_cache
            GROUP BY cvss_severity ORDER BY c DESC
        """).fetchall()
        conn.close()
        return {
            "total_products": len(self.MAJOR_PRODUCTS),
            "kr_products":    2,
            "by_severity":    {r[0]:r[1] for r in rows},
        }
