"""
threat_collectors.py — 위협 인텔리전스 다중 소스 수집기
기획서 섹션 2.2, 2.3, 3.1 구현:

  ▶ CISA KEV 카탈로그 (1,540개+ 실제 악용 CVE)
  ▶ EPSS API v3 (매일 갱신, FIRST.org)
  ▶ GitHub Advisory Database (GHSA, 20,000개+)
  ▶ OSV (Open Source Vulnerabilities, 구글)
"""
from __future__ import annotations

import time
import json
import logging
import requests
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .cve_db import CVEDatabase

log = logging.getLogger("nextsast.threat")

# API 엔드포인트
KEV_JSON_URL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_GITHUB_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS_API_URL  = "https://api.first.org/data/v1/epss"
GHSA_API_URL  = "https://api.github.com/advisories"
OSV_API_URL   = "https://api.osv.dev/v1"


# ══════════════════════════════════════════════════════════════
# CISA KEV 수집기
# ══════════════════════════════════════════════════════════════
class KEVCollector:
    """
    CISA Known Exploited Vulnerabilities 카탈로그 수집기
    기획서 2.2: 실제 야생 악용 CVE 최우선 처리
    """

    def __init__(self, db: CVEDatabase):
        self.db = db
        self.session = requests.Session()
        self.session.headers["User-Agent"] = "NextSAST/5.0"

    def sync(self) -> Dict:
        """KEV 전체 동기화 (항상 전체, 1,540건 소규모)"""
        log.info("🔄 CISA KEV 동기화 시작")
        sync_id = self.db.begin_sync("KEV", "FULL")

        data = self._fetch_kev()
        if not data:
            self.db.finish_sync(sync_id, 0, 0, error="KEV 데이터 수신 실패")
            return {"source": "KEV", "fetched": 0, "updated": 0}

        vulns    = data.get("vulnerabilities", [])
        updated  = 0
        now_str  = datetime.now(timezone.utc).isoformat()

        for v in vulns:
            cve_id = v.get("cveID", "")
            if not cve_id:
                continue
            kev_row = {
                "cve_id":            cve_id,
                "vendor_project":    v.get("vendorProject", ""),
                "product":           v.get("product", ""),
                "vulnerability_name":v.get("vulnerabilityName", ""),
                "date_added":        v.get("dateAdded", ""),
                "short_description": v.get("shortDescription", "")[:500],
                "required_action":   v.get("requiredAction", "")[:500],
                "due_date":          v.get("dueDate", ""),
                "known_ransomware":  v.get("knownRansomwareCampaignUse", "Unknown"),
                "notes":             v.get("notes", "")[:300],
                "cwes":              json.dumps(v.get("cwes", [])),
            }
            if self.db.upsert_kev(kev_row):
                updated += 1

        self.db.commit()
        self.db.finish_sync(sync_id, len(vulns), updated, last_mod=now_str)
        log.info(f"✅ KEV 동기화 완료: {len(vulns)}건 / {updated}건 갱신")
        return {
            "source": "KEV",
            "fetched": len(vulns),
            "updated": updated,
            "catalog_date": data.get("catalogVersion", ""),
        }

    def _fetch_kev(self) -> Optional[Dict]:
        """CISA KEV JSON 수신 (공식 URL → GitHub 미러 폴백)"""
        for url in [KEV_JSON_URL, KEV_GITHUB_URL]:
            try:
                resp = self.session.get(url, timeout=30)
                if resp.status_code == 200:
                    return resp.json()
            except Exception as e:
                log.warning(f"KEV URL 실패 ({url}): {e}")
        return None


# ══════════════════════════════════════════════════════════════
# EPSS 수집기
# ══════════════════════════════════════════════════════════════
class EPSSCollector:
    """
    EPSS (Exploit Prediction Scoring System) v3 수집기
    FIRST.org API — 매일 갱신, CVE별 악용 예측 확률 0.0~1.0
    기획서 3.1: 시그모이드 기반 AI 악용 예측 점수
    """

    BATCH_SIZE = 100  # EPSS API 배치 최대

    def __init__(self, db: CVEDatabase):
        self.db = db
        self.session = requests.Session()

    def sync_all(self) -> Dict:
        """DB 내 모든 CVE의 EPSS 점수 갱신"""
        log.info("🔄 EPSS 점수 일괄 갱신")
        sync_id = self.db.begin_sync("EPSS", "FULL")

        # DB에서 모든 CVE ID 추출
        conn = self.db._conn
        cve_ids = [r[0] for r in conn.execute("SELECT cve_id FROM cve").fetchall()]

        if not cve_ids:
            self.db.finish_sync(sync_id, 0, 0)
            return {"source": "EPSS", "fetched": 0, "updated": 0}

        fetched = updated = 0
        # 100개씩 배치 요청
        for i in range(0, len(cve_ids), self.BATCH_SIZE):
            batch = cve_ids[i:i + self.BATCH_SIZE]
            scores = self._fetch_epss_batch(batch)
            for cve_id, score, percentile in scores:
                if self.db.update_epss(cve_id, score, percentile):
                    updated += 1
                fetched += 1
            time.sleep(0.3)

        self.db.commit()
        now_str = datetime.now(timezone.utc).isoformat()
        self.db.finish_sync(sync_id, fetched, updated, last_mod=now_str)
        log.info(f"✅ EPSS 갱신 완료: {fetched}건")
        return {"source": "EPSS", "fetched": fetched, "updated": updated}

    def sync_high_priority(self) -> Dict:
        """
        임박 위협 CVE(IMMINENT/HIGH) + KEV만 EPSS 갱신 (빠른 일일 갱신용)
        """
        log.info("🔄 EPSS 우선 대상 갱신 (KEV + IMMINENT/HIGH)")
        conn = self.db._conn
        cve_ids = [r[0] for r in conn.execute("""
            SELECT cve_id FROM cve
            WHERE is_kev=1 OR risk_tier IN ('IMMINENT','HIGH')
               OR cvss_v3_severity IN ('CRITICAL','HIGH')
        """).fetchall()]

        fetched = updated = 0
        for i in range(0, len(cve_ids), self.BATCH_SIZE):
            batch = cve_ids[i:i + self.BATCH_SIZE]
            scores = self._fetch_epss_batch(batch)
            for cve_id, score, percentile in scores:
                if self.db.update_epss(cve_id, score, percentile):
                    updated += 1
                fetched += 1
            time.sleep(0.2)

        self.db.commit()
        log.info(f"✅ EPSS 우선 갱신: {fetched}건 / {updated}건")
        return {"source": "EPSS-PRIORITY", "fetched": fetched, "updated": updated}

    def _fetch_epss_batch(self, cve_ids: List[str]) -> List[tuple]:
        """EPSS API 배치 조회 → [(cve_id, score, percentile), ...]"""
        results = []
        try:
            params = {"cve": ",".join(cve_ids)}
            resp = self.session.get(EPSS_API_URL, params=params, timeout=30)
            if resp.status_code == 200:
                data = resp.json()
                for item in data.get("data", []):
                    results.append((
                        item.get("cve", ""),
                        float(item.get("epss", 0.0)),
                        float(item.get("percentile", 0.0)),
                    ))
        except Exception as e:
            log.warning(f"EPSS 배치 오류: {e}")
        return results


# ══════════════════════════════════════════════════════════════
# GitHub Advisory Database 수집기
# ══════════════════════════════════════════════════════════════
class GHSACollector:
    """
    GitHub Advisory Database 수집기
    기획서 2.3: 언어 생태계 특화 취약점 (npm, PyPI, Maven, Go, Rust)
    """

    ECOSYSTEMS = ["npm", "pip", "maven", "go", "rubygems", "rust", "nuget", "composer"]

    def __init__(self, db: CVEDatabase, github_token: str = None):
        self.db = db
        self.session = requests.Session()
        self.session.headers["Accept"] = "application/vnd.github+json"
        self.session.headers["X-GitHub-Api-Version"] = "2022-11-28"
        if github_token:
            self.session.headers["Authorization"] = f"Bearer {github_token}"

    def sync(self) -> Dict:
        """GHSA 전체 수집 (type=reviewed + type=malware)"""
        log.info("🔄 GitHub Advisory Database 동기화")
        sync_id  = self.db.begin_sync("GHSA", "FULL")
        fetched  = updated = 0

        for adv_type in ["reviewed", "malware"]:
            cnt = self._collect_type(adv_type)
            fetched += cnt
            updated += cnt
            log.info(f"  GHSA [{adv_type}]: {cnt}건 수집")
            time.sleep(1.0)

        self.db.commit()
        now_str = datetime.now(timezone.utc).isoformat()
        self.db.finish_sync(sync_id, fetched, updated, last_mod=now_str)
        log.info(f"✅ GHSA 동기화 완료: {fetched}건")
        return {"source": "GHSA", "fetched": fetched, "updated": updated}

    def _collect_type(self, adv_type: str) -> int:
        """페이지네이션으로 전체 Advisory 수집"""
        page    = 1
        total   = 0
        while True:
            params = {
                "type":     adv_type,
                "per_page": 100,
                "page":     page,
            }
            try:
                resp = self.session.get(GHSA_API_URL, params=params, timeout=30)
                if resp.status_code == 200:
                    items = resp.json()
                    if not items:
                        break
                    for item in items:
                        self._save_advisory(item)
                    total += len(items)
                    page  += 1
                    time.sleep(0.5)
                elif resp.status_code == 403:
                    log.warning("GitHub Rate limit → 60초 대기")
                    time.sleep(60)
                else:
                    break
            except Exception as e:
                log.warning(f"GHSA 오류: {e}")
                break
        return total

    def _save_advisory(self, item: Dict):
        """Advisory 파싱 및 DB 저장"""
        ghsa_id  = item.get("ghsa_id", "")
        cve_id   = item.get("cve_id") or ""
        severity = item.get("severity", "UNKNOWN").upper()

        for vuln in item.get("vulnerabilities", []):
            pkg  = vuln.get("package", {})
            eco  = pkg.get("ecosystem", "")
            name = pkg.get("name", "")
            row  = {
                "ghsa_id":         ghsa_id,
                "cve_id":          cve_id or None,
                "summary":         (item.get("summary") or "")[:300],
                "severity":        severity,
                "ecosystem":       eco,
                "package_name":    name,
                "vulnerable_range":vuln.get("vulnerable_version_range", ""),
                "patched_version": vuln.get("first_patched_version", ""),
                "published":       item.get("published_at", ""),
                "updated":         item.get("updated_at", ""),
            }
            try:
                self.db._conn.execute("""
                    INSERT INTO ghsa (
                        ghsa_id, cve_id, summary, severity, ecosystem,
                        package_name, vulnerable_range, patched_version,
                        published, updated
                    ) VALUES (
                        :ghsa_id, :cve_id, :summary, :severity, :ecosystem,
                        :package_name, :vulnerable_range, :patched_version,
                        :published, :updated
                    )
                    ON CONFLICT(ghsa_id) DO UPDATE SET
                        severity         = excluded.severity,
                        vulnerable_range = excluded.vulnerable_range,
                        patched_version  = excluded.patched_version,
                        updated          = excluded.updated
                """, row)
            except Exception:
                pass


# ══════════════════════════════════════════════════════════════
# OSV (Open Source Vulnerabilities) 수집기
# ══════════════════════════════════════════════════════════════
class OSVCollector:
    """
    구글 OSV 데이터베이스 수집기
    기획서 2.3: Git 커밋 레벨 취약점 추적, 버전 정밀도 확보
    """

    ECOSYSTEMS = [
        "PyPI", "npm", "Maven", "Go", "RubyGems",
        "NuGet", "Cargo", "Packagist", "crates.io",
        "Hex", "Pub", "CocoaPods",
    ]

    def __init__(self, db: CVEDatabase):
        self.db = db
        self.session = requests.Session()

    def sync_ecosystem(self, ecosystem: str, package: str = None) -> Dict:
        """특정 생태계/패키지 OSV 동기화"""
        log.info(f"🔄 OSV [{ecosystem}] 동기화")
        payload = {"ecosystem": ecosystem}
        if package:
            payload["package"] = {"name": package, "ecosystem": ecosystem}

        fetched = updated = 0
        try:
            resp = self.session.post(
                f"{OSV_API_URL}/query",
                json=payload,
                timeout=30,
            )
            if resp.status_code == 200:
                items = resp.json().get("vulns", [])
                for item in items:
                    if self._save_osv(item, ecosystem):
                        updated += 1
                    fetched += 1
                self.db.commit()
        except Exception as e:
            log.warning(f"OSV [{ecosystem}] 오류: {e}")

        return {"ecosystem": ecosystem, "fetched": fetched, "updated": updated}

    def query_package(self, package_name: str, version: str, ecosystem: str) -> List[Dict]:
        """특정 패키지 버전의 OSV 취약점 조회 (SCA 연동용)"""
        try:
            payload = {
                "version": version,
                "package": {
                    "name":      package_name,
                    "ecosystem": ecosystem,
                }
            }
            resp = self.session.post(
                f"{OSV_API_URL}/query",
                json=payload,
                timeout=15,
            )
            if resp.status_code == 200:
                return resp.json().get("vulns", [])
        except Exception as e:
            log.warning(f"OSV 패키지 조회 오류: {e}")
        return []

    def _save_osv(self, item: Dict, ecosystem: str) -> bool:
        """OSV 항목 파싱 및 DB 저장"""
        osv_id = item.get("id", "")
        if not osv_id:
            return False

        # CVE ID 추출
        cve_id = None
        for alias in item.get("aliases", []):
            if alias.startswith("CVE-"):
                cve_id = alias
                break

        # 영향받는 버전 범위
        introduced = fixed = pkg_name = ""
        for aff in item.get("affected", []):
            pkg = aff.get("package", {})
            pkg_name = pkg.get("name", "")
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "introduced" in ev:
                        introduced = ev["introduced"]
                    if "fixed" in ev:
                        fixed = ev["fixed"]
            break

        row = {
            "osv_id":       osv_id,
            "cve_id":       cve_id,
            "ecosystem":    ecosystem,
            "package_name": pkg_name,
            "introduced":   introduced,
            "fixed":        fixed,
            "severity":     self._extract_severity(item),
            "published":    item.get("published", ""),
            "modified":     item.get("modified", ""),
        }
        try:
            self.db._conn.execute("""
                INSERT INTO osv (
                    osv_id, cve_id, ecosystem, package_name,
                    introduced, fixed, severity, published, modified
                ) VALUES (
                    :osv_id, :cve_id, :ecosystem, :package_name,
                    :introduced, :fixed, :severity, :published, :modified
                )
                ON CONFLICT(osv_id) DO UPDATE SET
                    fixed    = excluded.fixed,
                    modified = excluded.modified
            """, row)
            return True
        except Exception:
            return False

    def _extract_severity(self, item: Dict) -> str:
        for sev in item.get("severity", []):
            score = sev.get("score", "")
            if "CRITICAL" in score.upper():
                return "CRITICAL"
            elif "HIGH" in score.upper():
                return "HIGH"
        return "UNKNOWN"
