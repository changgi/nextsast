"""
agent9_cve.py — Agent-9: CVE Intelligence Agent
NextSAST v7.1 에이전트:
  - 로컬 CVE DB 기반 소스코드/의존성 CVE 매칭
  - 3차원 리스크(CVSS+EPSS+KEV) 기반 IMMINENT 자동 차단
  - SBOM 생성 (requirements.txt / package.json 파싱)
  - VEX 상태 자동 제안
  - 기획서 섹션 2~5 전체 통합
"""
from __future__ import annotations
import re, json, time
from pathlib import Path
from typing import List, Dict

try:
    from cve_pipeline.cve_db  import CVEDatabase
    from cve_pipeline.pipeline import CVEPipeline
    from cve_pipeline.risk_engine import RiskEngine, TIER_LABEL
    CVE_AVAILABLE = True
except ImportError:
    CVE_AVAILABLE = False


# 패키지 파일 파서 정규식
PKG_PARSERS = {
    "requirements.txt": re.compile(
        r"^([A-Za-z0-9_\-\.]+)(?:[>=<!~^]+)([\d\.]+)", re.M
    ),
    "package.json": None,   # JSON 파싱
    "pom.xml": re.compile(
        r"<artifactId>(.*?)</artifactId>.*?<version>(.*?)</version>", re.S
    ),
    "go.mod": re.compile(r"^\s+([^\s]+)\s+(v[\d\.]+)", re.M),
    "Cargo.toml": re.compile(r'^([A-Za-z0-9_\-]+)\s*=\s*"([\d\.]+)"', re.M),
    "Gemfile.lock": re.compile(r"^\s{4}([A-Za-z0-9_\-]+)\s+\(([\d\.]+)\)", re.M),
}

ECOSYSTEM_MAP = {
    "requirements.txt": "PyPI",
    "package.json":     "npm",
    "pom.xml":          "Maven",
    "go.mod":           "Go",
    "Cargo.toml":       "crates.io",
    "Gemfile.lock":     "RubyGems",
}


def run(findings: List[Dict], scan_path: str,
        content_map: Dict[str, str], options: Dict) -> Dict:
    """Agent-9 메인 실행"""
    start = time.time()
    agent_findings  = []
    sbom_components = []
    vex_suggestions = []
    cve_matches     = []

    if not CVE_AVAILABLE:
        return _unavailable(start)

    # CVE DB 연결
    try:
        db = CVEDatabase()
        risk = RiskEngine(db)
        pipeline = CVEPipeline(db_path=str(db.db_path))
    except Exception as e:
        return _error(str(e), start)

    # DB에 CVE 데이터가 있는지 확인
    stats = db.get_stats()
    db_populated = stats.get("total_cve", 0) > 0

    # 1. 패키지 파일 파싱 → SBOM 생성
    packages = _extract_packages(content_map)
    sbom_components = [
        {
            "type":      "library",
            "name":      p["name"],
            "version":   p["version"],
            "ecosystem": p["ecosystem"],
            "purl":      f"pkg:{p['ecosystem'].lower()}/{p['name']}@{p['version']}",
        }
        for p in packages
    ]

    # 2. CVE 매칭 (DB 있을 때)
    if db_populated and packages:
        for pkg in packages[:100]:   # 상위 100개 패키지 처리
            try:
                matches = pipeline.check_package(
                    pkg["name"], pkg["version"], pkg["ecosystem"]
                )
                for m in matches[:5]:   # 패키지당 최대 5개 CVE
                    cve_matches.append({**m, "package": pkg})

                    # IMMINENT / HIGH → Finding 생성
                    tier = m.get("risk_tier", "DEFER")
                    if tier in ("IMMINENT", "HIGH"):
                        severity = "CRITICAL" if tier == "IMMINENT" else "HIGH"
                        finding = _make_finding(m, pkg, severity)
                        agent_findings.append(finding)

                        # not_affected 자동 제안 (EPSS 낮은 경우)
                        if m.get("epss_score", 0) < 0.01:
                            vex_suggestions.append({
                                "cve_id":      m.get("cve_id"),
                                "suggestion":  "not_affected",
                                "justification":"vulnerable_code_not_in_execute_path",
                                "reason":      f"EPSS={m.get('epss_score',0):.4f} — 실제 악용 가능성 매우 낮음",
                            })

            except Exception:
                pass

    # 3. 소스코드에서 직접 CVE 패턴 탐지 (하드코딩 버전, 취약 함수)
    src_findings = _scan_source_patterns(content_map, db if db_populated else None)
    agent_findings.extend(src_findings)

    # 4. IMMINENT CVE 현황 보고 (Top 10)
    top_threats = []
    if db_populated:
        try:
            top_threats = risk.get_top_threats(limit=10)
        except Exception:
            pass

    elapsed = round(time.time() - start, 3)
    status  = "BLOCKED" if any(
        f.get("severity") == "CRITICAL" for f in agent_findings
    ) else ("WARN" if agent_findings else "OK")

    return {
        "agent_id":    "9",
        "agent_name":  "CVE Intelligence Agent",
        "status":      status,
        "finding_count": len(agent_findings),
        "elapsed":     elapsed,
        "exit_hint":   2 if status == "BLOCKED" else (1 if status == "WARN" else 0),
        "findings":    agent_findings,
        "metadata": {
            "db_stats":       stats,
            "sbom_components":sbom_components,
            "cve_matches":    cve_matches[:50],
            "vex_suggestions":vex_suggestions,
            "top_threats":    top_threats,
            "packages_scanned": len(packages),
            "db_populated":   db_populated,
        },
    }


def _extract_packages(content_map: Dict[str, str]) -> List[Dict]:
    """패키지 파일에서 의존성 추출"""
    packages = []
    for filepath, content in content_map.items():
        fname = Path(filepath).name
        eco   = ECOSYSTEM_MAP.get(fname)
        if not eco or not content:
            continue

        if fname == "package.json":
            try:
                data = json.loads(content)
                for section in ["dependencies", "devDependencies"]:
                    for name, ver in (data.get(section) or {}).items():
                        clean_ver = ver.lstrip("^~>=<")
                        packages.append({
                            "name": name, "version": clean_ver,
                            "ecosystem": eco, "file": filepath
                        })
            except Exception:
                pass
        else:
            parser = PKG_PARSERS.get(fname)
            if parser:
                for m in parser.finditer(content):
                    packages.append({
                        "name":      m.group(1).strip(),
                        "version":   m.group(2).strip(),
                        "ecosystem": eco,
                        "file":      filepath,
                    })
    return packages


def _scan_source_patterns(content_map: Dict, db) -> List[Dict]:
    """소스코드에서 알려진 취약 버전 패턴 탐지"""
    findings = []
    # 알려진 취약 라이브러리 직접 임포트 패턴
    VULN_PATTERNS = [
        (re.compile(r"log4j.*?(\d+\.\d+\.\d+)"), "CVE-2021-44228", "Log4Shell"),
        (re.compile(r"spring-core.*?(\d+\.\d+\.\d+)"), "CVE-2022-22965", "Spring4Shell"),
        (re.compile(r"struts2.*?(\d+\.\d+\.\d+)"), "CVE-2017-5638",  "Apache Struts RCE"),
        (re.compile(r"requests[>=]=?(\d+\.\d+\.\d+)"), None, "Python requests"),
        (re.compile(r"openssl.*?(\d+\.\d+\.\d+)"), "CVE-2022-0778", "OpenSSL infinite loop"),
    ]

    for filepath, content in content_map.items():
        if not content:
            continue
        for pattern, cve_id, name in VULN_PATTERNS:
            for m in pattern.finditer(content):
                cve_detail = db.get_cve(cve_id) if db and cve_id else {}
                findings.append({
                    "rule_id":     f"CVE-PATTERN-{(cve_id or name).replace('-','_')}",
                    "rule_name":   f"알려진 취약 라이브러리 패턴: {name}",
                    "severity":    "CRITICAL" if cve_id else "HIGH",
                    "filepath":    filepath,
                    "line":        content[:m.start()].count("\n") + 1,
                    "line_content":m.group(0)[:100],
                    "kisa_code":   "KISA-3-01",
                    "owasp_2025":  "A06:2021-Vulnerable Components",
                    "cwe_ids":     ["CWE-1035"],
                    "cvss_base":   cve_detail.get("cvss_v3_score", 9.8) if cve_detail else 9.8,
                    "engine_tier": "L3-Agent9",
                    "agent":       "Agent-9",
                    "fix_guide":   f"패키지를 최신 패치 버전으로 업그레이드하십시오. CVE: {cve_id}",
                    "metadata": {
                        "cve_id":    cve_id,
                        "risk_tier": cve_detail.get("risk_tier", "IMMINENT") if cve_detail else "IMMINENT",
                    }
                })
    return findings


def _make_finding(match: Dict, pkg: Dict, severity: str) -> Dict:
    cve_id = match.get("cve_id", "")
    tier   = match.get("risk_tier", "MONITOR")
    return {
        "rule_id":     f"SCA-CVE-{cve_id}",
        "rule_name":   f"[SCA] {pkg['name']}@{pkg['version']} — {cve_id}",
        "severity":    severity,
        "filepath":    pkg.get("file", ""),
        "line":        0,
        "line_content":f"{pkg['name']}=={pkg['version']}",
        "kisa_code":   "KISA-3-01",
        "owasp_2025":  "A06:2021-Vulnerable Components",
        "cwe_ids":     ["CWE-1035"],
        "cvss_base":   match.get("cvss_v3_score", 0),
        "engine_tier": "L3-Agent9",
        "agent":       "Agent-9",
        "fix_guide":   (
            f"패치 버전: {match.get('patched_version','최신버전으로 업그레이드')}. "
            f"SLA: {TIER_LABEL.get(tier, tier)}"
        ),
        "metadata": {
            "cve_id":      cve_id,
            "epss_score":  match.get("epss_score", 0),
            "is_kev":      match.get("is_kev", False),
            "risk_tier":   tier,
            "match_source":match.get("match_source", "GHSA"),
            "ghsa_id":     match.get("ghsa_id", ""),
        },
    }


def _unavailable(start: float) -> Dict:
    return {
        "agent_id": "9", "agent_name": "CVE Intelligence Agent",
        "status": "OK", "finding_count": 0,
        "elapsed": round(time.time()-start, 3), "exit_hint": 0,
        "findings": [],
        "metadata": {"error": "CVE DB 미초기화 — cve-sync 명령으로 동기화 필요"},
    }


def _error(msg: str, start: float) -> Dict:
    return {
        "agent_id": "9", "agent_name": "CVE Intelligence Agent",
        "status": "WARN", "finding_count": 0,
        "elapsed": round(time.time()-start, 3), "exit_hint": 0,
        "findings": [],
        "metadata": {"error": msg},
    }
