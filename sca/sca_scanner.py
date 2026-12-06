"""
sca/sca_scanner.py — NextSAST v7.1 SCA (Software Composition Analysis) 스캐너
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
외부 툴 래퍼 (우선순위):
  1. Syft  — SBOM 생성 (CycloneDX / SPDX / Syft JSON)
  2. Grype — SBOM 기반 CVE 스캔
  3. Trivy — 파일시스템/이미지 통합 스캔
  4. Pure Python fallback — requirements.txt/package.json/pom.xml 직접 파싱

기획서 섹션 5 연동:
  - SCA 결과를 CVEDatabase 에 자동 저장
  - 3차원 RiskEngine 으로 우선순위 산정
  - CycloneDX SBOM 자동 생성
"""
from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

logger = logging.getLogger("nextsast.sca")


# ── 데이터 클래스 ────────────────────────────────────────────────────────────

@dataclass
class ScaComponent:
    """단일 소프트웨어 컴포넌트"""
    name:       str
    version:    str
    ecosystem:  str                    # pypi / npm / maven / cargo / go / nuget
    purl:       str = ""               # pkg:pypi/requests@2.31.0
    source_file: str = ""             # 어느 파일에서 발견됐는지
    cve_ids:    List[str] = field(default_factory=list)
    risk_score: float = 0.0


@dataclass
class ScaFinding:
    """SCA 취약점 발견 항목"""
    component:   ScaComponent
    cve_id:      str
    severity:    str                   # CRITICAL / HIGH / MEDIUM / LOW
    cvss:        float
    epss:        float
    fixed_version: str
    description: str
    risk_score:  float = 0.0
    is_kev:      bool  = False
    tool:        str   = "python"      # syft/grype/trivy/python


# ── 외부 툴 래퍼 ─────────────────────────────────────────────────────────────

class SyftWrapper:
    """Syft SBOM 생성기 래퍼"""

    def __init__(self):
        self.available = shutil.which("syft") is not None
        if self.available:
            logger.info("Syft 감지됨: %s", shutil.which("syft"))

    def generate_sbom(self, path: str, output_format: str = "cyclonedx-json") -> dict:
        """
        지정 경로의 SBOM 생성

        Args:
            path: 스캔할 디렉토리/파일 경로
            output_format: cyclonedx-json | spdx-json | syft-json

        Returns:
            SBOM dict (CycloneDX JSON 형식)
        """
        if not self.available:
            return {}

        cmd = ["syft", path, "-o", output_format]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            logger.warning("Syft 오류: %s", result.stderr[:200])
        except (subprocess.TimeoutExpired, json.JSONDecodeError) as e:
            logger.error("Syft 실행 실패: %s", e)
        return {}

    def parse_components(self, sbom: dict) -> List[ScaComponent]:
        """CycloneDX JSON SBOM에서 컴포넌트 목록 추출"""
        components = []
        for comp in sbom.get("components", []):
            purl = comp.get("purl", "")
            eco  = _purl_to_ecosystem(purl)
            components.append(ScaComponent(
                name      = comp.get("name", ""),
                version   = comp.get("version", ""),
                ecosystem = eco,
                purl      = purl,
            ))
        return components


class GrypeWrapper:
    """Grype CVE 스캐너 래퍼"""

    def __init__(self):
        self.available = shutil.which("grype") is not None
        if self.available:
            logger.info("Grype 감지됨: %s", shutil.which("grype"))

    def scan(self, path: str) -> List[ScaFinding]:
        """
        파일시스템 또는 SBOM 파일 CVE 스캔

        Args:
            path: 스캔 대상 (디렉토리 또는 sbom.json 파일)
        """
        if not self.available:
            return []

        cmd = ["grype", path, "-o", "json", "--quiet"]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=180
            )
            if result.returncode not in (0, 1):   # grype는 취약점 발견 시 1 반환
                logger.warning("Grype 비정상 종료: %d", result.returncode)
                return []
            return self._parse_grype_output(result.stdout)
        except subprocess.TimeoutExpired:
            logger.error("Grype 타임아웃 (180s)")
        return []

    def _parse_grype_output(self, raw: str) -> List[ScaFinding]:
        findings = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            art  = match.get("artifact", {})

            cve_id = vuln.get("id", "")
            if not cve_id.startswith("CVE-"):
                continue

            severity = vuln.get("severity", "UNKNOWN").upper()
            cvss     = _extract_cvss(vuln.get("cvss", []))
            fix_ver  = ""
            fix_vers = vuln.get("fix", {}).get("versions", [])
            if fix_vers:
                fix_ver = fix_vers[0]

            comp = ScaComponent(
                name      = art.get("name", ""),
                version   = art.get("version", ""),
                ecosystem = _purl_to_ecosystem(art.get("purl", "")),
                purl      = art.get("purl", ""),
            )

            findings.append(ScaFinding(
                component     = comp,
                cve_id        = cve_id,
                severity      = severity,
                cvss          = cvss,
                epss          = 0.0,
                fixed_version = fix_ver,
                description   = vuln.get("description", "")[:300],
                tool          = "grype",
            ))
        return findings


class TrivyWrapper:
    """Trivy 통합 스캐너 래퍼"""

    def __init__(self):
        self.available = shutil.which("trivy") is not None
        if self.available:
            logger.info("Trivy 감지됨: %s", shutil.which("trivy"))

    def scan_filesystem(self, path: str) -> List[ScaFinding]:
        """파일시스템 취약점 스캔"""
        if not self.available:
            return []

        cmd = ["trivy", "fs", "--format", "json", "--quiet", path]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=180
            )
            if result.returncode not in (0, 1):
                return []
            return self._parse_trivy_output(result.stdout)
        except subprocess.TimeoutExpired:
            logger.error("Trivy 타임아웃")
        return []

    def scan_image(self, image: str) -> List[ScaFinding]:
        """컨테이너 이미지 스캔"""
        if not self.available:
            return []

        cmd = ["trivy", "image", "--format", "json", "--quiet", image]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
            if result.returncode not in (0, 1):
                return []
            return self._parse_trivy_output(result.stdout)
        except subprocess.TimeoutExpired:
            logger.error("Trivy 이미지 스캔 타임아웃")
        return []

    def _parse_trivy_output(self, raw: str) -> List[ScaFinding]:
        findings = []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        results = data if isinstance(data, list) else data.get("Results", [])
        for res in results:
            for vuln in res.get("Vulnerabilities", []):
                cve_id = vuln.get("VulnerabilityID", "")
                if not cve_id.startswith("CVE-"):
                    continue

                severity = vuln.get("Severity", "UNKNOWN").upper()
                cvss     = vuln.get("CVSS", {})
                score    = 0.0
                for src in cvss.values():
                    v3 = src.get("V3Score", 0)
                    if v3 > score:
                        score = v3

                comp = ScaComponent(
                    name      = vuln.get("PkgName", ""),
                    version   = vuln.get("InstalledVersion", ""),
                    ecosystem = _target_to_ecosystem(res.get("Type", "")),
                    purl      = "",
                )

                findings.append(ScaFinding(
                    component     = comp,
                    cve_id        = cve_id,
                    severity      = severity,
                    cvss          = score,
                    epss          = 0.0,
                    fixed_version = vuln.get("FixedVersion", ""),
                    description   = vuln.get("Title", "")[:300],
                    tool          = "trivy",
                ))
        return findings


# ── Pure Python Fallback 파서 ─────────────────────────────────────────────────

class PythonScaParser:
    """
    외부 툴 없이 의존성 파일을 직접 파싱
    지원: requirements.txt / package.json / pom.xml / go.sum /
          Gemfile.lock / Cargo.lock / *.csproj / yarn.lock
    """

    PARSERS = {
        "requirements.txt": "_parse_requirements",
        "requirements-dev.txt": "_parse_requirements",
        "requirements-test.txt": "_parse_requirements",
        "package.json": "_parse_package_json",
        "pom.xml": "_parse_pom_xml",
        "go.sum": "_parse_go_sum",
        "Gemfile.lock": "_parse_gemfile_lock",
        "Cargo.lock": "_parse_cargo_lock",
        "yarn.lock": "_parse_yarn_lock",
    }

    def scan_directory(self, root: str) -> List[ScaComponent]:
        """디렉토리 재귀 탐색하여 모든 의존성 파일 파싱"""
        components: List[ScaComponent] = []
        root_path = Path(root)

        for filepath in root_path.rglob("*"):
            if not filepath.is_file():
                continue
            fname = filepath.name

            # *.csproj 처리
            if fname.endswith(".csproj"):
                comps = self._parse_csproj(str(filepath))
                for c in comps:
                    c.source_file = str(filepath.relative_to(root_path))
                components.extend(comps)
                continue

            method_name = self.PARSERS.get(fname)
            if method_name:
                method = getattr(self, method_name)
                try:
                    comps = method(str(filepath))
                    for c in comps:
                        c.source_file = str(filepath.relative_to(root_path))
                    components.extend(comps)
                    logger.debug("파싱: %s → %d개 컴포넌트", filepath, len(comps))
                except Exception as e:
                    logger.warning("파싱 오류 %s: %s", filepath, e)

        return components

    # ── 개별 파서 ────────────────────────────────────────────────────────────

    def _parse_requirements(self, path: str) -> List[ScaComponent]:
        """requirements.txt: name==1.2.3 형식"""
        components = []
        pattern = re.compile(
            r"^([A-Za-z0-9_\-\.]+)\s*(?:[>=<!~^]+)\s*([\d\.]+(?:\.post\d+)?(?:\.dev\d+)?)",
            re.MULTILINE,
        )
        with open(path, encoding="utf-8", errors="ignore") as f:
            content = f.read()

        for m in pattern.finditer(content):
            name, version = m.group(1).strip(), m.group(2).strip()
            if not version:
                continue
            components.append(ScaComponent(
                name      = name.lower(),
                version   = version,
                ecosystem = "pypi",
                purl      = f"pkg:pypi/{name.lower()}@{version}",
            ))
        return components

    def _parse_package_json(self, path: str) -> List[ScaComponent]:
        """package.json: dependencies + devDependencies"""
        components = []
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return []

        for section in ("dependencies", "devDependencies", "peerDependencies"):
            for name, version_spec in data.get(section, {}).items():
                # ^1.2.3, ~1.2.3, >=1.2.3 등 버전 범위 처리
                version = re.sub(r"[^\d\.]", "", version_spec.split(" ")[0])
                if not version:
                    version = version_spec.lstrip("^~>=")
                components.append(ScaComponent(
                    name      = name,
                    version   = version,
                    ecosystem = "npm",
                    purl      = f"pkg:npm/{name}@{version}",
                ))
        return components

    def _parse_pom_xml(self, path: str) -> List[ScaComponent]:
        """Maven pom.xml"""
        components = []
        try:
            tree = ET.parse(path)
            root = tree.getroot()
        except ET.ParseError:
            return []

        # 네임스페이스 유무 모두 처리
        for dep in root.iter():
            if dep.tag in ("{http://maven.apache.org/POM/4.0.0}dependency",
                           "dependency"):
                group_id    = dep.findtext("{http://maven.apache.org/POM/4.0.0}groupId")  \
                              or dep.findtext("groupId") or ""
                artifact_id = dep.findtext("{http://maven.apache.org/POM/4.0.0}artifactId") \
                              or dep.findtext("artifactId") or ""
                version     = dep.findtext("{http://maven.apache.org/POM/4.0.0}version") \
                              or dep.findtext("version") or ""

                if not (artifact_id and version):
                    continue
                if version.startswith("${"):          # Maven 프로퍼티 변수
                    version = "UNKNOWN"

                name = f"{group_id}:{artifact_id}" if group_id else artifact_id
                components.append(ScaComponent(
                    name      = name,
                    version   = version,
                    ecosystem = "maven",
                    purl      = f"pkg:maven/{group_id}/{artifact_id}@{version}",
                ))
        return components

    def _parse_go_sum(self, path: str) -> List[ScaComponent]:
        """go.sum: module version/go.mod hash"""
        components = []
        seen = set()
        pattern = re.compile(r"^([\w\.\-\/]+)\s+(v[\d\w\.\-\+]+)")
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = pattern.match(line.strip())
                if not m:
                    continue
                mod, ver = m.group(1), m.group(2)
                # /go.mod 항목 중복 제거
                ver_clean = ver.rstrip("/go.mod")
                key = f"{mod}@{ver_clean}"
                if key in seen:
                    continue
                seen.add(key)
                components.append(ScaComponent(
                    name      = mod,
                    version   = ver_clean,
                    ecosystem = "go",
                    purl      = f"pkg:golang/{mod}@{ver_clean}",
                ))
        return components

    def _parse_gemfile_lock(self, path: str) -> List[ScaComponent]:
        """Gemfile.lock: GEM 섹션 파싱"""
        components = []
        in_gems = False
        pattern = re.compile(r"^\s{4}([A-Za-z0-9_\-\.]+)\s+\(([\d\.]+)\)")
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                stripped = line.rstrip()
                if stripped == "GEM":
                    in_gems = False
                elif stripped == "  specs:":
                    in_gems = True
                elif in_gems:
                    if stripped and not stripped[0].isspace():
                        in_gems = False
                        continue
                    m = pattern.match(stripped)
                    if m:
                        name, version = m.group(1), m.group(2)
                        components.append(ScaComponent(
                            name      = name,
                            version   = version,
                            ecosystem = "gem",
                            purl      = f"pkg:gem/{name}@{version}",
                        ))
        return components

    def _parse_cargo_lock(self, path: str) -> List[ScaComponent]:
        """Cargo.lock (TOML 형식 수동 파싱)"""
        components = []
        try:
            with open(path, encoding="utf-8") as f:
                content = f.read()
        except OSError:
            return []

        # [[package]] 블록 파싱
        blocks = re.split(r"\[\[package\]\]", content)
        for block in blocks[1:]:
            name_m  = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
            ver_m   = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
            if name_m and ver_m:
                name, version = name_m.group(1), ver_m.group(1)
                components.append(ScaComponent(
                    name      = name,
                    version   = version,
                    ecosystem = "cargo",
                    purl      = f"pkg:cargo/{name}@{version}",
                ))
        return components

    def _parse_yarn_lock(self, path: str) -> List[ScaComponent]:
        """yarn.lock 파싱"""
        components = []
        seen = set()
        with open(path, encoding="utf-8", errors="ignore") as f:
            content = f.read()

        # 패키지 블록: "name@version(s):\n  version "x.y.z"
        blocks = re.split(r"\n(?=[^\s#])", content)
        ver_pattern = re.compile(r'^\s+version\s+"([^"]+)"', re.M)
        for block in blocks:
            # 패키지 이름 추출 (첫 줄)
            first_line = block.split("\n")[0].strip().rstrip(":")
            # "@scope/pkg@^1.x" or "pkg@^1.x"
            pkg_pattern = re.compile(
                r'^(?:"?)((?:@[^/]+/)?[^@\s"]+)@', re.M
            )
            nm = pkg_pattern.match(first_line)
            if not nm:
                continue
            name = nm.group(1).strip('"')
            vm   = ver_pattern.search(block)
            if not vm:
                continue
            version = vm.group(1)
            key = f"{name}@{version}"
            if key in seen:
                continue
            seen.add(key)
            components.append(ScaComponent(
                name      = name,
                version   = version,
                ecosystem = "npm",
                purl      = f"pkg:npm/{name}@{version}",
            ))
        return components

    def _parse_csproj(self, path: str) -> List[ScaComponent]:
        """*.csproj: PackageReference 파싱"""
        components = []
        try:
            tree = ET.parse(path)
            root = tree.getroot()
        except ET.ParseError:
            return []

        for elem in root.iter("PackageReference"):
            name    = elem.get("Include", "")
            version = elem.get("Version", "")
            if not (name and version):
                # 자식 노드로 있는 경우
                name    = name or elem.findtext("Include") or ""
                version = version or elem.findtext("Version") or ""
            if name and version:
                components.append(ScaComponent(
                    name      = name,
                    version   = version,
                    ecosystem = "nuget",
                    purl      = f"pkg:nuget/{name}@{version}",
                ))
        return components


# ── CVE 매핑 (로컬 DB 연동) ───────────────────────────────────────────────────

class ScaCveMapper:
    """
    SCA 컴포넌트 목록을 로컬 CVE DB와 교차 매핑
    실제 취약점 ScaFinding 생성
    """

    def __init__(self, db=None):
        self.db = db
        self._cve_db_available = db is not None

    def map_components(self, components: List[ScaComponent]) -> List[ScaFinding]:
        """컴포넌트 목록에 대해 CVE 매핑 실행"""
        if not self._cve_db_available:
            logger.warning("CVE DB 미연결 — CVE 매핑 건너뜀")
            return []

        findings = []
        for comp in components:
            matches = self._lookup_cve(comp)
            findings.extend(matches)

        findings.sort(key=lambda f: f.risk_score, reverse=True)
        logger.info("SCA CVE 매핑: %d개 컴포넌트 → %d개 취약점", len(components), len(findings))
        return findings

    def _lookup_cve(self, comp: ScaComponent) -> List[ScaFinding]:
        """단일 컴포넌트 CVE 조회"""
        results = []
        try:
            rows = self.db.search_by_package(comp.name, comp.version, comp.ecosystem)
        except AttributeError:
            # search_by_package 미구현 시 이름 기반 단순 검색
            rows = self._fallback_search(comp)

        for row in rows:
            cve_id    = row.get("cve_id", "")
            cvss      = float(row.get("cvss_score", 0) or 0)
            epss      = float(row.get("epss_score", 0) or 0)
            is_kev    = bool(row.get("is_kev", False))
            risk      = float(row.get("risk_score", 0) or 0)
            severity  = _cvss_to_severity(cvss)

            results.append(ScaFinding(
                component     = comp,
                cve_id        = cve_id,
                severity      = severity,
                cvss          = cvss,
                epss          = epss,
                fixed_version = row.get("fixed_version", ""),
                description   = (row.get("description") or "")[:300],
                risk_score    = risk,
                is_kev        = is_kev,
                tool          = "cve_db",
            ))
        return results

    def _fallback_search(self, comp: ScaComponent) -> List[dict]:
        """CVE DB search_by_package 미구현 시 fallback"""
        try:
            conn = self.db._conn
            cur  = conn.execute(
                """SELECT cve_id, cvss_score, epss_score, is_kev, risk_score, description
                   FROM cve
                   WHERE LOWER(description) LIKE ?
                   LIMIT 5""",
                (f"%{comp.name.lower()}%",),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
        except Exception as e:
            logger.debug("Fallback 검색 오류: %s", e)
            return []


# ── 통합 SCA 스캐너 ───────────────────────────────────────────────────────────

class SCAScanner:
    """
    NextSAST v7.1 통합 SCA 스캐너

    사용 예시:
        scanner = SCAScanner(db=cve_db)
        result  = scanner.scan("/path/to/project")
        print(result.summary())
    """

    def __init__(self, db=None, prefer_tool: str = "auto"):
        """
        Args:
            db:           CVEDatabase 인스턴스 (None이면 CVE 매핑 건너뜀)
            prefer_tool:  auto / syft / grype / trivy / python
        """
        self.db           = db
        self.prefer_tool  = prefer_tool
        self.syft         = SyftWrapper()
        self.grype        = GrypeWrapper()
        self.trivy        = TrivyWrapper()
        self.py_parser    = PythonScaParser()
        self.cve_mapper   = ScaCveMapper(db)

        # 가용 툴 감지
        self._available_tools = []
        if self.syft.available:  self._available_tools.append("syft")
        if self.grype.available: self._available_tools.append("grype")
        if self.trivy.available: self._available_tools.append("trivy")
        self._available_tools.append("python")

        logger.info("SCA 가용 툴: %s", self._available_tools)

    def scan(self, path: str) -> "ScaResult":
        """
        전체 SCA 스캔 실행

        1. prefer_tool에 따라 Grype/Trivy 우선 실행
        2. 없으면 Pure Python 파서로 컴포넌트 추출 후 CVE DB 매핑
        """
        findings:    List[ScaFinding]    = []
        components:  List[ScaComponent]  = []
        tools_used:  List[str]           = []

        tool = self._select_tool()
        logger.info("SCA 스캔 시작: %s (툴: %s)", path, tool)

        if tool == "grype":
            findings   = self.grype.scan(path)
            tools_used = ["grype"]
            components = [f.component for f in findings]

        elif tool == "trivy":
            findings   = self.trivy.scan_filesystem(path)
            tools_used = ["trivy"]
            components = [f.component for f in findings]

        elif tool == "syft+cvedb":
            sbom       = self.syft.generate_sbom(path)
            components = self.syft.parse_components(sbom)
            findings   = self.cve_mapper.map_components(components)
            tools_used = ["syft", "cve_db"]

        else:
            # Pure Python fallback
            components = self.py_parser.scan_directory(path)
            findings   = self.cve_mapper.map_components(components)
            tools_used = ["python", "cve_db"]

        # CVE DB EPSS 보강 (grype/trivy 결과에 EPSS 없을 경우)
        if self.db and tool in ("grype", "trivy"):
            findings = self._enrich_epss(findings)

        result = ScaResult(
            path       = path,
            components = components,
            findings   = findings,
            tools_used = tools_used,
        )
        logger.info(
            "SCA 완료: %d개 컴포넌트 / %d개 취약점 / CRITICAL=%d",
            len(components), len(findings), result.count_by_severity("CRITICAL"),
        )
        return result

    def scan_image(self, image: str) -> "ScaResult":
        """컨테이너 이미지 SCA 스캔 (Trivy 전용)"""
        if not self.trivy.available:
            logger.warning("Trivy 없음 — 이미지 스캔 불가")
            return ScaResult(image, [], [], ["none"])

        findings = self.trivy.scan_image(image)
        return ScaResult(
            path       = image,
            components = [f.component for f in findings],
            findings   = findings,
            tools_used = ["trivy"],
        )

    # ── 내부 헬퍼 ────────────────────────────────────────────────────────────

    def _select_tool(self) -> str:
        if self.prefer_tool != "auto":
            if self.prefer_tool in self._available_tools:
                return self.prefer_tool
            logger.warning("선호 툴 '%s' 없음 — auto 선택", self.prefer_tool)

        if self.grype.available:
            return "grype"
        if self.trivy.available:
            return "trivy"
        if self.syft.available and self.db:
            return "syft+cvedb"
        return "python"

    def _enrich_epss(self, findings: List[ScaFinding]) -> List[ScaFinding]:
        """EPSS 점수를 로컬 DB에서 보강"""
        if not self.db:
            return findings
        try:
            conn = self.db._conn
            for f in findings:
                if f.epss > 0:
                    continue
                row = conn.execute(
                    "SELECT epss_score, is_kev, risk_score FROM cve WHERE cve_id=?",
                    (f.cve_id,),
                ).fetchone()
                if row:
                    f.epss       = float(row[0] or 0)
                    f.is_kev     = bool(row[1])
                    f.risk_score = float(row[2] or 0)
        except Exception as e:
            logger.debug("EPSS 보강 오류: %s", e)
        return findings


# ── 스캔 결과 ─────────────────────────────────────────────────────────────────

class ScaResult:
    """SCA 스캔 결과 컨테이너"""

    SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

    def __init__(
        self,
        path:       str,
        components: List[ScaComponent],
        findings:   List[ScaFinding],
        tools_used: List[str],
    ):
        self.path       = path
        self.components = components
        self.findings   = sorted(
            findings, key=lambda f: (self.SEV_ORDER.get(f.severity, 0), f.cvss), reverse=True
        )
        self.tools_used = tools_used

    def count_by_severity(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def top_risks(self, n: int = 10) -> List[ScaFinding]:
        """RiskScore 상위 N개 반환"""
        return sorted(self.findings, key=lambda f: f.risk_score, reverse=True)[:n]

    def kev_findings(self) -> List[ScaFinding]:
        """CISA KEV 확정 취약점만 반환"""
        return [f for f in self.findings if f.is_kev]

    def summary(self) -> str:
        sev_counts = {s: self.count_by_severity(s)
                      for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        lines = [
            f"SCA 스캔 결과 — {self.path}",
            f"툴: {', '.join(self.tools_used)}",
            f"컴포넌트: {len(self.components)}개",
            f"취약점: {len(self.findings)}개 "
            f"(CRITICAL={sev_counts['CRITICAL']} HIGH={sev_counts['HIGH']} "
            f"MEDIUM={sev_counts['MEDIUM']} LOW={sev_counts['LOW']})",
            f"KEV 확정: {len(self.kev_findings())}개",
        ]
        if self.findings:
            top = self.top_risks(3)
            lines.append("상위 위험:")
            for f in top:
                lines.append(
                    f"  {f.cve_id}  {f.component.name}@{f.component.version}"
                    f"  CVSS={f.cvss}  Risk={f.risk_score:.2f}"
                    f"{'  🔴KEV' if f.is_kev else ''}"
                )
        return "\n".join(lines)

    def to_dict(self) -> dict:
        """JSON 직렬화 가능 dict 반환"""
        return {
            "path":       self.path,
            "tools":      self.tools_used,
            "component_count": len(self.components),
            "components": [
                {
                    "name":      c.name,
                    "version":   c.version,
                    "ecosystem": c.ecosystem,
                    "purl":      c.purl,
                    "source":    c.source_file,
                }
                for c in self.components
            ],
            "findings":   [
                {
                    "cve_id":        f.cve_id,
                    "package":       f.component.name,
                    "version":       f.component.version,
                    "ecosystem":     f.component.ecosystem,
                    "severity":      f.severity,
                    "cvss":          f.cvss,
                    "epss":          f.epss,
                    "risk_score":    f.risk_score,
                    "fixed_version": f.fixed_version,
                    "is_kev":        f.is_kev,
                    "tool":          f.tool,
                    "description":   f.description,
                }
                for f in self.findings
            ],
        }

    def exit_code(self) -> int:
        """NextSAST 종료코드 결정 (섹션 8 기준)"""
        if self.count_by_severity("CRITICAL") > 0:
            return 4   # 공급망 취약점
        if self.count_by_severity("HIGH") > 0:
            return 4
        return 0


# ── 유틸 함수 ─────────────────────────────────────────────────────────────────

def _purl_to_ecosystem(purl: str) -> str:
    """pkg:npm/... → npm"""
    if not purl:
        return "unknown"
    m = re.match(r"pkg:([^/]+)/", purl)
    return m.group(1) if m else "unknown"


def _target_to_ecosystem(target_type: str) -> str:
    """Trivy Type → ecosystem"""
    mapping = {
        "pip":           "pypi",
        "pipenv":        "pypi",
        "poetry":        "pypi",
        "npm":           "npm",
        "yarn":          "npm",
        "pnpm":          "npm",
        "bundler":       "gem",
        "cargo":         "cargo",
        "gomod":         "go",
        "composer":      "composer",
        "nuget":         "nuget",
        "maven":         "maven",
        "gradle":        "maven",
    }
    return mapping.get(target_type.lower(), target_type.lower())


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0: return "CRITICAL"
    if score >= 7.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    if score >  0.0: return "LOW"
    return "UNKNOWN"


def _extract_cvss(cvss_list: List[dict]) -> float:
    """Grype CVSS 배열에서 최고 점수 추출"""
    score = 0.0
    for entry in cvss_list:
        for key in ("metrics", "baseScore"):
            v = entry.get(key, {})
            if isinstance(v, dict):
                s = v.get("baseScore", 0)
            else:
                s = v
            try:
                s = float(s)
                if s > score:
                    score = s
            except (TypeError, ValueError):
                pass
    return score
