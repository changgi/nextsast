"""
agent_ext/agent13_container_guard.py — NextSAST v7.1 Agent-13: Container Security Guard

기사 출처 컨테이너 도구 통합:
  - Trivy     : 컨테이너/파일시스템 취약점 스캐너 (nowidol.com)
  - Grype     : Anchore 컨테이너 취약점 스캐너 (v7.1 기존)
  - Clair     : CoreOS 컨테이너 취약점 분석 API (nowidol.com)
  - Snyk      : 오픈소스 의존성 보안 분석 (nowidol.com)
  - Syft      : SBOM 생성기 (v7.1 기존)
  - OWASP Dependency-Check: 의존성 CVE (nowidol.com + bestmagazine)
"""
from __future__ import annotations
import json
import logging
import os
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

_SEV_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH":     "HIGH",
    "MEDIUM":   "MEDIUM",
    "LOW":      "LOW",
    "UNKNOWN":  "INFO",
    "NEGLIGIBLE": "INFO",
}


class ContainerSecurityGuard:
    """
    Agent-13: 컨테이너·공급망 보안 통합 가드

    스캔 대상:
      - Docker 이미지 (trivy, grype, clair)
      - 파일시스템 (trivy, grype)
      - 의존성 (snyk, dependency-check)
      - SBOM 생성 (syft)
    """

    def __init__(self, timeout: int = 300):
        self.timeout = timeout

    # ══ Trivy ══════════════════════════════════════════════════════════════════
    def trivy_scan_image(self, image: str) -> List[Dict]:
        """Trivy 컨테이너 이미지 스캔 (nowidol.com)"""
        return self._trivy_run(["image", "--quiet", "--format", "json", image])

    def trivy_scan_fs(self, path: str) -> List[Dict]:
        """Trivy 파일시스템 스캔"""
        return self._trivy_run(["fs", "--quiet", "--format", "json", path])

    def trivy_scan_sbom(self, path: str) -> List[Dict]:
        """Trivy SBOM + 취약점 스캔 (CycloneDX)"""
        sbom_file = tempfile.mktemp(suffix=".json")
        try:
            self._trivy_run_raw(
                ["sbom", "--quiet", "--format", "cyclonedx",
                 "--output", sbom_file, path]
            )
            if os.path.exists(sbom_file):
                return self._trivy_run(
                    ["sbom", "--quiet", "--format", "json", sbom_file]
                )
        finally:
            try:
                os.unlink(sbom_file)
            except OSError:
                pass
        return []

    def _trivy_run(self, args: List[str]) -> List[Dict]:
        trivy_bin = shutil.which("trivy")
        if not trivy_bin:
            logger.info("Trivy: 미설치 — apt install trivy")
            return []
        out_file = tempfile.mktemp(suffix=".json")
        cmd = [trivy_bin] + args + ["--output", out_file]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.timeout)
            if os.path.exists(out_file):
                with open(out_file, encoding="utf-8") as f:
                    data = json.load(f)
                return self._parse_trivy(data)
        except subprocess.TimeoutExpired:
            logger.warning("Trivy: 타임아웃")
        except Exception as e:
            logger.warning("Trivy 오류: %s", e)
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass
        return []

    def _trivy_run_raw(self, args: List[str]) -> None:
        trivy_bin = shutil.which("trivy")
        if trivy_bin:
            subprocess.run([trivy_bin] + args, capture_output=True,
                           timeout=self.timeout)

    def _parse_trivy(self, data: Dict) -> List[Dict]:
        findings = []
        for result in data.get("Results", []):
            target = result.get("Target", "")
            for vuln in result.get("Vulnerabilities", []):
                sev_raw  = vuln.get("Severity", "UNKNOWN")
                severity = _SEV_MAP.get(sev_raw.upper(), "INFO")
                cve_id   = vuln.get("VulnerabilityID", "")
                findings.append({
                    "tool":        "trivy",
                    "rule_id":     f"TRIVY-{cve_id}",
                    "severity":    severity,
                    "filepath":    target,
                    "line":        0,
                    "message":     vuln.get("Title", vuln.get("Description", "")[:120]),
                    "package":     vuln.get("PkgName", ""),
                    "installed_version": vuln.get("InstalledVersion", ""),
                    "fixed_version":     vuln.get("FixedVersion", ""),
                    "cve_ids":     [cve_id] if cve_id else [],
                    "cvss_v3":     vuln.get("CVSS", {}).get("nvd", {}).get("V3Score", 0),
                    "owasp_2025":  "A06:2025",
                    "isms_p_control": "2.2.3",
                    "references":  vuln.get("References", [])[:3],
                    "source_tool": "trivy",
                })
        return findings

    # ══ Snyk ══════════════════════════════════════════════════════════════════
    def snyk_scan(self, path: str, all_projects: bool = False) -> List[Dict]:
        """Snyk 오픈소스 의존성 취약점 스캔 (nowidol.com)"""
        snyk_bin = shutil.which("snyk")
        if not snyk_bin:
            logger.info("Snyk: 미설치 — npm install -g snyk")
            return []

        cmd = [snyk_bin, "test", "--json", path]
        if all_projects:
            cmd.append("--all-projects")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=self.timeout)
            raw = r.stdout.strip()
            if raw:
                data = json.loads(raw)
                return self._parse_snyk(data)
        except subprocess.TimeoutExpired:
            logger.warning("Snyk: 타임아웃")
        except Exception as e:
            logger.warning("Snyk 오류: %s", e)
        return []

    def _parse_snyk(self, data: Dict) -> List[Dict]:
        findings = []
        for vuln in data.get("vulnerabilities", []):
            sev_raw  = vuln.get("severity", "low")
            severity = sev_raw.upper()
            cve_ids  = vuln.get("identifiers", {}).get("CVE", [])
            findings.append({
                "tool":        "snyk",
                "rule_id":     f"SNYK-{vuln.get('id','UNKNOWN')}",
                "severity":    severity,
                "filepath":    vuln.get("packageName", ""),
                "line":        0,
                "message":     vuln.get("title", ""),
                "package":     vuln.get("packageName", ""),
                "version":     vuln.get("version", ""),
                "fixed_in":    vuln.get("fixedIn", []),
                "cve_ids":     cve_ids,
                "cvss_score":  vuln.get("cvssScore", 0),
                "owasp_2025":  "A06:2025",
                "isms_p_control": "2.2.3",
                "exploit_maturity": vuln.get("exploitMaturity", ""),
                "source_tool": "snyk",
            })
        return findings

    # ══ OWASP Dependency-Check ═════════════════════════════════════════════════
    def dependency_check_scan(self, path: str) -> List[Dict]:
        """
        OWASP Dependency-Check (nowidol.com + bestmagazine)
        Java/.NET/Python 의존성 CVE 분석
        """
        dc_bin = shutil.which("dependency-check.sh") or \
                 shutil.which("dependency-check")
        if not dc_bin:
            logger.info("Dependency-Check: 미설치")
            return []

        out_dir = tempfile.mkdtemp(prefix="depcheck_")
        cmd = [
            dc_bin,
            "--project", "nextsast-scan",
            "--scan", path,
            "--out", out_dir,
            "--format", "JSON",
            "--prettyPrint",
            "--nvdApiDelay", "2000",
        ]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.timeout)
            json_file = os.path.join(out_dir, "dependency-check-report.json")
            if os.path.exists(json_file):
                with open(json_file, encoding="utf-8") as f:
                    data = json.load(f)
                return self._parse_depcheck(data)
        except subprocess.TimeoutExpired:
            logger.warning("Dependency-Check: 타임아웃")
        except Exception as e:
            logger.warning("Dependency-Check 오류: %s", e)
        return []

    def _parse_depcheck(self, data: Dict) -> List[Dict]:
        findings = []
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulnerabilities", []):
                sev_raw  = vuln.get("severity", "LOW")
                severity = sev_raw.upper() if sev_raw.upper() in \
                           ("CRITICAL","HIGH","MEDIUM","LOW") else "LOW"
                cve_id   = vuln.get("name", "")
                findings.append({
                    "tool":        "dependency-check",
                    "rule_id":     f"DEPCHECK-{cve_id}",
                    "severity":    severity,
                    "filepath":    dep.get("fileName", ""),
                    "line":        0,
                    "message":     vuln.get("description", "")[:200],
                    "package":     dep.get("fileName", ""),
                    "cve_ids":     [cve_id] if cve_id.startswith("CVE-") else [],
                    "cvss_v3":     vuln.get("cvssv3", {}).get("baseScore", 0),
                    "owasp_2025":  "A06:2025",
                    "isms_p_control": "2.2.3",
                    "source_tool": "dependency-check",
                })
        return findings

    # ══ Clair API ══════════════════════════════════════════════════════════════
    def clair_scan(self, image_ref: str,
                   clair_url: str = "http://localhost:6060") -> List[Dict]:
        """
        Clair REST API를 통한 컨테이너 취약점 분석 (nowidol.com)
        Clair v4 API 지원
        """
        try:
            import requests
            r = requests.get(f"{clair_url}/api/v1/namespaces", timeout=5)
            r.raise_for_status()
        except Exception:
            logger.info("Clair: 서버 미가동 (%s)", clair_url)
            return []

        try:
            import requests
            # Clair v4: IndexReport 생성
            resp = requests.post(
                f"{clair_url}/indexer/api/v1/index_report",
                json={"hash": image_ref},
                timeout=30
            )
            if resp.status_code == 200:
                # VulnerabilityReport 조회
                vr = requests.get(
                    f"{clair_url}/matcher/api/v1/vulnerability_report/{image_ref}",
                    timeout=30
                ).json()
                return self._parse_clair_v4(vr, image_ref)
        except Exception as e:
            logger.warning("Clair API 오류: %s", e)
        return []

    def _parse_clair_v4(self, data: Dict, image: str) -> List[Dict]:
        findings = []
        for vuln_id, vuln in data.get("vulnerabilities", {}).items():
            sev_raw  = vuln.get("normalized_severity", "Low")
            severity = {"Critical": "CRITICAL", "High": "HIGH",
                        "Medium": "MEDIUM", "Low": "LOW"}.get(sev_raw, "LOW")
            findings.append({
                "tool":        "clair",
                "rule_id":     f"CLAIR-{vuln_id}",
                "severity":    severity,
                "filepath":    image,
                "line":        0,
                "message":     vuln.get("description", "")[:200],
                "package":     vuln.get("package", {}).get("name", ""),
                "cve_ids":     [vuln_id] if vuln_id.startswith("CVE-") else [],
                "owasp_2025":  "A06:2025",
                "isms_p_control": "2.2.3",
                "source_tool": "clair",
            })
        return findings

    # ══ 전체 컨테이너 스캔 ═════════════════════════════════════════════════════
    def run_all(self, image: Optional[str] = None,
                path: Optional[str] = None) -> Dict:
        findings_all = []
        tool_results: Dict[str, List[Dict]] = {}

        if image:
            t_r = self.trivy_scan_image(image)
            tool_results["trivy"] = t_r
            findings_all.extend(t_r)
            logger.info("Trivy (image): %d개", len(t_r))

            c_r = self.clair_scan(image)
            tool_results["clair"] = c_r
            findings_all.extend(c_r)

        if path:
            t_fs = self.trivy_scan_fs(path)
            tool_results["trivy_fs"] = t_fs
            findings_all.extend(t_fs)

            s_r = self.snyk_scan(path)
            tool_results["snyk"] = s_r
            findings_all.extend(s_r)

            dc_r = self.dependency_check_scan(path)
            tool_results["dependency-check"] = dc_r
            findings_all.extend(dc_r)

        by_sev: Dict[str, int] = {}
        for f in findings_all:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1

        return {
            "image":    image,
            "path":     path,
            "findings": findings_all,
            "by_tool":  tool_results,
            "summary":  {"total": len(findings_all), "by_severity": by_sev},
            "agent":    "Agent-13-Container-Guard",
        }
