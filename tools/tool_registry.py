"""
tools/tool_registry.py — NextSAST v7.1 외부 도구 레지스트리

기사 출처 도구 전체 통합:
  nowidol.com   : OWASP Dependency-Check, Trivy, Clair, OpenVAS, Snyk
  bestmagazine  : Bandit, Semgrep, Safety, OWASP Dependency-Check
  guru99.com    : ZAP, Wireshark/tshark, w3af, Metasploit, Nikto, SQLMap, Nmap
  tuxcare.com   : Nikto, Lynis, ClamAV, OSSEC/Wazuh, Snort, Suricata
"""
from __future__ import annotations
import shutil
import subprocess
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class ToolInfo:
    name: str                        # 도구 이름
    category: str                    # sast | sca | dast | network | system | container
    binary: str                      # 실행 바이너리 이름
    description: str
    install_hint: str                # 설치 방법 힌트
    homepage: str
    source: str                      # 기사 출처
    available: bool = False          # 실행 환경에서 사용 가능 여부 (자동 감지)
    version: Optional[str] = None    # 감지된 버전
    python_module: Optional[str] = None  # pip 모듈명 (있을 경우)
    tags: List[str] = field(default_factory=list)


# ── 전체 도구 카탈로그 ─────────────────────────────────────────────────────────
_CATALOG: List[ToolInfo] = [

    # ══ SAST (Static Application Security Testing) ══════════════════════════
    ToolInfo(
        name="bandit",
        category="sast",
        binary="bandit",
        description="Python 전용 SAST — AST 기반 보안 이슈 탐지 (CWE, OWASP)",
        install_hint="pip install bandit",
        homepage="https://bandit.readthedocs.io",
        source="bestmagazine.tistory.com",
        python_module="bandit",
        tags=["python", "ast", "cwe"],
    ),
    ToolInfo(
        name="semgrep",
        category="sast",
        binary="semgrep",
        description="멀티언어 SAST — 패턴 기반 코드 분석 (300+ 룰셋)",
        install_hint="pip install semgrep",
        homepage="https://semgrep.dev",
        source="bestmagazine.tistory.com",
        python_module="semgrep",
        tags=["python", "javascript", "java", "go", "ruby", "multilangs"],
    ),
    ToolInfo(
        name="safety",
        category="sast",
        binary="safety",
        description="Python 의존성 CVE 취약점 검사 (PyPI 패키지 대상)",
        install_hint="pip install safety",
        homepage="https://pyup.io/safety",
        source="bestmagazine.tistory.com",
        python_module="safety",
        tags=["python", "sca", "cve"],
    ),

    # ══ SCA (Software Composition Analysis) ════════════════════════════════
    ToolInfo(
        name="trivy",
        category="sca",
        binary="trivy",
        description="컨테이너/파일시스템 취약점 스캐너 (Aqua Security)",
        install_hint="brew install aquasecurity/trivy/trivy  또는  apt install trivy",
        homepage="https://trivy.dev",
        source="nowidol.com",
        tags=["container", "filesystem", "sbom"],
    ),
    ToolInfo(
        name="grype",
        category="sca",
        binary="grype",
        description="Anchore 컨테이너/파일시스템 취약점 스캐너",
        install_hint="curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh",
        homepage="https://github.com/anchore/grype",
        source="nowidol.com",
        tags=["container", "sbom"],
    ),
    ToolInfo(
        name="syft",
        category="sca",
        binary="syft",
        description="Anchore SBOM 생성기 (CycloneDX/SPDX/Syft)",
        install_hint="curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh",
        homepage="https://github.com/anchore/syft",
        source="nowidol.com",
        tags=["sbom", "cyclonedx", "spdx"],
    ),
    ToolInfo(
        name="dependency-check",
        category="sca",
        binary="dependency-check.sh",
        description="OWASP Dependency-Check — 의존성 CVE 분석 (Java/.NET/Python)",
        install_hint="https://jeremylong.github.io/DependencyCheck/dependency-check-cli/index.html",
        homepage="https://owasp.org/www-project-dependency-check",
        source="nowidol.com + bestmagazine.tistory.com",
        tags=["java", "dotnet", "python", "cve"],
    ),
    ToolInfo(
        name="clair",
        category="sca",
        binary="clair",
        description="CoreOS/Red Hat 컨테이너 취약점 분석 (API 기반)",
        install_hint="docker run -p 6060:6060 quay.io/projectquay/clair:nightly",
        homepage="https://github.com/quay/clair",
        source="nowidol.com",
        tags=["container", "api", "kubernetes"],
    ),
    ToolInfo(
        name="snyk",
        category="sca",
        binary="snyk",
        description="Snyk OSS — 오픈소스 의존성 보안 분석 (npm/pip/maven)",
        install_hint="npm install -g snyk",
        homepage="https://snyk.io",
        source="nowidol.com",
        tags=["npm", "pip", "maven", "cloud"],
    ),

    # ══ DAST (Dynamic Application Security Testing) ════════════════════════
    ToolInfo(
        name="zaproxy",
        category="dast",
        binary="zap.sh",
        description="OWASP ZAP — 웹 앱 DAST 프록시 (XSS/SQLi/CSRF 자동 탐지)",
        install_hint="https://www.zaproxy.org/download",
        homepage="https://www.zaproxy.org",
        source="guru99.com",
        tags=["web", "xss", "sqli", "csrf", "proxy"],
    ),
    ToolInfo(
        name="nikto",
        category="dast",
        binary="nikto",
        description="Nikto — 웹서버 취약점 스캐너 (7,000+ 위험 파일/구성 탐지)",
        install_hint="apt install nikto  또는  brew install nikto",
        homepage="https://cirt.net/nikto2",
        source="guru99.com + tuxcare.com",
        tags=["web", "server", "ssl", "headers"],
    ),
    ToolInfo(
        name="sqlmap",
        category="dast",
        binary="sqlmap",
        description="SQLMap — SQL Injection 자동 탐지·익스플로잇 (MySQL/Oracle/PostgreSQL)",
        install_hint="pip install sqlmap  또는  apt install sqlmap",
        homepage="https://sqlmap.org",
        source="guru99.com",
        python_module="sqlmap",
        tags=["sqli", "database", "mysql", "postgresql", "oracle"],
    ),
    ToolInfo(
        name="w3af",
        category="dast",
        binary="w3af_console",
        description="w3af — 웹 앱 공격·감사 프레임워크 (200+ 취약점 탐지, Python)",
        install_hint="pip install w3af  또는  https://github.com/andresriancho/w3af",
        homepage="http://w3af.org",
        source="guru99.com",
        python_module="w3af",
        tags=["web", "xss", "sqli", "php", "audit"],
    ),

    # ══ Network Scanning ═══════════════════════════════════════════════════
    ToolInfo(
        name="nmap",
        category="network",
        binary="nmap",
        description="Nmap — 네트워크 탐색·보안 감사 (포트스캔/OS지문/서비스 탐지)",
        install_hint="apt install nmap  또는  brew install nmap",
        homepage="https://nmap.org",
        source="guru99.com",
        tags=["port-scan", "os-fingerprint", "service-detect"],
    ),
    ToolInfo(
        name="tshark",
        category="network",
        binary="tshark",
        description="Wireshark/tshark — 네트워크 패킷 캡처·프로토콜 분석 (600+ 프로토콜)",
        install_hint="apt install tshark  또는  brew install wireshark",
        homepage="https://www.wireshark.org",
        source="guru99.com",
        tags=["packet", "protocol", "network", "wireshark"],
    ),
    ToolInfo(
        name="openvas",
        category="network",
        binary="openvas",
        description="OpenVAS/Greenbone — 엔터프라이즈 네트워크 취약점 스캐너 (CVE/NVT 기반)",
        install_hint="apt install openvas  또는  https://www.greenbone.net",
        homepage="https://www.openvas.org",
        source="nowidol.com",
        tags=["network", "cve", "nvt", "enterprise"],
    ),

    # ══ System Security ═════════════════════════════════════════════════════
    ToolInfo(
        name="lynis",
        category="system",
        binary="lynis",
        description="Lynis — Linux/macOS 시스템 보안 감사 (CIS Benchmark, 300+ 테스트)",
        install_hint="apt install lynis  또는  brew install lynis",
        homepage="https://cisofy.com/lynis",
        source="tuxcare.com",
        tags=["linux", "cis", "hardening", "audit"],
    ),
    ToolInfo(
        name="clamav",
        category="system",
        binary="clamscan",
        description="ClamAV — 오픈소스 안티바이러스 엔진 (악성코드/바이러스 탐지)",
        install_hint="apt install clamav",
        homepage="https://www.clamav.net",
        source="tuxcare.com",
        tags=["antivirus", "malware", "linux"],
    ),
    ToolInfo(
        name="metasploit",
        category="system",
        binary="msfconsole",
        description="Metasploit Framework — 침투 테스트 프레임워크 (PoC/익스플로잇 검증)",
        install_hint="https://www.metasploit.com/download",
        homepage="https://www.metasploit.com",
        source="guru99.com",
        tags=["pentest", "exploit", "poc"],
    ),
]

# 카탈로그 딕셔너리 인덱스
_CATALOG_MAP: Dict[str, ToolInfo] = {t.name: t for t in _CATALOG}


class ToolRegistry:
    """외부 도구 레지스트리 — 가용성 자동 감지, 카테고리별 조회"""

    def __init__(self):
        self._tools: Dict[str, ToolInfo] = {t.name: ToolInfo(**t.__dict__) for t in _CATALOG}
        self._detected = False

    # ── 가용성 감지 ────────────────────────────────────────────────────────────
    def detect_all(self) -> Dict[str, bool]:
        """설치된 도구 자동 감지 — PATH + python 모듈 검색"""
        results = {}
        for name, tool in self._tools.items():
            available = False
            version = None

            # 1. PATH 바이너리 확인
            if shutil.which(tool.binary):
                available = True
                version = self._get_version(tool.binary)

            # 2. Python 모듈 확인 (바이너리 없더라도)
            if not available and tool.python_module:
                try:
                    __import__(tool.python_module.replace("-", "_"))
                    available = True
                except ImportError:
                    pass

            # 3. 특수 케이스: zaproxy
            if name == "zaproxy":
                for alt in ("zap.sh", "zap", "zaproxy", "owasp-zap"):
                    if shutil.which(alt):
                        available = True
                        version = self._get_version(alt)
                        break

            tool.available = available
            tool.version = version
            results[name] = available
            if available:
                logger.debug("✅ %s (%s) 감지됨", name, version or "버전 미확인")

        self._detected = True
        return results

    def _get_version(self, binary: str) -> Optional[str]:
        try:
            for flag in ("--version", "-V", "version"):
                r = subprocess.run(
                    [binary, flag], capture_output=True, text=True, timeout=5
                )
                out = (r.stdout + r.stderr).strip()
                if out:
                    return out.split("\n")[0][:60]
        except Exception:
            pass
        return None

    # ── 조회 ──────────────────────────────────────────────────────────────────
    def get(self, name: str) -> Optional[ToolInfo]:
        return self._tools.get(name)

    def available(self) -> List[ToolInfo]:
        if not self._detected:
            self.detect_all()
        return [t for t in self._tools.values() if t.available]

    def unavailable(self) -> List[ToolInfo]:
        if not self._detected:
            self.detect_all()
        return [t for t in self._tools.values() if not t.available]

    def by_category(self, category: str) -> List[ToolInfo]:
        return [t for t in self._tools.values() if t.category == category]

    def available_by_category(self, category: str) -> List[ToolInfo]:
        if not self._detected:
            self.detect_all()
        return [t for t in self._tools.values()
                if t.category == category and t.available]

    def is_available(self, name: str) -> bool:
        if not self._detected:
            self.detect_all()
        t = self._tools.get(name)
        return t.available if t else False

    def summary(self) -> Dict:
        if not self._detected:
            self.detect_all()
        cats = {}
        for t in self._tools.values():
            cats.setdefault(t.category, {"total": 0, "available": 0})
            cats[t.category]["total"] += 1
            if t.available:
                cats[t.category]["available"] += 1
        return {
            "total_tools": len(self._tools),
            "available":   len(self.available()),
            "unavailable": len(self.unavailable()),
            "by_category": cats,
            "available_names": [t.name for t in self.available()],
        }

    def install_guide(self) -> str:
        lines = ["# 미설치 도구 설치 가이드\n"]
        for t in sorted(self.unavailable(), key=lambda x: x.category):
            lines.append(f"## [{t.category.upper()}] {t.name}")
            lines.append(f"  {t.description}")
            lines.append(f"  설치: {t.install_hint}")
            lines.append(f"  출처: {t.source}\n")
        return "\n".join(lines)
