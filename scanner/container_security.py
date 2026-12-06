"""
scanner/container_security.py
NextSAST v7.1 — 컨테이너·Kubernetes 보안 스캐너

Docker 이미지·Kubernetes 매니페스트·Dockerfile의
보안 취약점을 탐지합니다.

[탐지 항목]
  - Dockerfile 보안 모범사례
  - 루트 컨테이너 실행 탐지
  - 민감 정보(ENV/ARG) 하드코딩
  - 베이스 이미지 최신성 확인
  - Kubernetes RBAC·SecurityContext 감사
  - 비특권 모드·ReadOnly 파일시스템 확인

참조: CIS Docker Benchmark / Kubernetes CIS Benchmark
"""
from __future__ import annotations
import re
from pathlib import Path
from typing import Dict, List, Optional

# Dockerfile 보안 검사 규칙
DOCKERFILE_RULES = [
    {
        "id":       "DC-001",
        "name":     "루트 사용자로 실행",
        "pattern":  r"^USER\s+root\s*$|^#.*USER.*root",
        "severity": "HIGH",
        "message":  "컨테이너가 root로 실행됩니다. 비특권 사용자 사용 필요",
        "fix":      "USER 1000:1000 또는 USER appuser 추가",
        "cis_ref":  "CIS Docker Benchmark 4.1",
    },
    {
        "id":       "DC-002",
        "name":     "최신 태그(latest) 사용",
        "pattern":  r"^FROM\s+\S+:latest\s*$|^FROM\s+\S+\s*$",
        "severity": "MEDIUM",
        "message":  "FROM :latest 사용 — 재현 불가 빌드·보안 패치 지연",
        "fix":      "특정 버전 태그 사용: FROM python:3.11-slim",
        "cis_ref":  "CIS Docker Benchmark 4.3",
    },
    {
        "id":       "DC-003",
        "name":     "ENV 하드코딩 비밀값",
        "pattern":  r"^ENV\s+.*(PASSWORD|SECRET|KEY|TOKEN|API_KEY)\s*=\s*\S+",
        "severity": "CRITICAL",
        "message":  "ENV에 비밀값 하드코딩 — 이미지 레이어에 영구 노출",
        "fix":      "런타임 환경변수 주입 또는 Docker Secrets 사용",
        "cis_ref":  "CIS Docker Benchmark 4.9",
    },
    {
        "id":       "DC-004",
        "name":     "ADD 원격 URL 사용",
        "pattern":  r"^ADD\s+https?://",
        "severity": "MEDIUM",
        "message":  "ADD로 원격 URL 다운로드 — 무결성 검증 없이 실행",
        "fix":      "COPY 사용 후 체크섬 검증: RUN sha256sum check",
        "cis_ref":  "CIS Docker Benchmark 4.10",
    },
    {
        "id":       "DC-005",
        "name":     "헬스체크 없음",
        "pattern":  None,  # 부재 탐지
        "severity": "LOW",
        "message":  "HEALTHCHECK 지시어 없음 — 컨테이너 상태 모니터링 불가",
        "fix":      "HEALTHCHECK --interval=30s CMD curl -f http://localhost/ || exit 1",
        "cis_ref":  "CIS Docker Benchmark 4.6",
    },
    {
        "id":       "DC-006",
        "name":     "패키지 캐시 미제거",
        "pattern":  r"apt-get\s+install(?!.*rm\s+-rf\s+/var/lib/apt)",
        "severity": "LOW",
        "message":  "apt-get install 후 캐시 미삭제 — 이미지 크기·취약점 증가",
        "fix":      "RUN apt-get install -y pkg && rm -rf /var/lib/apt/lists/*",
        "cis_ref":  "Docker 이미지 최적화",
    },
    {
        "id":       "DC-007",
        "name":     "privileged 모드",
        "pattern":  r"--privileged",
        "severity": "CRITICAL",
        "message":  "privileged 컨테이너 — 호스트 커널 완전 접근 가능",
        "fix":      "필요한 capability만 개별 추가: --cap-add SYS_PTRACE",
        "cis_ref":  "CIS Docker Benchmark 5.4",
    },
    {
        "id":       "DC-008",
        "name":     "비특권 포트 사용",
        "pattern":  r"^EXPOSE\s+([1-9]\d?[0-9]?)\s*$",
        "severity": "LOW",
        "message":  "1024 이하 특권 포트 노출 — 루트 권한 필요",
        "fix":      "1024 이상 포트 사용 후 리버스 프록시로 포워딩",
        "cis_ref":  "Docker 네트워크 보안",
    },
]

# Kubernetes SecurityContext 규칙
K8S_SECURITY_RULES = [
    {
        "id":       "K8S-001",
        "name":     "runAsNonRoot 미설정",
        "check":    "runAsNonRoot",
        "expected": True,
        "severity": "HIGH",
        "message":  "securityContext.runAsNonRoot: true 설정 필요",
        "fix":      "spec.containers[].securityContext.runAsNonRoot: true",
        "cis_ref":  "CIS K8s Benchmark 5.2.6",
    },
    {
        "id":       "K8S-002",
        "name":     "readOnlyRootFilesystem 미설정",
        "check":    "readOnlyRootFilesystem",
        "expected": True,
        "severity": "MEDIUM",
        "message":  "읽기 전용 루트 파일시스템 미설정",
        "fix":      "spec.containers[].securityContext.readOnlyRootFilesystem: true",
        "cis_ref":  "CIS K8s Benchmark 5.2.4",
    },
    {
        "id":       "K8S-003",
        "name":     "allowPrivilegeEscalation 미설정",
        "check":    "allowPrivilegeEscalation",
        "expected": False,
        "severity": "HIGH",
        "message":  "권한 상승 허용됨",
        "fix":      "spec.containers[].securityContext.allowPrivilegeEscalation: false",
        "cis_ref":  "CIS K8s Benchmark 5.2.5",
    },
    {
        "id":       "K8S-004",
        "name":     "리소스 제한 미설정",
        "check":    "resources.limits",
        "expected": "exists",
        "severity": "MEDIUM",
        "message":  "CPU·Memory 리소스 제한 없음 — DoS 위험",
        "fix":      "spec.containers[].resources.limits: {cpu: 500m, memory: 128Mi}",
        "cis_ref":  "CIS K8s Benchmark 5.2.3",
    },
    {
        "id":       "K8S-005",
        "name":     "NetworkPolicy 미적용",
        "check":    "NetworkPolicy",
        "expected": "exists",
        "severity": "MEDIUM",
        "message":  "NetworkPolicy 미설정 — 모든 파드 간 통신 허용",
        "fix":      "NetworkPolicy로 ingress/egress 제한",
        "cis_ref":  "CIS K8s Benchmark 5.3.2",
    },
]


class ContainerSecurityScanner:
    """컨테이너·Kubernetes 보안 스캐너"""

    def scan_dockerfile(self, filepath: str) -> List[Dict]:
        """Dockerfile 보안 검사"""
        findings = []
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="replace")
            lines   = content.split("\n")
        except Exception:
            return [{"error": f"파일 없음: {filepath}"}]

        has_healthcheck = "HEALTHCHECK" in content
        has_user        = any(re.match(r"^USER\s+(?!root)", l) for l in lines)

        for rule in DOCKERFILE_RULES:
            pattern = rule.get("pattern")

            # 부재 탐지 (DC-005)
            if rule["id"] == "DC-005" and not has_healthcheck:
                findings.append(self._make_finding(rule, filepath, 0))
                continue

            if not pattern:
                continue

            for ln, line in enumerate(lines, 1):
                if re.search(pattern, line, re.I):
                    f = self._make_finding(rule, filepath, ln)
                    f["code_line"] = line.strip()[:100]
                    findings.append(f)
                    break

        return findings

    def scan_k8s_manifest(self, filepath: str) -> List[Dict]:
        """Kubernetes YAML 매니페스트 보안 검사"""
        findings = []
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

        for rule in K8S_SECURITY_RULES:
            check = rule["check"]
            if check not in content:
                if rule["expected"] in (True, "exists"):
                    findings.append({
                        **self._make_finding(rule, filepath, 0),
                        "k8s_rule": True,
                    })
        return findings

    def scan_directory(self, directory: str) -> Dict:
        """디렉토리 전체 컨테이너 보안 스캔"""
        base     = Path(directory)
        findings = []

        # Dockerfile 탐색
        for df in base.rglob("Dockerfile*"):
            findings.extend(self.scan_dockerfile(str(df)))

        # K8s 매니페스트
        for yaml_file in list(base.rglob("*.yaml")) + list(base.rglob("*.yml")):
            content = ""
            try:
                content = yaml_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                pass
            if any(kw in content for kw in ["apiVersion","kind: Pod","kind: Deployment"]):
                findings.extend(self.scan_k8s_manifest(str(yaml_file)))

        crit = sum(1 for f in findings if f.get("severity")=="CRITICAL")
        high = sum(1 for f in findings if f.get("severity")=="HIGH")
        return {
            "directory":  directory,
            "findings":   findings,
            "critical":   crit,
            "high":       high,
            "total":      len(findings),
            "cis_benchmarks": ["CIS Docker Benchmark","CIS Kubernetes Benchmark"],
        }

    def _make_finding(self, rule: Dict, filepath: str, line: int) -> Dict:
        return {
            "rule_id":   rule["id"],
            "rule_name": rule["name"],
            "severity":  rule["severity"],
            "message":   rule["message"],
            "fix":       rule["fix"],
            "filepath":  filepath,
            "line":      line,
            "cis_ref":   rule.get("cis_ref",""),
        }

    def stats(self) -> Dict:
        return {
            "dockerfile_rules": len(DOCKERFILE_RULES),
            "k8s_rules":        len(K8S_SECURITY_RULES),
            "benchmarks":       ["CIS Docker Benchmark 1.5","CIS K8s Benchmark 1.8"],
            "supported_files":  ["Dockerfile","docker-compose.yml","*.yaml","*.yml"],
        }
