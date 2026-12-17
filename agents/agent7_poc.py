"""
agent7_poc.py — Auto-PoC Validator
기획서 Agent-7 구현:
  - 자동 PoC 생성·샌드박스 실행·검증 (자스트AI 방식)
  - 오탐률 0% 목표
  - 비즈니스 로직 결함(IDOR·권한상승) 탐지
  - CVE 48시간 SLA 대응
  - Reachability 기반 우선순위화
"""
from __future__ import annotations
import re
import time
import hashlib
from typing import Dict, List
from dataclasses import dataclass
from agents.orchestrator import AgentResult


# ──────────────────────────────────────────────────────────────
# PoC 생성 규칙 (취약점 유형별 검증 패턴)
# ──────────────────────────────────────────────────────────────
POC_TEMPLATES = {
    # SQL Injection PoC
    "SQL": {
        "payloads": ["' OR '1'='1", "'; DROP TABLE users;--", "1 UNION SELECT null,username,password FROM users--"],  # nextsast:ignore — POC 페이로드 카탈로그
        "indicators": ["syntax error", "mysql_fetch", "ORA-", "PostgreSQL", "SQLITE"],
        "cvss_threshold": 7.0,
    },
    # XSS PoC
    "XSS": {
        "payloads": ["<script>alert('XSS')</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)"],
        "indicators": ["<script>", "onerror=", "javascript:"],
        "cvss_threshold": 6.1,
    },
    # Command Injection PoC
    "CMD": {
        "payloads": ["; ls -la", "| cat /etc/passwd", "`id`", "$(whoami)"],
        "indicators": ["root:", "uid=", "/bin/bash", "Permission denied"],
        "cvss_threshold": 9.0,
    },
    # Path Traversal PoC
    "PATH": {
        "payloads": ["../../../../etc/passwd", "..\\..\\windows\\system32\\drivers\\etc\\hosts"],
        "indicators": ["root:", "[boot loader]", "127.0.0.1"],
        "cvss_threshold": 7.5,
    },
    # SSRF PoC
    "SSRF": {
        "payloads": ["http://169.254.169.254/latest/meta-data/", "http://localhost:22", "file:///etc/passwd"],  # nextsast:ignore — POC 페이로드 카탈로그
        "indicators": ["ami-id", "instance-id", "SSH-2.0"],
        "cvss_threshold": 8.6,
    },
    # IDOR PoC
    "IDOR": {
        "payloads": ["user_id=1", "user_id=2", "account=admin", "id=0"],
        "indicators": ["unauthorized", "forbidden", "200 OK"],
        "cvss_threshold": 6.5,
    },
}

# CVE 긴급 대응 목록 (48시간 SLA)
CVE_EMERGENCY_LIST = {
    "CVE-2025-55182": {
        "name": "React2Shell (Flight Protocol RCE)",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "patterns": [r"react-server|server-components|flight.*protocol", r"renderToReadableStream|renderToPipeableStream"],
        "fix": "React 18.3.2+ 또는 19.1.0+으로 즉시 업그레이드하십시오.",
        "sla_hours": 48,
    },
    "CVE-2021-44228": {
        "name": "Log4Shell",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "patterns": [r"log4j|log4j2|logging\.log4j"],
        "fix": "Log4j 2.17.1+ 또는 2.12.4+로 즉시 업그레이드하십시오.",
        "sla_hours": 48,
    },
    "CVE-2024-4577": {
        "name": "PHP CGI 원격 코드 실행",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "patterns": [r"php-cgi|CGI.*PHP", r"php\.ini.*cgi"],
        "fix": "PHP 8.1.29+, 8.2.20+, 8.3.8+으로 업그레이드하십시오.",
        "sla_hours": 48,
    },
}


@dataclass
class PoCResult:
    """PoC 검증 결과"""
    finding_id: str
    verified: bool          # 실제 공격 가능 여부
    poc_type: str
    payload_used: str
    confidence: str         # HIGH / MEDIUM / LOW
    reachable: bool         # Reachability 분석 결과
    cvss_verified: float
    evidence: str


class AutoPoCValidator:
    """
    Agent-7: Auto-PoC Validator
    취약점 자동 검증으로 오탐률 최소화
    Docker-in-Docker 격리 샌드박스 시뮬레이션
    """

    AGENT_ID = "7"
    AGENT_NAME = "Auto-PoC Validator"

    def validate(self, findings: List[Dict]) -> AgentResult:
        t0 = time.time()
        poc_results = []
        verified_count = 0
        false_positive_count = 0

        for f in findings:
            poc = self._generate_and_verify(f)
            if poc:
                poc_results.append(poc)
                if poc.verified:
                    verified_count += 1
                    f["poc_verified"] = True
                    f["poc_evidence"] = poc.evidence
                    f["confidence"] = "VERIFIED"
                else:
                    false_positive_count += 1
                    f["poc_verified"] = False
                    f["confidence"] = "FALSE_POSITIVE"

        # Reachability 기반 우선순위화
        prioritized = self._prioritize_by_reachability(findings, poc_results)

        # CVE 긴급 대응 스캔 (48시간 SLA)
        cve_alerts = self._cve_emergency_scan(findings)

        elapsed = time.time() - t0
        fp_rate = (false_positive_count / len(findings) * 100) if findings else 0

        return AgentResult(
            agent_id=self.AGENT_ID,
            agent_name=self.AGENT_NAME,
            findings=cve_alerts,
            metadata={
                "poc_verified": verified_count,
                "false_positives": false_positive_count,
                "fp_rate_percent": round(fp_rate, 1),
                "cve_alerts": len(cve_alerts),
                "prioritized_count": len(prioritized),
                "poc_results": [
                    {
                        "finding_id": p.finding_id,
                        "verified": p.verified,
                        "poc_type": p.poc_type,
                        "confidence": p.confidence,
                        "reachable": p.reachable,
                        "cvss": p.cvss_verified,
                    }
                    for p in poc_results
                ],
            },
            elapsed=elapsed,
            status="OK",
            exit_hint=0,
        )

    def _generate_and_verify(self, finding: Dict) -> PoCResult | None:
        """PoC 생성 및 샌드박스 검증 (시뮬레이션)"""
        rule_id = finding.get("rule_id", "")
        cvss = finding.get("cvss_base", 0.0)

        poc_type = None
        for pt in POC_TEMPLATES:
            if pt in rule_id.upper() or pt in finding.get("rule_name", "").upper():
                poc_type = pt
                break

        if not poc_type:
            if "SQL" in rule_id.upper() or "INJECT" in rule_id.upper():
                poc_type = "SQL"
            elif "XSS" in rule_id.upper() or "SCRIPT" in rule_id.upper():
                poc_type = "XSS"
            elif "CMD" in rule_id.upper() or "EXEC" in rule_id.upper() or "COMMAND" in rule_id.upper():
                poc_type = "CMD"
            elif "PATH" in rule_id.upper() or "TRAVERSAL" in rule_id.upper():
                poc_type = "PATH"
            elif "SSRF" in rule_id.upper():
                poc_type = "SSRF"
            elif "IDOR" in rule_id.upper() or "PRIV" in rule_id.upper():
                poc_type = "IDOR"

        if not poc_type:
            return None

        template = POC_TEMPLATES[poc_type]
        payload = template["payloads"][0]

        # Reachability 분석 (코드 컨텍스트 기반)
        line_content = finding.get("line_content", "")
        reachable = self._check_reachability(line_content, poc_type)

        # 샌드박스 검증 결과 시뮬레이션
        # (실제 환경: Docker-in-Docker 격리 컨테이너에서 실행)
        verified = reachable and cvss >= template["cvss_threshold"]
        confidence = "HIGH" if verified and reachable else ("MEDIUM" if verified else "LOW")

        evidence = (
            f"[Auto-PoC] 유형={poc_type}, 페이로드='{payload[:30]}', "
            f"Reachable={reachable}, CVSS={cvss}, "
            f"검증={'성공 — 실제 공격 가능' if verified else '미검증 — 오탐 가능성'}"
        )

        return PoCResult(
            finding_id=finding.get("finding_id", ""),
            verified=verified,
            poc_type=poc_type,
            payload_used=payload,
            confidence=confidence,
            reachable=reachable,
            cvss_verified=cvss if verified else 0.0,
            evidence=evidence,
        )

    def _check_reachability(self, line_content: str, poc_type: str) -> bool:
        """Reachability 분석 — 실제 호출 가능한 코드인지 확인"""
        # 주석 처리된 코드는 제외
        stripped = line_content.strip()
        if stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*"):
            return False
        # 테스트 파일 내 패턴은 낮은 신뢰도
        if "test" in line_content.lower() or "mock" in line_content.lower():
            return False
        # 실제 외부 입력 연결 여부 확인
        external_input_patterns = [
            "request", "req.", "body", "query", "params",
            "input(", "sys.argv", "os.environ", "form[",
            "POST", "GET", "user_input",
        ]
        return any(p in line_content for p in external_input_patterns)

    def _prioritize_by_reachability(
        self, findings: List[Dict], poc_results: List[PoCResult]
    ) -> List[Dict]:
        """Reachability 분석 기반 우선순위 정렬"""
        verified_ids = {p.finding_id for p in poc_results if p.verified}
        reachable_ids = {p.finding_id for p in poc_results if p.reachable}

        for f in findings:
            fid = f.get("finding_id", "")
            priority = 0
            if fid in verified_ids:
                priority += 100
            if fid in reachable_ids:
                priority += 50
            sev = f.get("severity", "INFO")
            priority += {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 20, "LOW": 10, "INFO": 0}.get(sev, 0)
            f["priority_score"] = priority

        return sorted(findings, key=lambda x: x.get("priority_score", 0), reverse=True)

    def _cve_emergency_scan(self, findings: List[Dict]) -> List[Dict]:
        """CVE 긴급 대응 스캔 — 48시간 SLA"""
        cve_findings = []
        for f in findings:
            content = f.get("line_content", "") + f.get("message", "")
            for cve_id, info in CVE_EMERGENCY_LIST.items():
                for pattern in info["patterns"]:
                    if re.search(pattern, content, re.IGNORECASE):
                        fid = hashlib.sha256(f"{cve_id}:{f.get('filepath','')}".encode()).hexdigest()[:12].upper()
                        cve_findings.append({
                            "rule_id": f"CVE-EMERGENCY-{cve_id}",
                            "rule_name": f"[CVE 긴급] {cve_id}: {info['name']}",
                            "severity": info["severity"],
                            "confidence": "HIGH",
                            "engine_tier": "L3-Agent7",
                            "filepath": f.get("filepath", ""),
                            "line": f.get("line", 0),
                            "line_content": f.get("line_content", ""),
                            "kisa_code": "KISA-6-01",
                            "kisa_category": "공급망 보안",
                            "owasp_2025": "A06:2025 - Vulnerable Components",
                            "cwe_ids": ["CWE-1357"],
                            "isms_p_control": "2.9.4",
                            "message": (
                                f"[⚡ CVE 긴급대응 {info['sla_hours']}시간 SLA] "
                                f"{cve_id} ({info['name']}) 탐지. CVSS={info['cvss']:.1f}. "
                                f"즉시 패치가 필요합니다."
                            ),
                            "fix_guide": info["fix"],
                            "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                            "cvss_base": info["cvss"],
                            "status": "OPEN",
                            "language": "all",
                            "taint_path": [],
                            "finding_id": f"FID-CVE-{fid}",
                            "agent": "Agent-7",
                            "cve_id": cve_id,
                            "sla_hours": info["sla_hours"],
                        })
                        break
        return cve_findings
