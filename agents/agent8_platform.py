"""
agent8_platform.py — Platform & Reliability Guard (완전 신규)
기획서 Agent-8 구현:
  - GraphQL API 보안 감사 (아폴로 GraphQL 방식)
  - MCP API 오케스트레이션 보안
  - Agent Runner 배포 보안 게이트 (넷리파이 방식)
  - CI/CD AI 에이전트 최소 권한 검증 (구글 Gemini CLI 방식)
  - No-Code/Low-Code 플랫폼 보안 (FlutterFlow·Bolt·Lovable)
  - SaaS 연동 보안 감사 (옵티디브 방식)
  - Reliability Guard — DORA 메트릭 연동 (그렘린 방식)
  - 비기술 부서 Vibe Coding 가드레일 (코그니전트 방식)
"""
from __future__ import annotations
import re
import time
import hashlib
from typing import Dict, List, Tuple
from agents.orchestrator import AgentResult


# ══════════════════════════════════════════════════════════════
# GRAPHQL API 보안 패턴
# ══════════════════════════════════════════════════════════════
GRAPHQL_PATTERNS: List[Tuple[str, str, str, str, float]] = [
    # (pattern, rule_id, desc, severity, cvss)
    (r"introspectionQuery|__schema|__type\s*\{",
     "GRAPHQL-INTROSPECT",
     "GraphQL Introspection 프로덕션 공개 — 전체 스키마 노출",
     "HIGH", 7.5),
    (r"depthLimit\s*:\s*(?:undefined|null|100[0-9]|[2-9]\d{2,})",
     "GRAPHQL-DEPTH-UNLIMIT",
     "GraphQL 쿼리 깊이 제한 없음 — DoS 공격 가능",
     "HIGH", 7.3),
    (r"buildSchema|makeExecutableSchema|typeDefs\s*=",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
     "GRAPHQL-NO-AUTH-CHECK",
     "GraphQL 스키마 정의에 Authorization 지시어 없음",
     "MEDIUM", 5.3),
    (r"\"query\"\s*:\s*\{[^}]*mutations[^}]*\{[^}]{200,}",
     "GRAPHQL-BATCH-ATTACK",
     "GraphQL 배치 쿼리 — 대규모 병렬 요청 제한 없음",
     "HIGH", 7.5),
    (r"req\.body\.query|request\.body\.query",
     "GRAPHQL-BODY-UNVALIDATED",
     "GraphQL 쿼리 입력값 미검증 — Injection 위험",
     "HIGH", 8.1),
    (r"graphqlHTTP\s*\(\s*\{[^}]*graphiql\s*:\s*true",
     "GRAPHQL-GRAPHIQL-PROD",
     "GraphiQL IDE 프로덕션 활성화 — 쿼리 실행 환경 노출",
     "MEDIUM", 5.8),
    (r"@deprecated\s*\(.*reason\s*:\s*[\"']\s*[\"']",
     "GRAPHQL-EMPTY-DEPRECATED",
     "GraphQL deprecated 필드 사유 없음 — 보안 가이던스 미제공",
     "LOW", 3.1),
]

# ══════════════════════════════════════════════════════════════
# MCP API 오케스트레이션 보안 패턴
# ══════════════════════════════════════════════════════════════
MCP_ORCHESTRATION_PATTERNS: List[Tuple] = [
    (r"\"tools\"\s*:\s*\[\s*\]|allowedTools\s*:\s*\[\]",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
     "MCP-API-AUDIT-MISSING",
     "MCP 서버 도구 목록 미정의 — API 호출 감사 불가",
     "HIGH", 7.2),
    (r"mcp.*permission.*\".*\*.*\"|mcp.*scope.*all",
     "MCP-OVER-PERMISSION",
     "MCP 서버 과도한 권한 — 불필요한 데이터 소스 전체 접근",
     "HIGH", 7.8),
    (r"mcp_server.*auth\s*=\s*False|auth.*disabled.*mcp",
     "MCP-UNAUTH-CALL",
     "MCP 서버 인증 없이 호출 가능 — 무단 API 접근",
     "CRITICAL", 9.1),
    (r"tool_call.*no.?log|disable.*mcp.*logging",
     "MCP-DATA-EXFIL",
     "MCP 도구 호출 로깅 비활성화 — 데이터 유출 추적 불가",
     "HIGH", 7.5),
    (r"mcp.*secret\s*=\s*[\"'][a-zA-Z0-9]{8,}[\"']",
     "MCP-SECRET-HARDCODE",
     "MCP 시크릿 소스코드 하드코딩 — 자격증명 노출",
     "CRITICAL", 9.3),
]

# ══════════════════════════════════════════════════════════════
# AGENT RUNNER 배포 보안 게이트 (넷리파이 방식)
# ══════════════════════════════════════════════════════════════
AGENT_RUNNER_PATTERNS: List[Tuple] = [
    (r"agent_runner.*deploy|netlify.*agent.*prod|agent.*runner.*production",
     "AGENT-RUNNER-NO-GATE",
     "AI Agent Runner 배포 보안 게이트 미설정 — CRITICAL 취약점 포함 코드 자동 배포 위험",
     "CRITICAL", 9.0),
    (r"claude.*code.*deploy|codex.*deploy.*prod|gemini.*deploy.*live",
     "AGENT-RUNNER-NO-REVIEW",
     "AI 에이전트 직접 배포 — 사람 검토(Human-in-the-loop) 없이 프로덕션 배포",
     "HIGH", 8.2),
    (r"agent.*scope.*filesystem|agent.*scope.*all|runner.*permission.*\*",
     "AGENT-RUNNER-EXCESS-SCOPE",
     "AI Agent Runner 과도한 파일시스템 접근 범위 — 최소 권한 원칙 위반",
     "HIGH", 7.8),
    (r"preview.*skip|bypass.*preview|no.?preview.*deploy",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
     "AGENT-RUNNER-SKIP-PREVIEW",
     "Agent Runner 미리보기 단계 우회 — 검증 없는 배포",
     "HIGH", 7.5),
]

# ══════════════════════════════════════════════════════════════
# CI/CD AI 에이전트 권한 감사 (구글 Gemini CLI 방식)
# ══════════════════════════════════════════════════════════════
CICD_AI_PATTERNS: List[Tuple] = [
    (r"OPENAI_API_KEY\s*=\s*[\"']sk-[a-zA-Z0-9]{20,}|ANTHROPIC_API_KEY\s*=\s*[\"']sk-ant",
     "CI-AI-HARDCODE-KEY",
     "CI/CD AI 에이전트 API 키 하드코딩 — WIF/OIDC 없는 자격증명 노출",
     "CRITICAL", 9.8),
    (r"permissions\s*:\s*\n\s*contents\s*:\s*write\s*\n\s*packages\s*:\s*write",
     "CI-AI-EXCESS-PERM",
     "CI/CD AI 에이전트 과도한 권한 — 최소 권한 원칙 위반 (Gemini CLI 방식)",
     "HIGH", 7.5),
    (r"uses:\s*[\w/]+@(?!v\d|sha256)",
     "CI-AI-UNPIN-ACTION",
     "CI/CD GitHub Action 버전 미고정 — 공급망 공격(타기팅 취약) 위험",
     "HIGH", 7.9),
    (r"GITHUB_TOKEN.*write-all|permissions.*write-all",
     "CI-AI-NO-WIF",
     "CI/CD 과도한 GitHub 토큰 권한 — WIF/OIDC 미적용",
     "HIGH", 8.1),
    (r"gemini.cli.*no.?auth|gemini.*action.*token\s*=\s*['\"][a-zA-Z0-9]{30,}",
     "CI-GEMINI-NO-WIF",
     "Gemini CLI GitHub Actions API 키 직접 사용 — WIF(Workload Identity Federation) 미적용",
     "HIGH", 7.8),
]

# ══════════════════════════════════════════════════════════════
# NO-CODE / LOW-CODE 플랫폼 보안 (FlutterFlow·Bolt·Lovable 등)
# ══════════════════════════════════════════════════════════════
NOCODE_PATTERNS: List[Tuple] = [
    # FlutterFlow 특화
    (r"FlutterFlow|flutterflow\.io|ff_app_state",
     "NOCODE-FF-CRED-EXPOSE",
     "FlutterFlow 생성 코드 — 자격증명 하드코딩 여부 확인 필요",
     "MEDIUM", 5.5),
    (r"appState\.apiKey|FFAppState.*secret|ffState.*token",
     "NOCODE-FF-SECRET-STATE",
     "FlutterFlow App State에 시크릿 저장 — 클라이언트 노출 위험",
     "HIGH", 8.0),
    # Bolt.new / StackBlitz 특화
    (r"bolt\.new|stackblitz.*template|webcontainer",
     "NOCODE-BOLT-BACKEND-EXPOSE",
     "Bolt.new 생성 코드 — 백엔드 커넥터 설정 보안 확인 필요",
     "MEDIUM", 5.3),
    # Lovable 특화
    (r"lovable\.dev|lovableapp|supabase\.createClient.*anon",
     "NOCODE-LOVABLE-ANON-KEY",
     "Lovable 생성 코드 — Supabase Anonymous Key 프론트엔드 노출",
     "HIGH", 7.2),
    # 공통 No-Code 패턴
    (r"NEXT_PUBLIC_.*(?:KEY|SECRET|TOKEN|PASSWORD)\s*=\s*['\"][^'\"]{10,}",
     "NOCODE-ENV-PUBLIC-SECRET",
     "No-Code 플랫폼 생성 코드 — 클라이언트 노출 환경변수에 시크릿 저장",
     "CRITICAL", 9.1),
    (r"\.env(?:\.local|\.production)?\s*\n.*(?:API_KEY|SECRET|TOKEN)\s*=",
     "NOCODE-DOTENV-COMMIT",
     "No-Code 생성 .env 파일 버전 관리 포함 — 자격증명 노출",
     "CRITICAL", 9.5),
    (r"cors\s*\(\s*\{\s*origin\s*:\s*[\"']\*[\"']",
     "NOCODE-CORS-WILDCARD",
     "No-Code 생성 서버 CORS 와일드카드 — 모든 출처 허용",
     "HIGH", 7.4),
    (r"app\.use\s*\(\s*cors\s*\(\s*\)\s*\)",
     "NOCODE-CORS-NOCONFIG",
     "No-Code 생성 CORS 설정 없음 — 기본 허용으로 CSRF 위험",
     "MEDIUM", 6.1),
    # Replit 특화
    (r"replit\.com|repl\.co/api|REPL_OWNER",
     "NOCODE-REPLIT-EXPOSE",
     "Replit 환경 정보 노출 — REPL_OWNER 등 환경변수 공개 위험",
     "MEDIUM", 5.0),
    # AppSheet / Power Apps 특화
    (r"appsheet\.com/api|powerapps\.com.*key",
     "NOCODE-ENTERPRISE-KEY",
     "엔터프라이즈 No-Code 플랫폼 API 키 노출",
     "HIGH", 8.3),
]

# ══════════════════════════════════════════════════════════════
# SAAS 연동 보안 (옵티디브 방식)
# ══════════════════════════════════════════════════════════════
SAAS_PATTERNS: List[Tuple] = [
    # OAuth 취약 구현
    (r"oauth2.*state\s*=\s*[\"'][\"']|oauth.*no.?state|state.*undefined.*oauth",
     "SAAS-OAUTH-NO-STATE",
     "OAuth 2.0 state 파라미터 없음 — CSRF 공격 가능",
     "HIGH", 8.1),
    (r"code_challenge|PKCE",
     "SAAS-OAUTH-NO-PKCE",
     "OAuth PKCE 미적용 — 인가 코드 탈취 공격 위험",
     "HIGH", 7.5) if False else
    (r"response_type=code(?!.*code_challenge)",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
     "SAAS-OAUTH-NO-PKCE",
     "OAuth PKCE 미적용 — 인가 코드 탈취 공격 위험",
     "HIGH", 7.5),
    # API 키 하드코딩
    (r"sk_live_[a-zA-Z0-9]{20,}|sk_test_[a-zA-Z0-9]{20,}",
     "SAAS-STRIPE-KEY-EXPOSE",
     "Stripe API 키 하드코딩 — 결제 시스템 무단 접근 위험",
     "CRITICAL", 9.8),
    (r"SALESFORCE.*(?:TOKEN|KEY|SECRET)\s*=\s*['\"][a-zA-Z0-9]{10,}",
     "SAAS-SALESFORCE-HARDCODE",
     "Salesforce API 토큰 하드코딩 — CRM 데이터 무단 접근",
     "CRITICAL", 9.5),
    (r"hubspot.*(?:api.key|hapikey)\s*=\s*['\"][a-zA-Z0-9-]{20,}",
     "SAAS-HUBSPOT-KEY",
     "HubSpot API 키 하드코딩 — 마케팅 데이터 노출",
     "HIGH", 8.5),
    (r"mailchimp.*api.key\s*=\s*['\"][a-zA-Z0-9-]{30,}",
     "SAAS-MAILCHIMP-KEY",
     "Mailchimp API 키 하드코딩 — 메일링 리스트 무단 접근",
     "HIGH", 8.0),
    # Webhook 미검증
    (r"webhook.*req\.body|webhook.*request\.body(?!.*signature|.*verify|.*hmac)",
     "SAAS-WEBHOOK-UNVERIFIED",
     "SaaS Webhook 서명 검증 없음 — 위조 Webhook 요청 처리 가능",
     "HIGH", 8.3),
    (r"stripe.*webhook(?!.*constructEvent|.*signature)",
     "SAAS-STRIPE-WEBHOOK-UNVERIFIED",
     "Stripe Webhook 서명 미검증 — 결제 이벤트 위조 가능",
     "CRITICAL", 9.0),
    # SSO 취약 구현
    (r"okta.*clientSecret\s*=\s*['\"][^'\"]{10,}|microsoft.*clientSecret\s*=",
     "SAAS-SSO-SECRET-EXPOSE",
     "SSO 클라이언트 시크릿 하드코딩 — Microsoft Entra/Okta 무단 접근",
     "CRITICAL", 9.8),
    (r"jwt\.verify\s*\(\s*token\s*,\s*[\"'](?:secret|key|password)[\"']",
     "SAAS-SSO-WEAK-SECRET",
     "JWT 검증 약한 시크릿 사용 — SSO 토큰 위조 가능",
     "CRITICAL", 9.1),
]

# ══════════════════════════════════════════════════════════════
# 비기술 부서 Vibe Coding 가드레일 (코그니전트 방식)
# ══════════════════════════════════════════════════════════════
NONTECHTEAM_PATTERNS: List[Tuple] = [
    (r"# Generated by.*(?:Marketing|Sales|Operations|HR|Finance)",
     "NONTECHTEAM-PROD-DEPLOY",
     "비기술 부서(마케팅·영업·운영·HR·재무) 생성 코드 — 승인 없는 배포 위험",
     "HIGH", 7.0),
    (r"vibe.cod|AI.*generat.*(?:marketing|sales|ops).*deploy",
     "NONTECHTEAM-NO-REVIEW",
     "비기술 부서 AI 생성 코드 기술 검토 미수행",
     "HIGH", 7.5),
    (r"cognizant.*blueprint|neuro.ai.*prototype|vibe.week",
     "NONTECHTEAM-PROTOTYPE-PROD",
     "바이브 코딩 프로토타입 코드 — 프로덕션 배포 전 보안 검토 필수",
     "MEDIUM", 6.0),
]

# ══════════════════════════════════════════════════════════════
# RELIABILITY GUARD — DORA 메트릭 연동 (그렘린 방식)
# ══════════════════════════════════════════════════════════════
RELIABILITY_PATTERNS: List[Tuple] = [
    (r"deployment_frequency.*(?:daily|hourly)|deployFreq.*high",
     "RELIABILITY-DORA-DEGRADE",
     "DORA 배포 빈도 임계 초과 — AI 코드 배포 후 장애 위험 증가",
     "HIGH", 7.0),
    (r"chaos.*test.*disabled|gremlin.*skip|reliability.*test.*false",
     "RELIABILITY-CHAOS-FAIL",
     "카오스 엔지니어링 테스트 비활성화 — 신뢰성 검증 미수행",
     "HIGH", 7.5),
    (r"error.rate.*[0-9]{2,}%|failure.rate.*0\.[3-9]|failure.rate.*[1-9]\.",
     "RELIABILITY-ERROR-RATE-HIGH",
     "서비스 오류율 임계값 초과 — AI 코드 품질 저하 징후",
     "HIGH", 7.8),
    (r"no.*circuit.breaker|circuitBreaker.*false|resilience4j.*disabled",
     "RELIABILITY-NO-CIRCUIT-BREAKER",
     "Circuit Breaker 미적용 — 연쇄 장애(Cascading Failure) 위험",
     "MEDIUM", 6.5),
    (r"timeout.*=\s*(?:0|None|null|undefined)(?!\w)",
     "RELIABILITY-NO-TIMEOUT",
     "API/서비스 호출 타임아웃 미설정 — 무한 대기 및 리소스 고갈",
     "MEDIUM", 6.2),
    (r"retry.*max.*(?:100|1000)|retry.*infinite|while.*True.*retry",
     "RELIABILITY-INFINITE-RETRY",
     "무한 재시도 로직 — 장애 증폭 및 DoS 유발 가능",
     "HIGH", 7.3),
]


class PlatformReliabilityGuard:
    """
    Agent-8: Platform & Reliability Guard
    v7.1 에이전트

    담당 도메인:
    1. GraphQL API 보안 감사 (아폴로 GraphQL MCP 방식)
    2. MCP API 오케스트레이션 보안
    3. Agent Runner 배포 보안 게이트 (넷리파이 방식)
    4. CI/CD AI 에이전트 최소 권한 (구글 Gemini CLI 방식)
    5. No-Code/Low-Code 플랫폼 보안
    6. SaaS 연동 보안 감사 (옵티디브 방식)
    7. Reliability Guard — DORA 메트릭 (그렘린 방식)
    8. 비기술 부서 Vibe Coding 가드레일 (코그니전트 방식)
    """

    AGENT_ID = "8"
    AGENT_NAME = "Platform & Reliability Guard"

    def analyze(
        self,
        content_map: Dict[str, str],
        scan_path: str,
        options: Dict,
    ) -> AgentResult:
        t0 = time.time()
        findings = []
        stats = {
            "graphql": 0, "mcp_orch": 0, "agent_runner": 0,
            "cicd_ai": 0, "nocode": 0, "saas": 0,
            "nontechteam": 0, "reliability": 0,
        }

        all_groups = [
            (GRAPHQL_PATTERNS, "graphql", "GraphQL API 보안"),
            (MCP_ORCHESTRATION_PATTERNS, "mcp_orch", "MCP 오케스트레이션 보안"),
            (AGENT_RUNNER_PATTERNS, "agent_runner", "Agent Runner 배포 보안"),
            (CICD_AI_PATTERNS, "cicd_ai", "CI/CD AI 에이전트 권한"),
            (NOCODE_PATTERNS, "nocode", "No-Code 플랫폼 보안"),
            (SAAS_PATTERNS, "saas", "SaaS 연동 보안"),
            (NONTECHTEAM_PATTERNS, "nontechteam", "비기술부서 가드레일"),
            (RELIABILITY_PATTERNS, "reliability", "신뢰성 엔지니어링"),
        ]

        for filepath, content in content_map.items():
            lang = self._detect_context(filepath)
            lines = content.splitlines()

            for pattern_group, stat_key, category in all_groups:
                for entry in pattern_group:
                    if entry is False:
                        continue
                    pattern, rule_id, desc, severity, cvss = entry
                    for i, line in enumerate(lines, 1):
                        if re.search(pattern, line, re.IGNORECASE | re.MULTILINE):
                            findings.append(self._make_finding(
                                filepath, i, line, rule_id, desc,
                                severity, cvss, category, lang
                            ))
                            stats[stat_key] += 1

        # 종료 코드 결정
        has_platform_critical = any(
            f["severity"] == "CRITICAL" and
            any(x in f["rule_id"] for x in ["GRAPHQL", "MCP", "AGENT-RUNNER", "CI-AI", "NOCODE", "SAAS"])
            for f in findings
        )
        has_reliability_fail = any("RELIABILITY" in f["rule_id"] for f in findings)

        if has_reliability_fail:
            exit_hint = 7
        elif has_platform_critical or stats["agent_runner"] > 0 or stats["nocode"] > 0:
            exit_hint = 6
        else:
            exit_hint = 0

        return AgentResult(
            agent_id=self.AGENT_ID,
            agent_name=self.AGENT_NAME,
            findings=findings,
            metadata={
                "stats": stats,
                "total": len(findings),
                "platform_domains": {
                    "graphql_api": stats["graphql"],
                    "mcp_orchestration": stats["mcp_orch"],
                    "agent_runner": stats["agent_runner"],
                    "cicd_ai": stats["cicd_ai"],
                    "nocode_platforms": stats["nocode"],
                    "saas_integration": stats["saas"],
                    "nontechteam": stats["nontechteam"],
                    "reliability_dora": stats["reliability"],
                },
            },
            elapsed=time.time() - t0,
            status=(
                "BLOCKED" if exit_hint >= 6 else
                "WARN" if len(findings) > 0 else "OK"
            ),
            exit_hint=exit_hint,
        )

    def _make_finding(
        self, filepath, line_no, line_content, rule_id,
        desc, severity, cvss, category, lang
    ) -> Dict:
        owasp_map = {
            "GRAPHQL": "A01:2025 - Broken Access Control",
            "MCP":     "A01:2025 - Broken Access Control",
            "AGENT":   "A05:2025 - Security Misconfiguration",
            "CI-AI":   "A05:2025 - Security Misconfiguration",
            "NOCODE":  "A02:2025 - Cryptographic Failures",
            "SAAS":    "A07:2025 - Identification and Authentication Failures",
            "NONTECH": "A05:2025 - Security Misconfiguration",
            "RELIABI": "A05:2025 - Security Misconfiguration",
        }
        owasp = next((v for k, v in owasp_map.items() if rule_id.startswith(k)), "A05:2025 - Security Misconfiguration")

        cwe_map = {
            "GRAPHQL": ["CWE-200", "CWE-285"],
            "MCP":     ["CWE-285", "CWE-532"],
            "AGENT":   ["CWE-653", "CWE-250"],
            "CI-AI":   ["CWE-250", "CWE-798"],
            "NOCODE":  ["CWE-798", "CWE-200"],
            "SAAS":    ["CWE-287", "CWE-798"],
            "NONTECH": ["CWE-653"],
            "RELIABI": ["CWE-400", "CWE-703"],
        }
        cwe = next((v for k, v in cwe_map.items() if rule_id.startswith(k)), ["CWE-200"])

        fid = hashlib.sha256(f"{filepath}:{line_no}:{rule_id}".encode()).hexdigest()[:12].upper()
        return {
            "rule_id": rule_id,
            "rule_name": f"[Agent-8/{category}] {desc}",
            "severity": severity,
            "confidence": "HIGH",
            "engine_tier": "L3-Agent8",
            "filepath": filepath,
            "line": line_no,
            "line_content": line_content.strip()[:120],
            "kisa_code": "KISA-5-01",
            "kisa_category": "보안 기능",
            "owasp_2025": owasp,
            "cwe_ids": cwe,
            "isms_p_control": "2.9.4",
            "message": f"[🛡️ Platform Guard] {desc}. 즉각적인 조치가 필요합니다.",
            "fix_guide": self._get_fix_guide(rule_id),
            "references": self._get_references(rule_id),
            "cvss_base": cvss,
            "status": "OPEN",
            "language": lang,
            "taint_path": [],
            "finding_id": f"FID-A8-{fid}",
            "agent": "Agent-8",
        }

    def _get_fix_guide(self, rule_id: str) -> str:
        guides = {
            "GRAPHQL-INTROSPECT": "프로덕션 환경에서 GraphQL Introspection을 비활성화하십시오. introspection: process.env.NODE_ENV !== 'production'",
            "GRAPHQL-DEPTH-UNLIMIT": "graphql-depth-limit 패키지를 사용하여 쿼리 깊이를 제한하십시오. depthLimit(10)",
            "GRAPHQL-NO-AUTH-CHECK": "각 Resolver에 @auth 지시어 또는 권한 미들웨어를 적용하십시오.",
            "AGENT-RUNNER-NO-GATE": "넷리파이 Agent Runner의 미리보기+승인 워크플로를 활성화하고 CRITICAL 취약점 게이트를 설정하십시오.",
            "AGENT-RUNNER-NO-REVIEW": "AI 에이전트 배포 시 Human-in-the-loop 검토 단계를 필수화하십시오.",
            "CI-AI-HARDCODE-KEY": "API 키를 제거하고 GitHub Actions Secrets 또는 WIF(Workload Identity Federation)를 사용하십시오.",
            "CI-AI-EXCESS-PERM": "GitHub Actions permissions를 최소화하십시오: contents: read, pull-requests: write",
            "CI-AI-UNPIN-ACTION": "GitHub Action 버전을 커밋 SHA로 고정하십시오: uses: actions/checkout@a5ac7e51b41094c92402da3b24376905139b0027",
            "NOCODE-ENV-PUBLIC-SECRET": "NEXT_PUBLIC_ 접두사 환경변수에는 시크릿을 절대 저장하지 마십시오. 서버사이드 전용 환경변수를 사용하십시오.",
            "NOCODE-CORS-WILDCARD": "CORS origin을 특정 도메인으로 제한하십시오: { origin: ['https://yourdomain.com'] }",
            "SAAS-STRIPE-KEY-EXPOSE": "Stripe 키를 즉시 무효화하고 환경변수(STRIPE_SECRET_KEY)로 이동하십시오.",
            "SAAS-OAUTH-NO-STATE": "OAuth 2.0 흐름에 state 파라미터를 추가하고 CSRF 토큰으로 검증하십시오.",
            "SAAS-WEBHOOK-UNVERIFIED": "Webhook 요청의 HMAC-SHA256 서명을 반드시 검증하십시오.",
            "RELIABILITY-NO-CIRCUIT-BREAKER": "Resilience4j(Java), PyBreaker(Python), cockatiel(Node.js)로 Circuit Breaker를 적용하십시오.",
            "RELIABILITY-NO-TIMEOUT": "모든 외부 API 호출에 적절한 타임아웃을 설정하십시오 (권장: 5~30초).",
            "NONTECHTEAM-PROD-DEPLOY": "비기술 부서 AI 생성 코드는 반드시 기술 검토자 승인 후 프로덕션 배포하십시오.",
        }
        return guides.get(rule_id, "보안팀과 협의하여 즉시 조치하십시오. NextSAST 가이드라인을 참조하십시오.")

    def _get_references(self, rule_id: str) -> List[str]:
        refs = {
            "GRAPHQL": ["https://owasp.org/Top10/2025/", "https://graphql.org/learn/security/"],
            "AGENT":   ["https://docs.netlify.com/agent-runners/security/", "https://owasp.org/Top10/2025/"],
            "CI-AI":   ["https://cloud.google.com/blog/products/identity-security/secure-your-use-of-third-party-tools-in-github-actions-with-workload-identity-federation", "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions"],
            "NOCODE":  ["https://owasp.org/Top10/2025/", "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"],
            "SAAS":    ["https://owasp.org/Top10/2025/", "https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html"],
            "RELIABI": ["https://dora.dev/", "https://www.gremlin.com/reliability/"],
            "MCP":     ["https://modelcontextprotocol.io/docs/concepts/security"],
        }
        prefix = next((k for k in refs if rule_id.startswith(k)), None)
        return refs.get(prefix, ["https://owasp.org/Top10/2025/"])

    def _detect_context(self, filepath: str) -> str:
        fp = filepath.lower()
        if any(x in fp for x in [".graphql", ".gql", "graphql", "schema"]):
            return "graphql"
        if any(x in fp for x in ["github/workflows", ".yml", ".yaml", "ci", "cd"]):
            return "iac"
        if any(x in fp for x in ["flutter", "dart", ".dart"]):
            return "flutter"
        if ".js" in fp or ".ts" in fp:
            return "javascript"
        if ".py" in fp:
            return "python"
        return "all"
