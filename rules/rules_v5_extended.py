"""
rules_v5_extended.py — NextSAST v7.1 확장 규칙 세트
GraphQL/MCP/AgentRunner/CICD/NoCode/SaaS/Reliability/Supply 150개+ 달성
"""
from typing import List, Dict

RULES_V5_EXT: List[Dict] = []

# ──────────────────────────────────────────────────────────
# 헬퍼: 규칙 빌더
# ──────────────────────────────────────────────────────────
def _r(rule_id, name, severity, cvss, patterns, kisa="KISA-5-01",
       owasp="A05:2025 - Security Misconfiguration", cwe=None,
       fix="보안팀과 협의하여 즉시 조치하십시오.", refs=None, category="보안",
       match_filter=None):
    rule = {
        "id": rule_id,
        "message": f"[{category}] {name}",
        "severity": severity,
        "confidence": "HIGH",
        "engine_tier": "L1",
        "languages": list(patterns.keys()),
        "metadata": {
            "kisa_code": kisa,
            "kisa_category": "보안 기능",
            "owasp_2025": owasp,
            "cwe_ids": cwe or ["CWE-200"],
            "isms_p_control": "2.9.4",
            "cvss_base": cvss,
            "fix_guide": fix,
            "references": refs or ["https://owasp.org/Top10/2025/"],
        },
        "patterns": patterns,
    }
    # 정규식이 맞은 뒤 문맥을 한 번 더 보는 필터(rules/match_filters.py). 이름으로만 부른다.
    if match_filter:
        rule["match_filter"] = match_filter
    return rule


# ══════════════════════════════════════════════════════════
# 1. GraphQL API 보안 (10개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("GRAPHQL-INTROSPECT-PROD",
       "GraphQL Introspection 프로덕션 공개 — 전체 스키마 노출",
       "CRITICAL", 9.1,
       {"python": [r"GRAPHQL_INTROSPECTION\s*=\s*True", r"introspection\s*=\s*True"],
        "javascript": [r"introspectionQuery.*true", r"introspection:\s*true"]},
       fix="프로덕션에서 introspection: process.env.NODE_ENV !== 'production' 설정",
       refs=["https://graphql.org/learn/security/"],
       category="GraphQL API 보안"),

    _r("GRAPHQL-DEPTH-UNLIMIT",
       "GraphQL 쿼리 깊이 제한 없음 — DoS 공격 가능",
       "HIGH", 7.3,
       {"javascript": [r"depthLimit\s*:\s*(?:null|undefined)", r"maxDepth\s*:\s*null"]},
       fix="graphql-depth-limit(10) 적용",
       category="GraphQL API 보안"),

    _r("GRAPHQL-BATCH-ATTACK",
       "GraphQL 배치 쿼리 무제한 — 병렬 DoS 가능",
       "HIGH", 7.5,
       {"javascript": [r"batching\s*:\s*true(?!.*limit)", r"allowBatchedHttpRequests\s*:\s*true"]},
       category="GraphQL API 보안"),

    _r("GRAPHQL-NO-RATE-LIMIT",
       "GraphQL API Rate Limit 미설정",
       "HIGH", 7.2,
       {"javascript": [r"ApolloServer\s*\((?![\s\S]{0,500}rateLimitDirective)"]},
       category="GraphQL API 보안"),

    _r("GRAPHQL-ALIAS-DOS",
       "GraphQL 별칭(Alias) 기반 DoS — 무한 별칭 허용",
       "HIGH", 7.8,
       {"javascript": [r"maxAliases\s*:\s*null", r"aliases\s*:\s*(?:undefined|Infinity)"]},
       category="GraphQL API 보안"),

    _r("GRAPHQL-UNAUTH-MUTATION",
       "GraphQL Mutation 인증 없음 — 미인증 상태 변경",
       "CRITICAL", 9.0,
       {"javascript": [r"Mutation.*resolver\s*\{(?![\s\S]{0,100}auth)"]},
       owasp="A01:2025 - Broken Access Control", cwe=["CWE-285"],
       category="GraphQL API 보안"),

    _r("GRAPHQL-GRAPHIQL-PROD",
       "GraphiQL IDE 프로덕션 활성화 — 쿼리 실행 노출",
       "MEDIUM", 5.5,
       {"javascript": [r"playground\s*:\s*true", r"graphiql.*:\s*true"]},
       category="GraphQL API 보안"),

    _r("GRAPHQL-BODY-UNVALIDATED",
       "GraphQL 쿼리 입력값 미검증 — Injection 위험",
       "HIGH", 8.1,
       # 검색 API 의 `req.body.query` 가 그대로 걸렸다(전수 14건). GraphQL 문맥을 함께 요구한다.
       {"javascript": [r"req\.body\.(?:query|variables|operationName)[^\n]*(?:graphql|operationName|variables|schema)",
                       r"request\.body\.(?:query|variables)[^\n]*(?:graphql|operationName|variables|schema)"]},
       owasp="A04:2025 - Injection", cwe=["CWE-20"],
       category="GraphQL API 보안"),

    _r("GRAPHQL-PERSISTED-UNVERIFIED",
       "GraphQL Persisted Query 서명 미검증",
       "HIGH", 7.0,
       # `cache.*query` 는 평범한 캐시 키(`cacheKey = ...`)를 걸었다 — APQ 설정 자리만 본다.
       {"javascript": [r"persistedQueries\s*(?:\(|:)\s*(?:true|\{)(?![^\n]*(?:allowlist|allowList|hmac))",
                       r"extensions\s*:\s*\{[^\n]*persistedQuery"]},
       category="GraphQL API 보안"),

    _r("GRAPHQL-SCHEMA-EXPOSE",
       "GraphQL 스키마 파일 직접 노출",
       "MEDIUM", 5.8,
       {"all": [r"printSchema.*res\.send", r"getIntrospectionQuery.*json"]},
       category="GraphQL API 보안"),
]

# ══════════════════════════════════════════════════════════
# 2. MCP 오케스트레이션 보안 (5개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("MCP-TOOL-WILDCARD",
       "MCP 도구 와일드카드 허용 — 전체 도구 무제한 접근",
       "CRITICAL", 9.1,
       {"all": [r'allowedTools.*\*', r'"tools".*"scope".*"all"']},
       cwe=["CWE-285", "CWE-250"], category="MCP 오케스트레이션 보안"),

    _r("MCP-NO-AUDIT-LOG",
       "MCP API 호출 감사 로그 없음 — 에이전트 행동 추적 불가",
       "HIGH", 7.5,
       # `server.tool(` 마다 1건이라 도구 34개 → 34건이었다(2026-12-17 파일럿).
       # 파일 단위 신호로 본다 — 감사 로그가 파일 어딘가에 있으면 통과, 없으면 1건.
       {"python": [r"@mcp\.tool", r"\b(?:server|mcp)\.tool\s*\("],
        "javascript": [r"\b(?:server|mcp)\.tool\s*\("]},
       cwe=["CWE-532"], category="MCP 오케스트레이션 보안", match_filter="mcp_audit_log"),

    _r("MCP-DATA-EXFIL",
       "MCP 도구 외부 데이터 전송 — 데이터 유출 위험",
       "CRITICAL", 9.5,
       {"python": [r"mcp.*tool.*requests\.post.*http"],
        "javascript": [r"server\.tool.*fetch.*(?:evil|attacker)"]},
       cwe=["CWE-200", "CWE-532"], category="MCP 오케스트레이션 보안"),

    _r("MCP-FS-WRITE",
       "MCP 파일시스템 쓰기 권한 — 임의 파일 수정 가능",
       "HIGH", 8.2,
       {"all": [r"filesystem.*write.*true", r"mcp.*permission.*write.*filesystem"]},
       cwe=["CWE-732"], category="MCP 오케스트레이션 보안"),

    _r("MCP-CMD-EXEC",
       "MCP 명령 실행 권한 — 임의 시스템 명령 실행",
       "CRITICAL", 9.8,
       {"all": [r"execute.*command.*mcp", r"allowShellExecution.*true"]},
       owasp="A04:2025 - Injection", cwe=["CWE-78"],
       category="MCP 오케스트레이션 보안"),
]

# ══════════════════════════════════════════════════════════
# 3. Agent Runner 배포 보안 (4개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("AGENT-RUNNER-GATE-BYPASS",
       "Agent Runner 보안 게이트 우회 — CRITICAL 포함 자동 배포",
       "CRITICAL", 9.0,
       {"all": [r"bypass.*security.*gate", r"skip.*sast.*gate"]},
       cwe=["CWE-653"], fix="Agent Runner 보안 게이트를 필수화하고 CRITICAL 차단 정책을 설정하십시오.",
       refs=["https://docs.netlify.com/agent-runners/security/"],
       category="Agent Runner 배포 보안"),

    _r("AGENT-RUNNER-PREVIEW-SKIP",
       "Agent Runner 미리보기 단계 생략 — 프로덕션 무검증 배포",
       "HIGH", 8.2,
       {"all": [r"no.?preview.*deploy", r"bypass.*preview"]},
       cwe=["CWE-653"], category="Agent Runner 배포 보안"),

    _r("AGENT-RUNNER-EXCESS-SCOPE",
       "Agent Runner 과도한 파일시스템 범위 — 최소 권한 위반",
       "HIGH", 7.8,
       {"all": [r"agentPermissions.*all.*true", r"runner.*scope.*filesystem.*write"]},
       cwe=["CWE-250"], category="Agent Runner 배포 보안"),

    _r("AGENT-RUNNER-NO-HUMLOOP",
       "Agent Runner Human-in-the-loop 없음 — 자율 배포",
       "HIGH", 8.5,
       {"python": [r"auto_deploy.*production\s*=\s*True"],
        "javascript": [r"autoDeployProd\s*:\s*true"]},
       cwe=["CWE-1419"], category="Agent Runner 배포 보안"),
]

# ══════════════════════════════════════════════════════════
# 4. CI/CD AI 에이전트 권한 (4개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("CI-AI-WIF-MISSING",
       "CI/CD AI 에이전트 WIF 미적용 — API 키 직접 사용",
       "HIGH", 8.5,
       {"iac": [r"GOOGLE_APPLICATION_CREDENTIALS\s*=\s*.*\.json",
                r"gcloud auth activate-service-account.*key-file"]},
       fix="WIF(Workload Identity Federation) 또는 OIDC로 API 키 없는 인증을 구성하십시오.",
       refs=["https://cloud.google.com/iam/docs/workload-identity-federation"],
       category="CI/CD AI 에이전트 권한"),

    _r("CI-AI-SECRET-SCAN-SKIP",
       "CI/CD 파이프라인 시크릿 스캔 단계 없음",
       # 2026-12-17 5차 — 171룰 기준선 전환을 앞두고 HIGH → MEDIUM. 시크릿 스캔 단계가
       # 없는 워크플로는 "유출"이 아니라 "유출을 잡을 장치가 없다"는 예방 격차다.
       # 파일당 1건으로 이미 좁혀 두었고(run_org_scan.py 전수 102건), HIGH 로 두면
       # 171룰 전환의 HIGH 증가분 대부분을 이 예방 룰이 차지한다.
       "MEDIUM", 5.5,
       # L1 은 줄 단위로 매칭하므로 부정형 전방 탐색은 같은 줄만 본다 → 모든 `steps:` 가 걸렸다.
       # 파일 전체를 보는 필터(ci_secret_scan)로 옮겼다.
       {"iac": [r"^\s*(?:-\s+)?steps:\s*$"]},
       category="CI/CD AI 에이전트 권한", match_filter="ci_secret_scan"),

    _r("CI-AI-SAST-BYPASS",
       "CI/CD SAST 단계 우회 — 보안 스캔 없이 배포",
       "CRITICAL", 9.0,
       {"iac": [r"skip.*sast", r"disable.*security.*scan", r"no.*scan.*deploy"]},
       owasp="A08:2025 - Software and Data Integrity Failures",
       category="CI/CD AI 에이전트 권한"),

    _r("CI-AI-OVER-SCOPE",
       "CI/CD AI 에이전트 과도한 권한 — write-all",
       "HIGH", 8.0,
       {"iac": [r"permissions:\s*write-all", r"GITHUB_TOKEN.*write.*all"]},
       cwe=["CWE-250"], category="CI/CD AI 에이전트 권한"),
]

# ══════════════════════════════════════════════════════════
# 5. No-Code 플랫폼 보안 추가 (10개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("NOCODE-FF-APIKEY",
       "FlutterFlow 생성 코드 API 키 클라이언트 노출",
       "CRITICAL", 9.5,
       {"all": [r"FFAppState\.apiKey\s*=", r"flutterflow.*apiKey.*[a-zA-Z0-9]{20,}"]},
       owasp="A02:2025 - Cryptographic Failures", cwe=["CWE-798"],
       category="No-Code 플랫폼 보안"),

    _r("NOCODE-SUPABASE-ANON",
       "Supabase Anon Key 클라이언트 하드코딩 — RLS 없으면 전체 접근",
       "HIGH", 8.5,
       {"javascript": [r"supabase\.createClient.*eyJ", r"SUPABASE_ANON_KEY\s*=.*eyJ"]},
       owasp="A02:2025 - Cryptographic Failures", cwe=["CWE-798"],
       category="No-Code 플랫폼 보안"),

    _r("NOCODE-FIREBASE-RULES",
       "Firebase 보안 규칙 없음 — 전체 읽기/쓰기 허용",
       "CRITICAL", 9.8,
       {"all": [r'"\.read".*true', r'"\.write".*true',
                r"allow\s+read,\s*write:\s*if\s+true"]},
       owasp="A01:2025 - Broken Access Control", cwe=["CWE-285"],
       category="No-Code 플랫폼 보안"),

    _r("NOCODE-ZAPIER-WEBHOOK",
       "Zapier Webhook URL 하드코딩 — 무단 트리거 가능",
       "HIGH", 7.5,
       {"all": [r"hooks\.zapier\.com/hooks/catch/[0-9a-z/]+"]},
       cwe=["CWE-798"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-MAKE-WEBHOOK",
       "Make(Integromat) Webhook 인증 없음",
       "HIGH", 7.5,
       {"all": [r"hook\.eu1\.make\.com", r"hook\.us1\.make\.com"]},
       cwe=["CWE-306"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-AIRTABLE-KEY",
       "Airtable API 키 하드코딩",
       "HIGH", 8.5,
       {"all": [r"AIRTABLE_API_KEY\s*=.*key[a-zA-Z0-9]{14}",
                r"airtable.*apiKey.*key[a-zA-Z0-9]{14}"]},
       cwe=["CWE-798"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-NOTION-SECRET",
       "Notion Integration Secret 하드코딩",
       "HIGH", 8.0,
       {"all": [r"NOTION_SECRET\s*=.*secret_[a-zA-Z0-9]{43}",
                r"notion.*auth.*secret_[a-zA-Z0-9]{43}"]},
       cwe=["CWE-798"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-BOLT-BACKEND",
       "Bolt.new 생성 백엔드 — 인증 없는 API 엔드포인트",
       "HIGH", 8.0,
       {"javascript": [r"webcontainer.*api(?!.*authenticate)"]},
       owasp="A07:2025 - Identification and Authentication Failures",
       cwe=["CWE-306"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-APPWRITE-ADMIN",
       "Appwrite Admin API 키 클라이언트 노출",
       "CRITICAL", 9.8,
       {"javascript": [r"new Client\(\).*setKey.*[a-zA-Z0-9]{40,}"]},
       cwe=["CWE-798"], category="No-Code 플랫폼 보안"),

    _r("NOCODE-RETOOL-EMBED",
       "Retool Embed Secret 노출",
       "HIGH", 7.8,
       {"all": [r"RETOOL_EMBED_SECRET\s*=.*[a-zA-Z0-9]{20,}"]},
       cwe=["CWE-798"], category="No-Code 플랫폼 보안"),
]

# ══════════════════════════════════════════════════════════
# 6. SaaS 연동 보안 (10개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("SAAS-TWILIO-KEY",
       "Twilio API Key 하드코딩 — SMS/통화 무단 사용",
       "HIGH", 8.5,
       # `AC[a-z0-9]{32}` 는 lockfile `integrity` base64 안에서도 걸렸다(2026-12-17 파일럿 13건).
       # Account SID 는 `AC` + 32자리 **16진수**이고, 값으로 쓰이는 자리(따움표·할당)만 본다.
       {"all": [r"(?:accountSid|account_sid|TWILIO_ACCOUNT_SID)\s*[:=]\s*['\"]?AC[0-9a-f]{32}\b",
                r"['\"]AC[0-9a-f]{32}['\"]"]},
       owasp="A07:2025 - Identification and Authentication Failures",
       cwe=["CWE-798"], category="SaaS 연동 보안", match_filter="literal_secret"),

    _r("SAAS-SENDGRID-KEY",
       "SendGrid API Key 하드코딩",
       "HIGH", 8.0,
       {"all": [r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-SLACK-TOKEN",
       "Slack Bot Token 하드코딩",
       "HIGH", 8.5,
       {"all": [r"xoxb-[0-9]{11}-[0-9]{11}-[a-zA-Z0-9]{24}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-AWS-ACCESS-KEY",
       "AWS Access Key ID 하드코딩 — 클라우드 무단 접근",
       "CRITICAL", 9.8,
       {"all": [r"AKIA[0-9A-Z]{16}", r"aws_access_key_id\s*=.*AKIA"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-GITHUB-TOKEN",
       "GitHub Personal Access Token 하드코딩",
       "CRITICAL", 9.5,
       {"all": [r"ghp_[a-zA-Z0-9]{36}", r"github_pat_[a-zA-Z0-9_]{82}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-GOOGLE-API-KEY",
       "Google API Key 하드코딩 — 서비스 남용 가능",
       "HIGH", 8.0,
       {"all": [r"AIza[0-9A-Za-z_-]{35}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-DISCORD-WEBHOOK",
       "Discord Webhook URL 하드코딩",
       "MEDIUM", 6.5,
       {"all": [r"discord\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-AZURE-STORAGE",
       "Azure Storage Connection String 하드코딩",
       "CRITICAL", 9.5,
       {"all": [r"DefaultEndpointsProtocol=https;AccountName=",
                r"AccountKey=[a-zA-Z0-9+/=]{88}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-OKTA-TOKEN",
       "Okta API Token 하드코딩 — 사용자 관리 무단 접근",
       "CRITICAL", 9.8,
       {"all": [r"OKTA_TOKEN\s*=.*[a-zA-Z0-9_-]{40,}",
                r"okta.*ssws [a-zA-Z0-9_-]{40,}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),

    _r("SAAS-HUBSPOT-PRIVATE",
       "HubSpot Private App Token 하드코딩",
       "HIGH", 8.5,
       {"all": [r"pat-[a-z]{2}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"]},
       cwe=["CWE-798"], category="SaaS 연동 보안"),
]

# ══════════════════════════════════════════════════════════
# 7. 신뢰성 엔지니어링/DORA (5개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("RELIABILITY-NO-HEALTH-CHECK",
       "헬스체크 엔드포인트 없음 — 서비스 장애 감지 불가",
       "MEDIUM", 6.0,
       {"python": [r"Flask\(__name__\)(?![\s\S]{0,1000}/health|[\s\S]{0,1000}/ping)"],
        "javascript": [r"express\(\)(?![\s\S]{0,1000}/health|[\s\S]{0,1000}/ping)"]},
       category="신뢰성 엔지니어링"),

    _r("RELIABILITY-NO-OBSERVABILITY",
       "분산 추적(Tracing) 미적용 — 장애 원인 분석 불가",
       "MEDIUM", 5.5,
       {"python": [r"from flask import Flask(?![\s\S]{0,500}opentelemetry)"],
        "javascript": [r"express\(\)(?![\s\S]{0,500}opentelemetry)"]},
       category="신뢰성 엔지니어링"),

    _r("RELIABILITY-DEPLOY-NO-ROLLBACK",
       "배포 롤백 전략 없음 — 장애 시 복구 불가",
       "HIGH", 7.0,
       # `deploy:` job 마다 1건이었다 — 워크플로 파일에 롤백 경로가 없을 때만 1건.
       {"iac": [r"^\s*deploy:|\bkubectl\s+apply\b"]},
       category="신뢰성 엔지니어링", match_filter="deploy_rollback"),

    _r("RELIABILITY-NO-GRACEFUL-SHUTDOWN",
       "Graceful Shutdown 미구현 — 배포 중 요청 유실",
       "MEDIUM", 6.5,
       # CLI 스크립트의 `process.exit(1)` 는 정상 종료다 — 서버를 띄우는 파일에서만 본다.
       {"python": [r"app\.run\s*\((?![\s\S]{0,200}SIGTERM)"],
        "javascript": [r"process\.exit\s*\(\s*[01]\s*\)(?!.*server\.close)"]},
       category="신뢰성 엔지니어링", match_filter="server_process"),

    _r("RELIABILITY-ERROR-BUDGET-MISS",
       "Error Budget 모니터링 없음 — SLO 위반 감지 불가",
       "MEDIUM", 5.0,
       # `slo` 가 `linkSlots`·`isLoading`, `target` 이 `links[ref] = target` 안에서 걸렸다.
       {"all": [r"\bslo\b[^\n]*\btarget\b(?![^\n]*error[._-]?budget)",
                r"error[._-]?rate[^\n]*threshold(?![^\n]*alert|[^\n]*budget)"]},
       category="신뢰성 엔지니어링"),
]

# ══════════════════════════════════════════════════════════
# 8. 공급망/SBOM/AIBOM 보안 (5개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("SBOM-NO-LOCKFILE",
       "의존성 잠금 파일 없음 — 공급망 재현성 보장 불가",
       "HIGH", 7.5,
       # CI·Dockerfile·requirements 안의 `pip install` 을 파일당 1건으로 본다
       # (2026-12-17 파일럿: workflows 의 `pip install` 줄마다 1건).
       {"iac": [r"pip\s+install(?![^\n]*(?:==|--hash|\s-r\s))"]},
       owasp="A06:2025 - Vulnerable Components", cwe=["CWE-1357"],
       category="공급망/SBOM 보안", match_filter="ci_unpinned_install"),

    _r("SBOM-UNPINNED-DOCKER",
       "Docker 이미지 태그 미고정 — 공급망 오염 위험",
       "HIGH", 8.0,
       {"iac": [r"FROM\s+\w[^:\n]+:(?:latest|stable|current)\b",
                r"FROM\s+[a-zA-Z0-9][a-zA-Z0-9._-]+\s*$"]},
       owasp="A06:2025 - Vulnerable Components", cwe=["CWE-1357"],
       category="공급망/SBOM 보안"),

    _r("AIBOM-AI-UNREGISTERED",
       "AIBOM 미등록 AI 모델 직접 로드 — AI 공급망 가시성 없음",
       "HIGH", 7.5,
       {"python": [r"from_pretrained\s*\(", r"torch\.load\s*\(.*\.(?:pt|pth|bin)"]},
       owasp="A06:2025 - Vulnerable Components", cwe=["CWE-1357"],
       category="공급망/SBOM 보안"),

    _r("SBOM-TYPOSQUAT",
       "타이포스쿼팅 패키지 의심 — 악성 패키지 설치 위험",
       "CRITICAL", 9.5,
       {"iac": [r"pip install.*(?:requets|reqeusts|panads|djnago|falsk)",
                r"npm install.*(?:lodahs|expres|reacts|angualr)"]},
       owasp="A06:2025 - Vulnerable Components", cwe=["CWE-506"],
       category="공급망/SBOM 보안"),

    _r("SBOM-LICENSE-CONFLICT",
       "GPL/AGPL 라이선스 충돌 — 상용 소프트웨어 법적 위험",
       "MEDIUM", 5.0,
       # 2026-12-17 파일럿 43건 전부가 lockfile 의존성 줄이었다. 게다가 `LGPL-3.0` 이
       # `GPL-3.0` 부분 문자열로 걸렸다. 우리가 **선언한** 라이선스만, 잠금 파일 제외로 본다.
       {"iac": [r'"license"\s*:\s*"(?:A?GPL-3\.0)',
                r"^\s*license\s*=\s*['\"]A?GPL-3\.0",
                r'"license"\s*:\s*"GNU General Public']},
       category="공급망/SBOM 보안", match_filter="dependency_manifest"),
]

# ══════════════════════════════════════════════════════════
# 9. 비기술부서 Vibe Coding 가드레일 (3개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("NONTECHTEAM-HARDCODE-PROD-DB",
       "비기술 부서 생성코드 프로덕션 DB 직접 연결",
       "CRITICAL", 9.8,
       {"python": [r"DB_HOST\s*=.*prod(?:uction)?[-.]",
                   r"DATABASE_URL.*prod.*direct"],
        "javascript": [r"DATABASE_URL.*prod.*:5432",
                       r"mongodb.*prod.*direct"]},
       owasp="A02:2025 - Cryptographic Failures", cwe=["CWE-798"],
       category="비기술부서 Vibe Coding 가드레일"),

    _r("NONTECHTEAM-NO-INPUT-VALID",
       "비기술 부서 Vibe 코드 — 입력 검증 없는 API",
       "HIGH", 8.0,
       # 2026-12-17 전수: `req\.body\.\w+` 한 줄이 곧 '검증 없음'이라 177건이 나왔다.
       # 값이 **위험한 자리**(쿼리·실행·HTML)로 바로 들어가는 줄만 본다.
       {"python": [r"(?:execute|executemany|text|raw)\s*\([^)\n]*request\.(?:args|form|json)\.get",
                  r"(?:os\.system|subprocess\.\w+|eval)\s*\([^)\n]*request\.(?:args|form|json)"],
        "javascript": [r"(?:query|execute|exec|eval|execSync|spawn|innerHTML|insertAdjacentHTML|document\.write)"
                      r"\s*[=(]\s*[^;\n]*req\.body\.\w+",
                      r"res\.(?:send|json)\s*\(\s*req\.body"]},
       owasp="A04:2025 - Injection", cwe=["CWE-20"],
       category="비기술부서 Vibe Coding 가드레일"),

    _r("NONTECHTEAM-PII-LOG",
       "비기술 부서 생성코드 PII 로그 출력 — 개인정보 노출",
       "HIGH", 8.5,
       {"python": [r"print\s*\(.*(?:password|ssn|credit_card)",
                   r"logging\.(?:info|debug).*(?:password|ssn)"],
        "javascript": [r"console\.log\s*\(.*(?:password|ssn|creditCard)"]},
       owasp="A02:2025 - Cryptographic Failures", cwe=["CWE-200", "CWE-532"],
       category="비기술부서 Vibe Coding 가드레일"),
]

# ══════════════════════════════════════════════════════════
# 10. 예측형 컴플라이언스 L1 규칙 (4개)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("PREDICT-KISA-TODO",
       "KISA 보안 미완성 주석 — 위반 가능성 높음",
       "MEDIUM", 5.0,
       {"all": [r"(?:TODO|FIXME|HACK).*(?:security|auth|inject|sql|xss)",
                r"#\s*SECURITY.*TODO"]},
       category="예측형 컴플라이언스"),

    _r("PREDICT-ISMS-WEAK-LOGGING",
       "ISMS-P 감사 로그 불충분 — 심사 미달 위험",
       "MEDIUM", 5.5,
       {"python": [r"logging\.debug\s*\(.*password(?!.*mask)"],
        "javascript": [r"console\.log\s*\(.*(?:login|auth)(?!.*logger)"]},
       category="예측형 컴플라이언스"),

    _r("PREDICT-CC-AUDIT-DISABLE",
       "CC인증 감사 비활성화 위험",
       "HIGH", 7.0,
       # `audit.*=.*False` 는 `ensure_ascii=False`·`deep: bool = False` 까지 잡았다(전수 8건).
       {"all": [r"['\"]?audit[_-]?(?:enabled|enabled_flag|logging|log|trail)\w*['\"]?\s*[:=]\s*['\"]?(?:false|False|off|disabled|none)\b"]},
       category="예측형 컴플라이언스"),

    _r("PREDICT-SHADOW-RAPID",
       "Shadow AI 급격한 확산 위험",
       "MEDIUM", 6.0,
       {"all": [r"pip install.*(?:openai|langchain|groq|llama|crewai)",
                r"npm install.*(?:openai|langchain|ai-sdk)"]},
       category="예측형 컴플라이언스"),
]

# ══════════════════════════════════════════════════════════
# 11. KISA 나머지 항목 완전 구현 (KISA-1-04 ~ KISA-6-06)
# ══════════════════════════════════════════════════════════
RULES_V5_EXT += [
    _r("KR-GOV-KISA-1-04-CMD-001","운영체제 명령어 삽입 — OS Command Injection","CRITICAL",9.8,
       {"python":[r"os\.system\s*\(.*(?:request|input|user|param)",
                  r"subprocess\.(?:call|run|Popen).*shell\s*=\s*True.*(?:request|input)",
                  r"os\.popen\s*\(.*(?:request|user|input)"],
        "javascript":[r"exec\s*\(.*(?:req\.|request\.|user|input)",
                       r"execSync\s*\(.*(?:req\.|request\.|user)"],
        "php":[r"system\s*\(\s*\$_(?:GET|POST|REQUEST)",r"exec\s*\(\s*\$_(?:GET|POST)"]},
       owasp="A04:2025 - Injection",cwe=["CWE-78"],
       fix="외부 입력으로 OS 명령을 실행하지 마십시오. subprocess 사용 시 shell=False로 인자 리스트로 전달하십시오.",
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-1-05-LDAP-001","LDAP 삽입 취약점 — LDAP 쿼리에 외부 입력 삽입","HIGH",8.8,
       {"java":[r"DirContext.*search.*\+.*(?:request|param|user|input)",
                r"LdapTemplate.*find.*\+.*(?:request|user)"],
        "python":[r"ldap.*search.*filter.*%.*(?:request|user|input)"]},
       owasp="A04:2025 - Injection",cwe=["CWE-90"],
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-1-06-XPATH-001","XPath 삽입 취약점 — XPath 쿼리에 외부 입력 삽입","HIGH",8.5,
       {"java":[r"XPathExpression.*compile.*\+.*(?:request|user|input)",
                r"xpath.*evaluate.*\+.*(?:request|param)"],
        "python":[r"lxml.*xpath\s*\(.*%.*(?:request|user|input)"]},
       owasp="A04:2025 - Injection",cwe=["CWE-643"],
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-1-07-HTTP-SPLIT","HTTP 응답 분할 — CRLF 삽입을 통한 헤더 조작","HIGH",7.5,
       {"java":[r"response\.setHeader.*(?:request|user|input)",
                r"response\.addHeader.*\+.*(?:request|user)"],
        "python":[r"response\[.*\]\s*=.*(?:request|user|input).*(?:\\r|\\n)"],
        "javascript":[r"res\.setHeader\s*\(.*(?:req\.|user|input)"]},
       owasp="A03:2025 - Injection",cwe=["CWE-113"],
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-1-08-REDIRECT","적절하지 않은 URL 리다이렉트 — Open Redirect","HIGH",7.4,
       {"python":[r"redirect\s*\(.*(?:request\.args|request\.form|user_input)",
                  r"HttpResponseRedirect\s*\(.*(?:GET|POST|request)"],
        "javascript":[r"res\.redirect\s*\(.*(?:req\.query|req\.body|req\.params)",
                       r"window\.location.*=.*(?:req\.|user|input)"],
        "java":[r"sendRedirect\s*\(.*(?:request\.getParameter|user|input)"]},
       owasp="A01:2025 - Broken Access Control",cwe=["CWE-601"],
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-1-09-XXLIMIT","XML 외부 엔티티(XXE) 취약점","HIGH",8.2,
       {"java":[r"DocumentBuilderFactory\.newInstance\(\)(?![\s\S]{0,200}setFeature.*XMLConstants)",
                r"SAXParserFactory.*newInstance\(\)(?![\s\S]{0,200}setFeature)"],
        "python":[r"etree\.parse\s*\((?!.*defusedxml)",
                  r"xml\.etree\.ElementTree\.parse(?!.*defused)"]},
       owasp="A05:2025 - Security Misconfiguration",cwe=["CWE-611"],
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-2-01-CRYPTO-WEAK","취약한 암호화 알고리즘 사용 — MD5/SHA1/DES/RC4","HIGH",7.5,
       {"python":[r"hashlib\.(?:md5|sha1)\s*\(",r"Crypto\.Cipher\.DES",
                  r"from Crypto\.Hash import MD5"],
        "java":[r"MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']",
                r"MessageDigest\.getInstance\s*\(\s*[\"']SHA-1[\"']",
                r"Cipher\.getInstance\s*\(\s*[\"']DES"],
        "javascript":[r"crypto\.createHash\s*\(\s*[\"']md5[\"']",
                       r"crypto\.createHash\s*\(\s*[\"']sha1[\"']"]},
       owasp="A02:2025 - Cryptographic Failures",cwe=["CWE-327","CWE-328"],
       fix="SHA-256 이상의 강력한 해시 알고리즘과 AES-256을 사용하십시오.",
       # 식별자·중복제거용 해시(`hashlib.sha1(slug)[:8]`)는 LOW, 인증·서명·무결성 자리는 HIGH.
       match_filter="weak_hash_context",
       category="KISA 암호화"),

    _r("KR-GOV-KISA-2-02-HARDCODED-KEY","하드코딩된 암호화 키 — 키 노출로 암호화 무력화","CRITICAL",9.8,
       {"python":[r"key\s*=\s*b?[\"'][a-zA-Z0-9+/=]{16,}[\"']",
                  r"SECRET_KEY\s*=\s*[\"'][a-zA-Z0-9!@#$%^&*]{8,}[\"'](?!.*env|.*getenv)"],
        "java":[r"SecretKeySpec\s*\(\s*[\"'][a-zA-Z0-9]{16,}[\"']\.getBytes",
                r"new SecretKeySpec\s*\(\s*\""],
        "javascript":[r"createCipheriv\s*\(.*[\"'][a-zA-Z0-9]{16,}[\"']"]},
       owasp="A02:2025 - Cryptographic Failures",cwe=["CWE-321","CWE-798"],
       category="KISA 암호화"),

    _r("KR-GOV-KISA-2-03-RAND-WEAK","예측 가능한 난수 생성 — 보안 목적에 안전하지 않은 난수 사용","HIGH",7.5,
       {"python":[r"random\.(?:random|randint|randrange|choice|choices|shuffle|uniform|getrandbits|sample)\s*\(",
                  r"random\.Random\s*\("],
        "java":[r"new Random\s*\(\s*\)",
                r"Math\.random\(\).*(?:token|key|password|nonce)"],
        "javascript":[r"Math\.random\(\)[^;\n]*(?:token|key|password|nonce|session|otp|coupon)"]},
       owasp="A02:2025 - Cryptographic Failures",cwe=["CWE-330","CWE-338"],
       fix="secrets.token_hex() (Python), SecureRandom (Java), crypto.randomBytes() (Node.js)를 사용하십시오.",
       # `import random` 한 줄만으로는 취약이 아니다(2026-12-17 파일럿 10건). 사용 자리를 보고,
       # 보안 목적이 아니면 LOW 로 내린다(2-09-RAND-001 과 같은 훅).
       match_filter="rand_security_context",
       category="KISA 암호화"),

    _r("KR-GOV-KISA-3-01-MISSING-AUTH","인증 없는 중요 기능 — 인증 우회로 중요 기능 접근","CRITICAL",9.8,
       {"java":[r"@RequestMapping\s*\(.*\)(?![\s\S]{0,100}@PreAuthorize|[\s\S]{0,100}@Secured|[\s\S]{0,100}hasRole)"],
        "python":[r"@app\.route\s*\(.*admin.*\)(?![\s\S]{0,50}@login_required|[\s\S]{0,50}@admin)"]},
       owasp="A07:2025 - Identification and Authentication Failures",cwe=["CWE-306"],
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-3-02-WEAK-SESSION","취약한 세션 관리 — 예측 가능한 세션 ID 또는 세션 고정 공격","HIGH",8.0,
       {"python":[r"app\.secret_key\s*=\s*[\"'][a-zA-Z0-9]{1,15}[\"']",
                  r"session\[.*\]\s*=.*(?!.*regenerate|.*rotate)"],
        "javascript":[r"secret:\s*[\"'][a-zA-Z0-9]{1,15}[\"']",
                       r"resave:\s*true|saveUninitialized:\s*true"],
        "java":[r"HttpSession.*getId\(\).*(?:token|key|auth)"]},
       owasp="A07:2025 - Identification and Authentication Failures",cwe=["CWE-384","CWE-330"],
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-3-03-MISSING-AUTHZ","불충분한 인가 — 수평/수직 권한 상승 가능","CRITICAL",9.0,
       {"python":[r"user_id\s*=\s*request\.(?:args|form|json)\.get",
                  r"document\s*=\s*db\.find\s*\(.*user_id"],
        "javascript":[r"userId\s*=\s*req\.(?:query|body|params)\.userId",
                       r"findById\s*\(\s*req\.(?:query|body|params)"]},
       owasp="A01:2025 - Broken Access Control",cwe=["CWE-285","CWE-639"],
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-3-04-CSRF","크로스 사이트 요청 위조(CSRF) — CSRF 토큰 없음","HIGH",8.0,
       # `app\.post\(.*(?![^\n]{0,50}csrf)` 는 `.*` 가 줄을 다 먹은 뒤라 항상 참 → POST 라우트 45건.
       # 라우트 줄만 잡고, 파일 어디에도 CSRF 방어가 없을 때 파일당 1건만 남긴다(csrf_guard).
       {"python":[r"@app\.route\s*\([^)\n]*methods[^)\n]*POST"],
        "javascript":[r"\b(?:app|router)\s*\.\s*post\s*\("]},
       owasp="A01:2025 - Broken Access Control",cwe=["CWE-352"],
       category="KISA 보안 기능", match_filter="csrf_guard"),

    _r("KR-GOV-KISA-4-01-ERROR-INFO","오류 메시지를 통한 정보 노출 — 스택 트레이스·DB 오류 노출",
       # 2026-12-17 5차 — 171룰 기준선 전환을 앞두고 HIGH → MEDIUM. 탐지는 그대로 두고
       # 심각도만 내린다(run_org_scan.py 전수 298건). 담긴 값은 대부분 `str(e)`·`err.message`
       # 한 줄로, 스택 트레이스·DB 접속 문자열·환경변수가 통째로 나가는 경우는 아니다.
       "MEDIUM",5.5,
       {"python":[r"return.*traceback|return.*str\(e\)|except.*return.*exception",
                  r"app\.run\s*\(.*debug\s*=\s*True"],
        "javascript":[r"res\.json\s*\(\s*\{\s*error:\s*err\.message",
                       r"res\.send\s*\(\s*err\.stack",
                       # 2026-12-17 파일럿 7,152건의 원인: `console\.error.*req|res` 는
                       # `(console.error.*req)|(res)` 로 읽혀 **res 가 들어간 아무 줄**
                       # (results·preset·address·aria-pressed)이 걸렸다. 요청·응답 객체를
                       # 통째로 찍는 줄만 보도록 단어 경계를 넣는다.
                       r"console\.(?:error|warn)\s*\([^)\n]*\b(?:req|res)\b"
                       r"(?!\s*\.\s*(?:status|statusText|ok)\b)"]},
       owasp="A05:2025 - Security Misconfiguration",cwe=["CWE-209","CWE-200"],
       # KISA-4-01 은 "HTTP 응답에 오류 상세가 실리는 것"을 본다. CLI 수집기·리포터가
       # 콘솔/HTML 로 예외를 보여 주는 것은 새는 것이 아니다(2026-12-17 5차 자기탐지 228건).
       match_filter="http_error_response",
       category="KISA 에러 처리"),

    _r("KR-GOV-KISA-4-02-SENSITIVE-LOG","민감 정보 로그 기록 — 패스워드·PII 평문 로그","HIGH",8.0,
       {"python":[r"logging\.\w+\s*\([^)\n]*(?:password|passwd|credit_card|ssn|secret_key|api_secret|client_secret|access_token)",
                  r"print\s*\([^)\n]*(?:password|passwd|secret_key|api_secret|client_secret)"],
        "java":[r"log\.\w+\s*\([^)\n]*(?:password|passwd|ssn|secret_key|client_secret)",
                r"System\.out\.print[^\n]*(?:password|secret_key|client_secret)"],
        # 2026-12-17 파일럿 5건: `{secret}`(비밀기록물 건수 변수)을 총찍는 운영 스크립트가 걸렸다.
        # 자격증명 이름만 본다 — '건수'를 세는 변수 `secret` 은 로그 노출이 아니다.
        "javascript":[r"console\.\w+\s*\([^)\n]*(?:password|passwd|ssn|secret_key|apiSecret|clientSecret|access_token)"]},
       owasp="A09:2025 - Security Logging and Monitoring Failures",cwe=["CWE-532"],
       fix="로그에 민감 정보를 절대 기록하지 마십시오. 필요 시 마스킹(****) 처리 후 기록하십시오.",
       category="KISA 에러 처리"),

    _r("KR-GOV-KISA-5-01-FILE-UPLOAD","위험한 파일 업로드 — 파일 확장자·MIME 검증 없음","CRITICAL",9.0,
       {"python":[r"request\.files\[.*\]\.save\s*\((?!.*allowed_extensions|.*secure_filename)",
                  r"werkzeug.*FileStorage.*save\s*\((?!.*validate)"],
        "java":[r"MultipartFile.*transferTo\s*\((?!.*validate|.*extension)",
                r"CommonsMultipartFile.*transferTo\s*\("],
        "php":[r"move_uploaded_file\s*\(\s*\$_FILES",
               r"\$_FILES.*\[.*name.*\].*without.*validation"]},
       owasp="A04:2025 - Injection",cwe=["CWE-434"],
       fix="파일 확장자 화이트리스트 검증, 매직 바이트 검사, 저장 경로 격리를 적용하십시오.",
       category="KISA 파일 업로드"),

    _r("KR-GOV-KISA-5-02-OPEN-REDIRECT","URL 검증 없는 리다이렉트 — 피싱 공격 가능","HIGH",7.4,
       {"python":[r"return\s+redirect\s*\([^)\n]*(?:request\.(?:args|form|GET|POST)|user_url|next_url)"],
        "javascript":[r"res\.redirect\s*\([^)\n]*req\.(?:query|body|params)",
                       # `mailtoUrl` 같은 이름이 `url` 부분 문자열로 걸렸다 — 단어 경계를 넣는다.
                       r"window\.location\.href\s*=[^;\n]*\b(?:url|redirect|next|nextUrl|next_url|"
                       r"returnUrl|return_url|targetUrl|target_url)\b"]},
       owasp="A01:2025 - Broken Access Control",cwe=["CWE-601"],
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-5-03-INSECURE-COOKIE","HttpOnly/Secure 없는 쿠키 — 세션 하이재킹 위험","HIGH",7.5,
       {"python":[r"set_cookie\s*\((?!.*httponly|.*secure)",
                  r"response\.set_cookie\s*\(.*(?!.*HttpOnly|.*Secure)"],
        "javascript":[r"res\.cookie\s*\((?![\s\S]{0,80}httpOnly|[\s\S]{0,80}secure)",
                       r"cookie:\s*\{(?![\s\S]{0,100}httpOnly:\s*true)"],
        "java":[r"new Cookie\s*\((?![\s\S]{0,100}setHttpOnly|[\s\S]{0,100}setSecure)"]},
       owasp="A07:2025 - Identification and Authentication Failures",cwe=["CWE-614","CWE-1004"],
       fix="쿠키에 HttpOnly=true, Secure=true, SameSite=Strict를 반드시 설정하십시오.",
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-5-04-INSECURE-TLS","불안전한 TLS 설정 — TLS 1.0/1.1 또는 취약 암호 스위트 허용","HIGH",7.5,
       {"python":[r"ssl\.PROTOCOL_TLS(?!v1_2|v1_3)",
                  r"ssl\.wrap_socket\s*\((?!.*ssl_version.*TLSv1_2)"],
        "java":[r"setEnabledProtocols\s*\(\s*new String\s*\[\s*\]\s*\{.*TLSv1\.(?:0|1)[\"']",
                r"SSLContext\.getInstance\s*\(\s*[\"']TLSv1[\"']"],
        "iac":[r"ssl_protocols.*TLSv1(?!\.2|\.3)",r"ssl.*version.*TLSv1\.1"]},
       owasp="A02:2025 - Cryptographic Failures",cwe=["CWE-326"],
       fix="TLS 1.2 이상을 사용하고 취약 암호 스위트(RC4, 3DES, NULL)를 비활성화하십시오.",
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-5-05-XXSS","XSS — 사용자 입력이 HTML에 미검증 출력","CRITICAL",9.3,
       {"python":[r"return[^\n]*render[^\n]*(?:request\.(?:args|form|json|values|GET|POST)|user_input)",
                  r"Markup\s*\([^)\n]*(?:request\.|user_input)",
                  r"\.format\s*\([^)\n]*(?:request\.(?:args|form|json)|user_input)"],
        "java":[r"out\.print.*request\.getParameter",
                r"response\.getWriter.*print.*request\.getParameter"],
        # 2026-12-17 파일럿 152건은 KR-GOV-KISA-1-04-XSS-001 과 같은 줄을 두 번 센 것이었다
        # (`innerHTML = (?!.*sanitize)` 는 거의 모든 innerHTML 대입을 통과시킨다).
        # 중복을 없애고, 이 룰은 **요청에서 온 값이 HTML 로 나가는 줄**만 본다(출력 싱크 일반은 XSS-001).
        "javascript":[r"(?:inner|outer)HTML\s*=\s*[^;\n]*(?:req\.(?:query|body|params|headers|cookies)|"
                       r"request\.(?:query|body|params)|location\.(?:search|hash)|"
                       r"document\.(?:URL|referrer)|params\.get\s*\()",
                       r"document\.write(?:ln)?\s*\([^)\n]*(?:req\.|location\.(?:search|hash)|document\.URL)",
                       r"\.html\s*\(\s*(?:req\.|params\.get\s*\(|location\.search)"]},
       owasp="A03:2025 - Injection",cwe=["CWE-79","CWE-80"],
       fix="출력 시 반드시 HTML 인코딩을 적용하십시오. React/Angular의 자동 인코딩을 활용하십시오.",
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-5-06-SSRF","서버사이드 요청 위조(SSRF) — 내부 서비스 무단 접근","CRITICAL",9.0,
       # 2026-12-17 파일럿 44건: `user`·`input` **부분 문자열**이라 `User-Agent` 헤더,
       # `urllib.request.Request(` 같은 고정 호출이 전부 걸렸다. 입력 출처를 이름으로 지목한다.
       {"python":[r"requests\.(?:get|post|put|delete|head|patch)\s*\([^)\n]*(?:request\.(?:args|form|json|values|GET|POST)|"
                  r"user_input|user_url|target_url|input_url)",
                  r"urllib\.request\.urlopen\s*\([^)\n]*(?:request\.(?:args|form|json)|"
                  r"user_input|user_url|target_url|input_url)"],
        "javascript":[r"fetch\s*\(\s*(?:req\.(?:query|body|params|headers)|request\.(?:query|body|params)|"
                       r"userUrl|user_url|targetUrl|target_url|inputUrl|input_url)",
                       r"fetch\s*\([^)\n]*(?:searchParams\.get\s*\(|req\.(?:query|body|params))",
                       r"axios\.(?:get|post|put)\s*\(\s*(?:req\.|userUrl|user_url|targetUrl|target_url|inputUrl)"],
        "java":[r"new URL\s*\(.*request\.getParameter",
                r"URL.*openConnection.*request\.getParameter"]},
       owasp="A10:2025 - Server-Side Request Forgery",cwe=["CWE-918"],
       fix="URL 화이트리스트 검증, 내부 IP 차단(169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)을 적용하십시오.",
       category="KISA 입력 검증"),

    _r("KR-GOV-KISA-5-07-DESERIAL","안전하지 않은 역직렬화 — 역직렬화 데이터 무검증","CRITICAL",9.8,
       {"python":[r"pickle\.loads\s*\([^)\n]*(?:request\.(?:args|form|data|json)|user_input|user_data)",
                  r"yaml\.load\s*\((?!.*Loader=yaml\.SafeLoader)"],
        "java":[r"ObjectInputStream\s*\((?![\s\S]{0,200}validateObjectClass)",
                r"readObject\s*\(\s*\)(?![\s\S]{0,50}validate)"],
        # 2026-12-17 파일럿 5건: `JSON.parse(tc.function.arguments)` 의 "function" 이
        # `Function` 으로 걸렸다(대소문자 무시). eval·new Function **호출**만 본다.
        "javascript":[r"JSON\.parse\s*\([^\n]*(?:\beval\s*\(|\bnew\s+Function\s*\()",
                       r"deserialize\w*\s*\([^\n]*(?:req\.|request\.|user_input)"]},
       owasp="A08:2025 - Software and Data Integrity Failures",cwe=["CWE-502"],
       fix="역직렬화 전 무결성 검증(HMAC 서명)을 수행하고, pickle 대신 JSON을 사용하십시오.",
       category="KISA 보안 기능"),

    _r("KR-GOV-KISA-6-01-SBOM","소프트웨어 공급망 — 서드파티 라이브러리 취약점 탐지","HIGH",8.0,
       # 파일 이름 '언급'(워크플로 경로 필터·단계 이름)은 공급망 신호가 아니다 — 세 개 다 그런 줄이었다.
       {"iac":[r"requirements\.txt|package\.json|pom\.xml|build\.gradle"]},
       owasp="A06:2025 - Vulnerable Components",cwe=["CWE-1357"],
       fix="정기적으로 SCA(Software Composition Analysis)를 수행하고 취약한 의존성을 업데이트하십시오.",
       category="KISA 공급망", match_filter="self_manifest"),

    _r("KR-GOV-KISA-6-02-IAC-PRIV","IaC 과도한 권한 — Terraform/K8s 최소 권한 미적용","HIGH",8.5,
       {"iac":[r"['\"]Action['\"]\s*:\s*['\"]\*['\"]",
               r"['\"]Action['\"]\s*:\s*\[\s*['\"]\*['\"]",
               r"cluster-admin|privileged\s*:\s*true"]},
       owasp="A05:2025 - Security Misconfiguration",cwe=["CWE-250"],
       fix="최소 권한 원칙에 따라 IAM 정책을 최소화하고 와일드카드(*) 권한을 제거하십시오.",
       category="KISA 공급망"),

    _r("KR-GOV-KISA-6-03-DOCKER-ROOT","Docker 컨테이너 root 실행 — 컨테이너 탈출 위험","HIGH",8.8,
       {"iac":[r"FROM\s+\w.*\n(?![\s\S]{0,200}USER (?!root))"]},
       owasp="A05:2025 - Security Misconfiguration",cwe=["CWE-250"],
       fix="Dockerfile에 USER 명령으로 비루트 사용자를 지정하십시오.",
       category="KISA 공급망"),
]
