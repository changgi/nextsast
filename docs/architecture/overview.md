# NextSAST v5.0 — 아키텍처 개요

## 1. 전체 구조

```
┌─────────────────────────────────────────────────────────────────┐
│                       NextSAST v5.0                             │
│                  DevSecOps 통합 보안 플랫폼                        │
└─────────────────────────────────────────────────────────────────┘
         │
         ├── 입력 레이어
         │   ├── 소스 코드 (Python / JS / Java / Go / C#)
         │   ├── IaC 파일 (Dockerfile / K8s YAML / Terraform / CF / Ansible)
         │   └── AI/ML 프로젝트 (requirements.txt / pyproject.toml)
         │
         ├── 스캔 엔진 레이어
         │   ├── L1 엔진: 정규식 + AST 패턴 매칭 (213개+ 룰)
         │   ├── L2 엔진: 8개 AI 에이전트 심층 분석
         │   ├── IaC 스캐너: 75개 룰, 5개 형식
         │   └── SCA 스캐너: Grype/Trivy/Syft/Fallback
         │
         ├── 인텔리전스 레이어
         │   ├── CVE 파이프라인: NVD + CISA KEV + EPSS + GHSA + OSV
         │   ├── KISA 보호나라: RSS 5채널 + KR_RiskScore
         │   └── 리스크 엔진: CVSS + EPSS + KEV + LEV 융합 점수
         │
         ├── 컴플라이언스 레이어
         │   ├── ISMS-P: 12개 통제항목 자동 매핑
         │   ├── VEX: CycloneDX v1.6 영향 분석
         │   └── SBOM: CycloneDX 소프트웨어 BOM
         │
         └── 출력 레이어
             ├── 리포트: HTML / JSON / SARIF 2.1.0
             ├── REST API: FastAPI 12개 엔드포인트
             └── CI/CD: GitHub Actions / GitLab / Jenkins / Azure / Bitbucket
```

---

## 2. 8개 AI 에이전트

| 에이전트 | 역할 | 핵심 기능 |
|---------|------|---------|
| **Agent-1** Architecture Guard | 아키텍처 보안 | 의존성 그래프 분석, 순환 참조 탐지 |
| **Agent-2** Compliance Checker | 규정 준수 | ISMS-P/KISA-47/OWASP AI Top10 자동 매핑 |
| **Agent-3** Deep Scanner | 심층 취약점 | 오염 분석(Taint Analysis), 데이터 흐름 추적 |
| **Agent-4** SQL/PII Detector | 개인정보 보호 | SQL Injection + 개인정보 하드코딩 탐지 |
| **Agent-5** AI Code Auditor | AI 코드 감사 | Vibe Coding 위험, LLM Prompt Injection |
| **Agent-6** Shadow AI + AIBOM | Shadow AI 제어 | 미승인 AI 탐지, CycloneDX ML-BOM 1.6 |
| **Agent-7** Auto-PoC Validator | CVE 검증 | 48시간 SLA, Reachability 분석 |
| **Agent-8** Platform & Reliability | 플랫폼·신뢰성 | 50개 패턴, DORA 메트릭 |

---

## 3. 종료 코드 (Exit Codes)

| 코드 | 의미 | 트리거 조건 |
|------|------|-----------|
| `0` | 정상 종료 | 심각 취약점 없음 |
| `1` | HIGH 취약점 | HIGH 이상 발견 |
| `2` | CRITICAL 취약점 | CRITICAL 발견 |
| `3` | 컴플라이언스 위반 | ISMS-P 미준수 |
| `4` | 공급망 위험 | SCA CRITICAL CVE |
| `5` | Shadow AI 탐지 | 미승인 AI 라이브러리 |
| `6` | 플랫폼 보안 위반 | Agent-8 CRITICAL |
| `7` | 신뢰성 실패 | Reliability Grade F |

---

## 4. 데이터 흐름

```
소스 코드
    │
    ▼
HybridRunner (L1+L2)
    │
    ├──► L1 엔진 ──► 정규식/AST 매칭 ──► findings[]
    │
    └──► L2 엔진 ──► AI 에이전트 ──────► enriched_findings[]
                         │
                         ├── CVE 매처 (cve_scanner_bridge)
                         ├── ISMS-P 매퍼
                         └── 리스크 스코어러
                                 │
                                 ▼
                         Prioritizer (IMMINENT/HIGH/MONITOR/DEFER)
                                 │
                    ┌────────────┼────────────┐
                    ▼            ▼            ▼
               HTML 리포트  SARIF 2.1.0  JSON 리포트
```

---

## 5. 디렉토리 구조

```
nextsast_v5/
├── main.py                  # 진입점, 7개 서브커맨드
├── agents/                  # 8개 AI 에이전트
│   ├── orchestrator.py
│   ├── agent6_shadow_ai.py
│   ├── agent7_poc.py
│   ├── agent8_platform.py
│   └── agent9_cve.py
├── scanner/                 # L1/L2 하이브리드 스캐너
├── rules/                   # 213개+ 보안 룰
├── cve_pipeline/            # CVE 수집·저장·브릿지
├── kisa/                    # KISA 보호나라 연동
├── risk_engine/             # 리스크 점수·우선순위
├── risk/                    # 3차원 리스크 엔진
├── compliance/              # ISMS-P 자동 매핑
├── vex/                     # VEX CycloneDX v1.6
├── sbom/                    # SBOM 생성기
├── sca/                     # SCA 스캐너
├── iac_rules/               # IaC 보안 스캐너
├── reliability/             # 신뢰성 분석 (DORA)
├── aibom/                   # AI BOM 생성기
├── predictive/              # 예측형 컴플라이언스
├── reports/                 # HTML/SARIF/JSON 리포터
├── api/                     # FastAPI REST API
├── ci/                      # CI/CD 통합 모듈
├── tests/                   # 단위·통합 테스트
├── samples/                 # 취약 코드 샘플
├── scripts/                 # 유틸리티 스크립트
└── docs/                    # 문서
```
