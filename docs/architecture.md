# NextSAST v5.0 — 아키텍처 문서

## 개요

NextSAST v5.0은 **8개 AI 에이전트**와 **213개+ 보안 룰**을 탑재한 엔터프라이즈급 DevSecOps 플랫폼입니다.  
국내 공공기관 보안 기준(KISA 보호나라, ISMS-P, 공공기록물관리법)과 국제 표준(OWASP, CWE, NIST)을 통합 지원합니다.

---

## 1. 전체 아키텍처 다이어그램

```
┌─────────────────────────────────────────────────────────────────────┐
│                        NextSAST v5.0                                │
│                                                                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────────────┐   │
│  │  CLI      │  │ REST API │  │ CI/CD    │  │  Docker/K8s      │   │
│  │ main.py  │  │ FastAPI  │  │ 5 platforms│  │  Compose         │   │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────────┬─────────┘   │
│       │              │              │                  │             │
│  ─────┴──────────────┴──────────────┴──────────────────┴────────    │
│                        Orchestrator Layer                           │
│  ─────────────────────────────────────────────────────────────────  │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                    8 AI 에이전트                              │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │  │
│  │  │ Agent-1  │ │ Agent-2  │ │ Agent-3  │ │  Agent-4/5   │  │  │
│  │  │ Arch.    │ │Compliance│ │ Scanner  │ │ SQL/PII, AI  │  │  │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────────┘  │  │
│  │  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │  │
│  │  │ Agent-6  │ │ Agent-7  │ │ Agent-8  │ │  Agent-9     │  │  │
│  │  │Shadow AI │ │ Auto-PoC │ │Platform  │ │  CVE Agent   │  │  │
│  │  │ AIBOM   │ │Validator │ │Reliability│ │              │  │  │
│  │  └──────────┘ └──────────┘ └──────────┘ └──────────────┘  │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                    스캐너 엔진                                │  │
│  │  L1: 패턴 매칭 (regex)  │  L2: AI 의미론적 분석             │  │
│  │  213개+ SAST 룰         │  Taint 분석 / 데이터 흐름 추적    │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌────────────────────┐ │
│  │CVE Pipeline│ │IaC Scanner│ │Reliability│ │   AIBOM Generator  │ │
│  │NVD/KEV/EPSS│ │75개 룰    │ │DORA Metrics│ │  CycloneDX ML-BOM │ │
│  │KISA 보호나라│ │5가지 형식  │ │21개 패턴   │ │  35개 AI 라이브러리│ │
│  └─────┬─────┘ └───────────┘ └───────────┘ └────────────────────┘ │
│        │                                                            │
│  ┌─────┴─────────────────────────────────────────────────────────┐ │
│  │                     데이터 계층                                │ │
│  │  SQLite CVE DB  │  VEX Manager  │  SBOM CycloneDX v1.6        │ │
│  │  KISA 연동 DB   │  Risk Engine  │  Audit Trail (불변 증적)    │ │
│  └───────────────────────────────────────────────────────────────┘ │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                     리포트 계층                               │  │
│  │  HTML 리포트  │  SARIF 2.1.0  │  JSON  │  ISMS-P 매핑 리포트 │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 2. 모듈 구조

```
nextsast_v5/
├── main.py                    # 진입점 — 8에이전트, 7서브커맨드, 7종료코드
│
├── agents/                    # AI 에이전트 계층
│   ├── orchestrator.py        # 에이전트 오케스트레이터
│   ├── agent6_shadow_ai.py    # Shadow AI 탐지 + AIBOM
│   ├── agent7_poc.py          # Auto-PoC Validator (CVE 48h SLA)
│   ├── agent8_platform.py     # Platform & Reliability Guard
│   └── agent9_cve.py          # CVE 에이전트
│
├── scanner/                   # 스캐너 엔진
│   ├── hybrid_runner.py       # L1/L2 하이브리드 스캐너
│   └── cve_matcher.py         # CVE 매처
│
├── rules/                     # 보안 룰셋
│   ├── rules_v5.py            # OWASP AI Top10 + Vibe Coding (20개)
│   ├── rules_v5_extended.py   # 확장 룰셋 (26개+)
│   └── rule_set.py            # 통합 룰셋
│
├── cve_pipeline/              # CVE 데이터 파이프라인
│   ├── cve_db.py              # SQLite CVE DB (KISA 마이그레이션 포함)
│   ├── nvd_collector.py       # NVD API v2
│   ├── kev_collector.py       # CISA KEV
│   ├── epss_collector.py      # EPSS API
│   ├── ghsa_collector.py      # GitHub Advisory
│   ├── osv_collector.py       # OSV
│   └── pipeline.py            # CVEPipeline + CVEPipelineWithKISA
│
├── risk_engine/               # 리스크 스코어링
│   ├── risk_scorer.py         # CVSS+EPSS+KEV+LEV 융합 점수
│   └── prioritizer.py         # IMMINENT/HIGH/MONITOR/DEFER 분류
│
├── kisa/                      # KISA 보호나라 연동
│   ├── kisa_collector.py      # RSS 5채널 수집 + 본문 파싱
│   ├── kisa_db.py             # KISA DB 스키마 확장
│   └── kisa_enricher.py       # KISA↔NVD 교차보강 + KR_RiskScore
│
├── compliance/                # 컴플라이언스
│   ├── isms_mapper.py         # ISMS-P 자동 매핑 (12개 통제항목)
│   └── audit_trail.py         # 불변 감사 증적
│
├── vex/
│   └── vex_manager.py         # VEX CycloneDX v1.6
│
├── sbom/
│   └── cyclonedx.py           # CycloneDX SBOM v1.6 생성기
│
├── sca/
│   └── sca_scanner.py         # SCA 스캐너 (Grype/Trivy/Syft)
│
├── iac_rules/
│   └── iac_scanner.py         # IaC 스캐너 (75개 룰, 5가지 형식)
│
├── reliability/
│   └── reliability_engine.py  # 신뢰성 엔진 (21개 패턴, DORA)
│
├── aibom/
│   └── aibom_generator.py     # AI BOM (35개 라이브러리 카탈로그)
│
├── predictive/
│   └── __init__.py            # Predictive Compliance Engine
│
├── risk/
│   └── risk_engine.py         # 3차원 리스크 엔진
│
├── reports/                   # 리포트 생성
│   ├── html_report.py         # HTML 리포터
│   ├── sarif.py               # SARIF 2.1.0
│   └── json_reporter.py       # JSON 리포터
│
├── ci/
│   └── ci_integrator.py       # CI/CD 통합 (5개 플랫폼)
│
├── api/
│   └── api_server.py          # FastAPI REST API (12 엔드포인트)
│
├── tests/                     # 테스트 스위트
│   ├── conftest.py            # 공통 fixture (8개)
│   ├── test_rules.py          # SAST 룰 (28개)
│   ├── test_iac_scanner.py    # IaC 스캐너 (27개)
│   ├── test_reliability.py    # 신뢰성 엔진 (20개)
│   ├── test_aibom.py          # AIBOM 생성기 (28개)
│   ├── test_api.py            # API 서버 (11+15 skip)
│   ├── test_integration.py    # 통합 테스트 (22개)
│   ├── test_cve_pipeline.py   # CVE 파이프라인 (37개)
│   ├── test_compliance.py     # ISMS-P 매퍼 (42개)
│   ├── test_risk_engine.py    # 리스크 엔진 (45개)
│   ├── test_vex_sbom.py       # VEX + SBOM (43개)
│   └── test_kisa.py           # KISA 연동 (53개)
│
├── samples/                   # 취약 코드 샘플
│   ├── vulnerable.py          # Python 샘플
│   ├── vulnerable.js          # JavaScript 샘플
│   ├── vulnerable.java        # Java 샘플
│   ├── vulnerable_app.go      # Go 샘플
│   ├── VulnerableApp.cs       # C# 샘플
│   ├── Dockerfile.vulnerable  # IaC 샘플 (Dockerfile)
│   ├── k8s-vulnerable.yaml    # IaC 샘플 (Kubernetes)
│   ├── terraform-vulnerable.tf # IaC 샘플 (Terraform)
│   └── vulnerable.graphql     # GraphQL 샘플
│
├── scripts/                   # 유틸리티 스크립트
│   ├── setup_dev.sh           # 개발 환경 초기 설정
│   ├── scan_repo.sh           # 외부 저장소 자동 스캔
│   └── export_rules.py        # 룰셋 JSON/CSV/MD 내보내기
│
├── docs/                      # 문서
│   ├── architecture.md        # 아키텍처 (이 문서)
│   ├── api_reference.md       # REST API 레퍼런스
│   └── rules_guide.md         # 보안 룰 작성 가이드
│
├── .github/
│   ├── workflows/
│   │   ├── ci.yml             # CI — lint→test→self-scan→release
│   │   └── security-scan.yml  # 보안 스캔 → SARIF → Security 탭
│   └── ISSUE_TEMPLATE/        # 이슈 템플릿 (bug/rule/feature)
│
├── Dockerfile                 # 멀티 스테이지 빌드
├── docker-compose.yml         # 전체 스택 구성
├── Makefile                   # 30개 타겟 자동화
├── pyproject.toml             # PEP 517/518 패키지 메타데이터
├── requirements.txt           # 의존성
├── SECURITY.md                # 취약점 보고 정책
├── CHANGELOG.md               # 버전 이력
└── VERSION                    # 5.0.0
```

---

## 3. 8개 AI 에이전트

| 에이전트 | 역할 | 핵심 기능 |
|---------|------|----------|
| Agent-1 | Architecture Guard | 아키텍처 레벨 보안 분석 |
| Agent-2 | Compliance Officer | ISMS-P, KISA-47, 법령 자동 매핑 |
| Agent-3 | Code Scanner | L1+L2 하이브리드 SAST |
| Agent-4 | SQL/PII Detector | SQL Injection, 개인정보 탐지 |
| Agent-5 | AI Code Reviewer | AI 생성 코드 특화 분석 |
| Agent-6 | Shadow AI + AIBOM | 미승인 AI 라이브러리 탐지, ML-BOM |
| Agent-7 | Auto-PoC Validator | CVE 48시간 SLA, Reachability 검증 |
| Agent-8 | Platform & Reliability | 플랫폼 보안 50패턴, DORA 메트릭 |

---

## 4. 종료 코드 (7단계)

| 코드 | 의미 | CI 블록 여부 |
|------|------|------------|
| 0 | 정상 | ✅ 통과 |
| 1 | HIGH 취약점 발견 | ✅ 통과 (경고) |
| 2 | CRITICAL 취약점 발견 | ❌ 블록 |
| 3 | 컴플라이언스 위반 | ❌ 블록 |
| 4 | 공급망(SCA) 위험 | ❌ 블록 |
| 5 | Shadow AI 탐지 | ❌ 블록 |
| 6 | 플랫폼 보안 위반 | ❌ 블록 |
| 7 | 신뢰성 임계값 실패 | ❌ 블록 |

---

## 5. 서브커맨드

```bash
python main.py sca          # SCA (소프트웨어 구성 분석)
python main.py cve-sync     # CVE 데이터 동기화
python main.py ci           # CI/CD YAML 자동 생성
python main.py api          # REST API 서버 기동
python main.py iac          # IaC 보안 스캔
python main.py reliability  # 신뢰성 분석
python main.py aibom        # AI BOM 생성
```

---

## 6. 한국 특화 리스크 공식

```
KR_RiskScore = RiskScore × AlertBoost + KR_Impact × 0.20

AlertBoost:
  정상  = 1.00
  관심  = 1.05
  주의  = 1.10
  경계  = 1.20
  심각  = 1.35
```

---

## 7. 지원 언어 및 파일 형식

### SAST 스캔 대상
- Python (.py)
- JavaScript / TypeScript (.js, .ts, .jsx, .tsx)
- Java (.java)
- Go (.go)
- C# (.cs)

### IaC 스캔 대상
- Dockerfile
- Kubernetes YAML
- Terraform (.tf)
- CloudFormation (.yaml/.json)
- Ansible (.yaml)

---

## 8. 성능 특성

| 항목 | 수치 |
|------|------|
| L1 스캔 처리량 | ~10,000줄/초 |
| L2 AI 분석 (병렬) | ~1,000줄/초 |
| CVE DB 조회 | SQLite in-process, <1ms |
| ISMS-P 매핑 | 12개 통제항목 실시간 |
| AIBOM 분석 | 35개 라이브러리 카탈로그 |

---

*문서 버전: v5.0.0 | 최종 수정: 2026-03*
