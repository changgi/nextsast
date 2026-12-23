# NextSAST v7.1 — OmniSAST Quantum Defense

> 🔗 **쇼케이스 사이트**: https://nextsast.archives.ai.kr/ · 저장소는 **public** 입니다.

**누가 왜 쓰나** — 보안 담당자가 릴리스 전에 코드를 손으로 훑는 대신, **24개 언어를 한 번에 훑어**
CRITICAL 취약점이 있으면 CI 를 멈춥니다. 국가기록원 기록관리교육센터 실무용으로 시작해 지금은
공개 저장소(룰 160 · API 213 · 테스트 1,579)로 서 있습니다.
**성분(어떻게 쟀나)** 은 바로 아래 「검증」과 문서 맨 아래 「성분 — 이 숫자는 어떻게 쟀나」에 있습니다.

**정적 애플리케이션 보안 테스팅(SAST) 플랫폼.** Ultra Rule 160개 · HTTP API 213개 · WebSocket 2개 · AI 에이전트 21개 · 테스트 1,579 통과(2 스킵).
원래 국가기록원 기록관리교육센터 실무용으로 개발된 뒤 v7.1까지 확장되었습니다.

## 아카이브 정보

| 항목 | 내용 |
|---|---|
| 원본 | Claude 웹세션 「소스코드 취약점 검사 도구 개발 기획」 (2026-03-22, 32메시지) |
| 세션 URL | https://claude.ai/chat/c19110d4-0813-45b2-9071-4b38a760bd30 |
| 산출물 | `NextSAST_v7.1_FINAL.zip` (289파일, 3.8MB) · 현재 저장소 294파일 + 인스타 캐러셀 8장(`docs/carousel/`) |
| 아카이브 정리 | 2026-12-06, 비밀키 전수 스캔 후 정리 |
| 공개 범위 | **public** |

## 규모 (원본 README 실측치)

| 항목 | 수치 |
|---|---|
| 파일 | 294개 (코드·룰·테스트·문서·샘플) |
| 코드 최대 모듈 | `api/api_server.py` 206KB (FastAPI + WebSocket, HTTP 213 + WS 2) |
| SAST 룰 | Ultra 141(엔진 61 + 확장 28 + part3 46 + crypto_bs 6) + 멀티언어 19 = **160** (24개 언어) |
| AI 에이전트 | 21개 (A1~A21, A19 = Claude API Guardian) |
| 테스트 | 1,579 passed / 0 failed / 2 skipped (2026-12-23 실측, 1,581 수집) |
| CVE 소스 | 8개 통합 (NVD·CISA KEV·CIRCL·KISA KNVD·CVE.org·OSV·CVEDetails·Snyk) |
| 컴플라이언스 | ISMS-P 2023 99개 통제 · KISA 가이드 17개 · SARIF 2.1.0 · VEX CycloneDX 1.6 |

## 검증 — 수치를 코드에서 다시 잰다

문서에 적는 숫자는 **`scripts/measure_facts.py` 가 유일한 출처**다. 이 스크립트는 룰 모듈을 실제로
불러 세고, `pytest --collect-only` 로 수집 수를, `api/api_server.py` 에서 엔드포인트를 센다.

```bash
python3 scripts/measure_facts.py            # 룰 160(Ultra 61+28+46+6 · 멀티언어 19) · 1,581 수집 · HTTP 213 · WS 2
python3 -m pytest tests -q                  # 1,579 passed, 2 skipped
python3 scripts/gate_selftest.py            # 게이트 자기시험 — 결함을 넣어 실제로 멈추는지(4케이스)
python3 scripts/verify_doc_sync.py --gate   # 문서–코드 수치 동기화(지난 값 1,031·1,032·룰 171 이 남으면 실패)
```

`scripts/gate_selftest.py` 가 확인하는 것: ① 깨끗한 상태에서 룰 시험이 초록 ② 규칙 심각도가 무너지면
`test_world_class` 가 실패 ③ 룰 모듈이 없어지면 수치 스크립트가 «0룰»로 통과하지 않음 ④ bandit 대체
실행(`python -m bandit`)을 되돌리면 통합 시험이 다시 실패 — 2026-12-15 의 "1,032 통과 · 2 실패"가 이
구멍이었다(콘솔 바이너리가 PATH 에 없는데 레지스트리는 모듈 import 만 보고 «설치됨»으로 판정).

## 구성

```
.
├── README.md              # 이 문서 (아카이브 정보 + 원본 README)
├── docs/README_ORIGINAL.md# 원본 README 전문
├── docs/carousel/         # 인스타그램 캐러셀 8장 (1080×1080)
├── CHANGELOG.md · SECURITY.md · VERSION(7.1.0) · Makefile · Dockerfile · docker-compose.yml
├── main.py                # CLI 진입점 (serve / scan)
├── api/api_server.py      # FastAPI + WebSocket 서버 (213 엔드포인트)
├── scanner/ · rules/ · iac_rules/ · sast_external/   # SAST 엔진·룰셋
├── agents/ · agent_ext/   # AI 에이전트 21개 (DAST·컨테이너·포렌식·위협인텔·AI Guardian)
├── cve_pipeline/ · cve_sync/ · global_intel/ · threat_intel/  # OmniCVE Fusion Engine
├── compliance/ · standards/ · kisa/   # ISMS-P·KISA·PQC 매핑
├── forensic/ · network/ · dast/ · risk_engine/ · predictive/  # 부가 분석 모듈
├── sbom/ · aibom/ · vex/ · sca/       # SBOM·AI-BOM·VEX
├── dashboard/ · reports/ · tools/ · scripts/ · utils/
├── tournament/            # 병렬 토너먼트 러너(후보 worktree 평가·하드 게이트·자동 승자 채택)
├── tests/                 # pytest 1,581 수집 (최종 1,579 passed · 2 skipped)
├── samples/               # 취약 코드 샘플 (스캐너 자체 검증용, 가짜 키)
├── logs/                  # 실행 시 생성되는 DEMO 로그 (git 미추적)
├── ci/github-workflows/   # security-scan·nextsast 워크플로 원본 (ci.yml 은 .github 에서 활성)
└── .github/               # workflows/ci.yml(활성) · ISSUE_TEMPLATE 3종
```

## 실행

```bash
# Linux / macOS
bash install.sh
python3 main.py serve            # → http://localhost:8080/docs

# Windows
install.bat
run.bat

# Docker
docker compose up -d

# CLI 스캔 (서브커맨드 없이 `python3 main.py --path ./target` 도 동일)
python3 main.py scan --path ./target        # 옵션은 python3 main.py scan -h 참조
```

환경변수는 `.env.example`을 복사해 채웁니다(VirusTotal·Slack·SMTP·GitHub·JIRA). CI는 `secrets.NVD_API_KEY`를 사용합니다.

## CI 워크플로 활성화

`.github/workflows/ci.yml` 은 저장소에 두어 GitHub Actions 로 **실제 실행**됩니다(같은 파일을 `ci/github-workflows/` 에
중복 보관하지 않습니다 — 2026-12-17 5차에 사본을 삭제). 나머지 둘(`security-scan.yml`·`nextsast.yml`)은 원본의
워크플로를 `ci/github-workflows/` 에 원문 그대로 보관했습니다. 둘을 켜려면:

```bash
mkdir -p .github/workflows && cp ci/github-workflows/*.yml .github/workflows/
git add .github/workflows && git commit -m "ci: enable workflows" && git push
```

(`workflows` 권한이 있는 사용자 토큰/계정으로 푸시해야 합니다.)

## 보안·마스킹 노트

- 커밋 전 전수 스캔 결과 **실제 비밀키 0건**.
- **자기탐지 0건**(2026-12-18 갱신) — 스캐너가 자기 실행 코드를 스캔해도 CRITICAL/HIGH/MEDIUM 이 나오지 않습니다.
  마지막 예외였던 `.github/workflows/ci.yml` 두 건(SBOM-NO-LOCKFILE·CI-AI-SECRET-SCAN-SKIP)도 시크릿 스캔(gitleaks)
  단계 추가와 `pip install pyflakes==3.2.0` 고정을 올려(커밋 e95768a) 해소됐고, `tests/test_suppression.py` 의
  예외(`PENDING`) 목록은 비었습니다 — 이제 이 파일도 다른 코드와 같은 0건 기준으로 시험합니다.
  5차까지는 484건이었고, 원인을 나눠 보니 ① 탐지 패턴·예시 문자열(지식베이스) 175건 ② 진짜 개선할 코드 265건
  ③ 규칙 자체의 결함 44건이었습니다. ①②③을 각각 **구조 분리 · 코드 수정 · 규칙 수정**으로 처리했습니다.
  `tests/test_suppression.py` 가 이 상한(0건)을 회귀 시험으로 지킵니다.
- `samples/`(취약 예제)·`tests/`(탐지 단정)에는 `AKIAIOSFODNN7EXAMPLE`(AWS 공식 예시)·`sk-abc123hardcodedkey` 처럼
  **명백한 더미 값**이 일부러 남아 있습니다. 탐지 정확도 시험이 그 값을 쓰므로 마스킹하지 않습니다.
- `.env`·`private/`·키 파일 패턴은 `.gitignore`로 차단.

## 봐주기 표시 — `# nextsast:ignore`

스캐너도 사람이 쓴 코드를 본다. **의도된 예시 문자열**(탐지 패턴 표·POC 페이로드·수정 예시)은
취약 코드가 아니므로, 스캐너 자신의 코드에서는 줄 끝에 이유와 함께 표시를 남긴다.

```python
PATTERN = r"eval\\s*\\("         # nextsast:ignore KR-GOV-KISA-1-02-CODE-001 — 탐지 규칙 정의
KEY     = "AKIAIOSFODNN7EXAMPLE"  # nextsast:ignore — AWS 공식 예시 키
```

| 표시 | 범위 |
|---|---|
| `# nextsast:ignore` | 그 줄 전체 |
| `# nextsast:ignore RULE-ID, …` | 그 줄에서 적은 룰만(대소문자 무시) |
| `# nextsast:ignore-file` | 파일 전체 — **머리 20줄 안**에 있어야 한다 |

표시가 없으면 아무것도 버리지 않는다. 주석 줄과 Python 모듈·클래스·함수 docstring 은 표시가
없어도 스캔하지 않는다(실행되지 않는 문장이기 때문). 구현은 `rules/suppression.py`.

---


> **전 세계 최고 수준의 정적 애플리케이션 보안 테스팅 플랫폼**  
> 국가기록원 기록관리교육센터 | 2026-03-15

[![Tests](https://img.shields.io/badge/tests-1%2C384%20passed-brightgreen)](tests/) 
[![API](https://img.shields.io/badge/API-213%20endpoints-blue)](api/api_server.py)
[![Rules](https://img.shields.io/badge/rules-160개-orange)](rules/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](requirements.txt)
[![Platform](https://img.shields.io/badge/platform-Win%20%7C%20Mac%20%7C%20Linux-lightgrey)](utils/compat.py)

---

## 🚀 빠른 시작

```bash
# Linux / macOS
bash install.sh
python3 main.py serve           # → http://localhost:8080/docs

# Windows
install.bat
run.bat

# Docker (모든 OS)
docker compose up -d
```

---

## 📊 핵심 수치

| 항목 | 수치 | 참조 |
|------|------|------|
| Ultra SAST Rules | 141개 (핵심) + 19개 (멀티언어) | OWASP·CWE·KISA 기반 |
| 지원 언어 | 24개 | Python·Java·Kotlin·Swift·Rust·TypeScript·R 등 |
| API 엔드포인트 | 213개 | FastAPI + WebSocket |
| AI 에이전트 | 21개 (A1~A21) | A19: Claude API Guardian |
| 테스트 | 1,579 passed, 0 failed, 2 skipped ✅ (semgrep·safety 미설치) | pytest |
| CVE 소스 | 8개 통합 | NVD·CISA·CIRCL·KISA·CVE.org·OSV·CVEDetails·Snyk |
| 역사 DB | CWE 9년·OWASP 9판본·ISMS-P 9개정 | 2003~2026 |
| ISMS-P 2023 | 99개 통제 기준 | [isms.kisa.or.kr](https://isms.kisa.or.kr) |
| KISA 가이드 | 17개 (한국 특화 4개) | [kisa.or.kr](https://www.kisa.or.kr) |
| PQC 표준 | NIST FIPS 203/204/205 (2024.08) | ML-KEM·ML-DSA·SLH-DSA |
| 참조 소스 | 32개 | NVD·CISA·MITRE·OWASP·NIST·KISA 등 |

---

## 🗂️ 주요 기능

### ⚛️ OmniCVE Fusion Engine
- **8개 CVE 소스** 실시간 통합: NVD · CISA KEV · CIRCL VL · KISA KNVD · CVE.org · OSV.dev · CVEDetails · Snyk
- **7차원 Quantum Risk Score (QRS)**: CVSS(30%) + EPSS(25%) + KEV(20%) + 시간(10%) + 복잡도(7%) + KR관련성(4%) + 사이팅(8%)
- Log4Shell 실측: QRS **96.25/100 [CRITICAL]**
- CWE→CAPEC→ATT&CK **15개 3중 매핑**
- **역사 DB**: CWE Top25(2011~2026) · OWASP Top10(2003~2026) · ISMS-P(2013~2026)
- 증분 업데이트: P1(5분) ~ P5(7일) 자동 수집

### 🔬 SAST 엔진
- Ultra Rules **141개** + 멀티언어 확장 **19개** (Kotlin·Swift·Rust·TypeScript·R) — 암호 오용 P0 6종(`CRYPTO-BS-001~006`, [docs/crypto_bs_rules.md](docs/crypto_bs_rules.md)) 포함
- PQC 탐지: RSA·ECDSA·MD5 양자 취약 알고리즘 자동 탐지
- WebSocket 실시간 스캔: `/ws/scan-live`

### 🛡️ Sysinternals+
- Process Explorer · TCPView · Autoruns(**36개** 위치) · RAMMap
- VirusTotal **20개** 신뢰 엔진 (AhnLab-V3·ALYac 🇰🇷 포함)
- SIGMA **30개** 규칙 (한국 APT 전용 3개)

### 🤖 AI 에이전트 21개
- **A19 AI Guardian**: Claude API 기반 자연어 취약점 설명·수정 (폴백 모드 지원)
- Risk Intelligence Graph (RIG) 통합

### ⚖️ 컴플라이언스
- **ISMS-P 2023**: 99개 통제 기준 · 취약점→통제 자동 매핑
- **KISA 가이드**: SV-1~SV-EG-2 (주민번호·전자정부 한국 특화)
- SARIF 2.1.0 · VEX CycloneDX 1.6 · 법적 증거 Chain of Custody

### 🔐 Post-Quantum Cryptography
- NIST FIPS 203 (ML-KEM/Kyber) · FIPS 204 (ML-DSA/Dilithium) · FIPS 205 (SLH-DSA/SPHINCS+)
- 4단계 전환 로드맵 (즉시~2030+)

### 🇰🇷 한국 특화
- KISA KNVD 한국 취약점 DB (KR 관련성 ×3.0)
- 전자정부 프레임워크 MyBatis `${}` 탐지 (SV-EG-1)
- 주민등록번호 평문 저장 탐지 (SV-40, 개인정보보호법 §24)
- KR APT: Kimsuky · Lazarus · Andariel · APT37 (MITRE ATT&CK G0094·G0032)

---

## 📡 API 주요 엔드포인트

```bash
# 헬스체크
GET  /health

# QRS 계산 (Log4Shell)
POST /api/v1/omnicve/qrs/calculate
     {"cvss":10.0,"epss":0.97,"in_kev":true}

# CWE Top 25 (2023)
GET  /api/v1/omnicve/cwe/top25

# 역사 DB
GET  /api/v1/history/cwe/2023
GET  /api/v1/history/owasp/2021
GET  /api/v1/history/isms/2026
POST /api/v1/history/update           # 증분 업데이트

# KISA 가이드
GET  /api/v1/kisa/guides
GET  /api/v1/kisa/guide/SV-1
GET  /api/v1/kisa/crypto/MD5

# PQC
GET  /api/v1/pqc/check/RSA-2048
GET  /api/v1/pqc/migration-guide

# 멀티언어 스캔 (24개 언어)
POST /api/v1/scan/multilang           {"path":"./src","max_files":200}

# ISMS-P 자동 매핑
POST /api/v1/isms/map

# Swagger UI
GET  /docs
```

---

## 🏗️ 프로젝트 구조

```
nextsast/
├── api/                    # FastAPI 서버 (213개 엔드포인트)
├── agents/                 # AI 에이전트 21개 (A1~A21)
├── agent_ext/              # A19 AI Guardian (Claude API)
├── cve_pipeline/           # OmniCVE Fusion Engine + 역사 DB
├── scanner/                # 멀티언어 스캐너 + PQC + Zero-Day
├── rules/world_class/      # Ultra Rules (141+19개)
├── forensic/               # Sysinternals+ 포렌식 엔진
├── compliance/             # ISMS-P 2023 매핑
├── kisa/                   # KISA SW 보안약점 가이드
├── global_intel/           # 글로벌 인텔리전스 (21개 기관)
├── reports/                # SARIF·VEX·Snyk 리포터
├── utils/                  # 크로스플랫폼 compat.py
├── scripts/                # health_check·benchmark·test_api_live
├── install.sh              # Linux/macOS 설치
├── install.bat             # Windows 설치
├── run.bat                 # Windows API 서버 실행
├── make_all.bat            # Windows 전체 분석
├── Dockerfile              # 멀티스테이지 빌드
└── docker-compose.yml      # 멀티서비스
```

---

## 📚 참조 데이터소스 (32개)

| # | 소스 | URL |
|---|------|-----|
| 1 | NVD NIST | https://nvd.nist.gov/ |
| 2 | CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| 3 | CIRCL VL | https://cve.circl.lu/ |
| 4 | KISA KNVD | https://knvd.krcert.or.kr |
| 5 | CVE.org | https://www.cve.org/ |
| 6 | OSV.dev | https://osv.dev/ |
| 7 | Snyk | https://security.snyk.io/ |
| 8 | CVEDetails | https://www.cvedetails.com/vulnerability-list/ |
| 9 | Tenable VPR | https://www.tenable.com/cve/updated |
| 10 | FastCVE | https://github.com/binareio/FastCVE |
| 11 | CWE MITRE | https://cwe.mitre.org/ |
| 12 | CWE Top 25 | https://cwe.mitre.org/top25/ |
| 13 | CWE v4.19.1 | https://cwe.mitre.org/data/downloads.html |
| 14 | OWASP Top 10 | https://owasp.org/Top10/ |
| 15 | MITRE ATT&CK | https://attack.mitre.org/ |
| 16 | CAPEC | https://capec.mitre.org/ |
| 17 | NIST PQC | https://csrc.nist.gov/projects/post-quantum-cryptography |
| 18 | NIST FIPS 203 | https://csrc.nist.gov/pubs/fips/203/final |
| 19 | NIST FIPS 204 | https://csrc.nist.gov/pubs/fips/204/final |
| 20 | NIST FIPS 205 | https://csrc.nist.gov/pubs/fips/205/final |
| 21 | Sysinternals | https://learn.microsoft.com/en-us/sysinternals/downloads/ |
| 22 | Nexpose | https://help.rapid7.com/nexpose/ko-kr/Files/glossary.html |
| 23 | KISA SW가이드 | https://www.kisa.or.kr/ |
| 24 | ISMS-P | https://isms.kisa.or.kr/ |
| 25 | 개인정보보호법 | https://www.law.go.kr/lsInfoP.do?lsiSeq=249803 |
| 26 | SLSA | https://slsa.dev/ |
| 27 | CIS Docker | https://www.cisecurity.org/benchmark/docker |
| 28 | CIS K8s | https://www.cisecurity.org/benchmark/kubernetes |
| 29 | po3nyo XSS | https://po3nyo.tistory.com/91 |
| 30 | po3nyo SQLi | https://po3nyo.tistory.com/92 |
| 31 | po3nyo Path | https://po3nyo.tistory.com/93 |
| 32 | po3nyo XXE | https://po3nyo.tistory.com/95 |

---

## 🔧 환경 설정

```bash
# .env 파일
NEXTSAST_API_KEY=your-key
ANTHROPIC_API_KEY=your-claude-key   # A19 AI Guardian용
VT_API_KEY=your-vt-key              # VirusTotal용
SLACK_WEBHOOK=https://hooks.slack.com/...
GITHUB_TOKEN=ghp_...
```

---

## 🏆 병렬 토너먼트 러너 — 후보를 세우고 성적으로 고른다

룰·문맥 필터를 손으로 고치는 대신, **여러 후보 전략을 독립 git worktree 에서 동시에 평가**하고
하드 게이트를 통과한 후보만 성적으로 채점해 기준선보다 엄격히 높은 하나만 자동 채택한다.

```bash
python3 scripts/run_tournament.py --spec tournament/pilot_spec.json
python3 scripts/run_tournament.py --spec tournament/pilot_spec.json --apply   # 승자 패치를 작업 트리에 적용
```

| 단계 | 내용 |
|---|---|
| 하드 게이트(탈락선) | `pytest` 회귀 0 · `gate_selftest` 통과 · 자기탐지 0건 · 골든 TP 재현율 100% (실탐 누락 즉시 탈락) |
| 목적함수 | 0.7 × 오탐 감소율 + 0.3 × 속도 점수(코퍼스 1패스 중앙값 ms) |
| 승자 채택 | 하드 게이트 통과 후보 중 최고 점수가 기준선(0) + 0.005 를 넘을 때만. `winner_branch`로 패치 커밋 · `--apply`로 적용 |
| 정리 | 탈락·패배·승자 모두의 임시 worktree 를 `finally` 에서 자동 제거(`git worktree prune`) |
| 리포트 | `outputs/tournament_report.json` · `.md` |

골든 코퍼스는 `samples/tournament/golden_corpus.json`(CRYPTO-BS-005 문맥 경계 TP 14 · FP 12),
스펙·후보 패치는 `tournament/`, 자세한 설명은 [`docs/tournament_runner.md`](docs/tournament_runner.md)에 있다.

---

## 성분 — 이 숫자는 어떻게 쟀나

| 성분 | 지금 값 | 재는 것 | 명령 |
|---|---|---|---|
| SAST 룰 | **160** (Ultra 141 = 엔진 61+확장 28+part3 46+crypto_bs 6 · 멀티언어 19) | 룰 모듈을 실제로 불러 센다(옛 커밋 메시지의 171 은 근거를 찾지 못했다) | `python3 scripts/measure_facts.py` |
| pytest | **1,579 passed · 2 skipped** (1,581 수집) | 실제 실행 | `python3 -m pytest tests -q` |
| HTTP·WS 엔드포인트 | **213 · 2** | `api/api_server.py` 에서 센다 | `python3 scripts/measure_facts.py` |
| 게이트 자기시험 | **4/4** | 룰 심각도·모듈 삭제·bandit 대체 실행을 일부러 깨서 게이트가 멈추는가 | `python3 scripts/gate_selftest.py` |
| 문서–코드 수치 동기화 | **어긋남 0** | 지난 표기(옛 테스트 수·옛 룰 수)가 현재 주장으로 남아 있으면 실패 | `python3 scripts/verify_doc_sync.py --gate` |
| **E2E 배포 관문** | **2/2** | 쇼케이스 HTTP 200 · 샘플 파일 스캔 → JSON 보고서 → 취약점 목록(75초) | `python3 scripts/e2e_gate.py` |

```bash
python3 scripts/e2e_gate.py --json reports/e2e.json
```

E2E 는 네트워크가 없으면 쇼케이스 check 를 **건너뜀**으로 남깁니다(통과로 세지 않음 — `--strict` 면 실패).

## 📅 버전 이력

| 버전 | 날짜 | 주요 변경 |
|------|------|---------|
| v7.3.0 | 2026-12-23 | 병렬 토너먼트 러너(worktree 병렬 평가·하드 게이트·오탐/속도 채점·자동 승자 채택) + CRYPTO-BS-005 골든 코퍼스 |
| v7.2.0 | 2026-12-21 | Boneh–Shoup 암호 오용 P0 룰 6종(`CRYPTO-BS-001~006`) · 같은 줄 중복 보고 정리 |
| v7.1.0 | 2026-03-15 | OmniCVE·역사DB·PQC·멀티언어·크로스플랫폼 완성 |
| v7.0.0 | 2025-12-01 | Sysinternals+·AI에이전트·ISMS-P 통합 |
| v6.0.0 | 2025-06-01 | Ultra Rules·포렌식엔진·글로벌인텔리전스 |
| v5.0.0 | 2024-12-01 | 초기 SAST 엔진 |

---

**국가기록원 기록관리교육센터** | NextSAST v7.1.0 | 2026-03-15
