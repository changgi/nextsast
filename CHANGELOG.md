# NextSAST CHANGELOG

모든 주요 변경사항은 이 파일에 기록됩니다.
형식: [Keep a Changelog](https://keepachangelog.com/ko/1.0.0/)
버전: [Semantic Versioning](https://semver.org/lang/ko/)

---

## [Unreleased] — 2026-12-17 (2차) — 재스캔에 남은 오탐 정리 + 룰 문맥 필터

1차 패치 뒤 재스캔(13,753건)에서 "다음 회차 대상"으로 남긴 항목을 처리했다. 이번 결함은
정규식이 아니라 **문맥**에 있었다 — 그래서 엔진에 룰별 문맥 필터(`match_filter`)를 넣었다.

### 추가 — 룰 문맥 필터 (`rules/match_filters.py`)
- L1(`rule_set`)·Ultra(`world_class`) 두 엔진이 같은 필터를 쓴다. 룰에 필터 이름을 달면
  정규식이 맞은 줄·매치를 필터가 마지막으로 검사하고, 오탐이면 그 매칭을 버린다.
- 엔진: `L1Engine` 은 `match_filter` · `skip_test_paths`(테스트 경로 제외)를, `UltraRulesEngine`
  은 `match_filter` 를 지원한다. Ultra finding 에 **`line_content`(줄 전문, 1,000자 상한)를 보존**.

### 수정 — 룰
- **`KR-GOV-KISA-1-04-XSS-001`** (3,236건) — `innerHTML = ""` 초기화·정적 상수 리터럴을 XSS 로
  보지 않는다. 변수·표현식·템플릿 보간(`${}`)·문자열 결합은 그대로 잡는다. 값이 다음 줄에 있는
  경우(`$(id).innerHTML =` + `"";`)도 함께 본다.
- **`ULTRA-TLS-002`** (1,884건) — IIIF `@context`·rightsstatements·CC 라이선스 같은 이름공간·
  메타데이터 URL 을 평문 통신으로 보지 않는다. `listen(` 하나로 평문 서버를 판정하던 패턴을
  `http.createServer(` 로 바꾼다(리버스 프록시 뒤 앱까지 잡히던 36건).
- **`ULTRA-SQLI-002`** (59건) — `time.sleep(1)`·`Benchmark(` 는 SQL 문맥이 없으므로 Blind SQLi 가
  아니다. `WAITFOR DELAY`·SQL 문자열 안의 `SLEEP`/`pg_sleep`/`BENCHMARK` 는 그대로 잡는다.
- **`ULTRA-PII-KR-001`** (52건) — 13자리 숫자의 생년월일(월 01~12·일 01~31)·뒷자리 첫 수(1~8)
  형식을 검증한다. `2100000273138`(월 00) 같은 문서번호·바코드를 걸러낸다.
- **`ULTRA-PII-KR-004`** (76건) — 구분자를 하이픈·공백으로 제한. `010000,3851` 같은 쉼표 숫자열 제외.
- **`KR-GOV-KISA-4-03-ASSERT`** (6,327건) — 테스트 경로(`tests/`·`test_*.py`·`*.spec.*`·`__tests__/`)의
  `assert` 는 정상 코드이므로 건너뛴다. 프로덕션 경로의 assert 는 그대로 보고한다.
- **`KR-GOV-KISA-1-03-PATH-001`** (107건) — `open(args.json)` 같은 CLI 인수 경로를 경로 조작으로 보지
  않는다. HTTP 입력(`request.args`·`req.query`·`$_GET` …)이 경로에 닿을 때만 잡는다.
- **`KR-GOV-KISA-2-05-PLAINTEXT-001`** (95건) — `--token="$VERCEL_TOKEN"` 같은 환경변수·CI 시크릿
  참조는 하드코딩이 아니다.
- **`KR-GOV-KISA-LOG-PII-001`·`6-01-DEBUG-001`** (97·72건) — `key` 부분 문자열(`keys.length`·
  `keywords`)이 민감정보로 잡히지 않게 `\bkey\b` 단어 경계로 좁혔다.

### 추가 — 스캔 파이프라인 (`deliverables/security-scans/run_org_scan.py`)
- `--exclude-data-dirs` / `--exclude-test-paths` (둘 다 **기본 off**). 데이터 덤프·시험 데이터를
  스캔에서 빼는 것은 정책 결정이므로 기본값을 바꾸지 않고, 켠 결과를 같은 코퍼스로 재서 제안한다.
  실행 스냅샷에 `file_policy` 로 무엇을 켰는지 남긴다.

### 시험
- `tests/test_rule_false_positives.py` 63 → **129건**. 새 결함마다 (오탐 0건 / 실제 취약 탐지 유지) 쌍.

### 수치
- pytest **1,163 passed · 2 skipped** (1,165 수집) · Ultra 룰 **154** · CI 초록.

---

## [Unreleased] — 2026-12-17 — 전수 스캔에서 드러난 오탐 5대 결함 수정

`changgi` 저장소 239개 전수 스캔(22,562건)에서 실제 파일·줄을 열어 확인한 오탐 원인을 고쳤다.

### 수정
- **`ULTRA-KR-002` 금지 암호(DES)** — `DES\s*\(` 가 단어 경계 없이 `includes(` 안의 `des(` 에
  매칭됐다. `\bDES\s*\(` + `DES.Create()`·`Cipher.getInstance("DES/ECB/…")`·`from … import DES`
  형태를 함께 보도록 정교화.
- **`ULTRA-GOV-004` 전자결재 CSRF** — `(?:approve|reject|sign|결재|승인).*` 가 design·signal·
  assign·signature·findIndex 와 한글 법령 설명문까지 잡았다. 단어 경계 + 결재·승인 라우트 문맥만.
- **`ULTRA-PII-KR-005` 계좌번호** — 아무 숫자열(`z-index:2147483000`, `555 0100 200`, 타임스탬프)을
  계좌번호로 봤다. 계좌·은행 키워드 또는 하이픈 3~4마디 계좌 형식만.
- **`ULTRA-SC-002` CI/CD 시크릿** — GitHub Actions 의 **정답** 패턴 `${{ secrets.X }}` 와 파이썬
  `secrets.token_hex()` 를 유출로 판정했다. 리터럴 값만 보고, 환경변수 참조는 제외.
- **언어 필터(엔진)** — 모든 룰을 `generic` 에도 색인해 언어 필터가 사실상 없었다(C/C++ 전용
  `ULTRA-MEM-002` 가 `.mjs` `delete obj.prop` 에 적중). 룰의 `languages` 대로만 색인하고,
  `.mjs`·`.tsx`·`.cc`·`Dockerfile` 등 확장자→언어 매핑을 바로잡았다.
- **`ULTRA-AUTH-001`** — `--token="$VERCEL_TOKEN"` 같은 환경변수 참조를 하드코딩으로 보지 않는다.
- **`ULTRA-TLS-002`** — W3C·sitemap 표준 네임스페이스(`xmlns="http://www.w3.org/…"`)를 제외.

### 추가
- `tests/test_rule_false_positives.py` — 결함 5종 + 추가 2종의 **오탐 0건 / 실제 취약 탐지 유지**를
  한 쌍으로 고정하는 회귀 시험 63건.

### 수치
- pytest **1,097 passed · 2 skipped** (1,099 수집) · Ultra 룰 **154** · 패턴 504.

---

## [7.1.0] — 2026-03-15 — OmniSAST Quantum Defense 완성

### 추가
- **OmniCVE Fusion Engine** — 8개 글로벌 CVE 소스 단일 파이프라인 통합
  - 소스: NVD · CISA KEV · CIRCL VL · KISA KNVD · CVE.org · OSV.dev · CVEDetails · Snyk
  - 참조: nvd.nist.gov · cisa.gov/kev · cve.circl.lu · knvd.krcert.or.kr
- **7차원 Quantum Risk Score (QRS)**
  - 공식: CVSS(30%)+EPSS(25%)+KEV(20%)+시간(10%)+복잡도(7%)+KR(4%)+사이팅(8%)
  - Log4Shell (CVE-2021-44228) 실측: QRS 96.25/100 [CRITICAL]
- **역사 DB 20년치** (cve_pipeline/historical_db.py)
  - CWE Top 25: 2011~2026 (9개 연도, 225개 레코드) — cwe.mitre.org/top25
  - OWASP Top 10: 2003~2026 (9개 판본) — owasp.org/Top10
  - ISMS-P: 2013~2026 (9개 개정) — isms.kisa.or.kr
  - 증분 업데이트: MITRE CWE REST API + OWASP GitHub
- **CWE→CAPEC→ATT&CK 3중 매핑** — 15개 CWE 완전 매핑 (capec.mitre.org · attack.mitre.org)
- **Quantum-Safe 암호화 감사기** (scanner/quantum_safe_auditor.py)
  - NIST FIPS 203 (ML-KEM/Kyber) · FIPS 204 (ML-DSA/Dilithium) · FIPS 205 (SLH-DSA/SPHINCS+)
  - 2024.08 최종 확정 — csrc.nist.gov/projects/post-quantum-cryptography
  - 9개 양자 취약 알고리즘 탐지: RSA·ECDSA·ECDH·DH·MD5·SHA-1·AES-128·3DES·DSA
  - 4단계 전환 로드맵: 즉시(MD5제거) → 2027(하이브리드) → 2030(완전PQC)
- **Zero-Day 인텔리전스** (scanner/zeroday_intel.py)
  - CISA KEV 실시간 피드 (P1 5분 주기) — cisa.gov/kev
  - 한국 특화 고위험 제품 9개: 전자정부(×4.0)·HWP(×4.0)·Windows Server(×2.5)
- **Continuous Collector 데몬** (global_intel/collectors/continuous_updater.py)
  - P1(5분): CISA KEV·NVD | P2(1시간): CIRCL·KISA | P3(6시간): CWE·OWASP
  - P4(24시간): 국제기관 21개 | P5(7일): 역사 DB 전체 재동기화
- **멀티언어 Ultra Rules 19개** (rules/world_class/ultra_rules_multilang.py)
  - Kotlin 4개: SQLi·로깅·암호화·Intent인젝션
  - Swift 4개: UserDefaults·ATS·SQLi·탈옥탐지
  - Rust 4개: unsafe·unwrap·Command·하드코딩
  - TypeScript 5개: innerHTML·프로토타입오염·eval·JWT·오픈리다이렉트
  - R 2개: system()·하드코딩
- **멀티언어 통합 스캐너** (scanner/multilang_scanner.py) — 24개 언어 지원
- **KISA SW 보안약점 조치방법 가이드** (kisa/kisa_remediation_guide.py)
  - 17개 가이드 (SV-1~SV-EG-2), 한국 특화 4개
  - SV-40 주민등록번호 — 개인정보보호법 §24 (2023.09.15)
  - SV-EG-1 전자정부 MyBatis `${}` — 행정안전부 보안가이드
  - ARIA 국산 암호알고리즘 권고 (ISO/IEC 18033-3)
- **공급망 보안 분석기** (scanner/supply_chain_analyzer.py)
  - 악성 패키지 DB 10개 (event-stream·eslint-scope 등 실제 사례)
  - 타이포스쿼팅: Levenshtein 편집거리 기반 탐지
  - SLSA 4레벨 평가 — slsa.dev
  - SolarWinds·XZ Utils 패턴 탐지
- **컨테이너 보안 스캐너** (scanner/container_security.py)
  - CIS Docker Benchmark: DC-001~DC-008 (8개 규칙)
  - CIS Kubernetes Benchmark: K8S-001~K8S-005 (5개 규칙)
- **AI Guardian A19** (agent_ext/agent19_ai_guardian.py) — Claude API 통합, 폴백 모드 지원
- **Nexpose-style 자산 위험 관리** (scanner/asset_risk_manager.py)
  - CRITICAL→SEVERE→MODERATE→LOW 4등급 — help.rapid7.com/nexpose
  - SLA 자동 산정: 즉시·72h·7일·30일
- **OSV.dev 어댑터** (cve_pipeline/osv_adapter.py) — Google OSV, 패키지 직접 조회
- **CVEDetails 어댑터** (cve_pipeline/cvedetails_adapter.py) — 15개 제품, KR 특화 3개
- **VEX CycloneDX 1.6** (reports/vex_generator.py) — CISA VEX 권고 준수
- **Snyk-style 개발자 보고서** (reports/snyk_style_reporter.py)
- **크로스플랫폼 호환성** (utils/compat.py) — Windows·macOS·Linux 공통 동작
- **Windows 배치 파일**: install.bat · run.bat · make_all.bat
- **API 212개** — FastAPI + WebSocket /ws/scan-live
- **WebSocket 실시간 스캔**: /ws/scan-live

### 수정
- `/api/v1/omnicve/cwe/{cwe_id}` 와일드카드가 `cwe/top25`를 가로채는 경로 충돌 → 라우트 순서 변경
- `/api/v1/scan/{job_id}` 경로가 `/scan/languages` 요청 차단 → `/api/v1/rules/supported-languages`로 변경
- `HTMLResponse` import SyntaxError → 올바른 try/except 블록으로 수정
- `/health` 404 오류 → 루트 헬스체크 라우트 추가
- `health_check.py`의 `$(find ..)` 셸 명령 Python 버그 → pathlib으로 교체
- API 버전 `v7.1` → `v7.1.0` 통일

### 참조 소스 (32개 완전 반영)
```
NVD NIST         → nvd.nist.gov
CISA KEV         → cisa.gov/known-exploited-vulnerabilities-catalog
CIRCL VL         → cve.circl.lu
KISA KNVD        → knvd.krcert.or.kr
CVE.org          → cve.org
OSV.dev          → osv.dev
Snyk             → security.snyk.io
CVEDetails       → cvedetails.com/vulnerability-list
Tenable VPR      → tenable.com/cve/updated
FastCVE          → github.com/binareio/FastCVE
CWE MITRE        → cwe.mitre.org
CWE Top 25       → cwe.mitre.org/top25
CWE v4.19.1      → cwe.mitre.org/data/downloads.html
OWASP Top 10     → owasp.org/Top10
MITRE ATT&CK     → attack.mitre.org
CAPEC            → capec.mitre.org
NIST PQC         → csrc.nist.gov/projects/post-quantum-cryptography
NIST FIPS 203    → csrc.nist.gov/pubs/fips/203/final
NIST FIPS 204    → csrc.nist.gov/pubs/fips/204/final
NIST FIPS 205    → csrc.nist.gov/pubs/fips/205/final
Sysinternals     → learn.microsoft.com/en-us/sysinternals/downloads
Nexpose          → help.rapid7.com/nexpose/ko-kr/Files/glossary.html
KISA SW가이드    → kisa.or.kr
ISMS-P           → isms.kisa.or.kr
개인정보보호법    → law.go.kr/lsInfoP.do?lsiSeq=249803
SLSA             → slsa.dev
CIS Docker       → cisecurity.org/benchmark/docker
CIS K8s          → cisecurity.org/benchmark/kubernetes
po3nyo XSS       → po3nyo.tistory.com/91
po3nyo SQLi      → po3nyo.tistory.com/92
po3nyo Path      → po3nyo.tistory.com/93
po3nyo XXE       → po3nyo.tistory.com/95
```

---

## [7.0.0] — 2025-12-01

### 추가
- Sysinternals+ 포렌식 엔진 (Process Explorer·TCPView·Autoruns·RAMMap)
- VirusTotal 20개 신뢰 엔진 (AhnLab-V3·ALYac 🇰🇷 포함)
- SIGMA 30개 규칙 (한국 APT 전용 3개)
- Sysmon XML 파서 (26종 이벤트)
- AI 에이전트 A1~A18 (Risk Intelligence Graph)
- ISMS-P 2023 99개 통제 기준

---

## [6.0.0] — 2025-06-01

### 추가
- Ultra Rules 엔진 (135개 핵심 규칙 / 22개 언어)
- KR APT 위협 인텔리전스 (5개 그룹 / 26개 IoC)
- 글로벌 인텔리전스 (21개 기관 / 11개국)
- 위협 헌팅 라이브러리 (34개 쿼리)
- SARIF 2.1.0 GitHub 연동

---

**국가기록원 기록관리교육센터** | NextSAST v7.1.0
