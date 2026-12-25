# NextSAST — 위협 모델 (SECURITY.md)

> 위험을 재는 기준. 기능을 더할 때 **신뢰 경계**를 먼저 본다. 상세 감사는 `agent-guardrail-gate` 스킬을 쓴다.
> 최종 갱신: 2026-12-25

이 문서는 **제품 설계의 위협 모델**이다. 지원 버전 · 취약점 보고 절차 · 운영 시 지켜야 할 설정은
저장소 루트의 [`SECURITY.md`](../SECURITY.md) 에 있다.

## 자산 (Assets)

| 자산 | 어디에 있나 | 지켜야 하는 이유 |
|---|---|---|
| 스캔 대상 소스 코드 · 스니펫 | 입력 경로, `nextsast-results/`, JSON·SARIF·HTML 리포트 | 취약점이 있으면 그 자체가 공격 지도가 된다 |
| 스캔 결과 · 리포트 | `nextsast-results/`, `reports/e2e.json`, API 응답 | 절대 경로 · 내부 구조가 외부로 새면 안 된다 |
| API 키 (`NEXTSAST_API_KEY`) | 환경변수 | 보호된 API · WebSocket 엔드포인트의 인증 |
| 외부 연동 비밀 | `.env` (`VT_API_KEY`, `SLACK_WEBHOOK`, `GITHUB_TOKEN`, `JIRA_TOKEN`, `SMTP_PASS`, `NVD_API_KEY`) | 유출되면 외부 서비스 권한과 할당량이 넘어간다 |
| CVE · KISA · 위협 인텔 DB | `*.db`, `data/`, `forensic_data/` | 판정 근거의 무결성 |
| 감사 증적 | `compliance/audit_trail.py` 가 남기는 기록 | 누가 언제 무엇을 스캔했는지 설명할 근거 |
| 저장소 자체 | `changgi/nextsast` (public) | 룰셋 · 쇼케이스 · CI 워크플로의 무결성 |

## 행위자 (Actors)

- **로컬 사용자 · CI 러너** — `main.py` CLI 로 스캔하고, 테스트와 게이트를 돌린다.
- **REST API · WebSocket 클라이언트** — `X-API-Key` 헤더로 인증하는 호출자. 브라우저 · 스크립트 · 다른 서비스.
- **스캔 대상 저장소의 작성자** — 신뢰하지 않는 입력을 넣는 쪽(외부에서 받은 코드, 생성형 AI 가 만든 코드).
- **외부 데이터 제공자** — NVD · CISA KEV · KISA · OSV · GitHub Advisory 등 피드와 외부 도구(bandit · semgrep · Trivy 등).
- **잘못 움직이는 AI 에이전트** — 스캔 대상 파일이나 이슈 본문에 심긴 문장을 지시로 받아들이는 경우.
- **공격자** — 서비스의 공개 표면(HTTP · WebSocket)과 공개 저장소를 노리는 쪽.

## 신뢰 경계 (Trust boundaries)

1. **파일 시스템 → 스캐너** — `--path` 로 들어온 파일은 **믿지 않는 데이터**다. 스캐너는 읽고 보고할 뿐,
   파일 안의 문장을 지시로 따르지 않는다. 경로는 `sanitize_path()` 가 `realpath` 로 정규화해 기준
   폴더 밖(`../` 등)으로 나가지 못하게 막는다.
2. **HTTP · WebSocket → API 서버** — 요청 본문 · 헤더 · 쿼리 · WebSocket `Origin` 은 믿지 않는다.
   보호 엔드포인트는 `X-API-Key` 검증(`ApiKeyAuth`)을 거치고, 요청 수는 `RateLimiter`(분당 120회,
   메모리)로 제한한다. CORS 는 기본 닫혀 있고 `NEXTSAST_ALLOWED_ORIGINS` 로만 연다.
   WebSocket 은 허용 목록에 없는 `Origin` 이면 1008 로 끊는다(CWE-1385).
3. **인터넷 → CVE · 위협 인텔 수집기** — 외부 피드 응답은 형식 · 크기 · 시간 제한을 두고 파싱한다.
   동기화는 선택 기능이며 인터넷이 없는 망에서는 꺼 둘 수 있다.
4. **CLI → 외부 도구 · AI 에이전트** — bandit · semgrep · safety 같은 외부 도구는 인자 배열(argv)로만
   부르고 `shell=True` 로 문자열을 조립하지 않는다. L2 에이전트 실행은 `--agent-timeout` 으로 제한한다.
5. **저장소 → CI · 릴리스** — `main` 에 들어오는 변경은 CI 의 gitleaks · py_compile · pyflakes ·
   pytest · 게이트 자기시험 · 문서–코드 동기화를 거친다. 비밀은 `.env` 로만 두고 커밋하지 않는다.
6. **브라우저 → 쇼케이스** — 정적 페이지(`docs/`)는 사용자 입력을 받지 않는다. 정적 HTML 에서 온
   텍스트를 코드로 실행하지 않는다.

## 위협 (Threats · STRIDE)

| STRIDE | 이 제품에서 가장 위험한 위협 | 지금의 대응 |
|---|---|---|
| **S**poofing | API 키 없이 · 남의 키로 보호 엔드포인트 호출 | `ApiKeyAuth` 가 `X-API-Key` 를 검증. `NEXTSAST_API_KEY` 가 비면 개발용 기본 키를 만들 뿐이므로 운영에서는 반드시 설정한다 |
| **T**ampering | 스캔 대상 저장소에 심은 파일 · 외부 피드 응답으로 결과 · 룰을 조작 | 스캔 대상은 데이터로만 취급, 룰 · 수치는 `measure_facts.py` · `verify_doc_sync.py` · 게이트 자기시험으로 고정 |
| **R**epudiation | 누가 어떤 스캔을 돌렸는지 설명 못 함 | `compliance/audit_trail.py` 감사 증적, CI 실행 로그, `verify` 보고서(`verify-report.json`) |
| **I**nformation disclosure | SARIF · 리포트의 절대 경로 · 스니펫 유출, `.env` · 키 커밋 | `nextsast-results/` · `.env` · `*.key` · `*.pem` `.gitignore`, CI gitleaks, 자기탐지 0 기준(`tests/test_suppression.py`) |
| **D**enial of service | 큰 저장소 · 무한 대기하는 에이전트 · 요청 폭주 | `--agent-timeout`, `RateLimiter`(분당 120회), `verify.recipe.json` 의 `timeout_s`, 스캔 파일 수 상한 |
| **E**levation of privilege | 경로 순회로 기준 밖 파일 읽기 · 교차 사이트 WebSocket · CORS 오용 | `sanitize_path()` 의 `realpath` 검사, WebSocket `Origin` 검사, CORS 기본 닫힘, 신뢰할 수 없는 코드는 Docker 격리 실행 권장 |

**가장 먼저 보는 셋** — ① 인증 없는 엔드포인트가 새로 열렸는가 ② 사용자 · 파일 경로 입력이 파일
시스템 · 셸로 흘러가는가 ③ 비밀 · 절대 경로가 로그 · 리포트 · 커밋에 남는가.

## 비밀 관리 (Secrets)

- 키 · 토큰은 **환경변수 또는 `.env`** 로만 둔다. `.env.example` 은 자리표시자만 두고, 실제 값은
  `.gitignore` 로 커밋에서 막는다(`.env`, `.env.local`, `*.key`, `*.pem`, `secrets.yaml`).
- `NEXTSAST_API_KEY` 는 쉼표로 여러 키를 받는다. 키를 바꿀 때는 새 키를 먼저 넣고 옛 키를 뺀다.
  환경변수가 비어 있으면 개발용 기본 키가 만들어지므로 **운영 배포에서는 절대 비워 두지 않는다**.
- CI 비밀은 GitHub Actions `secrets.*` 로만 주입한다(예: `NVD_API_KEY`). 로그에 값을 찍지 않는다.
- 저장소의 취약 예제(`samples/`) · 룰 카탈로그(`docs/crypto_bs_rules.md`)의 가짜 키는 탐지 시험용이며,
  gitleaks allowlist(`.gitleaks.toml`)로 그 경로만 봐준다. 새 예시 키를 다른 경로에 만들지 않는다.
- 비밀이 커밋된 것을 발견하면 키를 먼저 회전하고, 이력을 정리한 뒤 root `SECURITY.md` 의 절차로 알린다.

## 취약점 신고 (Reporting)

- **공개 이슈에 취약점을 쓰지 않는다.** 저장소 루트 [`SECURITY.md`](../SECURITY.md) 의 절차를 따른다 —
  이메일 `security@archives.go.kr`, 제목 `[NEXTSAST-VULN] <한 줄 설명>`.
- 응답 목표: 초기 확인 48시간 · 평가 7일 · CRITICAL 패치 14일 · HIGH 패치 30일 · 공개 공시 패치 후 90일.
- 제보에는 영향 버전 · 컴포넌트 · 재현 단계 · 예상 영향 범위를 적는다. 재현에 필요한 비밀 · 개인정보는
  마스킹해서 보낸다.

## 알려진 제약

- SARIF 출력에는 절대 파일 경로가 들어갈 수 있다 — 외부 공유 전 경로를 지운다.
- L2 AI 에이전트는 `--agent-timeout` 을 주지 않으면 오래 걸릴 수 있다.
- CVE · KISA DB 는 외부 데이터의 서명을 검증하지 않는다 — 원본 피드의 신뢰도에 따른다.
- REST API 를 외부에 노출할 때는 TLS(HTTPS)와 리버스 프록시 뒤에 두고, 기본 호스트 바인딩(`0.0.0.0`)을
  내부망으로 제한한다.
