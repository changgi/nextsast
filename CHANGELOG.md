# NextSAST CHANGELOG

모든 주요 변경사항은 이 파일에 기록됩니다.
형식: [Keep a Changelog](https://keepachangelog.com/ko/1.0.0/)
버전: [Semantic Versioning](https://semver.org/lang/ko/)

---

## [7.3.0] — 2026-12-23 — 병렬 토너먼트 러너(Parallel Candidate Tournament + Auto-Selector) · CRYPTO-BS-005 골든 코퍼스

룰·문맥 필터 튜닝을 후보 경쟁으로 바꾼다. 여러 후보 패치를 **독립 git worktree** 에서 병렬로
평가하고, 하드 게이트를 통과한 후보만 목적함수(오탐 감소율 0.7 + 스캔 속도 0.3)로 채점해
기준선보다 엄격히 높은 최고 점수 후보 하나만 자동 승자 채택한다.

- `tournament/runner.py`·`gates.py`·`scoring.py`·`worktree.py`·`benchmark.py`·`selfscan.py`·`report.py`
- `scripts/run_tournament.py` CLI — `--spec` · `--out` · `--md` · `--apply` · `--workers` · `--keep-worktrees` · `--require-winner`
- 하드 게이트(탈락선): `pytest` 회귀 0 · `gate_selftest` 통과 · 자기탐지 0건 · 골든 TP 재현율 100%
- 목적함수: 0.7 × 오탐 감소율 + 0.3 × 속도 점수. 스캔 시간(ms)은 병렬 작업 종료 뒤 후보별 순차 재측정(중앙값)
- 승자 채택: 기준선(0) + `min_score_delta` 0.005 를 엄격히 넘을 때만. `winner_branch`(`tournament-winner/<id>`) · `--apply`
- 탈락·패배·승자 모든 후보의 임시 worktree 자동 정리(`git worktree remove --force` + `prune`)
- 골든 코퍼스 `samples/tournament/golden_corpus.json` — CRYPTO-BS-005 문맥 경계 TP 14 · FP 12
- 실제 3후보 파일럿(`tournament/pilot_spec.json`): `precision-boundaries` 승자 채택(점수 0.688448, 오탐 12→0, TP 14/14) ·
  `minimal-context` 하드 게이트 탈락(TP 5/14) · `comment-only` 통과·차점(비채택)
- `448b29e` — `precision-boundaries` 승자 패치를 `main` 에 반영(골든 TP 14/14 · FP 0/12). 승자 패치가 main 에 반영된 뒤에도 후보 패치 적용 시험이 통과하도록 `tests/test_tournament.py` 가 승자 패치를 되돌린 기준본에 대조
- 단위 시험 `tests/test_tournament.py` 36건 추가 — 전체 pytest **1,563 passed · 2 skipped** (1,565 수집)
- `docs/tournament_runner.md` · README 수치·버전 이력 · `scripts/doc_sync_facts.json` 동기화 · VERSION 7.3.0

## [7.2.0] — 2026-12-21 — Boneh–Shoup 암호 오용 P0 룰 6종(CRYPTO-BS-001~006) · 같은 줄 중복 보고 정리

《A Graduate Course in Applied Cryptography》(Boneh–Shoup, v0.6)의 장·절을 근거로 **암호 오용 P0 룰 6종**을
`rules/world_class/ultra_rules_crypto_bs.py` 에 추가했다. 기존 룰 체계(UltraRule 스키마·언어 정규화·
문맥 필터·심각도/CWE/ISMS-P/law_refs)를 그대로 따르고, 룰마다 책 근거(장·PDF 쪽/책 쪽)와 오탐 필터를 붙였다.

| 룰 ID | 이름 | 심각도 | 책 근거 (PDF/책) |
|---|---|---|---|
| `CRYPTO-BS-001` | ECB 운용 모드 사용 | CRITICAL | §4.1 (112/96), §5.3 (197/181) |
| `CRYPTO-BS-002` | 하드코딩된 키·IV·nonce | CRITICAL | §5.5 (217/201), §9.5 (393/377), §8.10 (340/324) |
| `CRYPTO-BS-003` | 인증 없는 암호화(무결성 누락) | HIGH | §9.1 (374/358), §9.4.1 (383/367), §12.2.1 (485/469) |
| `CRYPTO-BS-004` | 취약한 비밀번호 해시 | HIGH | §8.3 (309/293), §18.4 (738/724) |
| `CRYPTO-BS-005` | 비밀 의존 비암호 난수 (HIGH 비밀 문맥 / MEDIUM 일반) | HIGH | §3.1 (61/45), §3.7 (86/70), §3.10 (96/80) |
| `CRYPTO-BS-006` | TLS·인증서 검증 해제 | CRITICAL | §13.8 (582/566), §21.10 (911/897), §10.7 (433/417) |

### 같은 줄 중복 보고 정리 — `rules/overlap_dedupe.py`

기존 ULTRA-CRYPTO-001/002/003/006·ULTRA-TLS-001, KISA 약한해시·하드코딩 키·난수·JWT 룰,
Go/C#/Ruby 약한 해시 룰과 같은 (파일, 줄)이 겹친다. 룰 정의는 지우지 않고(기존 단위 시험·기준선
계보 보존), 합친 결과에서 **정본(CRYPTO-BS)이 그 줄을 보고했으면 그 줄의 기존 룰 보고를 내린다**.
`UltraRulesEngine.scan_text`(Ultra 안)·`main.py scan`(L1+Ultra 합친 뒤)·조직 스캔 `dedupe` 에 적용했다.
서로 다른 결함이 한 줄에 있으면(예: ECB + 하드코딩 키) 정본끼리라 둘 다 남는다.

### 문맥 필터 — `rules/match_filters.py` ㉜절(`crypto_bs_*`)

- `crypto_bs_scope`: 테스트·문서 경로(`tests/`·`docs/`·`test_*`·`*.md`) allowlist — `examples/`·`samples/` 는
  조직 스캔 정책대로 실제 코드로 본다.
- `crypto_bs_hardcoded_key`: 환경변수·시크릿 참조(`$VAR`, `os.environ`, `process.env`, `${{ secrets.* }}`),
  템플릿 보간, 자리표시자(`your_*`, `change-me`, `placeholder`, `example`, `dummy`) 제외.
- `crypto_bs_unauthenticated_encryption`: 같은 파일의 **코드 줄**에 HMAC·GCM·EtM 같은 인증 근거가 있으면 제외
  (주석 줄은 보지 않음). `createCipher(` 는 인증과 무관하게 항상 보고.
- `crypto_bs_weak_password_hash`: 주변(±4줄·선언 줄·파일 이름)에 password·auth 문맥이 있을 때만 보고.
- `crypto_bs_insecure_random`: 뚜렷한 UI·꾸밈 용도(색·지터·셔플·목업)는 건너뛰고, 비밀 문맥 HIGH / 일반 MEDIUM.
- `crypto_bs_tls_verify`: Python `verify=False` 는 HTTP/TLS 클라이언트 자리에서만( JWT `verify=False` 제외),
  개발용·자체서명 표시(`# dev-only …`)는 건너뛴다.

### 검증 · 문서

- `tests/fixtures/crypto_bs/` 양성·음성 fixture 13개 + `tests/test_crypto_bs.py` 131 시험.
- `pytest` 1,396 → **1,527 passed, 2 skipped**(1,529 수집).
- Ultra 룰 154(Ultra 135 + 멀티언어 19) → **160**(Ultra 141 + 멀티언어 19).
- 룰 카탈로그 `docs/crypto_bs_rules.md` · `scripts/doc_sync_facts.json`·`README.md` 수치 동기화 · VERSION 7.2.0.
- `scripts/gate_selftest.py` 4/4 · `scripts/verify_doc_sync.py --gate` 통과 · `scripts/e2e_gate.py` 2/2 · 자기탐지 0건 유지.
- **240개 저장소 파일럿**(`deliverables/nextsast-crypto-bs-20261221/pilot/`, 240/240 성공): 탐지 **24건** —
  `CRYPTO-BS-005` 14건(확정 실탐 3·실탐(낮음) 4·검토필요 7), `CRYPTO-BS-006` 10건(실탐(낮음)), 확정 오탐 0.
  `001`~`004` 은 탐지 0(실제 코드에 ECB·하드코딩 키·인증 없는 CBC·취약 비밀번호 해시 패턴이 없음).
  1차 파일럿의 `CRYPTO-BS-005` 「일반 MEDIUM」 80건(오탐률 20% 초과)은 문맥 필터를 보강해 14건으로 줄이고 출시했다.

---

## [Unreleased] — 2026-12-17 (6차) — 자기탐지 484 → **0** · 주석/docstring 건너뛰기 · `# nextsast:ignore` · 스니펫 카탈로그 JSON 분리

5차에서 171룰이 기준선이 되면서 **`nextsast` 자기탐지가 484건**(CRITICAL 108)이 됐다. 파일·줄을
전부 열어 원인을 나눠 보니 세 종류가 섮여 있었다 — 도구가 자기 코드에서 무엇을 보고 있었는지가
그대로 드러난 셈이다.

| 원인 | 건수 | 처리 |
|---|---:|---|
| **탐지 패턴·예시 문자열**(스캐너 지식베이스) | 175 | 스니펫 카탈로그를 `data/snippets/*.json` 으로 분리 · 의도된 줄에 `# nextsast:ignore` |
| **진짜 개선할 코드** | 265 | 아래 '고친 코드' — md5 지문·오류 상세 응답·`shell=True`·CORS·WebSocket Origin |
| **규칙 자체의 결함** | 44 | 아래 '고친 규칙' — 부분 문자열·문맥 오해 |

### 신규 — `# nextsast:ignore` / `# nextsast:ignore-file` (`rules/suppression.py`)

```python
x = os.system(cmd)                        # nextsast:ignore
PATTERN = r"eval\\s*\\("                   # nextsast:ignore KR-GOV-KISA-1-02-CODE-001
KEY = "AKIAIOSFODNN7EXAMPLE"              # nextsast:ignore — AWS 공식 예시 키
```

* `nextsast:ignore` — 그 줄의 모든 finding 을 버린다. 뒤에 룰 ID 를 쉼표로 적으면 그 룰만.
* `nextsast:ignore-file` — 파일 전체. **머리 20줄 안**에 있어야 한다(문자열 속 문구가 파일을 조용히 끄지 못하게).
* 표시가 없으면 아무것도 버리지 않는다 — 감도를 낮추는 기본값은 없다.

### 수정 — 주석·docstring 은 실행되지 않는다

L1 엔진은 처음부터 `#` 줄을 건너뛰었는데 **Ultra 엔진은 보지 않았다**. 그래서 룰 설명을 적은
주석(`# Math.random() 은 애니메이션용`)과 모듈 docstring(`Event 8 — CreateRemoteThread …`)이
HIGH/CRITICAL 로 올라갔다. 두 엔진이 `rules/suppression.py` 의 **같은 기준**으로 주석 줄·
(Python) 모듈/클래스/함수 docstring·줄 끝 주석 꼬리를 건너뛴다.

### 수정 — 고친 규칙 (오탐 0 · 탐지 유지 쌍을 `tests/test_rule_false_positives.py` N절에 고정)

| 룰 | 결함 | 고친 방식 |
|---|---|---|
| `ULTRA-SESS-001` | `cookie.*(?!.*SameSite)` 가 `Cookies`·`Login Data`(브라우저 아티팩트)·`cookie` 파라미터를 전부 잡았다 | 쿠키 **쓰기 싱크**(`set_cookie(`·`document.cookie =`·`res.cookie(`·`Set-Cookie:`)를 요구 + 필터 `cookie_attrs`(같은 줄·다음 4줄에 Secure/HttpOnly/SameSite 가 모두 있으면 통과) |
| `ULTRA-FIN-KR-002` | `pan\s*=\s*"[0-9]+"` 가 `colspan="5"` 의 `pan="5"` 에 적중 | 단어 경계 + 자릿수(12~19) + `\bpan\s*=` |
| `ULTRA-ATTCK-003` | `subprocess.*\[.*sh` 가 `["tshark"…]`·`["ls"…]`·`shlex` 에 적중 | `[\"'](?:[\w/\\.]*/)?(?:cmd\.exe|powershell|pwsh|bash|sh|zsh)[\"']` 또는 `shell=True` |
| `ULTRA-TLS-002` | `homepage="http://…"`·`print("http://…")`·`{http://maven.apache.org/…}` QName·`r"http://\\S+"` | 필터 `http_endpoint` 확장(메타 인자·표시 출력·QName·정규식) |
| `KR-GOV-KISA-LOG-PII-001` | `\bkey\b` 가 피드 키(`, key,`)·`API Key: '있음'` 을 잡았다 | 비밀 이름을 좁히고 필터 `log_pii`(존재 여부 신고는 통과) |
| `KR-GOV-KISA-2-05-PLAINTEXT-001` | `export VT_API_KEY='your_key'` 안내문·`AKIAIOSFODNN7EXAMPLE` | 필터 `literal_secret` 에 자리표시자 목록 |
| `ULTRA-AUTH-001` | 위와 같은 안내문이 CRITICAL | 필터 `literal_secret` 연결 |
| `VIBE-APIKEY-CLIENT` | `export VT_API_KEY="your_virustotal_api_key"` | 필터 `literal_secret` 연결 |
| `SBOM-NO-LOCKFILE` | 부정 lookahead 의 세 번째 갈래에 `[^\n]*` 이 빠져 `pip install … -r requirements.txt` 가 걸렸다 | `(?![^\n]*(?:==|--hash|\s-r\s))` |
| `ULTRA-GOV-003` | `WHERE cve_id=?` 바인딩 쿼리 | 필터 `param_sql` |
| `ULTRA-GOV-004` | `def approve(` 함수 정의(전자결재 라우트 아님) | 필터 `approval_route` — 앞 5줄에 라우트 선언이 있을 때만 |
| `ULTRA-AWS-003` | `logger.info("…", event.src_path)`(파일 이벤트) | `event[`·`event.get(` 만 |
| `ULTRA-SSRF-001` | `requests.get(URL, params={…})` 의 `params=` 키워드 | URL 인자 자리만 |
| `ULTRA-FW-004` | `xml.etree.ElementTree.parse`(표준 라이브러리는 외부 엔티티 미확장) | 필터 `xml_parser` — lxml/minidom/sax 만 |
| `KR-GOV-KISA-4-01-ERROR-INFO` | CLI 수집기의 `return {"error": str(e)}`(HTTP 응답 아님) | 필터 `http_error_response` — `return` 형태만 HTTP 표면이 있는 파일로 한정(객체 로깅 줄은 그대로) |
| `ULTRA-WEB-005` | `new WebSocket(…)`(클라이언트 생성자)·Origin 을 검사하는 핸들러 | 패턴에서 클라이언트 제외(`(?<!new\s)`) + 필터 `ws_origin`(핸들러 +30줄 안 검사) |
| `VIBE-AUTH-MISSING` | `/api/v1/health` 가 공개 경로로 인식되지 않았다 | `_PUBLIC_PATH` 에 `v\d+/` 허용 |

### 수정 — 고친 코드 (진짜 개선)

* **약한 해시 → SHA-256** (25곳): 포렌식 증거 무결성(`evidence_integrity`)·수집기 중복제거 키·
  캐시 키·스캔 비교 지문. `hashlib.md5` 26건 + `sha1` 1건이 사라지고, VT 조회 캐시도 SHA-256.
  쓰이지 않던 `_calc_md5()` 는 삭제.
* **오류 상세 응답**(`api/api_server.py`): `return {"error": str(e)}` 193곳 + `HTTPException(detail=str(e))` 7곳을
  `_api_error(e)`/`_error_detail(e)` 로 — 응답에는 `{"error": "내부 처리 중 오류가 발생했습니다", "error_ref": "…"}`,
  원인은 서버 로그(`ref=`)에만. 클라이언트로 파일 경로·SQL·내부 호스트명이 나가지 않는다(KISA-4-01 · CWE-209).
* **CORS** (`api/api_server.py`): `allow_origins=["*"]` → 기본은 교차 출처 없음, `NEXTSAST_ALLOWED_ORIGINS` 로만 개방.
* **WebSocket Origin**: `/ws/events`·`/ws/scan-live` 핸드셰이크에서 Origin 검사(`_ws_origin_ok`) — 다르면 1008(CWE-1385).
  데모 페이지는 `wss:` 를 자동 선택.
* **`shell=True` 제거**(`scripts/e2e_gate.py`·`gate_selftest.py`·`verify_doc_sync.py`): `shlex.split` + 인자 목록.
* **`assert` → 명시적 검사**(`scripts/migrate_db.py`): `python -O` 에서 사라지지 않게.
* **CI**: `pip install pyflakes==3.2.0`(고정) · `gitleaks` 시크릿 스캔 단계 추가(실행 워크플로 + 템플릿 2종).
* **`docs/i18n.js`**: 빈 `catch` 에 이유를 적고, 번역 문자열 출력 줄에 표시.

### 정리 — 지식베이스를 코드에서 꺼냈다

| 이전 | 이후 |
|---|---|
| `scanner/remediation_advisor.py` 의 `REMEDIATION_DB`(8종) | `data/snippets/remediation_db.json` |
| `scanner/patch_snippet_generator.py` 의 `PATCH_DB`(11종) | `data/snippets/patch_db.json` |
| `scanner/patch_snippets_multilang.py` 의 `MULTILANG_PATCH_DB`(13종) | `data/snippets/multilang_patch_db.json` |
| `kisa/kisa_remediation_guide.py` 의 `KISA_VULN_GUIDE`(17)·`KISA_CRYPTO_GUIDANCE`(6)·`KISA_TO_ISMS`(13) | `data/snippets/kisa_guide.json` |
| `scripts/demo_scan.py` 의 `VULN_SAMPLES`(6파일) | `samples/demo_bundle/` (데모는 그 디렉터리를 스캔) |

`rules/`·`samples/`·`tests/` 와 같은 성격(취약 예시 카탈로그)이라 조직 스캔의 자기 픽스처 목록에
`data/snippets/` 을 더했다(`run_org_scan.py`). 모듈 API(`REMEDIATION_DB`·`PATCH_DB`…)는 그대로다.

### 결과 — 자기탐지 (같은 파일 정책, 171룰)

| | 5차 `v171` | **6차** |
|---|---:|---:|
| 합계 | **484** | **0** |
| CRITICAL | 108 | 0 |
| HIGH | 104 | 0 |
| MEDIUM | 243 | 0 |
| LOW | 28 | 0 |
| INFO | 1 | 0 |

### 추가 — 전수 재스캔에서 드러난 규칙 결함 6종 (O절)

자기탐지가 0이 된 도구로 239저장소를 다시 재 본 뒤, 남은 미분류의 큰 몫에서 같은 종류의 결함을 더 고쳤다.

| 룰 | 결함 | 고친 방식 |
|---|---|---|
| `ULTRA-FILE-002` | `open\s*\(` 가 `urlopen(`·`Open(true)` 의 부분 문자열에 적중 | `(?<![\w.])open\(` + 입력 출처(HTTP) 필터 `user_path` |
| `ULTRA-SC-CHAN-001` | `password == ` 가 JS `===`(동등 연산자)에 적중 | `==(?!=[\s])` — `===` 제외 |
| `ULTRA-RT-001` | `os.environ["RANKING_FORCE_ART"] = "1"` 같은 **설정**을 시크릿 노출로 | 변수 이름이 KEY/TOKEN/SECRET/… 이고 값이 8자 이상일 때만 |
| `ULTRA-GOV-006` | `register.*user` 가 영어 산문(“the pasted register is read …”)에 적중 | `INSERT INTO …`·`save_user(`·`register_user(` 만 |
| `ULTRA-KR-006` | 이중 언어 라벨(`transfer`, `Overseas transfer`)을 국외이전으로 | `send/transfer/upload×overseas` **함수 호출** 또는 리전 인자 |
| `ULTRA-API-001` | 라우트마다 1건(파일 40개 → 40건) | 파일 단위 신호 — 제한 설정이 파일에 없을 때 첫 라우트 1건 |
| `ULTRA-CRYPTO-001` | 같은 md5 줄이 KISA-2-01(LOW)과 Ultra(HIGH)에서 **다른 심각도** | `weak_hash_context` 훅 연결(LOW/지문, HIGH/인증) |
| `ULTRA-WEB-007` | `[{query: '혼인'}, {query: '임명'}]` 같은 **설정 배열**을 GraphQL 배치 공격으로 | 필터 `graphql_batch` — `__typename`·`graphql`·`operationName` 흔적이 있을 때만 |
| `ULTRA-MED-KR-001` | 화면 상태 변수 `const diagnosis = …` 를 의료정보 평문 전송으로 | 필터 `medical_transport` — 전송 호출이 줄·다음 3줄에 있을 때만 |
| `KR-GOV-KISA-LOG-PII-001` | `"ANTHROPIC_API_KEY 없음 — .env 를 확인하세요"` 같은 **설정 안내문** | 필터에 설정 안내 문맥 추가(`없음`·`미설정`·`확인하세요` …) |

### 시험
- `tests/test_suppression.py` 신규(25건) — 표시 문법·주석/docstring 판별·두 엔진 통합·**자기탐지 상한 0건**
- `tests/test_rule_false_positives.py` 280 → **335**(N절 13개 클래스 + O절 1개 클래스, 오탐 0 + 탐지 유지 쌍)
- 전체 **1,396 passed · 2 skipped**(1,398 수집) · `gate_selftest` 통과 · `verify_doc_sync --gate` 4/4

## [Unreleased] — 2026-12-17 (5차) — 171룰 기준선 전환에 맞춘 심각도 조정 · CI 중복 사본 제거

4차 전수(239저장소)에서 66룰 2,937 → 171룰 3,684(+747)이 됐고, 그 증가분의 60%가 두 룰이었다.
두 룰의 **탐지는 그대로 두고 심각도만 HIGH → MEDIUM** 으로 내려, 171룰을 기본 룰셋으로 올린다.

### 변경 — 심각도 (`rules/rules_v5_extended.py`)

| 룰 | 이전 | 이후 | 전수 171룰 탐지 | 왜 |
|---|---|---|---:|---|
| `KR-GOV-KISA-4-01-ERROR-INFO` | HIGH (7.5) | **MEDIUM (5.5)** | 298 | 값이 대부분 `str(e)`·`err.message` 한 줄이다. 스택 트레이스·DB 접속 문자열·환경변수가 통째로 나가는 경우가 아니다 |
| `CI-AI-SECRET-SCAN-SKIP` | HIGH (7.5) | **MEDIUM (5.5)** | 102 | 유출이 아니라 "유출을 잡을 장치가 없다"는 **예방 격차**다. 파일당 1건으로 이미 좁혀 두었다 |

탐지는 유지되고 위험 점수 가중치만 HIGH(8) → MEDIUM(2) 로 바뀐다(`run_org_scan.py`).
`tests/test_rule_false_positives.py` 에 회귀 4건을 더해 **룰 기본값과 finding 심각도**를 함께 고정했다.

### 정리 — 중복 CI 보관본 제거

`ci/github-workflows/ci.yml` 은 `.github/workflows/ci.yml` 과 **바이트까지 같은 사본**(245줄, `diff` 0)이었다.
`.github/workflows/ci.yml` 이 실제로 실행되므로 사본을 지웠다. 남은 `security-scan.yml`·`nextsast.yml` 은
`.github` 에 없는 원본이라 그대로 둔다. README 의 활성화 안내도 두 파일 기준으로 고쳤다.

### 시험
- `tests/test_rule_false_positives.py` 276 → **280 passed**
- 전체 **1,314 passed · 2 skipped**(1,316 수집) · `gate_selftest` 4/4 · `e2e_gate` 2/2 · `verify_doc_sync --gate` 4/4

## [Unreleased] — 2026-12-17 (4차) — 신규 105룰 정규식 결함 정리 (171룰 파일럿 재측정)

3차에서 L1 룰셋 배선을 고친 뒤 `--l1-ruleset all`(171룰) 파일럿이 5개 저장소에서
66룰 523건 → **8,060건**(+1,441%)을 냈다. 늘어난 7,537건을 실제 파일·줄로 확인하니
**95%가 신규 룰의 정규식 결함**이었고, 결함 28종을 고쳤다. 전수(239저장소) 측정에서는
라우트 인증·CSRF·LLM 룰에서 같은 결함군이 8종 더 드러나 함께 정리했다.

### 수정 — 정규식 결함 (건수가 큰 순)

| 룰 | 파일럿 | 결함 | 고친 방식 |
|---|---:|---|---|
| `KR-GOV-KISA-4-01-ERROR-INFO` | 7,152 | `console\.error.*req\|res` 의 `\|` 가 최상위 교대라 **`res` 가 든 아무 줄**(results·preset·address·aria-pressed)이 걸렸다 | `console\.(?:error\|warn)\([^)\n]*\b(?:req\|res)\b` — 요청·응답 객체를 찍는 줄만 |
| `KR-GOV-KISA-5-05-XXSS` | 152 | `innerHTML = (?!.*sanitize)` 가 XSS-001 과 **같은 줄을 두 번** 셈 | 일반 출력 싱크는 XSS-001 에 맡기고, 5-05 는 `req.query`·`location.hash` 등 **요청 값이 HTML 로 나가는 줄**만 |
| `KR-GOV-KISA-5-06-SSRF` | 44 | `user`·`input` **부분 문자열**이라 `User-Agent` 헤더·`urllib.request.Request(` 가 걸렸다 | 입력 출처를 이름으로 지목(`req.query`·`request.args`·`user_url`·`target_url`) |
| `SBOM-LICENSE-CONFLICT` | 43 | lockfile 의존성 줄마다 1건 + `LGPL-3.0` 이 `GPL-3.0` 부분 문자열로 걸림 | `"license": "A?GPL-3.0` + 필터 `dependency_manifest`(잠금 파일 제외·파일당 1건) |
| `MCP-NO-AUDIT-LOG` | 34 | `server.tool(` **도구 등록마다** 1건 | 필터 `mcp_audit_log` — 파일에 감사 로그가 있으면 통과, 없으면 서버 1건 |
| `CI-AI-SECRET-SCAN-SKIP` | 26 | `steps:(?!…gitleaks)` 는 줄 단위 매칭이라 못 봄 → 모든 `steps:` | 필터 `ci_secret_scan` — 파일 전체에 시크릿 스캔 단계가 있는지 보고, 없으면 1건 |
| `SAAS-TWILIO-KEY` | 13 | `AC[a-z0-9]{32}` 가 lockfile `integrity` base64 와 일치 | `AC` + 32자리 16진수 + 값 자리(할당·따옴표) · `literal_secret` |
| `SKILL-CRED-STEAL` | 12 | `fetch.*(?:token|secret)` 가 **정상 API 호출**을 걸었다 | 자격증명 파일·키 이름 + 전송이 붙은 줄만 (필터 `cred_egress`) |
| `KR-GOV-KISA-2-03-RAND-WEAK` | 10 | `import random` 한 줄, 샘플 이미지 생성용 `random.choice(` 가 HIGH | 사용 자리만 보고 심각도 훅(`rand_security_context`) — 보안 자리 HIGH, 그 밖 LOW |
| `RELIABILITY-ERROR-BUDGET-MISS` | 6 | `slo` 가 `linkSlots`·`isLoading`, `target` 이 `links[ref] = target` 안에서 걸림 | 단어 경계 |
| `RELIABILITY-NO-GRACEFUL-SHUTDOWN` | 6 | CLI 스크립트의 `process.exit(1)` | 필터 `server_process` — 서버를 띄우는 파일에서만, 파일당 1건 |
| `SBOM-NO-LOCKFILE` | 6 | 워크플로의 `pip install` 줄마다 1건 | 필터 `ci_unpinned_install` — CI·Dockerfile·requirements 안에서 파일당 1건 |
| `KR-GOV-KISA-2-01-CRYPTO-WEAK` | 6 | 식별자·중복제거용 `hashlib.sha1(slug)` 가 HIGH | 심각도 훅 `weak_hash_context` — 인증·서명·무결성 자리 HIGH, 그 밖 LOW |
| `AI-LLM06-SENSITIVE-LEAK` | 6 | `f"... {secret} ..."`(비밀기록물 **건수**)를 LLM 노출로 판정 | LLM 입력 줄에서 자격증명 이름이 함께 있을 때만 |
| `KR-GOV-KISA-5-07-DESERIAL` | 5 | `JSON.parse(tc.function.arguments)` 의 `function` 이 `Function` 으로 적중 | `\beval\s*\(`·`\bnew\s+Function\s*\(` 호출만 |
| `KR-GOV-KISA-4-02-SENSITIVE-LOG` | 5 | 변수 이름 `secret`(건수)을 총찍는 줄 | 자격증명 이름(`secret_key`·`client_secret`·`access_token`)만 |
| `RELIABILITY-DEPLOY-NO-ROLLBACK` | 4 | 워크플로의 `deploy:` job 마다 1건 | 필터 `deploy_rollback` — 파일에 롤백 경로가 없을 때 파일당 1건 |
| `KR-GOV-KISA-6-01-SBOM` | 3 | 워크플로의 `package.json` **파일명 언급** | 필터 `self_manifest` — 매니페스트 파일 자신의 의존성 목록만 |
| `GRAPHQL-PERSISTED-UNVERIFIED` | 2 | `cache.*query` 가 평범한 `cacheKey` 에 적중 | APQ 설정 자리(`persistedQueries:`)만 |
| `KR-GOV-KISA-5-02-OPEN-REDIRECT` | 1 | `mailtoUrl` 이 `url` 부분 문자열로 적중 | 단어 경계 |
| `KR-GOV-KISA-6-02-IAC-PRIV` | 1 | `Action.*\*` 가 기록 메타데이터 JSON 에서 적중 | `"Action": "*"` 형태·`cluster-admin`·`privileged: true` |

### 추가 — 문맥 필터 (`rules/match_filters.py`)
`dependency_manifest` · `mcp_audit_log` · `ci_secret_scan` · `server_process` ·
`deploy_rollback` · `ci_unpinned_install` · `self_manifest` · `cred_egress` ·
`weak_hash_context`(심각도 훅). 한 줄로 알 수 없는 "이 파일에 있다/없다"를 보는
도우미 `_file_has` · `_first_in_file` 를 더했다(`_r()` 에 `match_filter=` 인자).

### 재측정 (도구 `74a14f6`)
- 파일럿 5저장소(같은 클론): 66룰 523 → 171룰 **573**(+9.6%). 수정 전 8,060 → 573.
- 전수 239저장소: 66룰 2,937 → 171룰 **3,684**(+25.4%), CRITICAL 355 → 405, HIGH 1,949 → 2,439.
  남은 증가분의 60%가 `KR-GOV-KISA-4-01-ERROR-INFO`(298)·`CI-AI-SECRET-SCAN-SKIP`(102) — 둘 다 의도대로.
- **기준선은 여전히 66룰** — 171룰 전환은 창기님 판단(두 룰 심각도 조정 여부) 뒤에.

### 시험
- `tests/test_rule_false_positives.py` — 신규 105룰 결함 회귀 **106건 추가(170 → 276)**.
  결함마다 (오탐 0건 · 실제 탐지 유지) 쌍으로 고정한다.
- 전체 **1,310 passed · 2 skipped**(1,312 수집) · `gate_selftest` 4/4 · `e2e_gate` 2/2 ·
  `verify_doc_sync --gate --measure` 5/5.

## [Unreleased] — 2026-12-17 (3차) — 살균 래퍼·난수 문맥·TOCTOU + L1 룰셋 배선 수정

2차 재스캔(3,620건)의 남은 항목을 처리했다. 이번에는 정규식이 아니라 **값의 출처와 자리**를
보는 필터·심각도 훅이 필요했다(`trustedHtml(html)` 는 이미 이스케이프된 값이고,
애니메이션용 `Math.random()` 은 보안 난수 결함이 아니다).

### 수정 — 배선 (중요)
- **L1 룰셋이 66개로만 돌던 문제** — `scanner/hybrid_runner.py` 가 import 시점에
  `from rules.rule_set import RULE_SET` 으로 리스트 객체를 붙잡아 두어, 호출자가
  `rules.rule_set.RULE_SET = get_all_rules()`(171룰)로 바꿔도 반영되지 않았다.
  이제 `active_rules()` 가 **호출 시점에** 모듈 속성을 읽는다. `HybridRunner(rules=…)` 로
  명시하는 길도 열었고, `get_all_rules()` 는 룰 ID 기준 중복 제거로 **호출을 반복해도 171** 이다
  (전에는 두 번째 호출이 276 으로 불어났다).

### 추가 — 심각도 훅 (`rules/match_filters.py`)
- `register_severity()` / `severity_for()` — 매칭은 유지하고 심각도만 문맥으로 바꾼다.
  L1·Ultra 두 엔진이 같은 훅을 쓴다.

### 수정 — 룰
- **`KR-GOV-KISA-1-04-XSS-001`** (1,295건) — `innerHTML = escapeHtml(html)` 처럼 **실제 이스케이프·
  살균 래퍼**(`escapeHtml`·`escHtml`·`htmlEncode`·`sanitizeHtml`·`DOMPurify.sanitize` …)를
  거친 값은 XSS 가 아니다. 살균 안 된 변수·보간·결합은 그대로 잡는다.
  - **`trustedHtml(...)` 은 제외하지 않는다** — 2026-12-17 확인 결과 그 함수는 이스케이프가 아니고
    `createHTML: (html) => html` 로 문자열을 그대로 돌려주는 Trusted Types 정책이다
    (agentic-web·reading-desk `runtime/trusted-types.js`). `innerHTML = trustedHtml(userHtml)` 는
    진정한 XSS 이므로 남긴다(창기님 결정 (b)).
- **`KR-GOV-KISA-4-03-EXCEPT-001`** (214건) — 빈 `catch (e) {}` 는 의도적으로 오류를 삼키는
  자리가 대부분이라 **INFO** 로 내린다(탐지는 유지, 위험 점수 가중치 0).
- **`KR-GOV-KISA-2-09-RAND-001`** (208건) · **`ULTRA-CRYPTO-006`** — 난수 자리로 심각도를
  가른다. 예약코드·토큰·인증·세션 자리는 HIGH, UI 지터·색상·셔플·`random.Random(seed)` 은 LOW.
  앞줄을 볼 때는 **선언 줄**(`def`·`function`·`const` …)만 본다 — 옆 함수의 `session`·`verify`
  단어를 주워 와 엉뚱한 줄을 HIGH 로 올리던 것을 막는다.
- **`ULTRA-BL-002`** (78건) — `os.path.exists(...)` + `open(...)` TOCTOU 는 빌드·렌더 스크립트의
  **읽기**에서 위험이 아니다. 잔액·재고 상태 변경, 임시·업로드·비밀 경로에 쓰기/삭제일 때만 남긴다.

### 추가 — 스캔 파이프라인 (기본값 전환)
- `--exclude-data-dirs` · `--exclude-test-paths` 를 **기본 ON** 으로 바꿨다(끄기: `--no-…`).
  테스트 제외 범위는 **tests 계열만**(`tests/`·`test_*.py`·`*.spec.*`)으로 좁혔다 —
  `samples/`·`examples/` 는 데모 앱의 실제 실행 코드라 남긴다.
- `--exclude-self-fixtures` (기본 ON) — `nextsast` 자기 저장소의 룰 카탈로그(`rules/`)·
  취약 예제(`samples/`)·회귀 시험(`tests/`)은 구조적 자기탐지라 뺕다.
- `--l1-ruleset baseline|all` — 기본은 **baseline(66룰)** 으로 지난 회차와 같은 기준선을 지킨다.
  `all`(171룰)은 신규 105룰의 탐지량·오탐 성향을 파일럿으로 재는 용도.
- `--prev-run` — 비교 기준 run 을 지정해 정책 효과를 분리한다.

### 시험
- `tests/test_rule_false_positives.py` 129 → **170건**(3차 41건 추가, 살균 래퍼 XSS 회귀 1건 이동 포함).
  결함마다 (오탐 0건 / 실제 탐지 유지) 쌍 — 배선은 "룰셋을 바꾸면 실제로 도는지"까지 고정하고,
  `trustedHtml` 이 제외 목록에 **없다**는 결정 (b) 도 시험으로 고정한다.

### 수치
- pytest **1,204 passed · 2 skipped** (1,206 수집). 전수 재스캔·전후 수치는 아래 회차 보고 참조.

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
