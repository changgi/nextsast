---
name: verify
description: "NextSAST 변경이 실제로 동작하는지 E2E로 확인한다. 빌드 → API 서버 실행 → health·facts·doc-sync·pytest·e2e 확인 → 수치 목표 비교. 테스트만으로 통과라고 말하지 않는다."
---

# verify — 실제로 돌려서 확인한다

NextSAST 변경을 끝냈다고 말하기 전에 이 스킬을 쓴다. 절차와 수치는 같은 폴더의 `verify.recipe.json` 에 있다.

## 규칙

1. 레시피의 `build` → `launch` → `checks` 순서대로 **실제로 실행**한다. 단위 테스트 · 타입 검사만으로 대신하지 않는다.
2. 한 번에 돌리려면: `python3 <툴킷>/skills/agentic-repo-standard/scripts/repo_standard.py run --project .`
   (`<툴킷>` 은 `ai-dev-toolkit` 저장소의 로컬 경로).
   보고서는 `--out <폴더>`(기본 `.verify/`)의 `verify-report.json` · `verify-report.md` 에 남는다.
3. **건너뜀(skip)은 통과가 아니다.** 서버가 안 떴거나 확인을 못 했으면 FAIL 로 보고한다.
4. `budgets` 의 숫자 목표를 넘으면 FAIL 이다. `ready_ms` 는 «실행 → `/api/v1/health` 200» 까지 잰다.
   `ci_p90_minutes` 처럼 이 레시피가 직접 못 재는 목표는 통과로 세지 않고 «못 쟀다(N/A)» 고 적는다.
5. 실패하면 고치고 `checks` 를 다시 돌린다. 테스트 수 · 룰 수처럼 문서에 적는 숫자는
   `scripts/measure_facts.py` 로 코드에서 다시 잰 뒤 `scripts/verify_doc_sync.py --gate` 로 맞춘다.

## 레시피가 하는 일 (`.claude/skills/verify/verify.recipe.json`)

| 단계 | 내용 |
|---|---|
| build | `python3 -m compileall -q .` (전체 문법 컴파일) · `python3 -c "import fastapi, uvicorn, pytest"` (실행 의존 확인, 네트워크 없음) |
| launch | `python3 -m uvicorn api.api_server:app --host 127.0.0.1 --port 8080` → `http://127.0.0.1:8080/api/v1/health` (최대 60초) |
| checks | `health-ok` · `facts`(measure_facts) · `doc-sync`(verify_doc_sync --gate) · `pytest`(tests -q) · `e2e`(e2e_gate) |
| budgets | `ready_ms` 5000 · `ci_p90_minutes` 12 (N/A — 못 잼) |

## 수치 목표

`budgets` 는 레시피를 고칠 때만 바꾼다. 바꾸면 이유를 한 줄 적는다(예: "2026-12-25 첫 실측 ready_ms 604~1,013ms → 목표 5,000ms").
변경 뒤에는 `lint`(에이전틱 저장소 표준)와 `run` 을 둘 다 다시 돌린다.

## 이 저장소에서 자주 쓰는 확인

```bash
python3 scripts/measure_facts.py            # 룰 160 · 수집 1,581 · HTTP 213 · WS 2
python3 scripts/verify_doc_sync.py --gate   # 문서 ↔ 코드 수치 어긋남 0
python3 -m pytest tests -q                  # 1,579 passed · 2 skipped
python3 scripts/e2e_gate.py --json reports/e2e.json   # 쇼케이스 HTTP · 샘플 스캔 왕복 2/2
python3 scripts/gate_selftest.py            # 게이트 자기시험 4/4 (bandit 콘솔 바이너리가 PATH 에 없을 때)
python3 scripts/benchmark.py                # 성능 벤치마크 14항목
```
