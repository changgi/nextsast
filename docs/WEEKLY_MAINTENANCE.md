# 주간 유지보수 (WEEKLY_MAINTENANCE.md)

> 매주 한 번, 사람이 아니라 **에이전트가 돌려도 되는** 점검 목록. 결과는 숫자로 적는다(예: "`pytest` 1,579 passed").
> 규칙: 읽고 재는 것만 자동으로 한다. **커밋 · 푸시 · 배포 · 삭제는 사람의 승인 뒤에** 한다.
> 최종 갱신: 2026-12-25

## 체크리스트

- [ ] **죽은 코드(dead code)** — 아무도 부르지 않는 모듈 · 함수 · 내보내기 목록과 줄 수
  — `python3 -m pyflakes $(git ls-files '*.py') | grep -v "imported but unused" | grep -v "assigned to but never used"` 로 남은 경고를 세고, `git grep -n "def " <모듈>` 로 호출처 0인 함수를 표시한다.
- [ ] **안 쓰는 의존성** — `requirements.txt` 의 패키지 중 어디서도 import 되지 않는 것 (예: `semgrep` · `safety` 은 외부 CLI 로만 쓰는지 `sast_external/` 에서 확인)
  — 패키지마다 `git grep -n -E "^(import|from) <pkg>" -- '*.py'` 와 `git grep -n "<pkg>"` 를 비교한다.
- [ ] **불안정 테스트(flaky)** — 같은 시험을 3번 돌려 결과가 바뀌는 것을 표시하고 원인 한 줄
  — `for i in 1 2 3; do python3 -m pytest tests -q > /tmp/pytest_$i.log; tail -1 /tmp/pytest_$i.log; done` 로 세 번의 `passed` · `failed` · `skipped` 를 비교한다.
- [ ] **CI 시간** — 가장 느린 작업 3개의 소요 시간과 지난주 대비 증감
  — `gh run list -R changgi/nextsast --workflow ci.yml --limit 10 --json databaseId,conclusion,createdAt,updatedAt,event` 로 푸시 · 예약 실행의 소요를 계산하고 `ci_p90_minutes` 목표(12분)와 비교한다.
- [ ] **번들 · 저장소 용량** — 빌드 산출물 합과 큰 파일 TOP 5
  — `du -sh .git` 와 `git ls-files -z | xargs -0 du -k | sort -rn | head -5` 로 상위 5개 파일을 적는다.
- [ ] **문서 최신화** — README · docs/PRODUCT.md · DESIGN.md · docs/SECURITY.md 의 숫자와 명령이 코드와 맞나
  — `python3 scripts/measure_facts.py --pretty` 와 `python3 scripts/verify_doc_sync.py --gate` — 어긋남 0 이어야 한다.
- [ ] **의존성 · 보안** — 낡은 패키지(메이저 1개 이상 뒤)와 알려진 취약점, 비밀 키 섞임
  — `.github/workflows/ci.yml` 의 gitleaks 결과와 self-scan, `python3 -m pytest tests/test_suppression.py -q`(자기탐지 0 기준), `pip list --outdated` 를 확인한다.
- [ ] **남겨 둔 표시** — 코드의 TODO · FIXME · 임시 주석 개수와 늘어난 것
  — `git grep -n -E "TODO|FIXME|XXX|HACK" -- '*.py' | wc -l` 로 세고 지난주 값과 비교한다.
- [ ] **크래시 · 오류 로그** — 지난주 반복된 오류 상위 3개
  — `ls -t logs/ | head` 와 `grep -i -E "error|traceback|exception" logs/* | sort | uniq -c | sort -rn | head` 로 상위 3개를 적는다.

## 빠른 명령 (한 번에)

```bash
python3 scripts/measure_facts.py --pretty          # 룰 160 · 수집 1,581 · API 213 · WS 2
python3 scripts/verify_doc_sync.py --gate          # 문서 ↔ 코드 어긋남 0
python3 -m pytest tests -q                         # 1,579 passed · 2 skipped
python3 scripts/e2e_gate.py                        # 배포 관문 2/2
python3 scripts/gate_selftest.py                   # 게이트 자기시험 4/4
```

## 보고 형식

| 항목 | 지난주 | 이번 주 | 조치(했나 / 사람이 정할 것) |
|---|---|---|---|
| `pytest` passed | | | |
| CI 푸시 p90 (분) | | | |
| 저장소 `.git` 용량 | | | |
| 문서–코드 어긋남 | | | |
| TODO · FIXME 개수 | | | |
