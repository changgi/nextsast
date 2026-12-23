# 병렬 토너먼트 러너 — Parallel Candidate Tournament + Auto-Selector

NextSAST의 룰·문맥 필터 튜닝을 **후보 경쟁**으로 바꾸는 장치다. 여러 후보 전략(패치)을
독립 git worktree 에서 동시에 평가하고, 하드 게이트를 통과한 후보만 목적함수로 채점해
기준선(baseline)보다 엄격히 높은 최고 점수 후보 하나만 자동으로 승자 채택한다.

```bash
python3 scripts/run_tournament.py --spec tournament/pilot_spec.json
python3 scripts/run_tournament.py --spec tournament/pilot_spec.json --apply
```

## 구성

| 파일 | 역할 |
|---|---|
| `scripts/run_tournament.py` | CLI 진입점 (`--spec` · `--out` · `--md` · `--apply` · `--workers` · `--keep-worktrees` · `--require-winner`) |
| `tournament/runner.py` | worktree 준비 → 병렬 평가 → 채점 → 승자 채택 → 정리 → 리포트 |
| `tournament/benchmark.py` | 골든 코퍼스 TP/FP 평가 + 스캔 소요시간(ms) 측정(후보 worktree 안에서 실행) |
| `tournament/selfscan.py` | 자기탐지 0건 게이트(후보 worktree 안에서 실행) |
| `tournament/gates.py` | 하드 게이트 오케스트레이션(타임아웃·종료코드·출력 꼬리) |
| `tournament/scoring.py` | 목적함수 계산·승자 선택(순수 함수) |
| `tournament/worktree.py` | git worktree 생성·패치 적용(`git apply --index`)·승자 커밋/브랜치·정리 |
| `tournament/report.py` | JSON 리포트를 Markdown 으로 그린다 |
| `tournament/pilot_spec.json` | 실제 3후보 파일럿 스펙 |
| `tournament/candidates/*.patch` | 후보 패치 3종(unified diff) |
| `samples/tournament/golden_corpus.json` | CRYPTO-BS-005 문맥 경계 골든 코퍼스(TP 14 · FP 12) |
| `tests/test_tournament.py` | 스코어링·게이트·worktree·러너 E2E 단위 시험 |

## 스펙(JSON)

```json
{
  "name": "CRYPTO-BS-005 context boundary pilot",
  "base_ref": "HEAD",
  "workers": 4,
  "baseline_gates": ["golden_tp"],
  "scoring": { "fp_weight": 0.7, "speed_weight": 0.3, "min_score_delta": 0.005 },
  "golden_corpus": { "path": "samples/tournament/golden_corpus.json",
                     "rounds": 5, "repeats": 5, "min_recall": 1.0, "timeout": 600 },
  "gates": {
    "pytest":        { "command": ["{py}", "-m", "pytest", "tests/", "-q", "-p", "no:cacheprovider"], "timeout": 1800 },
    "gate_selftest": { "command": ["{py}", "scripts/gate_selftest.py"], "timeout": 900 },
    "self_scan":     { "timeout": 600 }
  },
  "winner_branch_prefix": "tournament-winner/",
  "candidates": [
    { "id": "precision-boundaries", "description": "…", "patch": "tournament/candidates/precision_boundaries.patch" }
  ]
}
```

`{py}` 는 지금 실행 중인 파이썬(`sys.executable`)으로 치환된다. 후보마다 `patch`(기준선 대비
unified diff)를 둘 수 있고, 패치가 적용되지 않는 후보는 `patch_apply_failed` 로 탈락한다.
`baseline_gates` 는 기준선에 돌릴 게이트 목록이다(생략하면 기준선도 전 게이트 실행).
기준선은 후보가 아니므로, 파일럿에서는 시간을 아끼려 `["golden_tp"]` 만 돌리고 기준선이
초록인 상태(전체 pytest·gate_selftest·자기탐지)는 별도 전수 검증과 CI 가 확인한다.

## 하드 게이트 — 하나라도 실패하면 채점 대상에서 빠진다

| 게이트 | 통과 조건 |
|---|---|
| `golden_tp` | 골든 코퍼스 TP 재현율 **100%** (실탐 누락 즉시 탈락) |
| `self_scan` | 자기탐지 차단 심각도(CRITICAL·HIGH·MEDIUM) **0건** |
| `gate_selftest` | 저장소 게이트 자기시험 통과(종료코드 0) |
| `pytest` | 기존 테스트 스위트 회귀 **0건**(종료코드 0) |

각 게이트는 후보 worktree 안에서 별도 프로세스로 돌기 때문에 후보끼리·기준선과 서로
간섭하지 않는다. 모든 게이트 결과(통과 여부·종료코드·소요 시간·출력 꼬리)는 리포트에 남는다.
게이트 단계의 `golden_tp` 는 검출만 보므로 `rounds=1, repeats=1` 로 빠르게 돌리고,
속도 점수의 스캔 시간(ms)은 병렬 작업이 모두 끝난 뒤 후보별로 **순차 재측정**한다(아래).

## 목적함수 — 하드 게이트를 통과한 후보만 채점

```
점수 = w_fp × 오탐 감소율 + w_speed × 속도 점수        (기본 0.7 / 0.3)

오탐 감소율 = (기준선 FP − 후보 FP) / 기준선 FP        [−1, 1]
속도 점수   = (기준선 ms − 후보 ms) / 기준선 ms        [−1, 1]
```

* FP 는 골든 코퍼스의 FP 항목 중 대상 룰(`target_rule`, CRYPTO-BS-005)을 보고한 개수다.
* 스캔 시간은 코퍼스 전체 1패스의 중앙값(ms)이다. 병렬 게이트가 끝난 뒤 **다른 작업이 없는
  상태에서 한 후보씩 순차로** `rounds` 회 × `repeats` 패스 재측정해 병렬 부하 노이즈를 뺀다
  (`tournament.benchmark`, `scan_ms_source: sequential_timing_pass`).
* 기준선은 자기 자신과 비교하므로 항상 0.0점이다.

### 승자 규칙

1. 하드 게이트를 모두 통과한 후보 중 점수가 가장 높은 하나.
2. 그 점수가 `기준선(0) + min_score_delta`(기본 0.005 — 스캔 시간 노이즈 바닥)보다 **엄격히**
   높을 때만 승자 채택(`winner_adopted`). 아니면 기준선 유지(`baseline_retained`).

채택되면 승자 패치를 커밋한 로컬 브랜치 `tournament-winner/<id>` 를 남기고(`winner_branch`),
`--apply` 를 주면 메인 작업 트리에 `git apply` 로 적용한다(커밋은 별도). 승자·패배·탈락
모든 후보의 임시 worktree 는 `finally` 에서 `git worktree remove --force` + `prune` 으로
정리한다(`--keep-worktrees` 로만 남김).

## 골든 코퍼스

`samples/tournament/golden_corpus.json` — CRYPTO-BS-005(비밀 의존 비암호 난수) 문맥 필터의
오탐/실탐 경계 26항목이다.

* **TP 14** — 세션·재설정 코드·OTP·nonce·토큰 발급 모듈·CSRF·AES IV·초대 코드·salt·확인 코드·
  ticketCode·reservationCode 등 실제 비밀 문맥.
* **FP 12** — 240개 저장소 파일럿(2026-12-21)에서 드러난 경계 단어: `tokenCount` ·
  `secretSanta` · `license`(번호판) · `ticket`(지원 티켓 번호) · `code`(16진수 색상) ·
  `iv`(시뮬레이션 상태 변수) · `cert`(데모 배지) · `reset`(시뮬레이션 플래그) ·
  `secretary` · `verified` · `reserved` · `licensed`.

평가는 `rules.world_class.get_ultra_engine().scan_text(code, language, path)` 로 항목을
그대로 스캔해 `target_rule` 보고 여부만 센다(테스트 픽스처와 같은 호출 경로).

## 리포트

`outputs/tournament_report.json` 과 같은 이름의 `.md` 가 기본 산출물이다(`--out`·`--md` 로 변경).
JSON 에는 기준선·후보별 하드 게이트 결과, 지표(TP/FP/스캔 ms), 점수 구성요소, 순위,
승자(브랜치·SHA·패치 sha256·적용 여부), worktree 정리 상태가 들어간다.

## 실제 3후보 파일럿 — CRYPTO-BS-005 경계 단어

`tournament/pilot_spec.json` 은 실제 저장소에서 전체 하드 게이트(pytest 1,565건 수집·게이트
자기시험·자기탐지·골든 TP 100%)를 돌리는 파일럿이다. <!-- doc-sync:keep 2026-12-23 파일럿 당시 수집 수 기록 -->

| 후보 | 패치가 하는 일 | 예상 |
|---|---|---|
| `precision-boundaries` | `token`/`secret`/`code`/`ticket`/`license`/`cert`/`reset`/`reserv`/`verif` 를 비밀 문맥 합성어일 때만 보고, `iv` 는 파일에 암호 API 가 있을 때만 IV 로 본다 | TP 14/14 유지 · FP 12→0 → 오탐 감소율 1.0 |
| `minimal-context` | 이름이 정확히 `token`·`nonce`·`secret`·`csrf`·`otp`·`sessionId`·`password` 일 때만 보고 | 오탐은 최소지만 실탐 다수 누락 → `golden_tp` 탈락 |
| `comment-only` | 문맥 정규식 옆에 경계 단어 목록 주석만 추가(동작 변경 없음) | 게이트 통과 · 기준선과 같은 점수 → 차점(비채택) |

### 파일럿 실측 결과 (2026-12-23, 커밋 `5bfc2c6` 기준 · 소요 284초 · 작업자 4명)

기준선: `baseline` — TP 14/14(100.0%) · FP 12/12 · 25.839 ms · 점수 0.0
(기준선은 `baseline_gates: ["golden_tp"]` 로 골든 벤치마크만 돌렸다 — 전체 pytest 1,563 통과·
`gate_selftest` 4/4·자기탐지 0건은 이 커밋의 전수 검증과 CI 가 확인한다.)

| 후보 | 하드 게이트 | TP 재현율 | FP(오탐) | 스캔 시간 | 점수 | 판정 |
|---|---|---:|---:|---:|---:|---|
| `precision-boundaries` | 4/4 통과 | 14/14 (100.0%) | **0/12** | 26.834 ms | **0.688448** | **승자 채택** (1위) |
| `comment-only` | 4/4 통과 | 14/14 (100.0%) | 12/12 | 25.744 ms | 0.001103 | 통과·차점 (2위, 비채택) |
| `minimal-context` | 탈락 | 5/14 (35.7%) | 0/12 | – | – | 탈락 (하드 게이트) |

* `precision-boundaries` — 오탐 감소율 1.0(12→0) × 0.7 + 속도 −0.0385 × 0.3 = **0.688448**.
  속도 점수의 스캔 시간은 병렬 작업이 끝난 뒤 순차 재측정한 중앙값이다(26.834 ms).
  게이트: `golden_tp` TP 14/14 · `self_scan` 차단 0건 · `gate_selftest` 통과 · `pytest` 1,563 passed·2 skipped. <!-- doc-sync:keep 2026-12-23 파일럿 당시 pytest 통과 수 기록 -->
* `minimal-context` — 실탐 9건 누락(세션·재설정 코드·토큰 서비스·IV·초대 코드·확인 코드·ticketCode·
  reservationCode)으로 `golden_tp` 탈락(35.7% < 100%) · 기존 `tests/test_crypto_bs.py` 2건과
  골든 불변식 시험 1건이 실패해 `pytest` 게이트도 탈락.
* `comment-only` — 게이트는 모두 통과하고 오탐도 기준선과 같다. 순차 재측정에서 기준선보다
  0.001103 높은 점수(속도 점수 +0.0037)가 나왔지만 채택 문턱 0.005 에 못 미쳐 비채택.

승자 패치는 `tournament-winner/precision-boundaries` 브랜치(커밋 `16109867bb68`)와
`tournament/candidates/precision_boundaries.patch` 로 남았고, 모든 임시 worktree 는 정리됐다
(`worktrees.cleaned: true`, 메인 트리 무변경).

2026-12-23 커밋 `448b29e` 에서 이 승자 패치를 `main` 에 반영했다 — 골든 코퍼스 TP 14/14 · FP 0/12 ·
`pytest` 1,563 passed · 2 skipped · `gate_selftest` 4/4 · 자기탐지 차단 0건 · `verify_doc_sync --gate` 어긋남 0.
