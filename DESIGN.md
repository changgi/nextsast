# NextSAST — 디자인 규칙 (DESIGN.md)

> 화면의 색 · 글꼴 · 간격 · 컴포넌트를 이 문서의 토큰만으로 정한다. 상세 점검은 `design-md` 스킬을 쓴다.
> 최종 갱신: 2026-12-25

NextSAST 의 화면은 세 곳이다. 토큰은 각 출처에서 가져온다 — 새 화면을 만들 때는 아래 표에 없는
색을 새로 만들지 말고 가장 가까운 토큰을 쓴다.

| 화면 | 소스 | 성격 |
|---|---|---|
| 쇼케이스(랜딩) | `docs/index.html` | 어두운 기본 + «밝은 종이» 전환 (`html[data-theme="paper"]`) |
| 콘솔 대시보드 | `dashboard/nextsast_dashboard.jsx` | 어두운 남색 콘솔, React 인라인 스타일 |
| HTML 리포트 | `reports/html_report.py` | 밝은 바탕 + 심각도 색 배지 |

## 색 (Color)

### 쇼케이스 — 어두운 기본 (`:root`, `docs/index.html`)

| 토큰 | 값 | 쓰임 |
|---|---|---|
| `--bg` | `#14110f` | 페이지 바탕 |
| `--bg2` | `#191512` | 보조 패널 바탕 |
| `--card` | `#1c1815` | 카드 · 코드 패널 |
| `--ink` | `#f4efe4` | 제목 · 강조 글자 |
| `--ink2` | `#cfc6b4` | 본문 |
| `--muted` | `#9a917f` | 보조 설명 · 라벨 |
| `--line` | `#312a24` | 기본 테두리 |
| `--line2` | `#3d342c` | 진한 테두리 |
| `--accent` | `#d98b74` | 강조 · 꺾쇠 · 초점 |
| `--accent2` | `#c9a35a` | 호버 보조 강조 |

### 쇼케이스 — 밝은 종이 (`html[data-theme="paper"]`)

`--bg #f7f3e9` · `--bg2 #f1ece0` · `--card #fffdf7` · `--ink #191512` · `--ink2 #3a332b` ·
`--muted #5f574b` · `--line #d9d0c0` · `--line2 #c3b8a4` · `--accent #a2472a` · `--accent2 #7d5a10`

### 콘솔 대시보드 (`dashboard/nextsast_dashboard.jsx`)

| 역할 | 값 |
|---|---|
| 바탕 | `#111827` |
| 패널 테두리 | `#1e2d45` |
| 강조 · 숫자 | `#00d4ff` |
| 위험 | `#ff3b5c` |
| 안전 | `#00ff88` |
| 경고 | `#ffd700` |
| 보조 보라 | `#a855f7` |
| 본문 | `#e2e8f0` |
| 보조 | `#94a3b8` |
| 흐린 보조 (라벨 전용) | `#64748b` |

### HTML 리포트 (`reports/html_report.py`)

| 심각도 | 글자 | 바탕 |
|---|---|---|
| CRITICAL | `#dc2626` | `#fee2e2` |
| HIGH | `#ea580c` | `#fff7ed` |
| MEDIUM | `#ca8a04` | `#fefce8` |
| LOW | `#2563eb` | `#eff6ff` |
| INFO | `#6b7280` | `#f9fafb` |

점수 등급: 안전 `#16a34a` · 양호 `#2563eb` · 주의 `#d97706` · 위험 `#dc2626`.
조치 상태: OPEN `#dc2626` · REVIEWING `#d97706` · TO_FIX `#ea580c` · IGNORED `#6b7280` · FIXED `#16a34a`.

## 글꼴 (Font)

- **쇼케이스** — 제목 `--serif`: `'Noto Serif KR', 'Noto Serif CJK KR', Georgia, '바탕', serif` ·
  본문 `--sans`: `system-ui, -apple-system, 'Apple SD Gothic Neo', 'Malgun Gothic', sans-serif` ·
  라벨 · 코드 `--mono`: `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`.
  본문 16.5px / 1.78, 리드 17.5px / 1.82, h2 `clamp(24px, 2.7vw, 31px)` 굵기 600,
  수치(`.fig b`) 34px 굵기 600, 라벨 monospace 10~11px 대문자(자간 .14~.18em).
- **대시보드** — `'Noto Sans KR', sans-serif`, 기준 13px. 숫자 · 배지 · 코드는 `monospace`.
- **리포트** — 시스템 글꼴 + `monospace`(코드 · 룰 ID). 본문 11~13px.

## 간격 (Spacing)

4px 배수의 눈금을 쓴다 — `4 · 8 · 12 · 16 · 24 · 32 · 48`.

| 위치 | 값 |
|---|---|
| 쇼케이스 wrap | 최대 1100px, 좌우 32px (620px 이하 20px) |
| 상단 바 | 최소 높이 64px, gap 16px |
| 섹션 · 카드 사이 | 24~32px, 리스트 행 12~18px |
| 대시보드 | 패널 padding 16px 18px / 24px 28px, 카드 gap 8 · 10 · 12, 목록 행 padding 10px 14px |
| 리포트 | 셀 padding 4~8px, 표 머리줄 monospace 10px |

## 컴포넌트 (Component)

- **버튼(`.btn`)** — 투명 바탕 + 1px `--line`, 최소 높이 44px, 모서리 각짐. 호버는 바탕
  `rgba(255,255,255,.05)` + 테두리 `--accent2`, `prefers-reduced-motion` 에서 전환을 끈다.
  주 버튼(`.btn.solid`)은 `--ink` 바탕 + 어두운 글자(`#171310`), 호버 `#fffaf0`.
- **테마 토글(`.themeToggle`)** — 최소 44×44px, 1px `--line2` 테두리, `aria-pressed` 로 현재 테마를
  알린다. 라벨은 «밝은 종이» ↔ «어두운 화면».
- **패널(`.panel`)** — 1px `--line` 테두리 + `--card` 바탕. 머리줄은 monospace 10.5px 대문자.
- **수치 카드(`.fig`)** — 수치 serif 34px 600, 라벨 monospace 10px 자간 .17em, 바탕 `--card`.
- **대시보드 카드** — 모서리 10px, 1px `#1e2d45` 테두리, padding 16px 18px, 숫자는 monospace 2rem 700.
- **배지(리포트 · 대시보드)** — 모서리 4px, monospace 10~11px 굵기 700, 심각도 색 쌍(글자/바탕)만 쓴다.
- **표** — 머리줄 monospace 10px 대문자 `--muted`, 행 구분 1px `--line`.

## 접근성 (Accessibility)

- **초점 표시** — `:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px }`.
  키보드로 모든 링크 · 버튼 · 토글에 닿아야 하고 초점을 숨기지 않는다.
- **건너뛰기 링크(`.skip`)** — 본문 바로 가기, 초점을 받으면 화면 안으로 들어온다.
- **본문 대비 4.5:1 이상** — 어두운 테마 `--ink2 #cfc6b4` / `--bg #14110f` ≈ 11.1:1,
  `--muted #9a917f` ≈ 6.0:1 · 밝은 종이 `--muted #5f574b` / `#f7f3e9` ≈ 6.4:1 ·
  대시보드 `#e2e8f0` / `#111827` ≈ 14.4:1, `#94a3b8` ≈ 6.9:1.
  대시보드의 `#64748b`(≈3.7:1)는 흐린 라벨 전용이라 본문에는 쓰지 않는다.
- **의미 전달은 색만으로 하지 않는다** — 심각도 · 상태는 색과 함께 텍스트 라벨(CRITICAL · 조치완료 등)을 붙인다.
- **이미지 · 장식** — 모든 `<img>` 에 `alt`, 장식 표시는 `aria-hidden="true"`, 내비는 `aria-label`.
- **모션** — `@media (prefers-reduced-motion: reduce)` 에서 스크롤 · 애니메이션 · 전환을 모두 끈다.
- **터치 대상** — 최소 44×44px(테마 토글 · 건너뛰기 링크 · 버튼).
