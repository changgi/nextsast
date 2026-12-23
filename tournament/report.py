#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report.py — 토너먼트 결과(report dict)를 사람이 읽는 Markdown 으로 그린다."""
from __future__ import annotations

from typing import Any, Dict, List

STATUS_LABEL = {
    "winner_adopted": "승자 채택 (winner_adopted)",
    "baseline_retained": "기준선 유지 (baseline_retained — 기준선보다 높은 후보 없음)",
    "baseline_gate_failed": "기준선 게이트 실패 (baseline_gate_failed — 토너먼트 중단)",
}


def _esc(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _pct(value: Any) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "–"


def _metrics_cells(metrics: Dict[str, Any] | None) -> List[str]:
    if not metrics:
        return ["–", "–", "–", "–"]
    tp = f"{metrics.get('tp_detected')}/{metrics.get('tp_total')} ({_pct(metrics.get('recall'))})"
    fp = f"{metrics.get('fp_flagged')}/{metrics.get('fp_total')}"
    ms = metrics.get("scan_ms")
    return [tp, fp, f"{ms} ms" if ms is not None else "–", ""]


def render_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    add = lines.append
    name = report.get("name") or "tournament"
    add(f"# NextSAST 병렬 토너먼트 리포트 — {name}")
    add("")
    add(f"- 상태: **{STATUS_LABEL.get(report.get('status'), report.get('status'))}**")
    add(f"- 생성: {report.get('generated_at')} · 소요 {report.get('elapsed_seconds')}초 · "
        f"작업자 {report.get('workers')}명")
    add(f"- 기준선: `{report.get('base_ref')}` = `{str(report.get('base_sha', ''))[:12]}`")
    if report.get("spec"):
        add(f"- 스펙: `{report.get('spec')}`")
    sc = report.get("scoring", {})
    add(f"- 목적함수: 점수 = {sc.get('fp_weight')} × 오탐 감소율 + {sc.get('speed_weight')} × 속도 점수 "
        f"(채택 문턱: 기준선 + {sc.get('min_score_delta')})")
    gc = report.get("golden_corpus", {})
    add(f"- 골든 코퍼스: `{gc.get('path')}` (라운드 {gc.get('rounds')} × 반복 {gc.get('repeats')}, "
        f"최소 재현율 {_pct(gc.get('min_recall'))})")
    tm = report.get("timing", {})
    if tm:
        add(f"- 스캔 시간(ms): 병렬 작업 종료 뒤 후보별 순차 재측정(중앙값, {tm.get('rounds')}회×{tm.get('repeats')}패스) — "
            f"대상: {', '.join(tm.get('measured_for') or []) or '–'}")
    if report.get("baseline_gates"):
        add(f"- 기준선 게이트 범위: {', '.join(report['baseline_gates'])} (기준선은 후보가 아니다 — "
            f"나머지 게이트는 후보에만 적용)")
    add("")

    add("## 1. 결과 요약")
    add("")
    add("| 순위 | 후보 | 하드 게이트 | TP 재현율 | FP(오탐) | 스캔 시간 | 점수 | 기준선 대비 | 판정 |")
    add("|---|---|---|---:|---:|---:|---:|---:|---|")
    base = report.get("baseline", {})
    base_metrics = base.get("metrics") or {}
    add(f"| 기준선 | `baseline` | {'통과' if base.get('gates_passed') else '실패'} | "
        f"{base_metrics.get('tp_detected', '–')}/{base_metrics.get('tp_total', '–')} "
        f"({_pct(base_metrics.get('recall'))}) | "
        f"{base_metrics.get('fp_flagged', '–')}/{base_metrics.get('fp_total', '–')} | "
        f"{base_metrics.get('scan_ms', '–')} ms | 0.0 | 0.0 | 기준선 |")
    for cand in report.get("candidates", []):
        m = cand.get("metrics") or {}
        gate_txt = "통과" if cand.get("gates_passed") else "탈락"
        score = cand.get("score")
        delta = cand.get("score_delta_vs_baseline")
        verdict = "승자 채택" if cand.get("selected") else gate_txt
        if cand.get("gates_passed") and not cand.get("selected"):
            verdict = "통과(차점)" if cand.get("rank") else "통과"
        add(f"| {cand.get('rank') or '–'} | `{_esc(cand.get('id'))}` | {gate_txt} | "
            f"{m.get('tp_detected', '–')}/{m.get('tp_total', '–')} ({_pct(m.get('recall'))}) | "
            f"{m.get('fp_flagged', '–')}/{m.get('fp_total', '–')} | "
            f"{m.get('scan_ms', '–')} ms | "
            f"{'–' if score is None else score} | "
            f"{'–' if delta is None else f'{delta:+.6f}'} | {verdict} |")
    add("")

    winner = report.get("winner")
    add("## 2. 승자 채택")
    add("")
    if winner:
        add(f"- 승자: **`{winner.get('id')}`** — 점수 {winner.get('score')} "
            f"(기준선 대비 {winner.get('score_delta_vs_baseline'):+.6f})")
        add(f"- 승자 브랜치: `{winner.get('winner_branch') or '(생성 실패)'}`"
            + (f" · 커밋 `{str(winner.get('winner_sha'))[:12]}`" if winner.get("winner_sha") else ""))
        add(f"- 패치: `{winner.get('patch')}` (sha256 `{str(winner.get('patch_sha256'))[:16]}…`)")
        add(f"- `--apply` 적용: {'예' if winner.get('applied_to_worktree') else '아니오(승자 브랜치·패치 파일로 채택)'}"
            + (f" — {winner.get('apply_detail')}" if winner.get("apply_detail") else ""))
        add("")
        add("적용 가이드(수동):")
        add("")
        add("```bash")
        add(f"git apply {winner.get('patch')}")
        add("```")
    else:
        add("- 승자 없음 — 하드 게이트를 통과한 후보가 없거나 기준선 점수보다 엄격히 높은 후보가 없습니다. "
            "기준선(baseline)을 유지합니다.")
    add("")

    add("## 3. 후보별 하드 게이트")
    add("")
    for cand in report.get("candidates", []):
        add(f"### `{_esc(cand.get('id'))}` — {'통과' if cand.get('gates_passed') else '탈락'}")
        if cand.get("description"):
            add("")
            add(f"{cand.get('description')}")
        add("")
        if cand.get("patch"):
            add(f"- 패치: `{cand.get('patch')}`" + (f" · 적용 실패: {cand.get('apply_error')}" if cand.get("apply_error") else " · 적용됨"))
        add("")
        add("| 게이트 | 통과 | 상세 | 소요(s) |")
        add("|---|---|---|---:|")
        for g in cand.get("hard_gates", []):
            add(f"| {g.get('id')} | {'✅' if g.get('passed') else '❌'} | {_esc(g.get('detail'))} | {g.get('seconds')} |")
        if cand.get("elimination_reasons"):
            add("")
            add("탈락 사유:")
            for reason in cand["elimination_reasons"]:
                add(f"- {_esc(reason)}")
        add("")

    wt = report.get("worktrees", {})
    add("## 4. worktree 정리")
    add("")
    add(f"- 작업 루트: `{wt.get('root')}`")
    add(f"- 정리됨: {'예' if wt.get('cleaned') else '아니오'}" + (f" — {'; '.join(wt.get('notes', []))}" if wt.get("notes") else ""))
    add("")
    return "\n".join(lines) + "\n"
