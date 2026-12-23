#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scoring.py — 목적함수 채점과 승자 선택.

하드 게이트를 통과한 후보만 점수를 받는다.

  점수 = w_fp × 오탐 감소율 + w_speed × 속도 점수        (기본 0.7 / 0.3)

  · 오탐 감소율 = (기준선 FP − 후보 FP) / 기준선 FP   →  [−1, 1] 로 자른다.
       기준선 FP 가 0이면: 후보 FP 도 0이면 0.0, 아니면 −1.0.
  · 속도 점수   = (기준선 ms − 후보 ms) / 기준선 ms    →  [−1, 1] 로 자른다.
       코퍼스 전체 1패스 중앙값(ms) 기준.
  · 기준선의 점수는 자기 자신과 비교하므로 항상 0.0 이다.

승자 규칙
  1. 하드 게이트를 모두 통과한 후보 중 점수가 가장 높은 하나.
  2. 그 점수가 기준선 점수(0) + `min_score_delta`(기본 0.005 — 스캔 시간 노이즈 바닥)보다
     **엄격히** 높을 때만 승자로 채택한다. 아니면 기준선 유지(baseline_retained).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

DEFAULT_WEIGHTS = {"fp_weight": 0.7, "speed_weight": 0.3, "min_score_delta": 0.005}


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def fp_reduction(baseline_fp: int, candidate_fp: int) -> float:
    """기준선 대비 오탐 감소율. 기준선 FP 가 0이면 0(변화 없음) 또는 −1(오탐 증가)."""
    if baseline_fp <= 0:
        return 0.0 if candidate_fp <= 0 else -1.0
    return clamp((baseline_fp - candidate_fp) / float(baseline_fp), -1.0, 1.0)


def speed_score(baseline_ms: float, candidate_ms: float) -> float:
    """기준선 대비 스캔 시간 단축률(음수면 느려짐)."""
    if baseline_ms <= 0:
        return 0.0
    return clamp((baseline_ms - candidate_ms) / float(baseline_ms), -1.0, 1.0)


def score_metrics(candidate_metrics: Dict[str, Any], baseline_metrics: Dict[str, Any],
                  weights: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """후보 지표를 기준선 지표와 비교해 점수 구성요소를 돌려준다."""
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update({k: float(v) for k, v in weights.items() if k in w})
    base_fp = int(baseline_metrics.get("fp_flagged", 0))
    cand_fp = int(candidate_metrics.get("fp_flagged", 0))
    base_ms = float(baseline_metrics.get("scan_ms", 0.0) or 0.0)
    cand_ms = float(candidate_metrics.get("scan_ms", 0.0) or 0.0)

    fp_red = fp_reduction(base_fp, cand_fp)
    speed = speed_score(base_ms, cand_ms)
    score = w["fp_weight"] * fp_red + w["speed_weight"] * speed
    return {
        "fp_reduction": round(fp_red, 6),
        "speed_score": round(speed, 6),
        "score": round(score, 6),
        "weights": {"fp_weight": w["fp_weight"], "speed_weight": w["speed_weight"]},
        "baseline_fp": base_fp,
        "candidate_fp": cand_fp,
        "baseline_scan_ms": round(base_ms, 3),
        "candidate_scan_ms": round(cand_ms, 3),
    }


def select_winner(candidates: List[Dict[str, Any]], baseline_score: float,
                  min_score_delta: float = DEFAULT_WEIGHTS["min_score_delta"]) -> Optional[Dict[str, Any]]:
    """하드 게이트를 통과한 후보 중 최고 점수가 기준선을 `min_score_delta` 넘어설 때만 승자."""
    eligible = [c for c in candidates
                if c.get("gates_passed") and c.get("score") is not None]
    if not eligible:
        return None
    best = max(eligible, key=lambda c: (c["score"], -eligible.index(c)))
    if best["score"] > baseline_score + min_score_delta:
        return best
    return None


def rank_candidates(candidates: List[Dict[str, Any]]) -> None:
    """통과 후보에만 1..n 순위를 매긴다(탈락 후보는 rank=None)."""
    eligible = [c for c in candidates if c.get("gates_passed") and c.get("score") is not None]
    eligible.sort(key=lambda c: c["score"], reverse=True)
    for idx, cand in enumerate(eligible, start=1):
        cand["rank"] = idx
    for cand in candidates:
        if not (cand.get("gates_passed") and cand.get("score") is not None):
            cand["rank"] = None
