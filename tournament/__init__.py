"""NextSAST 병렬 토너먼트 러너 — Parallel Candidate Tournament + Auto-Selector.

여러 후보 전략(패치)을 **독립 git worktree** 에서 동시에 평가한다.
하드 게이트(pytest 회귀 0 · gate_selftest · 자기탐지 0 · 골든 TP 재현율 100%)를
모두 통과한 후보만 목적함수(오탐 감소율 0.7 + 스캔 속도 0.3)로 채점하고,
기준선(baseline)보다 엄격히 높은 후보 하나만 승자로 채택한다.

구성
  tournament.benchmark  — 골든 코퍼스 TP/FP 평가 + 스캔 소요시간 측정(후보 worktree 안에서 실행)
  tournament.selfscan   — 자기탐지 0건 게이트(후보 worktree 안에서 실행)
  tournament.worktree   — git worktree 생성·패치 적용·정리
  tournament.gates      — 하드 게이트 오케스트레이션
  tournament.scoring    — 목적함수 채점 · 승자 선택
  tournament.runner     — 토너먼트 전체 실행 · 리포트(JSON/MD)
  scripts/run_tournament.py — CLI

쓰는 법
  python3 scripts/run_tournament.py --spec tournament/pilot_spec.json
  python3 scripts/run_tournament.py --spec <spec.json> --apply
"""
from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
