#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_tournament.py — NextSAST 병렬 토너먼트 러너 CLI.

여러 후보 전략(패치)을 독립 git worktree 에서 병렬로 평가하고, 하드 게이트
(pytest 회귀 0 · gate_selftest · 자기탐지 0 · 골든 TP 재현율 100%)를 통과한
후보만 목적함수(오탐 감소율 0.7 + 속도 점수 0.3)로 채점해 기준선보다 엄격히
높은 최고 점수 후보 하나를 자동 채택한다.

쓰는 법
  python3 scripts/run_tournament.py --spec tournament/pilot_spec.json
  python3 scripts/run_tournament.py --spec <spec.json> --out outputs/report.json --md outputs/report.md
  python3 scripts/run_tournament.py --spec <spec.json> --apply          # 승자 패치를 메인 작업 트리에 적용
  python3 scripts/run_tournament.py --spec <spec.json> --keep-worktrees  # 디버깅: worktree 유지
  python3 scripts/run_tournament.py --spec <spec.json> --require-winner  # 승자 없으면 exit 1

종료코드
  0  실행 완료(승자 채택 또는 기준선 유지)
  1  --require-winner 인데 승자 없음
  2  스펙 오류
  3  기준선(baseline) 게이트 실패 — 토너먼트 중단
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tournament.runner import TournamentRunner, write_report  # noqa: E402


def load_spec(path: pathlib.Path) -> dict:
    spec = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("스펙은 JSON 객체여야 한다")
    if not isinstance(spec.get("candidates"), list) or not spec["candidates"]:
        raise ValueError("스펙에 candidates 목록이 필요하다")
    for cand in spec["candidates"]:
        if not isinstance(cand, dict) or not cand.get("id"):
            raise ValueError("후보마다 id 가 필요하다")
    gc = spec.get("golden_corpus")
    if not isinstance(gc, dict) or not gc.get("path"):
        raise ValueError("golden_corpus.path 가 필요하다")
    gates = spec.get("gates")
    if not isinstance(gates, dict) or "pytest" not in gates or "gate_selftest" not in gates:
        raise ValueError("gates.pytest 와 gates.gate_selftest 명령이 필요하다")
    return spec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NextSAST 병렬 토너먼트 러너")
    parser.add_argument("--spec", default="tournament/pilot_spec.json", help="토너먼트 스펙 JSON")
    parser.add_argument("--repo", default=str(ROOT), help="저장소 경로(기본: 이 스크립트의 저장소)")
    parser.add_argument("--out", default="outputs/tournament_report.json", help="리포트 JSON 저장 경로")
    parser.add_argument("--md", default="", help="리포트 Markdown 경로(기본: --out 의 확장자만 .md)")
    parser.add_argument("--work-root", default="", help="worktree 임시 루트(기본: 저장소 옆 .nextsast-tournament)")
    parser.add_argument("--workers", type=int, default=0, help="동시 평가 작업자 수(기본: 기준선+후보 수)")
    parser.add_argument("--apply", action="store_true", help="승자 패치를 메인 작업 트리에 적용")
    parser.add_argument("--keep-worktrees", action="store_true", help="정리하지 않고 worktree 를 남긴다(디버깅)")
    parser.add_argument("--require-winner", action="store_true", help="승자가 없으면 종료코드 1")
    args = parser.parse_args(argv)

    repo = pathlib.Path(args.repo).resolve()
    spec_path = pathlib.Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = (repo / spec_path).resolve()
    try:
        spec = load_spec(spec_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"스펙 오류: {exc}", file=sys.stderr)
        return 2

    out_json = pathlib.Path(args.out)
    if not out_json.is_absolute():
        out_json = repo / out_json
    md_path = pathlib.Path(args.md) if args.md else out_json.with_suffix(".md")
    if not md_path.is_absolute():
        md_path = repo / md_path

    runner = TournamentRunner(
        spec, repo, spec_path=spec_path,
        work_root=args.work_root or None,
        workers=args.workers or None,
        keep_worktrees=args.keep_worktrees,
        apply_winner=args.apply,
    )
    try:
        report = runner.run()
    except ValueError as exc:
        print(f"스펙 오류: {exc}", file=sys.stderr)
        return 2

    write_report(report, out_json, md_path)
    status = report["status"]
    winner = report.get("winner")
    print(f"토너먼트 상태: {status}")
    if winner:
        print(f"승자: {winner['id']} · 점수 {winner['score']} (기준선 대비 {winner['score_delta_vs_baseline']:+.6f})")
        print(f"승자 브랜치: {winner.get('winner_branch')}")
    print(f"리포트: {out_json}")
    print(f"리포트(MD): {md_path}")

    if status == "baseline_gate_failed":
        return 3
    if args.require_winner and status != "winner_adopted":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
