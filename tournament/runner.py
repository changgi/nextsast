#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""runner.py — 병렬 토너먼트 전체 실행.

순서
  1. 기준선(baseline)과 모든 후보의 git worktree 를 기준 커밋에서 만든다(순차 생성).
  2. 후보 패치를 각자 worktree 에 적용한다(실패하면 그 후보는 패치 단계에서 탈락).
  3. ThreadPoolExecutor 로 **기준선 + 후보를 동시에** 평가한다(게이트·벤치마크는
     각자 worktree 에서 별도 프로세스로 돌기 때문에 서로 간섭하지 않는다).
  4. 하드 게이트를 모두 통과한 후보만 오탐 감소율 0.7 + 속도 점수 0.3 으로 채점하고,
     기준선(0점)보다 엄격히 높은 최고 점수 후보 하나만 승자로 채택한다.
  5. 승자는 `winner_branch`(패치 커밋을 가리키는 로컬 git 브랜치)로 남기고,
     `--apply` 면 메인 작업 트리에 패치를 적용한다.
  6. 탈락·패배 후보를 포함해 모든 worktree 는 finally 에서 자동 정리한다.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from . import gates as gates_mod
from . import scoring as scoring_mod
from . import worktree as wt_mod
from .report import render_markdown

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_name(text: str) -> str:
    return SAFE_NAME.sub("_", str(text)).strip("._") or "task"


def _patch_sha256(patch_path: pathlib.Path) -> str:
    try:
        return hashlib.sha256(patch_path.read_bytes()).hexdigest()
    except OSError:
        return ""


class TournamentRunner:
    def __init__(self, spec: Dict[str, Any], repo_root: str | pathlib.Path,
                 spec_path: Optional[str | pathlib.Path] = None,
                 work_root: Optional[str | pathlib.Path] = None,
                 workers: Optional[int] = None, keep_worktrees: bool = False,
                 apply_winner: bool = False, python_executable: Optional[str] = None):
        self.spec = spec
        self.repo_root = wt_mod.repo_toplevel(pathlib.Path(repo_root).resolve())
        self.spec_path = str(spec_path) if spec_path else ""
        self.work_root = (pathlib.Path(work_root).resolve() if work_root
                          else self.repo_root.parent / ".nextsast-tournament")
        self.workers = int(workers) if workers else int(spec.get("workers") or 0) or None
        self.keep_worktrees = bool(keep_worktrees)
        self.apply_winner = bool(apply_winner)
        self.python = python_executable or wt_mod.python_executable()

    # ── helper ────────────────────────────────────────────────────────────────
    def _candidate_patch_path(self, cand: Dict[str, Any]) -> Optional[pathlib.Path]:
        patch = cand.get("patch")
        if not patch:
            return None
        return (self.repo_root / patch).resolve()

    def _eval_task(self, worktree: pathlib.Path, gate_ids: Optional[List[str]] = None) -> Dict[str, Any]:
        try:
            return gates_mod.evaluate_candidate(worktree, self.spec, self.python, gate_ids=gate_ids)
        except Exception as exc:  # noqa: BLE001 — 한 후보의 예외가 토너먼트 전체를 죽이지 않는다
            return {
                "hard_gates": [],
                "gates_passed": False,
                "elimination_reasons": [f"evaluation_error: {type(exc).__name__}: {exc}"],
                "metrics": None,
            }

    # ── main ──────────────────────────────────────────────────────────────────
    def run(self) -> Dict[str, Any]:
        spec = self.spec
        base_ref = spec.get("base_ref", "HEAD")
        base_sha = wt_mod.resolve_ref(self.repo_root, base_ref)
        corpus_cfg = spec["golden_corpus"]
        weights = dict(scoring_mod.DEFAULT_WEIGHTS)
        weights.update({k: float(v) for k, v in (spec.get("scoring") or {}).items() if k in weights})
        min_delta = weights["min_score_delta"]

        candidates = list(spec.get("candidates") or [])
        if not candidates:
            raise ValueError("스펙에 candidates 가 없다")

        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run_dir = self.work_root / f"run-{stamp}-{os.getpid()}"
        run_dir.mkdir(parents=True, exist_ok=False)

        worktrees: Dict[str, pathlib.Path] = {}
        patch_errors: Dict[str, str] = {}
        patch_paths: Dict[str, Optional[pathlib.Path]] = {"baseline": None}
        results: Dict[str, Dict[str, Any]] = {}
        started = time.perf_counter()

        try:
            # 1) worktree 생성(순차 — .git 잠금 공유)
            worktrees["baseline"] = wt_mod.create_worktree(
                self.repo_root, base_sha, run_dir / "baseline")
            for cand in candidates:
                cid = str(cand["id"])
                if cid in worktrees:
                    raise ValueError(f"후보 id 가 중복된다: {cid}")
                worktrees[cid] = wt_mod.create_worktree(
                    self.repo_root, base_sha, run_dir / _safe_name(cid))
                patch_paths[cid] = self._candidate_patch_path(cand)

            # 2) 후보 패치 적용
            for cand in candidates:
                cid = str(cand["id"])
                pp = patch_paths[cid]
                if pp is None:
                    continue
                try:
                    wt_mod.apply_patch(worktrees[cid], pp, stage=True)
                except wt_mod.WorktreeError as exc:
                    patch_errors[cid] = str(exc)

            # 3) 병렬 평가
            task_ids = ["baseline"] + [str(c["id"]) for c in candidates]
            baseline_gates = spec.get("baseline_gates")  # None → 기준선도 전 게이트 실행
            max_workers = self.workers or len(task_ids)
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {}
                for tid in task_ids:
                    if tid in patch_errors:
                        results[tid] = {
                            "hard_gates": [],
                            "gates_passed": False,
                            "elimination_reasons": [f"patch_apply_failed: {patch_errors[tid]}"],
                            "metrics": None,
                        }
                        continue
                    gate_ids = baseline_gates if tid == "baseline" else None
                    future_map[pool.submit(self._eval_task, worktrees[tid], gate_ids)] = tid
                for future in concurrent.futures.as_completed(future_map):
                    tid = future_map[future]
                    results[tid] = future.result()

            # 3.5) 스캔 시간(ms) 순차 재측정 — 병렬 작업이 끝난 뒤 한 후보씩 재서 노이즈를 없앤다.
            timing_ids: List[str] = []
            timing_ok = False
            if results.get("baseline", {}).get("metrics") is not None:
                timing_ids.append("baseline")
            for cand in candidates:
                cid = str(cand["id"])
                res = results.get(cid, {})
                if res.get("gates_passed") and res.get("metrics") is not None:
                    timing_ids.append(cid)
            for tid in timing_ids:
                timing = gates_mod.run_timing_pass(worktrees[tid], corpus_cfg, self.python)
                if timing and results.get(tid, {}).get("metrics") is not None:
                    results[tid]["metrics"]["scan_ms"] = timing.get("scan_ms")
                    results[tid]["metrics"]["scan_ms_rounds"] = timing.get("scan_ms_rounds")
                    results[tid]["metrics"]["scan_ms_source"] = "sequential_timing_pass"
                    timing_ok = True
                else:
                    results[tid]["metrics"]["scan_ms_source"] = "gate_phase(fallback)"

            baseline_res = results["baseline"]
            baseline_metrics = baseline_res.get("metrics")

            # 4) 기준선 게이트 확인
            status = "baseline_gate_failed"
            winner_info: Optional[Dict[str, Any]] = None
            winner_branch: Optional[str] = None
            winner_sha: Optional[str] = None
            applied_ok = False
            applied_detail = ""

            baseline_out = {
                "id": "baseline",
                "description": spec.get("baseline_description", "기준선(base_ref, 패치 없음)"),
                "hard_gates": baseline_res.get("hard_gates", []),
                "gates_passed": bool(baseline_res.get("gates_passed")),
                "elimination_reasons": baseline_res.get("elimination_reasons", []),
                "metrics": self._public_metrics(baseline_metrics),
                "score_parts": None,
                "score": None,
                "score_delta_vs_baseline": 0.0,
                "rank": None,
                "selected": False,
            }

            candidates_out: List[Dict[str, Any]] = []
            if baseline_out["gates_passed"] and baseline_metrics is not None:
                baseline_parts = scoring_mod.score_metrics(baseline_metrics, baseline_metrics, weights)
                baseline_out["score_parts"] = baseline_parts
                baseline_out["score"] = 0.0  # 자기 자신과 비교 → 항상 0
                baseline_score = float(baseline_out["score"])

                for cand in candidates:
                    cid = str(cand["id"])
                    res = results.get(cid, {})
                    metrics = res.get("metrics")
                    entry: Dict[str, Any] = {
                        "id": cid,
                        "description": cand.get("description", ""),
                        "patch": cand.get("patch"),
                        "patch_sha256": _patch_sha256(patch_paths[cid]) if patch_paths.get(cid) else "",
                        "applied": cid not in patch_errors and bool(cand.get("patch")),
                        "apply_error": patch_errors.get(cid),
                        "hard_gates": res.get("hard_gates", []),
                        "gates_passed": bool(res.get("gates_passed")),
                        "elimination_reasons": res.get("elimination_reasons", []),
                        "metrics": self._public_metrics(metrics),
                        "score_parts": None,
                        "score": None,
                        "score_delta_vs_baseline": None,
                        "rank": None,
                        "selected": False,
                    }
                    if entry["gates_passed"] and metrics is not None:
                        parts = scoring_mod.score_metrics(metrics, baseline_metrics, weights)
                        entry["score_parts"] = parts
                        entry["score"] = parts["score"]
                        entry["score_delta_vs_baseline"] = round(parts["score"] - baseline_score, 6)
                    candidates_out.append(entry)

                scoring_mod.rank_candidates(candidates_out)
                best = scoring_mod.select_winner(candidates_out, baseline_score, min_delta)
                if best is not None:
                    best["selected"] = True
                    status = "winner_adopted"
                    winner_info = best
                    # 5) 승자 브랜치 — 패치가 스테이징된 worktree 에서 커밋한다.
                    branch = str(spec.get("winner_branch_prefix", "tournament-winner/")) + _safe_name(best["id"])
                    msg = (f"chore(tournament): winner candidate {best['id']} — "
                           f"score {best['score']} (FP {best['score_parts']['baseline_fp']}→"
                           f"{best['score_parts']['candidate_fp']}, "
                           f"recall {best['metrics']['recall'] * 100:.1f}%)\n\n"
                           f"토너먼트 하드 게이트 전부 통과 · 자동 채택.\n"
                           f"원본 패치: {best['patch']}\n")
                    try:
                        winner_sha = wt_mod.commit_staged_and_branch(
                            self.repo_root, worktrees[best["id"]], branch, msg)
                        winner_branch = branch
                    except wt_mod.WorktreeError as exc:
                        winner_branch = None
                        winner_sha = None
                        best.setdefault("warnings", []).append(f"winner_branch_failed: {exc}")
                else:
                    status = "baseline_retained"
            else:
                candidates_out = []
                for cand in candidates:
                    cid = str(cand["id"])
                    res = results.get(cid, {})
                    candidates_out.append({
                        "id": cid, "description": cand.get("description", ""),
                        "patch": cand.get("patch"),
                        "patch_sha256": _patch_sha256(patch_paths[cid]) if patch_paths.get(cid) else "",
                        "applied": cid not in patch_errors and bool(cand.get("patch")),
                        "apply_error": patch_errors.get(cid),
                        "hard_gates": res.get("hard_gates", []),
                        "gates_passed": bool(res.get("gates_passed")),
                        "elimination_reasons": res.get("elimination_reasons", []),
                        "metrics": self._public_metrics(res.get("metrics")),
                        "score_parts": None, "score": None,
                        "score_delta_vs_baseline": None, "rank": None, "selected": False,
                    })

            # 6) worktree 정리(승자 브랜치 커밋 뒤에)
            cleanup_notes: List[str] = []
            cleaned = True
            if self.keep_worktrees:
                cleaned = False
                cleanup_notes.append(f"--keep-worktrees: {run_dir} 유지")
            else:
                for tid, path in worktrees.items():
                    ok, note = wt_mod.remove_worktree(self.repo_root, path)
                    if not ok:
                        cleaned = False
                        cleanup_notes.append(f"{tid}: {note}")
                try:
                    run_dir.rmdir()
                except OSError:
                    pass

            # 7) --apply (정리 뒤 메인 작업 트리에 적용)
            if self.apply_winner and winner_info is not None and winner_info.get("patch"):
                applied_ok, applied_detail = wt_mod.apply_patch_to_worktree_root(
                    self.repo_root, (self.repo_root / winner_info["patch"]).resolve())

            elapsed = round(time.perf_counter() - started, 2)
            report: Dict[str, Any] = {
                "version": 1,
                "name": spec.get("name", ""),
                "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "spec": self.spec_path,
                "repo": str(self.repo_root),
                "base_ref": base_ref,
                "base_sha": base_sha,
                "elapsed_seconds": elapsed,
                "scoring": {
                    "fp_weight": weights["fp_weight"],
                    "speed_weight": weights["speed_weight"],
                    "min_score_delta": min_delta,
                },
                "golden_corpus": corpus_cfg,
                "timing": {
                    "mode": "sequential_timing_pass",
                    "measured_for": timing_ids,
                    "ok": timing_ok,
                    "rounds": int(corpus_cfg.get("rounds", 5)),
                    "repeats": int(corpus_cfg.get("repeats", 5)),
                },
                "baseline_gates": baseline_gates,
                "baseline": baseline_out,
                "candidates": candidates_out,
                "winner": ({
                    "id": winner_info["id"],
                    "score": winner_info["score"],
                    "score_delta_vs_baseline": winner_info["score_delta_vs_baseline"],
                    "patch": winner_info["patch"],
                    "patch_sha256": winner_info["patch_sha256"],
                    "winner_branch": winner_branch,
                    "winner_sha": winner_sha,
                    "applied_to_worktree": bool(applied_ok),
                    "apply_detail": applied_detail,
                } if winner_info is not None else None),
                "status": status,
                "winner_branch": winner_branch,
                "winner_sha": winner_sha,
                "applied_to_worktree": bool(applied_ok),
                "worktrees": {
                    "root": str(run_dir),
                    "cleaned": cleaned,
                    "kept": bool(self.keep_worktrees),
                    "notes": cleanup_notes,
                },
                "workers": max_workers,
                "python": self.python,
            }
            return report
        except Exception:
            # 예외가 나도 worktree 는 남기지 않는다.
            if not self.keep_worktrees:
                for path in worktrees.values():
                    wt_mod.remove_worktree(self.repo_root, path)
                try:
                    run_dir.rmdir()
                except OSError:
                    pass
            raise

    @staticmethod
    def _public_metrics(metrics: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """리포트에 남길 지표만 추린다(시간 측정 회차 원자료는 뺀다)."""
        if not metrics:
            return None
        keys = ["target_rule", "items", "tp_total", "tp_detected", "tp_missed", "recall",
                "fp_total", "fp_flagged", "fp_flagged_ids", "scan_ms", "scan_ms_source",
                "rounds", "repeats"]
        return {k: metrics.get(k) for k in keys}


def write_report(report: Dict[str, Any], json_path: pathlib.Path, md_path: pathlib.Path) -> None:
    json_path = pathlib.Path(json_path)
    md_path = pathlib.Path(md_path)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
