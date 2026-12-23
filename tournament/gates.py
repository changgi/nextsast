#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gates.py — 후보 worktree 하나에서 하드 게이트와 벤치마크를 돌린다.

하드 게이트(하나라도 실패하면 그 후보는 탈락 — 채점 대상에서 빠진다)
  1. golden_tp   — 골든 실탐(TP) 코퍼스 재현율 100% (실탐 누락 즉시 탈락)
  2. self_scan   — 자기탐지 0건 (CRITICAL·HIGH·MEDIUM)
  3. gate_selftest — 저장소 게이트 자기시험 통과
  4. pytest      — 기존 테스트 스위트 회귀 0건 (100% 통과)
골든 벤치마크 실행이 곧 scoring 입력(TP/FP/스캔 ms)을 만든다.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List

GATE_ORDER = ("golden_tp", "self_scan", "gate_selftest", "pytest")
OUTPUT_TAIL_CHARS = 2500


def expand_command(cmd: Any, python: str) -> List[str]:
    """명령 목록(또는 문자열)의 `{py}`·`{python}` 자리표시자를 지금 파이썬으로 바꾼다."""
    if isinstance(cmd, str):
        import shlex
        parts = shlex.split(cmd, posix=(os.name != "nt"))
    elif isinstance(cmd, (list, tuple)):
        parts = [str(p) for p in cmd]
    else:
        raise ValueError(f"명령 형식이 잘못됐다: {cmd!r}")
    out = []
    for part in parts:
        out.append(part.replace("{py}", python).replace("{python}", python))
    return out


def run_command(argv: List[str], cwd: pathlib.Path, timeout: int) -> Dict[str, Any]:
    """셸 없이 명령을 실행하고 종료코드·소요시간·출력 꼬리를 돌려준다."""
    env = dict(os.environ)
    env.setdefault("PYTHONUTF8", "1")
    env["PYTHONDONTWRITEBYTECODE"] = "0"
    started = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(
            argv, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, env=env,
        )
        exit_code = proc.returncode
        output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    except subprocess.TimeoutExpired as exc:
        exit_code = -9
        timed_out = True
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        output = f"[timeout {timeout}s]\n{out}\n{err}"
    except OSError as exc:
        exit_code = -1
        output = f"[exec error] {exc}"
    seconds = round(time.perf_counter() - started, 3)
    tail = output.strip()
    if len(tail) > OUTPUT_TAIL_CHARS:
        tail = "…\n" + tail[-OUTPUT_TAIL_CHARS:]
    return {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "seconds": seconds,
        "command": argv,
        "output_tail": tail,
    }


def _gate(gate_id: str, passed: bool, detail: str, run: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": gate_id,
        "passed": bool(passed),
        "detail": detail,
        "exit_code": run.get("exit_code"),
        "timed_out": bool(run.get("timed_out")),
        "seconds": run.get("seconds"),
        "command": run.get("command", []),
        "output_tail": run.get("output_tail", ""),
    }


def run_benchmark_gate(worktree: pathlib.Path, corpus_cfg: Dict[str, Any],
                       python: str, scratch: pathlib.Path) -> tuple[Dict[str, Any], Dict[str, Any] | None]:
    corpus_rel = corpus_cfg["path"]
    rounds = int(corpus_cfg.get("rounds", 5))
    repeats = int(corpus_cfg.get("repeats", 5))
    timeout = int(corpus_cfg.get("timeout", 600))
    min_recall = float(corpus_cfg.get("min_recall", 1.0))
    bench_json = scratch / "benchmark.json"
    argv = [python, "-m", "tournament.benchmark", "--corpus", corpus_rel,
            "--json", str(bench_json), "--rounds", str(rounds), "--repeats", str(repeats)]
    run = run_command(argv, worktree, timeout)

    metrics: Dict[str, Any] | None = None
    if bench_json.is_file():
        try:
            metrics = json.loads(bench_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            metrics = None

    if metrics is None:
        gate = _gate("golden_tp", False, f"벤치마크 결과를 읽지 못했다 (exit {run['exit_code']})", run)
        return gate, None

    recall = float(metrics.get("recall", 0.0))
    passed = run["exit_code"] == 0 and recall >= min_recall - 1e-9
    detail = (f"TP {metrics.get('tp_detected')}/{metrics.get('tp_total')} "
              f"(recall {recall * 100:.1f}%, 기준 {min_recall * 100:.1f}%) · "
              f"FP {metrics.get('fp_flagged')}/{metrics.get('fp_total')} · "
              f"스캔 {metrics.get('scan_ms')} ms")
    if metrics.get("tp_missed"):
        detail += " · 누락: " + ", ".join(metrics["tp_missed"][:6])
    gate = _gate("golden_tp", passed, detail, run)
    gate["metrics_summary"] = {
        "recall": recall, "tp_detected": metrics.get("tp_detected"),
        "tp_total": metrics.get("tp_total"), "fp_flagged": metrics.get("fp_flagged"),
        "fp_total": metrics.get("fp_total"), "scan_ms": metrics.get("scan_ms"),
        "tp_missed": metrics.get("tp_missed", []),
    }
    return gate, metrics


def run_self_scan_gate(worktree: pathlib.Path, gate_cfg: Dict[str, Any],
                       python: str, scratch: pathlib.Path) -> Dict[str, Any]:
    timeout = int(gate_cfg.get("timeout", 600))
    out_json = scratch / "selfscan.json"
    argv = [python, "-m", "tournament.selfscan", "--root", str(worktree), "--json", str(out_json)]
    run = run_command(argv, worktree, timeout)
    count = None
    if out_json.is_file():
        try:
            data = json.loads(out_json.read_text(encoding="utf-8"))
            count = data.get("blocking_count")
        except (OSError, json.JSONDecodeError):
            count = None
    passed = run["exit_code"] == 0
    detail = f"차단 탐지 {count}건" if count is not None else f"자기탐지 실행 실패(exit {run['exit_code']})"
    gate = _gate("self_scan", passed, detail, run)
    gate["blocking_count"] = count
    return gate


def run_command_gate(gate_id: str, gate_cfg: Dict[str, Any], worktree: pathlib.Path,
                     python: str) -> Dict[str, Any]:
    argv = expand_command(gate_cfg["command"], python)
    timeout = int(gate_cfg.get("timeout", 1200))
    run = run_command(argv, worktree, timeout)
    passed = run["exit_code"] == 0 and not run["timed_out"]
    detail = "통과" if passed else (
        f"시간 초과({timeout}s)" if run["timed_out"] else f"실패(exit {run['exit_code']})"
    )
    return _gate(gate_id, passed, detail, run)


def evaluate_candidate(worktree: pathlib.Path, spec: Dict[str, Any],
                       python: str) -> Dict[str, Any]:
    """후보 worktree 하나에서 모든 하드 게이트를 돌려 결과 묶음을 돌려준다.

    `gate_selftest` 는 일부러 파일을 망가뜨렸다 되돌리므로 **혼자 먼저** 돌린다.
    나머지 셋(golden_tp·self_scan·pytest)은 읽기만 하므로 동시에 돌려 시간을 줄인다.
    scratch 디렉터리는 후보별 임시 폴더(게이트 산출 JSON) — 끝나면 지운다.
    """
    gates_cfg = spec.get("gates", {})
    corpus_cfg = spec["golden_corpus"]
    scratch = pathlib.Path(worktree).parent / (pathlib.Path(worktree).name + ".scratch")
    scratch.mkdir(parents=True, exist_ok=True)
    gate_results: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] | None = None
    try:
        selftest_gate = run_command_gate("gate_selftest", gates_cfg["gate_selftest"], worktree, python)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_bench = pool.submit(run_benchmark_gate, worktree, corpus_cfg, python, scratch)
            f_self = pool.submit(run_self_scan_gate, worktree, gates_cfg.get("self_scan", {}), python, scratch)
            f_pytest = pool.submit(run_command_gate, "pytest", gates_cfg["pytest"], worktree, python)
            bench_gate, metrics = f_bench.result()
            self_gate = f_self.result()
            pytest_gate = f_pytest.result()
        by_id = {"golden_tp": bench_gate, "self_scan": self_gate,
                 "gate_selftest": selftest_gate, "pytest": pytest_gate}
        gate_results = [by_id[gate_id] for gate_id in GATE_ORDER]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    reasons = [f"{g['id']}: {g['detail']}" for g in gate_results if not g["passed"]]
    return {
        "hard_gates": gate_results,
        "gates_passed": len(reasons) == 0,
        "elimination_reasons": reasons,
        "metrics": metrics,
    }
