#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""benchmark.py — 골든 벤치마크 코퍼스에서 TP 재현율 · FP 수 · 스캔 소요시간을 잰다.

이 모듈은 **후보 worktree 안에서** `python -m tournament.benchmark` 로 실행된다.
후보가 바꾼 룰·문맥 필터(rules/)를 그대로 불러 스캔하므로, 후보별 점수가
실제 그 후보의 코드로 계산된다.

재는 것
  · TP 재현율  — 골든 코퍼스의 TP 항목 중 target_rule(기본 CRYPTO-BS-005)을 보고한 비율.
                  100% 가 아니면 하드 게이트 탈락이다.
  · FP 수      — FP 항목 중 target_rule 을 보고한 개수(오탐). 낮을수록 좋다.
  · 스캔 시간  — 코퍼스 전체를 한 번 훑는 시간(ms). 워밍업 뒤 rounds 회 반복 ×
                  repeats 패스의 **중앙값**으로 노이즈를 줄인다.

쓰는 법
  python3 -m tournament.benchmark --corpus samples/tournament/golden_corpus.json
  python3 -m tournament.benchmark --corpus <corpus.json> --json out.json --rounds 5 --repeats 5

종료코드: 0 측정 완료 · 2 코퍼스를 읽지 못함
"""
from __future__ import annotations

import argparse
import json
import pathlib
import statistics
import sys
import time
from typing import Any, Dict, List


def load_corpus(path: str | pathlib.Path) -> Dict[str, Any]:
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(data.get("items"), list) or not data["items"]:
        raise ValueError(f"골든 코퍼스에 items 가 없다: {path}")
    return data


def scan_item(engine: Any, item: Dict[str, Any]) -> List[Dict[str, Any]]:
    """항목 하나를 실제 Ultra 엔진으로 스캔한다(테스트 픽스처와 같은 호출)."""
    return engine.scan_text(item["code"], item["language"], item["path"])


def run_benchmark(corpus: Dict[str, Any], rounds: int = 5, repeats: int = 5) -> Dict[str, Any]:
    from rules.world_class import get_ultra_engine

    items = corpus["items"]
    target_rule = corpus["target_rule"]
    engine = get_ultra_engine()

    # 워밍업 — import·정규식 컴파일 비용을 측정에서 뺀다.
    detections: Dict[str, List[str]] = {}
    for item in items:
        rows = scan_item(engine, item)
        detections[item["id"]] = sorted({r["rule_id"] for r in rows})

    # 스캔 시간 — 코퍼스 전체 1패스의 중앙값(ms).
    rounds = max(1, int(rounds))
    repeats = max(1, int(repeats))
    per_round_ms: List[float] = []
    for _ in range(rounds):
        started = time.perf_counter()
        for _ in range(repeats):
            for item in items:
                engine.scan_text(item["code"], item["language"], item["path"])
        elapsed_ms = (time.perf_counter() - started) * 1000.0 / repeats
        per_round_ms.append(elapsed_ms)
    scan_ms = statistics.median(per_round_ms)

    tp_items = [i for i in items if i["label"] == "TP"]
    fp_items = [i for i in items if i["label"] == "FP"]
    tp_missed = [i["id"] for i in tp_items if target_rule not in detections[i["id"]]]
    fp_flagged = [i["id"] for i in fp_items if target_rule in detections[i["id"]]]
    tp_total = len(tp_items)
    fp_total = len(fp_items)

    return {
        "target_rule": target_rule,
        "items": len(items),
        "tp_total": tp_total,
        "tp_detected": tp_total - len(tp_missed),
        "tp_missed": tp_missed,
        "recall": round((tp_total - len(tp_missed)) / tp_total, 6) if tp_total else 0.0,
        "fp_total": fp_total,
        "fp_flagged": len(fp_flagged),
        "fp_flagged_ids": fp_flagged,
        "scan_ms": round(scan_ms, 3),
        "scan_ms_rounds": [round(v, 3) for v in per_round_ms],
        "rounds": rounds,
        "repeats": repeats,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="골든 코퍼스 TP/FP·스캔 시간 벤치마크")
    parser.add_argument("--corpus", required=True, help="골든 코퍼스 JSON 경로")
    parser.add_argument("--json", dest="json_out", default="", help="결과 JSON 저장 경로")
    parser.add_argument("--rounds", type=int, default=5, help="측정 반복 회차(중앙값)")
    parser.add_argument("--repeats", type=int, default=5, help="회차당 코퍼스 반복 패스 수")
    args = parser.parse_args(argv)

    try:
        corpus = load_corpus(args.corpus)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"코퍼스를 읽지 못했다: {exc}", file=sys.stderr)
        return 2

    result = run_benchmark(corpus, rounds=args.rounds, repeats=args.repeats)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.json_out:
        out = pathlib.Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
