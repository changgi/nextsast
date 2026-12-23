#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selfscan.py — 자기탐지 0건 하드 게이트(후보 worktree 안에서 실행).

`tests/test_suppression.py::TestSelfScanCeiling` 과 **같은 파일 정책**으로 저장소의
실행 코드를 L1 + Ultra 엔진으로 스캔하고, 차단 심각도(CRITICAL·HIGH·MEDIUM) 탐지가
하나라도 있으면 종료코드 1 로 멈춘다.

후보가 룰·문맥 필터를 바꿔 자기 자신을 오탐하기 시작하면(또는 예시 코드를 끼워 넣으면)
토너먼트 하드 게이트에서 탈락시킨다.

쓰는 법
  python3 -m tournament.selfscan
  python3 -m tournament.selfscan --json out.json
  python3 -m tournament.selfscan --root <저장소 경로>

종료코드: 0 차단 탐지 0건 · 1 차단 탐지 있음 · 2 경로 오류
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time
from typing import Any, Dict, List

# tests/test_suppression.py::TestSelfScanCeiling 과 같은 정책(픽스처·산출물 제외).
EXCLUDE_DIRS = {
    "__pycache__", ".git", ".pytest_cache", ".venv", "venv", "node_modules",
    "nextsast-results", "logs", "output", "outputs", ".tournament-work",
    ".nextsast-tournament",
}
EXCLUDE_PREFIXES = ("rules/", "samples/", "tests/", "data/snippets/")
EXTS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
    ".yml", ".yaml", ".tf", ".json", ".sh",
}
BLOCKING = ("CRITICAL", "HIGH", "MEDIUM")


def collect_files(root: pathlib.Path) -> List[str]:
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            if any(rel.startswith(pref) for pref in EXCLUDE_PREFIXES):
                continue
            if os.path.splitext(fn)[1].lower() not in EXTS and fn != "Dockerfile":
                continue
            try:
                if os.path.getsize(p) > 1_000_000:
                    continue
            except OSError:
                continue
            out.append(p)
    return sorted(out)


def _row(finding: Any) -> Dict[str, Any]:
    if isinstance(finding, dict):
        return {
            "filepath": finding.get("filepath", ""),
            "line": finding.get("line", 0),
            "rule_id": finding.get("rule_id", ""),
            "severity": finding.get("severity", ""),
        }
    return {
        "filepath": getattr(finding, "filepath", ""),
        "line": getattr(finding, "line", 0),
        "rule_id": getattr(finding, "rule_id", ""),
        "severity": getattr(finding, "severity", ""),
    }


def run_selfscan(root: pathlib.Path) -> Dict[str, Any]:
    """저장소 실행 코드를 스캔해 차단 탐지 목록을 돌려준다(테스트와 같은 엔진 경로)."""
    sys.path.insert(0, str(root))
    from rules import rule_set as rs
    from rules.rules_v5 import get_all_rules
    from rules.world_class import get_ultra_engine
    from scanner.hybrid_runner import HybridRunner, set_active_rules

    files = collect_files(root)
    previous = list(rs.RULE_SET)
    set_active_rules(get_all_rules())
    started = time.perf_counter()
    try:
        l1_findings, _ = HybridRunner(enable_l2=False).scan_files(files)
        ultra = get_ultra_engine()
        ultra_findings: List[Any] = []
        for fp in files:
            ultra_findings.extend(ultra.scan_file(fp))
    finally:
        set_active_rules(previous)
    elapsed = time.perf_counter() - started

    rows = [_row(f) for f in list(l1_findings) + list(ultra_findings)]

    def rel_of(path: str) -> str:
        if os.path.isabs(path):
            return os.path.relpath(path, root).replace("\\", "/")
        return path.replace("\\", "/").lstrip("./")

    blocking = []
    for row in rows:
        if row["severity"] not in BLOCKING:
            continue
        blocking.append({
            "filepath": rel_of(row["filepath"]),
            "line": row["line"],
            "rule_id": row["rule_id"],
            "severity": row["severity"],
        })
    blocking.sort(key=lambda r: (r["filepath"], r["line"], r["rule_id"]))
    return {
        "root": str(root),
        "files_scanned": len(files),
        "total_findings": len(rows),
        "blocking_count": len(blocking),
        "blocking": blocking[:50],
        "elapsed_seconds": round(elapsed, 3),
        "passed": len(blocking) == 0,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NextSAST 자기탐지 0건 게이트")
    parser.add_argument("--root", default="", help="저장소 경로(기본: 현재 디렉터리)")
    parser.add_argument("--json", dest="json_out", default="", help="결과 JSON 저장 경로")
    args = parser.parse_args(argv)

    root = pathlib.Path(args.root or os.getcwd()).resolve()
    if not (root / "rules").is_dir():
        print(f"NextSAST 저장소가 아니다: {root}", file=sys.stderr)
        return 2
    result = run_selfscan(root)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.json_out:
        out = pathlib.Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
