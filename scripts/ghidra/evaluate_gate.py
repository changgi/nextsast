#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Ghidra × NextSAST Step 2 — 바이너리 게이트 판정기 (순수 Python · Ghidra 불필요).

`extract_binary_summary.py` 가 픽스처별로 쓴 `binary-summary.json` 을 읽어
`gate_policy.json` 의 임계값(HIGH)과 프로파일 캘리브레이션으로 판정한다.

사용::

    evaluate_gate.py --out <WORK/out> --policy scripts/ghidra/gate_policy.json \\
        --expect nextsast-rust,nextsast_rattle --threshold HIGH \\
        --json-out out/gate-result.json --md-out out/GATE.md

종료코드: 0 = pass · 1 = block(HIGH 이상 차단 finding) · 2 = incomplete
(요약 누락 · 크기 초과 skip · 타임아웃 · BIN-COVERAGE-001 — "실패를 0건으로 바꾸지 않는다").
"""

from __future__ import annotations

import argparse
import json
import os
import sys

try:
    import binary_risk_rules as risk_rules
except ImportError:  # 다른 디렉터리에서 직접 실행할 때
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import binary_risk_rules as risk_rules

EXIT_PASS = 0
EXIT_BLOCK = 1
EXIT_INCOMPLETE = 2


def _read_text(path, limit=400):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(limit).strip()
    except OSError:
        return ""


def evaluate_fixture(folder, name, policy, profile=None, threshold=None):
    """픽스처 폴더 1개 → 결과 dict."""
    summary_path = os.path.join(folder, "binary-summary.json")
    row = {
        "name": name,
        "status": "missing",
        "verdict": "incomplete",
        "blocking_total": 0,
        "advisory_total": 0,
        "candidate_total": 0,
        "calibrated_total": 0,
        "by_severity": {},
        "blocking_rules": [],
        "candidate_rules": [],
        "reason": "",
    }
    skipped_txt = os.path.join(folder, "SKIPPED.txt")
    timeout_txt = os.path.join(folder, "TIMEOUT.txt")

    if os.path.isfile(summary_path) and os.path.getsize(summary_path) > 0:
        try:
            with open(summary_path, "r", encoding="utf-8") as fh:
                summary = json.load(fh)
        except (OSError, ValueError) as exc:
            row["status"] = "unreadable"
            row["reason"] = str(exc)
            return row
        findings, result = risk_rules.evaluate_summary(
            summary, policy, profile=profile, threshold=threshold
        )
        row.update({
            "status": "analyzed",
            "verdict": result["verdict"],
            "profile": result["profile"],
            "threshold": result["threshold"],
            "blocking_total": result["blocking_total"],
            "advisory_total": result["advisory_total"],
            "candidate_total": result["candidate_total"],
            "calibrated_total": result["calibrated_total"],
            "by_severity": result["by_severity"],
            "blocking_rules": sorted({f["rule_id"] for f in result["blocking"]}),
            "candidate_rules": sorted({
                f["rule_id"] for f in findings if f.get("candidate")
            }),
        })
        if os.path.isfile(skipped_txt):
            row["reason"] = _read_text(skipped_txt)
        return row

    if os.path.isfile(skipped_txt):
        row["status"] = "skipped"
        row["reason"] = _read_text(skipped_txt)
    elif os.path.isfile(timeout_txt):
        row["status"] = "timeout"
        row["reason"] = _read_text(timeout_txt)
    else:
        row["reason"] = "binary-summary.json 없음"
    return row


def evaluate_out_dir(out_dir, policy, fixtures=None, profile=None, threshold=None):
    """out 디렉터리 전체 → 게이트 결과 dict."""
    names = list(fixtures or [])
    if not names:
        try:
            names = sorted(
                entry for entry in os.listdir(out_dir)
                if os.path.isdir(os.path.join(out_dir, entry))
            )
        except OSError:
            names = []

    rows = []
    for name in names:
        if "/" in name or "\\" in name or name in (".", ".."):
            rows.append({
                "name": name, "status": "invalid", "verdict": "incomplete",
                "blocking_total": 0, "advisory_total": 0, "candidate_total": 0,
                "calibrated_total": 0, "by_severity": {}, "blocking_rules": [],
                "candidate_rules": [], "reason": "잘못된 픽스처 이름",
            })
            continue
        rows.append(evaluate_fixture(os.path.join(out_dir, name), name, policy, profile, threshold))

    if any(row["verdict"] == "block" for row in rows):
        verdict = "block"
        code = EXIT_BLOCK
    elif any(row["verdict"] == "incomplete" for row in rows):
        verdict = "incomplete"
        code = EXIT_INCOMPLETE
    elif not rows:
        verdict = "incomplete"
        code = EXIT_INCOMPLETE
    else:
        verdict = "pass"
        code = EXIT_PASS

    return {
        "schema": "nextsast.binary.gate_result.v1",
        "policy_id": policy.get("policy_id"),
        "block_threshold": str(threshold or policy.get("block_threshold") or "HIGH").upper(),
        "verdict": verdict,
        "exit_code": code,
        "fixtures_total": len(rows),
        "analyzed_total": sum(1 for r in rows if r["status"] == "analyzed"),
        "blocking_total": sum(r["blocking_total"] for r in rows),
        "advisory_total": sum(r["advisory_total"] for r in rows),
        "candidate_total": sum(r["candidate_total"] for r in rows),
        "calibrated_total": sum(r["calibrated_total"] for r in rows),
        "fixtures": rows,
    }


def render_markdown(result):
    mark = {"pass": "PASS", "block": "BLOCK", "incomplete": "INCOMPLETE"}
    lines = []
    lines.append("## Ghidra Binary Gate (Step 2) — 결과")
    lines.append("")
    lines.append(
        "- 정책 `%s` · 차단 임계값 `%s` · 판정 **%s** (exit %d)"
        % (result["policy_id"], result["block_threshold"], mark[result["verdict"]],
           result["exit_code"])
    )
    lines.append(
        "- 픽스처 %d/%d 분석 · 차단 %d · 검토 후보(비차단) %d · 비차단 advisory %d · 캘리브레이션 %d"
        % (result["analyzed_total"], result["fixtures_total"], result["blocking_total"],
           result["candidate_total"], result["advisory_total"], result["calibrated_total"])
    )
    lines.append("")
    lines.append("| 픽스처 | 상태 | 판정 | 차단 수 | 후보 수 | 차단 룰 | calibrated | by_severity | 비고 |")
    lines.append("|---|---|---|---:|---:|---|---:|---|---|")
    for row in result["fixtures"]:
        sev = ", ".join("%s:%s" % (k, v) for k, v in sorted(row["by_severity"].items()))
        note = row["reason"].replace("|", "/").replace("\n", " ")[:120]
        lines.append(
            "| %s | %s | %s | %d | %d | %s | %d | %s | %s |"
            % (row["name"], row["status"], mark.get(row["verdict"], row["verdict"]),
               row["blocking_total"], row["candidate_total"],
               ", ".join(row["blocking_rules"]) or "—",
               row["calibrated_total"], sev or "—", note or "—")
        )
    lines.append("")
    lines.append(
        "- 차단 = 정책 임계값(기본 HIGH) 이상이고 캘리브레이션·후보 예외가 아닌 finding. "
        "후보(심볼/문자열 기반)는 도달성 미계산이라 검토용으로만 남긴다."
    )
    lines.append("")
    return "\n".join(lines)


def _write(path, text):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Ghidra × NextSAST Step 2 binary gate evaluator")
    parser.add_argument("--out", required=True, help="픽스처별 결과가 있는 디렉터리 (WORK/out)")
    parser.add_argument("--policy", required=True, help="gate_policy.json 경로")
    parser.add_argument("--expect", default="", help="쉼표 구분 픽스처 이름 (미지정 시 out 하위 디렉터리)")
    parser.add_argument("--profile", default=None, help="프로파일 강제(예: rust-static-pie) — 레거시 요약 재판정용")
    parser.add_argument("--threshold", default=None, help="차단 임계값 (HIGH|CRITICAL)")
    parser.add_argument("--json-out", default="", help="결과 JSON 출력 경로")
    parser.add_argument("--md-out", default="", help="결과 Markdown 출력 경로")
    parser.add_argument("--quiet", action="store_true", help="stdout 에 Markdown 을 찍지 않는다")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    threshold = (args.threshold or "").upper() or None
    if threshold is not None and threshold not in ("HIGH", "CRITICAL"):
        raise SystemExit("--threshold 는 HIGH 또는 CRITICAL 만 허용합니다: %s" % threshold)

    with open(args.policy, "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    fixtures = [item.strip() for item in args.expect.split(",") if item.strip()]
    result = evaluate_out_dir(args.out, policy, fixtures=fixtures,
                              profile=args.profile, threshold=threshold)
    markdown = render_markdown(result)

    if args.json_out:
        _write(args.json_out, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    if args.md_out:
        _write(args.md_out, markdown)
    if not args.quiet:
        sys.stdout.write(markdown)
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
