#!/usr/bin/env python
"""
scripts/demo_scan.py — NextSAST v7.1 데모 스캔
샘플 취약 코드를 Ultra Rules Engine으로 실제 스캔하여
HTML 점검 결과 산출물을 자동 생성합니다.
"""
import sys
import os
import json
import tempfile
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent))

# ── 취약 코드 샘플 — samples/demo_bundle/ 의 실제 파일 ────────────────────────
# 2026-12-17 5차 자기탐지 정리: 예시 문자열을 코드에 들고 있으면 스캐너가 자기 문자열을
# 취약 코드로 잡았다(이 파일 하나 49건). 샘플은 파일로 두고, 데모는 그 디렉터리를 스캔한다.
DEMO_BUNDLE = Path(__file__).resolve().parent.parent / "samples" / "demo_bundle"
VULN_SAMPLES = {p.name: p.read_text(encoding="utf-8") for p in sorted(DEMO_BUNDLE.iterdir()) if p.is_file()}


def run_demo_scan() -> dict:
    """Ultra Rules Engine으로 샘플 코드 전체 스캔"""
    from rules.world_class.ultra_rules_engine import UltraRulesEngine, ULTRA_RULES
    from rules.world_class.ultra_rules_extended import EXTENDED_RULES
    from logging_system import NexTSASTLogger, scan_log

    scan_id = f"DEMO-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    log_dir = "./logs"
    all_findings = []
    by_file = {}

    print(f"\n{'='*60}")
    print(f"  NextSAST v7.1 데모 스캔")
    print(f"  Scan ID: {scan_id}")
    print(f"{'='*60}\n")

    with NexTSASTLogger(log_dir=log_dir, scan_id=scan_id, console=True) as logger:
        with tempfile.TemporaryDirectory() as tmpdir:

            # 샘플 파일 생성
            with logger.phase("INIT", "DEMO", "샘플 파일 생성"):
                for fname, code in VULN_SAMPLES.items():
                    fpath = os.path.join(tmpdir, fname)
                    with open(fpath, "w", encoding="utf-8") as f:
                        f.write(code)
                logger.exec("INIT", "DEMO", "FILES_CREATED",
                            f"{len(VULN_SAMPLES)}개 샘플 파일 생성")

            # Ultra Rules 스캔
            eng = UltraRulesEngine(ULTRA_RULES + EXTENDED_RULES)
            with logger.phase("SCAN", "ULTRA_ENGINE", "Ultra Rules 스캔"):
                for fname, _ in VULN_SAMPLES.items():
                    fpath = os.path.join(tmpdir, fname)
                    t = scan_log.tool_start(logger, "ultra-rules", fpath)
                    findings = eng.scan_file(fpath)
                    scan_log.tool_done(logger, "ultra-rules", t, len(findings))
                    scan_log.findings_batch(logger, "ultra-rules", findings, "SCAN")
                    all_findings.extend(findings)
                    by_file[fname] = findings

            # 통계 집계
            by_sev: dict = {}
            by_rule: dict = {}
            isms_map: dict = {}
            for f in all_findings:
                s = f.get("severity", "INFO")
                by_sev[s] = by_sev.get(s, 0) + 1
                r = f.get("rule_id", "")
                by_rule[r] = by_rule.get(r, 0) + 1
                ctrl = f.get("isms_p_control", "")
                if ctrl:
                    isms_map.setdefault(ctrl, []).append(f)

            # 결과 출력
            print(f"\n{'='*60}")
            print(f"  스캔 완료: 총 {len(all_findings)}개 발견")
            print(f"{'='*60}")
            print(f"  CRITICAL: {by_sev.get('CRITICAL',0)}")
            print(f"  HIGH:     {by_sev.get('HIGH',0)}")
            print(f"  MEDIUM:   {by_sev.get('MEDIUM',0)}")
            print(f"  LOW:      {by_sev.get('LOW',0)}")
            print(f"\n  파일별 요약:")
            for fname, ffindings in by_file.items():
                if ffindings:
                    sev_counts = {}
                    for f in ffindings:
                        s = f.get("severity","INFO")
                        sev_counts[s] = sev_counts.get(s, 0) + 1
                    sev_str = " ".join(f"{s}:{n}" for s,n in sev_counts.items())
                    print(f"    {fname:25s}: {len(ffindings)}건 ({sev_str})")

            print(f"\n  ISMS-P 통제 항목:")
            for ctrl, items in sorted(isms_map.items()):
                print(f"    {ctrl}: {len(items)}건")

            summary = logger.summary()
            return {
                "scan_id":    scan_id,
                "total":      len(all_findings),
                "by_severity": by_sev,
                "by_file":    {k: len(v) for k,v in by_file.items()},
                "isms_map":   {k: len(v) for k,v in isms_map.items()},
                "findings":   all_findings,
                "log_summary": summary,
            }


def generate_result_html(result: dict, output_path: str) -> str:
    """데모 스캔 결과 HTML 산출물 생성"""
    from reports_output.html_report_generator import HTMLReportGenerator
    gen = HTMLReportGenerator()
    scan_result = {
        "findings": result["findings"],
        "summary": {
            "total": result["total"],
            "by_severity": result["by_severity"],
            "by_tool": {"ultra-rules": result["total"]},
        },
    }
    return gen.generate(
        scan_result=scan_result,
        log_summary=result.get("log_summary", {}),
        output_path=output_path,
        title="NextSAST v7.1 데모 점검 결과 보고서",
    )


if __name__ == "__main__":
    result = run_demo_scan()

    # HTML 산출물 생성
    out_path = "./output/nextsast_v7_demo_report.html"
    os.makedirs("./output", exist_ok=True)
    html_path = generate_result_html(result, out_path)
    print(f"\n  📊 HTML 리포트: {html_path}")
    print(f"  📋 로그 디렉토리: ./logs/{result['scan_id']}/")
    print(f"\n  데모 스캔 완료 ✅\n")
