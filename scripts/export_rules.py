#!/usr/bin/env python
"""
scripts/export_rules.py — NextSAST v7.1 전체 룰셋 내보내기
출력 형식: JSON, CSV, Markdown 테이블

사용법:
    python scripts/export_rules.py --format json --output rules.json
    python scripts/export_rules.py --format csv  --output rules.csv
    python scripts/export_rules.py --format md   --output rules.md
"""
import sys, json, csv, argparse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from rules.rules_v5 import RULES_V5
try:
    from rules.rules_v5_extended import EXTENDED_RULES
except ImportError:
    EXTENDED_RULES = []
try:
    from rules.rule_set import RULE_SET
except ImportError:
    RULE_SET = []


def collect_all_rules():
    """모든 룰셋을 통합하여 정규화된 리스트로 반환"""
    all_rules = []

    # RULES_V5 (List[Dict])
    for r in RULES_V5:
        meta = r.get("metadata", {})
        all_rules.append({
            "rule_id":       r.get("id", ""),
            "message":       r.get("message", ""),
            "severity":      r.get("severity", ""),
            "confidence":    r.get("confidence", ""),
            "engine_tier":   r.get("engine_tier", "L1"),
            "languages":     ", ".join(r.get("languages", [])),
            "kisa_code":     meta.get("kisa_code", ""),
            "kisa_category": meta.get("kisa_category", ""),
            "owasp_2025":    meta.get("owasp_2025", ""),
            "owasp_ai":      meta.get("owasp_ai", ""),
            "cwe_ids":       ", ".join(meta.get("cwe_ids", [])),
            "isms_p":        meta.get("isms_p_control", ""),
            "cvss_base":     str(meta.get("cvss_base", "")),
            "source":        "RULES_V5",
        })

    # EXTENDED_RULES / RULE_SET (가변 구조)
    for ruleset_name, ruleset in [("EXTENDED", EXTENDED_RULES), ("RULE_SET", RULE_SET)]:
        if isinstance(ruleset, list):
            for r in ruleset:
                if isinstance(r, dict):
                    meta = r.get("metadata", {})
                    all_rules.append({
                        "rule_id":       r.get("id", r.get("rule_id", "")),
                        "message":       r.get("message", r.get("description", "")),
                        "severity":      r.get("severity", ""),
                        "confidence":    r.get("confidence", "HIGH"),
                        "engine_tier":   r.get("engine_tier", "L1"),
                        "languages":     ", ".join(r.get("languages", [])),
                        "kisa_code":     meta.get("kisa_code", r.get("kisa_code", "")),
                        "kisa_category": meta.get("kisa_category", r.get("kisa_category", "")),
                        "owasp_2025":    meta.get("owasp_2025", r.get("owasp_2025", "")),
                        "owasp_ai":      meta.get("owasp_ai", ""),
                        "cwe_ids":       ", ".join(meta.get("cwe_ids", r.get("cwe_ids", []))),
                        "isms_p":        meta.get("isms_p_control", r.get("isms_p_control", "")),
                        "cvss_base":     str(meta.get("cvss_base", "")),
                        "source":        ruleset_name,
                    })

    # 중복 제거 (rule_id 기준)
    seen = set()
    unique = []
    for r in all_rules:
        rid = r["rule_id"]
        if rid and rid not in seen:
            seen.add(rid)
            unique.append(r)

    return unique


def export_json(rules, output_path):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump({
            "nextsast_version": "7.1.0",
            "total_rules": len(rules),
            "rules": rules,
        }, f, ensure_ascii=False, indent=2)
    print(f"✓ JSON 내보내기: {output_path} ({len(rules)}개 룰)")


def export_csv(rules, output_path):
    if not rules:
        print("내보낼 룰이 없습니다.")
        return
    fieldnames = list(rules[0].keys())
    with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rules)
    print(f"✓ CSV 내보내기: {output_path} ({len(rules)}개 룰)")


def export_markdown(rules, output_path):
    lines = [
        "# NextSAST v7.1 — 전체 룰셋",
        "",
        f"> 총 **{len(rules)}개** 보안 룰",
        "",
        "| Rule ID | 심각도 | 언어 | KISA 코드 | OWASP | CWE | 설명 |",
        "|---------|--------|------|-----------|-------|-----|------|",
    ]
    # 심각도 정렬
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_rules = sorted(rules, key=lambda r: (order.get(r["severity"], 5), r["rule_id"]))

    for r in sorted_rules:
        sev_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"}.get(r["severity"], "⚪")
        msg = r["message"][:60] + "…" if len(r["message"]) > 60 else r["message"]
        lines.append(
            f"| `{r['rule_id']}` | {sev_emoji} {r['severity']} "
            f"| {r['languages'] or '공통'} "
            f"| {r['kisa_code']} "
            f"| {r['owasp_2025']} "
            f"| {r['cwe_ids']} "
            f"| {msg} |"
        )

    # 심각도별 통계
    from collections import Counter
    counts = Counter(r["severity"] for r in rules)
    lines += [
        "",
        "## 심각도별 통계",
        "",
        "| 심각도 | 룰 수 |",
        "|--------|-------|",
    ]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if sev in counts:
            lines.append(f"| {sev} | {counts[sev]} |")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"✓ Markdown 내보내기: {output_path} ({len(rules)}개 룰)")


def main():
    parser = argparse.ArgumentParser(
        description="NextSAST v7.1 전체 룰셋 내보내기"
    )
    parser.add_argument(
        "--format", choices=["json", "csv", "md", "all"],
        default="all", help="출력 형식 (기본: all)"
    )
    parser.add_argument(
        "--output-dir", default=".", help="출력 디렉토리 (기본: 현재 디렉토리)"
    )
    parser.add_argument(
        "--severity", choices=["CRITICAL","HIGH","MEDIUM","LOW","INFO"],
        help="특정 심각도만 내보내기"
    )
    args = parser.parse_args()

    rules = collect_all_rules()
    if args.severity:
        rules = [r for r in rules if r["severity"] == args.severity]

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.format in ("json", "all"):
        export_json(rules, out_dir / "nextsast_rules.json")
    if args.format in ("csv", "all"):
        export_csv(rules, out_dir / "nextsast_rules.csv")
    if args.format in ("md", "all"):
        export_markdown(rules, out_dir / "nextsast_rules.md")

    print(f"\n총 {len(rules)}개 룰 내보내기 완료 → {out_dir}/")


if __name__ == "__main__":
    main()
