#!/usr/bin/env python
"""
cve_command.py — NextSAST v7.1 CVE 관리 CLI
python cve_command.py [sync|status|search|enrich|vex]
"""
import sys, json, argparse, logging
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

from cve_sync.cve_db import CVEDatabase
from cve_sync.sync_scheduler import CVESyncScheduler
from sbom.vex_manager import VEXManager

C_RED="\033[91m"; C_YLW="\033[93m"; C_GRN="\033[92m"
C_CYN="\033[96m"; C_BLD="\033[1m"; C_RST="\033[0m"

PRIORITY_COLOR = {
    "IMMINENT": C_RED+C_BLD, "HIGH": C_RED,
    "MONITOR": C_YLW, "DEFER": C_GRN,
}

def cmd_sync(args):
    """CVE 데이터 동기화 (전체/증분 자동 판단)"""
    db = CVEDatabase(args.db)
    scheduler = CVESyncScheduler(
        db,
        nvd_api_key=args.nvd_key,
        github_token=args.github_token,
        dry_run=args.dry_run,
    )
    print(f"\n{C_BLD}=== NextSAST v7.1 CVE 동기화 시작 ==={C_RST}")

    if args.kev_only:
        result = scheduler._sync_kev()
        print(f"KEV 동기화: {result}")
    elif args.epss_only:
        result = scheduler._sync_epss_incremental()
        print(f"EPSS 갱신: {result}")
    else:
        result = scheduler.run(force_full=args.force_full)

    stats = db.get_stats()
    print(f"\n{C_BLD}=== CVE DB 현황 ==={C_RST}")
    print(f"  총 CVE       : {C_BLD}{stats['total_cves']:,}건{C_RST}")
    print(f"  CISA KEV     : {C_RED}{stats['kev_count']:,}건{C_RST} (즉각 위협)")
    print(f"  CRITICAL     : {stats['critical_count']:,}건")
    print(f"  HIGH EPSS    : {stats['high_epss_count']:,}건 (악용 확률 ≥8.8%)")
    print("\n  우선순위별:")
    for p, n in stats.get("by_priority", {}).items():
        col = PRIORITY_COLOR.get(p, "")
        print(f"  {col}  {p:10s}{C_RST}: {n:,}건")
    db.close()

def cmd_status(args):
    """CVE DB 동기화 상태 확인"""
    db = CVEDatabase(args.db)
    stats = db.get_stats()
    print(f"\n{C_BLD}=== NextSAST v7.1 CVE DB 상태 ==={C_RST}")
    print(f"  DB 경로  : {stats['db_path']}")
    print(f"  총 CVE   : {C_BLD}{stats['total_cves']:,}건{C_RST}")
    print(f"  KEV      : {C_RED+C_BLD}{stats['kev_count']:,}건{C_RST}")
    print("\n  소스별 동기화 상태:")
    for src, state in stats.get("sync_states", {}).items():
        done = "✅" if state.get("full_sync_done") else "⏳"
        last = state.get("last_sync_time", "미실행")[:19]
        cnt  = state.get("total_records", 0)
        print(f"  {done} {src:6s}: 마지막={last}  총={cnt:,}건")
    db.close()

def cmd_search(args):
    """CVE 검색"""
    db = CVEDatabase(args.db)
    if args.cve_id:
        rec = db.get_cve(args.cve_id.upper())
        if rec:
            pri_col = PRIORITY_COLOR.get(rec.get("nextsast_priority","DEFER"),"")
            print(f"\n{C_BLD}{rec['cve_id']}{C_RST}")
            print(f"  우선순위  : {pri_col}{rec.get('nextsast_priority','DEFER')}{C_RST}")
            print(f"  CVSS v3   : {rec.get('cvss_v3_score',0):.1f} [{rec.get('cvss_severity','?')}]")
            print(f"  EPSS      : {rec.get('epss_score',0):.4f} (상위 {(1-rec.get('epss_percentile',0))*100:.0f}%)")
            print(f"  KEV       : {'⚠ 등재됨 (실제 악용 확인)' if rec.get('kev_flag') else '미등재'}")
            if rec.get("kev_ransomware"):
                print(f"  랜섬웨어  : {rec.get('kev_ransomware')}")
            print(f"  설명      : {(rec.get('description',''))[:200]}")
        else:
            print(f"  {args.cve_id} DB에 없음 (동기화 필요)")
    elif args.package:
        from scanner.cve_matcher import CVEMatcher
        matcher = CVEMatcher(db)
        results = matcher.match_package(args.package, args.version or "0", args.ecosystem)
        print(f"\n{C_BLD}{args.package}@{args.version} 관련 CVE: {len(results)}건{C_RST}")
        for r in results[:20]:
            pri_col = PRIORITY_COLOR.get(r.get("nextsast_priority","DEFER"),"")
            print(f"  {pri_col}{r['cve_id']:20s}{C_RST}  "
                  f"CVSS={r.get('cvss_v3_score',0):.1f}  "
                  f"EPSS={r.get('epss_score',0):.4f}  "
                  f"{'⚠KEV' if r.get('kev_flag') else '    '}")
    db.close()

def cmd_vex(args):
    """VEX 예외처리 관리"""
    db = CVEDatabase(args.db)
    vex_mgr = VEXManager(db)

    if args.action == "not-affected":
        vex_mgr.mark_not_affected(
            args.cve_id, args.project, args.component,
            args.justification, args.detail
        )
        print(f"\n✅ VEX not_affected 등록: {args.cve_id}")
        print(f"   사유: {args.justification}")
    elif args.action == "resolved":
        vex_mgr.mark_resolved(
            args.cve_id, args.project, args.component, args.patch_version
        )
        print(f"\n✅ VEX resolved 등록: {args.cve_id}")
    elif args.action == "export":
        evidence = vex_mgr.generate_isms_p_evidence(args.project)
        out = Path(args.output or "vex_audit_log.json")
        out.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n✅ ISMS-P VEX 감사로그 저장: {out}  ({evidence['total_vex_records']}건)")
    db.close()

def cmd_enrich(args):
    """스캔 결과 JSON에 CVE 정보 주입"""
    db = CVEDatabase(args.db)
    from scanner.cve_matcher import CVEMatcher
    matcher = CVEMatcher(db)

    with open(args.input, encoding="utf-8") as f:
        data = json.load(f)

    findings = data.get("findings", data) if isinstance(data, dict) else data
    enriched = matcher.enrich_findings(findings)

    # 즉각 조치 필요 건수
    imminent = [f for f in enriched if f.get("nextsast_priority") == "IMMINENT"]
    high     = [f for f in enriched if f.get("nextsast_priority") == "HIGH"]

    print(f"\n{C_BLD}CVE 정보 주입 완료:{C_RST}")
    print(f"  총 {len(enriched)}건 → IMMINENT:{len(imminent)}건  HIGH:{len(high)}건")
    if imminent:
        print(f"\n{C_RED+C_BLD}⛔ 즉각 조치 필요 (CI 차단 대상):{C_RST}")
        for f in imminent[:5]:
            print(f"  {f.get('cve_id','?')} CVSS={f.get('cvss_base',0):.1f} "
                  f"EPSS={f.get('epss_score',0):.4f} "
                  f"{'⚠KEV' if f.get('kev_flag') else ''}")

    out = Path(args.output or args.input.replace(".json", "_enriched.json"))
    if isinstance(data, dict):
        data["findings"] = enriched
        out.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    else:
        out.write_text(json.dumps(enriched, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n  저장: {out}")
    db.close()

def main():
    p = argparse.ArgumentParser(
        prog="nextsast-cve",
        description="NextSAST v7.1 CVE 관리 CLI"
    )
    p.add_argument("--db", default="data/cve_master.db", help="CVE DB 경로")
    sub = p.add_subparsers(dest="cmd")

    # sync
    s = sub.add_parser("sync", help="CVE 동기화 (전체/증분 자동 판단)")
    s.add_argument("--nvd-key", help="NVD API Key")
    s.add_argument("--github-token")
    s.add_argument("--force-full", action="store_true")
    s.add_argument("--kev-only", action="store_true")
    s.add_argument("--epss-only", action="store_true")
    s.add_argument("--dry-run", action="store_true")

    # status
    sub.add_parser("status", help="동기화 상태 확인")

    # search
    sr = sub.add_parser("search", help="CVE 검색")
    sr.add_argument("--cve-id")
    sr.add_argument("--package")
    sr.add_argument("--version")
    sr.add_argument("--ecosystem", choices=["npm","PyPI","Maven","Go","Rust","nuget"])

    # vex
    v = sub.add_parser("vex", help="VEX 예외처리 관리")
    v.add_argument("action", choices=["not-affected","resolved","export"])
    v.add_argument("--cve-id")
    v.add_argument("--project", default="default")
    v.add_argument("--component")
    v.add_argument("--justification",
                   choices=["vulnerable_code_not_in_execute_path",
                            "protected_by_mitigating_control",
                            "code_not_reachable",
                            "inline_mitigations_already_exist"])
    v.add_argument("--detail")
    v.add_argument("--patch-version")
    v.add_argument("--output")

    # enrich
    e = sub.add_parser("enrich", help="스캔 결과에 CVE 정보 주입")
    e.add_argument("input", help="스캔 결과 JSON 파일")
    e.add_argument("--output")

    args = p.parse_args()
    cmds = {
        "sync": cmd_sync, "status": cmd_status,
        "search": cmd_search, "vex": cmd_vex, "enrich": cmd_enrich,
    }
    if args.cmd in cmds:
        cmds[args.cmd](args)
    else:
        p.print_help()

if __name__ == "__main__":
    main()
