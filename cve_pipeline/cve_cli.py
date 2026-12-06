#!/usr/bin/env python
"""
cve_cli.py — CVE 파이프라인 독립 CLI
  python -m cve_pipeline.cve_cli [command] [options]

명령어:
  init          DB 초기화
  sync          전체/증분 동기화
  status        DB 현황 조회
  search        CVE 검색
  risk          CVE 리스크 점수 계산
  vex           VEX 상태 설정/조회
  daemon        백그라운드 자동 갱신 시작
"""
from __future__ import annotations
import sys, os, json, argparse, logging
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("nextsast.cve_cli")

from cve_pipeline.cve_db    import CVEDatabase
from cve_pipeline.pipeline  import CVEPipeline
from risk.risk_engine       import RiskEngine
from vex.vex_manager        import VEXManager


class C:
    RED="\033[91m"; YELLOW="\033[93m"; GREEN="\033[92m"
    BLUE="\033[94m"; CYAN="\033[96m"; BOLD="\033[1m"; RESET="\033[0m"

TIER_COLOR = {
    "IMMINENT": C.RED + C.BOLD,
    "HIGH":     C.YELLOW,
    "MONITOR":  C.BLUE,
    "DEFER":    C.CYAN,
}


def cmd_init(args):
    """DB 초기화"""
    from cve_pipeline.cve_db import init_db
    init_db(args.db)
    print(f"{C.GREEN}✓ CVE DB 초기화 완료: {args.db}{C.RESET}")


def cmd_sync(args):
    """CVE 동기화"""
    pipe = CVEPipeline(
        db_path=args.db,
        nvd_api_key=args.nvd_key or os.environ.get("NVD_API_KEY"),
        github_token=args.github_token or os.environ.get("GITHUB_TOKEN"),
    )

    sources = args.sources.split(",") if args.sources else None

    if args.mode == "full":
        print(f"{C.CYAN}NVD 전체 동기화 시작 (337,283개+ CVE)...{C.RESET}")
        print(f"{C.YELLOW}⚠  API 키 없이 실행 시 6초/요청 제한 — 수 시간 소요{C.RESET}")
        result = pipe.run_full_sync(sources=sources)
    else:
        print(f"{C.CYAN}NVD 증분 동기화 시작...{C.RESET}")
        result = pipe.run_incremental()

    print(f"\n{C.BOLD}동기화 결과:{C.RESET}")
    stats = result.get("db_stats", {})
    print(f"  총 CVE      : {C.BOLD}{stats.get('total_cve', 0):,}건{C.RESET}")
    print(f"  KEV 등재    : {C.RED}{stats.get('kev_count', 0)}건{C.RESET}")
    print(f"  IMMINENT    : {C.RED}{stats.get('imminent', 0)}건{C.RESET}")
    print(f"  HIGH        : {C.YELLOW}{stats.get('high_priority', 0)}건{C.RESET}")
    print(f"  소요 시간   : {result.get('elapsed_sec')}초")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"\n{C.GREEN}결과 저장: {args.json_out}{C.RESET}")


def cmd_status(args):
    """DB 현황 조회"""
    db    = CVEDatabase(args.db)
    stats = db.get_stats()

    print(f"\n{C.BOLD}╔══ NextSAST CVE 데이터베이스 현황 ══╗{C.RESET}")
    print(f"  총 CVE        : {C.BOLD}{stats['total_cve']:,}건{C.RESET}")
    print(f"  CISA KEV      : {C.RED}{stats['kev_count']}건{C.RESET} (실제 악용 확인)")
    print(f"  GitHub GHSA   : {stats['total_ghsa']:,}건")
    print(f"  OSV           : {stats['total_osv']:,}건")
    print(f"  CRITICAL      : {C.RED}{stats['critical_count']:,}건{C.RESET}")
    print(f"  HIGH          : {stats['high_count']:,}건")
    print(f"\n  {C.BOLD}리스크 티어:{C.RESET}")
    print(f"  {C.RED+C.BOLD}IMMINENT      : {stats['imminent']}건 (24~48h SLA){C.RESET}")
    print(f"  {C.YELLOW}HIGH          : {stats['high_priority']}건 (30일 SLA){C.RESET}")

    print(f"\n  {C.BOLD}최근 동기화:{C.RESET}")
    for s in stats.get("last_syncs", []):
        print(f"  [{s['source']:6s}] {s['completed_at']} — {s['records_fetched']:,}건")
    print()


def cmd_search(args):
    """CVE 검색"""
    db = CVEDatabase(args.db)

    results = db.search_cve(
        severity  = args.severity,
        is_kev    = args.kev,
        epss_min  = args.epss_min,
        risk_tier = args.tier,
        package   = args.package,
        limit     = args.limit,
    )

    print(f"\n{C.BOLD}검색 결과: {len(results)}건{C.RESET}")
    print(f"{'CVE ID':20s} {'CVSS':6s} {'EPSS':7s} {'TIER':10s} {'KEV':4s} {'설명'}")
    print("─" * 80)
    for r in results[:args.limit]:
        tier = r.get("risk_tier", "DEFER")
        col  = TIER_COLOR.get(tier, "")
        kev  = "✓" if r.get("is_kev") else " "
        desc = (r.get("description_en") or "")[:40]
        print(
            f"{col}{r['cve_id']:20s}{C.RESET} "
            f"{r.get('cvss_v3_score',0):5.1f}  "
            f"{r.get('epss_score',0):.4f}  "
            f"{col}{tier:10s}{C.RESET} "
            f"{C.RED}{kev}{C.RESET}  {desc}"
        )
    print()


def cmd_risk(args):
    """CVE 리스크 점수 계산"""
    db     = CVEDatabase(args.db)
    engine = RiskEngine(asset_weight=args.asset_weight)

    if args.cve_id:
        cve = db.get_cve(args.cve_id)
        if not cve:
            print(f"{C.RED}CVE 없음: {args.cve_id}{C.RESET}")
            return
        result = engine.score(cve)
        col    = TIER_COLOR.get(result.risk_tier, "")
        print(f"\n{C.BOLD}CVE 리스크 분석: {args.cve_id}{C.RESET}")
        print(f"  리스크 점수 : {col}{C.BOLD}{result.risk_score:.4f} / 10.0{C.RESET}")
        print(f"  리스크 티어 : {col}{result.risk_tier}{C.RESET}")
        print(f"  SLA         : {result.sla_hours}시간")
        print(f"  CVSS        : {result.cvss_score} ({result.cvss_severity})")
        print(f"  EPSS        : {result.epss_score:.4f} ({result.epss_pct:.1f}%ile)")
        print(f"  KEV 등재    : {'예' if result.is_kev else '아니오'}")
        print(f"  랜섬웨어    : {'예' if result.is_ransomware else '아니오'}")
        print(f"  판정 근거   : {result.rationale}")
    else:
        # 전체 재계산
        n = db.compute_risk_scores(args.asset_weight)
        print(f"{C.GREEN}리스크 점수 재계산 완료: {n:,}건{C.RESET}")


def cmd_vex(args):
    """VEX 상태 설정/조회"""
    db  = CVEDatabase(args.db)
    vex = VEXManager(db)

    if args.action == "set":
        vex.set_state(
            cve_id        = args.cve_id,
            project_id    = args.project,
            state         = args.state,
            justification = args.justification,
            detail        = args.detail or "",
            analyst_id    = args.analyst or "admin",
        )
        col = C.GREEN if args.state == "not_affected" else C.YELLOW
        print(f"{col}VEX 설정 완료: {args.cve_id} → {args.state}{C.RESET}")

    elif args.action == "export":
        cdx = vex.export_cyclonedx(args.project)
        out = args.output or f"vex_{args.project}.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(cdx, f, ensure_ascii=False, indent=2)
        print(f"{C.GREEN}CycloneDX VEX 저장: {out}{C.RESET}")

    elif args.action == "stats":
        stats = vex.get_noise_reduction_stats(args.project)
        print(f"\n{C.BOLD}VEX 오탐 제거 통계 ({args.project}){C.RESET}")
        print(f"  총 VEX     : {stats['total_vex']}건")
        print(f"  악용 가능  : {C.RED}{stats['exploitable']}건{C.RESET}")
        print(f"  영향 없음  : {C.GREEN}{stats['not_affected']}건{C.RESET}")
        print(f"  해결됨     : {stats['resolved']}건")
        print(f"  노이즈 제거: {C.GREEN}{stats['noise_reduction']}{C.RESET}")


def cmd_daemon(args):
    """백그라운드 자동 갱신"""
    pipe = CVEPipeline(
        db_path=args.db,
        nvd_api_key=os.environ.get("NVD_API_KEY"),
        github_token=os.environ.get("GITHUB_TOKEN"),
    )
    print(f"{C.GREEN}CVE 자동 갱신 데몬 시작 (간격: {args.interval}시간){C.RESET}")
    pipe.start_scheduler(interval_hours=args.interval)
    import signal
    signal.signal(signal.SIGINT, lambda s, f: sys.exit(0))
    while True:
        import time; time.sleep(3600)


def build_parser():
    p = argparse.ArgumentParser(
        prog="cve-pipeline",
        description="NextSAST v7.1 CVE 파이프라인 CLI"
    )
    p.add_argument("--db", default="./data/nextsast_cve.db", help="DB 경로")
    sub = p.add_subparsers(dest="command")

    # init
    sub.add_parser("init", help="DB 초기화")

    # sync
    s = sub.add_parser("sync", help="CVE 동기화")
    s.add_argument("--mode", choices=["full","incremental"], default="incremental")
    s.add_argument("--sources", help="comma-separated: nvd,kev,epss,ghsa,osv")
    s.add_argument("--nvd-key", help="NVD API 키 (또는 NVD_API_KEY 환경변수)")
    s.add_argument("--github-token", help="GitHub 토큰 (또는 GITHUB_TOKEN 환경변수)")
    s.add_argument("--json-out", help="결과 JSON 저장 경로")

    # status
    sub.add_parser("status", help="DB 현황 조회")

    # search
    s = sub.add_parser("search", help="CVE 검색")
    s.add_argument("--severity", choices=["CRITICAL","HIGH","MEDIUM","LOW"])
    s.add_argument("--kev", action="store_true", help="KEV 등재 CVE만")
    s.add_argument("--epss-min", type=float, help="EPSS 최소값 (예: 0.088)")
    s.add_argument("--tier", choices=["IMMINENT","HIGH","MONITOR","DEFER"])
    s.add_argument("--package", help="패키지명 검색")
    s.add_argument("--limit", type=int, default=20)

    # risk
    s = sub.add_parser("risk", help="리스크 점수 계산")
    s.add_argument("--cve-id", help="특정 CVE 분석")
    s.add_argument("--asset-weight", type=float, default=3.0, help="자산 중요도 1~5")

    # vex
    s = sub.add_parser("vex", help="VEX 관리")
    s.add_argument("action", choices=["set","export","stats"])
    s.add_argument("--cve-id")
    s.add_argument("--project", default="default")
    s.add_argument("--state", choices=["exploitable","not_affected","in_triage","resolved"])
    s.add_argument("--justification")
    s.add_argument("--detail")
    s.add_argument("--analyst")
    s.add_argument("--output")

    # daemon
    s = sub.add_parser("daemon", help="자동 갱신 데몬")
    s.add_argument("--interval", type=float, default=24.0, help="갱신 간격(시간)")

    return p


if __name__ == "__main__":
    p = build_parser()
    args = p.parse_args()
    if not args.command:
        p.print_help(); sys.exit(0)

    dispatch = {
        "init":   cmd_init,
        "sync":   cmd_sync,
        "status": cmd_status,
        "search": cmd_search,
        "risk":   cmd_risk,
        "vex":    cmd_vex,
        "daemon": cmd_daemon,
    }
    dispatch[args.command](args)
