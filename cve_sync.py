#!/usr/bin/env python
"""
cve_sync.py — NextSAST CVE 파이프라인 독립 실행 스크립트
사용법:
  python cve_sync.py                    # 증분 동기화
  python cve_sync.py --full             # 전체 동기화 (최초)
  python cve_sync.py --status           # DB 현황만 출력
  python cve_sync.py --top-threats      # 상위 위협 CVE 출력
  python cve_sync.py --check pkg@ver    # 특정 패키지 CVE 조회
  python cve_sync.py --schedule 24      # 24시간 주기 자동 스케줄러
  python cve_sync.py --nvd-key API_KEY  # NVD API 키 사용 (권장)
"""
import sys, argparse, logging
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)-20s] %(levelname)s %(message)s",
    datefmt="%H:%M:%S"
)

C_RED    = "\033[91m"; C_YLW = "\033[93m"; C_GRN = "\033[92m"
C_CYN   = "\033[96m";  C_BOLD= "\033[1m";  C_RST = "\033[0m"

BANNER = """{C_CYN}{C_BOLD}
╔══════════════════════════════════════════════════════════╗
║   NextSAST CVE Intelligence Pipeline v5.x               ║
║   NVD API v2 · CISA KEV · EPSS · GitHub Advisory · OSV  ║
║   337,283개+ CVE · 3차원 리스크 우선순위 · ISMS-P 연동  ║
╚══════════════════════════════════════════════════════════╝
{C_RST}"""

TIER_CLR = {"IMMINENT":C_RED,"HIGH":C_YLW,"MONITOR":C_YLW,"DEFER":C_GRN}
TIER_LBL = {
    "IMMINENT":"🔴 즉각 조치 (48h)",
    "HIGH":    "🟠 우선 조치 (30d)",
    "MONITOR": "🟡 모니터링 (분기)",
    "DEFER":   "🟢 지연 가능 (연간)",
}


def cmd_status(pipeline):
    stats = pipeline.db.get_stats()
    print(f"{C_BOLD}  🗃️  CVE DB 현황{C_RST}")
    print(f"  {'─'*50}")
    print(f"  총 CVE         : {stats.get('total_cve',0):>10,}건")
    print(f"  CISA KEV       : {stats.get('kev_count',0):>10,}건  ⚠️  실제 악용 확인")
    print(f"  GitHub Advisory: {stats.get('total_ghsa',0):>10,}건")
    print(f"  OSV            : {stats.get('total_osv',0):>10,}건")
    print(f"\n  {C_BOLD}리스크 분류{C_RST}")
    print(f"  🔴 IMMINENT    : {stats.get('imminent',0):>10,}건  (48h 내 조치)")
    print(f"  🟠 HIGH        : {stats.get('high_priority',0):>10,}건  (30d 내 조치)")
    print(f"  CRITICAL 등급  : {stats.get('critical_count',0):>10,}건")
    print(f"\n  {C_BOLD}최근 동기화{C_RST}")
    for s in stats.get("last_syncs", []):
        print(f"  ✓ {s['source']:<8} {s['completed_at'][:19]}  {s['records_fetched']:,}건")


def cmd_top_threats(pipeline, limit=20):
    threats = pipeline.risk.get_top_threats(limit=limit)
    print(f"\n{C_BOLD}  🎯 상위 위협 CVE Top {limit}{C_RST}")
    print(f"  {'─'*70}")
    print(f"  {'CVE ID':<18} {'TIER':<12} {'CVSS':>5} {'EPSS':>6} {'KEV':>4} {'제품'}")
    print(f"  {'─'*70}")
    for t in threats:
        tier = t.get("risk_tier","DEFER")
        clr  = TIER_CLR.get(tier, "")
        kev  = "✓" if t.get("is_kev") else " "
        prod = f"{t.get('vendor_project','')}/{t.get('product','')}".strip("/")[:25]
        print(
            f"  {clr}{t['cve_id']:<18}{C_RST} "
            f"{TIER_LBL.get(tier,tier):<18} "
            f"{t.get('cvss_v3_score',0):>5.1f} "
            f"{t.get('epss_score',0):>6.3f} "
            f"{kev:>4}  {prod}"
        )


def cmd_check_package(pipeline, pkg_spec: str):
    """패키지@버전 CVE 조회"""
    if "@" in pkg_spec:
        name, version = pkg_spec.split("@", 1)
    else:
        name, version = pkg_spec, "latest"

    print(f"\n  {C_BOLD}🔍 패키지 CVE 검색: {name}@{version}{C_RST}")
    for eco in ["PyPI", "npm", "Maven", "Go", "RubyGems"]:
        results = pipeline.check_package(name, version, eco)
        if results:
            print(f"\n  {eco} 매칭 {len(results)}건:")
            for r in results[:10]:
                tier = r.get("risk_tier","DEFER")
                clr  = TIER_CLR.get(tier,"")
                print(
                    f"  {clr}{'●'}{C_RST} {r.get('cve_id',''):<18} "
                    f"CVSS:{r.get('cvss_v3_score',0):>4.1f}  "
                    f"EPSS:{r.get('epss_score',0):.3f}  "
                    f"{TIER_LBL.get(tier,tier)}"
                )
            return
    print(f"  {C_GRN}✓ 알려진 CVE 없음{C_RST}")


def main():
    print(BANNER)
    p = argparse.ArgumentParser(description="NextSAST CVE Pipeline")
    p.add_argument("--full",        action="store_true", help="전체 동기화 (최초 실행)")
    p.add_argument("--status",      action="store_true", help="DB 현황만 출력")
    p.add_argument("--top-threats", action="store_true", help="상위 위협 CVE 출력")
    p.add_argument("--check",       type=str,            help="패키지@버전 CVE 조회")
    p.add_argument("--schedule",    type=int,            help="자동 스케줄러 간격(시간)")
    p.add_argument("--nvd-key",     type=str,            help="NVD API 키 (50 req/30s)")
    p.add_argument("--github-token",type=str,            help="GitHub 토큰")
    p.add_argument("--asset-weight",type=float,          default=3.0, help="자산 중요도 (1~5)")
    p.add_argument("--db-path",     type=str,            help="CVE DB 경로")
    p.add_argument("--limit",       type=int,            default=20)
    args = p.parse_args()

    try:
        from cve_pipeline import CVEPipeline
    except ImportError as e:
        print(f"{C_RED}오류: {e}{C_RST}"); return 1

    pipeline = CVEPipeline(
        db_path      = args.db_path,
        nvd_api_key  = args.nvd_key,
        github_token = args.github_token,
        asset_weight = args.asset_weight,
    )

    if args.status:
        cmd_status(pipeline); return 0
    if args.top_threats:
        cmd_top_threats(pipeline, args.limit); return 0
    if args.check:
        cmd_check_package(pipeline, args.check); return 0
    if args.schedule:
        print(f"  스케줄러 시작 (매 {args.schedule}시간 증분 동기화)")
        print("  종료: Ctrl+C")
        pipeline.start_scheduler(args.schedule)
        import time
        try:
            while True: time.sleep(60)
        except KeyboardInterrupt:
            pipeline.stop_scheduler()
            print("\n  스케줄러 중지됨")
        return 0

    # 기본: 동기화 실행
    report = pipeline.run(force_full=args.full)

    print(f"\n{C_BOLD}  📊 동기화 완료{C_RST}")
    for src, info in report.get("sources", {}).items():
        if "error" in info:
            print(f"  {C_RED}✗{C_RST} {src:<8}: {info['error']}")
        else:
            upd = info.get("updated", info.get("fetched", "?"))
            print(f"  {C_GRN}✓{C_RST} {src:<8}: {upd:,}건 처리")

    print()
    cmd_status(pipeline)
    print()
    if report.get("db_stats", {}).get("total_cve", 0) > 0:
        cmd_top_threats(pipeline, limit=10)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
