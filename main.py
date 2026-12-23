#!/usr/bin/env python
"""
NextSAST v7.1 — 세계최고 Full-Spectrum Agentic DevSecOps Platform
13 AI Agents · 89개 세계최고 규칙(343패턴) · 18개 언어 · 8개 정부기관 연동
7단계 종료코드 · 33개국 취약점 인텔리전스 · 한국 법령·판례 완전 연계
"""
import sys, time, json, argparse, zipfile, logging
from pathlib import Path
from datetime import datetime
from collections import defaultdict

sys.path.insert(0, str(Path(__file__).parent))

from scanner.hybrid_runner import HybridRunner, scan_core
from compliance.audit_trail import AuditTrail
from reports.sarif import save_sarif
from reports.html_report import save_html
from reports.json_reporter import save_json
from agents.orchestrator import AgentOrchestrator
from predictive import PredictiveComplianceEngine

# v7.1 신규 모듈
try:
    from rules.world_class import get_ultra_engine, ALL_ULTRA_RULES
    from rules.world_class.ultra_rules_engine import UltraRulesEngine
    from rules.overlap_dedupe import dedupe_findings as _dedupe_findings
    _ULTRA_AVAILABLE = True
except ImportError:
    _ULTRA_AVAILABLE = False

try:
    from logging_system import NexTSASTLogger, scan_log
    _LOGGING_AVAILABLE = True
except ImportError:
    _LOGGING_AVAILABLE = False

logger = logging.getLogger(__name__)

class C:
    RED="\033[91m"; YELLOW="\033[93m"; GREEN="\033[92m"; BLUE="\033[94m"
    CYAN="\033[96m"; ORANGE="\033[38;5;208m"; PURPLE="\033[35m"
    BOLD="\033[1m"; DIM="\033[2m"; RESET="\033[0m"

BANNER = f"""{C.CYAN}{C.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║        NextSAST v7.1 — Full-Spectrum Agentic DevSecOps              ║
║  Agent-1 Architecture   Agent-2 Compliance+Predictive               ║
║  Agent-3 Scanner        Agent-4 SQL/PII                             ║
║  Agent-5 AI Code        Agent-6 Shadow AI+AIBOM                     ║
║  Agent-7 Auto-PoC       Agent-8 Platform+Reliability [NEW]          ║
║  KISA-47 · OWASP Top10/AI Top10 · CWE-2025 · 150개+ 규칙           ║
║  GraphQL · No-Code · SaaS · Agent Runner · DORA · Predictive        ║
╚══════════════════════════════════════════════════════════════════════╝
{C.RESET}"""

EXIT_LABELS = {
    0:(C.GREEN,  "✅ 정상 — 빌드 통과"),
    1:(C.YELLOW, "⚠️  HIGH 취약점 — 검토 필요"),
    2:(C.RED,    "⛔ CRITICAL 취약점 — CI 차단"),
    3:(C.ORANGE, "🔒 컴플라이언스 실패"),
    4:(C.PURPLE, "📦 공급망 위험 — SBOM/AIBOM 이상"),
    5:(C.RED,    "🤖 Shadow AI 위반 — 미승인 AI 도구"),
    6:(C.RED,    "🛡️  플랫폼 보안 실패 — GraphQL/Agent Runner/No-Code"),
    7:(C.RED,    "💥 신뢰성 실패 — DORA 저하/카오스 테스트"),
    8:(C.RED,    "🦠 루트킷·악성코드 — 즉시 격리"),
    9:(C.RED,    "🎯 APT 공격 체인 — 즉시 대응"),
}
SEV_COLOR={"CRITICAL":C.RED+C.BOLD,"HIGH":C.ORANGE,"MEDIUM":C.YELLOW,"LOW":C.BLUE,"INFO":C.DIM}

TARGET_EXTS={
    ".py",".js",".jsx",".ts",".tsx",".mjs",
    ".java",".php",".c",".h",".cpp",".cc",".hpp",
    ".tf",".yaml",".yml",".json",".xml",".gradle",
    ".graphql",".gql",".dart",".toml",
}
IAC_NAMES={
    "Dockerfile","docker-compose.yml","docker-compose.yaml",
    "pom.xml","build.gradle","package.json",
    "requirements.txt","Gemfile","go.mod","Cargo.toml",
    "tasks.json","devcontainer.json",".cursorrules","mcp.json",
    ".env",".env.local",
}

def collect_files(target:str)->list:
    p=Path(target)
    if p.is_file(): return [str(p)]
    return [str(f) for f in p.rglob("*")
            if f.is_file() and (f.suffix.lower() in TARGET_EXTS or f.name in IAC_NAMES)]

def build_content_map(fps:list)->dict:
    m={}
    for fp in fps:
        try: m[fp]=Path(fp).read_text(encoding="utf-8",errors="replace")
        except: m[fp]=""
    return m

def compute_stats(findings:list)->dict:
    sev=defaultdict(int); kisa=set(); owasp=set(); owasp_ai=set(); cwe=set()
    l1=l2=l3=0; lang=defaultdict(int); agents=defaultdict(int)
    for f in findings:
        d=f if isinstance(f,dict) else f.to_dict()
        sev[d.get("severity","INFO")]+=1
        if d.get("kisa_code"): kisa.add(d["kisa_code"])
        ow=d.get("owasp_2025","")
        if ow: owasp.add(ow.split(":")[0])
        ai_ow=(d.get("metadata") or {}).get("owasp_ai","")
        if ai_ow: owasp_ai.add(ai_ow.split(":")[0])
        for c in (d.get("cwe_ids") or []): cwe.add(c)
        tier=d.get("engine_tier","L1")
        if "L3" in tier or "Agent" in tier: l3+=1
        elif tier=="L2": l2+=1
        else: l1+=1
        lang[d.get("language","?")]+=1
        ag=d.get("agent","")
        if ag: agents[ag]+=1
    cr=sev["CRITICAL"]; hi=sev["HIGH"]; me=sev["MEDIUM"]; lo=sev["LOW"]
    score=max(0,100-cr*20-hi*8-me*2-lo*1)
    return {
        "total":len(findings),"by_severity":dict(sev),
        "kisa_hit":sorted(kisa),"kisa_hit_count":len(kisa),
        "owasp_hit":sorted(owasp),"owasp_ai_hit":sorted(owasp_ai),
        "cwe_hit":sorted(cwe),"l1_count":l1,"l2_count":l2,"l3_agent_count":l3,
        "by_language":dict(lang),"by_agent":dict(agents),
        "risk_score":score,
        "risk_label":"위험" if score<50 else "주의" if score<70 else "양호" if score<90 else "안전",
    }

def print_finding(f:dict, idx:int):
    sev=f.get("severity","INFO"); col=SEV_COLOR.get(sev,"")
    ag=f"[{f['agent']}] " if f.get("agent") else ""
    print(f"\n  {C.BOLD}[{idx:03d}] {col}{sev:8s}{C.RESET} {C.BOLD}{f.get('rule_id','')}{C.RESET}")
    print(f"       {C.CYAN}에이전트{C.RESET}: {ag or 'Core Scanner'}")
    print(f"       {C.CYAN}파일    {C.RESET}: {f.get('filepath','')}:{f.get('line',0)}")
    print(f"       {C.CYAN}코드    {C.RESET}: {(f.get('line_content') or '').strip()[:80]}")
    print(f"       {C.CYAN}약점    {C.RESET}: {f.get('rule_name','')[:80]}")
    print(f"       {C.CYAN}KISA    {C.RESET}: {f.get('kisa_code','')}")
    print(f"       {C.CYAN}OWASP   {C.RESET}: {f.get('owasp_2025','')}")
    print(f"       {C.CYAN}CWE     {C.RESET}: {', '.join(f.get('cwe_ids') or [])}")
    print(f"       {C.CYAN}CVSS    {C.RESET}: {f.get('cvss_base',0.0):.1f}")
    print(f"       {C.CYAN}엔진    {C.RESET}: {f.get('engine_tier','')}")
    if f.get("poc_verified"):
        print(f"       {C.RED+C.BOLD}⚡ PoC 검증{C.RESET}: {f.get('poc_evidence','')[:80]}")
    print(f"       {C.DIM}조치    {C.RESET}: {(f.get('fix_guide') or '')[:100]}")

def print_agent_results(rep:dict):
    print(f"\n{C.BOLD}  🤖 에이전트 실행 결과{C.RESET}")
    print(f"  {'─'*65}")
    for r in rep.get("agent_results",[]):
        sc={
            "OK":C.GREEN,"WARN":C.YELLOW,"BLOCKED":C.RED,"ERROR":C.RED
        }.get(r["status"],"")
        print(f"  {sc}●{C.RESET} Agent-{r['agent_id']} {r['agent_name']:<32} "
              f"발견:{r['finding_count']:3d}건  {sc}{r['status']}{C.RESET}  ({r['elapsed']:.2f}s)")
        if r.get("exit_hint",0)>=5:
            print(f"       {C.RED}⚡ 종료코드 힌트: {r['exit_hint']}{C.RESET}")

def print_predictive(pred:dict):
    if not pred: return
    lv=pred.get("risk_level","LOW")
    col={
        "CRITICAL":C.RED,"HIGH":C.ORANGE,"MEDIUM":C.YELLOW,"LOW":C.GREEN
    }.get(lv,"")
    print(f"\n{C.BOLD}  🔮 예측형 컴플라이언스{C.RESET}")
    print(f"  {'─'*65}")
    print(f"  위험 점수: {col}{pred.get('total_risk_score',0)}/100 [{lv}]{C.RESET}")
    if pred.get("isms_p_d30_alert"):
        print(f"  {C.RED+C.BOLD}⚠  ISMS-P D-30 알림 — 심사 준비를 즉시 시작하십시오!{C.RESET}")
    for cr in pred.get("category_risks",[])[:5]:
        lc=C.RED if cr["level"]=="HIGH" else C.YELLOW
        print(f"  {lc}  [{cr['category']:12s}]{C.RESET} 점수={cr['score']:3d}  예측={cr['prediction_count']}건")

def print_summary(stats:dict, elapsed:float):
    sev=stats["by_severity"]; score=stats["risk_score"]
    sc=C.RED+C.BOLD if score<50 else C.YELLOW if score<70 else C.GREEN
    print(f"\n{C.BOLD}{'─'*70}{C.RESET}")
    print(f"{C.BOLD}  📊 NextSAST v7.1 스캔 결과 요약{C.RESET}")
    print(f"{'─'*70}")
    print(f"  총 탐지 : {C.BOLD}{stats['total']}건{C.RESET}  소요: {elapsed:.2f}s  규칙: 150개+")
    print(f"  ┌─ {C.RED+C.BOLD}CRITICAL{C.RESET} : {sev.get('CRITICAL',0):4d}건")
    print(f"  ├─ HIGH     : {sev.get('HIGH',0):4d}건")
    print(f"  ├─ MEDIUM   : {sev.get('MEDIUM',0):4d}건")
    print(f"  └─ LOW      : {sev.get('LOW',0):4d}건")
    print(f"\n  위험도 점수  : {sc}{score}/100  [{stats['risk_label']}]{C.RESET}")
    print(f"  KISA 위반    : {stats['kisa_hit_count']}개")
    print(f"  OWASP 2025   : {', '.join(stats['owasp_hit']) or '없음'}")
    if stats.get("owasp_ai_hit"):
        print(f"  OWASP AI     : {', '.join(stats['owasp_ai_hit'])}")
    print(f"  L1:{stats['l1_count']}건  L2:{stats['l2_count']}건  L3 에이전트:{stats['l3_agent_count']}건")
    if stats.get("by_agent"):
        print(f"  에이전트별   : {dict(stats['by_agent'])}")
    print(f"{'─'*70}")

def _add_scan_options(parser, suppress_defaults: bool = False):
    """스캔 옵션을 루트 파서와 `scan` 서브커맨드가 공유한다.

    suppress_defaults=True 이면 기본값을 지정하지 않아(SUPPRESS),
    서브커맨드 앞에서 이미 파싱된 값을 덮어쓰지 않는다.
    """
    def add(*a, default=None, **kw):
        if suppress_defaults:
            parser.add_argument(*a, default=argparse.SUPPRESS, **kw)
        else:
            parser.add_argument(*a, default=default, **kw)

    add("--path",
        help="스캔 경로 (serve 등 서브커맨드에서는 생략 가능)")
    add("--lang", nargs="+",
        default=["python","java","javascript","c","cpp","iac","graphql","dart"])
    add("--report", nargs="+", default=["html","sarif","json"],
        choices=["html","sarif","json","all"])
    add("--severity", default="LOW",
        choices=["CRITICAL","HIGH","MEDIUM","LOW","INFO"])
    add("--standard", nargs="+",
        default=["kisa","owasp","cwe","owasp-ai"],
        choices=["kisa","owasp","cwe","isms","owasp-ai","nist-ssdf"])
    add("--enable-l2", action="store_true")
    add("--enable-agents", action="store_true", default=True)
    add("--enable-predictive", action="store_true", default=True)
    add("--output-dir", default="./nextsast-results")
    add("--zip", action="store_true")
    add("--no-color", action="store_true")
    add("--quiet", action="store_true")
    add("--project", default="NextSAST v7.1 Scan")
    add("--auditor", default="nextsast-v7.1")
    add("--max-findings", type=int, default=1000)
    add("--workers", type=int, default=1,
        help="파일 단위 멀티프로세스 스캔 워커 수 (기본 1: 순차)")


def build_parser()->argparse.ArgumentParser:
    p=argparse.ArgumentParser(
        prog="nextsast",
        description="NextSAST v7.1 — Full-Spectrum Agentic DevSecOps Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
예시:
  python main.py --path ./src
  python main.py --path ./app --enable-agents --enable-predictive
  python main.py --path ./project --report all --enable-l2 --zip
  python main.py --path ./src --standard kisa owasp owasp-ai

종료코드: 0=정상  1=HIGH  2=CRITICAL  3=컴플라이언스
          4=공급망  5=ShadowAI  6=플랫폼보안  7=신뢰성실패
"""
    )
    _add_scan_options(p)

    # v7.1 forensic 서브커맨드
    sub = p.add_subparsers(dest="subcmd")

    # `python main.py scan --path ./src` — 기본 스캔 동작의 명시적 별칭
    # 서브커맨드 뒤의 스캔 옵션도 받되, 앞에서 준 값을 덮어쓰지 않도록 SUPPRESS 기본값
    scp = sub.add_parser("scan", help="SAST 코드 스캔 (기본 동작)")
    _add_scan_options(scp, suppress_defaults=True)
    scp.set_defaults(subcmd="scan")

    # `python main.py serve` — REST API 서버 (cmd_api)
    svp = sub.add_parser("serve", aliases=["api"], help="REST API 서버 시작")
    svp.add_argument("--host", default="0.0.0.0")
    svp.add_argument("--port", type=int, default=8080)
    svp.add_argument("--db", default="", help="CVE DB 경로")
    svp.add_argument("--output-dir", default="./nextsast-api-results")
    svp.add_argument("--workers", type=int, default=1)
    svp.add_argument("--debug", action="store_true")
    svp.set_defaults(func=cmd_api)

    hp = sub.add_parser("help", help="전체 CLI 도움말")
    hp.set_defaults(func=show_help)

    smp = sub.add_parser("sysmon", help="SysmonGuard — Sysinternals+ 시스템 분석")
    smp.add_argument("sm_mode", nargs="?", default="scan",
                     choices=["scan","processes","network","autoruns","permissions","stats"])
    smp.set_defaults(func=cmd_sysmon)

    vtp = sub.add_parser("vt", help="VirusTotal 스캔 (Process Explorer 방식)")
    vtp.add_argument("vt_mode", nargs="?", default="scan",
                     choices=["scan","processes","file","url","ip","stats"],
                     help="scan=전체 / processes=프로세스 / file=파일 / url=URL / ip=IP")
    vtp.add_argument("--target", default="", help="검사 대상 (파일경로/URL/IP)")
    vtp.add_argument("--api-key", dest="api_key", default="",
                     help="VT API 키 (환경변수 VT_API_KEY 우선)")
    vtp.set_defaults(func=cmd_vt)

    ip = sub.add_parser("intl", help="국제기관 취약점 수집 (18개국 21개기관)")
    ip.add_argument("--priority", type=int, default=2, help="1=최우선, 2=중요")
    ip.add_argument("--full", action="store_true", help="전체 수집 (증분 아님)")
    ip.set_defaults(func=cmd_intl_collect)

    up = sub.add_parser("updater", help="연속 증분 업데이터")
    up.add_argument("mode", nargs="?", default="daemon",
                    choices=["daemon","once","stats"])
    up.set_defaults(func=cmd_updater)

    fp = sub.add_parser("forensic", help="포렌식 수집 (OS·브라우저·솔루션 로그)")
    fp.add_argument("mode", nargs="?", default="incremental",
                    choices=["incremental","full","daemon"],
                    help="incremental(증분)/full(전체)/daemon(자동)")
    fp.add_argument("--dir", dest="forensic_dir", default="./forensic_data")
    fp.add_argument("--collectors", default=None,
                    help="os,browser,solution (쉼표 구분)")
    fp.set_defaults(func=cmd_forensic)

    return p

def main()->int:
    args=build_parser().parse_args()
    if args.no_color:
        for a in [x for x in dir(C) if not x.startswith("_")]: setattr(C,a,"")

    # 서브커맨드 디스패치 (serve·help·sysmon·vt·intl·updater·forensic)
    if args.subcmd and args.subcmd != "scan":
        fn = getattr(args, "func", None)
        if fn is not None:
            return fn(args)
    if not args.path:
        print(f"{C.RED}오류: --path 를 지정하거나 serve/help 서브커맨드를 사용하세요{C.RESET}")
        print("  예: python3 main.py scan --path ./src   |   python3 main.py serve --port 8080")
        return 2

    print(BANNER)

    out_dir=Path(args.output_dir); out_dir.mkdir(parents=True,exist_ok=True)
    scan_ts=datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    audit_log_path=out_dir/f"audit_trail_{scan_ts}.jsonl"
    audit=AuditTrail(str(audit_log_path))
    scan_id=f"NSAST5-{scan_ts}"
    audit.log_scan_start(scan_id=scan_id,target=args.path,
        config={"version":"7.1.0","standards":args.standard,
                "engine":"L1+L2+L3-Agents","agents":args.enable_agents},
        actor=args.auditor)

    print(f"  {C.BOLD}📁 대상    {C.RESET}: {args.path}")
    print(f"  {C.BOLD}🔧 엔진    {C.RESET}: L1{'+ L2' if args.enable_l2 else ''} + L3(8 에이전트)")
    print(f"  {C.BOLD}📋 기준    {C.RESET}: KISA-47 · OWASP-2025 · OWASP AI Top10 · CWE Top25-2025")
    print(f"  {C.BOLD}🤖 에이전트{C.RESET}: Agent-6 Shadow AI | Agent-7 Auto-PoC | Agent-8 Platform Guard")
    print(f"  {C.BOLD}🔮 예측형  {C.RESET}: Predictive Compliance Engine")
    print(f"  {C.BOLD}📂 출력    {C.RESET}: {out_dir}")
    print(f"\n{C.DIM}  스캔 중...{C.RESET}\n")

    target=Path(args.path)
    if not target.exists():
        print(f"{C.RED}오류: 경로 없음 → {args.path}{C.RESET}"); return 2

    filepaths=collect_files(args.path)
    print(f"  발견된 파일 {len(filepaths)}개 분석 중...\n")

    start=time.time()

    # v7.1 통합 규칙 주입
    from rules.rules_v5 import get_all_rules
    import rules.rule_set as rs
    rs.RULE_SET=get_all_rules()

    # L1/L2 하이브리드 스캔 + v7.0 Ultra Rules Engine — 핵심 경로 한 곳에서 돈다.
    # `--workers N` 이면 파일을 N 조각으로 나눠 프로세스 풀에서 스캔하고 단일 워커와
    # 같은 순서로 병합한다(탐지 결과는 단일 워커와 100% 동일).
    raw = []
    ultra_findings = []
    try:
        raw, ultra_findings = scan_core(
            filepaths, workers=getattr(args, "workers", 1),
            enable_l2=args.enable_l2, use_ultra=_ULTRA_AVAILABLE)
        if _ULTRA_AVAILABLE and not args.quiet:
            print(f"  {C.GREEN}Ultra Rules: {len(ultra_findings)}개 발견 "
                  f"(89규칙/343패턴){C.RESET}")
    except Exception as e:
        logger.warning("Ultra Rules 스캔 실패: %s", e)
        raw, _ = HybridRunner(enable_l2=args.enable_l2).scan_files(filepaths)
        ultra_findings = []

    SEV_MAP={"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    min_sev=SEV_MAP[args.severity]
    all_raw = raw + ultra_findings
    if _ULTRA_AVAILABLE:
        # 같은 (파일, 줄)에 CRYPTO-BS 정본 룰이 보고했으면 기존 룰의 같은 줄 보고를 내린다
        # (L1 ↔ Ultra 중복 방지 — rules/overlap_dedupe.py).
        all_raw = _dedupe_findings(all_raw)
    findings=[f for f in all_raw if SEV_MAP.get(f.get("severity","LOW"),4)<=min_sev]
    findings=findings[:args.max_findings]

    # 에이전트 오케스트레이션
    agent_report={}
    content_map={}
    if args.enable_agents:
        print(f"  {C.CYAN}AI 에이전트 분석 중...{C.RESET}")
        content_map=build_content_map(filepaths)
        orch=AgentOrchestrator()
        agent_report=orch.run_all(
            findings=findings, scan_path=args.path,
            content_map=content_map,
            options={"standard":args.standard,"severity":args.severity})
        findings=(findings + agent_report.get("agent_findings",[]))[:args.max_findings]

    # Predictive Compliance
    pred_report={}
    if args.enable_predictive:
        if not content_map: content_map=build_content_map(filepaths)
        eng=PredictiveComplianceEngine()
        pred_report=eng.analyze(content_map)

    elapsed=time.time()-start
    stats=compute_stats(findings)

    if not args.quiet:
        for i,f in enumerate(findings,1):
            print_finding(f if isinstance(f,dict) else f.to_dict(), i)

    if args.enable_agents and agent_report:
        print_agent_results(agent_report)
    if args.enable_predictive and pred_report:
        print_predictive(pred_report)
    print_summary(stats, elapsed)

    audit.log_scan_complete(scan_id=scan_id,
        stats={"total":stats["total"],"critical":stats["by_severity"].get("CRITICAL",0),
               "high":stats["by_severity"].get("HIGH",0),"risk_score":stats["risk_score"],
               "version":"7.1.0"},
        actor=args.auditor)

    meta={
        "project":args.project,"target_path":str(args.path),
        "scan_id":scan_id,"scan_time":datetime.utcnow().isoformat()+"Z",
        "engine_mode":"L1+L2+L3" if args.enable_l2 else "L1+L3",
        "standards":["KISA-47","OWASP-2025","OWASP-AI-Top10","CWE-TOP25","ISMS-P","NIST-SSDF"],
        "rule_count":len(get_all_rules()),"elapsed_sec":round(elapsed,3),
        "auditor":args.auditor,"tool_version":"7.1.0",
        "agents_enabled":args.enable_agents,"predictive_enabled":args.enable_predictive,
        "agent_report":agent_report,"predictive_report":pred_report,
    }

    formats=set(args.report)
    if "all" in formats: formats={"html","sarif","json"}
    generated=[]

    if "html" in formats:
        hp=out_dir/f"nextsast_v7.1_report_{scan_ts}.html"
        save_html(meta,findings,stats,str(hp),audit.to_html_table())
        generated.append(("HTML 보고서",str(hp)))
    if "sarif" in formats:
        sp=out_dir/f"nextsast_v7.1_{scan_ts}.sarif.json"
        save_sarif(meta,findings,str(sp)); generated.append(("SARIF 2.1.0",str(sp)))
    if "json" in formats:
        jp=out_dir/f"nextsast_v7.1_{scan_ts}.json"
        save_json(meta,findings,stats,str(jp)); generated.append(("JSON 보고서",str(jp)))

    ip=out_dir/f"isms_p_evidence_{scan_ts}.json"
    with open(ip,"w",encoding="utf-8") as fp:
        json.dump(audit.export_for_isms_p(),fp,ensure_ascii=False,indent=2)
    generated.append(("ISMS-P 증적",str(ip)))
    generated.append(("감사 로그 (CC)",str(audit_log_path)))

    # AIBOM 저장
    if args.enable_agents and agent_report:
        for ar in agent_report.get("agent_results",[]):
            if ar["agent_id"]=="6" and ar.get("metadata",{}).get("aibom"):
                ap=out_dir/f"aibom_{scan_ts}.json"
                with open(ap,"w",encoding="utf-8") as fp:
                    json.dump(ar["metadata"]["aibom"],fp,ensure_ascii=False,indent=2)
                generated.append(("AIBOM",str(ap))); break

    # Predictive 보고서 저장
    if pred_report:
        pp=out_dir/f"predictive_{scan_ts}.json"
        with open(pp,"w",encoding="utf-8") as fp:
            json.dump(pred_report,fp,ensure_ascii=False,indent=2)
        generated.append(("Predictive Compliance",str(pp)))

    # ISMS-P 자동 매핑 리포트
    try:
        from compliance.isms_mapper import ISMSMapper
        # KISA 경보단계 조회
        _alert_level = "정상"
        try:
            from kisa.kisa_db import KISADatabase
            _kdb = KISADatabase(str(out_dir.parent/"data"/"nextsast_cve.db"))
            _alert_level = _kdb.get_current_alert_level() or "정상"
            _kdb.close()
        except Exception:
            pass
        isms_mapper = ISMSMapper()
        isms_report = isms_mapper.analyze(
            findings=[f if isinstance(f,dict) else f.to_dict() for f in findings],
            scan_id=scan_id,
            alert_level=_alert_level,
        )
        isms_path = out_dir/f"isms_p_mapping_{scan_ts}.json"
        with open(isms_path,"w",encoding="utf-8") as fp:
            json.dump(isms_mapper.to_dict(isms_report),fp,ensure_ascii=False,indent=2)
        generated.append(("ISMS-P 자동 매핑",str(isms_path)))
        print(f"\n{isms_mapper.format_summary(isms_report)}")
    except Exception as _e:
        print(f"  ISMS 매퍼 스킵: {_e}")

    if args.zip:
        zp=out_dir/f"nextsast_v7.1_bundle_{scan_ts}.zip"
        with zipfile.ZipFile(zp,"w",zipfile.ZIP_DEFLATED) as zf:
            for _,fp in generated:
                if Path(fp).exists(): zf.write(fp,Path(fp).name)
        generated.append(("ZIP 번들",str(zp)))

    print(f"\n{C.BOLD}  📄 생성된 결과물{C.RESET}")
    print(f"  {'─'*60}")
    for label,fp in generated:
        size=Path(fp).stat().st_size//1024 if Path(fp).exists() else 0
        print(f"  {C.GREEN}✓{C.RESET} {label:<25} [{size}KB]  {fp}")

    integ=audit.verify_integrity()
    ok=integ.get("valid",False)
    sym=f"{C.GREEN}✓" if ok else f"{C.RED}✗"
    print(f"\n  {C.BOLD}🔐 감사 무결성{C.RESET}: {sym} {integ.get('message','')}{C.RESET}")

    exit_code=AgentOrchestrator.determine_exit_code(findings, agent_report)
    col,msg=EXIT_LABELS.get(exit_code,(C.GREEN,"정상"))
    print(f"\n  {col}{C.BOLD}{msg} (종료코드 {exit_code}){C.RESET}\n")
    return exit_code






def cmd_sysmon(args):
    """SysmonGuard 시스템 분석 서브커맨드"""
    import logging, os
    logging.basicConfig(level=logging.WARNING)
    from forensic.collectors.sysmon_collector import SysmonCollector
    from agent_ext.agent18_sysmon_guard import generate_sysmon_html

    mode = getattr(args,'sm_mode','scan')
    col  = SysmonCollector(vt_api_key=os.environ.get('VT_API_KEY',''))

    if mode == 'scan':
        print("\n[SysmonGuard] 전체 시스템 분석 시작...")
        result = col.run_full_analysis(
            check_vt=bool(os.environ.get('VT_API_KEY')),
            scan_processes=True, scan_network=True,
            scan_autoruns=True, scan_permissions=True,
        )
        s = result.get('summary',{})
        print(f"  CRITICAL: {s.get('critical',0)}  HIGH: {s.get('high',0)}")
        print(f"  프로세스: {s.get('total_processes',0)}  "
              f"연결: {s.get('total_connections',0)}  "
              f"자동시작: {s.get('total_autoruns',0)}")
        out = './forensic_data/output/sysmon_report.html'
        os.makedirs('./forensic_data/output', exist_ok=True)
        generate_sysmon_html(result, out)
        print(f"  HTML 보고서: {out}")

    elif mode == 'processes':
        procs = col.snapshot_processes()
        sus   = [p for p in procs if p.get('severity') in ('CRITICAL','HIGH')]
        print(f"\n[Process Explorer] 프로세스: {len(procs)}개 / 의심: {len(sus)}개")
        for p in sus[:5]:
            findings = p.get('findings',[])
            msg = findings[0].get('msg','') if findings else ''
            print(f"  [{p.get('severity')}] {p.get('name','')} (PID:{p.get('pid','')}) — {msg}")

    elif mode == 'network':
        nets = col.snapshot_network()
        sus  = [n for n in nets if n.get('is_suspicious')]
        print(f"\n[TCPView] 연결: {len(nets)}개 / 의심: {len(sus)}개")
        for n in sus[:5]:
            print(f"  [HIGH] {n.get('proto','')} "
                  f"{n.get('local_addr','')}:{n.get('local_port','')} → "
                  f"{n.get('remote_addr','')}:{n.get('remote_port','')}")

    elif mode == 'autoruns':
        runs = col.scan_autoruns()
        sus  = [r for r in runs if r.get('severity') != 'CLEAN']
        print(f"\n[Autoruns] 항목: {len(runs)}개 / 의심: {len(sus)}개")
        for r in sus[:5]:
            print(f"  [{r.get('severity')}] [{r.get('location','')}] "
                  f"{r.get('name','')} — {r.get('command','')[:60]}")

    elif mode == 'permissions':
        perms = col.audit_permissions()
        sus   = [p for p in perms if p.get('is_suid') or p.get('severity')!='CLEAN']
        print(f"\n[AccessChk] 권한 감사: {len(perms)}개 / 이상: {len(sus)}개")
        for p in sus[:5]:
            print(f"  [{p.get('severity')}] {p.get('path','')} "
                  f"({p.get('perm_octal','')} / {p.get('owner','')})")

    elif mode == 'stats':
        s = col.stats()
        print("\n[SysmonGuard 통계]")
        for k,v in s.items():
            print(f"  {k}: {v}")

    return 0


def show_help(args=None):
    """전체 CLI 도움말"""
    C = type('C',(),{'BOLD':'[1m','CYAN':'[96m','GREEN':'[92m',
                     'YELLOW':'[93m','RESET':'[0m','DIM':'[2m'})()
    print(f"""
{C.BOLD}{C.CYAN}╔═══════════════════════════════════════════════════════╗
║     NextSAST v7.1 — Full-Spectrum Agentic DevSecOps    ║
║     국가기록원 기록관리교육센터                          ║
╚═══════════════════════════════════════════════════════╝{C.RESET}

{C.BOLD}사용법:{C.RESET}  python main.py <서브커맨드> [옵션]

{C.BOLD}{C.YELLOW}━━ 코드 스캔 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}scan{C.RESET}        --path ./src          SAST 코드 스캔
  {C.CYAN}serve{C.RESET}       --host 0.0.0.0 --port 8080   API 서버 시작

{C.BOLD}{C.YELLOW}━━ 포렌식 수집 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}forensic{C.RESET}    all|incremental|userdata|browser
  {C.CYAN}forensic{C.RESET}    critical|timeline|report

{C.BOLD}{C.YELLOW}━━ Sysinternals+ ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}sysmon{C.RESET}      scan        전체 시스템 분석
  {C.CYAN}sysmon{C.RESET}      processes   Process Explorer 방식
  {C.CYAN}sysmon{C.RESET}      network     TCPView 방식
  {C.CYAN}sysmon{C.RESET}      autoruns    Autoruns 방식
  {C.CYAN}sysmon{C.RESET}      permissions AccessChk 방식

{C.BOLD}{C.YELLOW}━━ 보안 도구 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}vt{C.RESET}          scan|processes|file|url|ip   VirusTotal 스캔
  {C.CYAN}sigma{C.RESET}       run|rules                     SIGMA 이벤트 상관관계

{C.BOLD}{C.YELLOW}━━ 국제기관·업데이터 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}intl{C.RESET}        --priority 2              국제기관 취약점 수집
  {C.CYAN}updater{C.RESET}     daemon|once|stats         연속 증분 업데이터

{C.BOLD}{C.YELLOW}━━ CVE·패치·프로젝트 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}cve{C.RESET}         sync|status|prioritize
  {C.CYAN}projects{C.RESET}    list|create|scan
  {C.CYAN}hunt{C.RESET}        all|list

{C.BOLD}{C.YELLOW}━━ 도움말 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}
  {C.CYAN}make quick-start{C.RESET}              빠른 시작 가이드
  {C.CYAN}make health-check{C.RESET}             시스템 점검
  http://localhost:8080/docs   API 문서 (서버 실행 후)

{C.DIM}VT API: export VT_API_KEY="your_key"
Docker: docker compose up -d{C.RESET}
""")
    return 0

def cmd_vt(args):
    """VirusTotal 스캔 서브커맨드"""
    import logging, os, json as _json
    logging.basicConfig(level=logging.WARNING)
    from forensic.collectors.virustotal_scanner import (
        VirusTotalScanner, generate_vt_html_report, MALICIOUS_THRESHOLDS
    )

    api_key = getattr(args,'api_key',None) or os.environ.get('VT_API_KEY','')
    mode    = getattr(args,'vt_mode','scan')

    vt = VirusTotalScanner(api_key=api_key,
                            db_path='./forensic_data/vt_cache.db')

    if not api_key:
        print("  ⚠️  VT_API_KEY 미설정")
        print("  설정: export VT_API_KEY='your_key'")
        print("  API 키 발급: https://www.virustotal.com/gui/my-apikey")
        print()

    if mode == 'scan' or mode == 'all':
        print("\n[VT] 전체 스캔 시작 (프로세스+포렌식+다운로드)")
        result = vt.run_full_scan(forensic_dir='./forensic_data')
        s = result.get('summary',{})
        print(f"  악성: {s.get('malicious',0)}  의심: {s.get('suspicious',0)}"
              f"  정상: {s.get('clean',0)}  총: {s.get('total_scanned',0)}")
        # HTML 보고서
        out = './forensic_data/output/vt_report.html'
        os.makedirs('./forensic_data/output', exist_ok=True)
        generate_vt_html_report(vt, result, out)
        print(f"  HTML 보고서: {out}")

    elif mode == 'processes':
        print("\n[VT] 프로세스 스캔 (Process Explorer 방식)")
        procs = vt.scan_running_processes(max_procs=50)
        malicious = [p for p in procs if p.get('severity','CLEAN') != 'CLEAN']
        print(f"  검사: {len(procs)}개 프로세스 / 악성: {len(malicious)}개")
        for p in malicious[:5]:
            print(f"  ❌ [{p.get('severity')}] {p.get('name')} "
                  f"({p.get('detected_by',0)}개 엔진)")

    elif mode == 'file':
        fpath = getattr(args,'target','')
        if not fpath:
            print("  --target 파일 경로 필요")
            return 1
        print(f"\n[VT] 파일 검사: {fpath}")
        r = vt.check_file_hash(file_path=fpath) or {}
        sev = r.get('severity','UNKNOWN')
        print(f"  심각도: {sev}  탐지: {r.get('detected_by',0)}/{r.get('total_engines',0)}")
        if r.get('malware_names'):
            print(f"  악성코드명: {r['malware_names'][:3]}")
        if r.get('vt_link'):
            print(f"  VT 링크: {r['vt_link']}")

    elif mode == 'url':
        url = getattr(args,'target','')
        print(f"\n[VT] URL 검사: {url}")
        r = vt.check_url(url) or {}
        print(f"  심각도: {r.get('severity','UNKNOWN')}  "
              f"탐지: {r.get('detected_by',0)}/{r.get('total_engines',0)}")

    elif mode == 'ip':
        ip = getattr(args,'target','')
        print(f"\n[VT] IP 검사: {ip}")
        r = vt.check_ip(ip) or {}
        print(f"  심각도: {r.get('severity','UNKNOWN')}  "
              f"국가: {r.get('country','')}  AS: {r.get('as_owner','')}")

    elif mode == 'stats':
        s = vt.stats()
        print("\n[VT 통계]")
        for k, v in s.items():
            print(f"  {k}: {v}")

    return 0

def cmd_intl_collect(args):
    """국제기관 취약점 수집 서브커맨드"""
    import logging
    logging.basicConfig(level=logging.WARNING)
    from global_intel.collectors.intl_agency_collector import (
        IntlAgencyCollector, AGENCY_CATALOG, KR_RELEVANCE
    )
    priority = getattr(args,'priority',2)
    incremental = not getattr(args,'full',False)

    print(f"\n[국제기관 수집] 기관: {len(AGENCY_CATALOG)}개 / 우선순위: P{priority} 이하")
    coll = IntlAgencyCollector()
    r = coll.collect_all(priority_max=priority, incremental=incremental)

    s = coll.stats()
    print(f"  신규: {r['total_new']}건")
    print(f"  총 누적: {s['total_items']}건 / KEV: {s['kev_items']}건")
    print(f"  국가별: {dict(list(s['by_country'].items())[:5])}")
    return 0

def cmd_updater(args):
    """연속 증분 업데이터"""
    import logging
    logging.basicConfig(level=logging.INFO)
    from global_intel.collectors.continuous_updater import ContinuousUpdater

    mode = getattr(args,'mode','start')
    if mode == 'once':
        print("\n[연속 업데이터] 1회 즉시 실행...")
        u = ContinuousUpdater()
        r = u.run_once(priority_max=2)
        for p, res in r.items():
            print(f"  {p}: 신규={res.get('new_items',0)} CRITICAL={res.get('critical',0)}")
    elif mode == 'daemon':
        print("\n[연속 업데이터] 데몬 모드 시작 (Ctrl+C로 중지)")
        u = ContinuousUpdater()
        u.start(daemon=False)
        try:
            while True:
                time.sleep(60)
                s = u.stats()
                print(f"  [{datetime.utcnow().strftime('%H:%M:%S')}] "
                      f"실행={s['total_runs']} 신규={s['total_new']} CRITICAL={s['total_critical']}")
        except KeyboardInterrupt:
            u.stop()
    elif mode == 'stats':
        u = ContinuousUpdater()
        s = u.stats()
        print("\n[연속 업데이터 통계]")
        for k, v in s.items():
            if k != 'recent_runs':
                print(f"  {k}: {v}")
    return 0

def cmd_forensic(args):
    """포렌식 수집 서브커맨드"""
    import logging
    logging.basicConfig(level=logging.WARNING)
    from forensic import ForensicEngine
    from forensic.collectors.incremental_scheduler import ForensicScheduler

    base_dir = getattr(args, 'forensic_dir', './forensic_data')
    mode = getattr(args, 'mode', 'incremental')
    collectors = getattr(args, 'collectors', None)
    if collectors:
        collectors = collectors.split(',')

    if mode == 'daemon':
        # 데몬 모드: 백그라운드 자동 수집
        intervals = {1:60, 2:300, 3:900, 4:3600}
        print(f"\n[포렌식] 데몬 모드 시작 ({base_dir})")
        print(f"  P1 보안솔루션: {intervals[1]}초 주기")
        print(f"  P2 웹서버·DB:  {intervals[2]}초 주기")
        print(f"  Ctrl+C로 중지\n")
        scheduler = ForensicScheduler(base_dir=base_dir, intervals=intervals)
        scheduler.start(daemon=False)
        try:
            while True:
                time.sleep(60)
                stats = scheduler.stats()
                print(f"  [{datetime.utcnow().strftime('%H:%M:%S')}] "
                      f"총실행={stats['total_runs']} 발견={stats['total_findings']}")
        except KeyboardInterrupt:
            scheduler.stop()
            print("\n[포렌식] 중지")
        return 0

    elif mode == 'full':
        print(f"\n[포렌식] 전체 수집 시작 ({base_dir})")
        eng = ForensicEngine(base_dir=base_dir)
        result = eng.collect_all(incremental=False, collectors=collectors)
        _print_forensic_summary(result)
    else:
        # 기본: 증분 수집
        print(f"\n[포렌식] 증분 수집 시작 ({base_dir})")
        eng = ForensicEngine(base_dir=base_dir)
        result = eng.collect_all(incremental=True, collectors=collectors)
        _print_forensic_summary(result)

    return 0

def _print_forensic_summary(result: dict):
    s = result.get('summary', {})
    print(f"\n{'='*55}")
    print(f"  포렌식 수집 완료")
    print(f"  총 발견:   {s.get('total_findings',0)}건")
    print(f"  CRITICAL:  {s.get('critical',0)}건")
    print(f"  HIGH:      {s.get('high',0)}건")
    print(f"  OS 항목:   {s.get('os_items',0)}건")
    print(f"  브라우저:  {s.get('browser_history',0)}건 방문 / {s.get('browser_suspicious',0)}건 의심")
    print(f"  민감쿠키:  {s.get('sensitive_cookies',0)}건")
    print(f"  솔루션탐지: {s.get('solution_findings',0)}건")
    print(f"{'='*55}\n")

def cmd_cve_sync(args):
    """cve-sync 서브커맨드: CVE DB 전체/증분 동기화"""
    import logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s %(message)s"
    )
    try:
        from cve_pipeline.pipeline import CVEPipelineWithKISA
        CVEPipeline = CVEPipelineWithKISA
    except ImportError:
        try:
            from cve_pipeline import CVEPipeline
        except ImportError:
            print(f"{C.RED}오류: cve_pipeline 패키지를 찾을 수 없습니다.{C.RESET}")
            return 1

    use_kisa = getattr(args, "sync_kisa", False)
    print(f"\n{C.CYAN}{C.BOLD}  🗄️  NextSAST v7.1 CVE 파이프라인{C.RESET}")
    print(f"  {'─'*55}")
    kisa_label = f" · {C.GREEN}KISA 보호나라{C.RESET}" if use_kisa else ""
    kisa_mode  = " + KISA RSS" if use_kisa else ""
    full_mode  = "전체(Full)" if getattr(args, "full", False) else "증분(Incremental)"
    print(f"  소스: NVD API v2 · CISA KEV · EPSS · GHSA · OSV{kisa_label}")
    print(f"  모드: {full_mode}{kisa_mode}")

    pipeline = CVEPipeline(
        nvd_api_key  = getattr(args, "nvd_key", None),
        github_token = getattr(args, "github_token", None),
        asset_weight = getattr(args, "asset_weight", 3.0),
    )

    # KISA 단독 동기화
    if use_kisa and not getattr(args, "full", False):
        report = pipeline.run_kisa_sync(fetch_detail=True)
        _print_kisa_sync_result(report)
        return 0

    # KISA 포함 전체 동기화
    if use_kisa and getattr(args, "full", False):
        report = pipeline.run_full_sync_with_kisa()
        _print_kisa_sync_result(report.get("kisa_pipeline", {}))
    else:
        try:
            report = pipeline.run(force_full=getattr(args, "full", False))
        except AttributeError:
            report = (pipeline.run_full_sync() if getattr(args,"full",False)
                      else pipeline.run_incremental())

    print(f"\n{C.BOLD}  📊 동기화 결과{C.RESET}")
    for src, info in report.get("sources", {}).items():
        if "error" in info:
            print(f"  {C.RED}✗{C.RESET} {src:<8}: 오류 — {info['error']}")
        else:
            print(f"  {C.GREEN}✓{C.RESET} {src:<8}: {info}")

    stats = report.get("db_stats", {})
    print(f"\n{C.BOLD}  🗃️  DB 현황{C.RESET}")
    print(f"  총 CVE: {stats.get('total_cve',0):,}건")
    print(f"  KEV   : {stats.get('kev_count',0):,}건 (실제 악용 확인)")
    print(f"  GHSA  : {stats.get('total_ghsa',0):,}건")
    risk = report.get("risk_summary", {}).get("by_tier", {})
    print(f"\n{C.BOLD}  🎯 리스크 분류{C.RESET}")
    print(f"  🔴 IMMINENT : {risk.get('IMMINENT',0):,}건 (48h 내 조치)")
    print(f"  🟠 HIGH     : {risk.get('HIGH',0):,}건 (30d 내 조치)")
    print(f"  🟡 MONITOR  : {risk.get('MONITOR',0):,}건 (분기 추적)")
    print(f"  🟢 DEFER    : {risk.get('DEFER',0):,}건 (연간 정기)")
    print(f"\n  소요: {report.get('elapsed_sec',0):.1f}초\n")
    return 0


def _print_kisa_sync_result(report: dict):
    """KISA 동기화 결과 출력"""
    print(f"\n{C.BOLD}  📡 KISA 보호나라 동기화 결과{C.RESET}")
    print(f"  {'─'*55}")
    channels = report.get("channels", {})
    for ch_key, info in channels.items():
        if "error" in info:
            print(f"  {C.RED}✗{C.RESET} {info.get('name','?'):12s}: 오류 — {info['error']}")
        else:
            new_mark = f"{C.GREEN}+{info['new']}{C.RESET}" if info.get("new") else ""
            print(f"  {C.GREEN}✓{C.RESET} {info.get('name','?'):12s}: {info.get('fetched',0)}건 {new_mark}")

    stats = report.get("kisa_stats", {})
    alert = stats.get("current_alert", "정상")
    alert_num = stats.get("alert_level_num", 0)
    alert_col = (C.RED+C.BOLD if alert_num >= 3 else
                 C.YELLOW if alert_num >= 2 else
                 C.CYAN if alert_num >= 1 else C.GREEN)

    print(f"\n  {C.BOLD}🚨 사이버위기 경보단계:{C.RESET} {alert_col}{alert}{C.RESET}")
    print(f"  총 공지     : {stats.get('total_notices',0)}건")
    print(f"  긴급 공지   : {C.RED}{stats.get('emergency_count',0)}건{C.RESET}")
    print(f"  최근 7일    : {stats.get('recent_7days',0)}건")
    print(f"  CVE 교차매핑: {report.get('cve_mapped',0):,}건")
    if report.get("alert_boosted", 0) > 0:
        print(f"  경보 부스트 : {report.get('alert_boosted',0):,}건 리스크 점수 재산정")
    print(f"\n  소요: {report.get('elapsed_sec',0):.1f}초\n")


# --sync-kisa 옵션 argparse 추가 (build_parser 패치용 standalone)
def _patch_parser_kisa(p):
    """build_parser()에 KISA 옵션 사후 등록"""
    for action in p._actions:
        if hasattr(action, "option_strings") and "--sync-kisa" in action.option_strings:
            return  # 이미 등록됨
    p.add_argument("--sync-kisa", action="store_true",
                   help="KISA 보호나라 RSS 5채널 동기화 (보안공지/취약점/경보단계 등)")
    p.add_argument("--kisa-only", action="store_true",
                   help="KISA 동기화만 실행 (NVD 스킵)")


# ══════════════════════════════════════════════════════════════════════════════
# SCA 스캔 커맨드
# ══════════════════════════════════════════════════════════════════════════════

def cmd_sca(args) -> int:
    """
    SCA (Software Composition Analysis) 서브커맨드
    Grype / Trivy / Syft / Pure Python fallback 자동 선택
    """
    import time as _time

    # 색상 설정
    no_color = getattr(args, "no_color", False)
    if no_color:
        for attr in vars(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    target = getattr(args, "path", ".")
    output_dir = Path(getattr(args, "output_dir", "./nextsast-results"))
    output_dir.mkdir(parents=True, exist_ok=True)
    prefer  = getattr(args, "tool", "auto")
    image   = getattr(args, "image", None)

    print(f"\n{C.CYAN}{C.BOLD}  🔍  NextSAST v7.1 SCA 스캐너{C.RESET}")
    print(f"  {'─'*50}")

    # CVE DB 연결 시도
    db = None
    try:
        from cve_pipeline.cve_db import CVEDatabase
        db_path = output_dir.parent / "data" / "nextsast_cve.db"
        if db_path.exists():
            db = CVEDatabase(str(db_path))
            print(f"  {C.GREEN}✓{C.RESET} CVE DB 연결: {db_path}")
        else:
            print(f"  {C.YELLOW}⚠{C.RESET}  CVE DB 없음 — 패키지명 기반 탐색만 수행")
    except ImportError:
        print(f"  {C.YELLOW}⚠{C.RESET}  CVE 모듈 미설치")

    from sca.sca_scanner import SCAScanner

    scanner = SCAScanner(db=db, prefer_tool=prefer)

    print(f"  대상: {C.BOLD}{image or target}{C.RESET}")
    print(f"  툴:   {', '.join(scanner._available_tools)}")
    print()

    t0 = _time.time()
    if image:
        result = scanner.scan_image(image)
    else:
        result = scanner.scan(target)
    elapsed = _time.time() - t0

    # ── 결과 출력 ──────────────────────────────────────────────────────────
    n_crit = result.count_by_severity("CRITICAL")
    n_high = result.count_by_severity("HIGH")
    n_med  = result.count_by_severity("MEDIUM")
    n_low  = result.count_by_severity("LOW")
    n_kev  = len(result.kev_findings())

    print(f"  {C.BOLD}컴포넌트{C.RESET} : {len(result.components):,}개")
    print(f"  {C.BOLD}취약점{C.RESET}   : {len(result.findings):,}개")
    print(f"    {C.RED}CRITICAL{C.RESET} : {n_crit}")
    print(f"    {C.ORANGE if hasattr(C,'ORANGE') else C.YELLOW}HIGH{C.RESET}     : {n_high}")
    print(f"    MEDIUM   : {n_med}")
    print(f"    LOW      : {n_low}")
    if n_kev:
        print(f"  {C.RED}🔴 KEV(실악용){C.RESET}: {n_kev}건 — 즉시 조치 필요!")
    print(f"  툴       : {', '.join(result.tools_used)}")
    print(f"  소요     : {elapsed:.1f}초")

    # 상위 10개 출력
    top = result.top_risks(10)
    if top:
        print(f"\n  {C.BOLD}📋 상위 취약점{C.RESET}")
        print(f"  {'─'*50}")
        for i, f in enumerate(top, 1):
            kev_mark = f" {C.RED}🔴KEV{C.RESET}" if f.is_kev else ""
            sev_col  = C.RED if f.severity == "CRITICAL" else C.YELLOW
            print(
                f"  {i:2}. {sev_col}{f.cve_id}{C.RESET}"
                f"  {f.component.name}@{f.component.version}"
                f"  CVSS={f.cvss:.1f}"
                f"  Risk={f.risk_score:.2f}"
                f"{kev_mark}"
            )
            if f.fixed_version:
                print(f"      → 수정 버전: {C.GREEN}{f.fixed_version}{C.RESET}")

    # ── 리포트 저장 ────────────────────────────────────────────────────────
    ts = __import__("datetime").datetime.now().strftime("%Y%m%dT%H%M%SZ")
    json_path = output_dir / f"sca_result_{ts}.json"
    json_path.write_text(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"\n  {C.GREEN}✓{C.RESET} JSON 저장: {json_path}")

    if db:
        db.close()

    # ── 종료코드 ───────────────────────────────────────────────────────────
    exit_code = result.exit_code()
    if exit_code:
        print(f"\n  {C.RED}⛔  종료코드 {exit_code} — 공급망 취약점 발견{C.RESET}\n")
    else:
        print(f"\n  {C.GREEN}✅  종료코드 0 — SCA 통과{C.RESET}\n")
    return exit_code


def cmd_ci(args) -> int:
    """
    CI/CD 파이프라인 YAML 자동 생성 서브커맨드
    지원: github / gitlab / jenkins / azure / bitbucket / all
    """
    from ci.ci_integrator import CIIntegrator, PipelineConfig

    platform   = getattr(args, "platform", "all")
    out_dir    = getattr(args, "output_dir", ".")
    project    = getattr(args, "project", "my-project")
    scan_path  = getattr(args, "scan_path", ".")
    severity   = getattr(args, "severity", "HIGH")
    no_sca     = getattr(args, "no_sca", False)
    kisa_sync  = getattr(args, "kisa_sync", False)
    slack      = getattr(args, "slack", False)
    sarif      = getattr(args, "sarif", True)
    docker_img = getattr(args, "docker_image", "")

    cfg = PipelineConfig(
        project_name     = project,
        scan_path        = scan_path,
        severity_gate    = severity,
        enable_sca       = not no_sca,
        enable_kisa_sync = kisa_sync,
        notify_slack     = slack,
        upload_sarif     = sarif,
        output_dir       = "./nextsast-results",
        docker_image     = docker_img,
    )

    ci = CIIntegrator()
    print(f"\n{C.CYAN}{C.BOLD}  🔧  NextSAST v7.1 CI/CD 파이프라인 생성기{C.RESET}")
    print(f"  {'─'*50}")
    print(f"  플랫폼  : {C.BOLD}{platform}{C.RESET}")
    print(f"  프로젝트: {project}")
    print(f"  스캔 경로: {scan_path}")
    print(f"  게이트  : {severity}+ 차단")
    print(f"  SCA     : {'✓' if cfg.enable_sca else '✗'}")
    print(f"  KISA    : {'✓' if cfg.enable_kisa_sync else '✗'}")
    print(f"  Slack   : {'✓' if cfg.notify_slack else '✗'}")
    print()

    platforms = ci.list_platforms() if platform == "all" else [platform]

    for p in platforms:
        try:
            path = ci.generate_to_dir(p, cfg, output_dir=out_dir)
            size = Path(path).stat().st_size
            print(f"  {C.GREEN}✓{C.RESET} {p:12} → {path}  [{size//1024}KB]")
        except ValueError as e:
            print(f"  {C.RED}✗{C.RESET} {p}: {e}")
            return 1

    print(f"\n  {C.GREEN}✅ {len(platforms)}개 파이프라인 파일 생성 완료{C.RESET}\n")
    return 0


def cmd_api(args) -> int:
    """REST API 서버 실행 서브커맨드"""
    from api.api_server import run_server
    return run_server(
        host       = getattr(args, "host",       "0.0.0.0"),
        port       = getattr(args, "port",       8000),
        db_path    = getattr(args, "db",         ""),
        output_dir = getattr(args, "output_dir", "./nextsast-api-results"),
        debug      = getattr(args, "debug",      False),
        workers    = getattr(args, "workers",    1),
    )


def cmd_iac(args) -> int:
    """IaC 보안 스캐너 실행"""
    try:
        from iac_rules.iac_scanner import IaCScanner
    except ImportError as e:
        print(f"[ERROR] iac_rules 모듈 로드 실패: {e}")
        return 1

    import json as _json, os as _os
    from pathlib import Path as _Path

    SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    MIN_SEV   = SEV_ORDER.get(args.severity, 3)

    COLORS = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[94m", "LOW":  "\033[37m",
        "RESET":    "\033[0m",
    } if not args.no_color else {k: "" for k in ["CRITICAL","HIGH","MEDIUM","LOW","RESET"]}

    print(f"\n{'='*60}")
    print("  NextSAST v7.1 — IaC 보안 스캐너")
    print(f"  경로: {args.path}  |  최소 심각도: {args.severity}")
    print(f"{'='*60}\n")

    scanner  = IaCScanner()
    all_find = scanner.scan_path(args.path)
    findings = [f for f in all_find if SEV_ORDER.get(f.severity, 9) <= MIN_SEV]

    if not findings:
        print("✅ IaC 보안 이슈가 발견되지 않았습니다.")
    else:
        for f in findings:
            col = COLORS.get(f.severity, "")
            rst = COLORS["RESET"]
            print(f"{col}[{f.severity}]{rst} {f.rule_id}  {f.name}")
            print(f"  파일: {f.filepath}:{f.line_no}")
            print(f"  내용: {f.line_content}")
            print(f"  설명: {f.description}")
            print(f"  수정: {f.fix_guide}")
            if f.cwe:
                print(f"  CWE:  {f.cwe}")
            print()

    summary = scanner.summary(findings)
    print(f"\n{'─'*40}")
    print(f"총 이슈: {summary['total']}건")
    for sev, cnt in summary["by_severity"].items():
        col = COLORS.get(sev, "")
        rst = COLORS["RESET"]
        print(f"  {col}{sev:10}{rst}: {cnt}건")
    print("\nIaC 유형별:")
    for t, cnt in summary["by_iac_type"].items():
        print(f"  {t:15}: {cnt}건")

    if args.json:
        _os.makedirs(args.output_dir, exist_ok=True)
        out = _Path(args.output_dir) / "iac_report.json"
        out.write_text(_json.dumps(
            {"findings": [f.to_dict() for f in findings], "summary": summary},
            ensure_ascii=False, indent=2
        ))
        print(f"\nJSON 저장: {out}")

    return 2 if summary.get("critical", 0) > 0 else (1 if summary["total"] > 0 else 0)


# ══════════════════════════════════════════════════════════════════════════════
# 신뢰성 분석 커맨드
# ══════════════════════════════════════════════════════════════════════════════

def cmd_reliability(args) -> int:
    """신뢰성·DORA 분석 실행"""
    try:
        from reliability.reliability_engine import ReliabilityEngine
    except ImportError as e:
        print(f"[ERROR] reliability 모듈 로드 실패: {e}")
        return 1

    import json as _json, os as _os
    from pathlib import Path as _Path

    COLORS = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[94m", "LOW":  "\033[37m",
        "RESET":    "\033[0m",
    } if not args.no_color else {k: "" for k in ["CRITICAL","HIGH","MEDIUM","LOW","RESET"]}

    print(f"\n{'='*60}")
    print("  NextSAST v7.1 — 신뢰성·DORA 분석 엔진")
    print(f"  경로: {args.path}")
    print(f"{'='*60}\n")

    engine   = ReliabilityEngine()
    findings = engine.scan_path(args.path)
    report   = engine.dora_report(findings)

    if not findings:
        print("✅ 신뢰성 이슈가 발견되지 않았습니다.")
    else:
        for f in findings:
            col = COLORS.get(f.severity, "")
            rst = COLORS["RESET"]
            print(f"{col}[{f.severity}]{rst} {f.rule_id}  {f.name}")
            print(f"  파일:    {f.filepath}:{f.line_no}")
            print(f"  카테고리: {f.category}")
            print(f"  DORA 영향: {f.dora_impact}")
            print(f"  수정 방법: {f.fix_guide}")
            print()

    grade_color = (
        "\033[92m" if report["reliability_grade"] in ("A","B") else
        "\033[93m" if report["reliability_grade"] == "C" else
        "\033[91m"
    ) if not args.no_color else ""
    rst = COLORS["RESET"]

    print(f"\n{'─'*40}")
    print(f"신뢰성 점수: {grade_color}{report['reliability_score']}/100"
          f"  (등급 {report['reliability_grade']}){rst}")
    print("\nDORA 메트릭 영향:")
    for k, v in report["dora_metrics"].items():
        if v["finding_count"] > 0:
            print(f"  {v['label']:22}: {v['level']:7} ({v['finding_count']}건)")
    print("\n안티패턴 요약:")
    for k, cnt in report["antipatterns"].items():
        if cnt > 0:
            print(f"  {k:30}: {cnt}건")
    if report["top_recommendations"]:
        print("\n우선 권고사항:")
        for rec in report["top_recommendations"]:
            print(f"  • {rec}")

    if args.json:
        _os.makedirs(args.output_dir, exist_ok=True)
        out = _Path(args.output_dir) / "reliability_report.json"
        out.write_text(_json.dumps(
            {"findings": [f.to_dict() for f in findings], "dora_report": report},
            ensure_ascii=False, indent=2
        ))
        print(f"\nJSON 저장: {out}")

    return 1 if report["reliability_grade"] in ("D","F") else 0


# ══════════════════════════════════════════════════════════════════════════════
# AIBOM 생성 커맨드
# ══════════════════════════════════════════════════════════════════════════════

def cmd_aibom(args) -> int:
    """AI BOM 생성 실행"""
    try:
        from aibom.aibom_generator import AIBOMGenerator
    except ImportError as e:
        print(f"[ERROR] aibom 모듈 로드 실패: {e}")
        return 1

    import json as _json, os as _os
    from pathlib import Path as _Path

    COLORS = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[94m", "LOW":  "\033[37m",
        "RESET":    "\033[0m",
    } if not args.no_color else {k: "" for k in ["CRITICAL","HIGH","MEDIUM","LOW","RESET"]}

    approved = [a.strip() for a in args.approved.split(",") if a.strip()]
    gen      = AIBOMGenerator(approved_list=approved or None)

    print(f"\n{'='*60}")
    print("  NextSAST v7.1 — AIBOM 생성기 (CycloneDX ML-BOM 1.6)")
    print(f"  경로: {args.path}")
    if approved:
        print(f"  승인 목록: {', '.join(approved)}")
    print(f"{'='*60}\n")

    report = gen.analyze(args.path, project=args.project or _Path(args.path).name)
    rs     = report.risk_summary
    comp   = report.compliance

    # 컴포넌트 목록
    if report.components:
        print("AI/ML 컴포넌트 목록:")
        col_risk = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[92m"}
        for c in sorted(report.components, key=lambda x: x.risk_level):
            col = col_risk.get(c.risk_level, "") if not args.no_color else ""
            rst = COLORS["RESET"]
            ap  = "✓" if c.approved else "✗" if c.approved is False else "?"
            egr = "📡" if c.data_egress else "  "
            print(f"  [{ap}] {egr} {col}[{c.risk_level:6}]{rst} "
                  f"{c.name:30} {c.provider}")
    else:
        print("  AI/ML 컴포넌트 없음")

    # Shadow AI
    if report.shadow_findings:
        print(f"\nShadow AI 탐지 ({len(report.shadow_findings)}건):")
        for s in report.shadow_findings:
            col = COLORS["HIGH"] if not args.no_color else ""
            rst = COLORS["RESET"]
            print(f"  {col}[!]{rst} {s.pattern_name} — {s.filepath}:{s.line_no}")

    # 위험 요약
    risk_col = {
        "CRITICAL": "\033[91m", "HIGH": "\033[93m",
        "MEDIUM":   "\033[94m", "LOW":  "\033[92m",
    }.get(rs["overall_risk"], "") if not args.no_color else ""
    rst = COLORS["RESET"]

    print(f"\n{'─'*40}")
    print(f"전체 위험도:      {risk_col}{rs['overall_risk']}{rst}")
    print(f"컴포넌트 수:      {rs['total_components']}개")
    print(f"외부 전송 라이브러리: {rs['data_egress_count']}개")
    print(f"미승인 라이브러리: {rs['unapproved_count']}개")
    print(f"Shadow AI 탐지:  {rs['shadow_ai_count']}건")
    print(f"컴플라이언스:    {'✅ 준수' if comp['compliant'] else '❌ 미준수'}")
    if comp["issues"]:
        for issue in comp["issues"]:
            sev_col = COLORS.get(issue["severity"], "") if not args.no_color else ""
            print(f"  {sev_col}[{issue['severity']}]{rst} {issue['guideline']}")
            print(f"    {issue['issue']}")

    # BOM 저장
    _os.makedirs(args.output_dir, exist_ok=True)
    bom_path = _Path(args.output_dir) / "aibom.cyclonedx.json"
    bom      = gen.to_cyclonedx(report)
    bom_path.write_text(_json.dumps(bom, ensure_ascii=False, indent=2))

    summary_path = _Path(args.output_dir) / "aibom_summary.json"
    summary_path.write_text(_json.dumps(gen.to_dict(report), ensure_ascii=False, indent=2))

    print(f"\n📄 AIBOM 저장: {bom_path}")
    print(f"📄 요약 저장:  {summary_path}")

    risk_exit = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 0}
    return risk_exit.get(rs["overall_risk"], 0)

if __name__=="__main__":
    # SCA 독립 실행: python main.py sca --path .
    if len(sys.argv) > 1 and sys.argv[1] == "sca":
        import argparse as _ap
        sca_parser = _ap.ArgumentParser(prog="nextsast sca",
                                        description="NextSAST v7.1 SCA 스캐너")
        sca_parser.add_argument("--path",    default=".",     help="스캔 경로")
        sca_parser.add_argument("--image",   default=None,    help="컨테이너 이미지")
        sca_parser.add_argument("--tool",    default="auto",
            choices=["auto","grype","trivy","syft+cvedb","python"])
        sca_parser.add_argument("--output-dir", default="./nextsast-results")
        sca_parser.add_argument("--no-color", action="store_true")
        sca_args = sca_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_sca(sca_args))

    # REST API 서버: python main.py api --port 8000
    elif len(sys.argv) > 1 and sys.argv[1] == "api":
        import argparse as _ap
        api_parser = _ap.ArgumentParser(prog="nextsast api",
                                        description="REST API 서버 실행")
        api_parser.add_argument("--host",       default="0.0.0.0")
        api_parser.add_argument("--port",       type=int, default=8000)
        api_parser.add_argument("--db",         default="")
        api_parser.add_argument("--output-dir", default="./nextsast-api-results",
                                dest="output_dir")
        api_parser.add_argument("--debug",      action="store_true")
        api_parser.add_argument("--workers",    type=int, default=1)
        api_args = api_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_api(api_args))

    # CI/CD 파이프라인 생성: python main.py ci --platform github
    elif len(sys.argv) > 1 and sys.argv[1] == "ci":
        import argparse as _ap
        ci_parser = _ap.ArgumentParser(prog="nextsast ci",
                                       description="CI/CD 파이프라인 YAML 생성")
        ci_parser.add_argument("--platform", default="all",
            choices=["all","github","gitlab","jenkins","azure","bitbucket"])
        ci_parser.add_argument("--output-dir",   default=".",      dest="output_dir")
        ci_parser.add_argument("--project",      default="my-project")
        ci_parser.add_argument("--scan-path",    default=".",      dest="scan_path")
        ci_parser.add_argument("--severity",     default="HIGH")
        ci_parser.add_argument("--no-sca",       action="store_true", dest="no_sca")
        ci_parser.add_argument("--kisa-sync",    action="store_true", dest="kisa_sync")
        ci_parser.add_argument("--slack",        action="store_true")
        ci_parser.add_argument("--docker-image", default="",       dest="docker_image")
        ci_args = ci_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_ci(ci_args))

    # CVE 동기화: python main.py cve-sync ...
    elif len(sys.argv) > 1 and sys.argv[1] == "cve-sync":
        import argparse as _ap
        cve_parser = _ap.ArgumentParser(prog="nextsast cve-sync")
        cve_parser.add_argument("--full",      action="store_true")
        cve_parser.add_argument("--sync-kisa", action="store_true")
        cve_parser.add_argument("--kisa-only", action="store_true")
        cve_parser.add_argument("--nvd-key",   default=None)
        cve_parser.add_argument("--db",        default=None)
        cve_args = cve_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_cve_sync(cve_args) or 0)


    # IaC 보안 스캔: python main.py iac --path ./infra
    elif len(sys.argv) > 1 and sys.argv[1] == "iac":
        import argparse as _ap
        iac_parser = _ap.ArgumentParser(
            prog="nextsast iac",
            description="IaC 보안 스캐너 (Dockerfile/K8s/Terraform/CloudFormation/Ansible)")
        iac_parser.add_argument("--path",       default=".",     help="스캔 경로")
        iac_parser.add_argument("--severity",   default="LOW",
            choices=["CRITICAL","HIGH","MEDIUM","LOW"])
        iac_parser.add_argument("--output-dir", default="./nextsast-iac", dest="output_dir")
        iac_parser.add_argument("--json",       action="store_true", help="JSON 출력")
        iac_parser.add_argument("--no-color",   action="store_true", dest="no_color")
        iac_args = iac_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_iac(iac_args))

    # 신뢰성 분석: python main.py reliability --path ./src
    elif len(sys.argv) > 1 and sys.argv[1] == "reliability":
        import argparse as _ap
        rel_parser = _ap.ArgumentParser(
            prog="nextsast reliability",
            description="신뢰성·DORA 분석 엔진")
        rel_parser.add_argument("--path",       default=".",   help="스캔 경로")
        rel_parser.add_argument("--output-dir", default="./nextsast-rel", dest="output_dir")
        rel_parser.add_argument("--json",       action="store_true")
        rel_parser.add_argument("--no-color",   action="store_true", dest="no_color")
        rel_args = rel_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_reliability(rel_args))

    # AI BOM 생성: python main.py aibom --path ./src
    elif len(sys.argv) > 1 and sys.argv[1] == "aibom":
        import argparse as _ap
        aibom_parser = _ap.ArgumentParser(
            prog="nextsast aibom",
            description="AI BOM (CycloneDX ML-BOM 1.6) 생성기")
        aibom_parser.add_argument("--path",       default=".",   help="프로젝트 경로")
        aibom_parser.add_argument("--project",    default="",    help="프로젝트 이름")
        aibom_parser.add_argument("--approved",   default="",
            help="승인된 AI 라이브러리 (쉼표 구분)")
        aibom_parser.add_argument("--output-dir", default="./nextsast-aibom", dest="output_dir")
        aibom_parser.add_argument("--no-color",   action="store_true", dest="no_color")
        aibom_args = aibom_parser.parse_args(sys.argv[2:])
        sys.exit(cmd_aibom(aibom_args))

    else:
        sys.exit(main())


# ─── CVE 동기화 CLI (cve-sync 명령) ──────────────────────────────





# ══════════════════════════════════════════════════════════════════════════════
# REST API 서버 커맨드
# ══════════════════════════════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════════════════════════════
# IaC 보안 스캔 커맨드
# ══════════════════════════════════════════════════════════════════════════════

