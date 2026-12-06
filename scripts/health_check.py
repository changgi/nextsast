#!/usr/bin/env python3
"""
scripts/health_check.py
NextSAST v7.1.0 — 헬스체크 (35개 항목)
"""
import sys, os, time, pathlib
import warnings
warnings.filterwarnings("ignore", category=UserWarning)          # urllib3 등 버전 경고 무시
warnings.filterwarnings("ignore", message=".*urllib3.*")
warnings.filterwarnings("ignore", message=".*chardet.*")
warnings.filterwarnings("ignore", message=".*charset_normalizer.*")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

C_OK   = "\033[92m✅\033[0m"
C_WARN = "\033[93m⚠️\033[0m"
C_FAIL = "\033[91m❌\033[0m"
C_DIM  = "\033[2m"
C_RST  = "\033[0m"
C_B    = "\033[1m"
C_C    = "\033[96m"

results = []

def check(name, fn, critical=True, warn_only=False):
    t0 = time.perf_counter()
    try:
        val = fn()
        ms  = round((time.perf_counter()-t0)*1000, 1)
        results.append(("ok", name, str(val)[:30], ms))
        print(f"  {C_OK} {name:<42} {C_DIM}{ms}ms{C_RST}")
        return True
    except Exception as e:
        ms = round((time.perf_counter()-t0)*1000, 1)
        icon = C_WARN if warn_only else C_FAIL
        label = "경고 (선택)" if warn_only else "실패"
        results.append(("warn" if warn_only else "fail", name, str(e)[:40], ms))
        print(f"  {icon} {name:<42} {C_DIM}{label}: {str(e)[:40]}{C_RST}")
        return False

print(f"\n{C_B}{C_C}{'═'*54}{C_RST}")
print(f"{C_B}{C_C}  NextSAST v7.1.0 — 헬스체크{C_RST}")
print(f"{C_B}{C_C}{'═'*54}{C_RST}\n")

# ── 1. Python 환경 ────────────────────────────────────────────────────────────
print(f"{C_B}[Python 환경]{C_RST}")
check("Python 버전 (3.9+)",
      lambda: f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
check("FastAPI 임포트",
      lambda: __import__('fastapi').__version__)
check("uvicorn 임포트",
      lambda: __import__('uvicorn').__version__)
check("pydantic 임포트",
      lambda: __import__('pydantic').__version__)
check("pathlib 사용 가능",
      lambda: str(pathlib.Path('.').resolve())[:20])

# ── 2. 핵심 모듈 ──────────────────────────────────────────────────────────────
print(f"\n{C_B}[핵심 모듈]{C_RST}")
check("Ultra Rules 로드",
      lambda: f"{len(__import__('rules.world_class', fromlist=['ALL_ULTRA_RULES']).ALL_ULTRA_RULES)}개")
check("Multilang Rules",
      lambda: f"{len(__import__('rules.world_class.ultra_rules_multilang', fromlist=['MULTILANG_RULES_DICTS']).MULTILANG_RULES_DICTS)}개")
check("SIGMA Engine",
      lambda: f"{len(__import__('forensic.analyzers.sigma_engine', fromlist=['BUILTIN_SIGMA_RULES']).BUILTIN_SIGMA_RULES)}개")
check("OmniCVE Fusion",
      lambda: __import__('cve_pipeline.omnicve_fusion', fromlist=['OmniCVEFusion']).OmniCVEFusion and "OK")
check("Historical DB",
      lambda: __import__('cve_pipeline.historical_db', fromlist=['HistoricalDatabase']).HistoricalDatabase and "OK")
check("AI Agents",
      lambda: f"{len(__import__('agents.orchestrator', fromlist=['AGENT_CATALOG']).AGENT_CATALOG)}개")
check("API Server",
      lambda: __import__('api.api_server', fromlist=['create_app']).create_app and "OK")

# ── 3. CVE 파이프라인 ─────────────────────────────────────────────────────────
print(f"\n{C_B}[CVE 파이프라인]{C_RST}")
check("ISMS-P 2023 통제",
      lambda: f"{len(__import__('compliance.isms_mapper', fromlist=['ISMS_P_2023_CONTROLS']).ISMS_P_2023_CONTROLS)}개")
check("KISA 가이드",
      lambda: f"{len(__import__('kisa.kisa_remediation_guide', fromlist=['KISA_VULN_GUIDE']).KISA_VULN_GUIDE)}개")
check("PQC Auditor",
      lambda: f"{len(__import__('scanner.quantum_safe_auditor', fromlist=['QUANTUM_VULNERABLE']).QUANTUM_VULNERABLE)}개 취약")
check("Zero-Day Intel",
      lambda: f"{len(__import__('scanner.zeroday_intel', fromlist=['HIGH_RISK_PRODUCTS']).HIGH_RISK_PRODUCTS)}개 KR제품")
check("Supply Chain",
      lambda: __import__('scanner.supply_chain_analyzer', fromlist=['SupplyChainAnalyzer']).SupplyChainAnalyzer and "OK")
check("Container Security",
      lambda: f"{len(__import__('scanner.container_security', fromlist=['DOCKERFILE_RULES']).DOCKERFILE_RULES)}개 규칙")

# ── 4. 글로벌 인텔리전스 ──────────────────────────────────────────────────────
print(f"\n{C_B}[글로벌 인텔리전스]{C_RST}")
check("국제기관",
      lambda: f"{len(__import__('global_intel.collectors.intl_agency_collector', fromlist=['AGENCY_CATALOG']).AGENCY_CATALOG)}개/11개국")
check("KR APT",
      lambda: f"{len(__import__('scanner.kr_apt_intel', fromlist=['APT_PROFILES']).APT_PROFILES)}개 그룹")
check("Threat Hunt",
      lambda: f"{len(__import__('scanner.threat_hunt_library', fromlist=['BUILTIN_HUNT_QUERIES']).BUILTIN_HUNT_QUERIES)}개 쿼리")
check("Continuous Updater",
      lambda: __import__('global_intel.collectors.continuous_updater', fromlist=['ContinuousUpdater']).ContinuousUpdater and "OK")

# ── 5. 리포트 ─────────────────────────────────────────────────────────────────
print(f"\n{C_B}[리포트 엔진]{C_RST}")
check("SARIF 2.1.0",
      lambda: __import__('reports.unified_sarif', fromlist=['build_unified_sarif']).build_unified_sarif([])['version'])
check("VEX CycloneDX 1.6",
      lambda: __import__('reports.vex_generator', fromlist=['vex_from_scan_results']).vex_from_scan_results([])['bomFormat'])
check("Snyk 보고서",
      lambda: __import__('reports.snyk_style_reporter', fromlist=['generate_snyk_report']).generate_snyk_report and "OK")
check("AI Guardian 폴백",
      lambda: __import__('agent_ext.agent19_ai_guardian', fromlist=['Agent19AIGuardian']).Agent19AIGuardian().stats()['agent_name'])

# ── 6. 환경 변수 (선택) ───────────────────────────────────────────────────────
print(f"\n{C_B}[환경 변수 (선택)]{C_RST}")
check("ANTHROPIC_API_KEY", lambda: os.environ['ANTHROPIC_API_KEY'] and "설정됨", warn_only=True)
check("VT_API_KEY",        lambda: os.environ['VT_API_KEY'] and "설정됨",        warn_only=True)
check("GITHUB_TOKEN",      lambda: os.environ['GITHUB_TOKEN'] and "설정됨",      warn_only=True)
check("SLACK_WEBHOOK",     lambda: os.environ['SLACK_WEBHOOK'] and "설정됨",     warn_only=True)
check("SMTP_HOST",         lambda: os.environ['SMTP_HOST'] and "설정됨",         warn_only=True)

# ── 7. 파일 시스템 ────────────────────────────────────────────────────────────
print(f"\n{C_B}[파일 시스템]{C_RST}")
check("forensic_data/",    lambda: pathlib.Path("forensic_data").mkdir(exist_ok=True) or "OK")
check("output/",           lambda: pathlib.Path("output").mkdir(exist_ok=True) or "OK")
check("logs/",             lambda: pathlib.Path("logs").mkdir(exist_ok=True) or "OK")
check(".env 파일",         lambda: pathlib.Path(".env").exists() and "존재" or "미설정", warn_only=True)
check("VERSION 파일",      lambda: pathlib.Path("VERSION").read_text(encoding='utf-8').strip())
check("CHANGELOG.md",      lambda: f"{len(pathlib.Path('CHANGELOG.md').read_text(encoding='utf-8').splitlines())}줄")
check("README.md",         lambda: f"{len(pathlib.Path('README.md').read_text(encoding='utf-8').splitlines())}줄")

# ── 8. 크로스플랫폼 ───────────────────────────────────────────────────────────
print(f"\n{C_B}[크로스플랫폼]{C_RST}")
check("utils/compat.py",
      lambda: __import__('utils.compat', fromlist=['get_system_info']).get_system_info()['platform'])
check("install.sh / install.bat",
      lambda: (pathlib.Path("install.sh").exists() or pathlib.Path("install.bat").exists()) and "존재")
check("Makefile",
      lambda: f"{len(pathlib.Path('Makefile').read_text(encoding='utf-8').splitlines())}줄")

# ── 결과 요약 ─────────────────────────────────────────────────────────────────
ok_cnt   = sum(1 for r,*_ in results if r == "ok")
warn_cnt = sum(1 for r,*_ in results if r == "warn")
fail_cnt = sum(1 for r,*_ in results if r == "fail")
total    = len(results)

py_cnt  = len([f for f in pathlib.Path(".").rglob("*.py") if "__pycache__" not in str(f)])
api_cnt = len([l for l in pathlib.Path("api/api_server.py").read_text(encoding='utf-8').splitlines() if "async def " in l])

print(f"\n{C_B}{'═'*54}{C_RST}")
print(f"  {C_B}{'✅' if fail_cnt==0 else '❌'} 점검 결과: {ok_cnt}/{total} 성공{C_RST}")
if fail_cnt:
    print(f"  {C_FAIL}실패: {fail_cnt}개{C_RST}", [n for s,n,*_ in results if s=="fail"])
if warn_cnt:
    print(f"  {C_WARN}경고: {warn_cnt}개 (선택 항목){C_RST}")
print(f"  Python: {py_cnt}개 파일")
print(f"  API: {api_cnt}개 엔드포인트")
print(f"  참조: NVD·CISA·CIRCL·KISA·MITRE·OWASP·NIST PQC 등 32개")
print(f"{C_B}{'═'*54}{C_RST}\n")

sys.exit(0 if fail_cnt == 0 else 1)
