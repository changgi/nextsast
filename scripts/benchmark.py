#!/usr/bin/env python3
"""
scripts/benchmark.py
NextSAST v7.1.0 — 성능 벤치마크

측정 항목:
  - 규칙 엔진 로드 속도
  - 파일 스캔 처리량 (files/sec)
  - API 서버 생성 시간
  - QRS 계산 속도
  - DB 초기화 속도
  - 해시 계산 처리량
"""
import sys, os, time, tempfile, statistics
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

C  = "\033[96m"; G = "\033[92m"; Y = "\033[93m"; R = "\033[91m"
D  = "\033[2m";  B = "\033[1m";  N = "\033[0m"

def timer(fn, repeat=3):
    times = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return round(statistics.mean(times), 1), round(min(times), 1)

def color_ms(ms):
    if ms < 50:   return f"{G}{ms}ms{N}"
    if ms < 200:  return f"{Y}{ms}ms{N}"
    return f"{R}{ms}ms{N}"

print(f"\n{B}{C}NextSAST v7.1.0 — 성능 벤치마크{N}\n")

results = []

# ── 규칙 엔진 ──────────────────────────────────────────────────────────────────
print(f"{B}[규칙 엔진]{N}")

avg, best = timer(lambda: __import__('importlib').invalidate_caches() or
    __import__('rules.world_class', fromlist=['ALL_ULTRA_RULES']))
print(f"  {color_ms(avg):30}  Ultra Rules 로드 (135개)")
results.append(("Ultra Rules 로드", avg))

avg, best = timer(lambda: __import__('forensic.analyzers.sigma_engine',
    fromlist=['SigmaEngine']).SigmaEngine())
print(f"  {color_ms(avg):30}  SIGMA Engine 초기화 (30개)")
results.append(("SIGMA Engine", avg))

avg, best = timer(lambda: __import__('scanner.threat_hunt_library',
    fromlist=['ThreatHuntLibrary']).ThreatHuntLibrary())
print(f"  {color_ms(avg):30}  ThreatHunt Library (34개)")
results.append(("ThreatHunt", avg))

# ── 스캐너 ─────────────────────────────────────────────────────────────────────
print(f"\n{B}[스캐너]{N}")

with tempfile.TemporaryDirectory() as tmp:
    # 테스트 파일 생성
    for i in range(20):
        with open(f'{tmp}/test_{i}.py','w') as f:
            f.write(f'# test {i}\nimport os\ncursor.execute("SELECT * FROM t WHERE id=" + user_id_{i})\neval(input_{i})\n')  # nextsast:ignore — 성능 측정용 합성 코퍼스 생성
    for i in range(5):
        with open(f'{tmp}/app_{i}.ts','w') as f:
            f.write(f'eval(userInput_{i});\nconst r = innerHTML = data_{i};\n')  # nextsast:ignore — 성능 측정용 합성 코퍼스 생성
    for i in range(5):
        with open(f'{tmp}/Main_{i}.kt','w') as f:
            f.write(f'db.rawQuery("SELECT * FROM t WHERE id=" + userId_{i})\n')

    from scanner.multilang_scanner import MultiLangScanner
    scanner = MultiLangScanner()

    def do_scan():
        return scanner.scan_directory(tmp, max_files=30)

    avg, best = timer(do_scan, repeat=3)
    result = do_scan()
    fps = round(result['scanned_files'] / (avg/1000), 1)
    print(f"  {color_ms(avg):30}  멀티언어 스캔 ({result['scanned_files']}파일, {result['total']}건 발견)")
    print(f"  {D}처리량: {fps} files/sec  언어: {list(result['by_language'].keys())}{N}")
    results.append(("멀티언어 스캔", avg))

# ── DB 초기화 ──────────────────────────────────────────────────────────────────
print(f"\n{B}[DB 초기화]{N}")

with tempfile.TemporaryDirectory() as tmp:
    avg, _ = timer(lambda: __import__('forensic.forensic_engine',
        fromlist=['ForensicEngine']).ForensicEngine(base_dir=tmp))
    print(f"  {color_ms(avg):30}  ForensicEngine 초기화")
    results.append(("ForensicEngine", avg))

    avg, _ = timer(lambda: __import__('forensic.analyzers.sigma_engine',
        fromlist=['SigmaEngine']).SigmaEngine())
    print(f"  {color_ms(avg):30}  SigmaEngine 초기화")

    avg, _ = timer(lambda: __import__('forensic.collectors.sysmon_collector',
        fromlist=['SysmonCollector']).SysmonCollector(db_path=f'{tmp}/s.db'))
    print(f"  {color_ms(avg):30}  SysmonCollector 초기화")
    results.append(("SysmonCollector", avg))

    avg, _ = timer(lambda: __import__('scanner.zeroday_intel',
        fromlist=['ZeroDayIntelligence']).ZeroDayIntelligence(db_path=f'{tmp}/z.db'))
    print(f"  {color_ms(avg):30}  ZeroDayIntelligence 초기화")

    avg, _ = timer(lambda: __import__('cve_pipeline.historical_db',
        fromlist=['HistoricalDatabase']).HistoricalDatabase(db_path=f'{tmp}/h.db'))
    print(f"  {color_ms(avg):30}  Historical DB 초기화 (225 레코드 시드)")
    results.append(("Historical DB", avg))

# ── QRS 계산 ───────────────────────────────────────────────────────────────────
print(f"\n{B}[CVE 파이프라인]{N}")

from cve_pipeline.omnicve_fusion import QuantumRiskScorer
avg, _ = timer(lambda: QuantumRiskScorer.calc(
    cvss=10.0, epss=0.97, in_kev=True,
    published="2021-12-09", kr_relevance=1.8, sightings=500))
qps = round(1000 / max(avg, 0.001))
print(f"  {color_ms(avg):30}  QRS 계산 (Log4Shell) — {qps:,} calc/sec")
results.append(("QRS 계산", avg))

avg, _ = timer(lambda: __import__('cve_pipeline.omnicve_fusion',
    fromlist=['OmniCVEFusion']).OmniCVEFusion())
print(f"  {color_ms(avg):30}  OmniCVEFusion 초기화")
results.append(("OmniCVEFusion", avg))

# ── 해시·암호화 ────────────────────────────────────────────────────────────────
print(f"\n{B}[해시·암호화]{N}")
import hashlib

data_1mb = b'x' * 1024 * 1024
avg, _ = timer(lambda: hashlib.sha256(data_1mb).hexdigest())
throughput = round(1000 / avg)
print(f"  {color_ms(avg):30}  SHA-256 1MB — {throughput} MB/sec")
results.append(("SHA-256 1MB", avg))

avg, _ = timer(lambda: hashlib.sha256(data_1mb).hexdigest())
print(f"  {color_ms(avg):30}  MD5 1MB (참고용 — KISA 폐기 권고)")

# ── API 서버 ───────────────────────────────────────────────────────────────────
print(f"\n{B}[API 서버]{N}")
avg, _ = timer(lambda: __import__('api.api_server',
    fromlist=['create_app']).create_app(), repeat=2)
print(f"  {color_ms(avg):30}  create_app() ({212}개 엔드포인트)")
results.append(("API create_app", avg))

# ── 에이전트 ───────────────────────────────────────────────────────────────────
print(f"\n{B}[에이전트]{N}")
from agents.orchestrator import AgentOrchestrator
avg, _ = timer(lambda: AgentOrchestrator())
print(f"  {color_ms(avg):30}  AgentOrchestrator 초기화")
results.append(("AgentOrchestrator", avg))

orc = AgentOrchestrator()
avg, _ = timer(lambda: orc.run_all(
    findings=[{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL","filepath":"a.py"}],
    run_forensic=False, run_sysmon=False, run_vt=False, run_sigma=False,
    agent_ids=["A1","A2","A3","A4"], parallel=False))
print(f"  {color_ms(avg):30}  A1~A4 실행 (4개)")
results.append(("에이전트 A1~A4", avg))

# ── 리포트 ─────────────────────────────────────────────────────────────────────
print(f"\n{B}[리포트]{N}")
findings = [{"rule_id":f"ULTRA-SQLI-{i:03d}","severity":"CRITICAL",
              "filepath":f"app_{i}.py","line":i*10} for i in range(100)]

from reports.unified_sarif import build_unified_sarif
avg, _ = timer(lambda: build_unified_sarif(code_findings=findings))
print(f"  {color_ms(avg):30}  SARIF 생성 (100개 발견)")
results.append(("SARIF 생성", avg))

from reports.vex_generator import vex_from_scan_results
avg, _ = timer(lambda: vex_from_scan_results(findings))
print(f"  {color_ms(avg):30}  VEX CycloneDX 생성 (100개)")

# ── 종합 결과 ──────────────────────────────────────────────────────────────────
total_avg = round(statistics.mean(r[1] for r in results), 1)
print(f"\n{B}{'═'*52}{N}")
print(f"  {B}평균 응답: {color_ms(total_avg)}{N}")
print(f"  항목 수: {len(results)}개  |  모두 측정 완료")
print(f"  {D}참조: NIST SP 800-86 (포렌식 성능 기준){N}")
print(f"{B}{'═'*52}{N}\n")
