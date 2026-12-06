"""scripts/test_api_live.py — API 서버 실제 동작 전체 테스트"""
import sys, threading, time, urllib.request, json, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('NEXTSAST_API_KEY', 'test-key')

from api.api_server import create_app
import uvicorn

PORT = 18085
app  = create_app()
cfg  = uvicorn.Config(app, host='127.0.0.1', port=PORT, log_level='critical')
srv  = uvicorn.Server(cfg)
t    = threading.Thread(target=srv.run, daemon=True)
t.start()
time.sleep(3)

BASE = f'http://127.0.0.1:{PORT}'

def call(method, path, data=None):
    try:
        body = json.dumps(data).encode() if data else None
        req  = urllib.request.Request(
            BASE+path, data=body,
            headers={**({"Content-Type":"application/json"} if body else {}),
                     "X-API-Key":"test-key"},
            method=method)
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return {'http_error': e.code, 'detail': json.loads(e.read()).get('detail','')}
        except: return {'http_error': e.code}
    except Exception as e:
        return {'error': str(e)[:60]}

TESTS = [
    ("시스템",       "GET",  "/health",                         None,  "status"),
    ("OmniCVE 통계", "GET",  "/api/v1/omnicve/stats",           None,  "sources"),
    ("OWASP Top10",  "GET",  "/api/v1/omnicve/owasp/top10",    None,  "total"),
    ("CWE Top25",    "GET",  "/api/v1/omnicve/cwe/top25",      None,  "year"),
    ("QRS 계산",     "POST", "/api/v1/omnicve/qrs/calculate",  {"cvss":10.0,"epss":0.97,"in_kev":True}, "qrs"),
    ("CVE 풍부화",   "POST", "/api/v1/omnicve/enrich",         {"findings":[{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL"}]}, "count"),
    ("역사 통계",    "GET",  "/api/v1/history/stats",           None,  "cwe_years"),
    ("CWE 2023",    "GET",  "/api/v1/history/cwe/2023",       None,  "top25"),
    ("CWE 2026",    "GET",  "/api/v1/history/cwe/2026",       None,  "top25"),
    ("OWASP 2021",  "GET",  "/api/v1/history/owasp/2021",     None,  "items"),
    ("ISMS 2023",   "GET",  "/api/v1/history/isms/2023",      None,  "controls"),
    ("ISMS 2026",   "GET",  "/api/v1/history/isms/2026",      None,  "title"),
    ("KISA 목록",   "GET",  "/api/v1/kisa/guides",            None,  "total_guides"),
    ("KISA SV-1",   "GET",  "/api/v1/kisa/guide/SV-1",       None,  "name"),
    ("KISA SV-40",  "GET",  "/api/v1/kisa/guide/SV-40",      None,  "kr_specific"),
    ("KISA MD5",    "GET",  "/api/v1/kisa/crypto/MD5",       None,  "compliant"),
    ("KISA AES256", "GET",  "/api/v1/kisa/crypto/AES-256",   None,  "compliant"),
    ("PQC RSA",     "GET",  "/api/v1/pqc/check/RSA-2048",    None,  "quantum_safe"),
    ("PQC AES256",  "GET",  "/api/v1/pqc/check/AES-256",     None,  "quantum_safe"),
    ("PQC 가이드",  "GET",  "/api/v1/pqc/migration-guide",   None,  "guide"),
    ("지원 언어",   "GET",  "/api/v1/rules/supported-languages",         None,  "total"),
    ("멀티언어 스캔","POST", "/api/v1/scan/multilang",         {"path":".","max_files":5}, "scanned_files"),
    ("APT 프로파일","GET",  "/api/v1/apt/profiles",           None,  "total_groups"),
    ("APT 기법",    "GET",  "/api/v1/apt/techniques/Kimsuky",None,  "techniques"),
    ("컨테이너 규칙","GET", "/api/v1/container/rules",        None,  "dockerfile_rules"),
    ("공급망 통계", "GET",  "/api/v1/supply-chain/stats",     None,  "known_malicious_db"),
    ("ISMS 통제",   "GET",  "/api/v1/isms/controls",          None,  "total"),
    ("ISMS 매핑",   "POST", "/api/v1/isms/map",              {"findings":[{"rule_id":"ULTRA-SQLI-001","severity":"CRITICAL"}]}, "mapped"),
    ("자산 대시보드","GET", "/api/v1/assets/dashboard",        None,  "total_assets"),
    ("KR APT 헌팅","GET",  "/api/v1/hunt/kr-apt",            None,  "total"),
    ("헌팅 통계",   "GET",  "/api/v1/hunt/stats",             None,  "total"),
    ("Zero-Day",    "GET",  "/api/v1/zeroday/active",         None,  "stats"),
    ("KR 고위험",   "GET",  "/api/v1/zeroday/kr-risk",        None,  "high_risk"),
    ("업데이터",    "GET",  "/api/v1/updater/status",         None,  "schedule"),
    ("멀티언어 규칙","GET", "/api/v1/rules/multilang",        None,  "total"),
    ("VEX 생성",    "POST", "/api/v1/vex/generate",          {"findings":[]}, "bomFormat"),
    ("Snyk 보고서", "POST", "/api/v1/reports/snyk",          {"findings":[]}, "html_size"),
    ("벤치마크",    "GET",  "/api/v1/benchmark/health",       None,  "metrics"),
]

SEP = "=" * 62
print(f"\n{SEP}")
print(f"  NextSAST v7.1 — API 서버 실제 동작 테스트 ({len(TESTS)}개)")
print(f"{SEP}")

ok = fail = warn = 0
for label, method, path, data, key in TESTS:
    r = call(method, path, data)
    if 'http_error' in r:
        print(f"  ❌ [{label:<12}] HTTP {r['http_error']} — {path}")
        fail += 1
    elif 'error' in r:
        print(f"  ❌ [{label:<12}] {r['error'][:45]}")
        fail += 1
    elif key in r:
        val = r[key]
        if isinstance(val, list):   val = f'{len(val)}개'
        elif isinstance(val, dict): val = f'{len(val)}키'
        elif isinstance(val, float):val = f'{val:.2f}'
        print(f"  ✅ [{label:<12}] {key}={val}")
        ok += 1
    else:
        print(f"  ⚠️  [{label:<12}] 키없음 → {list(r.keys())[:3]}")
        warn += 1

pct = round(ok / len(TESTS) * 100)
print(f"\n{SEP}")
print(f"  결과: ✅{ok}개 성공  ⚠️{warn}개 경고  ❌{fail}개 실패  ({pct}%)")
print(f"  서버: {BASE}/docs")
print(f"{SEP}\n")
srv.should_exit = True
time.sleep(0.5)
sys.exit(0 if fail == 0 else 1)
