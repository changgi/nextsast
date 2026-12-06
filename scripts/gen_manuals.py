#!/usr/bin/env python3
"""scripts/gen_manuals.py — 산출물 참조 강화 일괄 업데이트"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime

S   = json.loads(open('/tmp/nextsast_stats.json').read())
V   = S['version']
NOW = datetime.now().strftime("%Y-%m-%d %H:%M")
D   = S['build_date']

REFS32 = [
    ("NVD NIST",      "https://nvd.nist.gov/",                                         "National Vulnerability Database (미국 NIST)"),
    ("CISA KEV",      "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",   "Known Exploited Vulnerabilities (미국 CISA)"),
    ("CIRCL VL",      "https://cve.circl.lu/",                                         "Vulnerability-Lookup (CIRCL, 룩셈부르크)"),
    ("KISA KNVD",     "https://knvd.krcert.or.kr",                                     "한국 인터넷 취약점 DB (KISA)"),
    ("CVE.org",       "https://www.cve.org/",                                           "공식 CVE 데이터베이스 (MITRE)"),
    ("OSV.dev",       "https://osv.dev/",                                               "Open Source Vulnerabilities (Google)"),
    ("Snyk",          "https://security.snyk.io/",                                      "Snyk 오픈소스 취약점 DB"),
    ("CVEDetails",    "https://www.cvedetails.com/vulnerability-list/",                 "제품별 CVE 통계 및 목록"),
    ("Tenable VPR",   "https://www.tenable.com/cve/updated",                            "Tenable Vulnerability Priority Rating"),
    ("FastCVE",       "https://github.com/binareio/FastCVE",                            "FastCVE 오프라인 CVE 검색"),
    ("CWE MITRE",     "https://cwe.mitre.org/",                                         "Common Weakness Enumeration (MITRE)"),
    ("CWE Top25",     "https://cwe.mitre.org/top25/",                                   "CWE Top 25 Most Dangerous SW Weaknesses"),
    ("CWE Downloads", "https://cwe.mitre.org/data/downloads.html",                      "CWE List v4.19.1 공식 다운로드"),
    ("OWASP Top10",   "https://owasp.org/Top10/",                                       "OWASP Top 10 2021 / 2025 RC1"),
    ("MITRE ATT&CK",  "https://attack.mitre.org/",                                      "MITRE ATT&CK 사이버공격 전술·기법"),
    ("CAPEC",         "https://capec.mitre.org/",                                        "Common Attack Pattern Enumeration (MITRE)"),
    ("NIST PQC",      "https://csrc.nist.gov/projects/post-quantum-cryptography",       "Post-Quantum Cryptography Standards"),
    ("NIST FIPS 203", "https://csrc.nist.gov/pubs/fips/203/final",                      "ML-KEM (Kyber) 키 교환 - 2024.08"),
    ("NIST FIPS 204", "https://csrc.nist.gov/pubs/fips/204/final",                      "ML-DSA (Dilithium) 전자서명 - 2024.08"),
    ("NIST FIPS 205", "https://csrc.nist.gov/pubs/fips/205/final",                      "SLH-DSA (SPHINCS+) 서명 - 2024.08"),
    ("Sysinternals",  "https://learn.microsoft.com/en-us/sysinternals/downloads/",      "Microsoft Sysinternals Suite"),
    ("Nexpose",       "https://help.rapid7.com/nexpose/ko-kr/Files/glossary.html",       "Rapid7 Nexpose 취약점 관리"),
    ("KISA SW가이드",  "https://www.kisa.or.kr/",                                        "KISA SW 보안약점 진단가이드"),
    ("ISMS-P",        "https://isms.kisa.or.kr/",                                        "정보보호·개인정보보호 관리체계 인증"),
    ("개인정보보호법",  "https://www.law.go.kr/lsInfoP.do?lsiSeq=249803",                 "개인정보 보호법 (2023.09.15 시행)"),
    ("SLSA",          "https://slsa.dev/",                                               "Supply-chain Levels for Software Artifacts"),
    ("CIS Docker",    "https://www.cisecurity.org/benchmark/docker",                     "CIS Docker Benchmark 1.5"),
    ("CIS K8s",       "https://www.cisecurity.org/benchmark/kubernetes",                 "CIS Kubernetes Benchmark 1.8"),
    ("po3nyo XSS",    "https://po3nyo.tistory.com/91",                                   "XSS 취약점 분석 및 탐지 패턴"),
    ("po3nyo SQLi",   "https://po3nyo.tistory.com/92",                                   "SQL Injection 탐지 패턴"),
    ("po3nyo Path",   "https://po3nyo.tistory.com/93",                                   "경로 조작 탐지 패턴"),
    ("po3nyo XXE",    "https://po3nyo.tistory.com/95",                                   "XXE 취약점 분석 및 탐지 패턴"),
]

CSS = """*{box-sizing:border-box;margin:0;padding:0}
body{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:32px 44px;font-size:13px;line-height:1.8}
h1{font-size:1.6rem;color:#00d4ff;padding-bottom:10px;border-bottom:2px solid #00d4ff;margin-bottom:16px}
h2{font-size:1.05rem;color:#e2e8f0;margin:22px 0 12px;padding-bottom:6px;border-bottom:1px solid #1e2d45}
h3{font-size:.9rem;color:#a855f7;margin:12px 0 6px}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.g4{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.card{background:#111827;border:1px solid #1e2d45;border-radius:8px;padding:14px}
code{background:#0d1220;padding:2px 6px;border-radius:3px;font-family:monospace;font-size:11.5px;color:#00ff88}
pre{background:#090d18;border:1px solid #1e2d45;border-radius:8px;padding:14px;font-family:monospace;font-size:11.5px;overflow-x:auto;line-height:2}
table{width:100%;border-collapse:collapse;margin:6px 0}
th{background:#0d1220;padding:6px 10px;text-align:left;font-size:10px;color:#00d4ff;font-weight:700;text-transform:uppercase}
td{padding:5px 10px;border-bottom:1px solid rgba(30,45,69,.2)}
tr:last-child td{border-bottom:none}
a{color:#00d4ff;text-decoration:none}
a:hover{text-decoration:underline}
footer{margin-top:32px;padding-top:10px;border-top:1px solid #1e2d45;font-size:10.5px;color:#64748b;text-align:center;line-height:1.8}
.badge{padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid}"""

FONT = '<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">'

def badge_bar(extra=""):
    return f"""<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:14px">
  <span class="badge" style="background:rgba(0,212,255,.12);color:#00d4ff;border-color:rgba(0,212,255,.35)">NextSAST v{V}</span>
  <span class="badge" style="background:rgba(0,255,136,.08);color:#00ff88;border-color:rgba(0,255,136,.25)">{S['tests_passed']} tests ✅</span>
  <span class="badge" style="background:rgba(168,85,247,.1);color:#a855f7;border-color:rgba(168,85,247,.3)">{S['api_endpoints']} API</span>
  <span class="badge" style="background:rgba(255,107,53,.08);color:#ff6b35;border-color:rgba(255,107,53,.25)">{S['total_rules']}개 규칙</span>
  {extra}
  <span style="font-size:10px;color:#64748b;margin-left:auto">📅 {NOW} | 국가기록원 기록관리교육센터</span>
</div>"""

def ref_table():
    rows = "".join(
        f'<tr><td style="font-size:10px;color:#64748b;white-space:nowrap">[{i}]</td>'
        f'<td style="font-size:10.5px;font-weight:700;color:#00d4ff;white-space:nowrap">{n}</td>'
        f'<td style="font-size:10px"><a href="{u}" target="_blank" style="color:#64748b">{u}</a></td>'
        f'<td style="font-size:10px;color:#94a3b8">{d}</td></tr>'
        for i,(n,u,d) in enumerate(REFS32,1)
    )
    return f"""<h2>📚 참조 데이터소스 ({len(REFS32)}개)</h2>
<div style="background:#0a1020;border:1px solid #1e2d45;border-radius:8px;padding:14px">
<table><tr><th>#</th><th>소스명</th><th>URL</th><th>설명</th></tr>{rows}</table>
</div>"""

def footer(title):
    names = " · ".join(n for n,_,_ in REFS32[:14]) + f" 등 {len(REFS32)}개"
    return f"""<footer>
  <strong style="color:#00d4ff">NextSAST v{V} {title}</strong><br>
  {S['python_files']}개 파일 · {S['api_endpoints']} API · {S['tests_passed']} 테스트 · {S['ai_agents']}개 에이전트<br>
  참조: {names}<br>
  국가기록원 기록관리교육센터 | {D}
</footer>"""

# ── 1. 사용 매뉴얼 ────────────────────────────────────────────────────────────
html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v{V} 사용 매뉴얼</title>{FONT}
<style>{CSS}</style></head><body>
{badge_bar()}
<h1>📖 NextSAST v{V} 사용 매뉴얼</h1>

<h2>🚀 빠른 시작</h2>
<div class="g2">
<div class="card"><h3>Linux / macOS</h3>
<pre><span style="color:#00ff88"># 1. 설치</span>
bash install.sh

<span style="color:#00ff88"># 2. API 서버 기동</span>
python3 main.py serve
<span style="color:#64748b"># → http://localhost:8080/docs</span>

<span style="color:#00ff88"># 3. 전체 파이프라인</span>
make all

<span style="color:#00ff88"># 4. 헬스체크</span>
python3 scripts/health_check.py</pre>
</div>
<div class="card"><h3>Windows</h3>
<pre><span style="color:#00ff88">REM 1. 설치</span>
install.bat

<span style="color:#00ff88">REM 2. API 서버</span>
run.bat
<span style="color:#64748b">REM → http://localhost:8080/docs</span>

<span style="color:#00ff88">REM 3. 전체 분석</span>
make_all.bat

<span style="color:#00ff88">REM Docker (모든 OS)</span>
docker compose up -d</pre>
</div>
</div>

<h2>📡 주요 API ({S['api_endpoints']}개 전체 — <a href="http://localhost:8080/docs">Swagger UI</a>)</h2>
<table>
<tr><th>구분</th><th>Method</th><th>경로</th><th>설명</th><th>참조</th></tr>
{''.join(f'<tr><td style="color:{c};font-size:11px;font-weight:700">{g}</td><td><code>{m}</code></td><td><code>{p}</code></td><td style="font-size:11.5px">{d}</td><td style="font-size:10px;color:#64748b">{r}</td></tr>' for g,m,p,d,r,c in [
    ("시스템",    "GET", "/health",                           "헬스체크",                     "—",                                                "#94a3b8"),
    ("OmniCVE",  "POST","/api/v1/omnicve/qrs/calculate",    "7차원 QRS 계산",               "NVD CVSSv3 · CISA KEV · FIRST EPSS",               "#ff6b35"),
    ("OmniCVE",  "GET", "/api/v1/omnicve/cwe/top25",        "CWE Top 25 (2023)",           "cwe.mitre.org/top25",                              "#ff6b35"),
    ("OmniCVE",  "GET", "/api/v1/omnicve/owasp/top10",      "OWASP Top 10 (2021)",         "owasp.org/Top10",                                  "#ff6b35"),
    ("역사 DB",  "GET", "/api/v1/history/cwe/{year}",        "연도별 CWE Top25",             "MITRE CWE 2011~2026",                              "#ffd700"),
    ("역사 DB",  "GET", "/api/v1/history/owasp/{year}",      "연도별 OWASP",                 "OWASP 2003~2026",                                  "#ffd700"),
    ("역사 DB",  "GET", "/api/v1/history/isms/{year}",       "연도별 ISMS-P",                "KISA 2013~2026",                                   "#ffd700"),
    ("역사 DB",  "POST","/api/v1/history/update",            "증분 업데이트",                 "MITRE API · OWASP GitHub",                         "#ffd700"),
    ("KISA",     "GET", "/api/v1/kisa/guides",               f"SW 보안약점 {S['kisa_guides']}개", "kisa.or.kr SW보안약점진단가이드",                "#00ff88"),
    ("KISA",     "GET", "/api/v1/kisa/guide/{sv_id}",        "가이드 상세 (SV-1 등)",        "SV-1~SV-EG-2",                                     "#00ff88"),
    ("KISA",     "GET", "/api/v1/kisa/crypto/{algorithm}",   "암호 알고리즘 준수",            "KISA 암호알고리즘 안내서",                           "#00ff88"),
    ("PQC",      "GET", "/api/v1/pqc/check/{algorithm}",    "양자 안전성 확인",              "NIST FIPS 203/204/205 (2024.08)",                  "#ff3b5c"),
    ("PQC",      "GET", "/api/v1/pqc/migration-guide",       "PQC 전환 로드맵",              "NIST PQC · KISA 양자내성암호",                      "#ff3b5c"),
    ("스캐너",   "POST","/api/v1/scan/multilang",            f"{S['supported_languages']}개 언어 스캔", "OWASP Top10 · CWE Top25 기반",             "#a855f7"),
    ("공급망",   "POST","/api/v1/supply-chain/scan",         "타이포스쿼팅·SLSA",            "slsa.dev · SolarWinds 패턴",                       "#06b6d4"),
    ("컨테이너", "GET", "/api/v1/container/rules",           f"CIS Benchmark ({S['container_docker']}+{S['container_k8s']})", "CIS Docker/K8s", "#06b6d4"),
    ("ISMS-P",   "POST","/api/v1/isms/map",                  f"자동 매핑 ({S['isms_p_controls']}통제)", "ISMS-P 2023 · isms.kisa.or.kr",           "#00ff88"),
    ("APT",      "GET", "/api/v1/apt/profiles",              f"KR APT {S['apt_groups']}그룹", "MITRE ATT&CK G0032·G0094",                       "#ff3b5c"),
    ("Zero-Day", "GET", "/api/v1/zeroday/active",            "활성 Zero-Day",                "CISA KEV · EPSS",                                  "#ff3b5c"),
    ("업데이터", "GET", "/api/v1/updater/status",            "수집 스케줄 상태",              "P1(5분)~P5(7일)",                                   "#94a3b8"),
    ("VEX",      "POST","/api/v1/vex/generate",              "CycloneDX 1.6 VEX",           "CISA VEX 권고 · CycloneDX",                        "#a855f7"),
    ("보고서",   "POST","/api/v1/reports/snyk",              "Snyk-style 보고서",            "security.snyk.io 방식",                            "#ffd700"),
    ("WebSocket","WS",  "/ws/scan-live",                     "실시간 스캔 스트리밍",          "FastAPI WebSocket",                                "#00d4ff"),
])}
</table>

<h2>📊 QRS 계산 예시 — Log4Shell (CVE-2021-44228)</h2>
<div class="g2">
<pre><span style="color:#00ff88"># QRS 7차원 계산 (Log4Shell)</span>
curl -X POST http://localhost:8080/api/v1/omnicve/qrs/calculate \\
  -H "Content-Type: application/json" \\
  -d '{{"cvss":10.0,"epss":0.97,"in_kev":true,"published":"2021-12-09"}}'

<span style="color:#ffd700"># 결과</span>
{{"qrs":96.25,"grade":"CRITICAL",
  "components":{{"cvss":30.0,"epss":24.25,"kev":20.0,
    "temporal":3.0,"complexity":7.0,"kr":4.0,"sightings":8.0}}}}

<span style="color:#64748b">참조: CVSS×30% + EPSS×25% + KEV×20%
      + 시간×10% + 복잡도×7% + KR×4% + 사이팅×8%</span></pre>
<div>
<div class="card" style="margin-bottom:10px">
<div style="font-size:11px;font-weight:700;color:#ff3b5c;margin-bottom:8px">Log4Shell QRS 구성</div>
{''.join(f'<div style="display:flex;justify-content:space-between;font-size:11px;margin:3px 0"><span style="color:#94a3b8">{d}</span><span style="color:{c};font-family:monospace">{v}</span></div>' for d,v,c in [
    ("D1 CVSS (30%)",     "30.0",  "#ff3b5c"),
    ("D2 EPSS (25%)",     "24.25", "#ff6b35"),
    ("D3 KEV (20%)",      "20.0",  "#ffd700"),
    ("D4 시간 (10%)",     "3.0",   "#94a3b8"),
    ("D5 복잡도 (7%)",    "7.0",   "#94a3b8"),
    ("D6 KR (4%)",        "4.0",   "#00ff88"),
    ("D7 사이팅 (8%)",    "8.0",   "#94a3b8"),
    ("QRS 합계",          "96.25/100","#ff3b5c"),
])}
</div>
<div class="card">
<div style="font-size:11px;font-weight:700;color:#ffd700;margin-bottom:6px">참조 출처</div>
<div style="font-size:10.5px;color:#94a3b8;line-height:2">
  CVSS: <a href="https://nvd.nist.gov/">nvd.nist.gov</a><br>
  EPSS: <a href="https://www.first.org/epss/">first.org/epss</a><br>
  KEV: <a href="https://www.cisa.gov/kev">cisa.gov/kev</a>
</div>
</div>
</div>
</div>

<h2>🇰🇷 한국 특화 기능</h2>
<table>
<tr><th>기능</th><th>설명</th><th>법적 근거/참조</th></tr>
{''.join(f'<tr><td style="color:{c};font-weight:700">{n}</td><td style="font-size:11.5px">{d}</td><td style="font-size:10.5px;color:#64748b">{r}</td></tr>' for n,d,r,c in [
    ("주민등록번호 보호", "KISA SV-40 — 평문 저장 탐지",        "개인정보보호법 §24 (2023.09.15)",       "#ff3b5c"),
    ("신용카드 보호",     "KISA SV-41 — PCI-DSS 준수",          "PCI-DSS v4.0 | 여신전문금융업법",       "#ff3b5c"),
    ("전자정부 MyBatis",  "SV-EG-1 — ${} 직접 치환 탐지",        "행정안전부 전자정부 보안가이드",          "#ffd700"),
    ("KR APT 탐지",       "Kimsuky·Lazarus·Andariel",           "MITRE ATT&CK G0094·G0032",              "#ff6b35"),
    ("ISMS-P 자동매핑",   f"{S['isms_p_controls']}개 통제 자동 연결", "ISMS-P 2023 인증기준 (isms.kisa.or.kr)", "#00ff88"),
    ("KNVD 통합",         "한국 인터넷 취약점 DB (KR×3.0)",       "knvd.krcert.or.kr",                    "#00d4ff"),
    (f"KISA 가이드 {S['kisa_guides']}개", "SV-1~SV-EG-2 전체",   "kisa.or.kr SW보안약점 진단가이드",       "#00ff88"),
    ("ARIA 암호 권고",    "국산 블록암호 알고리즘 (ISO/IEC 18033-3)", "KISA 암호알고리즘 안내서",           "#a855f7"),
])}
</table>

{ref_table()}
{footer("사용 매뉴얼")}
</body></html>"""

out = '/mnt/user-data/outputs/NextSAST_v7.1_사용매뉴얼.html'
with open(out,'w',encoding='utf-8') as f:
    f.write(html)
print(f"✅ 사용매뉴얼.html: {os.path.getsize(out)//1024}KB, href={html.count('href=')}개")
