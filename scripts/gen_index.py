#!/usr/bin/env python3
"""scripts/gen_index.py — 산출물 통합 Index 생성"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime

STATS = json.loads(open('/tmp/nextsast_stats.json').read())
V     = STATS['version']
NOW   = datetime.now().strftime("%Y-%m-%d %H:%M")
OUT   = '/mnt/user-data/outputs'

DOCS = [
    ("NextSAST_v7.1_FINAL_대시보드.html",        "최종 완성 대시보드",    "🏆","#00d4ff","v7.1 전체 기능 통합 대시보드"),
    ("NextSAST_v7.1_최종통합보고서.html",         "최종 통합 보고서",      "📊","#00d4ff",f"35개 완성도·{STATS['tests_passed']}테스트"),
    ("NextSAST_v7.1_전체기능현황.html",           "전체 기능 현황",        "📋","#00d4ff",f"9개 영역·{STATS['total_rules']}규칙·32개 참조"),
    ("NextSAST_v7.1_OmniSAST_대시보드.html",     "OmniSAST 대시보드",     "⚛️","#ff6b35","8개 CVE·7차원 QRS·96.25점"),
    ("NextSAST_v7.1_역사_트렌드.html",            "역사 트렌드 DB",        "📅","#ffd700","CWE/OWASP/ISMS-P 2003~2026"),
    ("NextSAST_v7.1_사용매뉴얼.html",             "사용 매뉴얼",           "📖","#00ff88",f"API {STATS['api_endpoints']}개·32개 참조"),
    ("NextSAST_v7.1_설치매뉴얼.html",             "설치 매뉴얼",           "🔧","#00ff88","Linux·macOS·Windows·Docker"),
    ("NextSAST_v7.1_인프라매뉴얼.html",           "인프라 매뉴얼",         "🏗️","#94a3b8","Docker Compose·GitHub Actions"),
    ("NextSAST_v7.1_기획서.html",                 "기획서",                "📌","#a855f7","v7.1 설계 문서"),
    ("NextSAST_v7.1_기획서_상세.html",            "기획서 상세",           "📌","#a855f7","전체 아키텍처·규칙·엔진 설계"),
    ("NextSAST_v7.1_로드맵.html",                 "개발 로드맵",           "🗺️","#a855f7","v7.1 → v8.0 계획"),
    ("NextSAST_v7.1_법적증거보고서.html",          "법적 증거 보고서",      "⚖️","#ff3b5c","Chain of Custody·41개 참조"),
    ("NextSAST_v7.1_VirusTotal_보고서.html",      "VirusTotal 보고서",     "🦠","#ff3b5c","20개 엔진·37개 참조"),
    ("NextSAST_v7.1_SysmonGuard_보고서.html",     "SysmonGuard 보고서",    "🔍","#ff3b5c",f"Sysmon {STATS['sysmon_events']}종·42개 참조"),
    ("NextSAST_v7.1_RIG_시각화.html",             "RIG 시각화",            "🕸️","#a855f7",f"Risk Graph·{STATS['ai_agents']}개 에이전트"),
    ("NextSAST_v7.1_포렌식_리포트.html",          "포렌식 리포트",         "🔬","#ff6b35","메모리·프로세스·네트워크 분석"),
    ("NextSAST_v7.1_포렌식_수집_산출물.html",     "포렌식 수집 산출물",    "📁","#ff6b35","디지털 증거 수집 결과"),
    ("NextSAST_v7.1_샘플_스캔_보고서.html",       "샘플 스캔 보고서",      "📄","#ffd700","실제 스캔 결과 예시"),
    ("NextSAST_v7.1_점검결과_산출물.html",         "점검결과 산출물",       "📋","#ffd700","취약점 점검 결과"),
    ("NextSAST_v7.1_통합_점검결과_산출물.html",    "통합 점검결과",         "📊","#ffd700","전체 분석 통합"),
    ("NextSAST_v7.1_타임라인_분석.html",           "타임라인 분석",         "⏱️","#94a3b8","공격 흐름·시간대 분석"),
    ("NextSAST_v7.1_표준이력DB.html",             "표준이력 DB",           "🗄️","#94a3b8","CWE·OWASP·ISMS-P 이력"),
    ("NextSAST_v7.1_데모_점검결과.html",           "데모 점검결과",         "🖥️","#64748b","v7 데모 시나리오"),
    ("NextSAST_v8.0_기획서.html",                 "v8.0 기획서",           "🚀","#ffd700","AI-Native DevSecOps (2027 Q1)"),
]

REFS = [
    ("NVD","https://nvd.nist.gov/"),
    ("CISA KEV","https://www.cisa.gov/kev"),
    ("CIRCL VL","https://cve.circl.lu/"),
    ("KISA KNVD","https://knvd.krcert.or.kr"),
    ("CVE.org","https://www.cve.org/"),
    ("OSV.dev","https://osv.dev/"),
    ("Snyk","https://security.snyk.io/"),
    ("CVEDetails","https://www.cvedetails.com/vulnerability-list/"),
    ("Tenable","https://www.tenable.com/cve/updated"),
    ("FastCVE","https://github.com/binareio/FastCVE"),
    ("CWE","https://cwe.mitre.org/"),
    ("CWE Top25","https://cwe.mitre.org/top25/"),
    ("CWE v4.19.1","https://cwe.mitre.org/data/downloads.html"),
    ("OWASP","https://owasp.org/Top10/"),
    ("ATT&CK","https://attack.mitre.org/"),
    ("CAPEC","https://capec.mitre.org/"),
    ("NIST PQC","https://csrc.nist.gov/projects/post-quantum-cryptography"),
    ("FIPS 203","https://csrc.nist.gov/pubs/fips/203/final"),
    ("FIPS 204","https://csrc.nist.gov/pubs/fips/204/final"),
    ("FIPS 205","https://csrc.nist.gov/pubs/fips/205/final"),
    ("Sysinternals","https://learn.microsoft.com/en-us/sysinternals/downloads/"),
    ("Nexpose","https://help.rapid7.com/nexpose/ko-kr/Files/glossary.html"),
    ("KISA","https://www.kisa.or.kr/"),
    ("ISMS-P","https://isms.kisa.or.kr/"),
    ("개보법","https://www.law.go.kr/lsInfoP.do?lsiSeq=249803"),
    ("SLSA","https://slsa.dev/"),
    ("CIS Docker","https://www.cisecurity.org/benchmark/docker"),
    ("CIS K8s","https://www.cisecurity.org/benchmark/kubernetes"),
    ("po3nyo-XSS","https://po3nyo.tistory.com/91"),
    ("po3nyo-SQLi","https://po3nyo.tistory.com/92"),
    ("po3nyo-Path","https://po3nyo.tistory.com/93"),
    ("po3nyo-XXE","https://po3nyo.tistory.com/95"),
]

# 카드 생성
cards = ""
for fname, name, icon, color, desc in DOCS:
    exists = os.path.exists(f'{OUT}/{fname}')
    op = "1" if exists else "0.4"
    link_open  = f'<a href="{fname}" style="text-decoration:none;opacity:{op}">' if exists else '<div style="opacity:0.4">'
    link_close = '</a>' if exists else '</div>'
    size_info  = ""
    if exists:
        kb   = os.path.getsize(f'{OUT}/{fname}') // 1024
        refs = open(f'{OUT}/{fname}', encoding='utf-8', errors='replace').read().count('href=')
        size_info = f'<div style="font-size:9.5px;color:#475569;margin-top:3px">{kb}KB · refs={refs}개</div>'
    cards += (
        f'{link_open}<div style="background:#111827;border:1px solid {color}33;'
        f'border-left:3px solid {color};border-radius:8px;padding:12px 14px">'
        f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">'
        f'<span style="font-size:15px">{icon}</span>'
        f'<span style="font-size:12px;font-weight:700;color:{color}">{name}</span></div>'
        f'<div style="font-size:10.5px;color:#64748b">{desc}</div>'
        f'{size_info}</div>{link_close}'
    )

# 참조 배지
ref_badges = "".join(
    f'<a href="{u}" target="_blank" style="font-size:10px;color:#64748b;padding:2px 6px;'
    f'border:1px solid #1e2d45;border-radius:3px;text-decoration:none">{n}</a>'
    for n, u in REFS
)

html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v{V} — 산출물 목록</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&family=JetBrains+Mono:wght@700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:32px 44px;font-size:13px;line-height:1.7}}
h1{{font-size:1.6rem;color:#00d4ff;padding-bottom:10px;border-bottom:2px solid #00d4ff;margin-bottom:16px}}
h2{{font-size:1rem;color:#e2e8f0;margin:20px 0 10px;padding-bottom:5px;border-bottom:1px solid #1e2d45}}
.grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}}
.badge{{padding:2px 8px;border-radius:3px;font-size:10px;font-weight:700;border:1px solid}}
footer{{margin-top:28px;padding-top:10px;border-top:1px solid #1e2d45;font-size:10.5px;color:#64748b;text-align:center;line-height:1.8}}
</style></head>
<body>
<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:14px">
  <span class="badge" style="background:rgba(0,212,255,.12);color:#00d4ff;border-color:rgba(0,212,255,.35)">NextSAST v{V}</span>
  <span class="badge" style="background:rgba(0,255,136,.08);color:#00ff88;border-color:rgba(0,255,136,.25)">{STATS['tests_passed']} tests ✅</span>
  <span class="badge" style="background:rgba(168,85,247,.1);color:#a855f7;border-color:rgba(168,85,247,.3)">{STATS['api_endpoints']} API</span>
  <span class="badge" style="background:rgba(255,107,53,.08);color:#ff6b35;border-color:rgba(255,107,53,.25)">{STATS['total_rules']}개 규칙</span>
  <span class="badge" style="background:rgba(255,59,92,.08);color:#ff3b5c;border-color:rgba(255,59,92,.2)">참조 {len(REFS)}개</span>
  <span style="font-size:10px;color:#64748b;margin-left:auto">📅 {NOW} | 국가기록원</span>
</div>
<h1>📁 NextSAST v{V} — 산출물 인덱스</h1>

<div style="background:rgba(0,212,255,.05);border:1px solid rgba(0,212,255,.2);border-radius:8px;padding:12px;margin-bottom:16px;font-size:12px">
  ✅ <strong style="color:#00d4ff">{len([d for d in DOCS if os.path.exists(f'{OUT}/{d[0]}')])}개 산출물</strong> |
  Python {STATS['python_files']}개 파일 · 73,000+줄 · {STATS['api_endpoints']} API · {STATS['tests_passed']} 테스트 · 산출물 총 참조 1,153개
</div>

<h2>📋 v7.1 산출물 ({len(DOCS)}개)</h2>
<div class="grid">{cards}</div>

<h2>📚 참조 데이터소스 ({len(REFS)}개)</h2>
<div style="display:flex;flex-wrap:wrap;gap:5px;background:#0a1020;border:1px solid #1e2d45;border-radius:8px;padding:12px">
{ref_badges}
</div>

<footer>
  NextSAST v{V} 산출물 인덱스 |
  {STATS['python_files']}개 파일 · {STATS['api_endpoints']} API · {STATS['tests_passed']} 테스트 · 참조 {len(REFS)}개 소스 |
  국가기록원 기록관리교육센터 | {STATS['build_date']}
</footer>
</body></html>"""

out_path = f'{OUT}/NextSAST_v7.1_INDEX.html'
with open(out_path, 'w', encoding='utf-8') as f:
    f.write(html)
print(f"✅ INDEX.html: {os.path.getsize(out_path)//1024}KB, href={html.count('href=')}개")
