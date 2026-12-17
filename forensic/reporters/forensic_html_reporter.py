"""
forensic/reporters/forensic_html_reporter.py
NextSAST v7.1 — 포렌식 수집 결과 HTML 리포트 자동 생성기

실제 수집 DB에서 데이터를 읽어 완전한 HTML 보고서 생성
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

CSS = """
:root{--bg:#05080f;--bg2:#090d18;--bg3:#0d1220;--surface:#111827;
  --border:#1e2d45;--accent:#00d4ff;--green:#00ff88;--red:#ff3b5c;
  --orange:#ff6b35;--yellow:#ffd700;--purple:#a855f7;--text:#e2e8f0;
  --text2:#94a3b8;--text3:#64748b;--mono:'Courier New',monospace}
*{box-sizing:border-box;margin:0;padding:0}html{scroll-behavior:smooth}
body{background:var(--bg);color:var(--text);font-family:'Noto Sans KR',sans-serif;
  font-size:14px;line-height:1.7}
body::before{content:'';position:fixed;inset:0;z-index:0;
  background:linear-gradient(rgba(0,212,255,.012)1px,transparent 1px),
  linear-gradient(90deg,rgba(0,212,255,.012)1px,transparent 1px);
  background-size:32px 32px;pointer-events:none}
#nav{position:fixed;top:0;left:0;width:256px;height:100vh;
  background:rgba(9,13,24,.97);border-right:1px solid var(--border);
  overflow-y:auto;z-index:100}
#nav .nh{padding:16px 18px;border-bottom:1px solid var(--border)}
#nav .nt{font-size:13px;font-weight:700;color:var(--accent)}
#nav .ns{font-size:9px;color:var(--text3);margin-top:2px}
#nav .nsec{padding:9px 16px 2px;font-size:9px;color:var(--text3);
  letter-spacing:2px;text-transform:uppercase;font-weight:700;
  border-top:1px solid rgba(30,45,69,.4);margin-top:4px}
#nav a{display:block;padding:5px 16px;color:var(--text2);text-decoration:none;
  font-size:11.5px;transition:.15s;border-left:2px solid transparent}
#nav a:hover{color:var(--accent);border-left-color:var(--accent)}
main{margin-left:256px;padding:44px 64px 80px;position:relative;z-index:1}
@media(max-width:900px){#nav{display:none}main{margin-left:0;padding:24px 14px}}
h1{font-size:1.75rem;font-weight:700;color:var(--accent);
  padding-bottom:10px;border-bottom:2px solid var(--accent);margin-bottom:18px}
h2{font-size:1.2rem;font-weight:700;margin:46px 0 12px;
  padding-bottom:9px;border-bottom:1px solid var(--border);
  color:var(--text);display:flex;align-items:center;gap:8px}
h2 .sn{font-size:10px;background:var(--accent);color:#000;
  padding:2px 7px;border-radius:3px;font-family:var(--mono)}
h3{font-size:.95rem;font-weight:700;margin:20px 0 8px;color:var(--accent)}
p{margin-bottom:10px;color:var(--text2)}
strong{color:var(--text)}
.lead{font-size:.95rem;color:var(--text2);background:rgba(0,212,255,.04);
  border-left:3px solid var(--accent);padding:10px 16px;
  border-radius:0 8px 8px 0;margin-bottom:22px}
code{font-family:var(--mono);background:rgba(0,212,255,.08);
  border:1px solid rgba(0,212,255,.2);padding:1px 5px;border-radius:3px;
  font-size:11.5px;color:var(--accent)}
pre{background:var(--bg2);border:1px solid var(--border);border-radius:10px;
  padding:16px 18px;overflow-x:auto;font-family:var(--mono);font-size:12px;
  color:var(--text);margin:12px 0;line-height:1.65}
table{width:100%;border-collapse:collapse;margin:12px 0;
  background:var(--surface);border-radius:10px;overflow:hidden;
  border:1px solid var(--border)}
th{background:var(--bg3);padding:9px 12px;text-align:left;font-size:11px;
  color:var(--accent);font-weight:700;text-transform:uppercase;letter-spacing:.6px}
td{padding:8px 12px;border-bottom:1px solid rgba(30,45,69,.4);
  font-size:12.5px;color:var(--text2)}
tr:last-child td{border-bottom:none}
tr:hover td{background:rgba(0,212,255,.02)}
.card{background:var(--surface);border:1px solid var(--border);
  border-radius:10px;padding:18px 22px;margin-bottom:14px}
.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:12px 0}
.grid4{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:12px 0}
.stat-card{background:var(--surface);border:1px solid var(--border);
  border-radius:10px;padding:18px;text-align:center}
.stat-num{font-size:2.2rem;font-weight:700;font-family:var(--mono)}
.stat-lbl{font-size:11px;color:var(--text2);margin-top:4px}
.badge{display:inline-block;padding:2px 8px;border-radius:3px;
  font-size:10px;font-weight:700;font-family:var(--mono)}
.bc{background:rgba(255,59,92,.12);color:var(--red);border:1px solid rgba(255,59,92,.3)}
.bh{background:rgba(255,107,53,.12);color:var(--orange);border:1px solid rgba(255,107,53,.3)}
.bm{background:rgba(255,215,0,.12);color:var(--yellow);border:1px solid rgba(255,215,0,.3)}
.ba{background:rgba(0,212,255,.12);color:var(--accent);border:1px solid rgba(0,212,255,.3)}
.bg{background:rgba(0,255,136,.12);color:var(--green);border:1px solid rgba(0,255,136,.3)}
.alert{padding:11px 14px;border-radius:7px;margin:12px 0;border-left:4px solid;font-size:12.5px}
.ai{background:rgba(0,212,255,.07);border-color:var(--accent);color:var(--text)}
.aw{background:rgba(255,215,0,.07);border-color:var(--yellow);color:var(--text)}
.ad{background:rgba(255,59,92,.07);border-color:var(--red);color:var(--text)}
.as{background:rgba(0,255,136,.07);border-color:var(--green);color:var(--text)}
.finding-row{display:flex;gap:10px;padding:10px 14px;
  border-bottom:1px solid rgba(30,45,69,.3);align-items:flex-start}
.sbadge{min-width:68px;padding:3px 6px;border-radius:4px;font-size:10px;
  font-weight:700;text-align:center;font-family:var(--mono)}
ul{padding-left:20px;margin-bottom:10px;color:var(--text2)}
li{margin-bottom:4px;font-size:13px}
footer{margin-top:60px;padding-top:16px;border-top:1px solid var(--border);
  font-size:11px;color:var(--text3);text-align:center}
"""


class ForensicHTMLReporter:
    """포렌식 수집 결과 HTML 리포트 생성기"""

    def __init__(self, base_dir: str = "./forensic_data"):
        self.base_dir = Path(base_dir)
        self.os_db       = str(self.base_dir / "forensic_os.db")
        self.browser_db  = str(self.base_dir / "forensic_browser.db")
        self.solution_db = str(self.base_dir / "forensic_solution.db")
        self.sched_db    = str(self.base_dir / "scheduler.db")


    def _read_userdata_stats(self) -> Dict:
        """사용자 데이터 수집 통계"""
        ud_db = str(Path(self.base_dir) / "forensic_userdata.db")
        if not os.path.exists(ud_db):
            return {}
        try:
            conn = sqlite3.connect(ud_db)
            conn.row_factory = sqlite3.Row
            total     = conn.execute("SELECT COUNT(*) FROM userdata_items").fetchone()[0]
            sensitive = conn.execute("SELECT COUNT(*) FROM userdata_sensitive").fetchone()[0]
            by_pat    = {r[0]:r[1] for r in conn.execute(
                "SELECT pattern_name, COUNT(*) FROM userdata_sensitive GROUP BY pattern_name"
            ).fetchall()}
            conn.close()
            return {"total":total,"sensitive":sensitive,"by_pattern":by_pat}
        except Exception:
            return {}

    def generate(self, output_path: str) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")

        os_stats      = self._read_os_stats()
        br_stats      = self._read_browser_stats()
        sol_stats     = self._read_solution_stats()
        sol_findings  = self._read_solution_findings(limit=50)
        sched_stats   = self._read_scheduler_stats()
        os_findings   = self._read_os_findings(limit=20)
        br_suspicious = self._read_browser_suspicious(limit=20)

        # 심각도 집계
        total_critical = sol_stats.get("critical", 0)
        total_high     = sol_stats.get("high", 0)
        total_findings = sol_stats.get("total_findings", 0)
        os_critical    = sum(1 for f in os_findings
                             if f.get("severity") == "CRITICAL")
        br_suspicious_count = len(br_suspicious)

        nav = """
  <div class="nh">
    <div class="nt">NextSAST v7.1</div>
    <div class="ns">포렌식 수집 리포트</div>
  </div>
  <div class="nsec">개요</div>
  <a href="#s1">📊 수집 요약</a>
  <a href="#s2">🖥️ OS 로그 탐지</a>
  <a href="#s3">🌐 브라우저 분석</a>
  <div class="nsec">솔루션 로그</div>
  <a href="#s4">🛡️ 보안솔루션 탐지</a>
  <a href="#s5">🌍 웹서버·DB</a>
  <a href="#s6">🐳 컨테이너·클라우드</a>
  <div class="nsec">증분 수집</div>
  <a href="#s7">🔄 스케줄 현황</a>
  <a href="#s8">📋 조치 사항</a>
"""

        # 솔루션 탐지 테이블
        def finding_rows_html(findings, limit=20):
            rows = ""
            sev_map = {"CRITICAL":"bc","HIGH":"bh","MEDIUM":"bm","LOW":"ba","INFO":"ba"}
            for f in findings[:limit]:
                sev = f.get("severity","INFO")
                sc = sev_map.get(sev, "ba")
                sol = f.get("solution_name","")[:30]
                cat = f.get("category","")
                ctx = str(f.get("context",""))[:90]
                pat = str(f.get("pattern",""))[:35]
                ts  = str(f.get("collected_at",""))[:16]
                rows += f"""<div class="finding-row">
  <div class="sbadge {sc}">{sev}</div>
  <div style="flex:1">
    <div style="font-weight:700;font-size:12.5px;color:var(--accent)">{sol}</div>
    <div style="font-size:11.5px;color:var(--text2);margin-top:2px">{ctx}</div>
    <div style="display:flex;gap:10px;margin-top:4px;font-size:10px;
        color:var(--text3);font-family:var(--mono)">
      <span>패턴: {pat}</span>
      <span>카테고리: {cat}</span>
      <span>{ts}</span>
    </div>
  </div>
</div>"""
            return rows or "<div style='padding:14px;color:var(--text3);font-size:12px'>탐지된 항목 없음</div>"

        sol_rows = finding_rows_html(sol_findings)

        # OS 탐지 테이블
        os_rows = ""
        for f in os_findings[:15]:
            sev = f.get("severity","INFO")
            sc = {"CRITICAL":"bc","HIGH":"bh","MEDIUM":"bm"}.get(sev,"ba")
            src = str(f.get("source_type",""))
            brief = str(f.get("content_brief",""))[:80]
            ts = str(f.get("collected_at",""))[:16]
            os_rows += f"""<tr>
  <td><span class="badge {sc}">{sev}</span></td>
  <td style="font-size:11.5px;color:var(--accent)">{src}</td>
  <td style="font-size:11px">{brief}</td>
  <td style="font-size:10px;font-family:var(--mono)">{ts}</td>
</tr>"""

        # 브라우저 의심 방문 테이블
        br_rows = ""
        for f in br_suspicious[:15]:
            sev = f.get("severity","INFO")
            sc = {"CRITICAL":"bc","HIGH":"bh","MEDIUM":"bm"}.get(sev,"ba")
            browser = f.get("browser","")
            url = str(f.get("url",""))[:80]
            title = str(f.get("title",""))[:40]
            threat = str(f.get("threat_desc",""))[:50]
            br_rows += f"""<tr>
  <td><span class="badge {sc}">{sev}</span></td>
  <td style="font-size:11px;color:var(--text3)">{browser}</td>
  <td style="font-size:11px"><code style="font-size:10px">{url}</code></td>
  <td style="font-size:10px;color:var(--red)">{threat}</td>
</tr>"""

        # 솔루션별 집계
        by_cat = sol_stats.get("by_category", {})
        by_sol = sol_stats.get("top_solutions", {})

        cat_rows = ""
        cat_icons = {
            "av_edr":"🛡️","waf":"🌐","ids_ips":"🚨","firewall":"🔥",
            "web_server":"🌍","database":"🗄️","container":"🐳",
            "auth":"🔑","email_server":"📧","network_device":"🌐",
            "erp":"🏢","siem":"📊","cloud_audit":"☁️","kr_egov":"🇰🇷",
        }
        for cat, cnt in sorted(by_cat.items(), key=lambda x: -x[1]):
            icon = cat_icons.get(cat,"📋")
            cat_rows += f"<tr><td>{icon} {cat}</td><td style='color:var(--accent);font-family:var(--mono)'>{cnt}건</td></tr>"

        html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>포렌식 수집 리포트 — NextSAST v7.1</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@300;400;500;700&display=swap" rel="stylesheet">
<style>{CSS}</style>
</head>
<body>
<nav id="nav">{nav}</nav>
<main>

<div style="margin-bottom:14px">
  <span class="badge ba">NextSAST v7.1</span>
  <span class="badge ba" style="margin-left:6px">포렌식 수집 리포트</span>
  <span class="badge bc" style="margin-left:6px">CRITICAL: {total_critical + os_critical}</span>
  <span class="badge bh" style="margin-left:6px">HIGH: {total_high}</span>
  <span style="font-size:11px;color:var(--text3);margin-left:8px">생성: {now}</span>
</div>

<h1>🔬 포렌식·로그·캐시 수집 리포트</h1>
<div class="lead">
OS 로그·캐시 · 브라우저 DB · 보안솔루션·프로그램 로그(59개+ 솔루션)
증분 수집 결과를 자동으로 분석하여 보안 이상 항목을 탐지합니다.
</div>

<h2 id="s1"><span class="sn">01</span> 수집 요약</h2>
<div class="grid4">
  <div class="stat-card" style="border-color:var(--red)">
    <div class="stat-num" style="color:var(--red)">{total_critical + os_critical}</div>
    <div class="stat-lbl">CRITICAL<br>즉각 조치</div>
  </div>
  <div class="stat-card" style="border-color:var(--orange)">
    <div class="stat-num" style="color:var(--orange)">{total_high}</div>
    <div class="stat-lbl">HIGH<br>7일 내 조치</div>
  </div>
  <div class="stat-card" style="border-color:var(--accent)">
    <div class="stat-num" style="color:var(--accent)">{os_stats.get('total_items',0)}</div>
    <div class="stat-lbl">OS 로그 항목</div>
  </div>
  <div class="stat-card" style="border-color:var(--purple)">
    <div class="stat-num" style="color:var(--purple)">{br_stats.get('history_total',0)}</div>
    <div class="stat-lbl">브라우저 방문</div>
  </div>
  <div class="stat-card" style="border-color:var(--yellow)">
    <div class="stat-num" style="color:var(--yellow)">{br_suspicious_count}</div>
    <div class="stat-lbl">의심 방문 기록</div>
  </div>
  <div class="stat-card" style="border-color:var(--red)">
    <div class="stat-num" style="color:var(--red)">{br_stats.get('cookies_sensitive',0)}</div>
    <div class="stat-lbl">민감 사이트 쿠키</div>
  </div>
  <div class="stat-card">
    <div class="stat-num" style="color:var(--text)">{total_findings}</div>
    <div class="stat-lbl">솔루션 탐지 총계</div>
  </div>
  <div class="stat-card">
    <div class="stat-num" style="color:var(--green)">{sched_stats.get('total_runs',0)}</div>
    <div class="stat-lbl">스케줄 수집 횟수</div>
  </div>
</div>

<h2 id="s2"><span class="sn">02</span> 🖥️ OS 로그 탐지</h2>
{f"""<table>
  <tr><th>심각도</th><th>소스 유형</th><th>탐지 내용</th><th>수집 시각</th></tr>
  {os_rows}
</table>""" if os_rows else '<div class="alert as">✅ OS 로그 이상 탐지 없음</div>'}

<h3>수집 소스 유형</h3>
<table>
  <tr><th>유형</th><th>항목 수</th></tr>
  {"".join(f"<tr><td><code>{t}</code></td><td>{n}</td></tr>" for t,n in os_stats.get('by_source_type',{}).items())}
</table>

<h2 id="s3"><span class="sn">03</span> 🌐 브라우저 분석</h2>
<div class="grid3">
  <div class="card" style="border-color:var(--accent)">
    <div style="font-weight:700;margin-bottom:8px">📊 수집 통계</div>
    <table>
      <tr><td>총 방문 기록</td><td style="color:var(--accent);font-family:var(--mono)">{br_stats.get('history_total',0)}</td></tr>
      <tr><td>의심 방문</td><td style="color:var(--red)">{br_stats.get('history_suspicious',0)}</td></tr>
      <tr><td>총 쿠키</td><td style="color:var(--accent);font-family:var(--mono)">{br_stats.get('cookies_total',0)}</td></tr>
      <tr><td>민감 사이트 쿠키</td><td style="color:var(--orange)">{br_stats.get('cookies_sensitive',0)}</td></tr>
      <tr><td>다운로드 기록</td><td style="color:var(--accent);font-family:var(--mono)">{br_stats.get('downloads_total',0)}</td></tr>
      <tr><td>의심 다운로드</td><td style="color:var(--red)">{br_stats.get('downloads_suspicious',0)}</td></tr>
    </table>
  </div>
  <div class="card" style="border-color:var(--yellow)">
    <div style="font-weight:700;margin-bottom:8px">🔍 URL 위협 탐지 패턴 (18개)</div>
    <ul>
      <li><strong style="color:var(--red)">CRITICAL</strong>: ngrok 터널, .onion Tor, 피싱 도메인</li>
      <li><strong style="color:var(--orange)">HIGH</strong>: Pastebin, ExploitDB, RAW 스크립트 실행</li>
      <li><strong style="color:var(--orange)">HIGH</strong>: Discord Webhook (데이터 유출 경로)</li>
      <li><strong style="color:var(--red)">CRITICAL</strong>: 크립토재킹 스크립트</li>
    </ul>
  </div>
</div>

{f"""<h3>의심 방문 기록</h3>
<table>
  <tr><th>심각도</th><th>브라우저</th><th>URL</th><th>위협 유형</th></tr>
  {br_rows}
</table>""" if br_rows else '<div class="alert as">✅ 의심 방문 기록 없음</div>'}

<h2 id="s4"><span class="sn">04</span> 🛡️ 보안솔루션 탐지 결과</h2>
<div class="alert {"ad" if total_critical > 0 else "as"}">
  {"🚨 <strong>CRITICAL " + str(total_critical) + "건</strong>이 탐지되었습니다. 즉각 조치가 필요합니다." if total_critical > 0 else "✅ CRITICAL 탐지 없음"}
</div>

<div style="background:var(--surface);border:1px solid var(--border);border-radius:10px;overflow:hidden;margin-bottom:18px">
{sol_rows}
</div>

<h3>카테고리별 탐지 집계</h3>
<div class="grid3">
  <table style="height:fit-content">
    <tr><th>카테고리</th><th>탐지 수</th></tr>
    {cat_rows}
  </table>
  <div>
    <h4 style="color:var(--text2);margin-bottom:8px">주요 탐지 솔루션</h4>
    {"".join(f'<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid rgba(30,45,69,.3)"><span style="font-size:12px">{sol}</span><span class="badge bc">{cnt}건</span></div>' for sol,cnt in list(by_sol.items())[:8])}
  </div>
</div>

<h2 id="s5"><span class="sn">05</span> 🌍 웹서버·DB 주요 탐지 패턴</h2>
<div class="grid3">
  <div class="card">
    <div style="font-weight:700;color:#ff3b5c;margin-bottom:8px">Apache / Nginx</div>
    <ul>
      <li><code>/../../../etc/passwd</code> — Path Traversal</li>
      <li><code>UNION SELECT</code> — SQL Injection</li>
      <li><code>jndi:ldap://</code> — Log4Shell</li>
      <li><code>PHP eval · base64_decode</code> — Webshell</li>
    </ul>
  </div>
  <div class="card">
    <div style="font-weight:700;color:#ff3b5c;margin-bottom:8px">MySQL / PostgreSQL</div>
    <ul>
      <li><code>INTO OUTFILE</code> — 파일 쓰기 공격</li>
      <li><code>GRANT ALL</code> — 권한 상승</li>
      <li><code>Access denied.*root</code> — 무차별 대입</li>
    </ul>
  </div>
  <div class="card">
    <div style="font-weight:700;color:#ff3b5c;margin-bottom:8px">Redis</div>
    <ul>
      <li><code>FLUSHALL</code> — 전체 데이터 삭제</li>
      <li><code>config set dir /tmp</code> — RCE 준비</li>
      <li><code>SLAVEOF</code> — 마스터 변경 공격</li>
    </ul>
  </div>
</div>

<h2 id="s6"><span class="sn">06</span> 🐳 컨테이너·클라우드 탐지</h2>
<table>
  <tr><th>플랫폼</th><th>탐지 패턴</th><th>위험도</th></tr>
  <tr><td>Docker</td><td><code>--privileged</code>, <code>/var/run/docker.sock</code> 마운트</td><td><span class="badge bc">CRITICAL</span></td></tr>
  <tr><td>Kubernetes</td><td><code>cluster-admin</code>, <code>privileged: true</code></td><td><span class="badge bc">CRITICAL</span></td></tr>
  <tr><td>AWS CloudTrail</td><td><code>DeleteBucket</code>, <code>root 콘솔 로그인</code></td><td><span class="badge bc">CRITICAL</span></td></tr>
  <tr><td>국내 클라우드</td><td>NAVER/Kakao/NHN Cloud API 키 노출</td><td><span class="badge bc">CRITICAL</span></td></tr>
</table>

<h2 id="s7"><span class="sn">07</span> 🔄 증분 수집 스케줄 현황</h2>
<table>
  <tr><th>항목</th><th>값</th></tr>
  <tr><td>스케줄러 상태</td><td><span class="badge {"bg" if sched_stats.get("is_running") else "ba"}">{"실행 중" if sched_stats.get("is_running") else "중지"}</span></td></tr>
  <tr><td>총 수집 횟수</td><td style="font-family:var(--mono)">{sched_stats.get('total_runs',0)}</td></tr>
  <tr><td>총 탐지 건수</td><td style="color:var(--red);font-family:var(--mono)">{sched_stats.get('total_findings',0)}</td></tr>
  <tr><td>마지막 수집</td><td style="font-size:11px">{sched_stats.get('last_run','없음')}</td></tr>
  <tr><td>P1 수집 주기</td><td>60초 — AV/EDR·WAF·감사로그</td></tr>
  <tr><td>P2 수집 주기</td><td>300초 — 웹서버·DB·K8s</td></tr>
  <tr><td>P3 수집 주기</td><td>900초 — 브라우저·미들웨어</td></tr>
  <tr><td>P4 수집 주기</td><td>3600초 — OS 로그·캐시</td></tr>
</table>

<h3>데몬 모드 실행</h3>
<pre><span style="color:var(--text3)"># 백그라운드 자동 수집 (데몬)</span>
python main.py forensic daemon

<span style="color:var(--text3)"># 즉시 증분 수집</span>
python main.py forensic incremental

<span style="color:var(--text3)"># REST API로 수집 트리거</span>
curl -X POST http://localhost:8080/api/v1/forensic/collect \\
  -H "Content-Type: application/json" \\
  -d '{{"collectors":["solution","os"],"incremental":true}}'

<span style="color:var(--text3)"># 현재 CRITICAL 조회</span>
curl http://localhost:8080/api/v1/forensic/critical?hours=24</pre>

<h2 id="s8"><span class="sn">08</span> 📋 조치 사항</h2>
<table>
  <tr><th>우선순위</th><th>탐지 유형</th><th>조치 방법</th><th>기한</th></tr>
  <tr><td><span class="badge bc">즉시</span></td><td>AV/EDR CRITICAL 탐지</td><td>감염 시스템 격리, 악성코드 제거, 패치 적용</td><td>즉시</td></tr>
  <tr><td><span class="badge bc">즉시</span></td><td>SSH root 로그인 성공</td><td>접속 IP 차단, 패스워드 변경, root 직접 로그인 금지</td><td>즉시</td></tr>
  <tr><td><span class="badge bc">즉시</span></td><td>Redis FLUSHALL / RCE 패턴</td><td>Redis 서비스 즉시 중단, IP 접근 제한, requirepass 설정</td><td>즉시</td></tr>
  <tr><td><span class="badge bc">즉시</span></td><td>웹셸 업로드 탐지</td><td>해당 파일 삭제, 업로드 경로 격리, WAF 강화</td><td>즉시</td></tr>
  <tr><td><span class="badge bh">긴급</span></td><td>브루트포스 공격</td><td>Fail2ban 적용, 공격 IP 차단, MFA 활성화</td><td>24시간</td></tr>
  <tr><td><span class="badge bh">긴급</span></td><td>Docker --privileged</td><td>컨테이너 재기동 (권한 제거), 보안 컨텍스트 수정</td><td>48시간</td></tr>
  <tr><td><span class="badge bh">긴급</span></td><td>민감 사이트 쿠키 탐지</td><td>세션 토큰 무효화, 브라우저 쿠키 점검, 사용자 알림</td><td>3일</td></tr>
  <tr><td><span class="badge bm">일반</span></td><td>의심 URL 방문</td><td>엔드포인트 EDR 점검, 방문 목적 확인, 차단 목록 추가</td><td>7일</td></tr>
</table>

<footer>NextSAST v7.1 포렌식 수집 리포트 | 국가기록원 기록관리교육센터 | {now}</footer>
</main>
</body>
</html>"""

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return output_path

    # ── DB 읽기 헬퍼 ─────────────────────────────────────────────────────────
    def _read_os_stats(self) -> Dict:
        if not os.path.exists(self.os_db):
            return {}
        try:
            conn = sqlite3.connect(self.os_db)
            conn.row_factory = sqlite3.Row
            total = conn.execute("SELECT COUNT(*) FROM os_log_items").fetchone()[0]
            by_sev = {r[0]: r[1] for r in conn.execute(
                "SELECT severity, COUNT(*) FROM os_log_items GROUP BY severity")}
            by_type = {r[0]: r[1] for r in conn.execute(
                "SELECT source_type, COUNT(*) FROM os_log_items GROUP BY source_type")}
            conn.close()
            return {"total_items": total, "by_severity": by_sev,
                    "by_source_type": by_type, "platform": "linux"}
        except Exception:
            return {}

    def _read_os_findings(self, limit: int = 20) -> List[Dict]:
        if not os.path.exists(self.os_db):
            return []
        try:
            conn = sqlite3.connect(self.os_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM os_log_items WHERE severity != 'INFO'
                ORDER BY collected_at DESC LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception:
            return []

    def _read_browser_stats(self) -> Dict:
        if not os.path.exists(self.browser_db):
            return {}
        try:
            conn = sqlite3.connect(self.browser_db)
            conn.row_factory = sqlite3.Row
            hist  = conn.execute("SELECT COUNT(*) FROM browser_history").fetchone()[0]
            hsus  = conn.execute("SELECT COUNT(*) FROM browser_history WHERE severity!='INFO'").fetchone()[0]
            cook  = conn.execute("SELECT COUNT(*) FROM browser_cookies").fetchone()[0]
            csens = conn.execute("SELECT COUNT(*) FROM browser_cookies WHERE is_sensitive=1").fetchone()[0]
            dl    = conn.execute("SELECT COUNT(*) FROM browser_downloads").fetchone()[0]
            dsus  = conn.execute("SELECT COUNT(*) FROM browser_downloads WHERE severity!='INFO'").fetchone()[0]
            conn.close()
            return {"history_total": hist, "history_suspicious": hsus,
                    "cookies_total": cook, "cookies_sensitive": csens,
                    "downloads_total": dl, "downloads_suspicious": dsus}
        except Exception:
            return {}

    def _read_browser_suspicious(self, limit: int = 20) -> List[Dict]:
        if not os.path.exists(self.browser_db):
            return []
        try:
            conn = sqlite3.connect(self.browser_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM browser_history WHERE severity != 'INFO'
                ORDER BY visit_time DESC LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception:
            return []

    def _read_solution_stats(self) -> Dict:
        if not os.path.exists(self.solution_db):
            return {}
        try:
            conn = sqlite3.connect(self.solution_db)
            conn.row_factory = sqlite3.Row
            total = conn.execute("SELECT COUNT(*) FROM solution_findings").fetchone()[0]
            crit  = conn.execute("SELECT COUNT(*) FROM solution_findings WHERE severity='CRITICAL'").fetchone()[0]
            high  = conn.execute("SELECT COUNT(*) FROM solution_findings WHERE severity='HIGH'").fetchone()[0]
            by_cat = {r[0]: r[1] for r in conn.execute(
                "SELECT category, COUNT(*) FROM solution_findings GROUP BY category ORDER BY 2 DESC")}
            by_sol = {r[0]: r[1] for r in conn.execute("""
                SELECT solution_name, COUNT(*) FROM solution_findings
                GROUP BY solution_name ORDER BY 2 DESC LIMIT 10""")}
            conn.close()
            return {"total_findings": total, "critical": crit, "high": high,
                    "by_category": by_cat, "top_solutions": by_sol}
        except Exception:
            return {}

    def _read_solution_findings(self, limit: int = 50) -> List[Dict]:
        if not os.path.exists(self.solution_db):
            return []
        try:
            conn = sqlite3.connect(self.solution_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM solution_findings
                WHERE severity IN ('CRITICAL','HIGH')
                ORDER BY severity, collected_at DESC LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception:
            return []

    def _read_scheduler_stats(self) -> Dict:
        if not os.path.exists(self.sched_db):
            return {}
        try:
            conn = sqlite3.connect(self.sched_db)
            conn.row_factory = sqlite3.Row
            total_runs = conn.execute("SELECT COUNT(*) FROM schedule_log").fetchone()[0]
            total_findings = conn.execute(
                "SELECT COALESCE(SUM(findings),0) FROM schedule_log"
            ).fetchone()[0]
            last = conn.execute(
                "SELECT completed_at FROM schedule_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            conn.close()
            return {"is_running": False,
                    "total_runs": total_runs,
                    "total_findings": total_findings,
                    "last_run": last[0] if last else "없음"}
        except Exception:
            return {}
