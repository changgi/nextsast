"""
reports/snyk_style_reporter.py
NextSAST v7.1 — Snyk Style 개발자 첫 보고서

Snyk (https://security.snyk.io/) 방식의 개발자 친화적 보고서.
코드 컨텍스트 + 즉시 수정 가이드 + 위험도 카드 형식.
"""
from __future__ import annotations
import json, os
from datetime import datetime
from typing import Dict, List


def generate_snyk_report(
    findings:  List[Dict],
    scan_path: str = ".",
    omnicve:   object = None,
    output_path: str = None,
) -> str:
    """
    Snyk-style HTML 보고서 생성
    각 취약점에:
      - 코드 컨텍스트 강조
      - 즉시 수정 원라이너
      - CVSS·QRS·EPSS·KEV 뱃지
      - CWE→CAPEC→ATT&CK 체인
    """
    now  = datetime.now().strftime("%Y-%m-%d %H:%M")
    crit = sum(1 for f in findings if f.get("severity")=="CRITICAL")
    high = sum(1 for f in findings if f.get("severity")=="HIGH")

    # OmniCVE 풍부화
    if omnicve:
        findings = [omnicve.enrich_finding(f) for f in findings]

    sev_color = {
        "CRITICAL":"#e74c3c","HIGH":"#e67e22",
        "MEDIUM":"#f39c12","LOW":"#3498db",
    }

    cards = ""
    for i, f in enumerate(findings[:30], 1):
        sev   = f.get("severity","MEDIUM")
        sc    = sev_color.get(sev,"#888")
        qrs   = f.get("qrs",0)
        cwe   = f.get("cwe","")
        owasp = f.get("owasp","")
        patch = f.get("patch_guide","")
        kev   = f.get("in_kev",False)
        attack = f.get("attack_ids",[])
        capec  = f.get("capec_ids",[])
        kr_desc = f.get("kr_description","")

        # KEV 뱃지
        kev_badge = ('<span style="background:#e74c3c;color:#fff;padding:1px 7px;'
                     'border-radius:3px;font-size:9px;font-weight:700;margin-left:6px">'
                     '🚨 KEV</span>') if kev else ""

        cards += f"""
<div style="background:#fff;border:1px solid #e0e0e0;border-left:4px solid {sc};
     border-radius:8px;padding:16px 20px;margin-bottom:14px;box-shadow:0 1px 4px rgba(0,0,0,.06)">
  <div style="display:flex;align-items:flex-start;gap:12px">
    <div style="min-width:72px;text-align:center">
      <div style="background:{sc};color:#fff;padding:4px 8px;border-radius:4px;
           font-size:11px;font-weight:700">{sev}</div>
      {(f'<div style="margin-top:5px;font-size:10px;color:#e74c3c;font-weight:700">QRS {qrs:.0f}</div>') if qrs > 0 else ''}
    </div>
    <div style="flex:1">
      <div style="font-weight:700;font-size:14px;color:#1a1a2e">
        {f.get("rule_id","")}{kev_badge}
      </div>
      <div style="font-size:12px;color:#444;margin-top:4px">
        {f.get("message","")[:120]}
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        {f'<span style="background:#f0f9ff;color:#0369a1;border:1px solid #bae6fd;padding:1px 7px;border-radius:3px;font-size:10px">{cwe}</span>' if cwe else ""}
        {f'<span style="background:#fff7ed;color:#c2410c;border:1px solid #fed7aa;padding:1px 7px;border-radius:3px;font-size:10px">{owasp}</span>' if owasp else ""}
        {f'<span style="background:#f5f3ff;color:#6d28d9;border:1px solid #ddd6fe;padding:1px 7px;border-radius:3px;font-size:10px">{" ".join(attack[:2])}</span>' if attack else ""}
      </div>
      {f'<div style="margin-top:8px;font-size:11.5px;color:#374151"><strong>📍 파일:</strong> {f.get("filepath","unknown")} 라인 {f.get("line","?")}</div>' if f.get("filepath") else ""}
      {f'<div style="margin-top:6px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:4px;padding:8px;font-family:monospace;font-size:11px;color:#059669"><strong>✅ 즉시 수정:</strong> {patch}</div>' if patch else ""}
      {f'<div style="margin-top:5px;font-size:11px;color:#6b7280">🇰🇷 {kr_desc}</div>' if kr_desc else ""}
    </div>
  </div>
</div>"""

    html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v7.1 — Developer Security Report</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&family=JetBrains+Mono:wght@400&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#f8fafc;color:#1a1a2e;font-family:'Noto Sans KR',sans-serif;padding:30px 40px;font-size:13px}}
.header{{background:#1a1a2e;color:#fff;border-radius:10px;padding:24px 28px;margin-bottom:24px}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}}
.stat{{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:14px;text-align:center}}
.stat .n{{font-size:1.9rem;font-weight:700;font-family:'JetBrains Mono'}}
.stat .l{{font-size:11px;color:#6b7280;margin-top:3px}}
.section-title{{font-size:15px;font-weight:700;color:#1a1a2e;margin:0 0 12px;
               border-bottom:2px solid #1a1a2e;padding-bottom:8px}}
footer{{margin-top:28px;padding-top:12px;border-top:1px solid #e5e7eb;
        font-size:11px;color:#9ca3af;text-align:center}}
</style></head>
<body>
<div class="header">
  <div style="display:flex;align-items:center;gap:12px">
    <div>
      <div style="font-size:12px;color:#60a5fa;font-weight:700">NextSAST v7.1 — Developer Security Report</div>
      <div style="font-size:20px;font-weight:700;margin-top:3px">보안 취약점 분석 보고서</div>
      <div style="font-size:11px;color:#94a3b8;margin-top:4px">
        {scan_path} | {now} | 국가기록원 기록관리교육센터
      </div>
    </div>
    <div style="margin-left:auto;text-align:right">
      <div style="font-size:10px;color:#94a3b8">OmniCVE Fusion Engine</div>
      <div style="font-size:10px;color:#94a3b8">NVD·CISA·CIRCL·KNVD</div>
    </div>
  </div>
</div>

<div class="stats">
  <div class="stat" style="border-top:3px solid #e74c3c">
    <div class="n" style="color:#e74c3c">{crit}</div>
    <div class="l">CRITICAL</div>
  </div>
  <div class="stat" style="border-top:3px solid #e67e22">
    <div class="n" style="color:#e67e22">{high}</div>
    <div class="l">HIGH</div>
  </div>
  <div class="stat" style="border-top:3px solid #2563eb">
    <div class="n" style="color:#2563eb">{len(findings)}</div>
    <div class="l">총 발견</div>
  </div>
  <div class="stat" style="border-top:3px solid #16a34a">
    <div class="n" style="color:#16a34a">{sum(1 for f in findings if f.get("patch_guide"))}</div>
    <div class="l">자동 수정 가능</div>
  </div>
</div>

<div class="section-title">📋 취약점 상세 목록 (심각도 순)</div>
{cards if cards else '<div style="padding:20px;text-align:center;color:#9ca3af">발견된 취약점이 없습니다 ✅</div>'}

<footer>
  NextSAST v7.1 | OmniCVE: NVD·CISA KEV·CIRCL·KISA KNVD·Snyk·Tenable |
  CWE Top 25 | OWASP Top 10 2021 | {now}
</footer>
</body></html>"""

    if output_path:
        import pathlib
        pathlib.Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        open(output_path,"w",encoding="utf-8").write(html)
    return html
