"""
html_report.py ─ 엔터프라이즈급 HTML 보안 진단 보고서

ISMS-P 심사 제출용 공식 보고서 수준의 레이아웃
KISA 47개 보안약점 컴플라이언스 매트릭스 포함
OWASP 2025 / CWE Top 25 2025 분포 차트
불변 감사 추적(Audit Trail) 섹션 포함
취약점 워크플로우(상태) 관리 패널
"""

import json
from datetime import datetime
from typing import List, Dict
from collections import defaultdict

from rules.taxonomy import KISA_47, KISA_CATEGORIES, OWASP_2025, CWE_TOP25_2025

TOOL_NAME = "NextSAST"
TOOL_VERSION = "2.0.0"


def _risk_label(score: int):
    if score >= 90: return ("안전", "#16a34a", "#dcfce7")
    if score >= 70: return ("양호", "#2563eb", "#dbeafe")
    if score >= 50: return ("주의", "#d97706", "#fef3c7")
    return ("위험", "#dc2626", "#fee2e2")


def _sev_style(sev):
    return {
        "CRITICAL": ("#fee2e2", "#dc2626", "#fca5a5"),
        "HIGH":     ("#fff7ed", "#ea580c", "#fed7aa"),
        "MEDIUM":   ("#fefce8", "#ca8a04", "#fef08a"),
        "LOW":      ("#eff6ff", "#2563eb", "#bfdbfe"),
        "INFO":     ("#f9fafb", "#6b7280", "#e5e7eb"),
    }.get(sev, ("#f9fafb", "#6b7280", "#e5e7eb"))


def _status_badge(status):
    m = {
        "OPEN":      ("🔴", "#dc2626", "미조치"),
        "REVIEWING": ("🟡", "#d97706", "검토중"),
        "TO_FIX":    ("🟠", "#ea580c", "조치예정"),
        "IGNORED":   ("⚪", "#6b7280", "예외처리"),
        "FIXED":     ("🟢", "#16a34a", "조치완료"),
    }
    ico, col, label = m.get(status, ("⚪", "#6b7280", status))
    return f'<span style="color:{col};font-weight:700;font-size:11px">{ico} {label}</span>'


def generate_html(meta: Dict, findings: List[Dict], stats: Dict, audit_rows: str = "") -> str:
    scan_date = meta.get("scan_date", datetime.now().isoformat())
    try:
        scan_date_fmt = datetime.fromisoformat(scan_date[:19]).strftime("%Y년 %m월 %d일 %H:%M:%S")
    except Exception:
        scan_date_fmt = scan_date

    sev = stats.get("by_severity", {})
    risk = stats.get("risk_score", 0)
    risk_label, risk_color, risk_bg = _risk_label(risk)
    total = stats.get("total_findings", 0)

    # ─ KISA 컴플라이언스 매트릭스 ─
    kisa_hit = {k: 0 for k in KISA_47}
    for f in findings:
        kc = f.get("kisa_code", "")
        if kc in kisa_hit:
            kisa_hit[kc] += 1

    kisa_matrix_rows = ""
    for cat_id, cat_name in KISA_CATEGORIES.items():
        items = [(code, info) for code, info in KISA_47.items() if info["category"] == cat_id]
        first = True
        for code, info in items:
            cnt = kisa_hit.get(code, 0)
            status_icon = "🔴" if cnt > 0 else "✅"
            row_bg = "#fff7ed" if cnt > 0 else "#f0fdf4"
            if first:
                kisa_matrix_rows += f"""<tr style="background:{row_bg}">
                  <td rowspan="{len(items)}" style="font-weight:700;font-size:12px;background:#1e293b;color:white;text-align:center;writing-mode:vertical-rl;padding:8px 4px">{cat_name}</td>
                  <td style="font-family:monospace;font-size:11px;color:#6d28d9;font-weight:700">{code}</td>
                  <td style="font-size:12px">{info['name']}</td>
                  <td style="font-size:11px;color:#6b7280">{info['cwe']}</td>
                  <td style="text-align:center">{status_icon}</td>
                  <td style="text-align:center;font-weight:700;color:{'#dc2626' if cnt>0 else '#16a34a'}">{cnt}</td>
                </tr>"""
                first = False
            else:
                kisa_matrix_rows += f"""<tr style="background:{row_bg}">
                  <td style="font-family:monospace;font-size:11px;color:#6d28d9;font-weight:700">{code}</td>
                  <td style="font-size:12px">{info['name']}</td>
                  <td style="font-size:11px;color:#6b7280">{info['cwe']}</td>
                  <td style="text-align:center">{status_icon}</td>
                  <td style="text-align:center;font-weight:700;color:{'#dc2626' if cnt>0 else '#16a34a'}">{cnt}</td>
                </tr>"""

    # ─ OWASP 2025 분포 ─
    owasp_hit = defaultdict(int)
    for f in findings:
        key = f.get("owasp_2025", "").split(" - ")[0]
        if key:
            owasp_hit[key] += 1

    owasp_rows = ""
    for code, info in OWASP_2025.items():
        cnt = owasp_hit.get(code, 0)
        bar_w = min(cnt * 15, 100)
        risk_c = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#ca8a04"}.get(info["risk"], "#6b7280")
        owasp_rows += f"""<tr>
          <td style="font-family:monospace;font-size:11px;color:{risk_c};font-weight:700;white-space:nowrap">{code}</td>
          <td style="font-size:11px;max-width:200px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">{info['name']}</td>
          <td>
            <div style="background:#e2e8f0;border-radius:4px;height:8px;min-width:100px">
              <div style="background:{risk_c};width:{max(bar_w,cnt*5)}%;height:8px;border-radius:4px;min-width:{'4px' if cnt>0 else '0'}"></div>
            </div>
          </td>
          <td style="text-align:center;font-weight:700;color:{risk_c if cnt>0 else '#6b7280'}">{cnt}</td>
        </tr>"""

    # ─ CWE Top 25 분포 ─
    cwe_hit = defaultdict(int)
    for f in findings:
        for c in (f.get("cwe_ids") or []):
            cwe_hit[c] += 1

    cwe_rows = ""
    for cwe_id, info in list(CWE_TOP25_2025.items())[:15]:
        cnt = cwe_hit.get(cwe_id, 0)
        on_cusp = info.get("on_cusp", False)
        cusp_badge = '<span style="font-size:9px;background:#ede9fe;color:#6d28d9;padding:1px 5px;border-radius:3px;margin-left:4px">On-Cusp</span>' if on_cusp else ""
        cwe_rows += f"""<tr>
          <td style="font-size:11px;font-weight:700">#{info['rank']}</td>
          <td><a href="https://cwe.mitre.org/data/definitions/{cwe_id.replace('CWE-','')}.html" target="_blank" style="font-family:monospace;font-size:11px;color:#7c3aed;text-decoration:none">{cwe_id}</a>{cusp_badge}</td>
          <td style="font-size:11px">{info['name']}</td>
          <td style="text-align:center;font-weight:700;color:{'#dc2626' if cnt>0 else '#94a3b8'}">{cnt}</td>
        </tr>"""

    # ─ Finding 상세 행 ─
    finding_rows = ""
    if not findings:
        finding_rows = '<tr><td colspan="8" style="text-align:center;padding:48px;color:#6b7280;font-size:14px">✅ 탐지된 취약점이 없습니다</td></tr>'
    else:
        for i, f in enumerate(findings, 1):
            sev_key = f.get("severity", "INFO")
            bg, color, badge_bg = _sev_style(sev_key)
            cwe_links = " ".join(
                f'<a href="https://cwe.mitre.org/data/definitions/{c.replace("CWE-","")}.html" target="_blank" style="background:#ede9fe;color:#6d28d9;padding:2px 7px;border-radius:4px;font-size:10px;font-weight:700;text-decoration:none;margin:1px">{c}</a>'
                for c in (f.get("cwe_ids") or [])
            )
            tier_badge = f'<span style="background:{"#dbeafe" if f.get("engine_tier","").startswith("L1") else "#fef3c7"};color:{"#1d4ed8" if f.get("engine_tier","").startswith("L1") else "#92400e"};padding:1px 7px;border-radius:3px;font-size:10px;font-weight:700">{f.get("engine_tier","L1")}</span>'
            taint_html = ""
            if f.get("taint_path"):
                tp = f["taint_path"]
                taint_html = f'<div style="margin-top:6px;font-size:10px;color:#6b7280"><b>테인트 경로:</b> {" → ".join(tp[:3])}</div>'
            fp = f.get("filepath", "")
            fp_short = ("..." + fp[-50:]) if len(fp) > 53 else fp
            lc = (f.get("line_content") or "").replace("<", "&lt;").replace(">", "&gt;")
            owasp_short = (f.get("owasp_2025") or "").replace("2025 - ", "")
            refs = "".join(f'<a href="{r}" target="_blank" style="font-size:10px;color:#2563eb;text-decoration:none;display:block">🔗 {r[:60]}...</a>' for r in (f.get("references") or [])[:2])

            finding_rows += f"""
            <tr class="frow" data-sev="{sev_key}" data-kisa="{f.get('kisa_code','')}" data-owasp="{f.get('owasp_2025','').split(':')[0]}" style="background:{bg};border-bottom:1px solid #e2e8f0">
              <td style="text-align:center;padding:10px 8px">
                <div style="width:26px;height:26px;background:#e2e8f0;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;color:#475569;margin:auto">{i}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top">
                <span style="background:{badge_bg};color:{color};border:1px solid {color};padding:3px 10px;border-radius:50px;font-size:11px;font-weight:800;white-space:nowrap">{sev_key}</span>
                <div style="margin-top:4px">{tier_badge}</div>
                <div style="margin-top:4px;font-size:10px;color:#94a3b8">CVSS {f.get('cvss_base',0)}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top">
                <div style="font-family:monospace;font-size:10px;color:#7c3aed;font-weight:700">{f.get('rule_id','')[:35]}</div>
                <div style="font-size:12px;font-weight:700;color:#0f172a;margin-top:2px">{f.get('kisa_code','')} {f.get('kisa_category','')}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top">
                <div style="font-family:monospace;font-size:10px;color:#475569" title="{fp}">{fp_short}</div>
                <div style="font-size:11px;color:#2563eb;font-weight:600;margin-top:2px">Line {f.get('line',0)}</div>
                <div style="margin-top:5px;background:#0f172a;border-radius:6px;padding:5px 8px;max-width:280px">
                  <code style="font-family:monospace;font-size:10px;color:#a5f3fc;word-break:break-all;white-space:pre-wrap">{lc[:100]}</code>
                </div>
              </td>
              <td style="padding:10px 8px;vertical-align:top;max-width:300px">
                <div style="font-size:11px;color:#0f172a;line-height:1.5">{f.get('message','')[:150]}</div>
                <div style="margin-top:6px;background:#f0fdf4;border-radius:6px;padding:6px 8px;font-size:11px;color:#166534">💡 {f.get('fix_guide','')[:120]}</div>
                {taint_html}
                <div style="margin-top:4px">{refs}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top">
                {cwe_links}
                <div style="margin-top:4px;font-size:10px;color:#475569;font-weight:600">{owasp_short[:30]}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top;font-size:11px">
                <div style="font-family:monospace;font-size:10px;color:#6d28d9;font-weight:700">{f.get('isms_p_control','')}</div>
                <div style="font-size:10px;color:#6b7280;margin-top:2px">{f.get('language','')}</div>
              </td>
              <td style="padding:10px 8px;vertical-align:top;text-align:center">
                {_status_badge(f.get('status','OPEN'))}
              </td>
            </tr>"""

    # ─ 차트 데이터 ─
    chart_data = json.dumps({
        "sev_labels": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        "sev_data": [sev.get("CRITICAL",0), sev.get("HIGH",0), sev.get("MEDIUM",0), sev.get("LOW",0), sev.get("INFO",0)],
        "sev_colors": ["#dc2626","#ea580c","#ca8a04","#2563eb","#6b7280"],
        "owasp_labels": list(stats.get("by_owasp_2025", {}).keys()),
        "owasp_data":   list(stats.get("by_owasp_2025", {}).values()),
        "kisa_labels":  list(stats.get("by_kisa", {}).keys()),
        "kisa_data":    list(stats.get("by_kisa", {}).values()),
    })

    kisa_covered = sum(1 for v in kisa_hit.values() if v > 0)
    kisa_total = len(KISA_47)
    compliance_pct = round((kisa_total - kisa_covered) / kisa_total * 100) if kisa_total else 0

    # ─ audit rows ─
    audit_section = ""
    if audit_rows:
        audit_section = f"""
        <div style="margin-bottom:24px">
          <div style="font-size:15px;font-weight:700;margin-bottom:12px;display:flex;align-items:center;gap:8px">
            🔐 불변 감사 추적 (Immutable Audit Trail)
            <span style="font-size:11px;background:#dcfce7;color:#166534;padding:3px 10px;border-radius:50px;font-weight:600">SHA-256 해시 체인 무결성 보장</span>
          </div>
          <div style="overflow:auto;border-radius:8px;border:1px solid #e2e8f0;box-shadow:0 2px 8px rgba(0,0,0,0.05)">
            <table style="width:100%;border-collapse:collapse">
              <thead>
                <tr style="background:#1e293b;color:white">
                  <th style="padding:10px;font-size:11px;text-align:left">SEQ</th>
                  <th style="padding:10px;font-size:11px;text-align:left">일시</th>
                  <th style="padding:10px;font-size:11px;text-align:left">이벤트</th>
                  <th style="padding:10px;font-size:11px;text-align:left">행위자</th>
                  <th style="padding:10px;font-size:11px;text-align:left">내용</th>
                  <th style="padding:10px;font-size:11px;text-align:left">항목해시</th>
                </tr>
              </thead>
              <tbody>{audit_rows}</tbody>
            </table>
          </div>
          <div style="font-size:11px;color:#6b7280;margin-top:6px">CC인증 보안요구사항 - 위변조 불가 감사 로그 (전자정부법 제45조)</div>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>NextSAST 소스코드 보안취약점 진단 보고서 v{TOOL_VERSION}</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
@import url('https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@300;400;500;600;700;900&family=JetBrains+Mono:wght@400;600;700&display=swap');
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
:root{{
  --bg:#f1f5f9;--surface:#fff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;
  --accent:#0f172a;--blue:#2563eb;--radius:10px;--shadow:0 2px 12px rgba(0,0,0,.07);
}}
body{{font-family:'Noto Sans KR',sans-serif;background:var(--bg);color:var(--text);font-size:13px;line-height:1.6}}
.header{{
  background:linear-gradient(135deg,#020617 0%,#0f172a 40%,#1e3a5f 70%,#1e40af 100%);
  color:white;padding:40px;position:relative;overflow:hidden
}}
.header::after{{
  content:'';position:absolute;inset:0;
  background:url("data:image/svg+xml,%3Csvg width='100' height='100' viewBox='0 0 100 100' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='M11 18c3.866 0 7-3.134 7-7s-3.134-7-7-7-7 3.134-7 7 3.134 7 7 7zm48 25c3.866 0 7-3.134 7-7s-3.134-7-7-7-7 3.134-7 7 3.134 7 7 7zm-43-7c1.657 0 3-1.343 3-3s-1.343-3-3-3-3 1.343-3 3 1.343 3 3 3zm63 31c1.657 0 3-1.343 3-3s-1.343-3-3-3-3 1.343-3 3 1.343 3 3 3z' fill='%23ffffff' fill-opacity='0.04' fill-rule='evenodd'/%3E%3C/svg%3E");
  pointer-events:none
}}
.header-inner{{position:relative;z-index:1;max-width:1440px;margin:0 auto}}
.cert-badge{{
  display:inline-flex;align-items:center;gap:6px;
  background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.2);
  padding:5px 14px;border-radius:50px;font-size:11px;margin-bottom:12px
}}
.h-title{{font-size:28px;font-weight:900;letter-spacing:-.5px;margin-bottom:4px}}
.h-sub{{font-size:13px;opacity:.7;margin-bottom:20px;line-height:1.6}}
.h-meta{{display:flex;flex-wrap:wrap;gap:24px;padding-top:20px;border-top:1px solid rgba(255,255,255,.15)}}
.h-mi{{display:flex;flex-direction:column;gap:2px}}
.h-ml{{font-size:10px;opacity:.6;text-transform:uppercase;letter-spacing:1px}}
.h-mv{{font-size:13px;font-weight:700}}
.main{{max-width:1440px;margin:0 auto;padding:28px 20px}}
.card{{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px;box-shadow:var(--shadow)}}
.ct{{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--border)}}
.g3{{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;margin-bottom:20px}}
.g4{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}}
.g2{{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:20px}}
@media(max-width:900px){{.g3,.g4,.g2{{grid-template-columns:1fr}}}}
.risk-num{{font-size:68px;font-weight:900;line-height:1;color:{risk_color}}}
.risk-lbl{{font-size:20px;font-weight:800;color:{risk_color};margin-top:4px}}
.risk-sub{{font-size:11px;color:var(--muted);margin-top:6px}}
.sev-card{{text-align:center;padding:14px 8px;border-radius:8px;border:1px solid}}
.sev-count{{font-size:30px;font-weight:900}}
.filter-bar{{display:flex;flex-wrap:wrap;align-items:center;gap:8px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:12px 18px;margin-bottom:14px;box-shadow:var(--shadow)}}
.fb{{padding:5px 13px;border-radius:50px;border:1px solid var(--border);background:white;cursor:pointer;font-size:11px;font-weight:600;transition:all .15s;font-family:inherit}}
.fb:hover{{background:#f1f5f9}}
.fb.active{{background:#0f172a;color:white;border-color:#0f172a}}
.search{{margin-left:auto;padding:6px 14px;border:1px solid var(--border);border-radius:50px;font-size:12px;outline:none;font-family:inherit;width:200px}}
.search:focus{{border-color:var(--blue);box-shadow:0 0 0 3px rgba(37,99,235,.1)}}
.results-card{{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;box-shadow:var(--shadow);margin-bottom:20px}}
.rh{{display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--border);background:#f8fafc}}
.rt{{font-size:14px;font-weight:700}}
.rc{{background:#0f172a;color:white;padding:3px 12px;border-radius:50px;font-size:12px;font-weight:700}}
table{{width:100%;border-collapse:collapse}}
thead tr{{background:#1e293b;color:white}}
thead th{{padding:10px 12px;text-align:left;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.8px;white-space:nowrap}}
.frow.hidden{{display:none}}
.legal{{background:#fffbeb;border:1px solid #fde68a;border-radius:var(--radius);padding:18px 22px;margin-top:20px;font-size:11px;color:#78350f;line-height:1.8}}
.footer{{background:#0f172a;color:#64748b;text-align:center;padding:20px;font-size:11px;line-height:1.8;margin-top:32px}}
.kisa-tbl td,.kisa-tbl th{{padding:7px 10px;border:1px solid #e2e8f0;font-size:12px}}
.kisa-tbl th{{background:#1e293b;color:white;font-size:11px}}
</style>
</head>
<body>
<!-- ═══════════ 헤더 ═══════════ -->
<div class="header">
  <div class="header-inner">
    <div class="cert-badge">🛡️ NextSAST v{TOOL_VERSION} — 엔터프라이즈 SAST 플랫폼</div>
    <div class="h-title">소스코드 보안취약점 진단 공식 보고서</div>
    <div class="h-sub">
      KISA 소프트웨어 개발보안 47개 보안약점 · OWASP Top 10 2025 · CWE/SANS Top 25 2025 (CISA+MITRE)<br>
      행안부 SW 개발보안 가이드 2022 · ISMS-P 통제항목 2.9.4 · OASIS SARIF 2.1.0 · L1+L2 하이브리드 분석 엔진
    </div>
    <div class="h-meta">
      <div class="h-mi"><div class="h-ml">진단 일시</div><div class="h-mv">{scan_date_fmt}</div></div>
      <div class="h-mi"><div class="h-ml">진단 경로</div><div class="h-mv">{meta.get("target_path","")}</div></div>
      <div class="h-mi"><div class="h-ml">분석 파일</div><div class="h-mv">{stats.get("files_scanned",0)}개</div></div>
      <div class="h-mi"><div class="h-ml">탐지 취약점</div><div class="h-mv">{total}건</div></div>
      <div class="h-mi"><div class="h-ml">L1 탐지</div><div class="h-mv">{stats.get("l1_count",0)}건</div></div>
      <div class="h-mi"><div class="h-ml">L2 테인트추적</div><div class="h-mv">{stats.get("l2_count",0)}건</div></div>
      <div class="h-mi"><div class="h-ml">분석 시간</div><div class="h-mv">{stats.get("elapsed_seconds",0)}초</div></div>
    </div>
  </div>
</div>

<div class="main">
<!-- ═══════════ 종합 지표 ═══════════ -->
<div class="g4">
  <div class="card" style="grid-column:span 1">
    <div class="ct">📊 종합 위험도</div>
    <div style="text-align:center;padding:8px 0">
      <div class="risk-num">{risk}</div>
      <div class="risk-lbl">{risk_label}</div>
      <div class="risk-sub">점수 낮을수록 위험 (0-100)</div>
      <div style="margin-top:12px;background:#e2e8f0;border-radius:50px;height:8px">
        <div style="background:{risk_color};width:{risk}%;height:8px;border-radius:50px;transition:width 1s"></div>
      </div>
    </div>
  </div>
  <div class="card" style="grid-column:span 3">
    <div class="ct">🎯 심각도별 취약점 현황 (CVSS v3.1 기준)</div>
    <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:10px">
      {''.join(f'''<div class="sev-card" style="background:{_sev_style(s)[0]};border-color:{_sev_style(s)[2]}">
        <div class="sev-count" style="color:{_sev_style(s)[1]}">{sev.get(s,0)}</div>
        <div style="font-size:11px;font-weight:700;color:{_sev_style(s)[1]};margin-top:4px">{s}</div>
      </div>''' for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"])}
    </div>
  </div>
</div>

<!-- ═══════════ 차트 섹션 ═══════════ -->
<div class="g3">
  <div class="card">
    <div class="ct">📈 심각도 분포</div>
    <canvas id="sevChart" height="220"></canvas>
  </div>
  <div class="card">
    <div class="ct">🌐 OWASP Top 10 2025 분포</div>
    <div style="overflow:auto;max-height:250px">
      <table style="width:100%"><tbody>{owasp_rows}</tbody></table>
    </div>
  </div>
  <div class="card">
    <div class="ct">🔬 CWE Top 25 2025 (CISA+MITRE)</div>
    <div style="overflow:auto;max-height:250px">
      <table style="width:100%">
        <thead><tr style="background:#f8fafc">
          <th style="font-size:10px;text-align:left;padding:5px">순위</th>
          <th style="font-size:10px;text-align:left;padding:5px">CWE</th>
          <th style="font-size:10px;text-align:left;padding:5px">약점명</th>
          <th style="font-size:10px;text-align:center;padding:5px">탐지</th>
        </tr></thead>
        <tbody>{cwe_rows}</tbody>
      </table>
    </div>
  </div>
</div>

<!-- ═══════════ KISA 47개 컴플라이언스 매트릭스 ═══════════ -->
<div class="card" style="margin-bottom:20px">
  <div class="ct">🇰🇷 KISA 47개 보안약점 컴플라이언스 매트릭스 (행안부 소프트웨어 개발보안 가이드 2022)</div>
  <div style="display:flex;gap:16px;margin-bottom:12px;align-items:center">
    <div style="font-size:13px;font-weight:700">준수율</div>
    <div style="flex:1;background:#e2e8f0;border-radius:50px;height:10px;max-width:300px">
      <div style="background:#16a34a;width:{compliance_pct}%;height:10px;border-radius:50px"></div>
    </div>
    <div style="font-size:13px;font-weight:700;color:#16a34a">{compliance_pct}%</div>
    <div style="font-size:12px;color:#6b7280">({kisa_total - kisa_covered}/{kisa_total} 항목 미탐지)</div>
    <div style="font-size:11px;background:#fee2e2;color:#dc2626;padding:3px 10px;border-radius:50px">🔴 탐지됨: {kisa_covered}개</div>
    <div style="font-size:11px;background:#dcfce7;color:#16a34a;padding:3px 10px;border-radius:50px">✅ 미탐지: {kisa_total - kisa_covered}개</div>
  </div>
  <div style="overflow:auto;max-height:400px;border-radius:8px;border:1px solid #e2e8f0">
    <table class="kisa-tbl" style="width:100%">
      <thead>
        <tr>
          <th style="width:100px">대분류</th>
          <th style="width:110px">보안약점 코드</th>
          <th>보안약점명</th>
          <th style="width:90px">관련 CWE</th>
          <th style="width:60px">탐지여부</th>
          <th style="width:60px">탐지 건수</th>
        </tr>
      </thead>
      <tbody>{kisa_matrix_rows}</tbody>
    </table>
  </div>
</div>

<!-- ═══════════ 감사 추적 ═══════════ -->
{audit_section}

<!-- ═══════════ 취약점 상세 목록 ═══════════ -->
<div class="filter-bar">
  <span style="font-size:12px;font-weight:700;color:var(--muted)">심각도:</span>
  <button class="fb active" onclick="filterBy('sev','ALL',this)">전체 ({total})</button>
  {''.join(f'<button class="fb" onclick="filterBy(\'sev\',\'{s}\',this)">{s} ({sev.get(s,0)})</button>' for s in ["CRITICAL","HIGH","MEDIUM","LOW"] if sev.get(s,0)>0)}
  <span style="font-size:12px;font-weight:700;color:var(--muted);margin-left:8px">엔진:</span>
  <button class="fb" onclick="filterBy('tier','L1',this)">L1 신속</button>
  <button class="fb" onclick="filterBy('tier','L2',this)">L2 심층</button>
  <button class="fb" onclick="filterBy('status','OPEN',this)">미조치</button>
  <input type="text" class="search" placeholder="🔍 파일명 / KISA / CWE 검색..." oninput="searchRows(this.value)">
  <button class="fb" onclick="window.print()" style="margin-left:4px">🖨 인쇄/PDF</button>
</div>

<div class="results-card">
  <div class="rh">
    <div class="rt">🔍 취약점 상세 목록 (ISMS-P 2.9.4 증적 자료)</div>
    <div class="rc" id="cnt">{total}건</div>
  </div>
  <div style="overflow-x:auto">
    <table>
      <thead>
        <tr>
          <th style="width:44px">#</th>
          <th style="width:90px">심각도/엔진</th>
          <th style="width:180px">규칙 ID / KISA 분류</th>
          <th style="width:240px">파일 위치 / 코드</th>
          <th>메시지 / 권고 조치 / 테인트 경로</th>
          <th style="width:160px">CWE / OWASP 2025</th>
          <th style="width:90px">ISMS-P</th>
          <th style="width:80px">상태</th>
        </tr>
      </thead>
      <tbody id="tbody">{finding_rows}</tbody>
    </table>
  </div>
</div>

<!-- ═══════════ 참조 기준 ═══════════ -->
<div class="card" style="margin-bottom:20px">
  <div class="ct">📚 참조 기준 · 법적 근거</div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px">
    {''.join(f"""<div style="padding:12px;border:1px solid #e2e8f0;border-radius:8px;display:flex;gap:10px">
      <div style="font-size:20px">{ico}</div>
      <div><div style="font-size:12px;font-weight:700">{name}</div><div style="font-size:11px;color:#6b7280">{desc}</div></div>
    </div>""" for ico, name, desc in [
        ("🏛️","KISA 47개 보안약점","행정안전부·KISA 소프트웨어 개발보안 가이드 2022 (전자정부법 제45조)"),
        ("🌐","OWASP Top 10 2025","175,000+ CVE 기반 근본원인(Root-Cause) 재편 — 글로벌 웹 보안 최고 권위"),
        ("🔬","CWE Top 25 2025","CISA+MITRE 공동 발표 — On-the-Cusp(26-40위) 포함 포괄 탐지"),
        ("📋","ISMS-P 통제항목 2.9.4","정보보호 및 개인정보보호 관리체계 — 인증 심사 증적 자료 자동 생성"),
        ("🔐","CC인증 보안요구사항","IT보안인증사무국 공통평가기준 — SHA-256 감사 로그 무결성 보장"),
        ("📄","OASIS SARIF 2.1.0","국제 표준 정적 분석 결과 포맷 — GitHub/Azure DevOps 연동"),
    ])}
  </div>
</div>

<!-- ═══════════ 법적 고지 ═══════════ -->
<div class="legal">
  <div style="font-weight:800;font-size:13px;margin-bottom:8px">⚖️ 법적 고지 및 컴플라이언스 면책사항</div>
  <p>본 보고서는 NextSAST 소스코드 보안취약점 자동진단 시스템에 의해 생성된 <strong>정적 분석(SAST)</strong> 결과입니다. 탐지 결과는 <strong>오탐(False Positive)</strong> 및 <strong>미탐(False Negative)</strong>이 포함될 수 있으며, 최종 보안 진단 결과의 법적 효력은 전문 보안 전문가의 검토와 함께 인정됩니다.</p>
  <p style="margin-top:6px">본 도구는 <strong>전자정부법 제45조</strong>(정보시스템 보안조치), <strong>정보통신망법 제48조</strong>, <strong>개인정보보호법 제29조</strong>(안전조치의무), <strong>소프트웨어진흥법 제48조</strong>(SW 품질인증)의 요건 충족을 위한 공식 증빙 참고 자료로 활용됩니다. 공공기관 납품·CC인증 효력은 IT보안인증사무국의 공통평가기준(CC인증) 획득 후 발생합니다.</p>
</div>
</div>

<!-- ═══════════ 푸터 ═══════════ -->
<div class="footer">
  <div>NextSAST v{TOOL_VERSION} — 소스코드 보안취약점 자동진단 시스템 (엔터프라이즈 에디션)</div>
  <div>KISA 47개 보안약점 | OWASP Top 10 2025 | CWE Top 25 2025 (CISA+MITRE) | ISMS-P 2.9.4 | CC인증 설계 기준 | SARIF 2.1.0</div>
  <div style="margin-top:4px">L1 Semgrep-inspired + L2 CodeQL-inspired 하이브리드 듀얼 엔진 · SHA-256 불변 감사 추적</div>
  <div style="margin-top:2px">생성: {scan_date_fmt}</div>
</div>

<script>
const CD = {chart_data};

// 심각도 도넛 차트
const ctx = document.getElementById('sevChart').getContext('2d');
new Chart(ctx,{{
  type:'doughnut',
  data:{{labels:CD.sev_labels,datasets:[{{data:CD.sev_data,backgroundColor:CD.sev_colors,borderWidth:2,borderColor:'#fff'}}]}},
  options:{{responsive:true,plugins:{{legend:{{position:'bottom',labels:{{font:{{size:11}},padding:8}}}}}},cutout:'60%'}}
}});

// 필터 기능
function filterBy(attr, val, btn) {{
  document.querySelectorAll('.fb').forEach(b=>b.classList.remove('active'));
  btn.classList.add('active');
  const rows = document.querySelectorAll('.frow');
  let cnt = 0;
  rows.forEach(r => {{
    let show = true;
    if(val !== 'ALL') {{
      if(attr === 'sev') show = r.dataset.sev === val;
      else if(attr === 'tier') show = r.innerHTML.includes('>' + val);
      else if(attr === 'status') show = r.innerHTML.includes(val === 'OPEN' ? '미조치' : '');
    }}
    r.classList.toggle('hidden', !show);
    if(show) cnt++;
  }});
  document.getElementById('cnt').textContent = cnt + '건';
}}

function searchRows(q) {{
  const rows = document.querySelectorAll('.frow');
  let cnt = 0;
  rows.forEach(r => {{
    const match = !q || r.textContent.toLowerCase().includes(q.toLowerCase());
    r.classList.toggle('hidden', !match);
    if(match) cnt++;
  }});
  document.getElementById('cnt').textContent = cnt + '건';
}}
</script>
</body>
</html>"""


def save_html(meta: Dict, findings: List[Dict], stats: Dict,
              path: str, audit_rows: str = ""):
    html = generate_html(meta, findings, stats, audit_rows)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
