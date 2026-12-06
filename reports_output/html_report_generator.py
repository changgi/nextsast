"""
reports_output/html_report_generator.py — NextSAST v7.1 HTML 점검 결과 산출물 생성기

스캔 결과를 전문적인 HTML 리포트로 출력:
  - 대시보드 (전체 요약)
  - 에이전트별 결과
  - 도구별 결과
  - ISMS-P 매핑 현황
  - CVE 현황
  - 수행 로그 타임라인
  - 취약점 상세 목록
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Dict, List, Optional, Any


# ── HTML 템플릿 기반 색상/스타일 ──────────────────────────────────────────────
_SEV_COLOR = {
    "CRITICAL": ("#ff3b5c", "#3a0010"),
    "HIGH":     ("#ff6b35", "#3a1500"),
    "MEDIUM":   ("#ffd700", "#3a3000"),
    "LOW":      ("#00d4ff", "#003040"),
    "INFO":     ("#94a3b8", "#1e293b"),
}

_SEV_ICON = {
    "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
    "LOW": "🔵", "INFO": "⚪",
}


class HTMLReportGenerator:
    """점검 결과 HTML 산출물 생성기"""

    def generate(self,
                 scan_result: Dict,
                 log_summary: Dict,
                 output_path: str,
                 title: str = "NextSAST v7.1 점검 결과") -> str:
        """
        전체 HTML 리포트 생성

        Args:
            scan_result: 스캔 결과 딕셔너리
            log_summary: 로그 요약 딕셔너리
            output_path: 출력 파일 경로
            title:       리포트 제목
        Returns:
            생성된 파일 경로
        """
        html = self._build_html(scan_result, log_summary, title)
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return output_path

    def _build_html(self, result: Dict, log_sum: Dict, title: str) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        findings = result.get("findings", [])
        summary  = result.get("summary", {})
        by_sev   = summary.get("by_severity", {})
        by_tool  = summary.get("by_tool", {})
        scan_id  = log_sum.get("scan_id", "N/A")
        dur_ms   = log_sum.get("duration_ms", 0)
        dur_s    = dur_ms / 1000

        total_critical = by_sev.get("CRITICAL", 0)
        total_high     = by_sev.get("HIGH", 0)
        total_medium   = by_sev.get("MEDIUM", 0)
        total_low      = by_sev.get("LOW", 0)
        total_findings = len(findings)

        # 위험 등급 결정
        if total_critical > 0:
            risk_grade, risk_color = "위험", "#ff3b5c"
        elif total_high > 5:
            risk_grade, risk_color = "높음", "#ff6b35"
        elif total_high > 0:
            risk_grade, risk_color = "보통", "#ffd700"
        else:
            risk_grade, risk_color = "양호", "#00ff88"

        # ISMS-P 통제 현황
        isms_map: Dict[str, List[Dict]] = {}
        for f in findings:
            ctrl = f.get("isms_p_control", "")
            if ctrl:
                isms_map.setdefault(ctrl, []).append(f)

        # 도구별 finding 수
        tool_findings: Dict[str, int] = {}
        for f in findings:
            t = f.get("tool", "unknown")
            tool_findings[t] = tool_findings.get(t, 0) + 1

        # 에러 목록
        errors = log_sum.get("errors", [])

        return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
:root {{
  --bg: #05080f; --bg2: #090d18; --bg3: #0d1220;
  --surface: #111827; --border: #1e2d45;
  --accent: #00d4ff; --green: #00ff88;
  --red: #ff3b5c; --orange: #ff6b35; --yellow: #ffd700;
  --purple: #a855f7; --text: #e2e8f0; --text2: #94a3b8;
  --mono: 'Courier New', monospace;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ background: var(--bg); color: var(--text); font-family: 'Noto Sans KR', sans-serif;
       font-size: 14px; line-height: 1.6; }}
body::before {{
  content: ''; position: fixed; inset: 0; z-index: 0;
  background-image: linear-gradient(rgba(0,212,255,.02) 1px, transparent 1px),
    linear-gradient(90deg, rgba(0,212,255,.02) 1px, transparent 1px);
  background-size: 32px 32px; pointer-events: none;
}}
.container {{ max-width: 1400px; margin: 0 auto; padding: 40px 20px; position: relative; z-index: 1; }}
.header {{ border-bottom: 2px solid var(--accent); padding-bottom: 24px; margin-bottom: 40px; }}
.header-top {{ display: flex; align-items: flex-start; justify-content: space-between; }}
.title {{ font-size: 2rem; font-weight: 700; color: var(--accent); }}
.subtitle {{ color: var(--text2); margin-top: 6px; font-size: 13px; }}
.meta {{ text-align: right; font-size: 12px; color: var(--text2); font-family: var(--mono); }}
.risk-badge {{ display: inline-block; padding: 6px 20px; border-radius: 6px;
               font-size: 1.1rem; font-weight: 700; margin-top: 10px;
               border: 2px solid; color: {risk_color}; border-color: {risk_color};
               background: rgba({",".join(str(int(risk_color.lstrip("#")[i:i+2],16)) for i in (0,2,4))},.1); }}
.section {{ margin-bottom: 48px; }}
.section-title {{ font-size: 1.1rem; font-weight: 700; color: var(--accent);
                  padding-bottom: 10px; border-bottom: 1px solid var(--border);
                  margin-bottom: 20px; display: flex; align-items: center; gap: 8px; }}
.grid4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; }}
.grid3 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }}
.grid2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(400px, 1fr)); gap: 20px; }}
.stat-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
              padding: 20px; text-align: center; }}
.stat-num {{ font-size: 2.5rem; font-weight: 700; font-family: var(--mono); }}
.stat-label {{ font-size: 12px; color: var(--text2); margin-top: 6px; }}
.table {{ width: 100%; border-collapse: collapse; background: var(--surface); border-radius: 10px; overflow: hidden; }}
.table th {{ background: var(--bg3); padding: 12px 16px; text-align: left; font-size: 12px;
             color: var(--accent); font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; }}
.table td {{ padding: 10px 16px; border-bottom: 1px solid var(--border); font-size: 13px; }}
.table tr:last-child td {{ border-bottom: none; }}
.table tr:hover td {{ background: rgba(0,212,255,.03); }}
.sev-badge {{ display: inline-block; padding: 2px 10px; border-radius: 4px;
              font-size: 11px; font-weight: 700; font-family: var(--mono); }}
.tag-list {{ display: flex; flex-wrap: wrap; gap: 6px; }}
.tag {{ background: var(--bg3); border: 1px solid var(--border); border-radius: 4px;
        padding: 2px 8px; font-size: 11px; color: var(--text2); font-family: var(--mono); }}
.log-entry {{ display: grid; grid-template-columns: 180px 80px 120px 1fr;
              gap: 12px; padding: 8px 12px; border-bottom: 1px solid var(--border);
              font-family: var(--mono); font-size: 12px; }}
.log-entry:hover {{ background: rgba(0,212,255,.02); }}
.log-ts {{ color: var(--text2); }}
.log-kind {{ font-weight: 700; }}
.log-phase {{ color: var(--accent); }}
.progress-bar {{ background: var(--bg3); border-radius: 8px; height: 8px; overflow: hidden; }}
.progress-fill {{ height: 100%; border-radius: 8px; transition: width 0.3s; }}
.collapsible {{ cursor: pointer; user-select: none; }}
.collapsible::before {{ content: '▶ '; font-size: 10px; }}
.collapsible.open::before {{ content: '▼ '; }}
.detail-row {{ display: none; }}
.detail-row.open {{ display: table-row; }}
.detail-content {{ padding: 12px; background: var(--bg2); border-radius: 6px;
                   font-family: var(--mono); font-size: 12px; }}
.isms-card {{ background: var(--surface); border: 1px solid var(--border);
              border-radius: 10px; padding: 16px; }}
.isms-ctrl {{ font-size: 1.1rem; font-weight: 700; color: var(--accent); margin-bottom: 4px; }}
.isms-count {{ font-size: 2rem; font-weight: 700; font-family: var(--mono); }}
.tool-row {{ display: flex; align-items: center; gap: 12px; padding: 10px 0;
             border-bottom: 1px solid var(--border); }}
.tool-name {{ width: 140px; font-weight: 600; }}
.tool-bar {{ flex: 1; }}
.tool-count {{ width: 60px; text-align: right; font-family: var(--mono); }}
.status-ok {{ color: var(--green); }}
.status-err {{ color: var(--red); }}
.footer {{ margin-top: 60px; padding-top: 20px; border-top: 1px solid var(--border);
           text-align: center; font-size: 12px; color: var(--text2); }}
pre {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px;
       padding: 16px; overflow-x: auto; font-size: 12px; color: var(--text); white-space: pre-wrap; }}
.alert {{ padding: 12px 16px; border-radius: 8px; margin-bottom: 12px; border-left: 4px solid; }}
.alert-critical {{ background: rgba(255,59,92,.1); border-color: #ff3b5c; }}
.alert-high {{ background: rgba(255,107,53,.1); border-color: #ff6b35; }}
.alert-medium {{ background: rgba(255,215,0,.1); border-color: #ffd700; }}
</style>
</head>
<body>
<div class="container">

<!-- ── 헤더 ── -->
<div class="header">
  <div class="header-top">
    <div>
      <div class="title">🔍 {title}</div>
      <div class="subtitle">스캔 ID: {scan_id} | 스캔 시각: {now} | 소요: {dur_s:.1f}초</div>
      <div class="risk-badge">종합 위험도: {risk_grade}</div>
    </div>
    <div class="meta">
      <div>NextSAST v7.1</div>
      <div>13개 AI 에이전트</div>
      <div>17개 오픈소스 도구</div>
      <div style="margin-top:8px; color:{'#ff3b5c' if errors else '#00ff88'}">
        오류: {len(errors)}건
      </div>
    </div>
  </div>
</div>

<!-- ── 1. 요약 통계 ── -->
<div class="section">
  <div class="section-title">📊 1. 점검 결과 요약</div>
  <div class="grid4">
    <div class="stat-card" style="border-color:#ff3b5c">
      <div class="stat-num" style="color:#ff3b5c">{total_critical}</div>
      <div class="stat-label">CRITICAL</div>
    </div>
    <div class="stat-card" style="border-color:#ff6b35">
      <div class="stat-num" style="color:#ff6b35">{total_high}</div>
      <div class="stat-label">HIGH</div>
    </div>
    <div class="stat-card" style="border-color:#ffd700">
      <div class="stat-num" style="color:#ffd700">{total_medium}</div>
      <div class="stat-label">MEDIUM</div>
    </div>
    <div class="stat-card" style="border-color:#00d4ff">
      <div class="stat-num" style="color:#00d4ff">{total_low}</div>
      <div class="stat-label">LOW</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:var(--text)">{total_findings}</div>
      <div class="stat-label">총 발견 건수</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:var(--green)">{log_sum.get('total_logs',0)}</div>
      <div class="stat-label">총 로그 엔트리</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:{'#ff3b5c' if errors else '#00ff88'}">{len(errors)}</div>
      <div class="stat-label">수행 오류</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:var(--text2)">{dur_s:.1f}s</div>
      <div class="stat-label">총 소요시간</div>
    </div>
  </div>
</div>

<!-- ── 2. 도구별 결과 ── -->
<div class="section">
  <div class="section-title">🔧 2. 도구별 점검 결과</div>
  {self._tool_bars(tool_findings, total_findings)}
</div>

<!-- ── 3. ISMS-P 통제 매핑 ── -->
<div class="section">
  <div class="section-title">🏛 3. ISMS-P 통제 항목 현황</div>
  {self._isms_grid(isms_map)}
</div>

<!-- ── 4. HIGH+ 취약점 목록 ── -->
<div class="section">
  <div class="section-title">⚠️ 4. 주요 취약점 목록 (HIGH 이상)</div>
  {self._findings_table([f for f in findings
                         if f.get("severity") in ("CRITICAL","HIGH")])}
</div>

<!-- ── 5. 전체 취약점 목록 ── -->
<div class="section">
  <div class="section-title">📋 5. 전체 취약점 목록</div>
  {self._findings_table(findings, show_all=True)}
</div>

<!-- ── 6. 수행 로그 타임라인 ── -->
<div class="section">
  <div class="section-title">📅 6. 수행 로그 타임라인</div>
  {self._log_timeline(log_sum)}
</div>

<!-- ── 7. 오류 로그 ── -->
{self._error_section(errors)}

<!-- ── 8. 로그 파일 경로 ── -->
<div class="section">
  <div class="section-title">📁 8. 로그 파일 경로</div>
  <div class="grid2">
    {self._log_files_card(log_sum.get("log_files", {}))}
  </div>
</div>

<div class="footer">
  NextSAST v7.1 | National Archives of Korea · Records Management Education Center
  | 생성: {now}
</div>

</div><!-- /container -->
<script>
document.querySelectorAll('.collapsible').forEach(el => {{
  el.addEventListener('click', () => {{
    el.classList.toggle('open');
    const next = el.parentElement.nextElementSibling;
    if (next && next.classList.contains('detail-row')) {{
      next.classList.toggle('open');
    }}
  }});
}});
</script>
</body>
</html>"""

    # ── 섹션 빌더들 ──────────────────────────────────────────────────────────

    def _tool_bars(self, tool_findings: Dict[str, int], total: int) -> str:
        if not tool_findings:
            return "<p style='color:var(--text2)'>도구 실행 결과 없음</p>"
        rows = []
        max_v = max(tool_findings.values()) if tool_findings else 1
        for tool, cnt in sorted(tool_findings.items(), key=lambda x: -x[1]):
            pct = cnt / max_v * 100
            rows.append(f"""
<div class="tool-row">
  <div class="tool-name">{tool}</div>
  <div class="tool-bar">
    <div class="progress-bar">
      <div class="progress-fill" style="width:{pct}%;background:var(--accent)"></div>
    </div>
  </div>
  <div class="tool-count">{cnt}건</div>
</div>""")
        return '<div style="background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:20px">' + "".join(rows) + "</div>"

    def _isms_grid(self, isms_map: Dict) -> str:
        if not isms_map:
            return "<p style='color:var(--text2)'>ISMS-P 매핑 데이터 없음</p>"

        _ISMS_NAMES = {
            "2.10.1": "시큐어코딩",      "2.10.3": "접근통제",
            "2.7.1":  "인증관리",         "2.7.2":  "암호화 적용",
            "2.7.3":  "인증서 관리",       "2.5.2":  "인가",
            "2.9.1":  "개인정보 처리",     "2.6.1":  "네트워크 접근통제",
            "2.2.3":  "외부자 보안관리",   "2.9.4":  "악성코드 통제",
        }
        cards = []
        for ctrl, findings in sorted(isms_map.items()):
            crits = sum(1 for f in findings if f.get("severity") == "CRITICAL")
            highs = sum(1 for f in findings if f.get("severity") == "HIGH")
            color = "var(--red)" if crits > 0 else ("var(--orange)" if highs > 0 else "var(--accent)")
            name  = _ISMS_NAMES.get(ctrl, ctrl)
            cards.append(f"""
<div class="isms-card" style="border-color:{color}">
  <div class="isms-ctrl">{ctrl}</div>
  <div style="font-size:12px;color:var(--text2);margin-bottom:10px">{name}</div>
  <div class="isms-count" style="color:{color}">{len(findings)}</div>
  <div class="stat-label">발견 건수</div>
  <div style="margin-top:8px;font-size:11px;color:var(--text2)">
    CRITICAL:{crits} HIGH:{highs}
  </div>
</div>""")
        return f'<div class="grid3">' + "".join(cards) + "</div>"

    def _findings_table(self, findings: List[Dict], show_all: bool = False) -> str:
        if not findings:
            return "<p style='color:var(--green);padding:16px'>✅ 해당 심각도 발견 없음</p>"
        limit = len(findings) if show_all else min(len(findings), 50)
        rows = []
        for i, f in enumerate(findings[:limit]):
            sev = f.get("severity", "INFO")
            sc, bg = _SEV_COLOR.get(sev, ("#94a3b8", "#1e293b"))
            icon = _SEV_ICON.get(sev, "⚪")
            tool = f.get("tool", "")
            fp   = f.get("filepath", "")
            line = f.get("line", 0)
            rule = f.get("rule_id", "")
            msg  = f.get("message", "")[:100]
            cwes = ", ".join(f.get("cwe_ids", []))
            isms = f.get("isms_p_control", "")
            owasp= f.get("owasp_2025", "")
            conf = ", ".join(f.get("confirmed_by", [f.get("tool","?")]))

            rows.append(f"""
<tr>
  <td class="collapsible" style="font-size:11px;color:var(--text2);font-family:var(--mono)">{i+1}</td>
  <td><span class="sev-badge" style="color:{sc};background:{bg}">{icon} {sev}</span></td>
  <td style="font-family:var(--mono);font-size:11px">{tool}</td>
  <td style="font-family:var(--mono);font-size:11px;max-width:250px;overflow:hidden;text-overflow:ellipsis" title="{fp}">{os.path.basename(fp) or fp}:{line}</td>
  <td style="font-size:11px">{msg}</td>
  <td style="font-family:var(--mono);font-size:10px;color:var(--accent)">{cwes}</td>
  <td style="font-family:var(--mono);font-size:11px;color:var(--yellow)">{isms}</td>
  <td style="font-family:var(--mono);font-size:10px;color:var(--text2)">{owasp}</td>
</tr>
<tr class="detail-row">
  <td colspan="8">
    <div class="detail-content">
<strong>파일:</strong> {fp}<br>
<strong>규칙:</strong> {rule}<br>
<strong>확인 도구:</strong> {conf}<br>
<strong>전체 메시지:</strong> {f.get('message','')}<br>
{f'<strong>코드:</strong><br><pre>{f.get("code_snippet","")[:300]}</pre>' if f.get("code_snippet") else ""}
{f'<strong>해결 방안:</strong> {f.get("solution","") or f.get("fix","")}'  if f.get("solution") or f.get("fix") else ""}
    </div>
  </td>
</tr>""")

        more = f'<tr><td colspan="8" style="text-align:center;color:var(--text2);padding:12px">... 외 {len(findings)-limit}건 더 있음</td></tr>' \
               if len(findings) > limit else ""
        return f"""
<table class="table">
<thead><tr>
  <th>#</th><th>심각도</th><th>도구</th><th>파일:라인</th>
  <th>메시지</th><th>CWE</th><th>ISMS-P</th><th>OWASP</th>
</tr></thead>
<tbody>{"".join(rows)}{more}</tbody>
</table>
<p style="font-size:11px;color:var(--text2);margin-top:8px">
  ※ 행을 클릭하면 상세 정보를 확인할 수 있습니다.
</p>"""

    def _log_timeline(self, log_sum: Dict) -> str:
        by_phase = log_sum.get("by_phase", {})
        by_kind  = log_sum.get("by_kind", {})
        if not by_phase and not by_kind:
            return "<p style='color:var(--text2)'>로그 요약 데이터 없음</p>"

        phase_rows = ""
        for phase, cnt in sorted(by_phase.items()):
            phase_rows += f"""
<tr>
  <td style="font-family:var(--mono);color:var(--accent)">{phase}</td>
  <td style="font-family:var(--mono)">{cnt}</td>
</tr>"""

        kind_rows = ""
        kind_colors = {
            "EXEC": "var(--accent)", "RESULT": "var(--green)",
            "ERROR": "var(--red)", "PROGRESS": "#7c3aed",
            "AUDIT": "var(--purple)", "WARNING": "var(--yellow)",
        }
        for kind, cnt in sorted(by_kind.items()):
            c = kind_colors.get(kind, "var(--text2)")
            kind_rows += f"""
<tr>
  <td style="color:{c};font-family:var(--mono)">{kind}</td>
  <td style="font-family:var(--mono)">{cnt}</td>
</tr>"""

        return f"""
<div class="grid2">
  <div>
    <div style="font-size:12px;color:var(--text2);margin-bottom:12px">수행 단계별 로그 수</div>
    <table class="table">
      <thead><tr><th>단계(Phase)</th><th>로그 수</th></tr></thead>
      <tbody>{phase_rows}</tbody>
    </table>
  </div>
  <div>
    <div style="font-size:12px;color:var(--text2);margin-bottom:12px">로그 종류별 통계</div>
    <table class="table">
      <thead><tr><th>종류(Kind)</th><th>수</th></tr></thead>
      <tbody>{kind_rows}</tbody>
    </table>
  </div>
</div>"""

    def _error_section(self, errors: List[Dict]) -> str:
        if not errors:
            return """<div class="section">
  <div class="section-title">✅ 7. 오류 로그</div>
  <p style="color:var(--green);padding:16px">오류 없음 — 정상 완료</p>
</div>"""
        items = ""
        for e in errors:
            items += f"""
<div class="alert alert-critical" style="margin-bottom:10px">
  <div style="font-weight:700;font-family:var(--mono)">
    [{e.get('ts','')}] {e.get('phase','')} / {e.get('agent','')} — {e.get('event','')}
  </div>
  <div style="margin-top:4px">{e.get('message','')}</div>
  {f'<div style="color:var(--red);font-size:11px">예외 타입: {e.get("error_type","")}</div>' if e.get("error_type") else ""}
</div>"""
        return f"""<div class="section">
  <div class="section-title" style="color:var(--red)">❌ 7. 오류 로그 ({len(errors)}건)</div>
  {items}
</div>"""

    def _log_files_card(self, log_files: Dict) -> str:
        if not log_files:
            return "<p style='color:var(--text2)'>로그 파일 정보 없음</p>"
        _LABELS = {
            "json":    ("📋 JSON 전체 로그", "JSONL 형식, 모든 엔트리"),
            "full":    ("📄 전체 텍스트 로그", "모든 종류 통합"),
            "error":   ("❌ 에러 로그", "오류·경고 전용"),
            "exec":    ("▶ 수행 로그", "시작·종료·소요시간"),
            "result":  ("◉ 결과 로그", "발견·심각도·CWE"),
            "progress":("↻ 진행 로그", "진행률·파일별"),
            "audit":   ("🔒 감사 로그", "불변·서명·타임스탬프"),
        }
        cards = ""
        for key, path in log_files.items():
            label, desc = _LABELS.get(key, (key, ""))
            cards += f"""
<div style="background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px">
  <div style="font-weight:700;margin-bottom:4px">{label}</div>
  <div style="font-size:11px;color:var(--text2);margin-bottom:8px">{desc}</div>
  <code style="font-size:11px;color:var(--accent);word-break:break-all">{path}</code>
</div>"""
        return f'<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px">{cards}</div>'
