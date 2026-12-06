"""
agent_ext/agent18_sysmon_guard.py
NextSAST v7.1 — Agent-18: SysmonGuard

Sysinternals Suite + 크로스플랫폼 동등 도구 통합 에이전트:
  - Process Explorer → 프로세스 트리 + DLL + VT 교차 검증
  - Process Monitor  → 자동 시작·파일 활동 감시
  - TCPView          → 네트워크 연결 실시간 모니터
  - Autoruns         → 전체 자동 시작 항목 감사
  - Sigcheck         → 파일 서명 검증 + 엔트로피 분석
  - AccessChk        → 권한 이상 탐지 (SUID/world-write)
  - Handle/lsof      → 열린 파일 핸들 감사
"""
from __future__ import annotations
import logging
from datetime import datetime, timezone
from typing import Dict, List

logger = logging.getLogger(__name__)
AGENT_ID   = "agent-18"
AGENT_NAME = "SysmonGuard (Sysinternals+)"
AGENT_VER  = "7.1.0"


class Agent18SysmonGuard:
    AGENT_ID   = AGENT_ID
    AGENT_NAME = AGENT_NAME

    def __init__(self, vt_api_key: str = None,
                 forensic_dir: str = "./forensic_data"):
        self.forensic_dir = forensic_dir
        self.vt_api_key   = vt_api_key
        try:
            from forensic.collectors.sysmon_collector import SysmonCollector
            self.sysmon = SysmonCollector(
                db_path=f"{forensic_dir}/sysmon.db",
                vt_api_key=vt_api_key,
            )
        except Exception as e:
            logger.warning("SysmonCollector 로드 실패: %s", e)
            self.sysmon = None

    def run(self, context: Dict = None) -> Dict:
        context = context or {}
        if not self.sysmon:
            return {"error": "SysmonCollector 없음", "agent_id": AGENT_ID}

        result = {
            "agent_id":   AGENT_ID,
            "agent_name": AGENT_NAME,
            "started_at": datetime.now(timezone.utc).isoformat(),
        }

        # 전체 분석 실행
        analysis = self.sysmon.run_full_analysis(
            check_vt         = context.get("check_vt", bool(self.vt_api_key)),
            scan_processes   = context.get("scan_processes", True),
            scan_network     = context.get("scan_network", True),
            scan_autoruns    = context.get("scan_autoruns", True),
            scan_signatures  = context.get("scan_signatures", False),
            scan_handles     = context.get("scan_handles", False),
            scan_permissions = context.get("scan_permissions", True),
        )
        result["analysis"] = analysis
        result["stats"]    = self.sysmon.stats()

        # 코드 스캔과 교차 검증
        code_findings = context.get("code_findings", [])
        if code_findings:
            result["cross_verify"] = self._cross_verify(analysis, code_findings)

        # HTML 보고서 생성
        try:
            out = f"{self.forensic_dir}/output/sysmon_report.html"
            import os
            os.makedirs(f"{self.forensic_dir}/output", exist_ok=True)
            generate_sysmon_html(analysis, out)
            result["html_report"] = out
        except Exception as e:
            logger.debug("HTML 보고서 실패: %s", e)

        result["completed_at"] = datetime.now(timezone.utc).isoformat()
        return result

    def _cross_verify(self, analysis: Dict,
                       code_findings: List[Dict]) -> List[Dict]:
        """코드 취약점 ↔ 시스템 상태 교차 검증"""
        cross = []
        # 악성 프로세스와 코드 파일 경로 교차
        sus_exes = {p.get("exe","").lower()
                    for p in analysis.get("processes",[])
                    if p.get("severity") in ("CRITICAL","HIGH")}
        for f in code_findings:
            fp = f.get("filepath","").lower()
            if any(se and se in fp for se in sus_exes):
                cross.append({
                    "type":    "proc_code_overlap",
                    "severity":"CRITICAL",
                    "msg":     f"코드 취약점 파일이 악성 프로세스 경로와 일치: {fp[:60]}",
                })
        return cross


def generate_sysmon_html(analysis: Dict, output_path: str) -> str:
    """SysmonGuard 분석 결과 HTML 보고서"""
    import os
    from datetime import datetime
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    plat = analysis.get("platform","unknown")
    s    = analysis.get("summary",{})
    sev_c = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35","MEDIUM":"#ffd700","CLEAN":"#00ff88"}

    tool_map = {
        "windows": [
            ("procexp","Process Explorer","프로세스 트리·DLL·핸들"),
            ("tcpview","TCPView","TCP/UDP 연결 실시간"),
            ("autoruns","Autoruns","자동 시작 항목 전체"),
            ("sigcheck","Sigcheck","파일 서명·엔트로피"),
            ("accesschk","AccessChk","권한·SUID 감사"),
            ("handle","Handle","열린 파일 핸들"),
            ("procdump","ProcDump","프로세스 덤프"),
        ],
        "linux": [
            ("proc_fs","/proc 파일시스템","프로세스 트리·명령행·메모리"),
            ("ss_lsof","ss + lsof","TCP/UDP + 열린 파일"),
            ("systemd","systemd/cron/rc.d","자동 시작 항목"),
            ("strings","strings + objdump","파일 서명·엔트로피"),
            ("find_perm","find + getfacl","SUID/SGID 권한 감사"),
            ("auditd","auditd/inotify","파일 활동 감시"),
            ("rkhunter","rkhunter","루트킷 탐지"),
        ],
        "darwin": [
            ("ps_sysctl","ps + sysctl","프로세스 트리·메모리"),
            ("lsof_netstat","lsof -i + netstat","네트워크 연결"),
            ("launchd","launchd/plist","자동 시작 항목"),
            ("codesign","codesign + spctl","앱 서명 검증"),
            ("dtrace","DTrace/fs_usage","파일 활동 감시"),
            ("kextstat","kextstat","커널 확장 감사"),
        ],
    }
    tools = tool_map.get(plat, tool_map["linux"])
    tool_rows = ""
    for tid, tname, tdesc in tools:
        tool_rows += f"""<tr>
<td style="font-family:monospace;color:#00d4ff;font-size:12px">{tname}</td>
<td style="font-size:11.5px">{tdesc}</td>
<td><span style="color:#00ff88;font-size:10px">✅ 활성</span></td>
</tr>"""

    # 의심 프로세스
    sus_procs = [p for p in analysis.get("processes",[])
                 if p.get("severity") in ("CRITICAL","HIGH")]
    proc_rows = ""
    for p in sus_procs[:10]:
        sev = p.get("severity","")
        c   = sev_c.get(sev,"#94a3b8")
        findings = p.get("findings",[])
        msg = findings[0].get("msg","") if findings else ""
        proc_rows += f"""<tr>
<td><span style="background:{c}14;color:{c};border:1px solid {c}33;padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700">{sev}</span></td>
<td style="font-family:monospace;font-size:12px">{p.get('name','')[:30]}</td>
<td style="font-family:monospace;font-size:11px;color:#64748b">{p.get('pid','')}</td>
<td style="font-size:11px;color:#94a3b8">{p.get('exe','')[:60]}</td>
<td style="font-size:11px;color:#ffd700">{msg[:70]}</td>
</tr>"""
    if not proc_rows:
        proc_rows = '<tr><td colspan="5" style="color:#00ff88;text-align:center">의심 프로세스 없음 ✅</td></tr>'

    # 의심 자동 시작
    sus_runs = [r for r in analysis.get("autoruns",[])
                if r.get("severity") in ("CRITICAL","HIGH")]
    run_rows = ""
    for r in sus_runs[:10]:
        sev = r.get("severity","")
        c   = sev_c.get(sev,"#94a3b8")
        run_rows += f"""<tr>
<td><span style="background:{c}14;color:{c};border:1px solid {c}33;padding:2px 7px;border-radius:3px;font-size:10px;font-weight:700">{sev}</span></td>
<td style="font-size:11px;color:#a855f7">{r.get('location','')[:25]}</td>
<td style="font-size:11.5px">{r.get('name','')[:40]}</td>
<td style="font-size:11px;color:#94a3b8">{r.get('command','')[:60]}</td>
</tr>"""
    if not run_rows:
        run_rows = '<tr><td colspan="4" style="color:#00ff88;text-align:center">의심 자동 시작 없음 ✅</td></tr>'

    plat_icon = {"windows":"🪟","linux":"🐧","darwin":"🍎"}.get(plat,"💻")
    html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v7.1 SysmonGuard 보고서</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:36px 48px;font-size:13px;line-height:1.7}}
h1{{font-size:1.6rem;color:#00d4ff;padding-bottom:10px;border-bottom:2px solid #00d4ff;margin-bottom:18px}}
h2{{font-size:1.1rem;color:#e2e8f0;margin:32px 0 12px;padding-bottom:8px;border-bottom:1px solid #1e2d45}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:14px 0}}
.card{{background:#111827;border:1px solid #1e2d45;border-radius:10px;padding:14px;text-align:center}}
.num{{font-size:1.9rem;font-weight:700;font-family:monospace}}
.lbl{{font-size:11px;color:#94a3b8;margin-top:3px}}
table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;margin:10px 0}}
th{{background:#0d1220;padding:8px 12px;text-align:left;font-size:11px;color:#00d4ff;font-weight:700}}
td{{padding:7px 12px;border-bottom:1px solid rgba(30,45,69,.35);font-size:12px}}
tr:last-child td{{border-bottom:none}}
footer{{margin-top:40px;padding-top:12px;border-top:1px solid #1e2d45;font-size:11px;color:#64748b;text-align:center}}
</style></head>
<body>
<div style="margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap">
  <span style="background:rgba(0,212,255,.1);color:#00d4ff;border:1px solid rgba(0,212,255,.3);padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700">NextSAST v7.1</span>
  <span style="background:rgba(168,85,247,.08);color:#a855f7;border:1px solid rgba(168,85,247,.2);padding:2px 8px;border-radius:4px;font-size:11px">SysmonGuard (Agent-18)</span>
  <span style="background:rgba(0,255,136,.08);color:#00ff88;border:1px solid rgba(0,255,136,.2);padding:2px 8px;border-radius:4px;font-size:11px">{plat_icon} {plat.upper()}</span>
  <span style="font-size:11px;color:#64748b;margin-left:auto">{now}</span>
</div>
<h1>🔬 SysmonGuard — Sysinternals+ 시스템 분석</h1>

<div class="grid">
  <div class="card" style="border-color:#ff3b5c">
    <div class="num" style="color:#ff3b5c">{s.get('critical',0)}</div>
    <div class="lbl">CRITICAL</div>
  </div>
  <div class="card" style="border-color:#ff6b35">
    <div class="num" style="color:#ff6b35">{s.get('high',0)}</div>
    <div class="lbl">HIGH</div>
  </div>
  <div class="card" style="border-color:#00d4ff">
    <div class="num" style="color:#00d4ff">{s.get('total_processes',0)}</div>
    <div class="lbl">전체 프로세스</div>
  </div>
  <div class="card" style="border-color:#ffd700">
    <div class="num" style="color:#ffd700">{s.get('suspicious_connections',0)}</div>
    <div class="lbl">의심 네트워크</div>
  </div>
  <div class="card" style="border-color:#a855f7">
    <div class="num" style="color:#a855f7">{s.get('total_autoruns',0)}</div>
    <div class="lbl">자동 시작 항목</div>
  </div>
</div>

<h2>🛠️ 활성 도구 ({plat_icon} {plat.upper()} 기준)</h2>
<table>
  <tr><th>도구</th><th>기능</th><th>상태</th></tr>
  {tool_rows}
</table>
<div style="font-size:11px;color:#64748b;margin-top:6px">
  ※ Windows에서는 Sysinternals Suite 도구를 PATH에 추가하면 더 정확한 결과를 얻을 수 있습니다.<br>
  &nbsp;&nbsp;다운로드: <a href="https://learn.microsoft.com/en-us/sysinternals/downloads/" style="color:#00d4ff">Microsoft Sysinternals</a>
</div>

<h2>🔴 의심 프로세스 (Process Explorer 방식)</h2>
<table>
  <tr><th>심각도</th><th>프로세스명</th><th>PID</th><th>실행 경로</th><th>탐지 이유</th></tr>
  {proc_rows}
</table>

<h2>⚡ 의심 자동 시작 (Autoruns 방식)</h2>
<table>
  <tr><th>심각도</th><th>위치</th><th>항목명</th><th>명령</th></tr>
  {run_rows}
</table>

<h2>🌐 네트워크 연결 요약 (TCPView 방식)</h2>
<div style="background:#111827;border:1px solid #1e2d45;border-radius:8px;padding:14px;font-size:12px">
  <div>총 연결: <strong style="color:#00d4ff">{s.get('total_connections',0)}</strong>개 / 
       의심: <strong style="color:#ff6b35">{s.get('suspicious_connections',0)}</strong>개</div>
  <div style="font-size:11px;color:#64748b;margin-top:6px">
    의심 포트: 4444·5555·9999 (Metasploit) / 9050·9051 (Tor) / 31337 (백도어)
  </div>
</div>

<h2>📖 OS별 도구 대응표</h2>
<table>
  <tr><th>기능</th><th>🪟 Windows</th><th>🐧 Linux</th><th>🍎 macOS</th></tr>
  <tr><td>프로세스 트리</td><td>Process Explorer</td><td>/proc + ps/htop</td><td>Activity Monitor + ps</td></tr>
  <tr><td>파일 감시</td><td>Process Monitor</td><td>auditd + inotifywait</td><td>DTrace + fs_usage</td></tr>
  <tr><td>네트워크</td><td>TCPView</td><td>ss + lsof -i</td><td>lsof -i + netstat</td></tr>
  <tr><td>자동 시작</td><td>Autoruns</td><td>systemd + cron + rc.d</td><td>launchd + plist</td></tr>
  <tr><td>파일 서명</td><td>Sigcheck</td><td>sha256sum + objdump</td><td>codesign + spctl</td></tr>
  <tr><td>권한 감사</td><td>AccessChk</td><td>find -perm + getfacl</td><td>ls -la + GetFileInfo</td></tr>
  <tr><td>파일 핸들</td><td>Handle.exe</td><td>lsof</td><td>lsof</td></tr>
  <tr><td>문자열 추출</td><td>Strings.exe</td><td>strings (binutils)</td><td>strings</td></tr>
  <tr><td>루트킷 탐지</td><td>RootkitDetector</td><td>rkhunter/chkrootkit</td><td>KnockKnock</td></tr>
  <tr><td>공통 (전체)</td><td colspan="3" style="text-align:center">osquery (SQL 기반) · Velociraptor (DFIR) · Falco (eBPF)</td></tr>
</table>

<footer>NextSAST v7.1 SysmonGuard | Sysinternals+ 크로스플랫폼 | 국가기록원 기록관리교육센터 | {now}</footer>
</body></html>"""

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path,"w",encoding="utf-8") as f:
        f.write(html)
    return output_path
