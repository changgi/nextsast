"""
forensic/analyzers/timeline_analyzer.py
NextSAST v7.1 — 포렌식 타임라인 분석기

수집된 모든 이벤트(OS·브라우저·솔루션)를 시간 순서대로 정렬하여
공격 패턴·침해 경로·이상 행위를 시각화합니다.

기능:
  - 통합 타임라인 생성 (모든 수집기 이벤트 병합)
  - MITRE ATT&CK 전술 자동 매핑
  - 이상 행위 패턴 탐지 (시간 기반 상관관계)
  - 공격 시나리오 추론
  - HTML 타임라인 시각화
  - CSV/JSON 내보내기
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# MITRE ATT&CK 전술 자동 매핑
MITRE_TACTICS: List[Dict] = [
    # Initial Access
    {"tactic": "Initial Access", "technique": "T1566",
     "name": "Phishing", "priority": 1,
     "patterns": [r"phish", r"malicious.*email", r"피싱", r"악성.*메일"]},
    {"tactic": "Initial Access", "technique": "T1190",
     "name": "Exploit Public-Facing Application", "priority": 1,
     "patterns": [r"SQL.*injection", r"UNION.*SELECT", r"XSS.*detected",
                  r"jndi:ldap", r"eval\(base64", r"OWASP.*detected",
                  r"Path.*Traversal", r"etc/passwd", r"webshell"]},
    {"tactic": "Initial Access", "technique": "T1078",
     "name": "Valid Accounts", "priority": 1,
     "patterns": [r"Accepted.*root", r"login.*success.*admin",
                  r"authentication.*success.*root"]},
    # Execution
    {"tactic": "Execution", "technique": "T1059",
     "name": "Command and Scripting Interpreter", "priority": 1,
     "patterns": [r"bash.*-i.*>&", r"nc.*-e.*/bin", r"python.*-c.*exec",
                  r"powershell.*-enc", r"cmd\.exe.*/c", r"reverse.*shell"]},
    {"tactic": "Execution", "technique": "T1203",
     "name": "Exploitation for Client Execution", "priority": 1,
     "patterns": [r"exploit.*detected", r"exploit.*success",
                  r"shellcode.*detected"]},
    # Persistence
    {"tactic": "Persistence", "technique": "T1098",
     "name": "Account Manipulation", "priority": 1,
     "patterns": [r"useradd", r"adduser", r"passwd.*changed",
                  r"visudo", r"NOPASSWD.*ALL", r"sudo.*root"]},
    {"tactic": "Persistence", "technique": "T1053",
     "name": "Scheduled Task/Job", "priority": 2,
     "patterns": [r"crontab", r"at\s+command", r"CRON.*root",
                  r"schtasks.*create"]},
    {"tactic": "Persistence", "technique": "T1543",
     "name": "Create or Modify System Process", "priority": 2,
     "patterns": [r"systemctl.*enable", r"service.*enable",
                  r"LaunchDaemon", r"registry.*run"]},
    # Privilege Escalation
    {"tactic": "Privilege Escalation", "technique": "T1548",
     "name": "Abuse Elevation Control Mechanism", "priority": 1,
     "patterns": [r"sudo.*COMMAND.*=/bin/sh", r"chmod.*4[0-9]{3}",
                  r"setuid", r"privilege.*escalation",
                  r"container.*escape"]},
    # Defense Evasion
    {"tactic": "Defense Evasion", "technique": "T1070",
     "name": "Indicator Removal", "priority": 1,
     "patterns": [r"rm.*-rf.*/var/log", r"clear.*history",
                  r"shred.*log", r"log.*deleted", r"FLUSHALL"]},
    {"tactic": "Defense Evasion", "technique": "T1562",
     "name": "Impair Defenses", "priority": 1,
     "patterns": [r"antivirus.*disabled", r"firewall.*disabled",
                  r"ufw.*disable", r"selinux.*disabled",
                  r"defender.*disabled", r"V3.*종료"]},
    # Credential Access
    {"tactic": "Credential Access", "technique": "T1110",
     "name": "Brute Force", "priority": 1,
     "patterns": [r"Failed.*password.*for.*from", r"authentication.*failure",
                  r"login.*failed.*attempt", r"BAN.*sshd",  # nextsast:ignore — 로그 패턴 정의
                  r"multiple.*failed.*login"]},
    {"tactic": "Credential Access", "technique": "T1003",
     "name": "OS Credential Dumping", "priority": 1,
     "patterns": [r"etc/shadow.*cat", r"lsass.*dump",
                  r"mimikatz", r"credential.*dump",
                  r"hashdump"]},
    # Discovery
    {"tactic": "Discovery", "technique": "T1046",
     "name": "Network Service Discovery", "priority": 2,
     "patterns": [r"nmap.*scan", r"portscan.*detected",
                  r"SYN.*FLOOD", r"SCAN.*detected"]},
    # Lateral Movement
    {"tactic": "Lateral Movement", "technique": "T1021",
     "name": "Remote Services", "priority": 1,
     "patterns": [r"ssh.*connection.*from.*internal",
                  r"rdp.*connection", r"psexec",
                  r"winrm.*connection"]},
    # Collection
    {"tactic": "Collection", "technique": "T1005",
     "name": "Data from Local System", "priority": 2,
     "patterns": [r"SELECT.*personal.*data", r"dump.*database",
                  r"mysqldump", r"pg_dump"]},
    # Exfiltration
    {"tactic": "Exfiltration", "technique": "T1041",
     "name": "Exfiltration Over C2 Channel", "priority": 1,
     "patterns": [r"ngrok.*tunnel", r"\.onion.*connect",
                  r"discord.*webhook", r"pastebin.*upload",
                  r"data.*exfil", r"curl.*외부.*전송"]},
    # Impact
    {"tactic": "Impact", "technique": "T1485",
     "name": "Data Destruction", "priority": 1,
     "patterns": [r"rm.*-rf\s+/", r"DROP.*DATABASE",
                  r"FLUSHALL", r"DELETE.*FROM.*ALL",
                  r"format.*disk"]},
    {"tactic": "Impact", "technique": "T1486",
     "name": "Data Encrypted for Impact (Ransomware)", "priority": 1,
     "patterns": [r"ransom", r"encrypt.*files", r"\.encrypted",
                  r"YOUR.*FILES.*ENCRYPTED", r"bitcoin.*payment"]},
]

TACTIC_COLORS = {
    "Initial Access":       "#e74c3c",
    "Execution":            "#c0392b",
    "Persistence":          "#e67e22",
    "Privilege Escalation": "#d35400",
    "Defense Evasion":      "#f39c12",
    "Credential Access":    "#8e44ad",
    "Discovery":            "#2980b9",
    "Lateral Movement":     "#1abc9c",
    "Collection":           "#27ae60",
    "Exfiltration":         "#16a085",
    "Impact":               "#c0392b",
}


class TimelineEvent:
    """타임라인 단일 이벤트"""
    def __init__(self, timestamp: str, source_type: str, source_name: str,
                 severity: str, message: str, raw: str = "",
                 mitre_tactic: str = "", mitre_technique: str = "",
                 mitre_name: str = ""):
        self.timestamp     = timestamp
        self.source_type   = source_type
        self.source_name   = source_name
        self.severity      = severity
        self.message       = message
        self.raw           = raw
        self.mitre_tactic  = mitre_tactic
        self.mitre_technique = mitre_technique
        self.mitre_name    = mitre_name

    def to_dict(self) -> Dict:
        return {
            "timestamp":       self.timestamp,
            "source_type":     self.source_type,
            "source_name":     self.source_name,
            "severity":        self.severity,
            "message":         self.message[:200],
            "mitre_tactic":    self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "mitre_name":      self.mitre_name,
        }


class TimelineAnalyzer:
    """
    포렌식 타임라인 분석기

    수집된 모든 이벤트를 시간 순 정렬 → MITRE ATT&CK 매핑 → 공격 패턴 추론
    """

    def __init__(self, base_dir: str = "./forensic_data"):
        self.base_dir    = Path(base_dir)
        self.os_db       = str(self.base_dir / "forensic_os.db")
        self.browser_db  = str(self.base_dir / "forensic_browser.db")
        self.solution_db = str(self.base_dir / "forensic_solution.db")

    # ── 통합 타임라인 빌드 ────────────────────────────────────────────────────
    def build_timeline(self, hours: int = 72,
                       min_severity: str = "MEDIUM") -> List[TimelineEvent]:
        """모든 수집기 이벤트를 시간 순으로 통합"""
        events: List[TimelineEvent] = []
        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
        min_rank = sev_rank.get(min_severity, 2)

        events += self._load_os_events(hours)
        events += self._load_browser_events(hours)
        events += self._load_solution_events(hours)

        # 심각도 필터
        events = [e for e in events
                  if sev_rank.get(e.severity, 4) <= min_rank]

        # MITRE ATT&CK 매핑
        for event in events:
            tactic, technique, name = self._map_mitre(event.message + event.raw)
            event.mitre_tactic   = tactic
            event.mitre_technique = technique
            event.mitre_name     = name

        # 시간 순 정렬
        events.sort(key=lambda e: e.timestamp or "")
        return events

    def _load_os_events(self, hours: int) -> List[TimelineEvent]:
        if not os.path.exists(self.os_db):
            return []
        try:
            conn = sqlite3.connect(self.os_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM os_log_items
                WHERE severity != 'INFO'
                AND collected_at > datetime('now', ?)
                ORDER BY collected_at DESC LIMIT 500
            """, (f"-{hours} hours",)).fetchall()
            conn.close()
            events = []
            for r in rows:
                findings = []
                try:
                    findings = json.loads(r["findings"] or "[]")
                except Exception:
                    pass
                for f in findings[:3]:
                    events.append(TimelineEvent(
                        timestamp=r["collected_at"] or "",
                        source_type="os",
                        source_name=r["source_type"] or "",
                        severity=f.get("severity", r["severity"]),
                        message=f.get("context", "")[:200],
                        raw=r["content_brief"] or "",
                    ))
                if not findings:
                    events.append(TimelineEvent(
                        timestamp=r["collected_at"] or "",
                        source_type="os",
                        source_name=r["source_type"] or "",
                        severity=r["severity"],
                        message=r["content_brief"] or "",
                    ))
            return events
        except Exception:
            return []

    def _load_browser_events(self, hours: int) -> List[TimelineEvent]:
        if not os.path.exists(self.browser_db):
            return []
        try:
            conn = sqlite3.connect(self.browser_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM browser_history
                WHERE severity != 'INFO'
                ORDER BY visit_time DESC LIMIT 200
            """).fetchall()
            conn.close()
            events = []
            for r in rows:
                events.append(TimelineEvent(
                    timestamp=r["visit_time"] or r["collected_at"] or "",
                    source_type="browser",
                    source_name=r["browser"] or "",
                    severity=r["severity"],
                    message=f"방문: {r['url'] or ''}  위협: {r['threat_desc'] or ''}",
                    raw=r["url"] or "",
                ))
            return events
        except Exception:
            return []

    def _load_solution_events(self, hours: int) -> List[TimelineEvent]:
        if not os.path.exists(self.solution_db):
            return []
        try:
            conn = sqlite3.connect(self.solution_db)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM solution_findings
                WHERE severity IN ('CRITICAL','HIGH','MEDIUM')
                AND collected_at > datetime('now', ?)
                ORDER BY collected_at DESC LIMIT 1000
            """, (f"-{hours} hours",)).fetchall()
            conn.close()
            events = []
            for r in rows:
                events.append(TimelineEvent(
                    timestamp=r["collected_at"] or "",
                    source_type="solution",
                    source_name=r["solution_name"] or "",
                    severity=r["severity"],
                    message=r["context"] or "",
                    raw=r["matched"] or "",
                ))
            return events
        except Exception:
            return []

    # ── MITRE ATT&CK 매핑 ────────────────────────────────────────────────────
    def _map_mitre(self, text: str) -> Tuple[str, str, str]:
        text_lower = text.lower()
        for entry in MITRE_TACTICS:
            for pat in entry["patterns"]:
                try:
                    if re.search(pat, text_lower, re.IGNORECASE):
                        return (entry["tactic"],
                                entry["technique"],
                                entry["name"])
                except re.error:
                    pass
        return "", "", ""

    # ── 공격 시나리오 추론 ────────────────────────────────────────────────────
    def analyze_attack_scenario(self, events: List[TimelineEvent]) -> List[Dict]:
        """
        이벤트 시퀀스에서 공격 시나리오 추론

        예: Initial Access → Execution → Privilege Escalation → Exfiltration
        """
        if not events:
            return []

        # 전술별 이벤트 그룹화
        by_tactic: Dict[str, List[TimelineEvent]] = {}
        for e in events:
            if e.mitre_tactic:
                by_tactic.setdefault(e.mitre_tactic, []).append(e)

        scenarios = []
        # 알려진 공격 시나리오 패턴
        attack_chains = [
            {
                "name": "웹 애플리케이션 침해 → 데이터 유출",
                "chain": ["Initial Access", "Execution", "Collection", "Exfiltration"],
                "risk": "CRITICAL",
            },
            {
                "name": "무차별 대입 → 권한 상승 → 지속성",
                "chain": ["Credential Access", "Privilege Escalation", "Persistence"],
                "risk": "CRITICAL",
            },
            {
                "name": "랜섬웨어 공격",
                "chain": ["Initial Access", "Defense Evasion", "Impact"],
                "risk": "CRITICAL",
            },
            {
                "name": "내부 자격증명 탈취",
                "chain": ["Credential Access", "Lateral Movement"],
                "risk": "HIGH",
            },
            {
                "name": "지속적 위협 행위자 (APT) 패턴",
                "chain": ["Initial Access", "Persistence", "Discovery", "Lateral Movement"],
                "risk": "CRITICAL",
            },
        ]

        for scenario in attack_chains:
            matched = [t for t in scenario["chain"] if t in by_tactic]
            if len(matched) >= max(2, len(scenario["chain"]) - 1):
                first_event = min(
                    [by_tactic[t][0] for t in matched],
                    key=lambda e: e.timestamp
                )
                last_event = max(
                    [by_tactic[t][-1] for t in matched],
                    key=lambda e: e.timestamp
                )
                scenarios.append({
                    "scenario": scenario["name"],
                    "risk":     scenario["risk"],
                    "matched_tactics": matched,
                    "missing_tactics": [t for t in scenario["chain"] if t not in by_tactic],
                    "first_event": first_event.timestamp,
                    "last_event":  last_event.timestamp,
                    "event_count": sum(len(by_tactic[t]) for t in matched),
                    "confidence":  f"{len(matched)/len(scenario['chain'])*100:.0f}%",
                })

        return sorted(scenarios, key=lambda s: (s["risk"]=="CRITICAL", s["event_count"]),
                      reverse=True)

    # ── 내보내기 ──────────────────────────────────────────────────────────────
    def export_json(self, events: List[TimelineEvent]) -> str:
        return json.dumps([e.to_dict() for e in events],
                          ensure_ascii=False, indent=2)

    def export_csv(self, events: List[TimelineEvent]) -> str:
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=[
            "timestamp","source_type","source_name","severity",
            "message","mitre_tactic","mitre_technique","mitre_name"
        ])
        writer.writeheader()
        for e in events:
            writer.writerow(e.to_dict())
        return output.getvalue()

    # ── HTML 타임라인 시각화 ──────────────────────────────────────────────────
    def generate_html_timeline(self, events: List[TimelineEvent],
                                scenarios: List[Dict],
                                output_path: str) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M")

        # 통계
        by_sev = {}
        by_tactic = {}
        by_source = {}
        for e in events:
            by_sev[e.severity] = by_sev.get(e.severity, 0) + 1
            if e.mitre_tactic:
                by_tactic[e.mitre_tactic] = by_tactic.get(e.mitre_tactic, 0) + 1
            by_source[e.source_type] = by_source.get(e.source_type, 0) + 1

        sev_cls = {"CRITICAL":"sc","HIGH":"sh","MEDIUM":"sm","LOW":"sl"}
        sev_colors = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35",
                      "MEDIUM":"#ffd700","LOW":"#00d4ff","INFO":"#64748b"}

        # 타임라인 이벤트 HTML
        timeline_html = ""
        prev_date = ""
        for i, e in enumerate(events[:200]):
            date_part = e.timestamp[:10] if e.timestamp else "Unknown"
            if date_part != prev_date:
                timeline_html += f"""
<div style="display:flex;align-items:center;gap:12px;margin:24px 0 12px">
  <div style="width:10px;height:10px;border-radius:50%;background:#1e2d45;flex-shrink:0"></div>
  <div style="font-size:11px;color:#64748b;font-family:monospace;font-weight:700;letter-spacing:1px">
    {date_part}
  </div>
  <div style="flex:1;height:1px;background:#1e2d45"></div>
</div>"""
                prev_date = date_part

            sc = sev_cls.get(e.severity, "sl")
            tactic_color = TACTIC_COLORS.get(e.mitre_tactic, "#64748b")
            source_icon = {"os":"🖥️","browser":"🌐","solution":"🛡️"}.get(e.source_type,"📋")
            time_part = e.timestamp[11:19] if len(e.timestamp) > 11 else ""

            mitre_badge = ""
            if e.mitre_tactic:
                mitre_badge = f"""<span style="background:{tactic_color}22;color:{tactic_color};
                  border:1px solid {tactic_color}44;padding:1px 6px;border-radius:3px;
                  font-size:9px;font-family:monospace">{e.mitre_technique} {e.mitre_name[:20]}</span>"""

            timeline_html += f"""
<div style="display:flex;gap:14px;margin-bottom:10px;align-items:flex-start">
  <div style="display:flex;flex-direction:column;align-items:center;flex-shrink:0">
    <div style="font-size:10px;color:#64748b;font-family:monospace;width:60px;text-align:right">{time_part}</div>
    <div style="width:1px;flex:1;background:#1e2d45;margin-top:4px"></div>
  </div>
  <div style="width:8px;height:8px;border-radius:50%;background:{sev_colors.get(e.severity,'#64748b')};
    flex-shrink:0;margin-top:6px;box-shadow:0 0 0 2px {sev_colors.get(e.severity,'#64748b')}33"></div>
  <div style="flex:1;background:#111827;border:1px solid #1e2d45;border-radius:8px;
    padding:10px 14px;border-left:3px solid {sev_colors.get(e.severity,'#64748b')}">
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:5px">
      <span class="badge {sc}">{e.severity}</span>
      <span style="font-size:12px;color:#00d4ff;font-weight:700">{source_icon} {e.source_name[:30]}</span>
      {mitre_badge}
    </div>
    <div style="font-size:12px;color:#94a3b8;line-height:1.5">{e.message[:150]}</div>
  </div>
</div>"""

        # 시나리오 HTML
        scenario_html = ""
        if scenarios:
            for s in scenarios[:5]:
                risk_cls = "sc" if s["risk"]=="CRITICAL" else "sh"
                tactics_html = "".join(
                    f'<span style="background:{TACTIC_COLORS.get(t,"#64748b")}22;'
                    f'color:{TACTIC_COLORS.get(t,"#64748b")};border:1px solid '
                    f'{TACTIC_COLORS.get(t,"#64748b")}44;padding:2px 8px;border-radius:3px;'
                    f'font-size:11px;margin-right:6px">{t}</span>'
                    for t in s["matched_tactics"]
                )
                scenario_html += f"""
<div style="background:#111827;border:1px solid #1e2d45;border-left:3px solid
  {sev_colors.get(s['risk'],'#64748b')};border-radius:8px;padding:14px 18px;margin-bottom:12px">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
    <span class="badge {risk_cls}">{s['risk']}</span>
    <strong style="font-size:13px">{s['scenario']}</strong>
    <span style="font-size:11px;color:#64748b;margin-left:auto">신뢰도: {s['confidence']} | 이벤트: {s['event_count']}건</span>
  </div>
  <div style="margin-bottom:8px">{tactics_html}</div>
  <div style="font-size:11px;color:#64748b">
    {s['first_event'][:16]} ~ {s['last_event'][:16]}
  </div>
</div>"""
        else:
            scenario_html = '<div class="alert as">✅ 명확한 공격 시나리오 패턴 미탐지</div>'

        # 전술별 집계 HTML
        tactic_bars = ""
        total_by_tactic = sum(by_tactic.values()) or 1
        for tactic, cnt in sorted(by_tactic.items(), key=lambda x: -x[1])[:10]:
            pct = int(cnt / total_by_tactic * 100)
            color = TACTIC_COLORS.get(tactic, "#64748b")
            tactic_bars += f"""
<div style="margin-bottom:10px">
  <div style="display:flex;justify-content:space-between;margin-bottom:4px;font-size:12px">
    <span style="color:{color}">{tactic}</span>
    <span style="font-family:monospace;color:#64748b">{cnt}건</span>
  </div>
  <div style="background:#1e2d45;border-radius:4px;height:6px">
    <div style="background:{color};width:{pct}%;height:6px;border-radius:4px"></div>
  </div>
</div>"""

        html = f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>포렌식 타임라인 — NextSAST v7.1</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@300;400;500;700&display=swap" rel="stylesheet">
<style>
:root{{--bg:#05080f;--surface:#111827;--border:#1e2d45;--accent:#00d4ff;
  --green:#00ff88;--red:#ff3b5c;--orange:#ff6b35;--yellow:#ffd700;
  --text:#e2e8f0;--text2:#94a3b8;--text3:#64748b}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--text);font-family:'Noto Sans KR',sans-serif;
  font-size:14px;line-height:1.7;padding:0}}
.layout{{display:grid;grid-template-columns:320px 1fr;min-height:100vh}}
.sidebar{{background:#090d18;border-right:1px solid var(--border);
  padding:24px 20px;position:sticky;top:0;height:100vh;overflow-y:auto}}
.main{{padding:40px 50px 80px}}
@media(max-width:900px){{.layout{{grid-template-columns:1fr}}.sidebar{{display:none}}}}
h1{{font-size:1.6rem;font-weight:700;color:var(--accent);margin-bottom:14px;
  padding-bottom:10px;border-bottom:2px solid var(--accent)}}
h2{{font-size:1.1rem;font-weight:700;margin:36px 0 12px;
  padding-bottom:8px;border-bottom:1px solid var(--border);color:var(--text)}}
h3{{font-size:.9rem;font-weight:700;margin:18px 0 8px;color:var(--accent)}}
.badge{{display:inline-block;padding:2px 7px;border-radius:3px;
  font-size:10px;font-weight:700;font-family:monospace}}
.sc{{background:rgba(255,59,92,.12);color:#ff3b5c;border:1px solid rgba(255,59,92,.3)}}
.sh{{background:rgba(255,107,53,.12);color:#ff6b35;border:1px solid rgba(255,107,53,.3)}}
.sm{{background:rgba(255,215,0,.12);color:#ffd700;border:1px solid rgba(255,215,0,.3)}}
.sl{{background:rgba(0,212,255,.12);color:#00d4ff;border:1px solid rgba(0,212,255,.3)}}
.stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:24px}}
.stat-card{{background:var(--surface);border:1px solid var(--border);
  border-radius:10px;padding:14px;text-align:center}}
.stat-num{{font-size:1.9rem;font-weight:700;font-family:monospace}}
.stat-lbl{{font-size:10px;color:var(--text2);margin-top:3px}}
.alert{{padding:10px 14px;border-radius:7px;margin:10px 0;
  border-left:4px solid;font-size:12.5px}}
.as{{background:rgba(0,255,136,.07);border-color:#00ff88;color:var(--text)}}
.ai{{background:rgba(0,212,255,.07);border-color:#00d4ff;color:var(--text)}}
footer{{margin-top:50px;padding-top:14px;border-top:1px solid var(--border);
  font-size:11px;color:var(--text3);text-align:center}}
</style>
</head>
<body>
<div class="layout">
<div class="sidebar">
  <div style="font-size:14px;font-weight:700;color:var(--accent);margin-bottom:4px">NextSAST v7.1</div>
  <div style="font-size:9px;color:var(--text3);margin-bottom:20px">포렌식 타임라인</div>

  <h3 style="margin-top:0">MITRE ATT&CK 전술 분포</h3>
  {tactic_bars}

  <h3>소스별 이벤트</h3>
  {"".join(f'<div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12px;border-bottom:1px solid #1e2d45"><span>{"🖥️" if k=="os" else "🌐" if k=="browser" else "🛡️"} {k}</span><span style="color:#00d4ff;font-family:monospace">{v}건</span></div>' for k,v in by_source.items())}

  <h3 style="margin-top:16px">심각도별</h3>
  {"".join(f'<div style="display:flex;justify-content:space-between;padding:5px 0;font-size:12px;border-bottom:1px solid #1e2d45"><span class="badge {"sc" if k=="CRITICAL" else "sh" if k=="HIGH" else "sm"}">{k}</span><span style="font-family:monospace">{v}건</span></div>' for k,v in sorted(by_sev.items(), key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x[0],4)))}
</div>

<div class="main">
<div style="margin-bottom:14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center">
  <span class="badge sl">NextSAST v7.1</span>
  <span class="badge sl">포렌식 타임라인</span>
  <span class="badge sc">CRITICAL: {by_sev.get('CRITICAL',0)}</span>
  <span class="badge sh">HIGH: {by_sev.get('HIGH',0)}</span>
  <span style="font-size:11px;color:var(--text3);margin-left:auto">생성: {now}</span>
</div>

<h1>⏱️ 포렌식 타임라인</h1>

<div class="stat-grid">
  <div class="stat-card" style="border-color:#ff3b5c">
    <div class="stat-num" style="color:#ff3b5c">{by_sev.get('CRITICAL',0)}</div>
    <div class="stat-lbl">CRITICAL</div>
  </div>
  <div class="stat-card" style="border-color:#ff6b35">
    <div class="stat-num" style="color:#ff6b35">{by_sev.get('HIGH',0)}</div>
    <div class="stat-lbl">HIGH</div>
  </div>
  <div class="stat-card" style="border-color:#00d4ff">
    <div class="stat-num" style="color:#00d4ff">{len(events)}</div>
    <div class="stat-lbl">총 이벤트</div>
  </div>
  <div class="stat-card" style="border-color:#a855f7">
    <div class="stat-num" style="color:#a855f7">{len(by_tactic)}</div>
    <div class="stat-lbl">ATT&CK 전술</div>
  </div>
  <div class="stat-card" style="border-color:#00ff88">
    <div class="stat-num" style="color:#00ff88">{len(scenarios)}</div>
    <div class="stat-lbl">공격 시나리오</div>
  </div>
</div>

<h2>🎯 공격 시나리오 추론</h2>
{scenario_html}

<h2>⏱️ 이벤트 타임라인 (최신 {min(len(events),200)}건)</h2>
<div style="margin-top:8px">
{timeline_html or '<div class="alert as">✅ 수집된 이벤트 없음</div>'}
</div>

<footer>NextSAST v7.1 포렌식 타임라인 | 국가기록원 기록관리교육센터 | {now}</footer>
</div>
</div>
</body>
</html>"""

        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return output_path

    def stats(self) -> Dict:
        events = self.build_timeline(hours=720)
        by_tactic = {}
        for e in events:
            if e.mitre_tactic:
                by_tactic[e.mitre_tactic] = by_tactic.get(e.mitre_tactic, 0) + 1
        scenarios = self.analyze_attack_scenario(events)
        return {
            "total_events":   len(events),
            "by_tactic":      by_tactic,
            "scenarios":      len(scenarios),
            "critical_scenarios": sum(1 for s in scenarios if s["risk"]=="CRITICAL"),
            "mitre_tactics_count": len(MITRE_TACTICS),
        }
