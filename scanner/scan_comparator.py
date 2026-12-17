"""
scanner/scan_comparator.py
NextSAST v7.1 — 스캔 결과 비교 엔진

두 스캔 결과를 비교하여 신규 취약점·해결된 취약점·지속 취약점을 추적합니다.
ISMS-P 심사 및 보안 개선 추적에 활용합니다.

기능:
  - 신규 발견 (New): 이전에 없던 취약점
  - 해결 (Fixed): 이전에 있었으나 사라진 취약점
  - 지속 (Persistent): 두 스캔 모두에서 발견된 취약점
  - 심각도 변경 (Changed): 같은 취약점의 심각도가 바뀐 경우
  - 추세 분석: CRITICAL/HIGH 증감률
  - ISMS-P 통제별 개선률
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def _finding_key(f: Dict) -> str:
    """발견 항목의 고유 키 생성 (rule_id + filepath + line)"""
    rule   = f.get("rule_id","")
    fpath  = str(f.get("filepath",""))
    line   = str(f.get("line",""))
    return hashlib.sha256(f"{rule}:{fpath}:{line}".encode()).hexdigest()


class ScanComparator:
    """
    스캔 결과 비교 엔진

    이전 스캔과 현재 스캔을 비교하여 보안 개선 추세를 추적합니다.
    """

    def __init__(self, db_path: str = "./scanner/comparison_history.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS scan_snapshots (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id     TEXT UNIQUE NOT NULL,
                project     TEXT DEFAULT 'default',
                branch      TEXT DEFAULT 'main',
                scan_time   TEXT NOT NULL,
                total       INTEGER DEFAULT 0,
                critical    INTEGER DEFAULT 0,
                high        INTEGER DEFAULT 0,
                medium      INTEGER DEFAULT 0,
                low         INTEGER DEFAULT 0,
                findings_json TEXT
            );
            CREATE TABLE IF NOT EXISTS comparison_results (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                base_scan    TEXT,
                head_scan    TEXT,
                compared_at  TEXT,
                new_count    INTEGER DEFAULT 0,
                fixed_count  INTEGER DEFAULT 0,
                persisted_count INTEGER DEFAULT 0,
                changed_count   INTEGER DEFAULT 0,
                result_json  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_snap_project ON scan_snapshots(project);
            CREATE INDEX IF NOT EXISTS idx_snap_time    ON scan_snapshots(scan_time);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ── 스냅샷 저장 ───────────────────────────────────────────────────────────
    def save_snapshot(self, findings: List[Dict],
                       project: str = "default",
                       branch: str = "main",
                       scan_id: str = None) -> str:
        """현재 스캔 결과를 스냅샷으로 저장"""
        if not scan_id:
            scan_id = f"SCAN-{datetime.now().strftime('%Y%m%d-%H%M%S')}"

        by_sev = {}
        for f in findings:
            s = f.get("severity","INFO")
            by_sev[s] = by_sev.get(s,0) + 1

        conn = self._conn()
        conn.execute("""
            INSERT OR REPLACE INTO scan_snapshots
            (scan_id, project, branch, scan_time, total,
             critical, high, medium, low, findings_json)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (
            scan_id, project, branch,
            datetime.now(timezone.utc).isoformat(),
            len(findings),
            by_sev.get("CRITICAL",0),
            by_sev.get("HIGH",0),
            by_sev.get("MEDIUM",0),
            by_sev.get("LOW",0),
            json.dumps(findings[:1000], ensure_ascii=False, default=str),
        ))
        conn.commit()
        conn.close()
        return scan_id

    # ── 비교 실행 ─────────────────────────────────────────────────────────────
    def compare(self, base_findings: List[Dict],
                 head_findings: List[Dict],
                 base_label: str = "이전",
                 head_label: str = "현재") -> Dict:
        """
        두 스캔 결과 비교

        Args:
            base_findings: 기준 스캔 결과 (이전)
            head_findings: 비교 스캔 결과 (현재)
            base_label: 기준 스캔 레이블
            head_label: 비교 스캔 레이블

        Returns:
            비교 결과 딕셔너리
        """
        base_map = {_finding_key(f): f for f in base_findings}
        head_map = {_finding_key(f): f for f in head_findings}

        base_keys = set(base_map.keys())
        head_keys = set(head_map.keys())

        # 분류
        new_keys       = head_keys - base_keys          # 신규
        fixed_keys     = base_keys - head_keys          # 해결
        persisted_keys = base_keys & head_keys          # 지속

        # 심각도 변경
        changed = []
        for k in persisted_keys:
            b_sev = base_map[k].get("severity","")
            h_sev = head_map[k].get("severity","")
            if b_sev != h_sev:
                changed.append({
                    "finding": head_map[k],
                    "before": b_sev,
                    "after":  h_sev,
                    "direction": "improved" if self._sev_rank(h_sev) < self._sev_rank(b_sev)
                                 else "worsened",
                })

        new_findings       = [head_map[k] for k in new_keys]
        fixed_findings     = [base_map[k] for k in fixed_keys]
        persisted_findings = [head_map[k] for k in persisted_keys]

        # 통계
        base_by_sev = self._count_by_sev(base_findings)
        head_by_sev = self._count_by_sev(head_findings)

        # 개선률 계산
        base_critical = base_by_sev.get("CRITICAL",0)
        head_critical = head_by_sev.get("CRITICAL",0)
        improvement_rate = 0.0
        if base_critical > 0:
            improvement_rate = (base_critical - head_critical) / base_critical * 100

        # ISMS-P 통제별 집계
        isms_base = self._count_by_isms(base_findings)
        isms_head = self._count_by_isms(head_findings)
        isms_diff = {
            ctrl: isms_head.get(ctrl, 0) - isms_base.get(ctrl, 0)
            for ctrl in set(isms_base) | set(isms_head)
        }

        # 위험도 변화
        risk_delta = {
            sev: head_by_sev.get(sev,0) - base_by_sev.get(sev,0)
            for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]
        }

        result = {
            "base_label":   base_label,
            "head_label":   head_label,
            "compared_at":  datetime.now(timezone.utc).isoformat(),

            # 요약
            "summary": {
                "base_total":   len(base_findings),
                "head_total":   len(head_findings),
                "new_count":    len(new_findings),
                "fixed_count":  len(fixed_findings),
                "persisted_count": len(persisted_findings),
                "changed_count":   len(changed),
                "improvement_rate": round(improvement_rate, 1),
                "overall_trend": "improved" if len(head_findings) < len(base_findings)
                                 else "worsened" if len(head_findings) > len(base_findings)
                                 else "stable",
            },

            # 심각도별 변화
            "severity_delta":  risk_delta,
            "base_by_severity": base_by_sev,
            "head_by_severity": head_by_sev,

            # ISMS-P 개선
            "isms_delta": isms_diff,

            # 상세 목록 (각 최대 50개)
            "new_findings":       sorted(new_findings,
                                         key=lambda f: self._sev_rank(f.get("severity","")),
                                         reverse=True)[:50],
            "fixed_findings":     fixed_findings[:50],
            "persisted_findings": sorted(persisted_findings,
                                         key=lambda f: self._sev_rank(f.get("severity","")),
                                         reverse=True)[:50],
            "changed_severity":   changed[:20],
        }

        # DB 저장
        conn = self._conn()
        conn.execute("""
            INSERT INTO comparison_results
            (base_scan, head_scan, compared_at, new_count, fixed_count,
             persisted_count, changed_count, result_json)
            VALUES (?,?,?,?,?,?,?,?)
        """, (
            base_label, head_label,
            result["compared_at"],
            len(new_findings), len(fixed_findings),
            len(persisted_findings), len(changed),
            json.dumps({
                "summary": result["summary"],
                "severity_delta": risk_delta,
            }, ensure_ascii=False),
        ))
        conn.commit()
        conn.close()

        return result

    # ── 프로젝트 추세 조회 ────────────────────────────────────────────────────
    def get_trend(self, project: str = "default",
                  limit: int = 10) -> List[Dict]:
        """프로젝트의 최근 스캔 추세 조회"""
        conn = self._conn()
        rows = conn.execute("""
            SELECT scan_id, branch, scan_time,
                   total, critical, high, medium, low
            FROM scan_snapshots
            WHERE project=?
            ORDER BY scan_time DESC LIMIT ?
        """, (project, limit)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_latest_comparison(self) -> Optional[Dict]:
        """가장 최근 비교 결과"""
        conn = self._conn()
        row = conn.execute("""
            SELECT * FROM comparison_results ORDER BY id DESC LIMIT 1
        """).fetchone()
        conn.close()
        if row:
            r = dict(row)
            try:
                r["result_json"] = json.loads(r["result_json"])
            except Exception:
                pass
            return r
        return None

    # ── HTML 비교 보고서 ──────────────────────────────────────────────────────
    def generate_diff_report(self, result: Dict, output_path: str) -> str:
        """스캔 비교 결과 HTML 보고서 생성"""
        now  = datetime.now().strftime("%Y-%m-%d %H:%M")
        s    = result["summary"]
        delta = result["severity_delta"]

        def delta_badge(n: int) -> str:
            if n < 0:
                return f'<span style="color:#00ff88">▼{abs(n)}</span>'
            elif n > 0:
                return f'<span style="color:#ff3b5c">▲{n}</span>'
            return '<span style="color:#64748b">―</span>'

        # 신규 발견 rows
        new_rows = ""
        sev_cls = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35","MEDIUM":"#ffd700"}
        for f in result["new_findings"][:20]:
            sev = f.get("severity","")
            c   = sev_cls.get(sev,"#94a3b8")
            rid = f.get("rule_id","")
            fp  = str(f.get("filepath",""))[-60:]
            msg = str(f.get("message",""))[:80]
            new_rows += f"""<tr>
              <td><span style="background:{c}18;color:{c};border:1px solid {c}33;padding:2px 7px;border-radius:3px;font-size:10px;font-family:monospace;font-weight:700">{sev}</span></td>
              <td style="color:#00d4ff;font-size:12px;font-family:monospace">{rid}</td>
              <td style="font-size:11px">{fp}</td>
              <td style="font-size:11px;color:#94a3b8">{msg}</td>
            </tr>"""

        # 해결된 발견 rows
        fixed_rows = ""
        for f in result["fixed_findings"][:10]:
            sev = f.get("severity","")
            c   = sev_cls.get(sev,"#94a3b8")
            rid = f.get("rule_id","")
            fixed_rows += f"""<tr>
              <td><span style="background:{c}18;color:{c};border:1px solid {c}33;padding:2px 7px;border-radius:3px;font-size:10px;font-family:monospace;font-weight:700">{sev}</span></td>
              <td style="color:#00ff88;font-size:12px;font-family:monospace">{rid}</td>
              <td style="font-size:11px;color:#64748b">✅ 해결됨</td>
            </tr>"""

        trend_arrow = {"improved":"📉 개선","worsened":"📈 악화","stable":"➡️ 유지"}
        trend_color = {"improved":"#00ff88","worsened":"#ff3b5c","stable":"#94a3b8"}
        trend_key   = s.get("overall_trend","stable")

        html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST 스캔 비교 보고서</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;
  padding:36px 48px;font-size:13px;line-height:1.7}}
h1{{font-size:1.6rem;color:#00d4ff;margin-bottom:8px;padding-bottom:10px;
  border-bottom:2px solid #00d4ff}}
h2{{font-size:1.1rem;color:#e2e8f0;margin:36px 0 12px;padding-bottom:8px;
  border-bottom:1px solid #1e2d45}}
.grid4{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:14px 0}}
.card{{background:#111827;border:1px solid #1e2d45;border-radius:10px;padding:16px;text-align:center}}
.num{{font-size:2rem;font-weight:700;font-family:monospace}}
.lbl{{font-size:11px;color:#94a3b8;margin-top:3px}}
table{{width:100%;border-collapse:collapse;background:#111827;border-radius:10px;
  overflow:hidden;margin:10px 0}}
th{{background:#0d1220;padding:8px 12px;text-align:left;font-size:11px;
  color:#00d4ff;font-weight:700;text-transform:uppercase}}
td{{padding:7px 12px;border-bottom:1px solid rgba(30,45,69,.4);font-size:12px}}
tr:last-child td{{border-bottom:none}}
.badge{{display:inline-block;padding:2px 8px;border-radius:3px;
  font-size:10px;font-weight:700;font-family:monospace}}
footer{{margin-top:40px;padding-top:12px;border-top:1px solid #1e2d45;
  font-size:11px;color:#64748b;text-align:center}}
</style></head>
<body>
<div style="margin-bottom:12px">
  <span class="badge" style="background:rgba(0,212,255,.1);color:#00d4ff;border:1px solid rgba(0,212,255,.3)">NextSAST v7.1</span>
  <span class="badge" style="margin-left:6px;background:rgba(168,85,247,.1);color:#a855f7;border:1px solid rgba(168,85,247,.3)">스캔 비교 보고서</span>
  <span style="font-size:11px;color:#64748b;margin-left:8px">{now}</span>
</div>

<h1>🔄 스캔 비교 보고서</h1>
<div style="display:flex;gap:20px;margin:12px 0 20px;flex-wrap:wrap">
  <div style="background:rgba(0,212,255,.05);border:1px solid rgba(0,212,255,.2);
    border-radius:8px;padding:10px 16px;font-size:12px">
    <strong style="color:#94a3b8">기준:</strong>
    <span style="color:#e2e8f0;margin-left:6px">{s.get('base_total',0)}건 — {result['base_label']}</span>
  </div>
  <div style="background:rgba(168,85,247,.05);border:1px solid rgba(168,85,247,.2);
    border-radius:8px;padding:10px 16px;font-size:12px">
    <strong style="color:#94a3b8">현재:</strong>
    <span style="color:#e2e8f0;margin-left:6px">{s.get('head_total',0)}건 — {result['head_label']}</span>
  </div>
  <div style="background:rgba(0,255,136,.05);border:1px solid rgba(0,255,136,.2);
    border-radius:8px;padding:10px 16px;font-size:12px">
    <strong style="color:#94a3b8">추세:</strong>
    <span style="color:{trend_color.get(trend_key,'#94a3b8')};margin-left:6px;font-weight:700">
      {trend_arrow.get(trend_key,'')}</span>
  </div>
</div>

<h2>📊 변경 요약</h2>
<div class="grid4">
  <div class="card" style="border-color:#ff3b5c">
    <div class="num" style="color:#ff3b5c">{s['new_count']}</div>
    <div class="lbl">신규 발견<br>(즉각 조치 필요)</div>
  </div>
  <div class="card" style="border-color:#00ff88">
    <div class="num" style="color:#00ff88">{s['fixed_count']}</div>
    <div class="lbl">해결된 취약점<br>(조치 완료)</div>
  </div>
  <div class="card" style="border-color:#ffd700">
    <div class="num" style="color:#ffd700">{s['persisted_count']}</div>
    <div class="lbl">지속 취약점<br>(미해결)</div>
  </div>
  <div class="card" style="border-color:#a855f7">
    <div class="num" style="color:#a855f7">{round(s.get('improvement_rate',0),1)}%</div>
    <div class="lbl">CRITICAL 개선률</div>
  </div>
</div>

<h2>📈 심각도별 변화</h2>
<table>
  <tr><th>심각도</th><th>이전</th><th>현재</th><th>변화</th></tr>
  {"".join(f"""<tr>
    <td><span class="badge" style="background:rgba({'255,59,92' if s2=='CRITICAL' else '255,107,53' if s2=='HIGH' else '255,215,0' if s2=='MEDIUM' else '0,212,255'},.12);color:{'#ff3b5c' if s2=='CRITICAL' else '#ff6b35' if s2=='HIGH' else '#ffd700' if s2=='MEDIUM' else '#00d4ff'}">{s2}</span></td>
    <td style="font-family:monospace">{result['base_by_severity'].get(s2,0)}</td>
    <td style="font-family:monospace">{result['head_by_severity'].get(s2,0)}</td>
    <td>{delta_badge(delta.get(s2,0))}</td>
  </tr>""" for s2 in ["CRITICAL","HIGH","MEDIUM","LOW"])}
</table>

<h2>🆕 신규 발견 (상위 20건)</h2>
{"<table><tr><th>심각도</th><th>규칙 ID</th><th>파일</th><th>내용</th></tr>" + new_rows + "</table>" if new_rows else '<div style="color:#00ff88;padding:12px;background:rgba(0,255,136,.05);border:1px solid rgba(0,255,136,.2);border-radius:8px">✅ 신규 발견 없음</div>'}

<h2>✅ 해결된 취약점 (상위 10건)</h2>
{"<table><tr><th>심각도</th><th>규칙 ID</th><th>상태</th></tr>" + fixed_rows + "</table>" if fixed_rows else '<div style="color:#64748b;padding:12px">해결된 취약점 없음</div>'}

<footer>NextSAST v7.1 스캔 비교 보고서 | 국가기록원 기록관리교육센터 | {now}</footer>
</body></html>"""

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path,"w",encoding="utf-8") as f:
            f.write(html)
        return output_path

    # ── 헬퍼 ──────────────────────────────────────────────────────────────────
    def _sev_rank(self, sev: str) -> int:
        return {"CRITICAL":4,"HIGH":3,"MEDIUM":2,"LOW":1,"INFO":0}.get(sev,0)

    def _count_by_sev(self, findings: List[Dict]) -> Dict[str,int]:
        result = {}
        for f in findings:
            s = f.get("severity","INFO")
            result[s] = result.get(s,0) + 1
        return result

    def _count_by_isms(self, findings: List[Dict]) -> Dict[str,int]:
        result = {}
        for f in findings:
            ctrl = f.get("isms_p_control") or f.get("isms_control","")
            if ctrl:
                result[ctrl] = result.get(ctrl,0) + 1
        return result

    def stats(self) -> Dict:
        conn = self._conn()
        total_snaps = conn.execute(
            "SELECT COUNT(*) FROM scan_snapshots"
        ).fetchone()[0]
        total_comps = conn.execute(
            "SELECT COUNT(*) FROM comparison_results"
        ).fetchone()[0]
        projects = [r[0] for r in conn.execute(
            "SELECT DISTINCT project FROM scan_snapshots"
        ).fetchall()]
        conn.close()
        return {
            "snapshots":   total_snaps,
            "comparisons": total_comps,
            "projects":    projects,
        }

    def compare_vt(self, prev_vt: Dict,
                    curr_vt: Dict) -> Dict:
        """VT 스캔 결과 이전 대비 비교"""
        prev_mal = prev_vt.get("summary",{}).get("malicious",0)
        curr_mal = curr_vt.get("summary",{}).get("malicious",0)
        return {
            "previous_malicious": prev_mal,
            "current_malicious":  curr_mal,
            "delta":              curr_mal - prev_mal,
            "status": "악화" if curr_mal > prev_mal else
                      "개선" if curr_mal < prev_mal else "유지",
            "new_malicious": max(0, curr_mal - prev_mal),
        }

    def compare_sigma(self, prev_sigma: Dict,
                       curr_sigma: Dict) -> Dict:
        """SIGMA 탐지 결과 비교"""
        prev_hits = prev_sigma.get("total_hits",0)
        curr_hits = curr_sigma.get("total_hits",0)
        prev_chain = len(prev_sigma.get("chains",[]))
        curr_chain = len(curr_sigma.get("chains",[]))
        return {
            "hit_delta":   curr_hits - prev_hits,
            "chain_delta": curr_chain - prev_chain,
            "status": "악화" if curr_hits > prev_hits else "개선",
        }



def generate_comparison_html(prev_result: dict, curr_result: dict,
                               output_path: str = None) -> str:
    """스캔 비교 결과 HTML 대시보드 생성"""
    from datetime import datetime
    import os, json

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    prev_sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
    curr_sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}

    for f in prev_result.get("findings",[]):
        s = f.get("severity","MEDIUM")
        if s in prev_sev: prev_sev[s]+=1
    for f in curr_result.get("findings",[]):
        s = f.get("severity","MEDIUM")
        if s in curr_sev: curr_sev[s]+=1

    prev_total = sum(prev_sev.values())
    curr_total = sum(curr_sev.values())
    delta      = curr_total - prev_total
    status     = "악화" if delta > 0 else "개선" if delta < 0 else "유지"
    status_c   = "#ff3b5c" if delta > 0 else "#00ff88" if delta < 0 else "#ffd700"

    rows = ""
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        p = prev_sev[sev]; c = curr_sev[sev]; d = c - p
        sc = {"CRITICAL":"#ff3b5c","HIGH":"#ff6b35","MEDIUM":"#ffd700","LOW":"#00d4ff"}[sev]
        da = f'+{d}' if d > 0 else str(d)
        dc = "#ff3b5c" if d > 0 else "#00ff88" if d < 0 else "#64748b"
        rows += f"""<tr>
<td><span style="color:{sc};font-weight:700">{sev}</span></td>
<td style="font-family:monospace;text-align:center">{p}</td>
<td style="font-family:monospace;text-align:center">{c}</td>
<td style="font-family:monospace;text-align:center;color:{dc};font-weight:700">{da}</td>
</tr>"""

    html = f"""<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8">
<title>NextSAST v7.1 스캔 비교</title>
<link href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;700&display=swap" rel="stylesheet">
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#05080f;color:#e2e8f0;font-family:'Noto Sans KR',sans-serif;padding:36px 48px}}
h1{{font-size:1.5rem;color:#00d4ff;border-bottom:2px solid #00d4ff;padding-bottom:10px;margin-bottom:18px}}
h2{{font-size:1.05rem;margin:24px 0 10px;padding-bottom:6px;border-bottom:1px solid #1e2d45}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0}}
.card{{background:#111827;border:1px solid #1e2d45;border-radius:8px;padding:14px;text-align:center}}
.num{{font-size:1.8rem;font-weight:700;font-family:monospace}}
.lbl{{font-size:10.5px;color:#64748b;margin-top:3px}}
table{{width:100%;border-collapse:collapse;background:#111827;border-radius:8px;overflow:hidden;margin:8px 0}}
th{{background:#0d1220;padding:8px 12px;text-align:left;font-size:11px;color:#00d4ff;font-weight:700}}
td{{padding:7px 12px;border-bottom:1px solid rgba(30,45,69,.3)}}
tr:last-child td{{border-bottom:none}}
footer{{margin-top:32px;padding-top:10px;border-top:1px solid #1e2d45;font-size:11px;color:#64748b;text-align:center}}
</style></head>
<body>
<div style="margin-bottom:10px;display:flex;gap:8px">
  <span style="background:rgba(0,212,255,.1);color:#00d4ff;border:1px solid rgba(0,212,255,.3);padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700">NextSAST v7.1</span>
  <span style="background:rgba(168,85,247,.08);color:#a855f7;border:1px solid rgba(168,85,247,.2);padding:2px 8px;border-radius:4px;font-size:10px">스캔 비교 보고서</span>
  <span style="font-size:11px;color:#64748b;margin-left:auto">{now}</span>
</div>
<h1>📊 스캔 결과 비교 대시보드</h1>

<div style="background:rgba({('255,59,92' if delta>0 else '0,255,136' if delta<0 else '255,215,0')},.06);border:1px solid rgba({('255,59,92' if delta>0 else '0,255,136' if delta<0 else '255,215,0')},.3);border-radius:8px;padding:12px 16px;margin-bottom:18px">
  <strong style="color:{status_c}">{status}</strong> — 이전 대비 
  <span style="font-family:monospace;color:{status_c};font-weight:700">{('+' if delta>0 else '')}{delta}</span>건
  ({prev_total} → {curr_total})
</div>

<h2>심각도별 비교</h2>
<div class="grid">
  <div class="card"><div class="lbl">이전 스캔</div><div class="num" style="color:#94a3b8">{prev_total}</div><div class="lbl">총 발견</div></div>
  <div class="card"><div class="lbl">현재 스캔</div><div class="num" style="color:#00d4ff">{curr_total}</div><div class="lbl">총 발견</div></div>
  <div class="card"><div class="lbl">변화</div><div class="num" style="color:{status_c}">{('+' if delta>0 else '')}{delta}</div><div class="lbl">{status}</div></div>
  <div class="card"><div class="lbl">CRITICAL</div><div class="num" style="color:{'#ff3b5c' if curr_sev['CRITICAL']>0 else '#00ff88'}">{curr_sev['CRITICAL']}</div><div class="lbl">현재</div></div>
</div>

<table>
  <tr><th>심각도</th><th style="text-align:center">이전</th><th style="text-align:center">현재</th><th style="text-align:center">변화</th></tr>
  {rows}
</table>

<footer>NextSAST v7.1 스캔 비교 | {now}</footer>
</body></html>"""

    if output_path:
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
    return html
