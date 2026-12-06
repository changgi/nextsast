"""
vex_manager.py — VEX(Vulnerability Exploitability eXchange) 관리 모듈
기획서 섹션 5 완전 구현:
  CycloneDX v1.6 VEX 생성 + 오탐 정제 워크플로우
  상태: exploitable / not_affected / in_triage / resolved
  정당성: vulnerable_code_not_in_execute_path / protected_by_mitigating_control 등
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from typing import Dict, List
from cve_pipeline.cve_db import CVEDatabase

# VEX 상태 정의 (CycloneDX 표준)
VEX_STATES = {
    "exploitable":   "악용 가능 — 즉각 대응 필요",
    "not_affected":  "영향 없음 — 오탐 처리",
    "in_triage":     "분석 중 — 보안팀 검토",
    "resolved":      "해결됨 — 패치/리팩토링 완료",
}

# 정당성 코드 (기획서 5.2)
VEX_JUSTIFICATIONS = {
    "vulnerable_code_not_in_execute_path":
        "취약한 라이브러리가 포함되어 있으나 애플리케이션에서 해당 기능을 호출하지 않음",
    "protected_by_mitigating_control":
        "코드 결함은 있으나 방화벽/WAF/내부망 격리로 익스플로잇 통신 차단",
    "vulnerable_code_cannot_be_controlled_by_adversary":
        "취약한 코드 경로가 존재하나 외부 공격자가 제어 불가",
    "component_not_present":
        "SBOM에 등재되었으나 실제 런타임 환경에 배포되지 않은 컴포넌트",
    "inline_mitigations_already_exist":
        "코드 내 별도 검증 로직으로 취약점 악용 불가",
}


class VEXManager:
    """VEX 상태 관리 + CycloneDX JSON 생성"""

    def __init__(self, db: CVEDatabase):
        self.db = db

    # ─── 상태 설정 ─────────────────────────────────────
    def set_state(
        self,
        cve_id:        str,
        project_id:    str,
        state:         str,
        justification: str = None,
        detail:        str = "",
        analyst_id:    str = "system",
        response:      List[str] = None,
    ) -> Dict:
        """VEX 상태 설정 (기획서 5.2 워크플로우)"""
        if state not in VEX_STATES:
            raise ValueError(f"유효하지 않은 VEX 상태: {state}")
        if state == "not_affected" and not justification:
            raise ValueError("not_affected 상태는 justification 필수")

        now = datetime.now(timezone.utc).isoformat()
        self.db._conn.execute("""
            INSERT INTO vex (
                cve_id, project_id, state, justification,
                response, detail, analyst_id, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(cve_id, project_id) DO UPDATE SET
                state         = excluded.state,
                justification = excluded.justification,
                response      = excluded.response,
                detail        = excluded.detail,
                analyst_id    = excluded.analyst_id,
                updated_at    = excluded.updated_at
        """, (
            cve_id, project_id, state, justification,
            json.dumps(response or []), detail, analyst_id, now, now
        ))
        self.db.commit()
        return {
            "cve_id": cve_id, "project_id": project_id,
            "state": state, "updated_at": now,
            "message": VEX_STATES[state],
        }

    def approve(
        self, cve_id: str, project_id: str,
        approved_by: str, comment: str = ""
    ) -> bool:
        """보안 책임자 승인 (ISMS-P 감사 증적용)"""
        now = datetime.now(timezone.utc).isoformat()
        cur = self.db._conn.execute("""
            UPDATE vex SET approved_by=?, approved_at=?, detail=detail||?
            WHERE cve_id=? AND project_id=?
        """, (approved_by, now,
              f"\n[{now}] 승인: {approved_by} — {comment}",
              cve_id, project_id))
        self.db.commit()
        return cur.rowcount > 0

    # ─── CycloneDX VEX JSON 생성 ──────────────────────
    def export_cyclonedx(self, project_id: str, scan_id: str = None) -> Dict:
        """
        CycloneDX v1.6 VEX JSON 생성
        기획서 5.2 아티팩트 포맷
        """
        rows = self.db._conn.execute("""
            SELECT v.*, c.cvss_v3_score, c.cvss_v3_severity,
                   c.epss_score, c.is_kev, c.description_en
            FROM vex v
            LEFT JOIN cve c ON v.cve_id = c.cve_id
            WHERE v.project_id = ?
            ORDER BY v.updated_at DESC
        """, (project_id,)).fetchall()

        vulnerabilities = []
        for r in rows:
            resp_list = []
            try:
                resp_list = json.loads(r["response"] or "[]")
            except Exception:
                pass

            entry = {
                "bom-ref":  f"vex-{r['cve_id']}-{project_id}",
                "id":       r["cve_id"],
                "source": {
                    "name": "NVD",
                    "url":  f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}",
                },
                "ratings": [{
                    "source": {"name": "NVD"},
                    "score":  r["cvss_v3_score"] or 0,
                    "severity": (r["cvss_v3_severity"] or "NONE").lower(),
                    "method": "CVSSv31",
                }],
                "analysis": {
                    "state":         r["state"],
                    "justification": r["justification"] or "",
                    "response":      resp_list,
                    "detail":        r["detail"] or "",
                },
                "_meta": {
                    "analyst":     r["analyst_id"],
                    "approved_by": r["approved_by"] or "",
                    "updated_at":  r["updated_at"],
                    "approved_at": r["approved_at"] or "",
                    "epss_score":  r["epss_score"] or 0,
                    "is_kev":      bool(r["is_kev"]),
                },
            }
            vulnerabilities.append(entry)

        return {
            "bomFormat":   "CycloneDX",
            "specVersion": "1.6",
            "version":     1,
            "serialNumber": f"urn:uuid:nextsast-vex-{project_id}",
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"name": "NextSAST", "version": "7.1.0"}],
                "component": {"type": "application", "name": project_id},
            },
            "vulnerabilities": vulnerabilities,
        }

    # ─── 오탐 분석 (노이즈 제거) ──────────────────────
    def get_noise_reduction_stats(self, project_id: str) -> Dict:
        """VEX 기반 오탐 제거 통계 (기획서 5.2)"""
        total = self.db._conn.execute(
            "SELECT COUNT(*) FROM vex WHERE project_id=?", (project_id,)
        ).fetchone()[0]
        not_affected = self.db._conn.execute(
            "SELECT COUNT(*) FROM vex WHERE project_id=? AND state='not_affected'",
            (project_id,)
        ).fetchone()[0]
        resolved = self.db._conn.execute(
            "SELECT COUNT(*) FROM vex WHERE project_id=? AND state='resolved'",
            (project_id,)
        ).fetchone()[0]
        exploitable = self.db._conn.execute(
            "SELECT COUNT(*) FROM vex WHERE project_id=? AND state='exploitable'",
            (project_id,)
        ).fetchone()[0]

        noise_pct = round(not_affected / total * 100, 1) if total else 0
        return {
            "project_id":       project_id,
            "total_vex":        total,
            "exploitable":      exploitable,
            "not_affected":     not_affected,
            "resolved":         resolved,
            "in_triage":        total - exploitable - not_affected - resolved,
            "noise_reduction":  f"{noise_pct}%",
            "actionable_only":  f"{100 - noise_pct}%",
        }

    # ─── ISMS-P 감사 대장 ─────────────────────────────
    def export_isms_audit_log(self, project_id: str) -> List[Dict]:
        """
        ISMS-P 2.11.2 감사 증적 — VEX 예외 처리 승인 대장
        기획서 6.2 보고서 구성요소
        """
        rows = self.db._conn.execute("""
            SELECT v.cve_id, v.state, v.justification, v.detail,
                   v.analyst_id, v.approved_by, v.approved_at, v.updated_at,
                   c.cvss_v3_score, c.cvss_v3_severity, c.is_kev, c.description_en
            FROM vex v
            LEFT JOIN cve c ON v.cve_id = c.cve_id
            WHERE v.project_id = ?
            ORDER BY v.approved_at DESC NULLS LAST
        """, (project_id,)).fetchall()

        return [{
            "cve_id":       r["cve_id"],
            "severity":     r["cvss_v3_severity"] or "UNKNOWN",
            "cvss":         r["cvss_v3_score"] or 0,
            "is_kev":       bool(r["is_kev"]),
            "vex_state":    r["state"],
            "justification": VEX_JUSTIFICATIONS.get(
                r["justification"] or "", r["justification"] or ""
            ),
            "detail":       r["detail"] or "",
            "analyst":      r["analyst_id"],
            "approved_by":  r["approved_by"] or "미승인",
            "approved_at":  r["approved_at"] or "",
            "last_updated": r["updated_at"],
            "description":  (r["description_en"] or "")[:200],
        } for r in rows]
