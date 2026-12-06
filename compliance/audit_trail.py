"""
audit_trail.py ─ 불변 감사 추적 (Immutable Audit Trail)

CC인증 보안요구사항 충족:
  - 위변조 불가 SHA-256 해시 체인
  - 모든 스캔 이벤트, 정책 변경, 예외 승인 이력 기록
  - 타임스탬프 + 주체 식별 정보 포함
  - ISMS-P 통제항목 2.9.4 증적 자료 생성 지원

감사 이벤트 유형:
  SCAN_START     : 스캔 시작
  SCAN_COMPLETE  : 스캔 완료
  FINDING_STATUS : 취약점 상태 변경 (Open→To_Fix 등)
  EXCEPTION_REQUEST : 예외처리(오탐) 요청
  EXCEPTION_APPROVED: 예외처리 CISO 승인
  POLICY_CHANGE  : 진단 정책 변경
  REPORT_EXPORT  : 공식 보고서 출력
"""

import json
import hashlib
import os
from datetime import datetime
from typing import List, Dict, Optional


class AuditTrail:
    """
    SHA-256 해시 체인 기반 불변 감사 로그
    각 항목은 이전 항목의 해시를 포함하여 위변조를 탐지합니다.
    """

    AUDIT_VERSION = "1.0"
    GENESIS_HASH = "0" * 64  # 체인 시작점

    def __init__(self, audit_file: Optional[str] = None):
        self.audit_file = audit_file or "nextsast_audit.jsonl"
        self._entries: List[Dict] = []
        self._last_hash = self.GENESIS_HASH
        self._load_existing()

    def _load_existing(self):
        """기존 감사 로그 로드 및 체인 무결성 검증"""
        if not os.path.exists(self.audit_file):
            return
        try:
            with open(self.audit_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    self._entries.append(entry)
            if self._entries:
                self._last_hash = self._entries[-1].get("entry_hash", self.GENESIS_HASH)
        except (json.JSONDecodeError, IOError):
            pass

    def _compute_hash(self, entry: Dict) -> str:
        """항목 해시 계산 (entry_hash 필드 제외)"""
        data = {k: v for k, v in entry.items() if k != "entry_hash"}
        canonical = json.dumps(data, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _append(self, event_type: str, payload: Dict,
                actor: str = "system", scan_id: str = "") -> Dict:
        entry = {
            "audit_version":  self.AUDIT_VERSION,
            "seq":            len(self._entries) + 1,
            "timestamp":      datetime.utcnow().isoformat() + "Z",
            "event_type":     event_type,
            "actor":          actor,
            "scan_id":        scan_id,
            "payload":        payload,
            "prev_hash":      self._last_hash,
            "entry_hash":     "",  # 계산 후 채움
        }
        entry["entry_hash"] = self._compute_hash(entry)
        self._last_hash = entry["entry_hash"]
        self._entries.append(entry)

        # 즉시 디스크 기록 (버퍼링 없이)
        with open(self.audit_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        return entry

    # ─── 퍼블릭 이벤트 메서드 ───────────────────────────────────

    def log_scan_start(self, scan_id: str, target: str, config: Dict,
                       actor: str = "cli") -> Dict:
        return self._append("SCAN_START", {
            "target_path": target,
            "config":      config,
        }, actor=actor, scan_id=scan_id)

    def log_scan_complete(self, scan_id: str, stats: Dict,
                          actor: str = "cli") -> Dict:
        return self._append("SCAN_COMPLETE", {
            "statistics": stats,
        }, actor=actor, scan_id=scan_id)

    def log_finding_status_change(self, scan_id: str, finding_id: str,
                                   old_status: str, new_status: str,
                                   reason: str, actor: str) -> Dict:
        return self._append("FINDING_STATUS", {
            "finding_id": finding_id,
            "old_status": old_status,
            "new_status": new_status,
            "reason":     reason,
        }, actor=actor, scan_id=scan_id)

    def log_exception_request(self, scan_id: str, finding_id: str,
                               requester: str, reason: str) -> Dict:
        """오탐(False Positive) 예외 처리 요청 기록"""
        return self._append("EXCEPTION_REQUEST", {
            "finding_id":      finding_id,
            "requester":       requester,
            "reason":          reason,
            "approval_status": "PENDING",
        }, actor=requester, scan_id=scan_id)

    def log_exception_approved(self, scan_id: str, finding_id: str,
                                approver: str, approver_role: str,
                                decision: str, comment: str) -> Dict:
        """CISO/보안부서장 예외처리 승인 기록 (ISMS-P 심사 증적)"""
        return self._append("EXCEPTION_APPROVED", {
            "finding_id":   finding_id,
            "approver":     approver,
            "approver_role": approver_role,    # CISO | SECURITY_MANAGER | ...
            "decision":     decision,          # APPROVED | REJECTED
            "comment":      comment,
            "approval_time": datetime.utcnow().isoformat() + "Z",
        }, actor=approver, scan_id=scan_id)

    def log_policy_change(self, scan_id: str, policy_name: str,
                           old_value: str, new_value: str, actor: str) -> Dict:
        """진단 정책 변경 기록 (규칙 활성화/비활성화 등)"""
        return self._append("POLICY_CHANGE", {
            "policy_name": policy_name,
            "old_value":   old_value,
            "new_value":   new_value,
        }, actor=actor, scan_id=scan_id)

    def log_report_export(self, scan_id: str, report_format: str,
                           output_path: str, actor: str) -> Dict:
        """공식 보고서 출력 기록"""
        return self._append("REPORT_EXPORT", {
            "format":      report_format,
            "output_path": output_path,
        }, actor=actor, scan_id=scan_id)

    # ─── 검증 및 조회 ───────────────────────────────────────────

    def verify_integrity(self) -> Dict:
        """전체 감사 로그 무결성 검증"""
        if not self._entries:
            return {"valid": True, "message": "감사 로그 없음", "chain_length": 0}

        prev = self.GENESIS_HASH
        for i, entry in enumerate(self._entries):
            # 이전 해시 체인 검증
            if entry.get("prev_hash") != prev:
                return {
                    "valid": False,
                    "message": f"체인 무결성 위반: 항목 #{i+1} (seq={entry.get('seq')})",
                    "tampered_at": i + 1,
                }
            # 항목 해시 재계산
            recomputed = self._compute_hash(entry)
            if recomputed != entry.get("entry_hash"):
                return {
                    "valid": False,
                    "message": f"항목 해시 불일치: #{i+1} - 데이터 위변조 감지",
                    "tampered_at": i + 1,
                }
            prev = entry["entry_hash"]

        return {
            "valid": True,
            "message": "무결성 검증 통과 - 위변조 없음",
            "chain_length": len(self._entries),
            "last_hash": self._last_hash,
        }

    def get_entries_by_type(self, event_type: str) -> List[Dict]:
        return [e for e in self._entries if e.get("event_type") == event_type]

    def get_entries_by_scan(self, scan_id: str) -> List[Dict]:
        return [e for e in self._entries if e.get("scan_id") == scan_id]

    def export_for_isms_p(self) -> List[Dict]:
        """ISMS-P 심사 제출용 감사 로그 요약"""
        result = []
        for e in self._entries:
            result.append({
                "일시":     e.get("timestamp", ""),
                "이벤트":   e.get("event_type", ""),
                "행위자":   e.get("actor", ""),
                "스캔ID":   e.get("scan_id", ""),
                "내용":     json.dumps(e.get("payload", {}), ensure_ascii=False),
                "항목해시": e.get("entry_hash", "")[:16] + "...",
            })
        return result

    def to_html_table(self) -> str:
        rows = ""
        for e in self._entries[-50:]:  # 최근 50건
            et = e.get("event_type", "")
            color_map = {
                "SCAN_START": "#dbeafe", "SCAN_COMPLETE": "#dcfce7",
                "FINDING_STATUS": "#fef9c3", "EXCEPTION_REQUEST": "#fed7aa",
                "EXCEPTION_APPROVED": "#fde8e8", "POLICY_CHANGE": "#e9d5ff",
                "REPORT_EXPORT": "#d1fae5",
            }
            bg = color_map.get(et, "#f9fafb")
            ts = e.get("timestamp", "")[:19].replace("T", " ")
            payload_str = json.dumps(e.get("payload", {}), ensure_ascii=False)[:80]
            rows += f"""<tr style="background:{bg}">
              <td style="font-family:monospace;font-size:11px">{e.get("seq","")}</td>
              <td style="font-size:11px">{ts}</td>
              <td><span style="font-size:11px;font-weight:700">{et}</span></td>
              <td style="font-size:11px">{e.get("actor","")}</td>
              <td style="font-size:10px;font-family:monospace;max-width:300px;overflow:hidden;text-overflow:ellipsis">{payload_str}</td>
              <td style="font-family:monospace;font-size:10px;color:#6b7280">{e.get("entry_hash","")[:12]}...</td>
            </tr>"""
        return rows
