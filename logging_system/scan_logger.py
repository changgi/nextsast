"""
logging_system/scan_logger.py — NextSAST v7.1 스캔 단계별 로그 래퍼

각 스캔 단계마다 시작/종료/진행률/발견/오류를 구조화하여 기록.
에이전트, 도구, 파일 단위로 세세하게 남김.
"""
from __future__ import annotations

import time
import os
from typing import Dict, List, Optional, Any
from .nextsast_logger import NexTSASTLogger, LogKind


class ScanPhaseLogger:
    """
    단일 스캔 단계 로거 — 파일 순회, 도구 실행, 결과 기록을 세세하게 남김
    """

    # ── 스캔 초기화 단계 ──────────────────────────────────────────────────────
    def scan_init(self, log: NexTSASTLogger, scan_id: str,
                  target_path: str, options: Dict) -> None:
        log.audit("INIT", "SCAN_MANAGER", "SCAN_CREATED",
                  f"스캔 세션 생성 — {scan_id}",
                  {"scan_id": scan_id, "target": target_path, "options": options})
        log.exec("INIT", "SCAN_MANAGER", "TARGET_VALIDATE",
                 f"스캔 대상 검증: {target_path}",
                 {"exists": os.path.exists(target_path),
                  "abs_path": os.path.abspath(target_path)})

    # ── 파일 탐색 단계 ────────────────────────────────────────────────────────
    def file_discovery(self, log: NexTSASTLogger, path: str) -> Dict:
        log.progress("DISCOVERY", "FILE_WALKER", "DISCOVERY_START",
                     f"파일 탐색 시작: {path}", current=0, total=0)
        start = time.time()
        files: Dict[str, List[str]] = {}
        total = 0
        for root, _, fnames in os.walk(path):
            for fname in fnames:
                ext = os.path.splitext(fname)[1].lower()
                fp  = os.path.join(root, fname)
                files.setdefault(ext, []).append(fp)
                total += 1

        dur_ms = int((time.time() - start) * 1000)
        by_ext = {k: len(v) for k, v in files.items()}
        log.exec("DISCOVERY", "FILE_WALKER", "DISCOVERY_DONE",
                 f"파일 탐색 완료 — {total}개 파일",
                 {"total_files": total, "by_extension": by_ext,
                  "duration_ms": dur_ms}, duration_ms=dur_ms)
        return files

    # ── 도구 실행 단계 ────────────────────────────────────────────────────────
    def tool_start(self, log: NexTSASTLogger, tool: str, target: str,
                   config: Dict = None) -> float:
        log.exec("TOOL_RUN", tool.upper(), "TOOL_START",
                 f"[{tool}] 실행 시작 → {target}",
                 {"tool": tool, "target": target, "config": config or {}})
        log.audit("TOOL_RUN", tool.upper(), "TOOL_INVOKED",
                  f"외부 도구 호출: {tool}",
                  {"tool": tool, "target": target})
        return time.time()

    def tool_progress(self, log: NexTSASTLogger, tool: str,
                      current: int, total: int, current_file: str = "") -> None:
        msg = f"[{tool}] 진행 중 {current}/{total}"
        if current_file:
            msg += f" — {os.path.basename(current_file)}"
        log.progress("TOOL_RUN", tool.upper(), "TOOL_PROGRESS",
                     msg, current=current, total=total,
                     data={"current_file": current_file})

    def tool_done(self, log: NexTSASTLogger, tool: str, start_time: float,
                  findings_count: int, error_count: int = 0) -> None:
        dur_ms = int((time.time() - start_time) * 1000)
        log.exec("TOOL_RUN", tool.upper(), "TOOL_DONE",
                 f"[{tool}] 완료 — 발견:{findings_count}개 "
                 f"오류:{error_count}개",
                 {"tool": tool, "findings": findings_count,
                  "errors": error_count, "duration_ms": dur_ms},
                 duration_ms=dur_ms)

    def tool_error(self, log: NexTSASTLogger, tool: str, error: Exception,
                   phase: str = "TOOL_RUN") -> None:
        log.error(phase, tool.upper(), "TOOL_FAILED",
                  f"[{tool}] 실행 실패: {error}",
                  exc=error,
                  data={"tool": tool})

    def tool_skipped(self, log: NexTSASTLogger, tool: str, reason: str) -> None:
        log.warning("TOOL_RUN", tool.upper(), "TOOL_SKIPPED",
                    f"[{tool}] 건너뜀 — {reason}",
                    {"tool": tool, "reason": reason})

    # ── Finding 기록 ──────────────────────────────────────────────────────────
    def finding(self, log: NexTSASTLogger, finding: Dict,
                phase: str = "ANALYSIS") -> None:
        sev   = finding.get("severity", "INFO")
        fpath = finding.get("filepath", "")
        line  = finding.get("line", 0)
        rule  = finding.get("rule_id", "")
        tool  = finding.get("tool", "nextsast")
        msg   = finding.get("message", "")
        cwes  = ",".join(finding.get("cwe_ids", []))
        isms  = finding.get("isms_p_control", "")

        log.result(phase, tool.upper(), "FINDING_DETECTED",
                   f"[{sev}] {os.path.basename(fpath)}:{line} "
                   f"— {msg[:80]}",
                   data={
                       "tool": tool, "rule_id": rule,
                       "filepath": fpath, "line": line,
                       "cwe_ids": finding.get("cwe_ids", []),
                       "cwe_str": cwes,
                       "isms_p_control": isms,
                       "owasp_2025": finding.get("owasp_2025", ""),
                   },
                   severity=sev,
                   file_path=fpath,
                   rule_id=rule)

    def findings_batch(self, log: NexTSASTLogger, tool: str,
                       findings: List[Dict], phase: str = "ANALYSIS") -> None:
        """다수 finding을 배치 기록 (개별 + 요약)"""
        for f in findings:
            self.finding(log, f, phase)

        by_sev: Dict[str, int] = {}
        by_cwe: Dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
            for c in f.get("cwe_ids", []):
                by_cwe[c] = by_cwe.get(c, 0) + 1

        log.result(phase, tool.upper(), "FINDINGS_SUMMARY",
                   f"[{tool}] 발견 요약: 총 {len(findings)}개 "
                   f"(CRITICAL:{by_sev.get('CRITICAL',0)} "
                   f"HIGH:{by_sev.get('HIGH',0)} "
                   f"MEDIUM:{by_sev.get('MEDIUM',0)} "
                   f"LOW:{by_sev.get('LOW',0)})",
                   data={"tool": tool, "total": len(findings),
                         "by_severity": by_sev,
                         "top_cwe": sorted(by_cwe.items(),
                                           key=lambda x: -x[1])[:5]})

    # ── CVE 파이프라인 ────────────────────────────────────────────────────────
    def cve_fetch_start(self, log: NexTSASTLogger, source: str) -> float:
        log.exec("CVE", "CVE_PIPELINE", "CVE_FETCH_START",
                 f"CVE 수집 시작: {source}",
                 {"source": source})
        return time.time()

    def cve_fetch_done(self, log: NexTSASTLogger, source: str,
                       count: int, start_time: float) -> None:
        dur_ms = int((time.time() - start_time) * 1000)
        log.exec("CVE", "CVE_PIPELINE", "CVE_FETCH_DONE",
                 f"CVE 수집 완료: {source} — {count}개",
                 {"source": source, "count": count, "duration_ms": dur_ms},
                 duration_ms=dur_ms)

    def cve_match(self, log: NexTSASTLogger, cve_id: str, package: str,
                  severity: str, epss: float = 0.0) -> None:
        log.result("CVE", "CVE_MATCHER", "CVE_MATCHED",
                   f"CVE 매칭: {cve_id} → {package} [{severity}]",
                   data={"cve_id": cve_id, "package": package,
                         "epss_score": epss},
                   severity=severity, rule_id=cve_id)

    # ── ISMS-P 감사 ───────────────────────────────────────────────────────────
    def isms_audit(self, log: NexTSASTLogger, control: str,
                   status: str, details: str) -> None:
        log.audit("COMPLIANCE", "ISMS_MAPPER", "ISMS_CONTROL_CHECK",
                  f"ISMS-P {control}: {status} — {details}",
                  {"control": control, "status": status, "details": details})

    # ── 리포트 생성 ───────────────────────────────────────────────────────────
    def report_start(self, log: NexTSASTLogger, fmt: str) -> float:
        log.exec("REPORT", "REPORTER", "REPORT_START",
                 f"리포트 생성 시작: {fmt}", {"format": fmt})
        return time.time()

    def report_done(self, log: NexTSASTLogger, fmt: str,
                    path: str, start_time: float) -> None:
        dur_ms = int((time.time() - start_time) * 1000)
        log.exec("REPORT", "REPORTER", "REPORT_DONE",
                 f"리포트 저장: {path}",
                 {"format": fmt, "path": path, "duration_ms": dur_ms},
                 duration_ms=dur_ms)
        log.audit("REPORT", "REPORTER", "REPORT_SAVED",
                  f"산출물 저장 완료: {path}",
                  {"format": fmt, "path": path, "size_bytes":
                   os.path.getsize(path) if os.path.exists(path) else 0})


# 싱글턴 인스턴스
scan_log = ScanPhaseLogger()
