"""
logging_system/nextsast_logger.py — NextSAST v7.1 통합 로깅 시스템

로그 종류:
  ERROR    — 에러 로그 (예외, 실패, 중단)
  EXEC     — 수행 로그 (각 단계 시작/종료, 소요시간)
  RESULT   — 결과 로그 (발견 수, 심각도, CWE, ISMS-P)
  PROGRESS — 진행 로그 (퍼센트, 현재 파일, 남은 작업)
  AUDIT    — 감사 로그 (불변, 타임스탬프+서명)

출력 포맷: 콘솔(컬러) + JSON 파일 + 텍스트 파일 동시 기록
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
import traceback
import threading
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from enum import Enum
from dataclasses import dataclass, field, asdict


# ══ 로그 레벨 정의 ═══════════════════════════════════════════════════════════
class LogKind(str, Enum):
    ERROR    = "ERROR"
    EXEC     = "EXEC"
    RESULT   = "RESULT"
    PROGRESS = "PROGRESS"
    AUDIT    = "AUDIT"
    DEBUG    = "DEBUG"
    WARNING  = "WARNING"


# ANSI 컬러 코드
_C = {
    "RESET":   "\033[0m",
    "RED":     "\033[91m",
    "GREEN":   "\033[92m",
    "YELLOW":  "\033[93m",
    "BLUE":    "\033[94m",
    "CYAN":    "\033[96m",
    "MAGENTA": "\033[95m",
    "WHITE":   "\033[97m",
    "BOLD":    "\033[1m",
    "DIM":     "\033[2m",
    "ORANGE":  "\033[38;5;208m",
}

_KIND_COLOR = {
    LogKind.ERROR:    _C["RED"] + _C["BOLD"],
    LogKind.EXEC:     _C["CYAN"],
    LogKind.RESULT:   _C["GREEN"],
    LogKind.PROGRESS: _C["BLUE"],
    LogKind.AUDIT:    _C["MAGENTA"],
    LogKind.DEBUG:    _C["DIM"],
    LogKind.WARNING:  _C["YELLOW"],
}

_KIND_ICON = {
    LogKind.ERROR:    "✖",
    LogKind.EXEC:     "▶",
    LogKind.RESULT:   "◉",
    LogKind.PROGRESS: "↻",
    LogKind.AUDIT:    "🔒",
    LogKind.DEBUG:    "·",
    LogKind.WARNING:  "⚠",
}


@dataclass
class LogEntry:
    """단일 로그 엔트리"""
    timestamp:    str
    timestamp_ms: int          # epoch milliseconds
    kind:         str          # LogKind 값
    phase:        str          # 수행 단계 (INIT/SCAN/CVE/REPORT 등)
    agent:        str          # 에이전트 이름 또는 모듈명
    event:        str          # 이벤트 코드 (SCAN_START, FINDING_DETECTED 등)
    message:      str
    data:         Dict         # 구조화 데이터
    duration_ms:  Optional[int] = None  # 소요 시간 (EXEC 로그)
    error_type:   Optional[str] = None  # ERROR 로그 예외 타입
    traceback:    Optional[str] = None  # ERROR 로그 스택 트레이스
    severity:     Optional[str] = None  # RESULT 로그 심각도
    file_path:    Optional[str] = None  # 스캔 대상 파일
    rule_id:      Optional[str] = None  # 룰 ID
    thread_id:    str = ""
    pid:          int = 0
    checksum:     str = ""    # 로그 무결성 해시 (AUDIT)


class NexTSASTLogger:
    """
    NextSAST 통합 로깅 클래스

    사용:
        logger = NexTSASTLogger(log_dir="./logs", scan_id="scan-001")
        with logger.phase("SCAN", "bandit"):
            findings = bandit.scan(path)
            logger.result("FINDING_BATCH", findings_count=len(findings), ...)
    """

    def __init__(self,
                 log_dir: str = "./logs",
                 scan_id: str = None,
                 console: bool = True,
                 json_output: bool = True,
                 text_output: bool = True,
                 min_level: LogKind = LogKind.DEBUG):
        self.log_dir   = Path(log_dir)
        self.scan_id   = scan_id or self._gen_scan_id()
        self.console   = console
        self.json_out  = json_output
        self.text_out  = text_output
        self.min_level = min_level
        self._lock     = threading.Lock()
        self._entries: List[LogEntry] = []
        self._start_ts = time.time()
        self._phase_stack: List[tuple] = []  # (phase, agent, start_ms)

        # 로그 디렉토리 생성
        self.log_dir.mkdir(parents=True, exist_ok=True)
        scan_dir = self.log_dir / self.scan_id
        scan_dir.mkdir(exist_ok=True)

        # 로그 파일 경로
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._json_path  = scan_dir / f"nextsast_{ts}.json"
        self._error_path = scan_dir / f"nextsast_{ts}_error.log"
        self._exec_path  = scan_dir / f"nextsast_{ts}_exec.log"
        self._result_path= scan_dir / f"nextsast_{ts}_result.log"
        self._prog_path  = scan_dir / f"nextsast_{ts}_progress.log"
        self._audit_path = scan_dir / f"nextsast_{ts}_audit.log"
        self._full_path  = scan_dir / f"nextsast_{ts}_full.log"

        # JSON 로그 스트림 (줄 단위 JSON)
        self._json_file  = open(self._json_path,  "a", encoding="utf-8") if json_output else None
        self._full_file  = open(self._full_path,  "a", encoding="utf-8") if text_output else None

        # 시작 로그
        self.exec("SYSTEM", "NEXTSAST", "LOGGER_INIT",
                  f"NextSAST v7.1 로깅 시작 — scan_id={self.scan_id}",
                  {"log_dir": str(self.log_dir), "scan_id": self.scan_id,
                   "json": str(self._json_path), "full": str(self._full_path)})

    # ── 편의 메서드 ───────────────────────────────────────────────────────────

    def exec(self, phase: str, agent: str, event: str, message: str,
             data: Dict = None, duration_ms: int = None) -> LogEntry:
        return self._write(LogKind.EXEC, phase, agent, event, message,
                           data or {}, duration_ms=duration_ms)

    def error(self, phase: str, agent: str, event: str, message: str,
              exc: Exception = None, data: Dict = None) -> LogEntry:
        tb_str = traceback.format_exc() if exc else None
        err_type = type(exc).__name__ if exc else None
        return self._write(LogKind.ERROR, phase, agent, event, message,
                           data or {}, error_type=err_type, traceback=tb_str)

    def result(self, phase: str, agent: str, event: str, message: str,
               data: Dict = None, severity: str = None,
               file_path: str = None, rule_id: str = None) -> LogEntry:
        return self._write(LogKind.RESULT, phase, agent, event, message,
                           data or {}, severity=severity,
                           file_path=file_path, rule_id=rule_id)

    def progress(self, phase: str, agent: str, event: str, message: str,
                 current: int = 0, total: int = 0, pct: float = None,
                 data: Dict = None) -> LogEntry:
        pct_val = pct if pct is not None else (current / total * 100 if total else 0)
        d = {"current": current, "total": total, "pct": round(pct_val, 1)}
        d.update(data or {})
        return self._write(LogKind.PROGRESS, phase, agent, event, message, d)

    def warning(self, phase: str, agent: str, event: str, message: str,
                data: Dict = None) -> LogEntry:
        return self._write(LogKind.WARNING, phase, agent, event, message, data or {})

    def debug(self, phase: str, agent: str, event: str, message: str,
              data: Dict = None) -> LogEntry:
        return self._write(LogKind.DEBUG, phase, agent, event, message, data or {})

    def audit(self, phase: str, agent: str, event: str, message: str,
              data: Dict = None) -> LogEntry:
        return self._write(LogKind.AUDIT, phase, agent, event, message, data or {})

    # ── 컨텍스트 매니저 (phase 블록) ──────────────────────────────────────────
    class _PhaseContext:
        def __init__(self, logger, phase, agent, entry_msg="", exit_msg="", data=None):
            self._log      = logger
            self._phase    = phase
            self._agent    = agent
            self._entry_msg = entry_msg
            self._exit_msg  = exit_msg
            self._data     = data or {}
            self._start    = None

        def __enter__(self):
            self._start = time.time()
            self._log.exec(self._phase, self._agent, "PHASE_START",
                           self._entry_msg or f"[{self._phase}] 시작",
                           {"phase": self._phase, **self._data})
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            dur_ms = int((time.time() - self._start) * 1000)
            if exc_type:
                self._log.error(self._phase, self._agent, "PHASE_FAILED",
                                f"[{self._phase}] 실패: {exc_val}",
                                exc=exc_val,
                                data={"duration_ms": dur_ms, **self._data})
            else:
                self._log.exec(self._phase, self._agent, "PHASE_END",
                               self._exit_msg or f"[{self._phase}] 완료",
                               {"duration_ms": dur_ms, **self._data},
                               duration_ms=dur_ms)
            return False  # 예외 전파

    def phase(self, phase: str, agent: str,
              entry_msg: str = "", exit_msg: str = "",
              data: Dict = None) -> "_PhaseContext":
        return self._PhaseContext(self, phase, agent, entry_msg, exit_msg, data)

    # ── 내부: 로그 엔트리 생성·기록 ──────────────────────────────────────────
    def _write(self, kind: LogKind, phase: str, agent: str, event: str,
               message: str, data: Dict,
               duration_ms: int = None, error_type: str = None,
               traceback: str = None, severity: str = None,
               file_path: str = None, rule_id: str = None) -> LogEntry:

        now = datetime.now(timezone.utc)
        ts_str = now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "Z"
        ts_ms  = int(now.timestamp() * 1000)

        entry = LogEntry(
            timestamp    = ts_str,
            timestamp_ms = ts_ms,
            kind         = kind.value,
            phase        = phase,
            agent        = agent,
            event        = event,
            message      = message,
            data         = data,
            duration_ms  = duration_ms,
            error_type   = error_type,
            traceback    = traceback,
            severity     = severity,
            file_path    = file_path,
            rule_id      = rule_id,
            thread_id    = str(threading.current_thread().ident),
            pid          = os.getpid(),
        )

        # AUDIT 체크섬
        if kind == LogKind.AUDIT:
            raw = f"{ts_str}{phase}{agent}{event}{message}{json.dumps(data, ensure_ascii=False)}"
            entry.checksum = hashlib.sha256(raw.encode()).hexdigest()[:16]

        with self._lock:
            self._entries.append(entry)
            self._flush(entry)

        return entry

    def _flush(self, entry: LogEntry) -> None:
        kind = LogKind(entry.kind)

        # 1) 콘솔 출력
        if self.console:
            self._console_print(entry, kind)

        # 2) 전체 로그 파일 (full.log)
        if self._full_file:
            self._full_file.write(self._format_text(entry) + "\n")
            self._full_file.flush()

        # 3) JSON 스트림 (JSONL)
        if self._json_file:
            d = asdict(entry)
            self._json_file.write(json.dumps(d, ensure_ascii=False) + "\n")
            self._json_file.flush()

        # 4) 종류별 텍스트 파일
        if self.text_out:
            file_map = {
                LogKind.ERROR:    self._error_path,
                LogKind.EXEC:     self._exec_path,
                LogKind.RESULT:   self._result_path,
                LogKind.PROGRESS: self._prog_path,
                LogKind.AUDIT:    self._audit_path,
                LogKind.WARNING:  self._error_path,  # WARNING → error 파일에도
            }
            target = file_map.get(kind)
            if target:
                with open(target, "a", encoding="utf-8") as f:
                    f.write(self._format_text(entry) + "\n")

    def _console_print(self, entry: LogEntry, kind: LogKind) -> None:
        color  = _KIND_COLOR.get(kind, "")
        icon   = _KIND_ICON.get(kind, "?")
        reset  = _C["RESET"]
        dim    = _C["DIM"]
        bold   = _C["BOLD"]

        # 타임스탬프 (시간부분만)
        ts_short = entry.timestamp[11:23]

        # 진행 바 (PROGRESS)
        if kind == LogKind.PROGRESS:
            pct = entry.data.get("pct", 0)
            cur = entry.data.get("current", 0)
            tot = entry.data.get("total", 0)
            bar_filled = int(pct / 5)
            bar = "█" * bar_filled + "░" * (20 - bar_filled)
            progress_str = f" [{bar}] {pct:.1f}% ({cur}/{tot})"
        else:
            progress_str = ""

        # 소요시간
        dur_str = f" {dim}({entry.duration_ms}ms){reset}" if entry.duration_ms else ""

        # 기본 라인
        line = (
            f"{dim}{ts_short}{reset} "
            f"{color}{icon} {entry.kind:8s}{reset} "
            f"{bold}[{entry.phase:8s}]{reset} "
            f"{dim}[{entry.agent:20s}]{reset} "
            f"{entry.message}"
            f"{progress_str}{dur_str}"
        )

        # ERROR는 에러 타입 추가
        if kind == LogKind.ERROR and entry.error_type:
            line += f" {color}← {entry.error_type}{reset}"

        # RESULT는 심각도 컬러
        if kind == LogKind.RESULT and entry.severity:
            sev_colors = {
                "CRITICAL": _C["RED"] + _C["BOLD"],
                "HIGH":     _C["RED"],
                "MEDIUM":   _C["ORANGE"],
                "LOW":      _C["YELLOW"],
                "INFO":     _C["DIM"],
            }
            sc = sev_colors.get(entry.severity, "")
            line += f" {sc}[{entry.severity}]{reset}"

        print(line, file=sys.stderr if kind == LogKind.ERROR else sys.stdout)

        # 트레이스백 (ERROR)
        if kind == LogKind.ERROR and entry.traceback:
            for tb_line in entry.traceback.strip().split("\n")[-6:]:
                print(f"    {color}{tb_line}{reset}", file=sys.stderr)

    def _format_text(self, entry: LogEntry) -> str:
        data_str = ""
        if entry.data:
            try:
                data_str = " | " + json.dumps(entry.data, ensure_ascii=False,
                                              separators=(",", ":"))[:200]
            except Exception:
                pass
        dur_str = f" [{entry.duration_ms}ms]" if entry.duration_ms else ""
        tb_str = ""
        if entry.traceback:
            tb_str = "\n" + "\n".join(
                "        " + l for l in entry.traceback.strip().split("\n")[-8:]
            )
        return (
            f"{entry.timestamp} | {entry.kind:8s} | "
            f"PH:{entry.phase:8s} | AG:{entry.agent:20s} | "
            f"EV:{entry.event:30s} | {entry.message}"
            f"{dur_str}{data_str}{tb_str}"
        )

    # ── 요약/리포트 ───────────────────────────────────────────────────────────
    def summary(self) -> Dict:
        by_kind: Dict[str, int] = {}
        by_phase: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        errors = []
        findings = []

        for e in self._entries:
            by_kind[e.kind] = by_kind.get(e.kind, 0) + 1
            by_phase[e.phase] = by_phase.get(e.phase, 0) + 1
            if e.kind == LogKind.ERROR.value:
                errors.append({
                    "ts": e.timestamp, "phase": e.phase,
                    "agent": e.agent, "event": e.event,
                    "message": e.message, "error_type": e.error_type,
                })
            if e.kind == LogKind.RESULT.value and e.severity:
                by_severity[e.severity] = by_severity.get(e.severity, 0) + 1
                findings.append({
                    "ts": e.timestamp, "severity": e.severity,
                    "rule_id": e.rule_id, "file": e.file_path,
                    "message": e.message,
                })

        total_dur = int((time.time() - self._start_ts) * 1000)
        return {
            "scan_id":    self.scan_id,
            "total_logs": len(self._entries),
            "duration_ms": total_dur,
            "by_kind":    by_kind,
            "by_phase":   by_phase,
            "by_severity":by_severity,
            "error_count": len(errors),
            "errors":     errors[:20],
            "finding_count": len(findings),
            "log_files": {
                "json":    str(self._json_path),
                "full":    str(self._full_path),
                "error":   str(self._error_path),
                "exec":    str(self._exec_path),
                "result":  str(self._result_path),
                "progress":str(self._prog_path),
                "audit":   str(self._audit_path),
            },
        }

    def save_summary(self) -> str:
        """요약 JSON 파일 저장 후 경로 반환"""
        s = self.summary()
        out = self._json_path.parent / "summary.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(s, f, ensure_ascii=False, indent=2)
        return str(out)

    def close(self) -> None:
        total_dur = int((time.time() - self._start_ts) * 1000)
        self.exec("SYSTEM", "NEXTSAST", "LOGGER_CLOSE",
                  f"로깅 종료 — 총 {len(self._entries)}개 엔트리 "
                  f"({total_dur}ms)",
                  {"total_entries": len(self._entries),
                   "duration_ms": total_dur})
        self.save_summary()
        if self._json_file:
            self._json_file.close()
        if self._full_file:
            self._full_file.close()

    def __enter__(self): return self
    def __exit__(self, *_): self.close()

    @staticmethod
    def _gen_scan_id() -> str:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        return f"SCAN-{ts}"

    @property
    def log_paths(self) -> Dict[str, str]:
        return {
            "json":    str(self._json_path),
            "full":    str(self._full_path),
            "error":   str(self._error_path),
            "exec":    str(self._exec_path),
            "result":  str(self._result_path),
            "progress":str(self._prog_path),
            "audit":   str(self._audit_path),
        }


# ══ 글로벌 싱글턴 ════════════════════════════════════════════════════════════
_global_logger: Optional[NexTSASTLogger] = None

def get_logger(log_dir: str = "./logs", scan_id: str = None) -> NexTSASTLogger:
    """글로벌 로거 반환 (없으면 생성)"""
    global _global_logger
    if _global_logger is None:
        _global_logger = NexTSASTLogger(log_dir=log_dir, scan_id=scan_id)
    return _global_logger

def reset_logger() -> None:
    global _global_logger
    if _global_logger:
        _global_logger.close()
    _global_logger = None
