"""
tools/tool_runner.py — NextSAST v7.1 외부 도구 통합 실행 래퍼
subprocess 기반 안전 실행, 타임아웃, 출력 정규화
"""
from __future__ import annotations
import subprocess
import logging
import json
import os
import tempfile
from typing import Dict, List, Any

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 300  # 5분


class ToolRunResult:
    def __init__(self, tool: str, success: bool, stdout: str, stderr: str,
                 returncode: int, findings: List[Dict] = None, raw: Any = None):
        self.tool = tool
        self.success = success
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.findings: List[Dict] = findings or []
        self.raw = raw

    def to_dict(self) -> Dict:
        return {
            "tool": self.tool,
            "success": self.success,
            "returncode": self.returncode,
            "findings_count": len(self.findings),
            "findings": self.findings,
        }


class ToolRunner:
    """외부 보안 도구 실행 래퍼"""

    def __init__(self, timeout: int = DEFAULT_TIMEOUT, work_dir: str = None):
        self.timeout = timeout
        self.work_dir = work_dir or tempfile.mkdtemp(prefix="nextsast_")

    # ── 범용 실행 ──────────────────────────────────────────────────────────────
    def run(self, cmd: List[str], env: Dict = None,
            stdin_data: str = None) -> ToolRunResult:
        tool_name = cmd[0] if cmd else "unknown"
        try:
            r = subprocess.run(
                cmd,
                capture_output=True, text=True,
                timeout=self.timeout,
                cwd=self.work_dir,
                env={**os.environ, **(env or {})},
                input=stdin_data,
            )
            return ToolRunResult(
                tool=tool_name,
                success=(r.returncode in (0, 1)),
                stdout=r.stdout,
                stderr=r.stderr,
                returncode=r.returncode,
            )
        except subprocess.TimeoutExpired:
            logger.warning("%s: 타임아웃 (%ds)", tool_name, self.timeout)
            return ToolRunResult(tool_name, False, "", "TIMEOUT", -1)
        except FileNotFoundError:
            logger.warning("%s: 바이너리 없음", tool_name)
            return ToolRunResult(tool_name, False, "", "NOT_FOUND", -127)
        except Exception as e:
            logger.error("%s 실행 오류: %s", tool_name, e)
            return ToolRunResult(tool_name, False, "", str(e), -1)

    # ── JSON 출력 파싱 ─────────────────────────────────────────────────────────
    def run_json(self, cmd: List[str], env: Dict = None) -> ToolRunResult:
        result = self.run(cmd, env=env)
        try:
            result.raw = json.loads(result.stdout)
        except (json.JSONDecodeError, ValueError):
            result.raw = None
        return result

    # ── 임시 파일 출력 경로 ────────────────────────────────────────────────────
    def temp_output(self, suffix: str = ".json") -> str:
        fd, path = tempfile.mkstemp(suffix=suffix, dir=self.work_dir)
        os.close(fd)
        return path
