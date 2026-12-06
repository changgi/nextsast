"""
sast_external/semgrep_adapter.py — NextSAST v7.1 Semgrep 어댑터
Semgrep: 패턴 기반 멀티언어 SAST (bestmagazine.tistory.com 기사 도구)

공식 룰셋: p/owasp-top-ten, p/python, p/javascript, p/java, p/golang
"""
from __future__ import annotations
import json
import logging
import subprocess
import tempfile
import os
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Semgrep 심각도 매핑
_SEV_MAP = {
    "ERROR":   "HIGH",
    "WARNING": "MEDIUM",
    "INFO":    "LOW",
}

# Semgrep OWASP 규칙 카테고리 → ISMS-P 매핑
_CATEGORY_ISMS = {
    "injection":       "2.10.1",
    "cryptography":    "2.7.2",
    "authentication":  "2.7.1",
    "authorization":   "2.5.2",
    "sensitive-data":  "2.9.1",
    "supply-chain":    "2.2.3",
    "xss":             "2.10.1",
}

# Semgrep 기본 사용 룰셋 (언어별)
DEFAULT_RULESETS = {
    "python":     ["p/python", "p/django", "p/flask"],
    "javascript": ["p/javascript", "p/nodejs", "p/react"],
    "java":       ["p/java", "p/spring"],
    "go":         ["p/golang"],
    "generic":    ["p/owasp-top-ten", "p/cwe-top-25"],
}


class SemgrepAdapter:
    """Semgrep 멀티언어 SAST 어댑터"""

    def __init__(self, timeout: int = 300, max_memory_mb: int = 2048):
        self.timeout = timeout
        self.max_memory_mb = max_memory_mb

    # ── 스캔 실행 ──────────────────────────────────────────────────────────────
    def scan(self, path: str,
             rulesets: Optional[List[str]] = None,
             config: Optional[str] = None,
             lang: Optional[str] = None) -> List[Dict]:
        """
        path를 Semgrep으로 스캔하여 NextSAST finding 목록 반환

        Args:
            path:     스캔 대상 경로
            rulesets: 사용할 룰셋 목록 (None이면 자동 선택)
            config:   custom semgrep config 파일 경로
            lang:     언어 힌트 ('python'|'javascript'|'java'|'go')
        """
        if not os.path.exists(path):
            return []

        # 룰셋 결정
        if config:
            rule_args = ["--config", config]
        elif rulesets:
            rule_args = []
            for rs in rulesets:
                rule_args += ["--config", rs]
        else:
            # 자동 선택
            selected = DEFAULT_RULESETS.get(lang, []) + DEFAULT_RULESETS["generic"]
            rule_args = []
            for rs in selected[:3]:  # 최대 3개 (속도)
                rule_args += ["--config", rs]

        out_file = tempfile.mktemp(suffix=".json")
        cmd = [
            "semgrep",
            "--json",
            "--output", out_file,
            f"--max-memory={self.max_memory_mb}",
            "--timeout", str(min(self.timeout, 60)),
            "--no-git-ignore",
            "--quiet",
        ] + rule_args + [path]

        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout
            )
            if os.path.exists(out_file):
                with open(out_file, encoding="utf-8") as f:
                    data = json.load(f)
                return self._normalize(data)
            logger.warning("Semgrep: 출력 파일 없음 rc=%d", r.returncode)
            logger.debug("stderr: %s", r.stderr[:500])
            return []
        except subprocess.TimeoutExpired:
            logger.warning("Semgrep: 타임아웃 (%ds)", self.timeout)
            return []
        except FileNotFoundError:
            logger.warning("Semgrep: 바이너리 없음 — pip install semgrep")
            return []
        except json.JSONDecodeError:
            logger.warning("Semgrep: JSON 파싱 실패")
            return []
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    # ── 인라인 룰 스캔 (YAML 문자열) ─────────────────────────────────────────
    def scan_with_rule(self, path: str, rule_yaml: str) -> List[Dict]:
        """인라인 Semgrep YAML 룰로 스캔"""
        rule_file = tempfile.mktemp(suffix=".yaml")
        try:
            with open(rule_file, "w", encoding="utf-8") as f:
                f.write(rule_yaml)
            return self.scan(path, config=rule_file)
        finally:
            try:
                os.unlink(rule_file)
            except OSError:
                pass

    # ── 결과 정규화 ───────────────────────────────────────────────────────────
    def _normalize(self, data: Dict) -> List[Dict]:
        findings = []
        for r in data.get("results", []):
            meta  = r.get("extra", {}).get("metadata", {})
            check = r.get("check_id", "semgrep.unknown")
            sev_raw = r.get("extra", {}).get("severity", "WARNING")
            severity = _SEV_MAP.get(sev_raw.upper(), "MEDIUM")

            # CWE 추출
            cwe_ids = meta.get("cwe", [])
            if isinstance(cwe_ids, str):
                cwe_ids = [cwe_ids]

            # OWASP 추출
            owasp = meta.get("owasp", [])
            if isinstance(owasp, str):
                owasp = [owasp]
            owasp_str = owasp[0] if owasp else ""

            # 카테고리 → ISMS-P
            category  = meta.get("category", "")
            isms_ctrl = _CATEGORY_ISMS.get(category, "")
            if not isms_ctrl and cwe_ids:
                isms_ctrl = self._cwe_to_isms(cwe_ids[0])

            findings.append({
                "tool":         "semgrep",
                "rule_id":      f"SEMGREP-{check}",
                "check_id":     check,
                "severity":     severity,
                "filepath":     r.get("path", ""),
                "line":         r.get("start", {}).get("line", 0),
                "line_end":     r.get("end", {}).get("line", 0),
                "message":      r.get("extra", {}).get("message", ""),
                "fix":          r.get("extra", {}).get("fix", ""),
                "cwe_ids":      cwe_ids,
                "owasp_2025":   owasp_str,
                "isms_p_control": isms_ctrl,
                "category":     category,
                "references":   meta.get("references", []),
                "code_snippet": r.get("extra", {}).get("lines", ""),
                "source_tool":  "semgrep",
                "ruleset":      check.split(".")[0] if "." in check else "custom",
            })
        return findings

    def _cwe_to_isms(self, cwe: str) -> str:
        m = {
            "CWE-89": "2.10.1", "CWE-78": "2.10.1",
            "CWE-79": "2.10.1", "CWE-94": "2.10.1",
            "CWE-259": "2.10.3", "CWE-327": "2.7.2",
            "CWE-502": "2.10.1", "CWE-20": "2.10.1",
        }
        return m.get(cwe, "")

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def summary(self, findings: List[Dict]) -> Dict:
        by_sev: Dict[str, int] = {}
        by_lang: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "INFO")
            by_sev[s] = by_sev.get(s, 0) + 1
            ext = Path(f.get("filepath", "")).suffix.lstrip(".")
            by_lang[ext] = by_lang.get(ext, 0) + 1
            cat = f.get("category", "unknown")
            by_cat[cat] = by_cat.get(cat, 0) + 1
        return {
            "tool": "semgrep",
            "total": len(findings),
            "by_severity": by_sev,
            "by_language": by_lang,
            "by_category": by_cat,
        }

    # ── 편의 메서드: OWASP Top 10 전용 스캔 ──────────────────────────────────
    def scan_owasp(self, path: str) -> List[Dict]:
        return self.scan(path, rulesets=["p/owasp-top-ten"])

    # ── 편의 메서드: CWE Top 25 전용 스캔 ────────────────────────────────────
    def scan_cwe25(self, path: str) -> List[Dict]:
        return self.scan(path, rulesets=["p/cwe-top-25"])


# ── 경로 import ───────────────────────────────────────────────────────────────
from pathlib import Path
