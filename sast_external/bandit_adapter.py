"""
sast_external/bandit_adapter.py — NextSAST v7.1 Bandit 어댑터
Bandit: Python AST 기반 SAST (bestmagazine.tistory.com 기사 도구)

실제 bandit 바이너리 실행 + JSON 결과 → NextSAST 표준 finding 변환
"""
from __future__ import annotations
import json
import logging
import shutil
import subprocess
import sys
import tempfile
import os
from typing import Dict, List

logger = logging.getLogger(__name__)

# Bandit 심각도 → NextSAST 심각도 매핑
_SEV_MAP = {
    "HIGH":   "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW":    "LOW",
    "UNDEFINED": "INFO",
}

# Bandit 테스트 ID → CWE 매핑 (주요 항목)
_BANDIT_CWE = {
    "B101": "CWE-703",   # assert 사용
    "B102": "CWE-78",    # exec 사용
    "B103": "CWE-732",   # set_bad_file_permissions
    "B104": "CWE-605",   # hardcoded_bind_all_interfaces
    "B105": "CWE-259",   # hardcoded_password_string
    "B106": "CWE-259",   # hardcoded_password_funcarg
    "B107": "CWE-259",   # hardcoded_password_default
    "B108": "CWE-377",   # hardcoded_tmp_directory
    "B110": "CWE-391",   # try_except_pass
    "B112": "CWE-391",   # try_except_continue
    "B201": "CWE-676",   # flask_debug_true
    "B301": "CWE-502",   # pickle
    "B302": "CWE-502",   # marshal
    "B303": "CWE-327",   # md5
    "B304": "CWE-327",   # ciphers
    "B305": "CWE-327",   # cipher_modes
    "B306": "CWE-377",   # mktemp_q
    "B307": "CWE-78",    # eval
    "B308": "CWE-79",    # mark_safe
    "B310": "CWE-601",   # urllib_urlopen
    "B311": "CWE-330",   # random
    "B312": "CWE-605",   # telnetlib
    "B313": "CWE-611",   # xml_bad_cElementTree
    "B314": "CWE-611",   # xml_bad_ElementTree
    "B315": "CWE-611",   # xml_bad_expatreader
    "B316": "CWE-611",   # xml_bad_expatbuilder
    "B317": "CWE-611",   # xml_bad_sax
    "B318": "CWE-611",   # xml_bad_minidom
    "B319": "CWE-611",   # xml_bad_pulldom
    "B320": "CWE-611",   # xml_bad_etree
    "B321": "CWE-321",   # ftp_lib
    "B322": "CWE-78",    # input
    "B323": "CWE-295",   # unverified_context
    "B324": "CWE-327",   # hashlib_new_insecure_functions
    "B325": "CWE-330",   # tempnam
    "B401": "CWE-319",   # import_telnetlib
    "B402": "CWE-319",   # import_ftplib
    "B403": "CWE-502",   # import_pickle
    "B404": "CWE-78",    # import_subprocess
    "B405": "CWE-611",   # import_xml_etree
    "B406": "CWE-611",   # import_xml_sax
    "B407": "CWE-611",   # import_xml_expat
    "B408": "CWE-611",   # import_xml_minidom
    "B409": "CWE-611",   # import_xml_pulldom
    "B410": "CWE-611",   # import_lxml
    "B411": "CWE-78",    # import_xmlrpclib
    "B412": "CWE-319",   # import_httpoxy
    "B413": "CWE-327",   # import_pycrypto
    "B501": "CWE-295",   # request_with_no_cert_validation
    "B502": "CWE-326",   # ssl_with_bad_version
    "B503": "CWE-326",   # ssl_with_bad_defaults
    "B504": "CWE-326",   # ssl_with_no_version
    "B505": "CWE-326",   # weak_cryptographic_key
    "B506": "CWE-20",    # yaml_load
    "B507": "CWE-295",   # ssh_no_host_key_verification
    "B601": "CWE-78",    # paramiko_calls
    "B602": "CWE-78",    # subprocess_popen_with_shell_equals_true
    "B603": "CWE-78",    # subprocess_without_shell_equals_true
    "B604": "CWE-78",    # any_other_function_with_shell_equals_true
    "B605": "CWE-78",    # start_process_with_a_shell
    "B606": "CWE-78",    # start_process_with_no_shell
    "B607": "CWE-78",    # start_process_with_partial_path
    "B608": "CWE-89",    # hardcoded_sql_expressions
    "B609": "CWE-78",    # linux_commands_wildcard_injection
    "B610": "CWE-89",    # django_extra_used
    "B611": "CWE-89",    # django_rawsql_used
    "B701": "CWE-94",    # jinja2_autoescape_false
    "B702": "CWE-79",    # use_of_mako_templates
    "B703": "CWE-79",    # django_mark_safe
}

# ISMS-P 통제 항목 매핑
_ISMS_MAP = {
    "CWE-89":  "2.10.1",  # SQL Injection
    "CWE-78":  "2.10.1",  # Command Injection
    "CWE-79":  "2.10.1",  # XSS
    "CWE-259": "2.10.3",  # 하드코딩 자격증명
    "CWE-327": "2.7.2",   # 취약한 암호화
    "CWE-502": "2.10.1",  # 안전하지 않은 역직렬화
    "CWE-295": "2.7.3",   # 인증서 미검증
    "CWE-611": "2.10.1",  # XML 외부 엔티티
    "CWE-330": "2.7.2",   # 취약한 난수
    "CWE-94":  "2.10.1",  # 코드 인젝션
}


def _bandit_cmd() -> List[str]:
    """bandit 실행 명령 — 콘솔 바이너리가 없으면 같은 패키지를 `python -m bandit` 로 부른다.

    왜: `tools/tool_registry.py` 는 "PATH 바이너리 또는 파이썬 모듈 import" 중 하나면 «사용 가능»으로
    본다. pip 로 설치하면 모듈은 들어오고 콘솔 스크립트가 PATH 에 없을 수 있는데(가상환경 밖 실행,
    Windows Scripts 미등록), 이 어댑터는 늘 `bandit` 바이너리를 subprocess 로 불러 FileNotFoundError 로
    조용히 빈 결과를 냈다. 그 결과 선택 의존성이 «있다»고 판정된 회귀 시험 2건이 실패로 남았다.
    """
    if shutil.which("bandit"):
        return ["bandit"]
    try:
        import bandit  # noqa: F401  — 모듈이 있으면 -m 으로 같은 CLI 를 부른다
    except ImportError:
        return ["bandit"]  # 둘 다 없으면 그대로 시도해 FileNotFoundError 경로를 남긴다
    return [sys.executable, "-m", "bandit"]


class BanditAdapter:
    """Bandit Python SAST 어댑터"""

    def __init__(self, timeout: int = 300, confidence: str = "LOW",
                 severity: str = "LOW"):
        self.timeout = timeout
        self.confidence = confidence  # LOW/MEDIUM/HIGH (최소 신뢰도)
        self.severity = severity      # LOW/MEDIUM/HIGH (최소 심각도)

    # ── 스캔 실행 ──────────────────────────────────────────────────────────────
    def scan(self, path: str, recursive: bool = True,
             tests: List[str] = None,
             skips: List[str] = None) -> List[Dict]:
        """
        path 디렉토리/파일을 Bandit으로 스캔하여 NextSAST finding 목록 반환
        """
        if not os.path.exists(path):
            logger.warning("Bandit: 경로 없음 — %s", path)
            return []

        _fd, out_file = tempfile.mkstemp(suffix=".json")
        os.close(_fd)
        cmd = _bandit_cmd() + ["-f", "json", "-o", out_file]
        if recursive:
            cmd.append("-r")
        # severity: low/medium/high (소문자)
        sev_val = self.severity.lower()
        if sev_val in ("low", "medium", "high"):
            cmd += ["--severity-level", sev_val]
        # confidence: low/medium/high (소문자)
        conf_val = self.confidence.lower()
        if conf_val in ("low", "medium", "high"):
            cmd += ["--confidence-level", conf_val]
        if tests:
            cmd += ["-t", ",".join(tests)]
        if skips:
            cmd += ["-s", ",".join(skips)]
        cmd.append(path)

        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            # Bandit은 발견이 있으면 rc=1 반환
            if os.path.exists(out_file):
                with open(out_file, encoding="utf-8") as f:
                    data = json.load(f)
                return self._normalize(data)
            else:
                logger.warning("Bandit: 출력 파일 없음 (rc=%d)", r.returncode)
                logger.debug("Bandit stderr: %s", r.stderr[:500])
                return []
        except subprocess.TimeoutExpired:
            logger.warning("Bandit: 타임아웃 (%ds)", self.timeout)
            return []
        except FileNotFoundError:
            logger.warning("Bandit: 바이너리 없음 — pip install bandit")
            return []
        except json.JSONDecodeError as e:
            logger.warning("Bandit: JSON 파싱 실패 — %s", e)
            return []
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass

    # ── 결과 정규화 ───────────────────────────────────────────────────────────
    def _normalize(self, data: Dict) -> List[Dict]:
        findings = []
        for issue in data.get("results", []):
            test_id  = issue.get("test_id", "B000")
            test_name = issue.get("test_name", "")
            severity  = _SEV_MAP.get(issue.get("issue_severity", "LOW"), "LOW")
            cwe       = _BANDIT_CWE.get(test_id, "CWE-0")
            isms_ctrl = _ISMS_MAP.get(cwe, "")

            findings.append({
                "tool":        "bandit",
                "rule_id":     f"BANDIT-{test_id}",
                "severity":    severity,
                "confidence":  issue.get("issue_confidence", "LOW"),
                "filepath":    issue.get("filename", ""),
                "line":        issue.get("line_number", 0),
                "line_range":  issue.get("line_range", []),
                "message":     issue.get("issue_text", ""),
                "test_id":     test_id,
                "test_name":   test_name,
                "cwe_ids":     [cwe] if cwe != "CWE-0" else [],
                "owasp_2025":  self._cwe_to_owasp(cwe),
                "isms_p_control": isms_ctrl,
                "code_snippet": issue.get("code", ""),
                "more_info":   issue.get("more_info", ""),
                "source_tool": "bandit",
            })
        return findings

    def _cwe_to_owasp(self, cwe: str) -> str:
        mapping = {
            "CWE-89":  "A03:2025",  "CWE-78":  "A03:2025",
            "CWE-79":  "A03:2025",  "CWE-94":  "A03:2025",
            "CWE-259": "A07:2025",  "CWE-327": "A02:2025",
            "CWE-330": "A02:2025",  "CWE-502": "A08:2025",
            "CWE-295": "A07:2025",  "CWE-611": "A05:2025",
            "CWE-20":  "A03:2025",  "CWE-732": "A01:2025",
        }
        return mapping.get(cwe, "")

    # ── 통계 ──────────────────────────────────────────────────────────────────
    def summary(self, findings: List[Dict]) -> Dict:
        by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        by_test: Dict[str, int] = {}
        for f in findings:
            by_sev[f.get("severity", "INFO")] = by_sev.get(f.get("severity","INFO"), 0) + 1
            tid = f.get("test_id", "?")
            by_test[tid] = by_test.get(tid, 0) + 1
        return {
            "tool": "bandit",
            "total": len(findings),
            "by_severity": by_sev,
            "top_tests": sorted(by_test.items(), key=lambda x: -x[1])[:10],
        }
