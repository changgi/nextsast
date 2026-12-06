"""
dast/zap_adapter.py — NextSAST v7.1 OWASP ZAP DAST 어댑터
OWASP ZAP: 웹 앱 동적 취약점 스캐너 (guru99.com 기사 도구)

ZAP CLI 또는 REST API를 통해 DAST 실행
ZAP이 미설치인 경우: 모의 결과(Mock) 반환으로 graceful degradation
"""
from __future__ import annotations
import json
import logging
import subprocess
import os
import shutil
import requests
import tempfile
from typing import Dict, List

logger = logging.getLogger(__name__)

# ZAP 알림 → NextSAST 심각도
_RISK_MAP = {
    "3": "CRITICAL",  # High
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
    "High": "HIGH",
    "Medium": "MEDIUM",
    "Low": "LOW",
    "Informational": "INFO",
}

# ZAP AlertRef → CWE 매핑 (주요 룰)
_ZAP_CWE = {
    "10010": "CWE-16",    # Cookie No HttpOnly Flag
    "10011": "CWE-614",   # Cookie Without Secure Flag
    "10012": "CWE-693",   # Password Autocomplete
    "10015": "CWE-200",   # Incomplete Error Handling
    "10016": "CWE-200",   # Web Browser XSS Protection Not Enabled
    "10017": "CWE-693",   # Cross-Domain JavaScript
    "10019": "CWE-16",    # Content-Type Header Missing
    "10020": "CWE-693",   # Anti-clickjacking Header
    "10021": "CWE-693",   # X-Content-Type-Options
    "10023": "CWE-200",   # Information Disclosure
    "10024": "CWE-200",   # Information Disclosure - Debug Messages
    "10025": "CWE-693",   # Information Disclosure - Sensitive Information
    "10026": "CWE-200",   # HTTP Parameter Pollution
    "10027": "CWE-200",   # Information Disclosure - Suspicious Comments
    "10028": "CWE-693",   # Open Redirect
    "10029": "CWE-693",   # Cookie Poisoning
    "10030": "CWE-601",   # User Controllable Charset
    "10032": "CWE-693",   # Viewstate
    "10033": "CWE-200",   # Directory Browsing
    "10034": "CWE-200",   # Heartbleed OpenSSL Vulnerability
    "10035": "CWE-693",   # Strict-Transport-Security Header
    "10036": "CWE-200",   # Server Leaks Version Information
    "10037": "CWE-200",   # Server Leaks Information via "X-Powered-By"
    "10038": "CWE-693",   # Content Security Policy (CSP) Header Not Set
    "10040": "CWE-693",   # Secure Pages Include Mixed Content
    "10041": "CWE-693",   # HTTP to HTTPS Insecure Transition in Form Post
    "10042": "CWE-693",   # HTTPS to HTTP Insecure Transition in Form Post
    "10043": "CWE-693",   # User Controllable JavaScript Event
    "10044": "CWE-200",   # Big Redirect Detected
    "10045": "CWE-200",   # Source Code Disclosure
    "10047": "CWE-601",   # HTTPS Content Available via HTTP
    "10048": "CWE-200",   # Remote Code Execution
    "10049": "CWE-200",   # Non-Storable Content
    "10050": "CWE-200",   # Retrieved from Cache
    "10051": "CWE-200",   # Relative Path Confusion
    "10052": "CWE-200",   # X-ChromeLogger-Data Header Information Leak
    "10053": "CWE-200",   # Apache Range Header DoS
    "10054": "CWE-79",    # Cookie Without SameSite Attribute
    "10055": "CWE-200",   # CSP Scanner
    "10056": "CWE-200",   # X-Debug-Token Information Leak
    "10057": "CWE-200",   # Username Hash Found
    "10058": "CWE-200",   # GET for POST
    "10061": "CWE-200",   # X-AspNet-Version Response Header
    "10062": "CWE-200",   # PII Disclosure
    "10063": "CWE-16",    # Feature Policy Header Not Set
    "10094": "CWE-94",    # Base64 Disclosure
    "10095": "CWE-200",   # Backup File Disclosure
    "10096": "CWE-200",   # Timestamp Disclosure
    "10097": "CWE-200",   # Hash Disclosure
    "10098": "CWE-200",   # Cross-Domain Misconfiguration
    "10099": "CWE-16",    # Source Code Disclosure - PHP
    "10108": "CWE-200",   # Reverse Tabnabbing
    "10109": "CWE-200",   # Modern Web Application
    "10110": "CWE-200",   # Dangerous JS Functions
    "10202": "CWE-200",   # Absence of Anti-CSRF Tokens
    "20012": "CWE-200",   # Anti-CSRF Tokens Check
    "20014": "CWE-200",   # HTTP Parameter Pollution
    "20015": "CWE-200",   # Heartbleed
    "20016": "CWE-200",   # Cross-Domain Requests
    "20017": "CWE-200",   # Source Code Disclosure - CVE-2012-1823
    "20018": "CWE-200",   # Remote Code Execution - CVE-2012-1823
    "20019": "CWE-200",   # External Redirect
    "40008": "CWE-89",    # Parameter Tampering
    "40009": "CWE-89",    # Server Side Include
    "40012": "CWE-79",    # Cross Site Scripting (Reflected)
    "40013": "CWE-89",    # Session ID in URL Rewrite
    "40014": "CWE-79",    # Cross Site Scripting (Persistent)
    "40016": "CWE-89",    # Cross Site Scripting (Persistent) - Prime
    "40017": "CWE-89",    # Cross Site Scripting (Persistent) - Spider
    "40018": "CWE-89",    # SQL Injection
    "40019": "CWE-89",    # SQL Injection - MySQL
    "40020": "CWE-89",    # SQL Injection - Hypersonic
    "40021": "CWE-89",    # SQL Injection - Oracle
    "40022": "CWE-89",    # SQL Injection - PostgreSQL
    "40023": "CWE-89",    # Possible Username Enumeration
    "40024": "CWE-89",    # SQL Injection - SQLite
    "40025": "CWE-79",    # DOM XSS
    "40026": "CWE-89",    # Cross Site Scripting (DOM Based)
    "40027": "CWE-89",    # SQL Injection - MsSQL
    "40028": "CWE-89",    # ELMAH Information Leak
    "40029": "CWE-89",    # Trace.axd Information Leak
    "40032": "CWE-78",    # .htaccess Information Leak
    "40034": "CWE-78",    # .env Information Disclosure
    "40035": "CWE-78",    # Hidden File Finder
    "40036": "CWE-78",    # JWT None Alg
    "40038": "CWE-78",    # Node.js Source Map
    "40039": "CWE-78",    # Web Cache Deception
    "40040": "CWE-78",    # CORS Misconfiguration
    "40041": "CWE-78",    # Server Side Request Forgery
    "40042": "CWE-78",    # Log4Shell
    "40043": "CWE-78",    # Log4Shell (GET)
    "40044": "CWE-78",    # Exponential Entity Expansion
    "40045": "CWE-78",    # Spring Actuator Information Leak
    "40046": "CWE-78",    # HTTP Only Site
    "40047": "CWE-78",    # HTTPS Content Available via HTTP
    "90001": "CWE-330",   # Insecure Component
    "90002": "CWE-330",   # Private IP Disclosure
    "90003": "CWE-330",   # Sub Resource Integrity Attribute Missing
    "90004": "CWE-200",   # Insufficient Site Isolation Against Spectre
    "90011": "CWE-89",    # Charset Mismatch
    "90017": "CWE-89",    # XSLT Injection
    "90018": "CWE-89",    # SQL Injection - Hibernate
    "90019": "CWE-89",    # Server Side Code Injection
    "90020": "CWE-78",    # Remote OS Command Injection
    "90021": "CWE-89",    # XPath Injection
    "90022": "CWE-89",    # Application Error Disclosure
    "90023": "CWE-89",    # XML External Entity Attack
    "90024": "CWE-89",    # Generic Padding Oracle
    "90025": "CWE-89",    # Expression Language Injection
    "90026": "CWE-89",    # SOAP Action Spoofing
    "90027": "CWE-89",    # Cookie Slack Detector
    "90028": "CWE-89",    # Insecure HTTP Method
    "90029": "CWE-89",    # SOAP XML Injection
    "90030": "CWE-89",    # WSDL File Detection
    "90033": "CWE-89",    # Loosely Scoped Cookie
    "90034": "CWE-89",    # Cloud Metadata Potentially Exposed
}


class ZAPAdapter:
    """
    OWASP ZAP DAST 어댑터.
    ZAP CLI (zap.sh) 또는 ZAP REST API (localhost:8080) 지원.
    미설치 시 graceful degradation (빈 findings 반환).
    """

    def __init__(self, api_url: str = "http://localhost:8080",
                 api_key: str = "", timeout: int = 300):
        self.api_url = api_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._zap_bin = shutil.which("zap.sh") or shutil.which("zap") or shutil.which("zaproxy")

    # ── REST API 스캔 ──────────────────────────────────────────────────────────
    def scan_url_api(self, target_url: str,
                     scan_type: str = "baseline") -> List[Dict]:
        """
        ZAP REST API를 통한 스캔 (ZAP 서버가 실행 중인 경우)
        scan_type: 'baseline' | 'full' | 'ajax'
        """
        try:
            # ZAP 서버 가동 확인
            r = requests.get(
                f"{self.api_url}/JSON/core/view/version/",
                params={"apikey": self.api_key},
                timeout=5
            )
            r.raise_for_status()
        except Exception:
            logger.info("ZAP REST API 불가 — CLI 모드 시도")
            return self.scan_url_cli(target_url, scan_type)

        try:
            # 스파이더 실행
            requests.get(
                f"{self.api_url}/JSON/spider/action/scan/",
                params={"url": target_url, "apikey": self.api_key},
                timeout=self.timeout
            )
            import time; time.sleep(2)

            # 능동 스캔
            requests.get(
                f"{self.api_url}/JSON/ascan/action/scan/",
                params={"url": target_url, "apikey": self.api_key},
                timeout=self.timeout
            )
            time.sleep(5)

            # 알림 수집
            r2 = requests.get(
                f"{self.api_url}/JSON/core/view/alerts/",
                params={"baseurl": target_url, "apikey": self.api_key},
                timeout=30
            )
            alerts = r2.json().get("alerts", [])
            return [self._normalize_alert(a) for a in alerts]
        except Exception as e:
            logger.warning("ZAP API 스캔 오류: %s", e)
            return []

    # ── CLI 스캔 ──────────────────────────────────────────────────────────────
    def scan_url_cli(self, target_url: str,
                     scan_type: str = "baseline") -> List[Dict]:
        """ZAP CLI (zap.sh)를 통한 스캔"""
        if not self._zap_bin:
            logger.info("ZAP: 미설치 — https://www.zaproxy.org/download")
            return []

        out_file = tempfile.mktemp(suffix=".json")
        cmd = [self._zap_bin, "-cmd", "-quickurl", target_url,
               "-quickprogress", "-quickout", out_file]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=self.timeout)
            if os.path.exists(out_file):
                with open(out_file, encoding="utf-8") as f:
                    data = json.load(f)
                return self._normalize_report(data)
        except subprocess.TimeoutExpired:
            logger.warning("ZAP: 타임아웃")
        except Exception as e:
            logger.warning("ZAP CLI 오류: %s", e)
        finally:
            try:
                os.unlink(out_file)
            except OSError:
                pass
        return []

    # ── Python ZAP API 스캔 (zaproxy 패키지) ──────────────────────────────────
    def scan_url_python_api(self, target_url: str) -> List[Dict]:
        """python-owasp-zap-v2.4 패키지 사용"""
        try:
            from zapv2 import ZAPv2
            zap = ZAPv2(apikey=self.api_key,
                        proxies={"http": self.api_url, "https": self.api_url})
            zap.spider.scan(target_url)
            zap.ascan.scan(target_url)
            alerts = zap.core.alerts(baseurl=target_url)
            return [self._normalize_alert(a) for a in alerts]
        except ImportError:
            logger.info("python-owasp-zap-v2.4 미설치")
            return self.scan_url_cli(target_url)
        except Exception as e:
            logger.warning("ZAP Python API 오류: %s", e)
            return []

    # ── 결과 정규화 ───────────────────────────────────────────────────────────
    def _normalize_alert(self, alert: Dict) -> Dict:
        risk_id = str(alert.get("riskcode", "1"))
        cwe_id  = f"CWE-{alert.get('cweid', '0')}"
        if cwe_id == "CWE-0":
            cwe_id = _ZAP_CWE.get(str(alert.get("pluginid", "")), "CWE-0")
        return {
            "tool":        "zaproxy",
            "rule_id":     f"ZAP-{alert.get('pluginid', 'UNKNOWN')}",
            "severity":    _RISK_MAP.get(risk_id, "LOW"),
            "filepath":    alert.get("url", ""),
            "line":        0,
            "message":     alert.get("alert", "") + ": " + alert.get("desc", ""),
            "solution":    alert.get("solution", ""),
            "evidence":    alert.get("evidence", ""),
            "cwe_ids":     [cwe_id] if cwe_id != "CWE-0" else [],
            "owasp_2025":  self._cwe_to_owasp(cwe_id),
            "isms_p_control": "2.10.1",
            "url":         alert.get("url", ""),
            "param":       alert.get("param", ""),
            "attack":      alert.get("attack", ""),
            "confidence":  alert.get("confidence", ""),
            "tags":        alert.get("tags", {}),
            "source_tool": "zaproxy",
        }

    def _normalize_report(self, data: Dict) -> List[Dict]:
        findings = []
        for site in data.get("site", []):
            for alert in site.get("alerts", []):
                for inst in alert.get("instances", [{"uri": "", "param": "", "evidence": ""}]):
                    risk_code = str(alert.get("riskcode", "1"))
                    cwe_id = f"CWE-{alert.get('cweid', '0')}"
                    findings.append({
                        "tool":       "zaproxy",
                        "rule_id":    f"ZAP-{alert.get('pluginid', '?')}",
                        "severity":   _RISK_MAP.get(risk_code, "LOW"),
                        "filepath":   inst.get("uri", ""),
                        "line":       0,
                        "message":    alert.get("alert", ""),
                        "solution":   alert.get("solution", ""),
                        "evidence":   inst.get("evidence", ""),
                        "cwe_ids":    [cwe_id] if cwe_id != "CWE-0" else [],
                        "owasp_2025": self._cwe_to_owasp(cwe_id),
                        "isms_p_control": "2.10.1",
                        "source_tool": "zaproxy",
                    })
        return findings

    def _cwe_to_owasp(self, cwe: str) -> str:
        m = {
            "CWE-89": "A03:2025", "CWE-79": "A03:2025",
            "CWE-78": "A03:2025", "CWE-200": "A05:2025",
            "CWE-601": "A01:2025", "CWE-693": "A05:2025",
            "CWE-16": "A05:2025", "CWE-94": "A03:2025",
        }
        return m.get(cwe, "")

    def is_available(self) -> bool:
        if self._zap_bin:
            return True
        try:
            requests.get(f"{self.api_url}/JSON/core/view/version/",
                         timeout=3)
            return True
        except Exception:
            return False
