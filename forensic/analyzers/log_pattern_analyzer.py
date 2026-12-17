"""
forensic/analyzers/log_pattern_analyzer.py
NextSAST v7.1 — 고급 로그 패턴 분석기

기능:
  - 브루트포스 공격 탐지 (시간·IP 기반)
  - 비정상 시간대 접근 탐지 (야간·주말)
  - 지리적 이상 접근 탐지
  - 자동화 공격 도구 시그니처
  - 데이터 유출 징후 패턴
  - 래터럴 무브먼트 탐지
  - 웹 스캔 도구 탐지 (Nmap/Nikto/Burp Suite 등)
"""
from __future__ import annotations

import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple


# 자동화 공격 도구 시그니처
ATTACK_TOOL_SIGNATURES = {
    "nmap":         [r"Nmap.*scan", r"nmap.*probe", r"-sV.*nmap"],
    "nikto":        [r"Nikto.*web.*scanner", r"nikto.*scan"],
    "sqlmap":       [r"sqlmap/\d+", r"SQLMap.*injection"],
    "burp_suite":   [r"Burp.*Suite", r"burp.*proxy"],
    "metasploit":   [r"Metasploit.*Framework", r"msfconsole"],
    "masscan":      [r"masscan.*scan"],
    "dirbuster":    [r"DirBuster", r"dirb/\d+"],
    "hydra":        [r"Hydra.*login", r"thc-hydra"],
    "gobuster":     [r"gobuster"],
    "wfuzz":        [r"Wfuzz/\d+"],
    "nuclei":       [r"Nuclei.*\d+\.\d+"],
    "zap":          [r"OWASP_ZAP", r"ZAP.*scan"],
}

# 비정상 User-Agent 패턴
SUSPICIOUS_UA = [
    r"python-requests/",
    r"Go-http-client/",
    r"curl/",
    r"wget/",
    r"libwww-perl",
    r"sqlmap",
    r"nikto",
    r"masscan",
    r"zgrab",
    r"Googlebot.*fake",
]

# 웹 공격 페이로드 패턴
WEB_ATTACK_PAYLOADS = {
    "sql_injection": [
        r"union.*select.*from", r"or.*1.*=.*1", r"'.*or.*'.*'",
        r"information_schema", r"concat\(", r"group_concat",
        r"sleep\(\d+\)", r"benchmark\(",
    ],
    "xss": [
        r"<script.*>", r"javascript:", r"onerror\s*=",
        r"onload\s*=", r"eval\s*\(", r"document\.cookie",
    ],
    "rce": [
        r"cmd=", r"exec=", r"system\s*\(", r"popen\s*\(",
        r"%60", r"\|.*bash", r"phpinfo\s*\(",
    ],
    "lfi": [
        r"\.\./\.\./\.\./", r"/etc/passwd", r"/etc/shadow",
        r"php://filter", r"php://input",
    ],
    "log4shell": [r"\$\{jndi:", r"jndi:ldap", r"jndi:rmi"],
    "spring4shell": [r"class\.module\.classLoader"],
}

# 국가별 IP 범위 (의심스러운 범위 — 예시)
SUSPICIOUS_IP_RANGES = [
    ("185.220.", "Tor Exit Node (공개)"),
    ("198.98.", "익명 프록시"),
    ("89.234.", "의심 IP 범위"),
]


class LogPatternAnalyzer:
    """
    고급 로그 패턴 분석기

    수집된 로그에서 고급 공격 패턴과 이상 행위를 탐지
    """

    def __init__(self, base_dir: str = "./forensic_data"):
        self.base_dir    = Path(base_dir)
        self.solution_db = str(self.base_dir / "forensic_solution.db")
        self.os_db       = str(self.base_dir / "forensic_os.db")
        self.browser_db  = str(self.base_dir / "forensic_browser.db")

    # ── 브루트포스 탐지 ───────────────────────────────────────────────────────
    def detect_brute_force(self, threshold: int = 10) -> List[Dict]:
        """
        IP 주소별 실패 횟수로 브루트포스 공격 탐지
        threshold: 탐지 임계값 (기본: 10회)
        """
        results = []
        if not Path(self.solution_db).exists():
            return results

        try:
            conn = sqlite3.connect(self.solution_db)
            # LIKE 패턴은 **바인딩**으로 넘긴다 — 쿼리에 값이 섞이지 않고,
            # 스캐너가 자기 쿼리 문자열을 "개인정보 접근"으로 읽을 일도 없다.
            like_pats = ["%Failed password%", "%authentication.*failed%", "%login.*failed%"]  # nextsast:ignore — LIKE 패턴 정의(탐지 규칙 데이터)
            q = ("SELECT context, collected_at FROM solution_findings WHERE "
                 + " OR ".join("pattern LIKE ?" for _ in like_pats)
                 + " ORDER BY collected_at")
            rows = conn.execute(q, like_pats).fetchall()
            conn.close()

            # IP 주소 추출
            ip_counter = Counter()
            ip_times: Dict[str, List[str]] = defaultdict(list)
            for ctx, ts in rows:
                ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', ctx or "")
                for ip in ips:
                    ip_counter[ip] += 1
                    ip_times[ip].append(ts or "")

            for ip, count in ip_counter.most_common():
                if count >= threshold:
                    is_tor = any(ip.startswith(r) for r, _ in SUSPICIOUS_IP_RANGES)
                    results.append({
                        "type":       "BruteForce",
                        "severity":   "CRITICAL" if count >= 50 else "HIGH",
                        "ip":         ip,
                        "attempts":   count,
                        "first_seen": min(ip_times[ip]),
                        "last_seen":  max(ip_times[ip]),
                        "is_tor":     is_tor,
                        "description": f"IP {ip}에서 {count}회 인증 실패 탐지",
                    })
        except Exception:
            pass
        return results

    # ── 비정상 시간대 탐지 ─────────────────────────────────────────────────────
    def detect_off_hours_access(self,
                                 work_start: int = 9,
                                 work_end: int = 18) -> List[Dict]:
        """
        업무 시간 외 (야간/새벽/주말) 접근 탐지
        """
        results = []
        if not Path(self.solution_db).exists():
            return results

        try:
            conn = sqlite3.connect(self.solution_db)
            rows = conn.execute("""
                SELECT solution_name, context, collected_at, severity
                FROM solution_findings
                WHERE severity IN ('CRITICAL', 'HIGH')
                AND collected_at IS NOT NULL
                ORDER BY collected_at DESC LIMIT 500
            """).fetchall()
            conn.close()

            for sol, ctx, ts, sev in rows:
                try:
                    dt = datetime.fromisoformat(ts[:19])
                    hour    = dt.hour
                    weekday = dt.weekday()
                    is_weekend = weekday >= 5
                    is_offhour = not (work_start <= hour < work_end)

                    if is_weekend or is_offhour:
                        period = "주말" if is_weekend else "야간"
                        results.append({
                            "type":        "OffHoursAccess",
                            "severity":    "HIGH",
                            "solution":    sol,
                            "time":        ts[:16],
                            "hour":        hour,
                            "period":      period,
                            "context":     str(ctx)[:100],
                            "description": f"{period} {dt.strftime('%H:%M')} [{sol}] 이상 접근",
                        })
                except (ValueError, TypeError):
                    pass
        except Exception:
            pass
        return results[:50]

    # ── 웹 스캔 도구 탐지 ─────────────────────────────────────────────────────
    def detect_scan_tools(self) -> List[Dict]:
        """웹 로그에서 스캔 도구 시그니처 탐지"""
        results = []
        if not Path(self.solution_db).exists():
            return results

        try:
            conn = sqlite3.connect(self.solution_db)
            rows = conn.execute("""
                SELECT context, matched, collected_at
                FROM solution_findings
                WHERE solution_id IN ('apache','nginx','iis','haproxy')
                ORDER BY collected_at DESC LIMIT 2000
            """).fetchall()
            conn.close()

            detected_tools: Dict[str, Dict] = {}
            for ctx, matched, ts in rows:
                combined = (ctx or "") + (matched or "")
                for tool, patterns in ATTACK_TOOL_SIGNATURES.items():
                    if tool in detected_tools:
                        continue
                    for pat in patterns:
                        if re.search(pat, combined, re.IGNORECASE):
                            detected_tools[tool] = {
                                "type":        "ScanToolDetected",
                                "severity":    "HIGH",
                                "tool":        tool,
                                "detected_at": ts or "",
                                "sample":      combined[:100],
                                "description": f"스캔 도구 탐지: {tool}",
                            }
                            break

            results = list(detected_tools.values())
        except Exception:
            pass
        return results

    # ── 웹 공격 페이로드 통계 ──────────────────────────────────────────────────
    def analyze_web_attack_payloads(self) -> Dict:
        """
        웹 로그에서 공격 페이로드 유형별 통계
        """
        stats: Dict[str, int] = {k: 0 for k in WEB_ATTACK_PAYLOADS}
        if not Path(self.solution_db).exists():
            return stats

        try:
            conn = sqlite3.connect(self.solution_db)
            rows = conn.execute("""
                SELECT context FROM solution_findings
                WHERE solution_id IN ('apache','nginx','iis','tomcat')
                LIMIT 5000
            """).fetchall()
            conn.close()

            for (ctx,) in rows:
                combined = (ctx or "").lower()
                for attack_type, patterns in WEB_ATTACK_PAYLOADS.items():
                    for pat in patterns:
                        try:
                            if re.search(pat, combined):
                                stats[attack_type] += 1
                                break
                        except re.error:
                            pass
        except Exception:
            pass
        return stats

    # ── 데이터 유출 징후 탐지 ──────────────────────────────────────────────────
    def detect_data_exfiltration(self) -> List[Dict]:
        """데이터 유출 징후 패턴 탐지"""
        results = []
        EXFIL_PATTERNS = [
            (r"SELECT.*FROM.*LIMIT.*\d{4,}", "대량 DB 조회", "CRITICAL"),
            (r"mysqldump|pg_dump|exp\.exe.*full", "DB 전체 덤프", "CRITICAL"),
            (r"ngrok\.io|ngrok\.app", "ngrok 외부 터널", "CRITICAL"),
            (r"discord.*webhook.*\d{18}", "Discord Webhook 데이터 전송", "HIGH"),
            (r"curl.*-X.*POST.*external", "외부 서버 POST 전송", "HIGH"),
            (r"wget.*-O.*\|", "파이프 실행 (스크립트 다운)", "HIGH"),
            (r"tar.*czf.*\|.*nc", "아카이브+netcat 전송", "CRITICAL"),
            (r"base64.*-e.*\|.*curl", "Base64 인코딩 후 전송", "HIGH"),
        ]

        if not Path(self.solution_db).exists():
            return results
        try:
            conn = sqlite3.connect(self.solution_db)
            rows = conn.execute("""
                SELECT solution_name, context, collected_at
                FROM solution_findings
                WHERE severity IN ('CRITICAL','HIGH')
                ORDER BY collected_at DESC LIMIT 1000
            """).fetchall()
            conn.close()

            for sol, ctx, ts in rows:
                combined = (ctx or "").lower()
                for pat, desc, sev in EXFIL_PATTERNS:
                    try:
                        if re.search(pat, combined, re.IGNORECASE):
                            results.append({
                                "type":        "DataExfiltration",
                                "severity":    sev,
                                "solution":    sol,
                                "detected_at": ts or "",
                                "description": desc,
                                "context":     str(ctx)[:150],
                            })
                    except re.error:
                        pass
        except Exception:
            pass
        return results[:30]

    # ── 레터럴 무브먼트 탐지 ─────────────────────────────────────────────────
    def detect_lateral_movement(self) -> List[Dict]:
        """내부 시스템 간 비정상 이동 패턴 탐지"""
        results = []
        LM_PATTERNS = [
            (r"192\.168\.\d+\.\d+.*ssh.*Accepted", "내부 SSH 횡이동", "HIGH"),
            (r"10\.\d+\.\d+\.\d+.*Accepted.*publickey", "내부 SSH 키 인증", "HIGH"),
            (r"smb.*\\\\\d+\.\d+", "SMB 내부 이동", "HIGH"),
            (r"winrm.*\d{1,3}\.\d{1,3}", "WinRM 원격 실행", "HIGH"),
            (r"psexec.*\d{1,3}\.\d{1,3}", "PsExec 원격 실행", "CRITICAL"),
        ]

        if not Path(self.solution_db).exists():
            return results
        try:
            conn = sqlite3.connect(self.solution_db)
            rows = conn.execute("""
                SELECT solution_name, context, collected_at
                FROM solution_findings
                WHERE solution_id IN ('openssh','windows_defender')
                ORDER BY collected_at DESC LIMIT 500
            """).fetchall()
            conn.close()

            for sol, ctx, ts in rows:
                for pat, desc, sev in LM_PATTERNS:
                    try:
                        if re.search(pat, ctx or "", re.IGNORECASE):
                            results.append({
                                "type":        "LateralMovement",
                                "severity":    sev,
                                "solution":    sol,
                                "detected_at": ts or "",
                                "description": desc,
                                "context":     str(ctx)[:150],
                            })
                    except re.error:
                        pass
        except Exception:
            pass
        return results[:20]


    # ── 사용자 데이터 민감 정보 분석 ────────────────────────────────────────
    def analyze_userdata_sensitive(self) -> Dict:
        """사용자 계정 데이터에서 민감 정보 통계 분석"""
        import sqlite3, os
        ud_db = str(Path(self.base_dir) / "forensic_userdata.db")
        if not os.path.exists(ud_db):
            return {"error": "수집 데이터 없음 — make forensic-userdata 실행"}
        try:
            conn = sqlite3.connect(ud_db)
            conn.row_factory = sqlite3.Row

            # 패턴별 집계
            by_pattern = {r[0]:r[1] for r in conn.execute(
                "SELECT pattern_name, COUNT(*) FROM userdata_sensitive GROUP BY pattern_name ORDER BY 2 DESC"
            ).fetchall()}

            # CRITICAL 발견 목록
            critical = [dict(r) for r in conn.execute("""
                SELECT file_path, pattern_name, matched_sample, collected_at
                FROM userdata_sensitive WHERE severity='CRITICAL'
                ORDER BY collected_at DESC LIMIT 20
            """).fetchall()]

            # 영향받은 경로 수
            affected_paths = conn.execute(
                "SELECT COUNT(DISTINCT file_path) FROM userdata_sensitive"
            ).fetchone()[0]

            conn.close()
            return {
                "by_pattern":      by_pattern,
                "critical_items":  critical,
                "affected_paths":  affected_paths,
                "total_sensitive": sum(by_pattern.values()),
            }
        except Exception as e:
            return {"error": str(e)}

    # ── 통합 분석 실행 ─────────────────────────────────────────────────────────
    def run_full_analysis(self) -> Dict:
        """전체 고급 분석 실행"""
        print("  [분석기] 브루트포스 탐지...")
        brute_force   = self.detect_brute_force()
        print("  [분석기] 비정상 시간대 탐지...")
        off_hours     = self.detect_off_hours_access()
        print("  [분석기] 스캔 도구 탐지...")
        scan_tools    = self.detect_scan_tools()
        print("  [분석기] 웹 공격 페이로드 분석...")
        web_payloads  = self.analyze_web_attack_payloads()
        print("  [분석기] 데이터 유출 징후 탐지...")
        exfiltration  = self.detect_data_exfiltration()
        print("  [분석기] 래터럴 무브먼트 탐지...")
        lateral       = self.detect_lateral_movement()

        total_critical = (
            sum(1 for x in brute_force   if x["severity"]=="CRITICAL") +
            sum(1 for x in exfiltration  if x["severity"]=="CRITICAL") +
            sum(1 for x in lateral       if x["severity"]=="CRITICAL")
        )
        total_high = (
            sum(1 for x in brute_force   if x["severity"]=="HIGH") +
            sum(1 for x in off_hours     if x["severity"]=="HIGH") +
            sum(1 for x in scan_tools) +
            sum(1 for x in lateral       if x["severity"]=="HIGH")
        )

        print("  [분석기] 사용자 데이터 민감 정보 분석...")
        userdata_sens = self.analyze_userdata_sensitive()

        return {
            "total_critical":  total_critical,
            "total_high":      total_high,
            "brute_force":     brute_force,
            "off_hours":       off_hours[:10],
            "scan_tools":      scan_tools,
            "web_payloads":    web_payloads,
            "exfiltration":    exfiltration,
            "lateral_movement": lateral,
            "userdata_sensitive": userdata_sens,
            "analyzed_at":     datetime.now(timezone.utc).isoformat(),
        }
