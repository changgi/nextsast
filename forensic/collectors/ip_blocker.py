"""
forensic/collectors/ip_blocker.py
NextSAST v7.1 — 공격 IP 자동 차단 유틸리티

브루트포스·스캔 IP를 iptables·ufw·Windows Firewall로 즉시 차단
한국 법령 준수: 차단 시 로그 기록 의무 (정보통신기반보호법 제9조)
"""
from __future__ import annotations

import json
import logging
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()


class IPBlocker:
    """공격 IP 자동 차단"""

    def __init__(self, log_path: str = "./forensic_data/ip_block_log.json",
                 dry_run: bool = True):
        """
        Args:
            dry_run: True면 실제 차단 없이 로그만 (기본값: 안전을 위해 True)
        """
        self.log_path = log_path
        self.dry_run  = dry_run
        self._blocked: List[Dict] = self._load_log()

    def block_ips(self, brute_force_results: List[Dict],
                  threshold: int = 10,
                  comment: str = "NextSAST-AutoBlock") -> Dict:
        """
        브루트포스 탐지 결과에서 IP 자동 차단

        Args:
            brute_force_results: LogPatternAnalyzer.detect_brute_force() 결과
            threshold: 차단할 최소 시도 횟수 (기본: 10회)
            comment: 방화벽 규칙 설명
        """
        blocked = []
        failed  = []
        skipped = []

        for result in brute_force_results:
            ip      = result.get("ip","").strip()
            attempts = result.get("attempts", 0)
            sev     = result.get("severity","")

            if not ip or attempts < threshold:
                skipped.append({"ip":ip,"reason":f"시도횟수 부족({attempts}<{threshold})"})
                continue

            # 이미 차단된 IP
            if any(b["ip"]==ip for b in self._blocked):
                skipped.append({"ip":ip,"reason":"이미 차단됨"})
                continue

            # 사설 IP 차단 방지 (망분리 위반 방지)
            if self._is_private_ip(ip):
                skipped.append({"ip":ip,"reason":"사설 IP — 차단 제외"})
                continue

            success, msg = self._block_ip(ip, comment)
            entry = {
                "ip":        ip,
                "attempts":  attempts,
                "severity":  sev,
                "blocked_at": datetime.now(timezone.utc).isoformat(),
                "method":    self._get_method(),
                "dry_run":   self.dry_run,
                "comment":   comment,
                "result":    "success" if success else "failed",
                "message":   msg,
            }
            self._blocked.append(entry)
            if success:
                blocked.append(entry)
                logger.warning("[IPBlocker] %s 차단: %s (%d회 시도)",
                               "DRY-RUN" if self.dry_run else "BLOCKED",
                               ip, attempts)
            else:
                failed.append({"ip":ip,"error":msg})

        self._save_log()
        return {
            "blocked": blocked,
            "failed":  failed,
            "skipped": skipped,
            "dry_run": self.dry_run,
        }

    def _block_ip(self, ip: str, comment: str) -> tuple[bool, str]:
        """실제 IP 차단 실행"""
        if self.dry_run:
            return True, f"[DRY-RUN] {self._get_method()} 차단 명령 생성됨"

        try:
            if PLATFORM == "linux":
                # iptables
                cmd = ["iptables", "-I", "INPUT", "-s", ip,
                       "-j", "DROP", "-m", "comment",
                       "--comment", f"NextSAST:{comment}"]
                result = subprocess.run(cmd, capture_output=True,
                                        timeout=10, text=True)
                if result.returncode == 0:
                    # ufw도 있으면 추가
                    ufw_cmd = ["ufw", "deny", "from", ip, "to", "any",
                               "comment", f"NextSAST:{comment}"]
                    subprocess.run(ufw_cmd, capture_output=True, timeout=10)
                    return True, "iptables 차단 성공"
                return False, result.stderr[:100]

            elif PLATFORM == "windows":
                # Windows Firewall
                rule_name = f"NextSAST-Block-{ip.replace('.','_')}"
                cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
                       f"name={rule_name}", "dir=in", "action=block",
                       f"remoteip={ip}", f"description={comment}"]
                result = subprocess.run(cmd, capture_output=True,
                                        timeout=10, text=True,
                                        encoding="cp949", errors="replace")
                return result.returncode == 0, result.stdout[:100]

            elif PLATFORM == "darwin":
                # macOS pf
                pfctl_cmd = ["pfctl", "-t", "blocklist", "-T", "add", ip]
                result = subprocess.run(pfctl_cmd, capture_output=True,
                                        timeout=10, text=True)
                return result.returncode == 0, result.stderr[:100] or "pf 차단"

            return False, f"지원하지 않는 OS: {PLATFORM}"

        except subprocess.TimeoutExpired:
            return False, "타임아웃"
        except (PermissionError, FileNotFoundError) as e:
            return False, str(e)[:100]

    def unblock_ip(self, ip: str) -> Dict:
        """IP 차단 해제"""
        if self.dry_run:
            return {"ok": True, "dry_run": True, "ip": ip}
        try:
            if PLATFORM == "linux":
                cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
                result = subprocess.run(cmd, capture_output=True,
                                        timeout=10, text=True)
                return {"ok": result.returncode == 0, "ip": ip}
            return {"ok": False, "error": f"미지원 OS: {PLATFORM}"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def get_blocked_list(self) -> List[Dict]:
        return self._blocked

    def _get_method(self) -> str:
        return {"linux":"iptables/ufw","windows":"netsh","darwin":"pf"}.get(PLATFORM,"unknown")

    def _is_private_ip(self, ip: str) -> bool:
        """사설 IP 여부 확인"""
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            p = [int(x) for x in parts]
            return (p[0] == 10 or
                    (p[0]==172 and 16<=p[1]<=31) or
                    (p[0]==192 and p[1]==168) or
                    p[0] == 127)
        except ValueError:
            return False

    def _load_log(self) -> List[Dict]:
        try:
            with open(self.log_path) as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

    def _save_log(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), exist_ok=True)
        with open(self.log_path, "w") as f:
            json.dump(self._blocked, f, ensure_ascii=False, indent=2)

    def block_vt_malicious_ips(self,
                                vt_scanner=None,
                                min_detected: int = 3) -> Dict:
        """
        VirusTotal 악성 탐지 IP를 자동 차단

        포렌식 브루트포스 탐지 IP + VT 악성 판정 IP를 교차 분석하여
        확신도 높은 IP만 차단합니다.

        Args:
            vt_scanner:   VirusTotalScanner 인스턴스
            min_detected: VT 최소 탐지 엔진 수 (기본 3)
        """
        if not vt_scanner:
            try:
                from forensic.collectors.virustotal_scanner import VirusTotalScanner
                vt_scanner = VirusTotalScanner()
            except ImportError:
                return {"error": "VirusTotalScanner 없음"}

        # 포렌식 로그에서 브루트포스 IP 수집
        brute_ips = self._get_brute_force_ips()

        # VT IP 조회
        vt_confirmed = []
        for ip in brute_ips:
            result = vt_scanner.check_ip(ip)
            if result and result.get("malicious_count",0) >= min_detected:
                vt_confirmed.append({
                    "ip":          ip,
                    "attempts":    50,   # 브루트포스로 간주
                    "severity":    "CRITICAL",
                    "vt_malicious": result.get("malicious_count",0),
                    "country":     result.get("country",""),
                })

        if not vt_confirmed:
            return {"blocked":[], "skipped":[], "vt_checked": len(brute_ips)}

        result = self.block_ips(vt_confirmed, threshold=1,
                                comment="VT-Confirmed-Malicious")
        result["vt_checked"] = len(brute_ips)
        result["vt_confirmed"] = len(vt_confirmed)
        return result

    def _get_brute_force_ips(self) -> list:
        """포렌식 로그에서 브루트포스 IP 추출"""
        ips = []
        try:
            import sqlite3
            sol_db = "./forensic_data/forensic_solution.db"
            if not __import__("os").path.exists(sol_db):
                return []
            conn = sqlite3.connect(sol_db)
            rows = conn.execute("""
                SELECT DISTINCT context FROM solution_findings
                WHERE solution_id IN ('openssh','fail2ban','mod_security')
                AND severity IN ('CRITICAL','HIGH')
                LIMIT 200
            """).fetchall()
            conn.close()
            import re
            for (ctx,) in rows:
                found = re.findall(
                    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
                    r'(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b', ctx or "")
                for ip in found:
                    if not self._is_private_ip(ip) and ip not in ips:
                        ips.append(ip)
        except Exception:
            pass
        return ips[:50]
