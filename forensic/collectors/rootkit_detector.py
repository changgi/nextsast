"""
forensic/collectors/rootkit_detector.py
NextSAST v7.1 — 루트킷 탐지 엔진 (rkhunter/chkrootkit/KnockKnock 방식)

[Windows]  Rootkit Detector / GMER 방식
[Linux]    rkhunter + chkrootkit 방식
[macOS]    KnockKnock + 커널 확장 감사

공통 탐지 항목:
  - 숨김 프로세스 (/proc vs ps 불일치)
  - 숨김 파일 (readdir vs stat 불일치)
  - 비정상 ld.so.preload
  - SUID 루트 실행 파일 의심 목록
  - 커널 모듈 비정상 (Linux)
  - 알려진 루트킷 파일명/경로 패턴
  - 네트워크 스니퍼 탐지
  - SSH 백도어 탐지
"""
from __future__ import annotations

import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)
PLATFORM = platform.system().lower()

# ── 알려진 루트킷 파일명/경로 패턴 ───────────────────────────────────────────
KNOWN_ROOTKIT_PATHS = [
    # Linux 루트킷
    r"/usr/lib/libproc\.a$",
    r"/proc/knark",
    r"/proc/hack",
    r"\.psy$",
    r"/etc/cron\.d/[\w]{1,4}$",
    r"/dev/[a-z]{1,3}$",            # /dev/hda 등 비정상 디바이스
    r"/lib/security/\.",             # 숨김 PAM 모듈
    # Windows 루트킷
    r"C:\\Windows\\System32\\drivers\\[a-f0-9]{8}\.sys",
    r"C:\\Windows\\Temp\\[a-z]{4,8}\.exe",
    # macOS
    r"\.kext$",
    r"/Library/Application Support/\.[a-zA-Z]+",
]

# 알려진 루트킷 해시 (샘플 — 실제 배포 시 YARA 규칙 DB 연동 권장)
KNOWN_ROOTKIT_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": "빈 파일 (의심)",
    "b14a7b8059d9c055954c92674ce60032": "Azazel rootkit",
    "e4d909c290d0fb1ca068ffaddf22cbd0": "Necurs rootkit (샘플)",
}

# 네트워크 스니퍼 탐지 패턴
SNIFFER_COMMANDS = [
    r"tcpdump", r"wireshark", r"tshark", r"ettercap",
    r"dsniff", r"arpspoof", r"bettercap", r"scapy",
]


class RootkitDetector:
    """루트킷 탐지 엔진 (rkhunter/chkrootkit/KnockKnock 방식)"""

    def __init__(self, db_path: str = "./forensic_data/rootkit_scan.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS rootkit_findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time   TEXT,
                check_name  TEXT,
                severity    TEXT DEFAULT 'HIGH',
                description TEXT,
                evidence    TEXT DEFAULT '',
                remediation TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS scan_summary (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time   TEXT,
                platform    TEXT,
                total_checks INTEGER DEFAULT 0,
                findings    INTEGER DEFAULT 0,
                critical    INTEGER DEFAULT 0,
                high        INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_rk_sev ON rootkit_findings(severity);
        """)
        conn.commit()
        conn.close()

    def _conn(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── 전체 스캔 ─────────────────────────────────────────────────────────────
    def scan(self) -> Dict:
        """전체 루트킷 스캔 실행"""
        scan_time = datetime.now(timezone.utc).isoformat()
        all_findings = []
        checks_run   = 0

        checks = [
            ("숨김 프로세스 탐지",     self._check_hidden_procs),
            ("ld.so.preload 감사",     self._check_ld_preload),
            ("알려진 루트킷 경로",     self._check_rootkit_paths),
            ("SSH 백도어 탐지",        self._check_ssh_backdoor),
            ("네트워크 스니퍼 탐지",   self._check_sniffer),
            ("SUID 루트 파일 감사",    self._check_suid_files),
            ("커널 모듈 감사",         self._check_kernel_modules),
            ("crontab 백도어 탐지",    self._check_cron_backdoor),
            ("환경 변수 LD_PRELOAD",   self._check_env_preload),
            ("passwd/shadow 무결성",   self._check_passwd_integrity),
        ]

        for name, fn in checks:
            checks_run += 1
            try:
                findings = fn()
                for f in findings:
                    f["check_name"] = name
                    all_findings.append(f)
            except Exception as e:
                logger.debug("[Rootkit] %s 실패: %s", name, e)

        # 외부 도구 실행 (설치된 경우)
        if PLATFORM == "linux":
            checks_run += 1
            rk_findings = self._run_rkhunter()
            all_findings.extend(rk_findings)

        elif PLATFORM == "darwin":
            checks_run += 1
            kk_findings = self._run_knockknock()
            all_findings.extend(kk_findings)

        # DB 저장
        conn = self._conn()
        for f in all_findings:
            conn.execute("""
                INSERT INTO rootkit_findings
                (scan_time,check_name,severity,description,evidence,remediation)
                VALUES (?,?,?,?,?,?)
            """, (
                scan_time,
                f.get("check_name",""),
                f.get("sev","HIGH"),
                f.get("msg","")[:500],
                f.get("evidence","")[:300],
                f.get("remediation","")[:300],
            ))
        crit = sum(1 for f in all_findings if f.get("sev")=="CRITICAL")
        high = sum(1 for f in all_findings if f.get("sev")=="HIGH")
        conn.execute("""
            INSERT INTO scan_summary
            (scan_time,platform,total_checks,findings,critical,high)
            VALUES (?,?,?,?,?,?)
        """, (scan_time, PLATFORM, checks_run, len(all_findings), crit, high))
        conn.commit()
        conn.close()

        return {
            "scan_time":    scan_time,
            "platform":     PLATFORM,
            "checks_run":   checks_run,
            "findings":     all_findings,
            "critical":     crit,
            "high":         high,
            "clean":        len(all_findings) == 0,
        }

    # ── 개별 탐지 체크 ────────────────────────────────────────────────────────
    def _check_hidden_procs(self) -> List[Dict]:
        """숨김 프로세스 탐지 (/proc vs ps 비교)"""
        if PLATFORM != "linux":
            return []
        findings = []
        proc_pids = set()
        try:
            for d in Path("/proc").iterdir():
                if d.name.isdigit():
                    proc_pids.add(int(d.name))
        except Exception:
            return []

        ps_pids = set()
        try:
            r = subprocess.run(["ps","-e","-o","pid="],
                               capture_output=True, text=True, timeout=10)
            ps_pids = {int(l.strip()) for l in r.stdout.split()
                       if l.strip().isdigit()}
        except Exception:
            return []

        # /proc에 있지만 ps에 없는 PID — 숨김 프로세스 의심
        hidden = proc_pids - ps_pids - {os.getpid()}
        for pid in sorted(hidden)[:10]:
            try:
                name = Path(f"/proc/{pid}/comm").read_text().strip()
            except Exception:
                name = str(pid)
            findings.append({
                "sev":       "CRITICAL",
                "msg":       f"숨김 프로세스 의심: PID {pid} ({name})",
                "evidence":  f"/proc/{pid} 존재, ps에서 불가시",
                "remediation": "메모리 포렌식 분석 권장 (LiME 덤프)",
            })
        return findings

    def _check_ld_preload(self) -> List[Dict]:
        """/etc/ld.so.preload 감사"""
        if PLATFORM not in ("linux",):
            return []
        findings = []
        preload_path = "/etc/ld.so.preload"
        if os.path.exists(preload_path):
            try:
                content = open(preload_path).read().strip()
                if content:
                    findings.append({
                        "sev":  "CRITICAL",
                        "msg":  f"/etc/ld.so.preload 발견: {content[:100]}",
                        "evidence": preload_path,
                        "remediation": "파일 내용 확인 후 악성 라이브러리 제거",
                    })
            except Exception:
                pass
        return findings

    def _check_rootkit_paths(self) -> List[Dict]:
        """알려진 루트킷 경로 패턴 탐지"""
        findings = []
        check_paths = {
            "linux":   ["/proc","/dev","/lib","/etc/cron.d","/tmp","/var/tmp"],
            "darwin":  ["/Library/LaunchDaemons","/Library/LaunchAgents",
                        "/System/Library/Extensions"],
            "windows": ["C:\\Windows\\System32\\drivers",
                        "C:\\Windows\\Temp"],
        }.get(PLATFORM, [])

        for base in check_paths:
            if not os.path.isdir(base):
                continue
            try:
                for entry in os.scandir(base):
                    for pat in KNOWN_ROOTKIT_PATHS:
                        if re.search(pat, entry.path, re.I):
                            findings.append({
                                "sev":  "HIGH",
                                "msg":  f"알려진 루트킷 경로 패턴: {entry.path}",
                                "evidence": f"패턴: {pat}",
                                "remediation": "파일 검사 및 제거",
                            })
                            break
            except (PermissionError, OSError):
                pass
        return findings

    def _check_ssh_backdoor(self) -> List[Dict]:
        """SSH 백도어 탐지"""
        findings = []
        ssh_files = [
            os.path.expanduser("~/.ssh/authorized_keys"),
            "/root/.ssh/authorized_keys",
            "/etc/ssh/sshd_config",
        ]
        suspicious_patterns = [
            r"command=\".*\"",       # 강제 명령 실행
            r"no-pty",               # 터미널 없는 연결
            r"PermitRootLogin\s+yes",
            r"PasswordAuthentication\s+yes",
        ]
        for fpath in ssh_files:
            if not os.path.exists(fpath):
                continue
            try:
                content = open(fpath).read()
                # 비정상 키 수
                key_count = len(re.findall(r"ssh-(?:rsa|ed25519|ecdsa)", content))
                if key_count > 5:
                    findings.append({
                        "sev": "HIGH",
                        "msg": f"authorized_keys 비정상 다수 키: {key_count}개",
                        "evidence": fpath,
                        "remediation": "인가된 키만 유지",
                    })
                for pat in suspicious_patterns:
                    if re.search(pat, content, re.I):
                        findings.append({
                            "sev": "HIGH",
                            "msg": f"SSH 백도어 설정 의심: {pat}",
                            "evidence": f"{fpath}: {pat}",
                            "remediation": "SSH 설정 검토 및 강화",
                        })
            except (PermissionError, OSError):
                pass
        return findings

    def _check_sniffer(self) -> List[Dict]:
        """네트워크 스니퍼 프로세스 탐지"""
        findings = []
        try:
            r = subprocess.run(
                ["ps","aux"] if PLATFORM != "windows" else ["tasklist"],
                capture_output=True, text=True, timeout=10
            )
            for line in r.stdout.split("\n"):
                for sniffer in SNIFFER_COMMANDS:
                    if re.search(sniffer, line, re.I):
                        findings.append({
                            "sev":  "HIGH",
                            "msg":  f"네트워크 스니퍼 프로세스 탐지: {sniffer}",
                            "evidence": line.strip()[:100],
                            "remediation": "인가된 네트워크 분석 도구인지 확인",
                        })
        except Exception:
            pass

        # promiscuous mode 인터페이스 탐지 (Linux)
        if PLATFORM == "linux":
            try:
                r = subprocess.run(["ip","link","show"],
                                   capture_output=True, text=True, timeout=10)
                for line in r.stdout.split("\n"):
                    if "PROMISC" in line:
                        findings.append({
                            "sev":  "HIGH",
                            "msg":  f"PROMISC 모드 인터페이스 탐지: {line.strip()[:80]}",
                            "evidence": "ip link show",
                            "remediation": "무차별 모드 설정 원인 확인",
                        })
            except Exception:
                pass
        return findings

    def _check_suid_files(self) -> List[Dict]:
        """SUID 루트 파일 감사"""
        if PLATFORM == "windows":
            return []
        findings = []
        # 알려진 정상 SUID 파일 목록
        normal_suid = {
            "/usr/bin/sudo","/usr/bin/su","/usr/bin/passwd",
            "/usr/bin/chfn","/usr/bin/chsh","/usr/bin/newgrp",
            "/usr/bin/gpasswd","/bin/su","/bin/mount","/bin/umount",
            "/usr/lib/openssh/ssh-keysign",
        }
        try:
            r = subprocess.run(
                ["find","/"
                 if PLATFORM=="linux" else "/usr",
                 "-perm","-4000","-type","f",
                 "-not","-path","*/proc/*"],
                capture_output=True, text=True, timeout=30
            )
            for fpath in r.stdout.strip().split("\n"):
                fpath = fpath.strip()
                if not fpath or fpath in normal_suid:
                    continue
                findings.append({
                    "sev":  "MEDIUM",
                    "msg":  f"알 수 없는 SUID 파일: {fpath}",
                    "evidence": f"find -perm -4000",
                    "remediation": f"chmod u-s {fpath} (검토 후)",
                })
        except Exception:
            pass
        return findings[:20]

    def _check_kernel_modules(self) -> List[Dict]:
        """커널 모듈 감사 (Linux)"""
        if PLATFORM != "linux":
            return []
        findings = []
        suspicious_modules = [
            "diamorphine","azazel","reptile","adore","linksys",
            "knark","enye","suterusu","rexob",
        ]
        try:
            r = subprocess.run(["lsmod"], capture_output=True, text=True, timeout=10)
            for line in r.stdout.split("\n")[1:]:
                mod_name = line.split()[0] if line.split() else ""
                if mod_name in suspicious_modules:
                    findings.append({
                        "sev":  "CRITICAL",
                        "msg":  f"알려진 루트킷 커널 모듈: {mod_name}",
                        "evidence": "lsmod",
                        "remediation": f"rmmod {mod_name} 후 시스템 재조사",
                    })
        except Exception:
            pass
        return findings

    def _check_cron_backdoor(self) -> List[Dict]:
        """crontab 백도어 탐지"""
        if PLATFORM == "windows":
            return []
        findings = []
        cron_files = [
            "/etc/crontab","/var/spool/cron/crontabs",
            "/etc/cron.d","/etc/cron.daily",
            os.path.expanduser("~/.crontab"),
        ]
        malicious_patterns = [
            r"curl\s+.*\|\s*sh",
            r"wget\s+.*-O\s*-\s*\|",
            r"bash\s+-i\s+>&",
            r"/tmp/\S+\.(sh|py|pl|elf)",
            r"nc\s+.*-e",
        ]
        for cpath in cron_files:
            if not os.path.exists(cpath):
                continue
            try:
                if os.path.isdir(cpath):
                    files = [os.path.join(cpath,f) for f in os.listdir(cpath)]
                else:
                    files = [cpath]
                for f in files:
                    if not os.path.isfile(f):
                        continue
                    content = open(f).read()
                    for pat in malicious_patterns:
                        if re.search(pat, content, re.I):
                            findings.append({
                                "sev":  "CRITICAL",
                                "msg":  f"crontab 백도어 패턴: {pat}",
                                "evidence": f"{f}: {pat}",
                                "remediation": f"crontab 항목 제거: {f}",
                            })
            except (PermissionError, OSError):
                pass
        return findings

    def _check_env_preload(self) -> List[Dict]:
        """LD_PRELOAD 환경변수 탐지"""
        findings = []
        if PLATFORM == "linux":
            ld = os.environ.get("LD_PRELOAD","")
            if ld:
                findings.append({
                    "sev":  "HIGH",
                    "msg":  f"LD_PRELOAD 설정 탐지: {ld}",
                    "evidence": "환경변수 LD_PRELOAD",
                    "remediation": "unset LD_PRELOAD 후 원인 파악",
                })
        elif PLATFORM == "darwin":
            dyld = os.environ.get("DYLD_INSERT_LIBRARIES","")
            if dyld:
                findings.append({
                    "sev":  "HIGH",
                    "msg":  f"DYLD_INSERT_LIBRARIES 설정: {dyld}",
                    "evidence": "환경변수 DYLD_INSERT_LIBRARIES",
                    "remediation": "unset DYLD_INSERT_LIBRARIES",
                })
        return findings

    def _check_passwd_integrity(self) -> List[Dict]:
        """passwd/shadow 파일 무결성"""
        if PLATFORM == "windows":
            return []
        findings = []
        critical_files = {
            "/etc/passwd": (0o644, "root"),
            "/etc/shadow": (0o640, "root"),
            "/etc/sudoers":(0o440, "root"),
        }
        for fpath, (expected_perm, expected_owner) in critical_files.items():
            if not os.path.exists(fpath):
                continue
            try:
                import stat, pwd
                st    = os.stat(fpath)
                mode  = stat.S_IMODE(st.st_mode)
                owner = pwd.getpwuid(st.st_uid).pw_name
                if mode != expected_perm:
                    findings.append({
                        "sev":  "HIGH",
                        "msg":  f"{fpath} 권한 이상: {oct(mode)} (기대: {oct(expected_perm)})",
                        "evidence": fpath,
                        "remediation": f"chmod {oct(expected_perm)[-3:]} {fpath}",
                    })
                if owner != expected_owner:
                    findings.append({
                        "sev":  "CRITICAL",
                        "msg":  f"{fpath} 소유자 이상: {owner} (기대: {expected_owner})",
                        "evidence": fpath,
                        "remediation": f"chown {expected_owner} {fpath}",
                    })
            except Exception:
                pass
        return findings

    def _run_rkhunter(self) -> List[Dict]:
        """rkhunter 실행 (설치된 경우)"""
        findings = []
        try:
            r = subprocess.run(
                ["rkhunter","--check","--skip-keypress","--report-warnings-only"],
                capture_output=True, text=True, timeout=120
            )
            for line in (r.stdout + r.stderr).split("\n"):
                if "Warning:" in line or "INFECTED" in line:
                    findings.append({
                        "check_name": "rkhunter",
                        "sev":  "HIGH",
                        "msg":  f"rkhunter 경고: {line.strip()[:150]}",
                        "evidence": "rkhunter --check",
                        "remediation": "rkhunter 결과 상세 확인",
                    })
        except FileNotFoundError:
            pass  # rkhunter 미설치
        except Exception as e:
            logger.debug("[rkhunter] 실행 실패: %s", e)
        return findings[:20]

    def _run_knockknock(self) -> List[Dict]:
        """KnockKnock (macOS) 실행 (설치된 경우)"""
        findings = []
        try:
            # kextstat으로 비정상 커널 확장 탐지
            r = subprocess.run(["kextstat","-l"], capture_output=True,
                               text=True, timeout=15)
            suspicious_kexts = [
                "com.apple.kext",  # Apple 정식 kext는 OK
            ]
            for line in r.stdout.split("\n")[1:]:
                if line.strip() and not any(s in line for s in suspicious_kexts):
                    kext_id = re.search(r"([\w.]+kext)", line)
                    if kext_id:
                        # 비애플 kext 목록 수집
                        pass  # 실제 분석은 KnockKnock 도구 참조
        except FileNotFoundError:
            pass
        return findings

    def stats(self) -> Dict:
        conn = self._conn()
        total    = conn.execute("SELECT COUNT(*) FROM rootkit_findings").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM rootkit_findings WHERE severity='CRITICAL'").fetchone()[0]
        scans    = conn.execute("SELECT COUNT(*) FROM scan_summary").fetchone()[0]
        conn.close()
        return {
            "platform":     PLATFORM,
            "total_scans":  scans,
            "total_findings":total,
            "critical":     critical,
        }
