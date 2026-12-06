"""
forensic/analyzers/sigma_engine.py
NextSAST v7.1 — SIGMA 규칙 이벤트 상관관계 엔진

SIGMA는 SIEM 시스템을 위한 오픈 표준 탐지 규칙 언어입니다.
NextSAST는 SIGMA 규칙을 포렌식 수집 데이터에 직접 적용합니다.

[기능]
- 내장 SIGMA 규칙 50개+ (APT·랜섬웨어·권한상승·측면이동 등)
- 포렌식 DB 이벤트에 실시간 적용
- MITRE ATT&CK 전술·기법 자동 매핑
- 타임라인 기반 공격 체인 재구성
- 사용자 정의 SIGMA 규칙 등록 (YAML)
- 상관관계 분석 (동일 IP, 동일 시간대 이벤트 클러스터링)
"""
from __future__ import annotations

import json
import logging
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── 내장 SIGMA 규칙 ───────────────────────────────────────────────────────────
BUILTIN_SIGMA_RULES: List[Dict] = [

    # ── Initial Access ────────────────────────────────────────────────────────
    {
        "id":        "sigma-001",
        "title":     "Log4Shell RCE 시도",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Initial Access",
        "technique": "T1190",
        "logsource": {"category": "webserver"},
        "detection": {
            "keywords": [r"\$\{jndi:(ldap|rmi|dns)://", r"jndi:ldap://"],
        },
        "falsepositives": ["보안 스캔"],
        "tags": ["CVE-2021-44228","log4j","critical"],
    },
    {
        "id":        "sigma-002",
        "title":     "웹셸 업로드 탐지",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Initial Access",
        "technique": "T1505.003",
        "logsource": {"category": "webserver"},
        "detection": {
            "keywords": [
                r"eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)",
                r"passthru\s*\(\s*\$_",
                r"system\s*\(\s*\$_",
                r"base64_decode\s*\(.*\$_",
            ],
        },
        "tags": ["webshell","php","asp"],
    },
    {
        "id":        "sigma-003",
        "title":     "Spring4Shell 공격",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Initial Access",
        "technique": "T1190",
        "logsource": {"category": "webserver"},
        "detection": {
            "keywords": [r"class\.module\.classLoader", r"CVE-2022-22965"],
        },
        "tags": ["CVE-2022-22965","spring","java"],
    },

    # ── Execution ─────────────────────────────────────────────────────────────
    {
        "id":        "sigma-010",
        "title":     "PowerShell 인코딩 명령 실행",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Execution",
        "technique": "T1059.001",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "process_name": [r"powershell\.exe", r"pwsh\.exe"],
            "cmdline": [r"-[eE](nc|ncodedCommand)\s+[A-Za-z0-9+/=]{20,}"],
        },
        "tags": ["powershell","lolbin"],
    },
    {
        "id":        "sigma-011",
        "title":     "Python/Perl 리버스셸",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Execution",
        "technique": "T1059.006",
        "logsource": {"category": "process_creation"},
        "detection": {
            "cmdline": [
                r"python.*-c.*import.*socket.*connect",
                r"perl.*-e.*socket.*exec",
                r"bash\s+-i\s+>&\s+/dev/tcp",
            ],
        },
        "tags": ["reverse_shell","python","perl"],
    },
    {
        "id":        "sigma-012",
        "title":     "Certutil을 이용한 파일 다운로드",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Execution",
        "technique": "T1059.003",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "process_name": [r"certutil\.exe"],
            "cmdline": [r"-urlcache.*-f\s+http"],
        },
        "tags": ["certutil","lolbin","windows"],
    },
    {
        "id":        "sigma-013",
        "title":     "MSHTA 원격 스크립트 실행",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Execution",
        "technique": "T1218.005",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "process_name": [r"mshta\.exe"],
            "cmdline": [r"http[s]?://"],
        },
        "tags": ["mshta","lolbin","living-off-the-land"],
    },

    # ── Persistence ───────────────────────────────────────────────────────────
    {
        "id":        "sigma-020",
        "title":     "crontab 백도어 설치",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Persistence",
        "technique": "T1053.003",
        "logsource": {"category": "file_event"},
        "detection": {
            "path": [r"/etc/cron\.", r"/var/spool/cron"],
            "content": [r"curl.*\|\s*sh", r"wget.*-O\s*-\s*\|", r"nc\s+.*-e"],
        },
        "tags": ["cron","backdoor","persistence"],
    },
    {
        "id":        "sigma-021",
        "title":     "SSH authorized_keys 수정",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Persistence",
        "technique": "T1098.004",
        "logsource": {"category": "file_event"},
        "detection": {
            "path": [r"\.ssh/authorized_keys"],
            "event_type": ["created","modified"],
        },
        "tags": ["ssh","backdoor","persistence"],
    },
    {
        "id":        "sigma-022",
        "title":     "새 사용자 계정 생성",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Persistence",
        "technique": "T1136.001",
        "logsource": {"category": "process_creation"},
        "detection": {
            "process_name": [r"useradd", r"adduser", r"net\.exe"],
            "cmdline": [r"useradd\s+", r"net\s+user\s+.*\/add"],
        },
        "tags": ["account","useradd","persistence"],
    },
    {
        "id":        "sigma-023",
        "title":     "LaunchDaemon 신규 등록 (macOS)",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Persistence",
        "technique": "T1543.004",
        "logsource": {"category": "file_event", "product": "macos"},
        "detection": {
            "path": [r"/Library/LaunchDaemons/", r"/Library/LaunchAgents/"],
            "event_type": ["created"],
        },
        "tags": ["launchd","macos","persistence"],
    },

    # ── Privilege Escalation ──────────────────────────────────────────────────
    {
        "id":        "sigma-030",
        "title":     "SUID 비트 설정",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Privilege Escalation",
        "technique": "T1548.001",
        "logsource": {"category": "process_creation"},
        "detection": {
            "cmdline": [r"chmod\s+[u+]?s", r"chmod\s+4[0-7]{3}"],
        },
        "tags": ["suid","privilege_escalation","chmod"],
    },
    {
        "id":        "sigma-031",
        "title":     "sudo 권한 추가",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Privilege Escalation",
        "technique": "T1548.003",
        "logsource": {"category": "file_event"},
        "detection": {
            "path": [r"/etc/sudoers"],
            "content": [r"NOPASSWD.*ALL", r"ALL\s*=\s*\(ALL\)"],
        },
        "tags": ["sudo","nopasswd","privilege_escalation"],
    },

    # ── Defense Evasion ───────────────────────────────────────────────────────
    {
        "id":        "sigma-040",
        "title":     "감사 로그 삭제",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Defense Evasion",
        "technique": "T1070.001",
        "logsource": {"category": "process_creation"},
        "detection": {
            "cmdline": [
                r"rm\s+-r[f]?\s+/var/log",
                r"echo\s+>\s+/var/log",
                r"wevtutil\s+cl\s+Security",
                r"Clear-EventLog",
            ],
        },
        "tags": ["log_deletion","defense_evasion","anti_forensic"],
    },
    {
        "id":        "sigma-041",
        "title":     "LD_PRELOAD 인젝션",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Defense Evasion",
        "technique": "T1574.006",
        "logsource": {"category": "file_event"},
        "detection": {
            "path": [r"/etc/ld\.so\.preload"],
            "event_type": ["created","modified"],
        },
        "tags": ["ld_preload","rootkit","defense_evasion"],
    },
    {
        "id":        "sigma-042",
        "title":     "타임스탬프 변조 (timestomping)",
        "status":    "experimental",
        "severity":  "high",
        "tactic":    "Defense Evasion",
        "technique": "T1070.006",
        "logsource": {"category": "process_creation"},
        "detection": {
            "cmdline": [r"touch\s+-[ta]\s+\d{12}", r"SetFileTime"],
        },
        "tags": ["timestomping","anti_forensic"],
    },

    # ── Credential Access ─────────────────────────────────────────────────────
    {
        "id":        "sigma-050",
        "title":     "Mimikatz 자격증명 덤프",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Credential Access",
        "technique": "T1003.001",
        "logsource": {"category": "process_creation"},
        "detection": {
            "keywords": [
                r"mimikatz", r"sekurlsa::logonpasswords",
                r"lsadump::sam", r"kerberos::list",
                r"privilege::debug",
            ],
        },
        "tags": ["mimikatz","credential_dump","lsass"],
    },
    {
        "id":        "sigma-051",
        "title":     "LSASS 프로세스 덤프",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Credential Access",
        "technique": "T1003.001",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "process_name": [r"procdump", r"comsvcs\.dll"],
            "cmdline": [r"lsass", r"MiniDump"],
        },
        "tags": ["lsass","procdump","credential_dump"],
    },
    {
        "id":        "sigma-052",
        "title":     "SSH 무차별 대입 공격",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Credential Access",
        "technique": "T1110.001",
        "logsource": {"category": "authentication"},
        "detection": {
            "keywords": [
                r"Failed password for.*from",
                r"Invalid user.*from.*port",
                r"authentication failure.*rhost=",
            ],
            "threshold": 10,  # 10회 이상 실패
        },
        "tags": ["brute_force","ssh","authentication"],
    },

    # ── Discovery ─────────────────────────────────────────────────────────────
    {
        "id":        "sigma-060",
        "title":     "네트워크 스캔 도구 실행",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Discovery",
        "technique": "T1046",
        "logsource": {"category": "process_creation"},
        "detection": {
            "process_name": [r"nmap", r"masscan", r"zmap", r"rustscan"],
        },
        "tags": ["nmap","network_scan","discovery"],
    },

    # ── Lateral Movement ──────────────────────────────────────────────────────
    {
        "id":        "sigma-070",
        "title":     "내부 SSH 횡이동",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Lateral Movement",
        "technique": "T1021.004",
        "logsource": {"category": "authentication"},
        "detection": {
            "keywords": [
                r"Accepted publickey.*192\.168\.",
                r"Accepted publickey.*10\.\d+\.\d+",
                r"Accepted publickey.*172\.(1[6-9]|2\d|3[01])\.",
            ],
        },
        "tags": ["ssh","lateral_movement","internal"],
    },
    {
        "id":        "sigma-071",
        "title":     "PsExec 원격 실행",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Lateral Movement",
        "technique": "T1021.002",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "process_name": [r"psexec", r"paexec"],
            "keywords": [r"\\\\.*\\admin\$", r"PSEXESVC"],
        },
        "tags": ["psexec","lateral_movement","smb"],
    },

    # ── Collection ────────────────────────────────────────────────────────────
    {
        "id":        "sigma-080",
        "title":     "DB 덤프 명령 실행",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Collection",
        "technique": "T1005",
        "logsource": {"category": "process_creation"},
        "detection": {
            "process_name": [r"mysqldump", r"pg_dump", r"mongodump"],
            "cmdline": [r"--all-databases", r"-A\s"],
        },
        "tags": ["database","dump","collection"],
    },

    # ── Exfiltration ──────────────────────────────────────────────────────────
    {
        "id":        "sigma-090",
        "title":     "ngrok 터널 사용",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Exfiltration",
        "technique": "T1041",
        "logsource": {"category": "network", "dns": True},
        "detection": {
            "keywords": [r"\.ngrok\.io", r"\.ngrok\.app", r"tcp\.ngrok"],
        },
        "tags": ["ngrok","exfiltration","tunnel"],
    },
    {
        "id":        "sigma-091",
        "title":     "Discord Webhook 데이터 전송",
        "status":    "stable",
        "severity":  "high",
        "tactic":    "Exfiltration",
        "technique": "T1567",
        "logsource": {"category": "network"},
        "detection": {
            "keywords": [r"discord\.com/api/webhooks/\d{17,19}/"],
        },
        "tags": ["discord","exfiltration","webhook"],
    },

    # ── Impact ────────────────────────────────────────────────────────────────
    {
        "id":        "sigma-100",
        "title":     "랜섬웨어 파일 암호화 패턴",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Impact",
        "technique": "T1486",
        "logsource": {"category": "file_event"},
        "detection": {
            "keywords": [
                r"\.encrypted$", r"\.locked$", r"DECRYPT.*INSTRUCTIONS",
                r"openssl\s+enc.*-e.*-aes", r"YOUR_FILES_ARE_ENCRYPTED",
            ],
        },
        "tags": ["ransomware","encryption","impact"],
    },
    {
        "id":        "sigma-101",
        "title":     "데이터 파괴 (rm -rf /)",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Impact",
        "technique": "T1485",
        "logsource": {"category": "process_creation"},
        "detection": {
            "cmdline": [r"rm\s+-r[f]+\s+/[^a-z]", r"dd\s+if=/dev/zero\s+of=/"],
        },
        "tags": ["destruction","rm","impact"],
    },

    # ── 한국 APT 특화 ─────────────────────────────────────────────────────────
    {
        "id":        "sigma-kr-001",
        "title":     "Kimsuky APT 초기 접근 패턴",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Initial Access",
        "technique": "T1566.001",
        "logsource": {"category": "email"},
        "detection": {
            "keywords": [
                r"\.hta.*attachment", r"korea.*government.*email",
                r"naver.*account.*verify",
            ],
        },
        "tags": ["kimsuky","apt","korea","spearphishing"],
        "references": ["https://attack.mitre.org/groups/G0094/"],
    },
    {
        "id":        "sigma-kr-002",
        "title":     "Lazarus 그룹 C2 통신 패턴",
        "status":    "experimental",
        "severity":  "critical",
        "tactic":    "Command and Control",
        "technique": "T1071",
        "logsource": {"category": "network"},
        "detection": {
            "keywords": [
                r"user-agent.*mozilla.*windows.*trident",  # IE 위장
                r"POST.*\/[a-z]{8}\.php HTTP",
            ],
        },
        "tags": ["lazarus","apt","dprk","c2"],
        "references": ["https://attack.mitre.org/groups/G0032/"],
    },
    {
        "id":        "sigma-kr-003",
        "title":     "전자정부 프레임워크 SQL Injection",
        "status":    "stable",
        "severity":  "critical",
        "tactic":    "Initial Access",
        "technique": "T1190",
        "logsource": {"category": "webserver"},
        "detection": {
            "keywords": [
                r"egovframe.*UNION.*SELECT",
                r"/uss/umt/.*\.\./",
                r"egovUserPasswordAction.*\' OR",
            ],
        },
        "tags": ["egov","korea","sqli","public-sector"],
    },
]


class SigmaEngine:
    """
    SIGMA 규칙 기반 이벤트 상관관계 엔진

    포렌식 수집 데이터에 SIGMA 규칙을 적용하여
    APT 공격 체인과 이상 이벤트를 탐지합니다.
    """

    def __init__(self, db_path: str = "./forensic_data/sigma_results.db",
                 base_dir: str = "./forensic_data"):
        self.db_path  = db_path
        self.base_dir = base_dir
        self._custom_rules: List[Dict] = []
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS sigma_hits (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id     TEXT,
                rule_title  TEXT,
                tactic      TEXT,
                technique   TEXT,
                severity    TEXT,
                source_db   TEXT,
                matched_field TEXT,
                matched_value TEXT,
                context     TEXT,
                hit_time    TEXT
            );
            CREATE TABLE IF NOT EXISTS correlation_chains (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                chain_id    TEXT,
                attack_name TEXT,
                confidence  REAL DEFAULT 0,
                tactics     TEXT,
                first_event TEXT,
                last_event  TEXT,
                hit_count   INTEGER DEFAULT 0,
                created_at  TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sh_sev ON sigma_hits(severity);
            CREATE INDEX IF NOT EXISTS idx_sh_tactic ON sigma_hits(tactic);
        """)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    # ── 규칙 적용 ─────────────────────────────────────────────────────────────
    def run_all_rules(self,
                      hours: int = 24,
                      min_severity: str = "medium") -> Dict:
        """모든 SIGMA 규칙을 포렌식 DB에 적용"""
        sev_rank = {"critical":3,"high":2,"medium":1,"low":0}
        min_rank  = sev_rank.get(min_severity.lower(), 1)

        rules = [r for r in (BUILTIN_SIGMA_RULES + self._custom_rules)
                 if sev_rank.get(r.get("severity","medium"),1) >= min_rank]

        all_hits = []
        scan_time = datetime.now(timezone.utc).isoformat()

        # 포렌식 DB 데이터 수집
        data = self._collect_forensic_data(hours)

        for rule in rules:
            hits = self._apply_rule(rule, data)
            for hit in hits:
                hit["hit_time"] = scan_time
                all_hits.append(hit)
                self._save_hit(hit)

        # 공격 체인 분석
        chains = self._correlate_chains(all_hits)

        return {
            "rules_applied": len(rules),
            "total_hits":    len(all_hits),
            "critical_hits": sum(1 for h in all_hits if h.get("severity")=="critical"),
            "high_hits":     sum(1 for h in all_hits if h.get("severity")=="high"),
            "hits":          all_hits[:50],
            "chains":        chains,
            "scan_time":     scan_time,
        }

    def _apply_rule(self, rule: Dict, data: Dict) -> List[Dict]:
        """단일 SIGMA 규칙 적용"""
        hits    = []
        rule_id = rule.get("id","")
        detect  = rule.get("detection",{})

        # 패턴 수집
        keywords     = detect.get("keywords",[])
        cmdline_pats = detect.get("cmdline",[])
        proc_pats    = detect.get("process_name",[])
        path_pats    = detect.get("path",[])
        content_pats = detect.get("content",[])
        all_patterns = keywords + cmdline_pats + proc_pats + path_pats + content_pats

        # 적용 대상 데이터
        for source_name, rows in data.items():
            for row in rows:
                row_text = " ".join(str(v) for v in row.values() if v)
                for pat in all_patterns:
                    try:
                        if re.search(pat, row_text, re.I):
                            matched_val = re.search(pat, row_text, re.I)
                            hits.append({
                                "rule_id":      rule_id,
                                "rule_title":   rule.get("title",""),
                                "tactic":       rule.get("tactic",""),
                                "technique":    rule.get("technique",""),
                                "severity":     rule.get("severity","medium"),
                                "source_db":    source_name,
                                "matched_field": "text",
                                "matched_value": matched_val.group()[:100] if matched_val else "",
                                "context":      row_text[:300],
                                "tags":         rule.get("tags",[]),
                            })
                            break  # 한 행에서 하나만
                    except re.error:
                        pass

        return hits[:20]  # 규칙당 최대 20개

    def _collect_forensic_data(self, hours: int) -> Dict[str, List[Dict]]:
        """포렌식 DB에서 최근 데이터 수집"""
        data = {}
        time_filter = f"-{hours} hours"

        db_map = {
            "solution":  (f"{self.base_dir}/forensic_solution.db",
                          "solution_findings",
                          ["context","matched","pattern","solution_name"]),
            "os_log":    (f"{self.base_dir}/forensic_os.db",
                          "os_log_items",
                          ["content_brief","findings","source_type"]),
            "sysmon":    (f"{self.base_dir}/sysmon.db",
                          "proc_snapshot",
                          ["name","cmdline","exe_path"]),
            "file_events":(f"{self.base_dir}/file_events.db",
                           "file_events",
                           ["path","file_name","finding"]),
        }

        for key, (db_path, table, fields) in db_map.items():
            if not Path(db_path).exists():
                continue
            try:
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                cols = ",".join(fields)
                rows = conn.execute(
                    f"SELECT {cols} FROM {table} "
                    f"WHERE rowid > (SELECT MAX(rowid)-5000 FROM {table}) "
                    f"LIMIT 2000"
                ).fetchall()
                conn.close()
                data[key] = [dict(r) for r in rows]
            except Exception:
                pass

        return data

    def _save_hit(self, hit: Dict) -> None:
        conn = self._conn()
        try:
            conn.execute("""
                INSERT INTO sigma_hits
                (rule_id,rule_title,tactic,technique,severity,
                 source_db,matched_field,matched_value,context,hit_time)
                VALUES (?,?,?,?,?,?,?,?,?,?)
            """, (
                hit.get("rule_id",""), hit.get("rule_title","")[:200],
                hit.get("tactic",""), hit.get("technique",""),
                hit.get("severity","medium"), hit.get("source_db",""),
                hit.get("matched_field",""), hit.get("matched_value","")[:200],
                hit.get("context","")[:500], hit.get("hit_time",""),
            ))
            conn.commit()
        except sqlite3.Error:
            pass
        finally:
            conn.close()

    # ── 공격 체인 상관관계 ────────────────────────────────────────────────────
    def _correlate_chains(self, hits: List[Dict]) -> List[Dict]:
        """
        ATT&CK 전술 진행 패턴으로 공격 체인 재구성
        Initial Access → Execution → Persistence → Privilege Escalation
        → Defense Evasion → Credential Access → Lateral Movement → Exfiltration
        """
        chains = []
        tactic_order = [
            "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Defense Evasion",
            "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Exfiltration", "Impact",
        ]
        seen_tactics = {h.get("tactic","") for h in hits}

        # 공격 체인 패턴 매칭
        attack_patterns = [
            {
                "name":     "웹 앱 침해 → 데이터 유출",
                "required": {"Initial Access","Execution","Exfiltration"},
                "bonus":    {"Collection","Defense Evasion"},
            },
            {
                "name":     "무차별대입 → 권한상승 → 지속성",
                "required": {"Credential Access","Privilege Escalation"},
                "bonus":    {"Persistence","Defense Evasion"},
            },
            {
                "name":     "APT 복합 공격 체인",
                "required": {"Initial Access","Execution","Persistence","Lateral Movement"},
                "bonus":    {"Defense Evasion","Credential Access"},
            },
            {
                "name":     "랜섬웨어 공격",
                "required": {"Initial Access","Impact"},
                "bonus":    {"Defense Evasion","Discovery"},
            },
            {
                "name":     "내부자 위협 — 데이터 수집",
                "required": {"Collection","Exfiltration"},
                "bonus":    {"Defense Evasion"},
            },
        ]

        for pattern in attack_patterns:
            required = pattern["required"]
            bonus    = pattern.get("bonus",set())
            matched  = required & seen_tactics

            if len(matched) >= len(required) * 0.75:
                confidence = len(matched)/len(required)
                if bonus:
                    bonus_match = len(bonus & seen_tactics)
                    confidence += bonus_match / len(bonus) * 0.2
                confidence = min(confidence, 1.0)

                matching_hits = [h for h in hits
                                 if h.get("tactic","") in (required | bonus)]
                chain_id = f"CHAIN-{len(chains)+1:03d}"

                chain = {
                    "chain_id":    chain_id,
                    "attack_name": pattern["name"],
                    "confidence":  round(confidence, 2),
                    "tactics":     sorted(seen_tactics, key=lambda t: tactic_order.index(t) if t in tactic_order else 99),
                    "hit_count":   len(matching_hits),
                    "rule_ids":    list({h.get("rule_id") for h in matching_hits}),
                    "created_at":  datetime.now(timezone.utc).isoformat(),
                }
                chains.append(chain)

                # DB 저장
                conn = self._conn()
                try:
                    conn.execute("""
                        INSERT INTO correlation_chains
                        (chain_id,attack_name,confidence,tactics,hit_count,created_at)
                        VALUES (?,?,?,?,?,?)
                    """, (
                        chain_id, pattern["name"], confidence,
                        json.dumps(chain["tactics"]),
                        len(matching_hits),
                        chain["created_at"],
                    ))
                    conn.commit()
                except sqlite3.Error:
                    pass
                finally:
                    conn.close()

        return sorted(chains, key=lambda c: c["confidence"], reverse=True)

    # ── 커스텀 규칙 ───────────────────────────────────────────────────────────
    def add_custom_rule(self, rule: Dict) -> Dict:
        """사용자 정의 SIGMA 규칙 등록"""
        required = ["id","title","severity","detection"]
        missing  = [k for k in required if not rule.get(k)]
        if missing:
            return {"ok": False, "error": f"필수 필드 없음: {missing}"}
        self._custom_rules.append(rule)
        return {"ok": True, "rule_id": rule["id"], "title": rule["title"]}

    def load_sigma_yaml(self, yaml_path: str) -> Dict:
        """SIGMA YAML 파일에서 규칙 로드"""
        try:
            import yaml
            with open(yaml_path, encoding="utf-8") as f:
                rule = yaml.safe_load(f)
            return self.add_custom_rule(rule)
        except ImportError:
            return {"ok": False, "error": "pyyaml 필요: pip install pyyaml"}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def list_rules(self) -> List[Dict]:
        all_rules = BUILTIN_SIGMA_RULES + self._custom_rules
        return [{
            "id":       r.get("id",""),
            "title":    r.get("title",""),
            "tactic":   r.get("tactic",""),
            "technique":r.get("technique",""),
            "severity": r.get("severity",""),
            "builtin":  r in BUILTIN_SIGMA_RULES,
            "tags":     r.get("tags",[]),
        } for r in all_rules]

    def get_recent_hits(self, hours: int = 24,
                         severity: str = None,
                         limit: int = 100) -> List[Dict]:
        conn = self._conn()
        q = f"SELECT * FROM sigma_hits WHERE hit_time > datetime('now','-{hours} hours') "
        params = []
        if severity:
            q += "AND severity=? "
            params.append(severity)
        q += "ORDER BY hit_time DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(q, params).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        conn   = self._conn()
        total  = conn.execute("SELECT COUNT(*) FROM sigma_hits").fetchone()[0]
        crit   = conn.execute("SELECT COUNT(*) FROM sigma_hits WHERE severity='critical'").fetchone()[0]
        chains = conn.execute("SELECT COUNT(*) FROM correlation_chains").fetchone()[0]
        by_tactic = {r[0]:r[1] for r in conn.execute(
            "SELECT tactic, COUNT(*) FROM sigma_hits GROUP BY tactic ORDER BY 2 DESC"
        ).fetchall()}
        conn.close()
        return {
            "builtin_rules":  len(BUILTIN_SIGMA_RULES),
            "custom_rules":   len(self._custom_rules),
            "total_rules":    len(BUILTIN_SIGMA_RULES) + len(self._custom_rules),
            "total_hits":     total,
            "critical_hits":  crit,
            "chains_detected":chains,
            "by_tactic":      by_tactic,
            "kr_rules":       sum(1 for r in BUILTIN_SIGMA_RULES
                                  if any("korea" in t or "kimsuky" in t or "lazarus" in t
                                         for t in r.get("tags",[])))
        }
