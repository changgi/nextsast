"""
scanner/threat_hunt_library.py
NextSAST v7.1 — 위협 헌팅 쿼리 라이브러리

수집된 포렌식 데이터에서 APT·랜섬웨어·내부자위협 등
알려진 공격 패턴을 선제적으로 탐색합니다.

기능:
  - 30개+ 사전 정의 위협 헌팅 쿼리
  - MITRE ATT&CK 전술별 쿼리 분류
  - 사용자 정의 쿼리 등록
  - 실행 결과 저장 및 리포트
  - 한국 APT 그룹 TTP 기반 쿼리 포함
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# ── 사전 정의 위협 헌팅 쿼리 ──────────────────────────────────────────────────
BUILTIN_HUNT_QUERIES: List[Dict] = [

    # VirusTotal 탐지 결과 헌팅
    {
        "id":      "HUNT-VT-001",
        "name":    "VT 다중 엔진 악성 탐지 프로세스",
        "tactic":  "Execution",
        "technique": "T1204",
        "severity": "CRITICAL",
        "description": "5개 이상 VT 엔진이 악성으로 판정한 실행 중 프로세스",
        "targets":  ["vt_db"],
        "patterns": [r"CRITICAL", r"HIGH"],
        "fields":   ["severity","process_name"],
    },
    {
        "id":      "HUNT-VT-002",
        "name":    "VT 한국 AV 엔진(AhnLab·ALYac) 탐지",
        "tactic":  "Initial Access",
        "technique": "T1566",
        "severity": "HIGH",
        "description": "AhnLab V3 또는 ALYac이 탐지한 악성 파일",
        "targets":  ["vt_db"],
        "patterns": [r"AhnLab-V3", r"ALYac"],
        "fields":   ["trusted_engines"],
        "law_refs": ["정보통신기반보호법 제12조"],
    },
    {
        "id":      "HUNT-VT-003",
        "name":    "VT 랜섬웨어·백도어 패턴 탐지",
        "tactic":  "Impact",
        "technique": "T1486",
        "severity": "CRITICAL",
        "description": "VT 결과에서 랜섬웨어·백도어·트로이목마 탐지",
        "targets":  ["vt_db"],
        "patterns": [r"[Rr]ansomware", r"[Bb]ackdoor", r"[Tt]rojan"],
        "fields":   ["malware_names"],
    },

    # VirusTotal 탐지 결과 헌팅
    # Initial Access
    {
        "id":      "HUNT-IA-001",
        "name":    "Log4Shell 공격 시도",
        "tactic":  "Initial Access",
        "technique": "T1190",
        "severity": "CRITICAL",
        "description": "jndi:ldap/rmi/dns 패턴으로 Log4Shell 공격 시도 탐지",
        "targets":  ["solution_db"],
        "patterns": [r"\$\{jndi:(ldap|rmi|dns)://", r"jndi:ldap://", r"jndi:rmi://"],
        "fields":   ["context", "matched"],
        "law_refs": ["정보통신기반보호법 제12조"],
    },
    {
        "id":      "HUNT-IA-002",
        "name":    "Spring4Shell 공격 시도",
        "tactic":  "Initial Access",
        "technique": "T1190",
        "severity": "CRITICAL",
        "description": "Spring Framework RCE (CVE-2022-22965) 공격 패턴",
        "targets":  ["solution_db"],
        "patterns": [r"class\.module\.classLoader", r"spring.*classLoader",
                     r"CVE-2022-22965"],
        "fields":   ["context", "matched"],
    },
    {
        "id":      "HUNT-IA-003",
        "name":    "PHP 웹셸 업로드",
        "tactic":  "Initial Access",
        "technique": "T1505.003",
        "severity": "CRITICAL",
        "description": "PHP 웹셸 파일 업로드 또는 실행 탐지",
        "targets":  ["solution_db"],
        "patterns": [r"eval\s*\(\s*base64_decode\s*\(",
                     r"system\s*\(\s*\$_",
                     r"passthru\s*\(\s*\$_",
                     r"shell_exec\s*\(\s*\$_",
                     r"<?php.*eval.*$_(?:GET|POST|REQUEST)"],
        "fields":   ["context"],
    },

    # Execution
    {
        "id":      "HUNT-EX-001",
        "name":    "PowerShell 인코딩 명령 실행",
        "tactic":  "Execution",
        "technique": "T1059.001",
        "severity": "CRITICAL",
        "description": "PowerShell -EncodedCommand/-enc 를 통한 악성 명령 실행",
        "targets":  ["os_db"],
        "patterns": [r"powershell.*-[eE]nc\b", r"powershell.*-EncodedCommand",
                     r"FromBase64String.*Invoke"],
        "fields":   ["content_brief", "findings"],
    },
    {
        "id":      "HUNT-EX-002",
        "name":    "Reverse Shell 실행",
        "tactic":  "Execution",
        "technique": "T1059.004",
        "severity": "CRITICAL",
        "description": "bash/python/perl reverse shell 실행 패턴",
        "targets":  ["os_db","solution_db"],
        "patterns": [r"bash\s+-i\s+>&\s+/dev/tcp/",
                     r"nc\s+.*-e\s+/bin/",
                     r"python.*socket.*connect.*os\.dup2",
                     r"perl\s+-e.*socket.*exec"],
        "fields":   ["content_brief","context"],
    },

    # Persistence
    {
        "id":      "HUNT-PER-001",
        "name":    "crontab 백도어 설치",
        "tactic":  "Persistence",
        "technique": "T1053.003",
        "severity": "HIGH",
        "description": "root 권한 crontab에 악성 명령 추가",
        "targets":  ["os_db"],
        "patterns": [r"root.*crontab.*-e", r"/etc/cron\.(d|daily|weekly)/",
                     r"crontab.*curl.*bash", r"crontab.*wget.*sh"],
        "fields":   ["content_brief"],
    },
    {
        "id":      "HUNT-PER-002",
        "name":    "SSH authorized_keys 수정",
        "tactic":  "Persistence",
        "technique": "T1098.004",
        "severity": "CRITICAL",
        "description": "authorized_keys에 공격자 키 추가",
        "targets":  ["os_db","solution_db"],
        "patterns": [r"authorized_keys.*echo.*ssh-",
                     r"\.ssh/authorized_keys.*modified",
                     r"cat.*>>.*/authorized_keys"],
        "fields":   ["content_brief","context"],
    },
    {
        "id":      "HUNT-PER-003",
        "name":    "자동 실행 레지스트리 수정 (Windows)",
        "tactic":  "Persistence",
        "technique": "T1547.001",
        "severity": "HIGH",
        "description": "Run/RunOnce 레지스트리에 악성 프로그램 등록",
        "targets":  ["os_db"],
        "patterns": [r"HKLM.*CurrentVersion.*Run",
                     r"HKCU.*CurrentVersion.*Run",
                     r"reg.*add.*Run"],
        "fields":   ["content_brief"],
    },

    # Privilege Escalation
    {
        "id":      "HUNT-PE-001",
        "name":    "SUID/GUID 비트 남용",
        "tactic":  "Privilege Escalation",
        "technique": "T1548.001",
        "severity": "CRITICAL",
        "description": "setuid 비트가 설정된 실행 파일로 권한 상승",
        "targets":  ["os_db"],
        "patterns": [r"chmod\s+[u+]s", r"chmod\s+4[0-9]{3}",
                     r"find.*-perm.*-4000", r"-rwsr-xr-x"],
        "fields":   ["content_brief"],
    },
    {
        "id":      "HUNT-PE-002",
        "name":    "sudo 권한 남용",
        "tactic":  "Privilege Escalation",
        "technique": "T1548.003",
        "severity": "CRITICAL",
        "description": "NOPASSWD sudo로 root 명령 실행",
        "targets":  ["os_db","solution_db"],
        "patterns": [r"NOPASSWD.*ALL", r"sudo.*COMMAND.*=/bin/bash",
                     r"sudo.*su.*root", r"visudo.*NOPASSWD"],
        "fields":   ["content_brief","context"],
    },

    # Credential Access
    {
        "id":      "HUNT-CA-001",
        "name":    "브루트포스 공격 IP 클러스터",
        "tactic":  "Credential Access",
        "technique": "T1110",
        "severity": "HIGH",
        "description": "동일 IP에서 10회 이상 인증 실패",
        "targets":  ["solution_db"],
        "patterns": [r"Failed password.*for.*from",
                     r"authentication failure.*rhost=",
                     r"Invalid user.*from.*port"],
        "fields":   ["context"],
        "aggregate": True,  # IP별 집계 필요
    },
    {
        "id":      "HUNT-CA-002",
        "name":    "Mimikatz / 자격증명 덤프",
        "tactic":  "Credential Access",
        "technique": "T1003",
        "severity": "CRITICAL",
        "description": "Mimikatz 또는 유사 도구로 자격증명 덤프 시도",
        "targets":  ["os_db","solution_db"],
        "patterns": [r"mimikatz", r"sekurlsa::logonpasswords",
                     r"lsadump::sam", r"procdump.*lsass",
                     r"comsvcs\.dll.*MiniDump"],
        "fields":   ["content_brief","context"],
    },
    {
        "id":      "HUNT-CA-003",
        "name":    "브라우저 저장 자격증명 접근",
        "tactic":  "Credential Access",
        "technique": "T1555.003",
        "severity": "HIGH",
        "description": "브라우저 Login Data DB에서 저장된 비밀번호 추출",
        "targets":  ["browser_db"],
        "patterns": [r"Login Data.*SELECT", r"logins\.json.*read",
                     r"signons\.sqlite"],
        "fields":   ["url","context"],
    },

    # Defense Evasion
    {
        "id":      "HUNT-DE-001",
        "name":    "감사 로그 삭제",
        "tactic":  "Defense Evasion",
        "technique": "T1070.001",
        "severity": "CRITICAL",
        "description": "보안 감사 로그 파일 삭제 또는 초기화",
        "targets":  ["os_db","solution_db"],
        "patterns": [r"rm\s+-rf\s+/var/log",
                     r"echo\s+>\s+/var/log",
                     r": > /var/log",
                     r"wevtutil.*cl\s+Security",
                     r"Clear-EventLog.*Security"],
        "fields":   ["content_brief","context"],
    },
    {
        "id":      "HUNT-DE-002",
        "name":    "Redis 데이터 전체 삭제",
        "tactic":  "Defense Evasion",
        "technique": "T1485",
        "severity": "CRITICAL",
        "description": "Redis FLUSHALL/FLUSHDB로 데이터 삭제",
        "targets":  ["solution_db"],
        "patterns": [r"FLUSHALL", r"FLUSHDB"],
        "fields":   ["context"],
    },

    # Discovery
    {
        "id":      "HUNT-DIS-001",
        "name":    "내부 네트워크 스캔",
        "tactic":  "Discovery",
        "technique": "T1046",
        "severity": "HIGH",
        "description": "Nmap/Masscan으로 내부 네트워크 탐색",
        "targets":  ["solution_db"],
        "patterns": [r"nmap.*192\.168\.", r"masscan.*10\.",
                     r"ET SCAN.*Nmap", r"PORT SCAN.*detected"],
        "fields":   ["context"],
    },

    # Lateral Movement
    {
        "id":      "HUNT-LM-001",
        "name":    "내부 SSH 횡이동",
        "tactic":  "Lateral Movement",
        "technique": "T1021.004",
        "severity": "HIGH",
        "description": "내부 사설 IP에서 SSH publickey 인증 성공",
        "targets":  ["solution_db"],
        "patterns": [r"Accepted publickey.*10\.\d+\.\d+",
                     r"Accepted publickey.*192\.168\.",
                     r"Accepted publickey.*172\.(1[6-9]|2\d|3[01])\."],
        "fields":   ["context"],
    },

    # Exfiltration
    {
        "id":      "HUNT-EX-001",
        "name":    "ngrok 외부 터널 사용",
        "tactic":  "Exfiltration",
        "technique": "T1041",
        "severity": "CRITICAL",
        "description": "ngrok 터널을 통한 내부 데이터 외부 전송",
        "targets":  ["browser_db","solution_db"],
        "patterns": [r"ngrok\.io", r"ngrok\.app",
                     r"tcp\.ngrok\.io", r"\d+\.tcp\.ngrok\.io"],
        "fields":   ["url","context"],
    },
    {
        "id":      "HUNT-EX-002",
        "name":    "Discord Webhook 데이터 유출",
        "tactic":  "Exfiltration",
        "technique": "T1567",
        "severity": "HIGH",
        "description": "Discord Webhook을 통한 데이터 유출 시도",
        "targets":  ["browser_db","solution_db"],
        "patterns": [r"discord\.com/api/webhooks/\d{17,19}",
                     r"discordapp\.com/api/webhooks"],
        "fields":   ["url","context"],
    },

    # Impact
    {
        "id":      "HUNT-IMP-001",
        "name":    "랜섬웨어 파일 암호화 패턴",
        "tactic":  "Impact",
        "technique": "T1486",
        "severity": "CRITICAL",
        "description": "대량 파일 확장자 변경 또는 암호화 도구 실행",
        "targets":  ["os_db"],
        "patterns": [r"ransom", r"\.encrypted$", r"YOUR.*FILES.*ENCRYPTED",
                     r"openssl.*enc.*-e.*-aes", r"gpg.*encrypt.*-r"],
        "fields":   ["content_brief"],
    },

    # 사용자 데이터 민감 정보
    {
        "id":      "HUNT-UD-001",
        "name":    "사용자 계정 자격증명 파일 노출",
        "tactic":  "Credential Access",
        "technique": "T1552.001",
        "severity": "CRITICAL",
        "description": "AWS 자격증명·kubeconfig·Docker 인증·SSH 개인키 파일에서 민감 정보 탐지",
        "targets":  ["userdata_db"],
        "patterns": [r"AWS 키", r"SSH 개인키", r"API 토큰", r"비밀번호"],
        "fields":   ["pattern_name","matched_sample"],
    },
    {
        "id":      "HUNT-UD-002",
        "name":    "사용자 히스토리 파일 위험 명령",
        "tactic":  "Execution",
        "technique": "T1059",
        "severity": "HIGH",
        "description": "bash/zsh 히스토리에서 위험 명령(curl|wget|nc|python -c) 탐지",
        "targets":  ["userdata_db"],
        "patterns": [r"curl.*bash", r"wget.*sh", r"python.*-c", r"nc.*-e"],
        "fields":   ["matched_sample","file_path"],
    },
    {
        "id":      "HUNT-UD-003",
        "name":    "개인정보(주민번호·카드번호) 파일 노출",
        "tactic":  "Collection",
        "technique": "T1005",
        "severity": "CRITICAL",
        "description": "사용자 데이터 파일에서 주민등록번호·신용카드 번호 탐지",
        "targets":  ["userdata_db"],
        "patterns": [r"주민등록번호", r"신용카드"],
        "fields":   ["pattern_name","matched_sample"],
        "law_refs": ["개인정보보호법 제29조"],
    },

    # 한국 APT 특화

    {
        "id":      "HUNT-KR-001",
        "name":    "한국 APT 그룹 TTP — Kimsuky",
        "tactic":  "Initial Access",
        "technique": "T1566",
        "severity": "CRITICAL",
        "description": "Kimsuky APT 그룹의 알려진 스피어피싱 패턴",
        "targets":  ["browser_db","solution_db"],
        "patterns": [r"account.*verify.*naver", r"login.*daum.*confirm",
                     r"korea.*gov.*email.*attachment",
                     r"\.hta$.*attachment", r"\.lnk.*powershell"],
        "fields":   ["url","context"],
    },
    {
        "id":      "HUNT-KR-002",
        "name":    "공공기관 특화 — 전자정부 프레임워크 공격",
        "tactic":  "Initial Access",
        "technique": "T1190",
        "severity": "CRITICAL",
        "description": "전자정부 표준프레임워크 취약점 악용",
        "targets":  ["solution_db"],
        "patterns": [r"egovframe.*sql.*injection",
                     r"/uss/umt/.*\.\./",
                     r"requestMappingHandlerMapping.*exec"],
        "fields":   ["context"],
    },
    {
        "id":      "HUNT-KR-003",
        "name":    "개인정보 대량 조회 (내부자 위협)",
        "tactic":  "Collection",
        "technique": "T1005",
        "severity": "HIGH",
        "description": "단시간 내 대량 개인정보 조회 — 내부자 위협 징후",
        "targets":  ["solution_db"],
        "patterns": [r"SELECT.*주민.{0,20}WHERE",
                     r"SELECT.*resident.{0,20}LIMIT.*\d{4,}",
                     r"개인정보.*대량.*조회",
                     r"mysql.*dump.*personal"],
        "fields":   ["context"],
    },



    # ── KR APT 위협 헌팅 쿼리 (한국 특화) ──────────────────────────────────
    {
        "id":       "KR-APT-001",
        "name":     "Kimsuky 피싱 첨부파일 탐지",
        "group":    "kr_apt",
        "severity": "CRITICAL",
        "query":    "SELECT * FROM file_events WHERE file_name LIKE '%북한%' OR file_name LIKE '%보안업데이트%' OR (file_name LIKE '%.exe' AND file_name LIKE '%hwp%')",
        "description": "Kimsuky 그룹이 사용하는 HWP 위장 실행 파일 탐지",
        "tags": ["kimsuky","apt","phishing","hwp"],
    },
    {
        "id":       "KR-APT-002",
        "name":     "Lazarus C2 통신 탐지",
        "group":    "kr_apt",
        "severity": "CRITICAL",
        "query":    "SELECT * FROM network_connections WHERE dest_port IN (443,80) AND process_name NOT IN ('chrome','firefox','edge','safari') AND connection_count > 50",
        "description": "Lazarus BLINDINGCAN C2 비정상 HTTP/S 통신 탐지",
        "tags": ["lazarus","c2","network","dprk"],
    },
    {
        "id":       "KR-APT-003",
        "name":     "APT37 ROKRAT 클라우드 C2",
        "group":    "kr_apt",
        "severity": "CRITICAL",
        "query":    "SELECT * FROM network_dns WHERE query LIKE '%.pcloud.com' OR query LIKE '%.yandex.%' OR query LIKE '%dropbox.com/api%'",
        "description": "APT37 ROKRAT이 사용하는 클라우드 서비스 C2 탐지",
        "tags": ["apt37","rokrat","cloud_c2","korea"],
    },
    {
        "id":       "KR-APT-004",
        "name":     "Andariel 랜섬웨어 암호화",
        "group":    "kr_apt",
        "severity": "CRITICAL",
        "query":    "SELECT * FROM file_events WHERE (file_name LIKE '%.encrypted' OR file_name LIKE '%.locked' OR content LIKE '%DECRYPT_INSTRUCTION%') AND event_type='created'",
        "description": "Andariel Maui Ransomware 파일 암호화 탐지",
        "tags": ["andariel","ransomware","maui","korea"],
    },
    {
        "id":       "KR-APT-005",
        "name":     "전자정부 프레임워크 취약점 악용",
        "group":    "kr_apt",
        "severity": "CRITICAL",
        "query":    "SELECT * FROM webserver_logs WHERE request LIKE '%egovframe%' AND (request LIKE '%UNION%' OR request LIKE '%../..%' OR request LIKE '%<script%')",
        "description": "전자정부 프레임워크 SQL Injection·Path Traversal·XSS 탐지",
        "tags": ["egov","korea","sqli","public-sector"],
    },
]


class ThreatHuntLibrary:
    """위협 헌팅 쿼리 라이브러리 실행기"""

    def __init__(self, base_dir: str = "./forensic_data",
                 library_db: str = "./scanner/hunt_results.db"):
        self.base_dir   = Path(base_dir)
        self.os_db      = str(self.base_dir / "forensic_os.db")
        self.browser_db = str(self.base_dir / "forensic_browser.db")
        self.sol_db     = str(self.base_dir / "forensic_solution.db")
        self.userdata_db = str(self.base_dir / "forensic_userdata.db")
        self.vt_db       = str(self.base_dir / "vt_cache.db")
        self.lib_db     = library_db
        Path(library_db).parent.mkdir(parents=True, exist_ok=True)
        self._init_lib_db()
        self._custom_queries: List[Dict] = []

    def _init_lib_db(self) -> None:
        conn = sqlite3.connect(self.lib_db)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS hunt_runs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                query_id    TEXT,
                query_name  TEXT,
                tactic      TEXT,
                severity    TEXT,
                hits        INTEGER DEFAULT 0,
                run_at      TEXT,
                results_json TEXT
            );
            CREATE TABLE IF NOT EXISTS custom_queries (
                query_id    TEXT PRIMARY KEY,
                name        TEXT,
                tactic      TEXT,
                technique   TEXT,
                severity    TEXT DEFAULT 'HIGH',
                patterns    TEXT,
                targets     TEXT,
                fields      TEXT,
                description TEXT,
                created_at  TEXT
            );
        """)
        conn.commit()
        conn.close()

    # ── 쿼리 실행 ─────────────────────────────────────────────────────────────
    def run_all(self, tactics: List[str] = None,
                min_severity: str = "MEDIUM") -> Dict:
        """전체 위협 헌팅 쿼리 실행"""
        queries = BUILTIN_HUNT_QUERIES + self._custom_queries
        if tactics:
            queries = [q for q in queries if q.get("tactic","") in tactics]

        sev_rank = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
        min_rank  = sev_rank.get(min_severity, 2)
        queries   = [q for q in queries
                     if sev_rank.get(q.get("severity",""),4) <= min_rank]

        all_results = []
        total_hits  = 0

        for query in queries:
            r = self._run_query(query)
            if r["hits"] > 0:
                all_results.append(r)
                total_hits += r["hits"]
                logger.warning("[Hunt] %s: %d건 탐지", query["id"], r["hits"])

        return {
            "total_queries":  len(queries),
            "triggered":      len(all_results),
            "total_hits":     total_hits,
            "run_at":         datetime.now(timezone.utc).isoformat(),
            "results":        sorted(all_results,
                                     key=lambda r: (sev_rank.get(r["severity"],4),
                                                    -r["hits"])),
        }

    def run_by_tactic(self, tactic: str) -> Dict:
        """특정 ATT&CK 전술 쿼리만 실행"""
        return self.run_all(tactics=[tactic])

    def run_query_by_id(self, query_id: str) -> Optional[Dict]:
        """특정 쿼리 ID 실행"""
        all_q = BUILTIN_HUNT_QUERIES + self._custom_queries
        q = next((x for x in all_q if x["id"] == query_id), None)
        if not q:
            return None
        return self._run_query(q)

    def _run_query(self, query: Dict) -> Dict:
        """단일 쿼리 실행"""
        patterns = query.get("patterns",[])
        targets  = query.get("targets",["solution_db"])
        fields   = query.get("fields",["context"])
        hits     = []

        for target in targets:
            db_path = {
                "solution_db": self.sol_db,
                "os_db":       self.os_db,
                "browser_db":  self.browser_db,
                "userdata_db": self.userdata_db,
                "vt_db":       self.vt_db,
            }.get(target,"")
            if not db_path or not os.path.exists(db_path):
                continue

            table, cols = self._get_table_info(target)
            available_fields = [f for f in fields if f in cols]
            if not available_fields:
                continue

            try:
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    f"SELECT * FROM {table} LIMIT 10000"
                ).fetchall()
                conn.close()

                for row in rows:
                    row_dict = dict(row)
                    combined = " ".join(
                        str(row_dict.get(f,"")) for f in available_fields
                    )
                    for pat in patterns:
                        try:
                            m = re.search(pat, combined, re.IGNORECASE)
                            if m:
                                hits.append({
                                    "target":  target,
                                    "matched": m.group()[:100],
                                    "pattern": pat[:60],
                                    "context": combined[:200],
                                    "ts":      row_dict.get("collected_at",""),
                                })
                                break  # 해당 행에서 1개 패턴만 매칭
                        except re.error:
                            pass
            except (sqlite3.Error, Exception):
                pass

        # DB 저장
        conn = sqlite3.connect(self.lib_db)
        conn.execute("""
            INSERT INTO hunt_runs
            (query_id, query_name, tactic, severity, hits, run_at, results_json)
            VALUES (?,?,?,?,?,?,?)
        """, (
            query["id"],
            query.get("name",""),
            query.get("tactic",""),
            query.get("severity","HIGH"),
            len(hits),
            datetime.now(timezone.utc).isoformat(),
            json.dumps(hits[:20], ensure_ascii=False),
        ))
        conn.commit()
        conn.close()

        return {
            "query_id":    query["id"],
            "query_name":  query["name"],
            "tactic":      query.get("tactic",""),
            "technique":   query.get("technique",""),
            "severity":    query.get("severity","HIGH"),
            "description": query.get("description",""),
            "law_refs":    query.get("law_refs",[]),
            "hits":        len(hits),
            "results":     hits[:10],
        }

    def _get_table_info(self, target: str):
        table_map = {
            "solution_db": ("solution_findings",
                            ["solution_id","solution_name","context","matched","pattern"]),
            "os_db":       ("os_log_items",
                            ["source_type","content_brief","findings"]),
            "browser_db":  ("browser_history",
                            ["browser","url","title","threat_desc"]),
            "userdata_db": ("userdata_sensitive",
                            ["file_path","pattern_name","matched_sample"]),
        }
        return table_map.get(target, ("", []))

    # ── 커스텀 쿼리 ──────────────────────────────────────────────────────────
    def add_custom_query(self, query: Dict) -> Dict:
        """사용자 정의 위협 헌팅 쿼리 등록"""
        required = ["id","name","patterns"]
        missing  = [k for k in required if not query.get(k)]
        if missing:
            return {"ok": False, "error": f"필수 필드 없음: {missing}"}
        self._custom_queries.append(query)
        conn = sqlite3.connect(self.lib_db)
        conn.execute("""
            INSERT OR REPLACE INTO custom_queries
            (query_id,name,tactic,technique,severity,patterns,targets,fields,
             description,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (
            query["id"], query["name"],
            query.get("tactic",""), query.get("technique",""),
            query.get("severity","HIGH"),
            json.dumps(query.get("patterns",[])),
            json.dumps(query.get("targets",["solution_db"])),
            json.dumps(query.get("fields",["context"])),
            query.get("description",""),
            datetime.now(timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()
        return {"ok": True, "query_id": query["id"]}

    def list_queries(self) -> List[Dict]:
        """전체 쿼리 목록"""
        all_q = BUILTIN_HUNT_QUERIES + self._custom_queries
        return [{
            "id":        q["id"],
            "name":      q["name"],
            "tactic":    q.get("tactic",""),
            "technique": q.get("technique",""),
            "severity":  q.get("severity","HIGH"),
            "builtin":   q in BUILTIN_HUNT_QUERIES,
        } for q in all_q]

    def get_history(self, limit: int = 50) -> List[Dict]:
        """헌팅 실행 이력"""
        conn = sqlite3.connect(self.lib_db)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("""
            SELECT * FROM hunt_runs ORDER BY run_at DESC LIMIT ?
        """, (limit,)).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def stats(self) -> Dict:
        by_tactic = {}
        for q in BUILTIN_HUNT_QUERIES:
            t = q.get("tactic","")
            by_tactic[t] = by_tactic.get(t,0) + 1

        conn = sqlite3.connect(self.lib_db)
        total_runs = conn.execute(
            "SELECT COUNT(*) FROM hunt_runs"
        ).fetchone()[0]
        total_hits = conn.execute(
            "SELECT COALESCE(SUM(hits),0) FROM hunt_runs"
        ).fetchone()[0]
        conn.close()

        return {
            "builtin_queries": len(BUILTIN_HUNT_QUERIES),
            "custom_queries":  len(self._custom_queries),
            "total_queries":   len(BUILTIN_HUNT_QUERIES) + len(self._custom_queries),
            "by_tactic":       by_tactic,
            "total_runs":      total_runs,
            "total_hits":      total_hits,
            "kr_specific":     sum(1 for q in BUILTIN_HUNT_QUERIES
                                   if q["id"].startswith("HUNT-KR")),
        }
