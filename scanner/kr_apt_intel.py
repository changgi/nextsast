"""
scanner/kr_apt_intel.py
NextSAST v7.1 — 한국 APT 위협 인텔리전스

주요 한국 관련 APT 그룹 및 최신 IoC(침해지표) 데이터베이스.

데이터 출처:
  - KISA 보호나라
  - 국가정보원 사이버안보센터
  - US-CERT / CISA 공동 경보 (KR 관련)
  - MITRE ATT&CK Groups
  - Unit42, Mandiant, CrowdStrike 공개 보고서
"""
from __future__ import annotations
import re, sqlite3, json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# ── APT 그룹 프로파일 ─────────────────────────────────────────────────────────
APT_PROFILES: Dict[str, Dict] = {
    "Kimsuky": {
        "aliases":    ["APT43","Thallium","Velvet Chollima","Black Banshee"],
        "nation":     "North Korea (DPRK)",
        "mitre_id":   "G0094",
        "target":     ["한국 정부","방위산업","싱크탱크","언론","암호화폐"],
        "since":      "2012",
        "techniques": ["T1566.001","T1059.001","T1547.001","T1053.005"],
        "tools":      ["BabyShark","AppleSeed","PebbleDash","RandomQuery"],
        "description":"주로 스피어피싱으로 한국 정부·방위·외교 대상 정보 수집",
    },
    "Lazarus": {
        "aliases":    ["APT38","Hidden Cobra","ZINC","Labyrinth Chollima"],
        "nation":     "North Korea (DPRK)",
        "mitre_id":   "G0032",
        "target":     ["금융기관","암호화폐","방산","글로벌 은행"],
        "since":      "2007",
        "techniques": ["T1059.003","T1071.001","T1027","T1486"],
        "tools":      ["BLINDINGCAN","FALLCHILL","HOPLIGHT","3CX Supply Chain"],
        "description":"국제 금융 사이버 절도 및 랜섬웨어 (WannaCry, 소니픽처스)",
    },
    "Andariel": {
        "aliases":    ["Silent Chollima","Stonefly","DarkSeoul"],
        "nation":     "North Korea (DPRK)",
        "mitre_id":   "G0138",
        "target":     ["한국 방산","국방부","IT기업","의료기관"],
        "since":      "2015",
        "techniques": ["T1190","T1059","T1003","T1486"],
        "tools":      ["Maui Ransomware","Dtrack","Preft"],
        "description":"방산 정보 탈취 및 랜섬웨어 공격",
    },
    "APT37": {
        "aliases":    ["Reaper","ScarCruft","Group123","InkySquid"],
        "nation":     "North Korea (DPRK)",
        "mitre_id":   "G0067",
        "target":     ["탈북자","언론인","활동가","한국 기업"],
        "since":      "2012",
        "techniques": ["T1566.001","T1203","T1055","T1083"],
        "tools":      ["DOGCALL","ROKRAT","CloudDragon","POORWEB"],
        "description":"Internet Explorer·HWP 취약점 악용, 모바일 감시",
    },
    "APT10": {
        "aliases":    ["Stone Panda","MenuPass","Red Apollo","POTASSIUM"],
        "nation":     "China (PRC)",
        "mitre_id":   "G0045",
        "target":     ["한국 반도체","제조업","MSP(관리형 서비스)"],
        "since":      "2009",
        "techniques": ["T1078","T1021.002","T1560","T1074"],
        "tools":      ["PlugX","QuasarRAT","RedLeaves","UPPERCUT"],
        "description":"Operation Cloud Hopper — MSP 통해 공급망 공격",
    },
}

# ── 최신 IoC 패턴 ────────────────────────────────────────────────────────────
IOC_PATTERNS = {
    "Kimsuky": {
        "domains": [
            r"\.blogspot\.kr",
            r"naver[-_\.]account",
            r"korea[-_\.]go[-_\.]kr\.",
            r"\.cf$|\.ml$|\.tk$",
        ],
        "file_names": [
            r"hwp_.*\.exe$", r".*_보안업데이트.*\.exe$",
            r".*확인요청.*\.doc$", r"북한.*관련.*\.hwp$",
        ],
        "registry": [
            r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run.*RandomQuery",
            r"\\Temp\\.*BabyShark",
        ],
        "user_agents": [
            r"Mozilla.*MSIE.*Trident",  # IE 위장
        ],
        "c2_patterns": [
            r"POST.*\/[a-z]{8}\.php HTTP",
            r"ngrok\.io",
        ],
    },
    "Lazarus": {
        "domains": [
            r"3cx\.",
            r"\.onion$",
        ],
        "file_names": [
            r"BLINDINGCAN.*\.exe$",
            r".*update.*\.dll$",
            r".*setup.*signed.*\.msi$",
        ],
        "network": [
            r":\s*443\s+ESTABLISHED.*lsass",
        ],
        "hashes": {
            "FALLCHILL": "a4f3c3f5a2a6a9e5b8e1a7f9c4d2e1b0",
        },
    },
    "APT37": {
        "file_names": [
            r".*ROKRAT.*", r".*dogcall.*",
            r".*북한.*\.scr$", r".*한미.*\.doc$",
        ],
        "c2_patterns": [
            r"pcloud\.com.*upload",
            r"yandex\.disk.*",
            r"dropbox.*api",
        ],
    },
}

# ── MITRE ATT&CK 전술/기법 매핑 ──────────────────────────────────────────────
KR_APT_TECHNIQUES = {
    "T1566.001": {"tactic":"Initial Access",  "name":"Spearphishing Attachment",
                  "groups":["Kimsuky","APT37","Andariel"]},
    "T1203":     {"tactic":"Execution",        "name":"Exploit Public App (HWP/IE)",
                  "groups":["APT37","Kimsuky"]},
    "T1059.001": {"tactic":"Execution",        "name":"PowerShell",
                  "groups":["Kimsuky","Lazarus"]},
    "T1547.001": {"tactic":"Persistence",      "name":"Registry Run Keys",
                  "groups":["Kimsuky","APT37"]},
    "T1003.001": {"tactic":"Credential Access","name":"LSASS Memory",
                  "groups":["Lazarus","Andariel"]},
    "T1486":     {"tactic":"Impact",           "name":"Data Encrypted for Impact",
                  "groups":["Lazarus","Andariel"]},
    "T1190":     {"tactic":"Initial Access",   "name":"Exploit Public-Facing App",
                  "groups":["Andariel"]},
    "T1071.001": {"tactic":"C2",               "name":"Web Protocols",
                  "groups":["Lazarus","Kimsuky"]},
}


class KRAPTIntelligence:
    """한국 APT 위협 인텔리전스 엔진"""

    def __init__(self, db_path: str = "./forensic_data/kr_apt.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS apt_hits (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                apt_group  TEXT,
                ioc_type   TEXT,
                matched    TEXT,
                source     TEXT,
                severity   TEXT DEFAULT 'CRITICAL',
                hit_time   TEXT
            );
        """)
        conn.commit()
        conn.close()

    def scan_for_iocs(self, text_data: str,
                       source: str = "unknown") -> List[Dict]:
        """텍스트에서 KR APT IoC 탐지"""
        hits     = []
        now      = datetime.now(timezone.utc).isoformat()

        for group, iocs in IOC_PATTERNS.items():
            for ioc_type, patterns in iocs.items():
                if not isinstance(patterns, list):
                    continue
                for pat in patterns:
                    try:
                        if re.search(pat, text_data, re.I):
                            hit = {
                                "apt_group": group,
                                "ioc_type":  ioc_type,
                                "matched":   pat,
                                "source":    source,
                                "severity":  "CRITICAL",
                                "hit_time":  now,
                                "profile":   APT_PROFILES.get(group,{}),
                            }
                            hits.append(hit)
                            self._save_hit(hit)
                    except re.error:
                        pass

        return hits

    def get_apt_profile(self, group_name: str) -> Optional[Dict]:
        """APT 그룹 프로파일 조회"""
        return APT_PROFILES.get(group_name)

    def get_all_profiles(self) -> Dict:
        return APT_PROFILES

    def get_techniques_for_group(self, group: str) -> List[Dict]:
        """특정 그룹의 ATT&CK 기법"""
        return [
            {"technique_id": tid, **info}
            for tid, info in KR_APT_TECHNIQUES.items()
            if group in info.get("groups",[])
        ]

    def get_recent_hits(self, limit: int = 50) -> List[Dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM apt_hits ORDER BY hit_time DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def _save_hit(self, hit: Dict) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO apt_hits (apt_group,ioc_type,matched,source,severity,hit_time) "
            "VALUES (?,?,?,?,?,?)",
            (hit["apt_group"],hit["ioc_type"],hit["matched"][:200],
             hit["source"][:100],hit["severity"],hit["hit_time"])
        )
        conn.commit()
        conn.close()

    def stats(self) -> Dict:
        conn = sqlite3.connect(self.db_path)
        total = conn.execute("SELECT COUNT(*) FROM apt_hits").fetchone()[0]
        conn.close()
        return {
            "total_hits":   total,
            "apt_groups":   len(APT_PROFILES),
            "ioc_patterns": sum(
                sum(len(v) for v in iocs.values() if isinstance(v,list))
                for iocs in IOC_PATTERNS.values()
            ),
            "techniques":   len(KR_APT_TECHNIQUES),
        }
