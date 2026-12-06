"""
scanner/remediation_advisor.py
NextSAST v7.1 — 자동 패치 제안 엔진

발견된 취약점에 대한 구체적인 코드 수정 방법을 제안하고
GitHub Pull Request 초안을 자동 생성합니다.

기능:
  - 규칙 ID 기반 수정 방법 자동 매핑
  - 취약 코드 → 안전 코드 변환 예시
  - 언어별 패치 스니펫 제공
  - GitHub PR 초안 자동 생성 (dry-run 지원)
  - ISMS-P 통제 기준 조치 가이드
  - 우선순위별 조치 로드맵 생성
"""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.request
import urllib.error
import base64
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


# ── 취약점 → 패치 매핑 데이터베이스 ──────────────────────────────────────────

REMEDIATION_DB: Dict[str, Dict] = {

    # SQL Injection
    "ULTRA-SQLI": {
        "title":    "SQL Injection 취약점 수정",
        "isms":     "2.10.1",
        "priority": 1,
        "quick_fix": "PreparedStatement / Parameterized Query 사용",
        "description": "사용자 입력을 SQL 쿼리에 직접 삽입하지 말고 매개변수화된 쿼리를 사용하세요.",
        "patches": {
            "python": {
                "vuln": 'cursor.execute(f"SELECT * FROM users WHERE name=\'{name}\'")',
                "safe": 'cursor.execute("SELECT * FROM users WHERE name=%s", (name,))',
                "notes": "SQLAlchemy ORM 사용을 권장합니다.",
            },
            "java": {
                "vuln": 'stmt.execute("SELECT * FROM users WHERE name=\'" + name + "\'")',
                "safe": 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name=?"); ps.setString(1, name);',
                "notes": "Hibernate/JPA 사용을 권장합니다.",
            },
            "javascript": {
                "vuln": "db.query(`SELECT * FROM users WHERE name='${name}'`)",
                "safe": 'db.query("SELECT * FROM users WHERE name=?", [name])',
                "notes": "Knex.js 또는 Sequelize ORM 사용을 권장합니다.",
            },
            "php": {
                "vuln": 'mysql_query("SELECT * FROM users WHERE name=\'" . $name . "\'")',
                "safe": '$stmt = $pdo->prepare("SELECT * FROM users WHERE name=?"); $stmt->execute([$name]);',
                "notes": "PDO 또는 MySQLi Prepared Statements 사용",
            },
            "go": {
                "vuln": 'db.Exec("SELECT * FROM users WHERE name=\'" + name + "\'")',
                "safe": 'db.QueryRow("SELECT * FROM users WHERE name=?", name)',
                "notes": "GORM 사용을 권장합니다.",
            },
        },
        "references": ["OWASP SQL Injection Prevention Cheat Sheet",
                       "KISA SQL 인젝션 가이드"],
        "law_refs": ["개인정보보호법 제29조"],
    },

    # XSS
    "ULTRA-XSS": {
        "title":    "XSS (Cross-Site Scripting) 취약점 수정",
        "isms":     "2.10.1",
        "priority": 1,
        "quick_fix": "출력값 인코딩 및 CSP 헤더 적용",
        "description": "사용자 입력을 HTML에 출력하기 전 반드시 이스케이프 처리하세요.",
        "patches": {
            "python": {
                "vuln": "return f'<div>{user_input}</div>'",
                "safe": "from html import escape; return f'<div>{escape(user_input)}</div>'",
                "notes": "Jinja2 자동 이스케이프 활성화: autoescape=True",
            },
            "javascript": {
                "vuln": "element.innerHTML = userInput",
                "safe": "element.textContent = userInput  // 또는 DOMPurify.sanitize(userInput)",
                "notes": "DOMPurify 라이브러리 사용 권장",
            },
            "java": {
                "vuln": "out.println(\"<div>\" + input + \"</div>\")",
                "safe": "out.println(\"<div>\" + StringEscapeUtils.escapeHtml4(input) + \"</div>\")",
                "notes": "Apache Commons Text의 StringEscapeUtils 사용",
            },
        },
        "references": ["OWASP XSS Prevention Cheat Sheet"],
        "law_refs": [],
    },

    # 하드코딩 자격증명
    "ULTRA-CRED": {
        "title":    "하드코딩 자격증명 제거",
        "isms":     "2.7.1",
        "priority": 1,
        "quick_fix": "환경변수 또는 비밀 관리 시스템으로 이동",
        "description": "코드에 비밀번호·API 키·토큰을 직접 작성하지 마세요.",
        "patches": {
            "python": {
                "vuln": 'DB_PASSWORD = "admin1234"',
                "safe": 'import os; DB_PASSWORD = os.environ.get("DB_PASSWORD") or raise ValueError("DB_PASSWORD 환경변수 없음")',
                "notes": "python-dotenv 사용: from dotenv import load_dotenv; load_dotenv()",
            },
            "javascript": {
                "vuln": 'const apiKey = "sk-1234567890abcdef"',
                "safe": "const apiKey = process.env.API_KEY || (() => { throw new Error('API_KEY 없음'); })()",
                "notes": "dotenv 패키지 사용: require('dotenv').config()",
            },
            "java": {
                "vuln": 'String password = "admin1234";',
                "safe": 'String password = System.getenv("DB_PASSWORD");',
                "notes": "Spring의 @Value(\"${db.password}\") 또는 AWS Secrets Manager 사용",
            },
            "go": {
                "vuln": 'password := "admin1234"',
                "safe": 'password := os.Getenv("DB_PASSWORD")',
                "notes": "Vault 또는 AWS SSM Parameter Store 사용 권장",
            },
        },
        "references": ["OWASP Secrets Management Cheat Sheet"],
        "law_refs": ["개인정보보호법 제29조"],
    },

    # PII 노출
    "ULTRA-PII-KR": {
        "title":    "개인정보 처리 취약점 수정 (한국)",
        "isms":     "2.9.1",
        "priority": 1,
        "quick_fix": "AES-256 암호화 및 접근 제어 적용",
        "description": "주민등록번호·카드번호 등 민감 개인정보는 반드시 암호화하고 최소한의 수집·처리만 허용하세요.",
        "patches": {
            "python": {
                "vuln": '{"ssn": user.ssn, "card": user.card_number}',
                "safe": 'from cryptography.fernet import Fernet; key = Fernet.generate_key(); cipher = Fernet(key); {"ssn": cipher.encrypt(user.ssn.encode())}',
                "notes": "주민번호 수집 최소화 원칙 적용. 불필요한 경우 수집 금지 (개인정보보호법 제16조)",
            },
        },
        "references": ["KISA 개인정보 암호화 가이드라인"],
        "law_refs": ["개인정보보호법 제29조", "개인정보보호법 제23조"],
    },

    # Command Injection
    "ULTRA-CMD": {
        "title":    "Command Injection 취약점 수정",
        "isms":     "2.10.1",
        "priority": 1,
        "quick_fix": "subprocess.run() + shlex.quote() 또는 파라미터 리스트 사용",
        "description": "사용자 입력을 셸 명령에 직접 포함하지 마세요.",
        "patches": {
            "python": {
                "vuln": "os.system(f'ping {hostname}')",
                "safe": "import subprocess, shlex; subprocess.run(['ping', '-c', '1', shlex.quote(hostname)], capture_output=True)",
                "notes": "shell=True는 절대 사용하지 마세요.",
            },
            "javascript": {
                "vuln": 'exec(`ping ${hostname}`)',
                "safe": "execFile('/bin/ping', ['-c', '1', hostname])",
                "notes": "child_process.execFile()로 셸 인터프리터 우회",
            },
            "java": {
                "vuln": 'Runtime.getRuntime().exec("ping " + hostname)',
                "safe": 'new ProcessBuilder("ping", "-c", "1", hostname).start()',
                "notes": "ProcessBuilder의 command 리스트 형식 사용",
            },
        },
        "references": ["OWASP Command Injection Prevention"],
        "law_refs": [],
    },

    # SSRF
    "ULTRA-SSRF": {
        "title":    "SSRF (Server-Side Request Forgery) 취약점 수정",
        "isms":     "2.10.1",
        "priority": 1,
        "quick_fix": "허용 URL 화이트리스트 적용 + 사설 IP 차단",
        "description": "사용자가 제공하는 URL로 서버에서 요청을 보내기 전 반드시 검증하세요.",
        "patches": {
            "python": {
                "vuln": "requests.get(user_url)",
                "safe": '''import ipaddress
ALLOWED_SCHEMES = {"https"}
BLOCKED_PRIVATE = True
def validate_url(url):
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError("허용되지 않은 스킴")
    # 사설 IP 차단
    import socket
    ip = socket.gethostbyname(parsed.hostname)
    if ipaddress.ip_address(ip).is_private:
        raise ValueError("사설 IP 접근 차단")
    return url
requests.get(validate_url(user_url))''',
                "notes": "화이트리스트 방식: 허용된 도메인 목록만 접근 허용",
            },
        },
        "references": ["OWASP SSRF Prevention Cheat Sheet"],
        "law_refs": [],
    },

    # AWS IAM
    "ULTRA-AWS": {
        "title":    "AWS IAM 과도한 권한 수정",
        "isms":     "2.6.1",
        "priority": 1,
        "quick_fix": "최소 권한 원칙 적용 — Action: * 제거",
        "description": "IAM 정책에서 Action: * 또는 Resource: * 사용을 금지하고 필요한 권한만 부여하세요.",
        "patches": {
            "terraform": {
                "vuln": '{\n  "Action": "*",\n  "Resource": "*"\n}',
                "safe": '{\n  "Action": [\n    "s3:GetObject",\n    "s3:PutObject"\n  ],\n  "Resource": "arn:aws:s3:::my-bucket/*"\n}',
                "notes": "AWS IAM Access Analyzer로 사용되지 않는 권한 정기 검토",
            },
        },
        "references": ["AWS IAM 최소 권한 원칙 가이드"],
        "law_refs": [],
    },

    # 포렌식 브루트포스
    "FORENS-BRUTE": {
        "title":    "브루트포스 공격 차단",
        "isms":     "2.7.1",
        "priority": 1,
        "quick_fix": "계정 잠금 정책 + Fail2ban + MFA 적용",
        "description": "반복 로그인 실패 시 계정을 잠그고 다중 인증을 적용하세요.",
        "patches": {
            "python": {
                "vuln": "def login(user, pw): return check_password(user, pw)",
                "safe": '''from functools import wraps
from datetime import datetime, timedelta
import redis

r = redis.Redis()
MAX_ATTEMPTS = 5
LOCKOUT_MINS = 15

def rate_limit_login(f):
    @wraps(f)
    def wrapper(user, pw, *args, **kwargs):
        key = f"login_fail:{user}"
        fails = int(r.get(key) or 0)
        if fails >= MAX_ATTEMPTS:
            raise Exception(f"계정 잠금: {LOCKOUT_MINS}분 후 재시도")
        result = f(user, pw, *args, **kwargs)
        if not result:
            r.incr(key); r.expire(key, LOCKOUT_MINS * 60)
        else:
            r.delete(key)
        return result
    return wrapper

@rate_limit_login
def login(user, pw): return check_password(user, pw)''',
                "notes": "Fail2ban 설정: maxretry=5, bantime=900",
            },
        },
        "references": ["KISA 인증 보안 가이드"],
        "law_refs": ["정보통신망법 제48조"],
    },
}


class RemediationAdvisor:
    """자동 패치 제안 엔진"""

    def __init__(self, config: Dict = None):
        self.config   = config or {}
        self._gh_token = os.environ.get("GITHUB_TOKEN",
                                         self.config.get("github_token",""))
        self._gh_repo  = os.environ.get("GITHUB_REPO",
                                         self.config.get("github_repo",""))
        self._dry_run  = self.config.get("dry_run", True)

    # ── 패치 제안 생성 ────────────────────────────────────────────────────────
    def get_advice(self, finding: Dict,
                    language: str = None) -> Dict:
        """발견 항목에 대한 패치 제안 반환"""
        rule_id = finding.get("rule_id","")
        # rule_id 접두사로 DB 매핑
        matched_key = None
        for key in REMEDIATION_DB:
            if rule_id.startswith(key):
                matched_key = key
                break

        if not matched_key:
            # 범용 제안
            return self._generic_advice(finding)

        db   = REMEDIATION_DB[matched_key]
        lang = language or self._detect_language(finding)
        patch = db.get("patches",{}).get(lang)

        return {
            "rule_id":    rule_id,
            "title":      db["title"],
            "severity":   finding.get("severity",""),
            "isms":       db.get("isms",""),
            "priority":   db.get("priority",3),
            "quick_fix":  db["quick_fix"],
            "description": db["description"],
            "language":   lang,
            "patch":      patch,
            "all_languages": list(db.get("patches",{}).keys()),
            "references": db.get("references",[]),
            "law_refs":   db.get("law_refs",[]),
            "filepath":   finding.get("filepath",""),
            "line":       finding.get("line",""),
        }

    def _generic_advice(self, finding: Dict) -> Dict:
        sev = finding.get("severity","MEDIUM")
        return {
            "rule_id":    finding.get("rule_id",""),
            "title":      f"보안 취약점 수정 ({sev})",
            "severity":   sev,
            "isms":       finding.get("isms_p_control",""),
            "priority":   {"CRITICAL":1,"HIGH":2,"MEDIUM":3,"LOW":4}.get(sev,3),
            "quick_fix":  "전문 보안 담당자와 상의하여 적절한 조치를 취하세요.",
            "description": finding.get("message",""),
            "patch":      None,
            "references": [],
            "law_refs":   finding.get("law_refs",[]),
        }

    def _detect_language(self, finding: Dict) -> str:
        fp = str(finding.get("filepath","")).lower()
        ext_map = {
            ".py":"python",".js":"javascript",".ts":"javascript",
            ".java":"java",".go":"go",".php":"php",
            ".rb":"ruby",".cs":"csharp",".tf":"terraform",
            ".kt":"kotlin",".swift":"swift",
        }
        for ext, lang in ext_map.items():
            if fp.endswith(ext):
                return lang
        return "python"  # 기본값

    # ── 배치 제안 + 로드맵 ────────────────────────────────────────────────────

    # ── VT·Sysmon·SIGMA 위협별 패치 가이드 ──────────────────────────────────
    VT_REMEDIATION: Dict[str, Dict] = {
        "CRITICAL": {
            "title":   "VirusTotal CRITICAL 악성코드 탐지",
            "actions": [
                "즉시: 프로세스 강제 종료 및 파일 격리",
                "단기: 시스템 전체 안티바이러스 스캔",
                "중기: 감염 경로 추적 (포렌식 분석)",
                "장기: EDR 솔루션 도입 검토",
            ],
            "commands": {
                "linux":   "kill -9 {pid} && mv {path} /var/quarantine/",
                "windows": "taskkill /F /PID {pid} && move {path} C:/Quarantine/",
                "macos":   "kill -9 {pid} && mv {path} ~/Library/Quarantine/",
            },
            "isms_control": "12.1.1 악성코드 대응",
            "pr_template": None,  # 악성코드는 PR이 아닌 즉각 격리
        },
    }

    SYSMON_REMEDIATION: Dict[str, Dict] = {
        "CreateRemoteThread": {
            "title":   "DLL 인젝션 탐지 (Event 8)",
            "actions": [
                "소스 프로세스 즉시 종료",
                "메모리 덤프 수집 (포렌식)",
                "타겟 프로세스 무결성 확인",
            ],
            "isms_control": "12.2.1 정보 유출 방지",
        },
        "ProcessAccess_LSASS": {
            "title":   "LSASS 접근 탐지 — 자격증명 덤프 의심",
            "actions": [
                "관련 계정 패스워드 즉시 변경",
                "Active Directory 감사 로그 확인",
                "추가 침투 경로 탐색",
            ],
            "isms_control": "10.1.1 접근 통제",
        },
        "RWX_Memory": {
            "title":   "RWX 메모리 영역 탐지 — 셸코드 의심",
            "actions": [
                "DEP/ASLR 설정 확인",
                "메모리 덤프 포렌식 분석",
                "EDR 행동 분석 적용",
            ],
            "isms_control": "12.2.2 취약점 관리",
        },
    }

    SIGMA_REMEDIATION: Dict[str, Dict] = {
        "Initial Access": {
            "title":   "초기 침투 탐지",
            "actions": [
                "공격 IP 즉시 차단 (IPBlocker)",
                "접근 로그 보존 (법적 증거)",
                "임시 서비스 중단 검토",
                "보안 패치 즉시 적용",
            ],
        },
        "Persistence": {
            "title":   "지속성 메커니즘 탐지",
            "actions": [
                "자동 시작 항목 제거",
                "SSH authorized_keys 감사",
                "crontab 전체 검토",
                "서비스 목록 확인",
            ],
        },
        "Credential Access": {
            "title":   "자격증명 탈취 탐지",
            "actions": [
                "모든 계정 패스워드 즉시 변경",
                "MFA 강제 적용",
                "세션 토큰 전체 무효화",
                "OAuth 앱 권한 감사",
            ],
        },
        "Exfiltration": {
            "title":   "데이터 유출 탐지",
            "actions": [
                "유출 데이터 범위 확인",
                "법적 대응 및 규제 기관 신고 (개인정보보호법)",
                "네트워크 차단 및 격리",
                "KISA 118 신고 검토",
            ],
            "legal": "개인정보보호법 제34조 — 72시간 이내 신고 의무",
        },
        "Impact": {
            "title":   "랜섬웨어·파괴 공격",
            "actions": [
                "시스템 네트워크 즉시 격리",
                "백업에서 복구 준비",
                "KISA 118 사이버보안센터 신고",
                "법집행기관 협조",
            ],
            "legal": "정보통신기반보호법 제13조 침해 사고 신고",
        },
    }

    def get_threat_advice(self, threat_type: str,
                           context: Dict = None) -> Dict:
        """VT·Sysmon·SIGMA 위협별 대응 가이드"""
        context = context or {}
        import platform
        plat = platform.system().lower()

        # VT 악성코드
        if threat_type == "vt_malware":
            sev = context.get("severity","CRITICAL")
            guide = self.VT_REMEDIATION.get(sev, self.VT_REMEDIATION["CRITICAL"])
            cmd = guide.get("commands",{}).get(plat,"")
            if cmd:
                cmd = cmd.format(
                    pid=context.get("pid","<PID>"),
                    path=context.get("path","<PATH>"),
                )
            return {**guide, "recommended_command": cmd,
                    "platform": plat, "immediate": True}

        # Sysmon 이벤트
        if threat_type in self.SYSMON_REMEDIATION:
            return self.SYSMON_REMEDIATION[threat_type]

        # SIGMA 전술
        if threat_type in self.SIGMA_REMEDIATION:
            guide = self.SIGMA_REMEDIATION[threat_type]
            guide["legal_notice"] = guide.get("legal","")
            return guide

        return {"title": threat_type, "actions": ["수동 분석 권장"],
                "isms_control": "12.1 보안 사고 관리"}

    def build_incident_response_plan(
        self,
        vt_result:     Dict = None,
        sysmon_result: Dict = None,
        sigma_result:  Dict = None,
    ) -> Dict:
        """통합 사고 대응 계획 생성"""
        plan = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "priority_actions": [],
            "immediate":  [],
            "short_term": [],
            "long_term":  [],
            "legal_notices": [],
        }

        # VT 악성코드 대응
        if vt_result:
            malicious = vt_result.get("summary",{}).get("malicious",0)
            if malicious > 0:
                plan["immediate"].append({
                    "source":  "VirusTotal",
                    "priority":1,
                    "action":  f"악성 탐지 {malicious}건 즉시 격리",
                    "command": "make vt-scan",
                })
                plan["priority_actions"].append("VT 악성코드 즉각 격리")

        # Sysmon 대응
        if sysmon_result:
            summary = sysmon_result.get("summary",{})
            critical = summary.get("critical",0)
            if critical > 0:
                plan["immediate"].append({
                    "source":  "SysmonGuard",
                    "priority":1,
                    "action":  f"Sysmon CRITICAL {critical}건 시스템 격리",
                    "command": "make sysmon-scan",
                })

        # SIGMA 공격 체인
        if sigma_result:
            for chain in sigma_result.get("chains",[]):
                tactic = chain.get("tactics",[""])[0]
                if tactic in self.SIGMA_REMEDIATION:
                    guide = self.SIGMA_REMEDIATION[tactic]
                    if guide.get("legal"):
                        plan["legal_notices"].append(guide["legal"])
                    plan["short_term"].extend([
                        {"source":"SIGMA","action":a}
                        for a in guide.get("actions",[])[:2]
                    ])

        # 장기 조치
        plan["long_term"] = [
            {"action":"EDR 솔루션 도입"},
            {"action":"정기 취약점 스캔 자동화 (NextSAST CI/CD 통합)"},
            {"action":"보안 인식 교육 강화"},
            {"action":"ISMS-P 인증 유지"},
        ]

        return plan

    def build_remediation_plan(self, findings: List[Dict]) -> Dict:
        """전체 발견 목록에 대한 조치 로드맵 생성"""
        advised = []
        for f in findings:
            adv = self.get_advice(f)
            advised.append(adv)

        # 우선순위별 분류
        by_priority = {}
        for adv in advised:
            p = adv.get("priority",3)
            by_priority.setdefault(p,[]).append(adv)

        # ISMS-P 통제별 집계
        by_isms = {}
        for adv in advised:
            ctrl = adv.get("isms","")
            if ctrl:
                by_isms[ctrl] = by_isms.get(ctrl,0) + 1

        return {
            "total":       len(advised),
            "immediate":   len(by_priority.get(1,[])),  # P1: 즉각
            "week":        len(by_priority.get(2,[])),  # P2: 1주
            "month":       len(by_priority.get(3,[])),  # P3: 1개월
            "by_priority": {str(k): v for k, v in by_priority.items()},
            "by_isms":     by_isms,
            "advice":      advised,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    # ── GitHub PR 초안 생성 ───────────────────────────────────────────────────
    def create_remediation_pr(self, findings: List[Dict],
                               branch: str = "security/nextsast-fixes",
                               title: str = None) -> Dict:
        """GitHub Pull Request 초안 자동 생성"""
        plan = self.build_remediation_plan(findings)

        # PR 본문 생성
        body = self._build_pr_body(plan)
        pr_title = title or f"[NextSAST] 보안 취약점 수정 — {plan['immediate']}건 즉각 조치 필요"

        if self._dry_run:
            logger.info("[PR] DRY-RUN: %s", pr_title[:80])
            return {
                "ok":     True,
                "dry_run": True,
                "title":   pr_title,
                "branch":  branch,
                "body_preview": body[:500],
                "plan_summary": {
                    "total": plan["total"],
                    "immediate": plan["immediate"],
                },
            }

        if not self._gh_token or not self._gh_repo:
            return {"ok": False, "error": "GITHUB_TOKEN / GITHUB_REPO 환경변수 필요"}

        try:
            # PR 생성
            url     = f"https://api.github.com/repos/{self._gh_repo}/pulls"
            payload = json.dumps({
                "title": pr_title[:256],
                "body":  body[:65536],
                "head":  branch,
                "base":  "main",
                "draft": True,  # Draft PR
            }).encode("utf-8")
            req = urllib.request.Request(
                url, data=payload,
                headers={
                    "Authorization": f"Bearer {self._gh_token}",
                    "Accept":        "application/vnd.github+json",
                    "Content-Type":  "application/json",
                    "User-Agent":    "NextSAST/7.1",
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                r = json.loads(resp.read().decode())
                return {
                    "ok":     True,
                    "pr_number": r.get("number"),
                    "url":    r.get("html_url",""),
                    "title":  pr_title,
                }
        except urllib.error.HTTPError as e:
            return {"ok": False, "status": e.code, "error": str(e)}
        except Exception as e:
            return {"ok": False, "error": str(e)[:100]}

    def _build_pr_body(self, plan: Dict) -> str:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        # 즉각 조치 섹션
        immediate_section = ""
        p1 = plan.get("by_priority",{}).get("1",[])
        for adv in p1[:10]:
            lang  = adv.get("language","")
            patch = adv.get("patch")
            patch_block = ""
            if patch:
                patch_block = f"""
**취약 코드:**
```{lang}
{patch.get('vuln','')}
```

**수정 코드:**
```{lang}
{patch.get('safe','')}
```
"""
            immediate_section += f"""
### 🔴 {adv['title']}
- **파일**: `{adv.get('filepath','')}`
- **즉각 조치**: {adv['quick_fix']}
- **ISMS-P**: {adv.get('isms','')}
{patch_block}
"""
        return f"""# 🔬 NextSAST v7.1 보안 취약점 수정 PR

**생성일**: {now}  
**도구**: NextSAST v7.1  
**국가기록원 기록관리교육센터**

## 📊 요약

| 항목 | 수치 |
|------|------|
| 총 수정 항목 | {plan['total']}건 |
| 즉각 조치 필요 (P1) | **{plan['immediate']}건** |
| 1주 내 조치 (P2) | {plan['week']}건 |
| 1개월 내 조치 (P3) | {plan['month']}건 |

## 🚨 즉각 조치 필요 (P1)

{immediate_section or '즉각 조치 항목 없음'}

## ✅ 검토 체크리스트

- [ ] 모든 SQL 쿼리에 매개변수화 적용 확인
- [ ] 하드코딩 자격증명 환경변수로 이동
- [ ] XSS 방어를 위한 출력 인코딩 적용
- [ ] 개인정보 암호화 적용 (개인정보보호법 제29조)
- [ ] 보안 테스트 재실행 후 취약점 해결 확인

---
*이 PR은 NextSAST v7.1에 의해 자동 생성되었습니다.*
"""

    def generate_markdown_report(self, findings: List[Dict],
                                  output_path: str) -> str:
        """Markdown 조치 보고서 생성"""
        plan = self.build_remediation_plan(findings)
        lines = [
            "# NextSAST v7.1 — 패치 제안 보고서",
            f"\n생성일: {plan['generated_at'][:10]}",
            f"\n## 요약\n",
            f"- 총 {plan['total']}건",
            f"- P1 즉각: **{plan['immediate']}건**",
            f"- P2 1주: {plan['week']}건",
            f"- P3 1개월: {plan['month']}건",
            "\n## 조치 사항\n",
        ]
        for adv in plan["advice"]:
            lines.append(f"### [{adv.get('severity','')}] {adv['title']}")
            lines.append(f"\n- **파일**: `{adv.get('filepath','')}`")
            lines.append(f"- **즉각 조치**: {adv['quick_fix']}")
            if adv.get("isms"):
                lines.append(f"- **ISMS-P**: {adv['isms']}")
            patch = adv.get("patch")
            if patch:
                lang = adv.get("language","")
                lines.append(f"\n```{lang}\n# 취약 코드\n{patch.get('vuln','')}\n\n# 수정 코드\n{patch.get('safe','')}\n```")
            if adv.get("law_refs"):
                lines.append(f"\n- **관련 법령**: {', '.join(adv['law_refs'])}")
            lines.append("")

        content = "\n".join(lines)
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path,"w",encoding="utf-8") as f:
            f.write(content)
        return output_path
