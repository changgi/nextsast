"""
agent_ext/agent19_ai_guardian.py
NextSAST v7.1 — Agent-19: AI Guardian

Claude API를 통해 취약점을 자연어로 설명하고 수정 코드를 제안합니다.
개발자가 이해하기 어려운 취약점도 쉽게 풀어주는 AI 보안 조언자입니다.

[기능]
  - 취약점 자연어 설명 (한국어·영어)
  - 수정 코드 자동 생성 (컨텍스트 인식)
  - 위험도·영향 범위·우선순위 분석
  - OWASP·CWE 연계 학습 가이드
  - 개발팀 보고서 초안 생성
"""
from __future__ import annotations
import json, logging, urllib.request
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Claude API (NextSAST 임베디드 방식 — 사용자 키 필요)
CLAUDE_API_URL = "https://api.anthropic.com/v1/messages"
CLAUDE_MODEL   = "claude-sonnet-4-20250514"


class Agent19AIGuardian:
    """AI Guardian — Claude API 기반 보안 자문 에이전트"""

    AGENT_ID   = "agent-19"
    AGENT_NAME = "AI Guardian"

    def __init__(self, api_key: str = None):
        import os
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY","")

    def is_available(self) -> bool:
        return bool(self.api_key)

    def run(self, context: Dict) -> Dict:
        """AgentOrchestrator 인터페이스"""
        findings = context.get("findings",[])
        if not findings or not self.is_available():
            return {
                "agent_id":   self.AGENT_ID,
                "agent_name": self.AGENT_NAME,
                "available":  self.is_available(),
                "message":    "ANTHROPIC_API_KEY 필요",
                "findings":   [],
            }
        # 상위 5개 CRITICAL/HIGH만 분석
        priority = [f for f in findings
                    if f.get("severity") in ("CRITICAL","HIGH")][:5]
        analyzed = [self.explain_vulnerability(f) for f in priority]
        return {
            "agent_id":   self.AGENT_ID,
            "agent_name": self.AGENT_NAME,
            "analyzed":   len(analyzed),
            "findings":   analyzed,
        }

    def _call_claude(self, prompt: str,
                      max_tokens: int = 800) -> Optional[str]:
        """Claude API 호출"""
        if not self.api_key:
            return None
        try:
            payload = {
                "model":      CLAUDE_MODEL,
                "max_tokens": max_tokens,
                "messages":   [{"role":"user","content": prompt}],
            }
            req = urllib.request.Request(
                CLAUDE_API_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type":      "application/json",
                    "x-api-key":         self.api_key,
                    "anthropic-version": "2023-06-01",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return data["content"][0]["text"]
        except Exception as e:
            logger.debug("[AIGuardian] Claude API 오류: %s", e)
            return None

    def explain_vulnerability(self, finding: Dict,
                               lang: str = "ko") -> Dict:
        """취약점 자연어 설명 생성"""
        rule_id  = finding.get("rule_id","")
        sev      = finding.get("severity","MEDIUM")
        msg      = finding.get("message","")
        filepath = finding.get("filepath","")
        line     = finding.get("line","")
        cwe      = finding.get("cwe","")
        owasp    = finding.get("owasp","")

        prompt = f"""당신은 세계 최고의 보안 전문가입니다.
다음 보안 취약점을 한국어로 명확하게 설명하고 즉시 수정 방법을 제시해주세요.

취약점 정보:
- 규칙 ID: {rule_id}
- 심각도: {sev}
- 파일: {filepath} (라인: {line})
- CWE: {cwe}
- OWASP: {owasp}
- 메시지: {msg}

다음 형식으로 답변하세요 (JSON):
{{
  "what": "이 취약점이 무엇인지 2-3문장으로 설명",
  "why_dangerous": "왜 위험한지 실제 공격 시나리오",
  "fix_guide": "즉시 수정하는 방법 구체적 단계",
  "code_example": "수정된 코드 예시 (해당 언어)",
  "priority": "즉시/24시간/1주일",
  "isms_control": "관련 ISMS-P 통제 항목"
}}"""

        response = self._call_claude(prompt, max_tokens=600)
        if not response:
            # API 없을 때 기본 설명
            return {**finding, "ai_explanation": self._fallback_explain(finding)}

        try:
            # JSON 추출
            import re
            m = re.search(r'\{.*\}', response, re.DOTALL)
            if m:
                ai_data = json.loads(m.group())
                return {**finding, "ai_explanation": ai_data}
        except Exception:
            pass
        return {**finding, "ai_explanation": {"raw": response[:500]}}

    def _fallback_explain(self, finding: Dict) -> Dict:
        """API 없을 때 규칙 기반 설명"""
        rule_id = finding.get("rule_id","").upper()
        sev     = finding.get("severity","MEDIUM")

        BUILTIN_EXPLAINS = {
            "SQLI": {
                "what": "SQL 인젝션은 사용자 입력이 SQL 쿼리에 그대로 삽입될 때 발생합니다. 공격자가 임의의 SQL을 실행할 수 있습니다.",
                "why_dangerous": "전체 데이터베이스 탈취, 인증 우회, 데이터 삭제 가능. 개인정보 대량 유출 위험.",
                "fix_guide": "파라미터화 쿼리(Prepared Statement) 사용. ORM 활용 권장.",
                "code_example": "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",  # nextsast:ignore — 권장 코드 예시 문구
                "priority": "즉시",
                "isms_control": "ISMS-P 2.6.4 DB접근통제 / ISMS-P 2.8.1 보안요구사항",
            },
            "XSS": {
                "what": "크로스사이트스크립팅(XSS)은 악성 스크립트가 웹 페이지에 삽입되어 다른 사용자 브라우저에서 실행되는 취약점입니다.",
                "why_dangerous": "세션 탈취, 피싱 페이지 삽입, 사용자 계정 탈취 가능.",
                "fix_guide": "출력 시 HTML 인코딩. 입력 시 화이트리스트 검증. CSP 헤더 설정.",
                "code_example": "import html; safe = html.escape(user_input)",
                "priority": "즉시",
                "isms_control": "ISMS-P 2.8.1 보안요구사항 / ISMS-P 2.8.2 보안시험",
            },
            "CMD": {
                "what": "OS 명령 인젝션은 사용자 입력이 시스템 명령에 삽입되어 서버에서 임의 명령이 실행되는 취약점입니다.",
                "why_dangerous": "서버 완전 제어, 랜섬웨어 설치, 내부 네트워크 침투 가능.",
                "fix_guide": "subprocess 리스트 인자 + shell=False 사용. 입력 화이트리스트 검증.",
                "code_example": "subprocess.run(['ls', user_dir], shell=False, capture_output=True)",
                "priority": "즉시",
                "isms_control": "ISMS-P 2.8.1 보안요구사항",
            },
            "HARDCODE": {
                "what": "소스코드에 비밀 키·패스워드·API 키가 하드코딩되어 있어 Git 등에 노출될 위험이 있습니다.",
                "why_dangerous": "버전 관리 시스템에서 영구적으로 노출. 내부자·공격자 모두 탈취 가능.",
                "fix_guide": "환경변수 또는 Vault/KMS 사용. .env 파일은 .gitignore에 등록.",
                "code_example": "API_KEY = os.environ['API_KEY']  # .env에서 로드",
                "priority": "즉시",
                "isms_control": "ISMS-P 2.7.1 암호정책 / ISMS-P 2.7.2 암호키관리",
            },
            "PII": {
                "what": "개인식별정보(주민번호·신용카드 등)가 암호화 없이 처리·저장되고 있습니다.",
                "why_dangerous": "개인정보 대량 유출 시 개인정보보호법 위반. 72시간 내 신고 의무.",
                "fix_guide": "마스킹 처리. 암호화 저장(AES-256). 불필요시 수집하지 않음.",
                "code_example": "masked = ssn[:8] + '******'  # 마스킹",
                "priority": "즉시",
                "isms_control": "ISMS-P 3.1.3 주민번호처리제한 / ISMS-P 3.5.5 유출신고",
            },
            "KOTLIN": {
                "what": "Kotlin(Android) 코드에서 보안 취약점이 발견되었습니다.",
                "why_dangerous": "모바일 앱 취약점은 사용자 디바이스에서 직접 실행되어 개인정보 탈취 위험이 높습니다.",
                "fix_guide": "KISA Android 보안 가이드 적용. Room DAO 파라미터 바인딩, Keychain 사용.",
                "code_example": "db.rawQuery(\"SELECT * FROM t WHERE id=?\", arrayOf(userId))",
                "priority": "즉시",
                "isms_control": "ISMS-P 2.8.1 / KISA SW보안약점 진단가이드",
                "ref": "KISA SV-EG-1 / Android 보안 가이드",
            },
            "SWIFT": {
                "what": "Swift(iOS) 코드에서 보안 취약점이 발견되었습니다.",
                "why_dangerous": "iOS 앱 취약점은 사용자 데이터 탈취, 탈옥 앱 악용 경로가 됩니다.",
                "fix_guide": "Keychain Services 사용. ATS 활성화. JWT 서명 검증 필수.",
                "code_example": "SecItemAdd(keychainQuery as CFDictionary, nil)  // Keychain 저장",
                "priority": "72시간",
                "isms_control": "ISMS-P 2.8.1 / Apple Security Framework",
                "ref": "Apple Security Guidelines",
            },
            "RUST": {
                "what": "Rust 코드에서 unsafe 블록 또는 에러 처리 미흡이 발견되었습니다.",
                "why_dangerous": "Rust의 메모리 안전성 보장이 무효화되어 버퍼 오버플로, 패닉 발생 가능.",
                "fix_guide": "safe Rust API 사용. unwrap() → ? 연산자로 교체. unsafe 최소화.",
                "code_example": "let value = result?;  // ? 연산자로 안전한 에러 전파",
                "priority": "72시간",
                "isms_control": "CWE-119 / CWE-248",
                "ref": "Rust Safety Guidelines",
            },
            "TYPESCRIPT": {
                "what": "TypeScript/JavaScript 코드에서 보안 취약점이 발견되었습니다.",
                "why_dangerous": "XSS, 프로토타입 오염, JWT 검증 미흡 등 다양한 웹 공격에 노출됩니다.",
                "fix_guide": "DOMPurify 적용. jwt.verify() 서명 검증. deepmerge 사용.",
                "code_example": "element.innerHTML = DOMPurify.sanitize(userInput);",
                "priority": "즉시",
                "isms_control": "ISMS-P 2.8.1 / OWASP A03:2021",
                "ref": "po3nyo.tistory.com/91 / OWASP Top10",
            },
        }
        for key, explain in BUILTIN_EXPLAINS.items():
            if key in rule_id:
                return explain
        return {
            "what": f"{rule_id} 취약점이 탐지되었습니다.",
            "why_dangerous": f"심각도: {sev} — 즉각적인 검토가 필요합니다.",
            "fix_guide": "보안 전문가 검토 후 수정 권장.",
            "code_example": "",
            "priority": "24시간" if sev in ("CRITICAL","HIGH") else "1주일",
            "isms_control": "ISMS-P 2.10.5 취약점점검",
        }

    def generate_team_report(self, findings: List[Dict],
                               project: str = "프로젝트") -> str:
        """개발팀 보고서 초안 생성"""
        crit  = sum(1 for f in findings if f.get("severity")=="CRITICAL")
        high  = sum(1 for f in findings if f.get("severity")=="HIGH")
        total = len(findings)
        now   = datetime.now().strftime("%Y-%m-%d")

        prompt = f"""다음 보안 스캔 결과를 바탕으로 개발팀에게 전달할 한국어 보안 리포트를 작성해주세요.

스캔 결과:
- 프로젝트: {project}
- 스캔일자: {now}
- 총 발견: {total}건 (CRITICAL {crit}건, HIGH {high}건)
- 주요 취약점: {[f.get('rule_id') for f in findings[:5]]}

요구사항:
- 경영진과 개발자 모두 이해할 수 있는 언어로 작성
- 즉각 조치 필요 항목 강조
- 조치 우선순위 제시
- 법적·컴플라이언스 위험 언급"""

        response = self._call_claude(prompt, max_tokens=1000)
        if response:
            return response

        # Fallback 기본 보고서
        return f"""# {project} 보안 스캔 결과 요약 ({now})

## 핵심 요약
- **총 발견:** {total}건
- **즉각 조치 필요 (CRITICAL):** {crit}건
- **긴급 조치 필요 (HIGH):** {high}건

## 즉각 조치 요구 사항
{"".join(f"- **{f.get('rule_id')}**: {f.get('message','')[:80]}" + chr(10) for f in findings[:5] if f.get("severity")=="CRITICAL")}

## 권장 조치 일정
- CRITICAL ({crit}건): **오늘 내** 수정
- HIGH ({high}건): **24시간 내** 수정

## 컴플라이언스 위험
개인정보보호법 위반 가능성 — 즉각 대응 필요

*NextSAST v7.1 AI Guardian 자동 생성*"""

    def stats(self) -> Dict:
        return {
            "agent_id":   self.AGENT_ID,
            "agent_name": self.AGENT_NAME,
            "available":  self.is_available(),
            "model":      CLAUDE_MODEL,
            "features":   ["explain","fix_guide","team_report","code_example"],
            "languages":  ["ko","en"],
        }
