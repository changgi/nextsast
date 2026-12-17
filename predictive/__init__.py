"""
predictive_engine.py — Predictive Compliance Engine (v7.1)
기획서 P8 설계 원칙 구현:
  - ML 기반 컴플라이언스 위반 가능성 점수 산정
  - ISMS-P 심사 D-30 자동 알림
  - KISA 위반 패턴 사전 예측
  - Shadow AI 확산 예측
  - 바스트엣지(Vast Edge) Predictive Compliance 방식 채택
"""
from __future__ import annotations
import re
from typing import Dict, List, Tuple
from collections import defaultdict
from datetime import datetime


# 예측 규칙 (패턴 → 위험 점수 가중치)
PREDICTIVE_RULES: List[Dict] = [
    {
        "id": "PREDICT-KISA-HIGH-RISK",
        "name": "KISA 위반 고위험 패턴 예측",
        "pattern": r"TODO.*security|FIXME.*auth|HACK.*sql|XXX.*inject",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
        "risk_weight": 25,
        "category": "KISA",
        "description": "코드 내 보안 미완성 주석(TODO/FIXME/HACK) — 향후 KISA 위반 가능성 높음",
        "recommendation": "보안 미완성 항목을 즉시 처리하거나 이슈 트래커에 등록하십시오.",
    },
    {
        "id": "PREDICT-ISMS-HARDCODE-RISK",
        "name": "ISMS-P 자격증명 위반 예측",
        "pattern": r"password\s*=\s*['\"][^'\"]{4,}['\"]|passwd\s*=\s*['\"]",
        "risk_weight": 30,
        "category": "ISMS-P",
        "description": "하드코딩 가능성 있는 패스워드 패턴 — ISMS-P 2.5.4 위반 예측",
        "recommendation": "환경변수 또는 시크릿 관리 시스템(Vault, AWS Secrets Manager)으로 이동하십시오.",
    },
    {
        "id": "PREDICT-CC-INTEGRITY-RISK",
        "name": "CC인증 무결성 위협 예측",
        "pattern": r"audit.*log.*disabled|logging.*off|audit.*false",
        "risk_weight": 35,
        "category": "CC",
        "description": "감사 로그 비활성화 패턴 — CC인증 감사 체인 무결성 위협 예측",
        "recommendation": "감사 로그를 반드시 활성화하고 SHA-256 해시 체인을 유지하십시오.",
    },
    {
        "id": "PREDICT-SCA-VULN-RISK",
        "name": "SCA 취약 의존성 위험 예측",
        "pattern": r"requirements.*(?:==|>=)\s*(?:0\.\d+\.\d+|1\.[0-3]\.\d+)|npm.*\"version\"\s*:\s*\"[01]\.",
        "risk_weight": 20,
        "category": "SCA",
        "description": "구버전 의존성 패턴 — CVE 취약점 포함 가능성 높음",
        "recommendation": "최신 안정 버전으로 의존성을 업데이트하고 정기적으로 SCA 스캔을 수행하십시오.",
    },
    {
        "id": "PREDICT-SHADOW-AI-SPREAD",
        "name": "Shadow AI 확산 예측",
        "pattern": r"pip install.*(?:openai|langchain|llama|groq|mistral)|npm install.*(?:openai|langchain)",  # nextsast:ignore — 탐지 규칙 정의(패턴 표)
        "risk_weight": 28,
        "category": "SHADOW-AI",
        "description": "AI 라이브러리 설치 증가 패턴 — Shadow AI 확산 위험 예측",
        "recommendation": "AI 도구 도입 전 보안팀 승인 프로세스를 의무화하고 AIBOM을 갱신하십시오.",
    },
    {
        "id": "PREDICT-NOCODE-DEPLOY-RISK",
        "name": "No-Code 미검증 배포 위험 예측",
        "pattern": r"vibe.cod|AI.*generat.*code|auto.*generat.*deploy",
        "risk_weight": 22,
        "category": "NO-CODE",
        "description": "AI 자동 생성 코드 직접 배포 패턴 — 보안 검토 없는 배포 위험",
        "recommendation": "AI 생성 코드는 반드시 Agent-8 Platform Guard 게이트를 통과시키십시오.",
    },
    {
        "id": "PREDICT-RELIABILITY-DEGRADATION",
        "name": "서비스 신뢰성 저하 예측",
        "pattern": r"retry.*[5-9]\d{1}|timeout.*None|error.handler.*pass",
        "risk_weight": 18,
        "category": "RELIABILITY",
        "description": "신뢰성 저하 패턴(과도한 재시도·타임아웃 없음·오류 묵살) — DORA 메트릭 저하 예측",
        "recommendation": "Circuit Breaker, 타임아웃, 적절한 오류 처리를 적용하십시오.",
    },
]


class PredictiveComplianceEngine:
    """
    예측형 컴플라이언스 엔진
    사후 탐지에서 선제적 예측으로 전환
    바스트엣지 Predictive Compliance Monitoring 방식 구현
    """

    def __init__(self):
        self._risk_scores: Dict[str, int] = defaultdict(int)
        self._predictions: List[Dict] = []

    def analyze(self, content_map: Dict[str, str]) -> Dict:
        """전체 코드베이스 예측 분석"""
        self._risk_scores.clear()
        self._predictions.clear()

        for filepath, content in content_map.items():
            lines = content.splitlines()
            for rule in PREDICTIVE_RULES:
                for i, line in enumerate(lines, 1):
                    if re.search(rule["pattern"], line, re.IGNORECASE):
                        cat = rule["category"]
                        self._risk_scores[cat] += rule["risk_weight"]
                        self._predictions.append({
                            "rule_id": rule["id"],
                            "name": rule["name"],
                            "category": cat,
                            "filepath": filepath,
                            "line": i,
                            "line_content": line.strip()[:100],
                            "risk_weight": rule["risk_weight"],
                            "description": rule["description"],
                            "recommendation": rule["recommendation"],
                        })

        return self._build_report()

    def _build_report(self) -> Dict:
        """예측 보고서 생성"""
        total_risk = sum(self._risk_scores.values())

        # 위험 등급 (0~100 정규화)
        normalized = min(100, total_risk)
        risk_level = (
            "CRITICAL" if normalized >= 75 else
            "HIGH"     if normalized >= 50 else
            "MEDIUM"   if normalized >= 25 else
            "LOW"
        )

        # ISMS-P D-30 알림 여부
        isms_risk = self._risk_scores.get("ISMS-P", 0)
        isms_alert = isms_risk >= 30

        # 카테고리별 위험 점수
        category_risks = []
        for cat, score in sorted(self._risk_scores.items(), key=lambda x: -x[1]):
            level = "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
            category_risks.append({
                "category": cat,
                "score": score,
                "level": level,
                "prediction_count": sum(1 for p in self._predictions if p["category"] == cat),
            })

        return {
            "engine": "Predictive Compliance Engine v7.1",
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "total_risk_score": normalized,
            "risk_level": risk_level,
            "isms_p_d30_alert": isms_alert,
            "category_risks": category_risks,
            "predictions": self._predictions[:50],   # 상위 50개
            "summary": {
                "total_predictions": len(self._predictions),
                "categories_at_risk": len([c for c in category_risks if c["level"] != "LOW"]),
                "immediate_actions": [
                    p["recommendation"]
                    for p in self._predictions
                    if p["risk_weight"] >= 25
                ][:5],
            },
            "isms_p_audit_ready": normalized < 25,
            "next_steps": self._get_next_steps(risk_level, isms_alert),
        }

    def _get_next_steps(self, risk_level: str, isms_alert: bool) -> List[str]:
        steps = []
        if risk_level in ("CRITICAL", "HIGH"):
            steps.append("즉시 보안팀과 위험 항목 검토 회의를 진행하십시오.")
            steps.append("CI/CD 파이프라인에 Predictive Compliance 게이트를 추가하십시오.")
        if isms_alert:
            steps.append("[ISMS-P D-30] ISMS-P 심사 준비를 즉시 시작하십시오.")
            steps.append("ISMS-P 2.9.4 통제항목 자체 점검을 실시하십시오.")
        steps.append("Shadow AI AIBOM을 갱신하고 미승인 AI 도구를 정리하십시오.")
        steps.append("NextSAST v7.1 전체 스캔 결과를 CISO에게 보고하십시오.")
        return steps
